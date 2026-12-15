use super::storage::{Epoch, HighWater, Key};
use super::*;
use postgres::Transaction;
use ra::Operation::{self, Dispatch, Event, Receipt, Retry};
const LEASE_SECONDS: u64 = 30;
const ATTEMPTS: u8 = 3;

impl<'a> Access<'a> {
    fn peer(&self, op: Operation) -> Result<&'a Peer> {
        match op {
            Event => Ok(self.publisher),
            Receipt | Operation::Read => Ok(self.recipient),
            Dispatch => Ok(self.worker),
            Retry => Ok(self.operator),
            _ => Err(Error::Denied),
        }
    }

    pub(super) fn request(&self, operation: Operation) -> ra::Request {
        ra::Request {
            operation,
            binding: self.item.event.route.clone(),
            work: self.item.event.work(),
        }
    }
    pub(super) fn verify<T>(
        &mut self,
        op: Operation,
        issuer: [u8; 32],
        f: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let peer = self.peer(op)?;
        if self.item != self.verified || peer.issuer() != issuer {
            return Err(Error::Denied);
        }
        let request = self.request(op);
        let attempt = self.gate.begin(peer, request).map_err(|_| Error::Denied)?;
        self.gate
            .finish(attempt, |_| f())
            .map_err(|_| Error::Denied)?
    }
}

impl Ledger {
    pub(super) fn allowed(&self, e: &Epoch, i: &Item) -> Result<()> {
        let scope = self.scope(i);
        if !e.witness
            || e.revoked.contains(&scope)
            || (e.paused && (!e.matched || !e.approvals.contains(&self.approval(i, e.generation)?)))
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
    // Admission and release both require live policy. An epoch read guard
    // fences restore until the bounded local transaction commits or rolls back.
    fn transition<T>(
        &self,
        a: &mut Access,
        op: Operation,
        fault: Fault,
        deadline: Option<u64>,
        action: impl FnOnce(&mut Transaction, &Epoch, &mut Access, &mut Option<Operation>) -> Result<T>,
    ) -> Result<T> {
        let e = self.epoch.read().map_err(|_| Error::Denied)?;
        self.allowed(&e, &a.item)?;
        a.item.validate()?;
        a.verify(op, e.issuer, || Ok(()))?;
        let mut c = self.db()?;
        let mut t = c.transaction()?;
        self.locks(&mut t, [&a.item])?;
        let mut secondary = None;
        let result = action(&mut t, &e, a, &mut secondary);
        if !matches!(result, Ok(_) | Err(Error::Conflict | Error::Held)) {
            return result;
        }
        if fault == Fault::BeforeCommit {
            return Err(Error::Interrupted);
        }
        // Every grant needed by the transition must still be current when
        // the shared authority lock releases the database transaction.
        let mut requests = vec![(&a.gate, a.peer(op)?, a.request(op))];
        if let Some(required) = secondary {
            requests.push((&a.gate, a.peer(required)?, a.request(required)));
        }
        let release = || -> Result<()> {
            if deadline.is_some_and(|d| e.now() >= d) {
                return Err(Error::Denied);
            }
            t.commit()?;
            Ok(())
        };
        let _guard = a.guard()?;
        ra::Authority::commit_group(&requests, release).map_err(|_| Error::Denied)??;
        if fault == Fault::AfterCommit {
            return Err(Error::Interrupted);
        }
        result
    }
    pub(super) fn same_source(x: &Item, y: &Item) -> bool {
        let a = &x.event;
        let b = &y.event;
        a.route.tenant_id == b.route.tenant_id
            && a.route.source_id == b.route.source_id
            && a.source_event_id == b.source_event_id
            && a.encounter_ref == b.encounter_ref
            && a.change == b.change
    }
    // Check the whole fan-out before writing any new journal entry. Existing
    // peer and witness evidence must agree even when the caller skips sweep.
    fn check_source(&self, t: &mut Transaction, item: &Item) -> Result<()> {
        let dest = self.destination(item);
        let source = self.get::<Item>(t, "source", &self.source_id(item))?;
        if source.as_ref().is_some_and(|s| !Self::same_source(s, item)) {
            return self.dispute_source(t, item);
        }
        let intent = self.get::<Item>(t, "intent", &dest)?;
        let high = self.get::<HighWater>(t, "high", &dest)?;
        let delivery = self.get::<Item>(t, "delivery", &self.id(item))?;
        match (intent, high) {
            (None, None) if delivery.is_none() => Ok(()),
            (Some(original), Some(h))
                if source.is_some()
                    && original == *item
                    && h.item == *item
                    && h.ingested == delivery.is_some()
                    && delivery.as_ref().is_none_or(|d| d == item) =>
            {
                Ok(())
            }
            (Some(original), _) => self.conflict(t, &self.id(&original)),
            _ => self.conflict(t, &self.id(item)),
        }
    }

    fn journal(&self, t: &mut Transaction, item: &Item) -> Result<()> {
        let event = self.source_id(item);
        let dest = self.destination(item);
        if self.get::<Item>(t, "intent", &dest)?.is_some() {
            return Ok(());
        }
        if self.get::<Item>(t, "source", &event)?.is_none() {
            self.put(t, "source", &event, item)?;
        }
        self.put(t, "intent", &dest, item)?;
        self.put(
            t,
            "high",
            &dest,
            &HighWater {
                item: item.clone(),
                ingested: false,
            },
        )
    }

    pub fn source(&self, a: &mut Access, fault: Fault) -> Result<()> {
        self.transition(a, Event, fault, None, |t, e, a, _| {
            if !e.source {
                return Err(Error::Unavailable);
            }
            self.check_source(t, &a.item)?;
            self.journal(t, &a.item)
        })
    }
    pub fn sweep(&self, a: &mut Access, fault: Fault) -> Result<Uuid> {
        // The after-commit sender reopens the journal on a fresh connection.
        // It never posts while the source change transaction is open.
        {
            let e = self.epoch.read().map_err(|_| Error::Denied)?;
            self.allowed(&e, &a.item)?;
            if !e.source {
                return Err(Error::Unavailable);
            }
            a.verify(Event, e.issuer, || Ok(()))?;
            let mut c = self.db()?;
            let mut t = c.transaction()?;
            let i = &a.item;
            let persisted = self
                .get::<Item>(&mut t, "intent", &self.destination(i))?
                .ok_or(Error::Missing)?;
            if persisted != *i {
                return Err(Error::Conflict);
            }
        }
        self.ingest(a, fault)
    }
    fn dispute_source<T>(&self, t: &mut Transaction, i: &Item) -> Result<T> {
        self.put(t, "source_hold", &self.source_id(i), &true)?;
        Err(Error::Conflict)
    }
    fn conflict<T>(&self, t: &mut Transaction, key: &Key) -> Result<T> {
        self.put(t, "binding_hold", key, &true)?;
        if let Some(mut j) = self.get::<Job>(t, "outbox", key)? {
            j.conflict = true;
            if j.state != State::Acknowledged {
                j.state = State::Held;
                j.lease = None
            }
            self.put(t, "outbox", key, &j)?;
        }
        Err(Error::Conflict)
    }
    pub fn ingest(&self, a: &mut Access, fault: Fault) -> Result<Uuid> {
        self.ingest_all(std::slice::from_mut(a), fault)?
            .pop()
            .ok_or(Error::Missing)
    }

    /// A new sender needs only the run's ledger and a trusted way to resolve
    /// fresh policy and authenticated actors. The journal supplies all IDs.
    pub fn recover<'a>(&self, mut grant: impl FnMut(Item) -> Access<'a>) -> Result<Vec<Uuid>> {
        let rows = {
            let e = self.epoch.read().map_err(|_| Error::Denied)?;
            if !e.source || !e.witness {
                return Err(Error::Unavailable);
            }
            let mut c = self.db()?;
            let mut t = c.transaction()?;
            Self::rows(
                &mut t,
                "SELECT kind,slot,body FROM peers WHERE kind='intent' ORDER BY slot",
            )?
        };
        let mut groups: BTreeMap<Key, Vec<_>> = BTreeMap::new();
        for (_, key, raw) in rows {
            let i: Item = self.open("intent", &key, raw)?;
            let access = grant(i.clone());
            if i != access.item || self.destination(&i) != key {
                return Err(Error::Denied);
            }
            groups.entry(self.source_id(&i)).or_default().push(access);
        }
        let mut ids = Vec::new();
        let mut failed = None;
        for group in groups.values_mut() {
            match self.ingest_all(group, Fault::Normal) {
                Ok(deliveries) => ids.extend(deliveries),
                Err(error) => failed = Some(error),
            }
        }
        failed.map_or(Ok(ids), Err)
    }

    pub(super) fn check_destination(&self, t: &mut Transaction, i: &Item) -> Result<()> {
        let id = self.id(i);
        if self.blocked(t, i)? {
            return Err(Error::Held);
        }
        if let Some(prior) = self.get::<Item>(t, "ingestion", &self.source_id(i))? {
            if !Self::same_source(&prior, i) {
                return self.dispute_source(t, i);
            }
        }
        for (kind, key) in self.aliases(i) {
            if let Some(found) = self.get::<Key>(t, kind, &key)? {
                if found != id {
                    return self.conflict(t, &found);
                }
            }
        }
        if let Some(prior) = self.get::<Item>(t, "delivery", &id)? {
            if prior != *i {
                return self.conflict(t, &id);
            }
            if self.exact(t, i)?.conflict {
                return Err(Error::Held);
            }
        }
        Ok(())
    }
    fn aliases(&self, i: &Item) -> [(&'static str, Key); 3] {
        [
            ("destination", self.destination(i)),
            ("message", self.message(i)),
            ("position", self.position(i, i.sequence)),
        ]
    }
    pub(super) fn insert_destination(&self, t: &mut Transaction, i: &Item) -> Result<()> {
        let id = self.id(i);
        if self.get::<Item>(t, "delivery", &id)?.is_some() {
            return Ok(());
        }
        // Advance the witness in the same transaction as intake. An interrupted
        // sweep must leave either the unsent proof or the complete delivery.
        let dest = self.destination(i);
        let mut high: HighWater = self.get(t, "high", &dest)?.ok_or(Error::Conflict)?;
        if high.item != *i || high.ingested {
            return Err(Error::Conflict);
        }
        high.ingested = true;
        self.put(t, "high", &dest, &high)?;
        let source = self.source_id(i);
        if self.get::<Item>(t, "ingestion", &source)?.is_none() {
            self.put(t, "ingestion", &source, i)?
        }
        for (kind, slot) in self.aliases(i) {
            self.put(t, kind, &slot, &id)?
        }
        self.put(t, "delivery", &id, i)?;
        self.put(
            t,
            "digest",
            &id,
            &i.proof(Disposition::Accepted)?.event_sha256,
        )?;
        self.put(t, "outbox", &id, &Job::new())
    }

    /// Validate the entire authorized fan-out before inserting a member.
    /// A conflict commits only its hold. Never return a partial set of IDs.
    pub fn ingest_all(&self, entries: &mut [Access], fault: Fault) -> Result<Vec<Uuid>> {
        let e = self.epoch.read().map_err(|_| Error::Denied)?;
        let first = entries.first().ok_or(Error::Invalid)?.item.clone();
        if !e.source {
            return Err(Error::Unavailable);
        }
        let mut seen = std::collections::BTreeSet::new();
        for access in entries.iter_mut() {
            self.allowed(&e, &access.item)?;
            access.item.validate()?;
            access.verify(Event, e.issuer, || Ok(()))?;
            let i = &access.item;
            if !Self::same_source(&first, i)
                || !seen.insert(self.id(i))
                || self
                    .aliases(i)
                    .into_iter()
                    .any(|(_, slot)| !seen.insert(slot))
            {
                return Err(Error::Conflict);
            }
        }
        let mut c = self.db()?;
        let mut t = c.transaction()?;
        self.locks(&mut t, entries.iter().map(|a| &a.item))?;
        let check = entries.iter().try_for_each(|a| {
            self.check_destination(&mut t, &a.item)?;
            self.check_source(&mut t, &a.item)
        });
        match check {
            Ok(()) => {
                for access in entries.iter() {
                    // Direct publisher intake records its source evidence in this
                    // transaction. Recovery never invents a missing peer entry.
                    self.journal(&mut t, &access.item)?;
                    self.insert_destination(&mut t, &access.item)?
                }
            }
            Err(Error::Conflict) => {}
            Err(other) => return Err(other),
        }
        if fault == Fault::BeforeCommit {
            return Err(Error::Interrupted);
        }
        let requests: Vec<_> = entries
            .iter()
            .map(|a| (&a.gate, a.publisher, a.request(Event)))
            .collect();
        // A managed pilot has exactly one binding and cannot authorize fan-out.
        if entries.len() > 1 && entries.iter().any(|a| a.fence.is_some()) {
            return Err(Error::Denied);
        }
        let _guard = entries[0].guard()?;
        ra::Authority::commit_group(&requests, || t.commit()).map_err(|_| Error::Denied)??;
        check?;
        if fault == Fault::AfterCommit {
            return Err(Error::Interrupted);
        }
        Ok(entries.iter().map(|a| a.item.event.delivery_id).collect())
    }

    // None is contradictory or missing ancestry. Some(false) is legitimate
    // pending work and must be re-evaluated after its predecessor commits.
    pub(super) fn lineage(&self, t: &mut Transaction, i: &Item) -> Result<Option<bool>> {
        if i.sequence == 1 {
            return Ok(matches!(i.event.change, Notice::Final { .. }).then_some(true));
        }
        let Some(k) = self.get::<Key>(t, "position", &self.position(i, i.sequence - 1))? else {
            return Ok(None);
        };
        let prior = self.get::<Item>(t, "delivery", &k)?.ok_or(Error::Missing)?;
        let j = self.exact(t, &prior)?;
        if j.conflict || !i.follows(&prior)? {
            return Ok(None);
        }
        Ok(Some(j.state == State::Acknowledged))
    }
    pub fn claim(&self, a: &mut Access) -> Result<Lease> {
        self.claim_with_retry(a, false)
    }
    /// A management retry needs the operator grant even on its first claim.
    /// The transition checks it again under the authority lock at commit.
    pub fn claim_for_retry(&self, a: &mut Access) -> Result<Lease> {
        self.claim_with_retry(a, true)
    }
    fn claim_with_retry(&self, a: &mut Access, requested: bool) -> Result<Lease> {
        self.transition(a, Dispatch, Fault::Normal, None, |t, e, a, secondary| {
            let mut j = self.exact(t, &a.item)?;
            if j.conflict
                || !matches!(j.state, State::Queued | State::Retrying)
                || e.now() < j.ready
            {
                return Err(Error::Held);
            }
            if j.attempts > 0 || requested {
                a.verify(Retry, e.issuer, || Ok(()))?;
                *secondary = Some(Retry);
            }
            let i = &a.item;
            let ancestor = self.lineage(t, i)?;
            if ancestor == Some(false) {
                return Err(Error::Held);
            }
            if j.attempts >= ATTEMPTS || ancestor.is_none() {
                j.state = State::Held;
                self.put(t, "outbox", &self.id(i), &j)?;
                return Err(Error::Held);
            }
            j.attempts += 1;
            let lease = Lease {
                delivery: i.event.delivery_id,
                scope: self.id(i),
                generation: e.generation,
                token: j.attempts as u64,
                until: e
                    .now()
                    .checked_add(LEASE_SECONDS * 1000)
                    .ok_or(Error::Invalid)?,
            };
            j.state = State::Leased;
            j.lease = Some(lease.clone());
            self.put(t, "outbox", &self.id(i), &j)?;
            Ok(lease)
        })
    }

    pub(super) fn evidence(&self, t: &mut Transaction, i: &Item) -> Result<Option<Proof>> {
        let id = self.id(i);
        let receipt = self.get::<Proof>(t, "inbox", &id)?;
        let effect = self.get::<String>(t, "effect", &id)?;
        let high = self.get::<Proof>(t, "receipt_witness", &id)?;
        match receipt {
            Some(p)
                if p == i.proof(p.status)?
                    && high.as_ref() == Some(&p)
                    && effect.as_ref() == Some(&p.action) =>
            {
                Ok(Some(p))
            }
            None if high.is_none() && effect.is_none() => Ok(None),
            _ => Err(Error::Conflict),
        }
    }
    pub fn receive(
        &self,
        a: &mut Access,
        l: &Lease,
        d: Disposition,
        fault: Fault,
    ) -> Result<Proof> {
        self.transition(a, Dispatch, fault, Some(l.until), |t, e, a, secondary| {
            if !e.receiver {
                return Err(Error::Unavailable);
            }
            a.verify(Receipt, e.issuer, || Ok(()))?;
            *secondary = Some(Receipt);
            let i = &a.item;
            let j = self.exact(t, i)?;
            if self.lineage(t, i)? != Some(true) {
                return Err(Error::Held);
            }
            if !j.active(l, e.now(), e.generation) {
                return Err(Error::Denied);
            }
            let proof = i.proof(d)?;
            let id = self.id(i);
            if let Some(old) = self.evidence(t, i)? {
                return if old == proof {
                    Ok(old)
                } else {
                    Err(Error::Conflict)
                };
            }
            self.put(t, "inbox", &id, &proof)?;
            self.put(t, "effect", &id, &proof.action)?;
            self.put(t, "receipt_witness", &id, &proof)?;
            a.verify(Receipt, e.issuer, || Ok(()))?;
            if !j.active(l, e.now(), e.generation) {
                return Err(Error::Denied);
            }
            Ok(proof)
        })
    }
    /// Reconcile a verified receiver proof after a lost reply. Unlike a worker
    /// completion, this cannot create a send, renew a lease, or accept a stale generation.
    pub fn confirm_lookup(&self, a: &mut Access, l: &Lease, p: &Proof) -> Result<()> {
        self.transition(a, Retry, Fault::Normal, None, |t, e, a, secondary| {
            if !e.receiver || a.fence.is_none() {
                return Err(Error::Denied);
            }
            a.verify(Receipt, e.issuer, || Ok(()))?;
            *secondary = Some(Receipt);
            let i = &a.item;
            let mut j = self.exact(t, i)?;
            if j.conflict
                || j.state != State::Leased
                || j.lease.as_ref() != Some(l)
                || l.generation != e.generation
                || e.now() < l.until
                || i.proof(p.status)? != *p
                || self.lineage(t, i)? != Some(true)
            {
                return Err(Error::Denied);
            }
            let id = self.id(i);
            match self.evidence(t, i)? {
                Some(old) if old != *p => return Err(Error::Conflict),
                None => {
                    self.put(t, "inbox", &id, p)?;
                    self.put(t, "effect", &id, &p.action)?;
                    self.put(t, "receipt_witness", &id, p)?;
                }
                Some(_) => {}
            }
            j.settle(p.clone())?;
            self.put(t, "outbox", &id, &j)
        })
    }

    pub fn record(&self, a: &mut Access, l: &Lease, p: &Proof) -> Result<()> {
        self.transition(a, Receipt, Fault::Normal, Some(l.until), |t, e, a, _| {
            if !e.receiver {
                return Err(Error::Unavailable);
            }
            let i = &a.item;
            let mut j = self.exact(t, i)?;
            if self.lineage(t, i)? != Some(true) {
                return Err(Error::Held);
            }
            if l.generation != e.generation || l.delivery != i.event.delivery_id {
                return Err(Error::Denied);
            }
            if j.answer.as_ref() == Some(p) && !j.conflict {
                return Ok(());
            }
            if !j.active(l, e.now(), e.generation) {
                return Err(Error::Denied);
            }
            if self.evidence(t, i)?.as_ref() != Some(p) {
                j.state = State::Held;
                self.put(t, "outbox", &self.id(i), &j)?;
                return Err(Error::Conflict);
            }
            j.settle(p.clone())?;
            self.put(t, "outbox", &self.id(i), &j)?;
            if e.now() >= l.until {
                return Err(Error::Denied);
            }
            Ok(())
        })
    }
    pub fn reconcile(&self, a: &mut Access) -> Result<State> {
        self.transition(a, Receipt, Fault::Normal, None, |t, e, a, _| {
            if !e.receiver {
                return Err(Error::Unavailable);
            }
            let i = &a.item;
            let mut j = self.exact(t, i)?;
            if j.conflict || self.lineage(t, i)? != Some(true) {
                return Err(Error::Held);
            }
            if let Some(p) = self.evidence(t, i)? {
                j.settle(p)?;
            } else {
                if j.state != State::Leased || j.answer.is_some() {
                    return Err(Error::Held);
                }
                let lease = j.lease.take().ok_or(Error::Held)?;
                if lease.generation == e.generation && e.now() < lease.until {
                    return Err(Error::Held);
                }
                if j.attempts >= ATTEMPTS {
                    j.state = State::Held
                } else {
                    j.state = State::Retrying;
                    j.ready = e
                        .now()
                        .checked_add(1000u64 << j.attempts)
                        .ok_or(Error::Invalid)?;
                }
            }
            self.put(t, "outbox", &self.id(i), &j)?;
            Ok(j.state)
        })
    }
}
