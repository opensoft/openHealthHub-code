use super::storage::{Epoch, Key};
use super::*;
use postgres::Transaction;
use ra::Operation::{self, Dispatch, Event, Receipt, Retry};
const LEASE_SECONDS: u64 = 30;
const ATTEMPTS: u8 = 3;

impl Access<'_> {
    pub(super) fn verify<T>(
        &mut self,
        op: Operation,
        issuer: [u8; 32],
        f: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let peer = match op {
            Event => self.publisher,
            Receipt | Operation::Read => self.recipient,
            Dispatch => self.worker,
            Retry => self.operator,
            _ => return Err(Error::Denied),
        };
        if peer.issuer() != issuer {
            return Err(Error::Denied);
        }
        let request = ra::Request {
            operation: op,
            binding: self.item.event.route.clone(),
            work: self.item.event.work(),
        };
        let attempt = self.gate.begin(peer, request).map_err(|_| Error::Denied)?;
        self.gate
            .finish(attempt, |_| f())
            .map_err(|_| Error::Denied)?
    }
}

impl Ledger {
    pub(super) fn allowed(&self, e: &Epoch, i: &Item) -> Result<()> {
        let scope = self.scope(i);
        if !e.witness || e.revoked.contains(&scope) || (e.paused && !e.approvals.contains(&scope)) {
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
        action: impl FnOnce(&mut Transaction, &Epoch, &mut Access) -> Result<T>,
    ) -> Result<T> {
        let e = self.epoch.read().map_err(|_| Error::Denied)?;
        self.allowed(&e, &a.item)?;
        a.item.validate()?;
        a.verify(op, e.issuer, || Ok(()))?;
        let mut c = self.db()?;
        let mut t = c.transaction()?;
        self.locks(&mut t, &a.item)?;
        let result = action(&mut t, &e, a);
        if !matches!(result, Ok(_) | Err(Error::Conflict | Error::Held)) {
            return result;
        }
        if fault == Fault::BeforeCommit {
            return Err(Error::Interrupted);
        }
        a.verify(op, e.issuer, || {
            t.commit()?;
            Ok(())
        })?;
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
    pub fn source(&self, a: &mut Access, fault: Fault) -> Result<()> {
        self.transition(a, Event, fault, |t, e, a| {
            if !e.source {
                return Err(Error::Unavailable);
            }
            let item = &a.item;
            let event = self.source_id(item);
            let dest = self.destination(item);
            if let Some(existing) = self.get::<Item>(t, "source", &event)? {
                if !Self::same_source(&existing, item) {
                    return self.conflict(t, &self.id(&existing));
                }
            }
            if let Some(original) = self.get::<Item>(t, "intent", &dest)? {
                if original != *item {
                    return self.conflict(t, &self.id(&original));
                }
                return Ok(());
            }
            if self.get::<Item>(t, "source", &event)?.is_none() {
                self.put(t, "source", &event, item)?
            }
            self.put(t, "intent", &dest, item)?;
            self.put(t, "high", &dest, item)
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
    fn conflict<T>(&self, t: &mut Transaction, key: &Key) -> Result<T> {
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
        self.transition(a, Event, fault, |t, _, a| {
            let i = &a.item;
            let ev = &i.event;
            let id = self.id(i);
            let source = self.source_id(i);
            let previous = self.get::<Item>(t, "ingestion", &source)?;
            if let Some(prior) = &previous {
                if !Self::same_source(prior, i) {
                    return self.conflict(t, &self.id(prior));
                }
            }
            let aliases = [
                ("destination", self.destination(i)),
                ("message", self.message(i)),
                ("position", self.position(i, i.sequence)),
            ];
            for (kind, key) in &aliases {
                if let Some(found) = self.get::<Key>(t, kind, key)? {
                    if found != id {
                        return self.conflict(t, &found);
                    }
                }
            }
            if let Some(prior) = self.get::<Item>(t, "delivery", &id)? {
                if prior != *i {
                    return self.conflict(t, &id);
                }
                let j = self.exact(t, i)?;
                if j.conflict {
                    return Err(Error::Held);
                }
                return Ok(ev.delivery_id);
            }
            if previous.is_none() {
                self.put(t, "ingestion", &source, i)?
            }
            for (kind, slot) in aliases {
                self.put(t, kind, &slot, &id)?
            }
            self.put(t, "delivery", &id, i)?;
            self.put(t, "outbox", &id, &Job::new())?;
            Ok(ev.delivery_id)
        })
    }
    pub(super) fn ordered(&self, t: &mut Transaction, i: &Item) -> Result<bool> {
        if i.sequence == 1 {
            return Ok(matches!(i.event.change, Notice::Final { .. }));
        }
        let Some(k) = self.get::<Key>(t, "position", &self.position(i, i.sequence - 1))? else {
            return Ok(false);
        };
        let prior = self.get::<Item>(t, "delivery", &k)?.ok_or(Error::Missing)?;
        let j = self.exact(t, &prior)?;
        Ok(j.state == State::Acknowledged && !j.conflict && i.follows(&prior)?)
    }
    pub fn claim(&self, a: &mut Access) -> Result<Lease> {
        self.transition(a, Dispatch, Fault::Normal, |t, e, a| {
            let mut j = self.exact(t, &a.item)?;
            if j.conflict
                || !matches!(j.state, State::Queued | State::Retrying)
                || e.now() < j.ready
            {
                return Err(Error::Held);
            }
            if j.attempts > 0 {
                a.verify(Retry, e.issuer, || Ok(()))?
            }
            let i = &a.item;
            if j.attempts >= ATTEMPTS || !self.ordered(t, i)? {
                j.state = State::Held;
                self.put(t, "outbox", &self.id(i), &j)?;
                return Err(Error::Held);
            }
            j.attempts += 1;
            let lease = Lease {
                delivery: i.event.delivery_id,
                generation: e.generation,
                token: j.attempts as u64,
                until: e.now().checked_add(LEASE_SECONDS).ok_or(Error::Invalid)?,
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
        self.transition(a, Dispatch, fault, |t, e, a| {
            if !e.receiver {
                return Err(Error::Unavailable);
            }
            a.verify(Receipt, e.issuer, || Ok(()))?;
            let i = &a.item;
            let j = self.exact(t, i)?;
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
    pub fn record(&self, a: &mut Access, l: &Lease, p: &Proof) -> Result<()> {
        self.transition(a, Receipt, Fault::Normal, |t, e, a| {
            if !e.receiver {
                return Err(Error::Unavailable);
            }
            let i = &a.item;
            let mut j = self.exact(t, i)?;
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
        self.transition(a, Receipt, Fault::Normal, |t, e, a| {
            if !e.receiver {
                return Err(Error::Unavailable);
            }
            let i = &a.item;
            let mut j = self.exact(t, i)?;
            if j.conflict {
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
                        .checked_add(1u64 << j.attempts)
                        .ok_or(Error::Invalid)?;
                }
            }
            self.put(t, "outbox", &self.id(i), &j)?;
            Ok(j.state)
        })
    }
}

impl Ledger {
    pub fn ingest_all(&self, entries: &mut [Access], fault: Fault) -> Result<Vec<Uuid>> {
        entries.iter_mut().map(|a| self.ingest(a, fault)).collect()
    }
    pub fn recover<'a>(&self, _lookup: impl FnMut(Item) -> Access<'a>) -> Result<Vec<Uuid>> {
        Err(Error::Missing)
    }
}
