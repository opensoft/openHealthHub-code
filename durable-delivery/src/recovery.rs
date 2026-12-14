//! Logical backup of the hub only. The witness and peer journals stay outside it.
//! Losing the independent controller retires the run along with the keys.
use super::storage::{HighWater, Key, Row};
use super::*;
use ra::Operation;
use std::collections::BTreeSet;

impl Ledger {
    /// Single-use markers only. No read of clinical data is implemented here.
    pub fn consume(&self, a: &mut Access, request: Uuid) -> Result<()> {
        let mut e = self.write()?;
        self.allowed(&e, &a.item)?;
        if request.is_nil() {
            return Err(Error::Invalid);
        }
        let mut c = self.db()?;
        let mut t = c.transaction()?;
        let i = &a.item;
        let j = self.exact(&mut t, i)?;
        if j.conflict
            || j.state != State::Acknowledged
            || matches!(i.event.change, Notice::Withdrawal { .. })
        {
            return Err(Error::Denied);
        }
        // A later dispute can invalidate an acknowledged predecessor. Traverse
        // the persisted chain under the same write guard as one-use consumption.
        let mut child = i.clone();
        while child.sequence > 1 {
            let pos = self.position(&child, child.sequence - 1);
            let slot = self
                .get::<Key>(&mut t, "position", &pos)?
                .ok_or(Error::Denied)?;
            let parent = self
                .get::<Item>(&mut t, "delivery", &slot)?
                .ok_or(Error::Denied)?;
            let state = self.exact(&mut t, &parent)?;
            if state.conflict || state.state != State::Acknowledged || !child.follows(&parent)? {
                return Err(Error::Denied);
            }
            child = parent;
        }
        let key = self.tag("read", &[i.event.route.tenant_id, request]);
        if e.spent.contains(&key) || self.get::<bool>(&mut t, "consumed", &key)?.is_some() {
            return Err(Error::Denied);
        }
        self.put(&mut t, "consumed", &key, &true)?;
        let _guard = a.guard()?;
        a.verify(Operation::Read, e.issuer, || {
            t.commit()?;
            Ok(())
        })?;
        e.spent.insert(key);
        Ok(())
    }

    pub fn revoke(&self, i: &Item) -> Result<()> {
        let mut e = self.write()?;
        let key = self.scope(i);
        e.revoked.insert(key.clone());
        e.approvals.clear();
        let mut c = self.db()?;
        let mut t = c.transaction()?;
        self.put(&mut t, "revoked", &key, &true)?;
        t.commit()?;
        Ok(())
    }

    pub fn backup(&self) -> Result<Snapshot> {
        let _exclusive = self.write()?;
        let mut c = self.db()?;
        let mut t = c.transaction()?;
        let rows = Self::rows(&mut t, "SELECT kind,slot,body FROM hub ORDER BY kind,slot")?;
        Ok(Snapshot(self.seal("backup", &[], &rows)?))
    }

    pub fn restore(&self, b: &Snapshot, editor: &Peer, approver: &Peer) -> Result<()> {
        let mut e = self.write()?;
        e.paused = true;
        e.matched = false;
        e.approvals.clear();
        // This trail belongs to the independent run, never to the restorable rows.
        if e.recovery_log.len() >= 64 {
            // An unrecordable restore permanently invalidates the last issuer.
            let issuer = e.issuer;
            e.retired.insert(issuer);
            return Err(Error::Unavailable);
        }
        let result = self.restore_locked(&mut e, b, editor, approver);
        let decision = serde_json::json!({
            "time": e.now() / 1000, "run": "local", "role": "recovery",
            "revision": e.generation, "operation": "restore",
            "outcome": if result.is_ok() { "allowed" } else { "denied" }, "counts": 1
        });
        e.recovery_log.push(decision);
        result
    }

    /// Harness-only recovery outcomes. No access to encrypted rows or request inputs.
    pub fn recovery_audit(&self) -> Result<Vec<serde_json::Value>> {
        Ok(self.write()?.recovery_log.clone())
    }

    fn restore_locked(
        &self,
        e: &mut storage::Epoch,
        b: &Snapshot,
        editor: &Peer,
        approver: &Peer,
    ) -> Result<()> {
        let old = e.issuer;
        e.retired.insert(old);
        e.generation = e.generation.checked_add(1).ok_or(Error::Invalid)?;
        if !Self::distinct(editor, approver) || e.retired.contains(&editor.issuer()) {
            return Err(Error::Denied);
        }
        let rows: Vec<Row> = self.open("backup", &[], b.0.clone())?;
        let mut c = self.db()?;
        let mut t = c.transaction()?;
        t.execute("DELETE FROM hub", &[])?;
        for (kind, slot, body) in rows {
            if Self::table(&kind) != "hub" {
                return Err(Error::Invalid);
            }
            t.execute(
                "INSERT INTO hub(kind,slot,body) VALUES ($1,$2,$3)",
                &[&kind, &slot, &body],
            )?;
        }
        t.commit()?;
        e.issuer = editor.issuer();
        e.approver = approver.fingerprint();
        Ok(())
    }

    fn markers(&self, t: &mut postgres::Transaction, kind: &str) -> Result<BTreeSet<Key>> {
        let mut result = BTreeSet::new();
        for r in t.query("SELECT slot,body FROM witness WHERE kind=$1", &[&kind])? {
            let slot: Key = r.get(0);
            if !self.open::<bool>(kind, &slot, r.get(1))? {
                return Err(Error::Conflict);
            }
            result.insert(slot);
        }
        Ok(result)
    }

    /// Reconstruct a fresh hub view in a single transaction. Never trust
    /// absence in the backup or allow partial comparison to enable traffic.
    pub fn compare(&self) -> Result<()> {
        let mut e = self.write()?;
        if !e.paused {
            return Err(Error::Denied);
        }
        e.matched = false;
        e.approvals.clear();
        if !e.source || !e.receiver || !e.witness || e.retired.contains(&e.issuer) {
            return Err(Error::Unavailable);
        }
        let mut c = self.db()?;
        let mut t = c.transaction()?;
        if self.markers(&mut t, "consumed")? != e.spent
            || self.markers(&mut t, "revoked")? != e.revoked
        {
            return Err(Error::Conflict);
        }
        // A previous queue state may be behind, but immutable content must match.
        if !t
            .query(
                "SELECT 1 FROM hub h LEFT JOIN witness w USING(kind,slot)
          WHERE w.slot IS NULL OR (h.kind <> 'outbox' AND w.body<>h.body) LIMIT 1",
                &[],
            )?
            .is_empty()
        {
            return Err(Error::Conflict);
        }
        let history = Self::rows(
            &mut t,
            "SELECT kind,slot,body FROM witness WHERE kind='high'",
        )?;
        let mut deliveries = BTreeSet::new();
        let mut unsent = Vec::new();
        for (_, slot, body) in history {
            let HighWater { item: i, ingested } = self.open("high", &slot, body)?;
            let k = self.id(&i);
            if self.destination(&i) != slot
                || !deliveries.insert(k)
                || self.get::<Item>(&mut t, "intent", &slot)?.as_ref() != Some(&i)
                || !self
                    .get::<Item>(&mut t, "source", &self.source_id(&i))?
                    .is_some_and(|s| Self::same_source(&s, &i))
            {
                return Err(Error::Conflict);
            }
            if !ingested {
                unsent.push(i);
            }
        }
        let intents = t.query_one("SELECT count(*) FROM peers WHERE kind='intent'", &[])?;
        if intents.get::<_, i64>(0) != deliveries.len() as i64 {
            return Err(Error::Conflict);
        }
        // Every intake already witnessed must still have its complete record.
        let ingested = (deliveries.len() - unsent.len()) as i64;
        for kind in [
            "delivery",
            "outbox",
            "digest",
            "position",
            "message",
            "destination",
        ] {
            let count = t.query_one("SELECT count(*) FROM witness WHERE kind=$1", &[&kind])?;
            if count.get::<_, i64>(0) != ingested {
                return Err(Error::Conflict);
            }
        }
        if !t.query("SELECT 1 FROM witness r LEFT JOIN witness d ON d.kind='delivery' AND d.slot=r.slot WHERE r.kind='receipt_witness' AND d.slot IS NULL LIMIT 1",&[])?.is_empty(){return Err(Error::Conflict)}
        if !t
            .query(
                "SELECT 1 FROM peers p LEFT JOIN witness w ON w.kind='delivery' AND w.slot=p.slot
                     WHERE p.kind IN ('effect','inbox') AND w.slot IS NULL LIMIT 1",
                &[],
            )?
            .is_empty()
        {
            return Err(Error::Conflict);
        }
        t.execute("DELETE FROM hub", &[])?;
        t.execute("INSERT INTO hub SELECT * FROM witness WHERE kind NOT IN ('high','revoked','consumed','receipt_witness')",&[])?;
        // Rebuild only authenticated pre-intake work under the exclusive pause.
        // This grants no dispatch authority. A later conflict rolls it all back.
        for i in unsent {
            if self
                .get::<Item>(&mut t, "delivery", &self.id(&i))?
                .is_some()
            {
                return Err(Error::Conflict);
            }
            self.check_destination(&mut t, &i)?;
            self.insert_destination(&mut t, &i)?;
        }
        let mut ordered = Vec::new();
        for k in deliveries {
            let i = self
                .get::<Item>(&mut t, "delivery", &k)?
                .ok_or(Error::Conflict)?;
            if self.id(&i) != k
                || self
                    .get::<Item>(&mut t, "intent", &self.destination(&i))?
                    .as_ref()
                    != Some(&i)
                || self
                    .get::<Key>(&mut t, "position", &self.position(&i, i.sequence))?
                    .as_ref()
                    != Some(&k)
                || self
                    .get::<Key>(&mut t, "message", &self.message(&i))?
                    .as_ref()
                    != Some(&k)
                || self
                    .get::<Key>(&mut t, "destination", &self.destination(&i))?
                    .as_ref()
                    != Some(&k)
                || !self
                    .get::<Item>(&mut t, "ingestion", &self.source_id(&i))?
                    .is_some_and(|v| Self::same_source(&v, &i))
            {
                return Err(Error::Conflict);
            }
            ordered.push(i);
        }
        ordered.sort_by_key(|i| i.sequence);
        for i in ordered {
            let mut j = self.exact(&mut t, &i)?;
            let ready = self.lineage(&mut t, &i)?.ok_or(Error::Conflict)?;
            if j.conflict || (!ready && j.attempts > 0) {
                return Err(Error::Conflict);
            }
            match self.evidence(&mut t, &i)? {
                Some(p) if ready => j.settle(p)?,
                Some(_) => return Err(Error::Conflict),
                None if j.answer.is_some() => return Err(Error::Conflict),
                None => {} // A lease still needs a scoped, authenticated absence check.
            }
            self.put(&mut t, "outbox", &self.id(&i), &j)?;
        }
        t.commit()?;
        e.matched = true;
        Ok(())
    }

    pub fn resume(&self, a: &mut Access, approver: &Peer) -> Result<()> {
        let mut e = self.write()?;
        let scope = self.scope(&a.item);
        if !e.paused
            || !e.matched
            || !e.witness
            || !e.receiver
            || !e.source
            || e.retired.contains(&e.issuer)
            || e.revoked.contains(&scope)
            || !approver.current()
            || e.issuer != approver.issuer()
            || e.approver != approver.fingerprint()
            || e.approvals.contains(&self.approval(&a.item, e.generation)?)
        {
            return Err(Error::Denied);
        }
        a.verify(Operation::Event, e.issuer, || Ok(()))?;
        let mut c = self.db()?;
        let mut t = c.transaction()?;
        self.exact(&mut t, &a.item)?;
        let approval = self.approval(&a.item, e.generation)?;
        // The row lock can wait. Publish only under the same trust-domain
        // lock as rotation, without re-entering it from the callback.
        a.gate
            .commit_approved_event(a.publisher, a.request(Operation::Event), approver, || {
                e.approvals.insert(approval);
            })
            .map_err(|_| Error::Denied)
    }

    /// Synthetic fault injection leaves the peer intact and removes one
    /// independent high-water record so recovery must fail closed.
    pub fn break_history(&self) -> Result<()> {
        let mut e = self.write()?;
        e.matched = false;
        e.approvals.clear();
        self.db()?
            .execute("DELETE FROM witness WHERE kind='high'", &[])?;
        Ok(())
    }
}

impl Ledger {
    /// Synthetic recovery exercise. Change only the outside witness.
    pub fn dispute(&self, item: &Item, orphan: bool) -> Result<()> {
        let mut e = self.write()?;
        e.matched = false;
        e.approvals.clear();
        let mut c = self.db()?;
        let mut t = c.transaction()?;
        if orphan {
            let p = item.proof(Disposition::Accepted)?;
            self.put(
                &mut t,
                "receipt_witness",
                &self.tag("orphan", &[p.delivery_id]),
                &p,
            )?;
        } else {
            let slot = self.destination(item);
            let mut high: HighWater = self.get(&mut t, "high", &slot)?.ok_or(Error::Missing)?;
            high.item.event.message_id = item.event.encounter_ref;
            self.put(&mut t, "high", &slot, &high)?;
        }
        t.commit()?;
        Ok(())
    }
}
