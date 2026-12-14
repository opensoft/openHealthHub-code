//! All values are encrypted before they reach the disposable database. The run
//! controller and both keys live outside the restorable hub.
use super::*;
use postgres::{Client, NoTls, Transaction};
use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::de::DeserializeOwned;
use std::{
    collections::BTreeSet,
    sync::{RwLock, RwLockWriteGuard},
    time::Instant,
};

pub(super) type Key = Vec<u8>;
pub(super) type Row = (String, Key, Vec<u8>);
/// Independent, authenticated source progress. A missing hub row alone
/// can never establish that an intent was not sent.
#[derive(Serialize, Deserialize)]
pub(super) struct HighWater {
    pub item: Item,
    pub ingested: bool,
}

pub(super) struct Epoch {
    pub recovery_log: Vec<serde_json::Value>,
    pub issuer: [u8; 32],
    pub approver: [u8; 32],
    pub generation: u64,
    pub paused: bool,
    pub matched: bool,
    pub retired: BTreeSet<[u8; 32]>,
    pub approvals: BTreeSet<Key>,
    pub revoked: BTreeSet<Key>,
    pub spent: BTreeSet<Key>,
    pub source: bool,
    pub receiver: bool,
    pub witness: bool,
    clock: u64,
    origin: Instant,
}
impl Epoch {
    pub fn now(&self) -> u64 {
        self.clock
            .saturating_add(u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX))
    }
}

pub struct Ledger {
    schema: String,
    cipher: aead::LessSafeKey,
    index: hmac::Key,
    pub(super) epoch: RwLock<Epoch>,
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    Ok(bytes)
}

impl Ledger {
    /// Harness bootstrap. This API has no caller-selected database or key input.
    pub fn create(editor: &Peer, approver: &Peer) -> Result<Self> {
        if !Self::distinct(editor, approver) {
            return Err(Error::Denied);
        }
        let cipher = aead::UnboundKey::new(&aead::AES_256_GCM, &random::<32>()?)
            .map_err(|_| Error::Unavailable)?;
        let run = Self {
            schema: format!("pilot_{:032x}", u128::from_be_bytes(random()?)),
            cipher: aead::LessSafeKey::new(cipher),
            index: hmac::Key::new(hmac::HMAC_SHA256, &random::<32>()?),
            epoch: RwLock::new(Epoch {
                recovery_log: Vec::new(),
                issuer: editor.issuer(),
                approver: approver.fingerprint(),
                generation: 1,
                paused: false,
                matched: false,
                retired: BTreeSet::new(),
                approvals: BTreeSet::new(),
                revoked: BTreeSet::new(),
                spent: BTreeSet::new(),
                source: true,
                receiver: true,
                witness: true,
                clock: 0,
                origin: Instant::now(),
            }),
        };
        let mut db = run.db()?;
        db.batch_execute(&format!(
            "CREATE SCHEMA {};
        CREATE TABLE hub (kind text, slot bytea, body bytea NOT NULL, PRIMARY KEY(kind,slot));
        CREATE TABLE witness (LIKE hub INCLUDING ALL);
        CREATE TABLE peers (LIKE hub INCLUDING ALL);",
            run.schema
        ))?;
        Ok(run)
    }
    pub(super) fn distinct(e: &Peer, p: &Peer) -> bool {
        e.current() && p.current() && e.issuer() == p.issuer() && e.fingerprint() != p.fingerprint()
    }
    pub(super) fn db(&self) -> Result<Client> {
        let mut c = Client::connect(
            "host=/tmp/socket dbname=postgres user=nobody connect_timeout=3",
            NoTls,
        )?;
        c.batch_execute(&format!(
            "SET search_path TO {},pg_catalog;SET lock_timeout='3s'; SET statement_timeout='6s';",
            self.schema
        ))?;
        Ok(c)
    }
    pub(super) fn write(&self) -> Result<RwLockWriteGuard<'_, Epoch>> {
        self.epoch.write().map_err(|_| Error::Denied)
    }
    pub fn advance(&self, seconds: u64) -> Result<()> {
        let mut e = self.write()?;
        e.clock = e
            .clock
            .checked_add(seconds.checked_mul(1000).ok_or(Error::Invalid)?)
            .ok_or(Error::Invalid)?;
        Ok(())
    }
    pub fn online(&self, p: PeerStore, online: bool) -> Result<()> {
        let mut e = self.write()?;
        match p {
            PeerStore::Source => e.source = online,
            PeerStore::Receiver => e.receiver = online,
            PeerStore::Witness => e.witness = online,
        };
        if !online {
            e.matched = false;
            e.approvals.clear()
        }
        Ok(())
    }
    pub(super) fn tag(&self, domain: &str, ids: &[Uuid]) -> Key {
        let mut data = domain.as_bytes().to_vec();
        data.push(0);
        for id in ids {
            data.extend_from_slice(id.as_bytes())
        }
        hmac::sign(&self.index, &data).as_ref().to_vec()
    }
    pub(super) fn scope(&self, i: &Item) -> Key {
        let b = &i.event.route;
        self.tag(
            "route",
            &[b.tenant_id, b.source_id, b.route_id, b.destination_id],
        )
    }
    pub(super) fn approval(&self, i: &Item, generation: u64) -> Result<Key> {
        let bytes = serde_json::to_vec(&("resume", generation, &i.event.route))?;
        Ok(hmac::sign(&self.index, &bytes).as_ref().to_vec())
    }
    pub(super) fn id(&self, i: &Item) -> Key {
        let e = &i.event;
        self.tag("delivery", &[e.route.tenant_id, e.delivery_id])
    }
    pub(super) fn source_id(&self, i: &Item) -> Key {
        let e = &i.event;
        self.tag(
            "event",
            &[e.route.tenant_id, e.route.source_id, e.source_event_id],
        )
    }
    pub(super) fn destination(&self, i: &Item) -> Key {
        let e = &i.event;
        let b = &e.route;
        self.tag(
            "destination",
            &[
                b.tenant_id,
                b.source_id,
                e.source_event_id,
                b.route_id,
                b.destination_id,
            ],
        )
    }
    pub(super) fn position(&self, i: &Item, n: u64) -> Key {
        let e = &i.event;
        let b = &e.route;
        self.tag(
            "sequence",
            &[
                b.tenant_id,
                b.source_id,
                b.route_id,
                b.destination_id,
                e.encounter_ref,
                Uuid::from_u128(n as u128),
            ],
        )
    }
    pub(super) fn message(&self, i: &Item) -> Key {
        self.tag("message", &[i.event.route.tenant_id, i.event.message_id])
    }
    /// Lock the same aliases in sorted order even when two requests disagree.
    pub(super) fn locks<'a>(
        &self,
        t: &mut Transaction,
        items: impl IntoIterator<Item = &'a Item>,
    ) -> Result<()> {
        let mut locks = BTreeSet::new();
        for i in items {
            locks.extend([
                self.scope_lane(i),
                self.id(i),
                self.source_id(i),
                self.message(i),
            ]);
        }
        for k in locks {
            let n = i64::from_le_bytes(k[..8].try_into().map_err(|_| Error::Invalid)?);
            t.query_one("SELECT pg_advisory_xact_lock($1)", &[&n])?;
        }
        Ok(())
    }
    fn scope_lane(&self, i: &Item) -> Key {
        let e = &i.event;
        let b = &e.route;
        self.tag(
            "lane",
            &[
                b.tenant_id,
                b.source_id,
                b.route_id,
                b.destination_id,
                e.encounter_ref,
            ],
        )
    }
    pub(super) fn seal<T: Serialize>(&self, kind: &str, key: &[u8], data: &T) -> Result<Vec<u8>> {
        let mut body = serde_json::to_vec(data)?;
        let nonce = random::<12>()?;
        let aad = aead::Aad::from([kind.as_bytes(), key].concat());
        self.cipher
            .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aad, &mut body)
            .map_err(|_| Error::Invalid)?;
        body.extend_from_slice(&nonce);
        Ok(body)
    }
    pub(super) fn open<T: DeserializeOwned>(
        &self,
        kind: &str,
        key: &[u8],
        mut body: Vec<u8>,
    ) -> Result<T> {
        let start = body.len().checked_sub(12).ok_or(Error::Invalid)?;
        let nonce =
            aead::Nonce::try_assume_unique_for_key(&body[start..]).map_err(|_| Error::Invalid)?;
        body.truncate(start);
        let aad = aead::Aad::from([kind.as_bytes(), key].concat());
        let data = self
            .cipher
            .open_in_place(nonce, aad, &mut body)
            .map_err(|_| Error::Invalid)?;
        Ok(serde_json::from_slice(data)?)
    }
    pub(super) fn table(kind: &str) -> &'static str {
        match kind {
            "source" | "intent" | "inbox" | "effect" => "peers",
            "high" | "consumed" | "revoked" | "receipt_witness" => "witness",
            _ => "hub",
        }
    }
    pub(super) fn get<T: DeserializeOwned>(
        &self,
        t: &mut Transaction,
        kind: &str,
        k: &Key,
    ) -> Result<Option<T>> {
        let row = t.query_opt(
            &format!(
                "SELECT body FROM {} WHERE kind=$1 AND slot=$2 FOR UPDATE",
                Self::table(kind)
            ),
            &[&kind, k],
        )?;
        row.map(|r| self.open(kind, k, r.get(0))).transpose()
    }
    pub(super) fn put<T: Serialize>(
        &self,
        t: &mut Transaction,
        kind: &str,
        k: &Key,
        data: &T,
    ) -> Result<()> {
        let body = self.seal(kind, k, data)?;
        let table = Self::table(kind);
        t.execute(
            &format!(
                "INSERT INTO {table}(kind,slot,body) VALUES ($1,$2,$3)
            ON CONFLICT (kind,slot) DO UPDATE SET body=excluded.body"
            ),
            &[&kind, k, &body],
        )?;
        if table == "hub" {
            // Latest durable high water is in a different, non-restored relation.
            t.execute(
                "INSERT INTO witness(kind,slot,body) VALUES ($1,$2,$3)
              ON CONFLICT (kind,slot) DO UPDATE SET body=excluded.body",
                &[&kind, k, &body],
            )?;
        }
        Ok(())
    }
    pub(super) fn rows(t: &mut Transaction, query: &str) -> Result<Vec<Row>> {
        Ok(t.query(query, &[])?
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect())
    }
    pub(super) fn exact(&self, t: &mut Transaction, i: &Item) -> Result<Job> {
        let key = self.id(i);
        if self.get::<Item>(t, "delivery", &key)?.as_ref() != Some(i) {
            return Err(Error::Missing);
        }
        let mut j: Job = self.get(t, "outbox", &key)?.ok_or(Error::Missing)?;
        let digest: String = self.get(t, "digest", &key)?.ok_or(Error::Missing)?;
        if digest != i.proof(Disposition::Accepted)?.event_sha256 {
            return Err(Error::Invalid);
        }
        if self.blocked(t, i)? {
            j.conflict = true;
            if j.state != State::Acknowledged {
                j.state = State::Held;
                j.lease = None
            }
        }
        Ok(j)
    }
    pub(super) fn blocked(&self, t: &mut Transaction, i: &Item) -> Result<bool> {
        Ok(self
            .get::<bool>(t, "source_hold", &self.source_id(i))?
            .is_some()
            || self.get::<bool>(t, "binding_hold", &self.id(i))?.is_some())
    }
    // Local, synthetic qualification diagnostics. No status endpoint.
    pub fn status(&self, i: &Item) -> Result<State> {
        let mut db = self.db()?;
        let mut t = db.transaction()?;
        Ok(self.exact(&mut t, i)?.state)
    }
    pub fn count(&self, kind: &str) -> usize {
        self.db()
            .unwrap()
            .query_one(
                &format!("SELECT count(*) FROM {} WHERE kind=$1", Self::table(kind)),
                &[&kind],
            )
            .unwrap()
            .get::<_, i64>(0) as usize
    }
    pub fn encrypted(&self, i: &Item) -> bool {
        let id = i.event.delivery_id.to_string();
        let mut c = self.db().unwrap();
        let rows=c.query("SELECT body FROM hub UNION ALL SELECT body FROM peers UNION ALL SELECT body FROM witness",&[]).unwrap();
        !rows.is_empty()
            && rows.iter().all(|r| {
                let bytes: Vec<u8> = r.get(0);
                bytes.len() >= 28 && !bytes.windows(id.len()).any(|s| s == id.as_bytes())
            })
    }
}
