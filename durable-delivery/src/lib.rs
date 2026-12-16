//! Internal boundary for preverified, synthetic pilot events only.
use openhealthhub_route_authorization::{self as ra, transport::Peer, Binding};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    Denied,
    Interrupted,
    Missing,
    Conflict,
    Held,
    Unavailable,
    Invalid,
}
pub type Result<T> = std::result::Result<T, Error>;

/// A connection loss before commit rolls back. Loss after commit suppresses only the answer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Normal,
    BeforeCommit,
    AfterCommit,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Condition,
    Procedure,
    Encounter,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub kind: Kind,
    #[serde(rename = "ref")]
    pub reference: Uuid,
    pub version: u64,
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Notice {
    Final {
        targets: Vec<Target>,
    },
    Correction {
        previous: Vec<Target>,
        targets: Vec<Target>,
    },
    Withdrawal {
        reason: String,
        targets: Vec<Target>,
    },
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct EventData {
    #[serde(flatten)]
    pub route: Binding,
    pub encounter_ref: Uuid,
    pub source_event_id: Uuid,
    pub message_id: Uuid,
    pub delivery_id: Uuid,
    pub change: Notice,
}
impl EventData {
    pub fn work(&self) -> ra::Work {
        let change = match &self.change {
            Notice::Final { .. } => ra::Change::Final,
            Notice::Correction { .. } => ra::Change::Correction,
            Notice::Withdrawal { targets, .. } => ra::Change::Withdrawal(
                targets
                    .iter()
                    .map(|p| ra::Pointer {
                        kind: match p.kind {
                            Kind::Condition => ra::Kind::Condition,
                            Kind::Procedure => ra::Kind::Procedure,
                            Kind::Encounter => ra::Kind::Encounter,
                        },
                        reference: p.reference,
                        version: p.version,
                    })
                    .collect(),
            ),
        };
        ra::Work {
            event: self.source_event_id,
            message: self.message_id,
            delivery: self.delivery_id,
            encounter: self.encounter_ref,
            change,
        }
    }
}
/// The sequence belongs to the authenticated source journal, outside the v1 hash.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub sequence: u64,
    pub event: EventData,
}

/// An optional extra commit condition for the running single-route service.
/// Acquire it after row waits and before the existing authority release.
pub trait CommitFence: Sync {
    fn acquire(&self, revision: u64) -> Result<Box<dyn CommitGuard + '_>>;
}
pub trait CommitGuard {}

impl<'a> Access<'a> {
    pub fn managed(mut self, owner: &'a dyn CommitFence, revision: u64) -> Self {
        self.fence = Some((owner, revision));
        self
    }

    fn guard(&self) -> Result<Option<Box<dyn CommitGuard + 'a>>> {
        self.fence
            .map(|(owner, revision)| owner.acquire(revision))
            .transpose()
    }
    /// Trusted harness handoff, after source verification. Bind the entire
    /// canonical notice and journal sequence, not just the 002 work IDs.
    pub fn verified(
        gate: ra::Authority,
        item: Item,
        publisher: &'a Peer,
        worker: &'a Peer,
        recipient: &'a Peer,
        operator: &'a Peer,
    ) -> Self {
        Self {
            gate,
            verified: item.clone(),
            fence: None,
            item,
            publisher,
            worker,
            recipient,
            operator,
        }
    }
}
pub struct Access<'a> {
    verified: Item,
    fence: Option<(&'a dyn CommitFence, u64)>,
    pub gate: ra::Authority,
    pub item: Item,
    pub publisher: &'a Peer,
    pub worker: &'a Peer,
    pub recipient: &'a Peer,
    pub operator: &'a Peer,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Queued,
    Leased,
    Retrying,
    Acknowledged,
    Held,
}
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Accepted,
    Retry,
    Reconcile,
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub route_id: Uuid,
    pub recipient_id: Uuid,
    pub delivery_id: Uuid,
    pub event_sha256: String,
    pub action: String,
    pub status: Disposition,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PeerStore {
    Source,
    Receiver,
    Witness,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    delivery: Uuid,
    scope: Vec<u8>,
    generation: u64,
    token: u64,
    until: u64,
}
impl Lease {
    pub fn token(&self) -> u64 {
        self.token
    }
}
pub struct Snapshot(Vec<u8>);

mod delivery;
mod recovery;
mod storage;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
pub use storage::Ledger;

impl Notice {
    fn targets(&self) -> &[Target] {
        match self {
            Self::Final { targets }
            | Self::Correction { targets, .. }
            | Self::Withdrawal { targets, .. } => targets,
        }
    }
    fn action(&self) -> &'static str {
        match self {
            Self::Final { .. } => "read_final_facts",
            Self::Correction { .. } => "read_corrected_facts",
            Self::Withdrawal { .. } => "review_withdrawal",
        }
    }
    fn permits(&self, d: Disposition) -> bool {
        matches!(
            (self, d),
            (_, Disposition::Accepted)
                | (Self::Correction { .. }, Disposition::Retry)
                | (Self::Withdrawal { .. }, Disposition::Reconcile)
        )
    }
}

fn versions(points: &[Target], encounter: Uuid) -> Result<BTreeMap<(Kind, Uuid), u64>> {
    if !(1..=128).contains(&points.len()) {
        return Err(Error::Invalid);
    }
    let mut index = BTreeMap::new();
    for p in points {
        if p.reference.get_variant() != uuid::Variant::RFC4122
            || !(1..=8).contains(&p.reference.get_version_num())
            || !(1..=9_007_199_254_740_991).contains(&p.version)
            || (p.kind == Kind::Encounter && encounter != p.reference)
            || index.insert((p.kind, p.reference), p.version).is_some()
        {
            return Err(Error::Invalid);
        }
    }
    Ok(index)
}
impl Item {
    pub fn validate(&self) -> Result<()> {
        let e = &self.event;
        let target = versions(e.change.targets(), e.encounter_ref)?;
        if self.sequence == 0 {
            return Err(Error::Invalid);
        }
        match &e.change {
            Notice::Correction { previous, .. } => {
                let old = versions(previous, e.encounter_ref)?;
                if old.len() != target.len()
                    || !old
                        .iter()
                        .all(|(k, v)| target.get(k).is_some_and(|n| n > v))
                {
                    return Err(Error::Invalid);
                }
            }
            Notice::Withdrawal { reason, targets }
                if !(reason == "withdrawn"
                    || reason == "entered_in_error"
                        && targets.len() == 1
                        && targets[0].kind != Kind::Encounter) =>
            {
                return Err(Error::Invalid)
            }
            _ => {}
        }
        Ok(())
    }
    pub fn follows(&self, prior: &Self) -> Result<bool> {
        if self.event.route != prior.event.route
            || self.event.encounter_ref != prior.event.encounter_ref
            || prior.sequence.checked_add(1) != Some(self.sequence)
            || matches!(prior.event.change, Notice::Withdrawal { .. })
        {
            return Ok(false);
        }
        let required = match &self.event.change {
            Notice::Correction { previous, .. } => previous,
            Notice::Withdrawal { targets, .. } => targets,
            Notice::Final { .. } => return Ok(false),
        };
        Ok(versions(required, self.event.encounter_ref)?
            == versions(prior.event.change.targets(), prior.event.encounter_ref)?)
    }
    pub fn proof(&self, status: Disposition) -> Result<Proof> {
        let event = &self.event;
        if !event.change.permits(status) {
            return Err(Error::Invalid);
        }
        // A Value sorts object keys recursively. Array order is significant.
        let bytes = serde_json::to_vec(&serde_json::to_value(event)?)?;
        Ok(Proof {
            route_id: event.route.route_id,
            recipient_id: event.route.destination_id,
            delivery_id: event.delivery_id,
            event_sha256: format!("{:x}", Sha256::digest(bytes)),
            action: event.change.action().into(),
            status,
        })
    }
}

impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::Invalid
    }
}
impl From<postgres::Error> for Error {
    fn from(_: postgres::Error) -> Self {
        Self::Unavailable
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
struct Job {
    state: State,
    attempts: u8,
    ready: u64,
    lease: Option<Lease>,
    conflict: bool,
    answer: Option<Proof>,
}
impl Job {
    fn new() -> Self {
        Self {
            state: State::Queued,
            attempts: 0,
            ready: 0,
            lease: None,
            conflict: false,
            answer: None,
        }
    }
    fn active(&self, l: &Lease, now: u64, generation: u64) -> bool {
        self.state == State::Leased
            && !self.conflict
            && self.lease.as_ref() == Some(l)
            && l.generation == generation
            && now < l.until
    }
    fn settle(&mut self, p: Proof) -> Result<()> {
        if self.conflict || self.answer.as_ref().is_some_and(|old| *old != p) {
            return Err(Error::Held);
        }
        self.state = if p.status == Disposition::Accepted {
            State::Acknowledged
        } else {
            State::Held
        };
        self.answer = Some(p);
        self.lease = None;
        Ok(())
    }
}
