#![allow(unused, clippy::all)]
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
pub struct Item {
    pub sequence: u64,
    pub event: EventData,
}

pub struct Access<'a> {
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

pub struct Ledger;
impl Ledger {
    pub fn create(editor: &Peer, approver: &Peer) -> Result<Self> {
        let mut db = postgres::Client::connect(
            "host=/tmp/socket dbname=postgres user=nobody",
            postgres::NoTls,
        )
        .map_err(|_| Error::Unavailable)?;
        db.simple_query("SELECT 1")
            .map_err(|_| Error::Unavailable)?;
        Ok(Self)
    }
    pub fn source(&self, a: &mut Access, f: Fault) -> Result<()> {
        unimplemented!()
    }
    pub fn sweep(&self, a: &mut Access, f: Fault) -> Result<Uuid> {
        unimplemented!()
    }
    pub fn ingest(&self, a: &mut Access, f: Fault) -> Result<Uuid> {
        unimplemented!()
    }
    pub fn claim(&self, a: &mut Access) -> Result<Lease> {
        unimplemented!()
    }
    pub fn receive(&self, a: &mut Access, l: &Lease, d: Disposition, f: Fault) -> Result<Proof> {
        unimplemented!()
    }
    pub fn record(&self, a: &mut Access, l: &Lease, p: &Proof) -> Result<()> {
        unimplemented!()
    }
    pub fn reconcile(&self, a: &mut Access) -> Result<State> {
        unimplemented!()
    }
    pub fn consume(&self, a: &mut Access, id: Uuid) -> Result<()> {
        unimplemented!()
    }
    pub fn revoke(&self, i: &Item) -> Result<()> {
        unimplemented!()
    }
    pub fn restore(&self, b: &Snapshot, e: &Peer, p: &Peer) -> Result<()> {
        unimplemented!()
    }
    pub fn compare(&self) -> Result<()> {
        unimplemented!()
    }
    pub fn resume(&self, a: &mut Access, p: &Peer) -> Result<()> {
        unimplemented!()
    }
    pub fn backup(&self) -> Result<Snapshot> {
        unimplemented!()
    }
    pub fn online(&self, p: PeerStore, online: bool) -> Result<()> {
        unimplemented!()
    }
    pub fn advance(&self, n: u64) -> Result<()> {
        unimplemented!()
    }
    pub fn count(&self, relation: &str) -> usize {
        unimplemented!()
    }
    pub fn status(&self, i: &Item) -> Result<State> {
        unimplemented!()
    }
    pub fn encrypted(&self, i: &Item) -> bool {
        unimplemented!()
    }
    pub fn break_history(&self) -> Result<()> {
        unimplemented!()
    }
}
