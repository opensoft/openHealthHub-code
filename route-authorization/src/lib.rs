//! In-process, disposable authority for the Phase 2 pilot. No live policy writer.
//! Only the trusted harness constructs Policy. Incoming metadata never carries it.
pub mod transport;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc, time::Instant};
use transport::{Lifetime, Peer};
use uuid::Uuid;

const FACTS: &str = "716d24015cb1a25455241f54681435ee1b79bad0bc028c3438e1710b4317da73";
const LINK: &str = "82d87592de7101a5aa0ac4a4c926a4c5ebced906f48508ca4961685905f600a3";
const MAPPING: &str = "b29b3169874e0e5a372c8af6e90874ef360c635d81a443667d8891a5ee01168b";

// Native v1 requires lowercase, hyphenated UUIDs. The default UUID decoder
// also accepts alternate spellings, which would silently normalize bad input.
fn canonical_id<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Uuid, D::Error> {
    use serde::de::Error;
    let value = String::deserialize(input)?;
    Uuid::parse_str(&value)
        .ok()
        .filter(|id| valid(*id) && id.to_string() == value)
        .ok_or_else(|| D::Error::custom("invalid binding identifier"))
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    #[serde(deserialize_with = "canonical_id")]
    pub tenant_id: Uuid,
    #[serde(deserialize_with = "canonical_id")]
    pub route_id: Uuid,
    #[serde(deserialize_with = "canonical_id")]
    pub source_id: Uuid,
    #[serde(deserialize_with = "canonical_id")]
    pub destination_id: Uuid,
    #[serde(deserialize_with = "canonical_id")]
    pub link_id: Uuid,
    pub profile: String,
    pub purpose: String,
    pub facts_pin: String,
    pub link_pin: String,
    pub mapping_pin: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Event,
    Dispatch,
    Retry,
    Receipt,
    Status,
    Capabilities,
    Read,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Publisher,
    Recipient,
    Worker,
    Operator,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Encounter,
    Procedure,
    Condition,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Pointer {
    pub kind: Kind,
    pub reference: Uuid,
    pub version: u64,
}
#[derive(Clone, PartialEq, Eq)]
pub enum Change {
    Final,
    Correction,
    Withdrawal(Vec<Pointer>),
}
#[derive(Clone, PartialEq, Eq)]
pub struct Work {
    pub event: Uuid,
    pub message: Uuid,
    pub delivery: Uuid,
    pub encounter: Uuid,
    pub change: Change,
}
#[derive(Clone)]
pub struct Request {
    pub operation: Operation,
    pub binding: Binding,
    pub work: Work,
}

/// Trusted registry row. Pinning the exact leaf binds its authenticated subject
/// to the service ID below, without accepting any caller-supplied identity.
#[derive(Clone)]
pub struct Service {
    pub leaf: [u8; 32],
    pub subject: Uuid,
    pub tenant: Uuid,
    pub audience: Uuid,
    pub role: Role,
    pub generation: u64,
    pub valid_until: Instant,
}
/// An independently authorized withdrawal of a specific earlier publication.
#[derive(Clone)]
pub struct History {
    pub binding: Binding,
    pub original_event: Uuid,
    pub encounter: Uuid,
    pub withdrawal: Uuid,
}
#[derive(Clone)]
pub struct Publication {
    pub binding: Binding,
    pub event: Uuid,
    pub encounter: Uuid,
    pub targets: Vec<Pointer>,
}
/// One test relationship and its verified work item. Never decoded from JSON.
#[derive(Clone)]
pub struct Policy {
    pub binding: Binding,
    pub issuer: [u8; 32],
    pub services: Vec<Service>,
    pub editor: Uuid,
    pub approver: Uuid,
    pub source_opt_in: bool,
    pub destination_opt_in: bool,
    pub pilot: bool,
    pub linked: bool,
    pub valid_until: Instant,
    pub known: Work,
    pub historical: Option<History>,
    pub publication: Option<Publication>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Denied;

/// Only this authority can consume an attempt. Replacement epochs cannot be
/// confused with a rolled-back value because attempts own the old allocation.
pub struct Attempt<'a> {
    peer: &'a Peer,
    request: Request,
    epoch: Arc<()>,
}
pub struct Authority {
    policy: Policy,
    epoch: Arc<()>,
    authority_up: bool,
    pause_up: bool,
    paused: bool,
    generation: u64,
    lifetime: Lifetime,
    denials: u64,
}

impl Authority {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            epoch: Arc::new(()),
            authority_up: true,
            pause_up: true,
            paused: false,
            generation: 1,
            lifetime: Lifetime::new(Instant::now()),
            denials: 0,
        }
    }
    fn invalidate(&mut self) {
        self.epoch = Arc::new(());
    }
    /// Trusted harness controls. No request has access to this interface.
    pub fn update(&mut self, change: impl FnOnce(&mut Policy)) {
        self.invalidate();
        change(&mut self.policy)
    }
    pub fn availability(&mut self, authority: bool, pause: bool) {
        self.invalidate();
        self.authority_up = authority;
        self.pause_up = pause;
    }
    pub fn rotate(&mut self) {
        self.invalidate();
        self.generation = self
            .generation
            .checked_add(1)
            .expect("test generation exhausted");
        self.policy.services.clear();
    }
    pub fn restore(&mut self) {
        self.rotate();
        self.paused = true
    }
    pub fn retire(&mut self) {
        self.restore();
        self.lifetime.retire();
        self.policy.historical = None;
        self.policy.publication = None;
    }
    pub fn denials(&self) -> u64 {
        self.denials
    }
    fn deny<T>(&mut self) -> Result<T, Denied> {
        self.denials = self.denials.saturating_add(1);
        Err(Denied)
    }
    fn service(&self, peer: &Peer, now: Instant) -> Option<Role> {
        let p = &self.policy;
        if !self.authority_up || !peer.current() || peer.issuer() != p.issuer {
            return None;
        }
        let mut rows = p.services.iter().filter(|s| s.leaf == peer.fingerprint());
        let s = rows.next()?;
        let b = &p.binding;
        if rows.next().is_some()
            || s.valid_until <= now
            || s.tenant != b.tenant_id
            || s.audience != b.route_id
            || s.generation != self.generation
            || !valid(s.subject)
        {
            return None;
        }
        let correct = match s.role {
            Role::Publisher => s.subject == b.source_id,
            Role::Recipient => s.subject == b.destination_id,
            Role::Worker | Role::Operator => {
                s.subject != b.source_id && s.subject != b.destination_id
            }
        };
        correct.then_some(s.role)
    }
    pub fn pause(&mut self, peer: &Peer) -> Result<(), Denied> {
        let now = Instant::now();
        if !self.lifetime.live(now)
            || !self.pause_up
            || self.service(peer, now) != Some(Role::Operator)
        {
            return self.deny();
        }
        self.invalidate();
        self.paused = true;
        Ok(())
    }
    fn permits(&mut self, peer: &Peer, r: &Request) -> bool {
        let now = Instant::now();
        if !self.lifetime.live(now) || self.paused || !self.pause_up {
            return false;
        }
        let Some(role) = self.service(peer, now) else {
            return false;
        };
        let p = &self.policy;
        if !p.pilot
            || !p.source_opt_in
            || !p.destination_opt_in
            || p.valid_until <= now
            || !valid(p.editor)
            || !valid(p.approver)
            || p.editor == p.approver
            || !p.binding.valid()
            || p.binding != r.binding
            || p.known != r.work
            || ![
                r.work.event,
                r.work.message,
                r.work.delivery,
                r.work.encounter,
            ]
            .into_iter()
            .all(valid)
        {
            return false;
        }
        use Operation::*;
        let eligible = match r.operation {
            Event => role == Role::Publisher,
            Dispatch => role == Role::Worker,
            Retry => role == Role::Operator,
            Receipt | Read => role == Role::Recipient,
            Status | Capabilities => matches!(role, Role::Publisher | Role::Recipient),
        };
        if !eligible {
            return false;
        }
        match &r.work.change {
            Change::Final | Change::Correction => p.linked,
            Change::Withdrawal(targets) => {
                if r.operation == Read {
                    return false;
                }
                let Some(actual) = versions(targets, r.work.encounter) else {
                    return false;
                };
                if p.linked {
                    return true;
                }
                let (Some(h), Some(original)) = (&p.historical, &p.publication) else {
                    return false;
                };
                matches!(r.operation, Event | Dispatch | Retry | Receipt)
                    && h.binding == r.binding
                    && h.encounter == r.work.encounter
                    && h.withdrawal == r.work.event
                    && h.original_event != h.withdrawal
                    && valid(h.original_event)
                    && original.event == h.original_event
                    && original.binding == r.binding
                    && original.encounter == r.work.encounter
                    && versions(&original.targets, original.encounter).as_ref() == Some(&actual)
            }
        }
    }
    pub fn begin<'a>(&mut self, peer: &'a Peer, request: Request) -> Result<Attempt<'a>, Denied> {
        if !self.permits(peer, &request) {
            return self.deny();
        }
        Ok(Attempt {
            epoch: self.epoch.clone(),
            peer,
            request,
        })
    }
    /// Commit only the local, bounded effect of the same operation. The exclusive
    /// borrow prevents an intervening policy change. Never wait on a network here.
    pub fn finish<T>(
        &mut self,
        attempt: Attempt<'_>,
        action: impl FnOnce(&Request) -> T,
    ) -> Result<T, Denied> {
        if !Arc::ptr_eq(&self.epoch, &attempt.epoch)
            || !self.permits(attempt.peer, &attempt.request)
        {
            return self.deny();
        }
        Ok(action(&attempt.request))
    }
}

fn valid(id: Uuid) -> bool {
    id.get_variant() == uuid::Variant::RFC4122 && (1..=8).contains(&id.get_version_num())
}
impl Binding {
    fn valid(&self) -> bool {
        self.source_id != self.destination_id
            && [
                self.tenant_id,
                self.route_id,
                self.source_id,
                self.destination_id,
                self.link_id,
            ]
            .into_iter()
            .all(valid)
            && self.profile == "openchart-billing-v1"
            && self.purpose == "billing"
            && self.facts_pin == FACTS
            && self.link_pin == LINK
            && self.mapping_pin == MAPPING
    }
}
fn versions(targets: &[Pointer], encounter: Uuid) -> Option<BTreeMap<(Kind, Uuid), u64>> {
    if !(1..=128).contains(&targets.len()) {
        return None;
    }
    let mut map = BTreeMap::new();
    for p in targets {
        if !valid(p.reference)
            || !(1..=9_007_199_254_740_991).contains(&p.version)
            || (p.kind == Kind::Encounter && p.reference != encounter)
            || map.insert((p.kind, p.reference), p.version).is_some()
        {
            return None;
        }
    }
    Some(map)
}
