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
    pub grants: Vec<Operation>,
    pub can_pause: bool,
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
    pub message: Uuid,
    pub delivery: Uuid,
    pub targets: Vec<Pointer>,
}
#[derive(Clone)]
pub struct Publication {
    pub binding: Binding,
    pub event: Uuid,
    pub encounter: Uuid,
    pub targets: Vec<Pointer>,
}
/// Issued only by the trusted synthetic verifier. The original relationship
/// and work cannot be edited through a policy update. Re-verifying the same
/// relationship cannot reset its run-scoped revision.
#[derive(Clone)]
pub struct Verification {
    binding: Binding,
    work: Work,
    run: Lifetime,
}
impl Verification {
    pub fn new(peer: &Peer, binding: &Binding, work: &Work) -> Self {
        Self {
            binding: binding.clone(),
            work: work.clone(),
            run: peer.lifetime().clone(),
        }
    }
    fn matches(&self, p: &Policy) -> bool {
        self.binding == p.binding && self.work == p.known
    }
}

/// One test relationship and its verified work item. Never decoded from JSON.
#[derive(Clone)]
pub struct Policy {
    pub verification: Verification,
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
    verified: Verification,
    revision: u64,
    fenced: bool,
    clock_floor: Instant,
    denials: u64,
}

impl Authority {
    pub fn new(policy: Policy) -> Self {
        Self {
            fenced: !policy.verification.matches(&policy),
            verified: policy.verification.clone(),
            revision: 0,
            clock_floor: Instant::now(),
            policy,
            epoch: Arc::new(()),
            authority_up: true,
            pause_up: true,
            paused: false,
            generation: 1,
            denials: 0,
        }
    }
    fn advance(&mut self, operator: Option<(&Peer, Instant)>) -> bool {
        if !self.verified.run.live(Instant::now().max(self.clock_floor)) {
            return false;
        }
        let Some(next) = self
            .verified
            .run
            .advance(&self.verified.binding, self.revision, operator)
        else {
            return false;
        };
        self.epoch = Arc::new(());
        self.revision = next;
        true
    }
    fn current(&self) -> bool {
        self.verified
            .run
            .current(&self.verified.binding, self.revision)
    }
    /// Test time can advance, but never extend a grant or rewind real time.
    pub fn advance_to(&mut self, time: Instant) {
        self.clock_floor = self.clock_floor.max(time);
    }
    /// Trusted reconciliation must independently confirm the old binding
    /// and item. It cannot unpause, reassign, renew or revive a superseded grant.
    pub fn reconcile(&mut self, binding: &Binding, work: &Work) -> Result<(), Denied> {
        if !self.current()
            || !self.verified.matches(&self.policy)
            || binding != &self.verified.binding
            || work != &self.verified.work
            || !self.advance(None)
        {
            return self.deny();
        }
        self.fenced = false;
        Ok(())
    }
    /// Trusted harness controls. No request has access to this interface.
    pub fn update(&mut self, change: impl FnOnce(&mut Policy)) {
        if !self.advance(None) {
            return;
        }
        let mut next = self.policy.clone();
        change(&mut next);
        self.fenced |= !self.verified.matches(&next);
        next.verification = self.verified.clone();
        self.policy = next;
    }
    pub fn availability(&mut self, authority: bool, pause: bool) {
        if !self.advance(None) {
            return;
        }
        self.authority_up = authority;
        self.pause_up = pause;
    }
    pub fn rotate(&mut self) {
        if !self.advance(None) {
            return;
        }
        self.generation = self
            .generation
            .checked_add(1)
            .expect("test generation exhausted");
        self.verified
            .run
            .revoke(self.policy.services.drain(..).map(|s| s.leaf));
    }
    pub fn restore(&mut self) {
        self.rotate();
        self.paused = true
    }
    pub fn retire(&mut self) {
        if !self.advance(None) {
            return;
        }
        self.verified.run.retire();
        self.policy.services.clear();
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
    fn service(&self, peer: &Peer, now: Instant) -> Option<&Service> {
        let p = &self.policy;
        if !self.current()
            || !self.authority_up
            || !self.verified.run.same_run(peer.lifetime())
            || !self.verified.run.live(now)
            || !peer.current()
            || peer.issuer() != p.issuer
        {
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
        if p.services.iter().any(|other| {
            !std::ptr::eq(other, s)
                && other.valid_until > now
                && other.generation == self.generation
                && (other.subject == s.subject || other.role == s.role)
        }) {
            return None;
        }
        let correct = match s.role {
            Role::Publisher => s.subject == b.source_id,
            Role::Recipient => s.subject == b.destination_id,
            Role::Worker | Role::Operator => {
                s.subject != b.source_id && s.subject != b.destination_id
            }
        };
        correct.then_some(s)
    }
    pub fn pause(&mut self, peer: &Peer) -> Result<(), Denied> {
        let now = Instant::now().max(self.clock_floor);
        let Some(service) = self.service(peer, now) else {
            return self.deny();
        };
        let expires = self.policy.valid_until.min(service.valid_until);
        if self.fenced
            || expires <= now
            || !self.policy.binding.valid()
            || !self.pause_up
            || service.role != Role::Operator
            || !service.can_pause
            || !self.advance(Some((peer, expires)))
        {
            return self.deny();
        }
        self.paused = true;
        Ok(())
    }
    fn grant_deadline(&self, peer: &Peer, r: &Request) -> Option<Instant> {
        let now = Instant::now().max(self.clock_floor);
        if self.fenced || self.paused || !self.pause_up {
            return None;
        }
        let service = self.service(peer, now)?;
        let p = &self.policy;
        let role = service.role;
        if !service.grants.contains(&r.operation)
            || !p.pilot
            || !p.source_opt_in
            || !p.destination_opt_in
            || p.valid_until <= now
            || !valid(p.editor)
            || !valid(p.approver)
            || p.editor == p.approver
            || !p.binding.valid()
            || p.binding != r.binding
            || p.known != r.work
            || !distinct(&[
                r.binding.link_id,
                r.work.event,
                r.work.message,
                r.work.delivery,
            ])
            || !valid(r.work.encounter)
        {
            return None;
        }
        use Operation::*;
        let eligible = match r.operation {
            Event => role == Role::Publisher,
            Dispatch => role == Role::Worker,
            Retry => role == Role::Operator,
            Receipt | Read => role == Role::Recipient,
            Status | Capabilities => matches!(role, Role::Publisher | Role::Recipient),
        };
        if !eligible || !Self::permits_change(p, r) {
            return None;
        }
        let deadline = p.valid_until.min(service.valid_until);
        let now = Instant::now().max(self.clock_floor);
        (deadline > now && self.verified.run.live(now) && self.current()).then_some(deadline)
    }

    fn permits_change(p: &Policy, r: &Request) -> bool {
        use Operation::*;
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
                    && h.message == r.work.message
                    && h.delivery == r.work.delivery
                    && distinct(&[
                        h.binding.link_id,
                        h.original_event,
                        h.withdrawal,
                        h.message,
                        h.delivery,
                    ])
                    && versions(&h.targets, h.encounter).as_ref() == Some(&actual)
                    && original.event == h.original_event
                    && original.binding == r.binding
                    && original.encounter == r.work.encounter
                    && versions(&original.targets, original.encounter).as_ref() == Some(&actual)
            }
        }
    }
    pub fn begin<'a>(&mut self, peer: &'a Peer, request: Request) -> Result<Attempt<'a>, Denied> {
        if self.grant_deadline(peer, &request).is_none() {
            return self.deny();
        }
        Ok(Attempt {
            epoch: self.epoch.clone(),
            peer,
            request,
        })
    }
    /// Revalidate every member before one local transaction. The shared
    /// lifetime serializes this release with pause, revision and retirement.
    pub fn commit_group<T>(
        requests: &[(&Authority, &Peer, Request)],
        commit: impl FnOnce() -> T,
    ) -> Result<T, Denied> {
        let run = &requests.first().ok_or(Denied)?.0.verified.run;
        let mut checks = Vec::with_capacity(requests.len());
        for (authority, peer, request) in requests {
            if !run.same_run(&authority.verified.run) {
                return Err(Denied);
            }
            let deadline = authority.grant_deadline(peer, request).ok_or(Denied)?;
            checks.push((&request.binding, authority.revision, *peer, deadline));
        }
        run.release_group(&checks, commit).ok_or(Denied)
    }

    /// Publish a scoped recovery approval only while the publisher grant and
    /// the independently designated approver are both current. The caller binds
    /// the approver to the recovery generation before entering this method.
    pub fn commit_approved_event<T>(
        &self,
        publisher: &Peer,
        request: Request,
        approver: &Peer,
        publish: impl FnOnce() -> T,
    ) -> Result<T, Denied> {
        if request.operation != Operation::Event
            || publisher.issuer() != approver.issuer()
            || publisher.fingerprint() == approver.fingerprint()
        {
            return Err(Denied);
        }
        let deadline = self.grant_deadline(publisher, &request).ok_or(Denied)?;
        let members = [
            (&request.binding, self.revision, publisher, deadline),
            (&request.binding, self.revision, approver, deadline),
        ];
        self.verified
            .run
            .release_group(&members, publish)
            .ok_or(Denied)
    }

    /// Commit only the bounded local effect. The run lock excludes sibling
    /// changes. Never wait on the network or re-enter this run from the callback.
    pub fn finish<T>(
        &mut self,
        attempt: Attempt<'_>,
        action: impl FnOnce(&Request) -> T,
    ) -> Result<T, Denied> {
        if !Arc::ptr_eq(&self.epoch, &attempt.epoch) {
            return self.deny();
        }
        let Some(deadline) = self.grant_deadline(attempt.peer, &attempt.request) else {
            return self.deny();
        };
        match self.verified.run.release(
            &attempt.request.binding,
            self.revision,
            attempt.peer,
            deadline,
            || action(&attempt.request),
        ) {
            Some(result) => Ok(result),
            None => self.deny(),
        }
    }
}

fn distinct(ids: &[Uuid]) -> bool {
    ids.iter()
        .enumerate()
        .all(|(i, id)| valid(*id) && !ids[..i].contains(id))
}
fn valid(id: Uuid) -> bool {
    id.get_variant() == uuid::Variant::RFC4122 && (1..=8).contains(&id.get_version_num())
}
impl Binding {
    pub fn valid(&self) -> bool {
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
