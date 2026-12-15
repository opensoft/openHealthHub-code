//! A single disposable binding. The control listener never uses the adapter pipe.
use super::{
    wire::{self, Reply, Result},
    Actors,
};
use openhealthhub_durable_delivery::{CommitFence, CommitGuard, Error};
use openhealthhub_route_authorization::{
    transport::{Gateway, Peer},
    Binding,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    net::TcpListener,
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};
use uuid::Uuid;

pub const RETRY: &str = "/management/v1/retry";
const CONTROL: &str = "/management/v1/control";
const LIMIT: usize = 64;
const ROLES: [&str; 7] = [
    "source",
    "destination",
    "worker",
    "operator",
    "approver",
    "editor",
    "auditor",
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    operation: String,
    tenant_id: Uuid,
    route_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delivery_id: Option<Uuid>,
}

impl Command {
    fn scoped(&self, b: &Binding) -> bool {
        self.tenant_id == b.tenant_id && self.route_id == b.route_id
    }
    fn action(&self) -> &'static str {
        match self.operation.as_str() {
            "draft" => "draft",
            "publish" => "publish",
            "resume" => "resume",
            "pause" => "pause",
            "grant" => "grant",
            "revoke" => "revoke",
            "review" => "review",
            "audit" => "audit",
            "retry" => "retry",
            _ => "invalid",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Phase {
    Disabled,
    Draft,
    Active,
    Paused,
}

#[derive(Clone, Serialize)]
struct Policy {
    revision: u64,
    state: Phase,
    digest: String,
    source: bool,
    destination: bool,
}

impl Policy {
    fn apply(&mut self, actor: &str, q: &Command, seed: &[u8; 32]) -> Result<()> {
        let op = q.action();
        if q.delivery_id.is_some() || (op != "pause" && q.revision != Some(self.revision)) {
            return Err(404);
        }
        if matches!(op, "publish" | "resume" | "grant" | "revoke") {
            if self.digest.is_empty() || q.digest.as_ref() != Some(&self.digest) {
                return Err(404);
            }
        } else if q.digest.is_some() {
            return Err(404);
        }
        let next = self.revision.checked_add(1).ok_or(503u16)?;
        match (actor, op) {
            ("editor", "draft") if matches!(self.state, Phase::Disabled | Phase::Draft) => {
                self.digest = format!(
                    "{:x}",
                    Sha256::new()
                        .chain_update(seed)
                        .chain_update(next.to_be_bytes())
                        .finalize()
                );
                self.source = false;
                self.destination = false;
                self.state = Phase::Draft;
            }
            ("source" | "destination", "grant" | "revoke") => {
                let bit = if actor == "source" {
                    &mut self.source
                } else {
                    &mut self.destination
                };
                if *bit == (op == "grant") {
                    return Err(404);
                }
                *bit = op == "grant";
                if !*bit && self.state == Phase::Active {
                    self.state = Phase::Paused;
                }
            }
            ("approver", "publish")
                if self.state == Phase::Draft && self.source && self.destination =>
            {
                self.state = Phase::Active
            }
            ("approver", "resume")
                if self.state == Phase::Paused && self.source && self.destination =>
            {
                self.state = Phase::Active
            }
            ("operator", "pause") if self.state == Phase::Active && q.revision.is_none() => {
                self.state = Phase::Paused
            }
            _ => return Err(404),
        }
        self.revision = next;
        Ok(())
    }
}

struct Journal {
    policy: Policy,
    events: Vec<Value>,
    retired: bool,
    pending: bool,
}

// Keep the journal and policy under the same lock, outside the ledger and its snapshots.
pub struct Control {
    actors: Arc<Actors>,
    seed: [u8; 32],
    born: Instant,
    journal: Mutex<Journal>,
}

impl Control {
    pub fn new(actors: Arc<Actors>) -> Option<Self> {
        // Include the fresh run issuer, exact native pins, route and identities.
        let bytes = serde_json::to_vec(&(actors.peers[0].issuer(), actors.binding())).ok()?;
        Some(Self {
            actors,
            seed: Sha256::digest(bytes).into(),
            born: Instant::now(),
            journal: Mutex::new(Journal {
                policy: Policy {
                    revision: 0,
                    state: Phase::Disabled,
                    digest: String::new(),
                    source: false,
                    destination: false,
                },
                events: Vec::with_capacity(LIMIT),
                retired: false,
                pending: false,
            }),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Journal>> {
        self.journal.lock().map_err(|_| 503u16)
    }

    fn role(&self, peer: &Peer) -> &'static str {
        self.actors
            .identify(peer)
            .ok()
            .and_then(|i| ROLES.get(i))
            .copied()
            .unwrap_or("unknown")
    }

    fn append(
        &self,
        j: &mut Journal,
        actor: &str,
        op: &str,
        revision: u64,
        allowed: bool,
    ) -> Result<()> {
        if j.events.len() >= LIMIT {
            j.retired = true;
            return Err(503);
        }
        j.events.push(json!({"time":self.born.elapsed().as_secs(),"run":"local","role":actor,"revision":revision,
            "operation":op,"outcome":if allowed {"allowed"} else {"denied"},"counts":1}));
        Ok(())
    }

    fn manage(&self, peer: &Peer, request: Result<wire::Request>) -> Reply {
        let actor = self.role(peer);
        let cmd = request.and_then(|r| {
            if r.path == CONTROL {
                wire::decode::<Command>(&r.body)
            } else {
                Err(404)
            }
        });
        let op = cmd.as_ref().map_or("invalid", Command::action);
        let mut j = self.lock()?;
        let mut candidate = j.policy.clone();
        let outcome = cmd.and_then(|q| {
            if !q.scoped(self.actors.binding()) || actor == "unknown" || !self.actors.live() {
                return Err(404);
            }
            if matches!(op, "review" | "audit") {
                if q.revision.is_some() || q.digest.is_some() || q.delivery_id.is_some() {
                    return Err(404);
                }
                return match (actor, op) {
                    ("auditor", "audit") => Ok((200, json!(j.events))),
                    ("source" | "destination" | "editor" | "approver" | "operator", "review") => {
                        Ok((200, json!(candidate)))
                    }
                    _ => Err(404),
                };
            }
            candidate.apply(actor, &q, &self.seed)?;
            Ok((200, json!(candidate)))
        });
        // One outstanding delivery at most. Keep its slot and a terminal denial
        // available. The auditor can still inspect a retired journal.
        let used = j.events.len() + usize::from(j.pending);
        if j.retired
            || used >= LIMIT - 1
            || (used >= LIMIT - 2 && outcome.is_ok() && matches!(op, "publish" | "resume"))
        {
            if actor == "auditor" && op == "audit" {
                return outcome;
            }
            if !j.retired {
                let current = j.policy.revision;
                j.retired = true;
                self.append(&mut j, actor, op, current, false)?;
            }
            return Err(503);
        }
        self.append(&mut j, actor, op, candidate.revision, outcome.is_ok())?;
        if outcome.is_ok() {
            j.policy = candidate;
        }
        outcome
    }

    pub fn serve(self: Arc<Self>, listener: TcpListener, gateway: Arc<Gateway>) {
        // Bounded workers allow a direct emergency call while a UI client stalls.
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| loop {
                    let socket = match listener.accept() {
                        Ok((socket, _)) => socket,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            if let Ok(mut j) = self.lock() {
                                j.retired = true;
                            }
                            return;
                        }
                    };
                    if let Ok((peer, mut io, _)) = gateway.accept(socket) {
                        let result = self.manage(&peer, wire::parse(&mut io));
                        let _ = wire::reply(&mut io, result);
                    }
                });
            }
        });
    }

    pub fn begin(&self) -> Result<u64> {
        let mut j = self.lock()?;
        if j.retired
            || j.pending
            || j.events.len() >= LIMIT - 1
            || j.policy.state != Phase::Active
            || !self.actors.live()
        {
            return Err(404);
        }
        j.pending = true;
        Ok(j.policy.revision)
    }

    pub fn active(&self) -> Result<u64> {
        let j = self.lock()?;
        if j.retired
            || j.events.len() >= LIMIT
            || j.policy.state != Phase::Active
            || !self.actors.live()
        {
            return Err(404);
        }
        Ok(j.policy.revision)
    }

    fn hold(&self, revision: u64) -> Result<MutexGuard<'_, Journal>> {
        let j = self.lock()?;
        if j.retired
            || j.events.len() >= LIMIT
            || j.policy.state != Phase::Active
            || j.policy.revision != revision
            || !self.actors.live()
        {
            return Err(404);
        }
        Ok(j)
    }

    pub fn fence(&self, revision: u64) -> Result<impl Drop + '_> {
        self.hold(revision)
    }

    pub fn check(&self, revision: u64) -> Result<()> {
        if self.active()? != revision {
            return Err(404);
        }
        Ok(())
    }

    pub fn retry(&self, peer: &Peer, body: &[u8], revision: u64) -> Result<Uuid> {
        let q: Command = wire::decode(body)?;
        if self.role(peer) != "operator"
            || !q.scoped(self.actors.binding())
            || q.action() != "retry"
            || q.digest.is_some()
            || q.revision != Some(revision)
        {
            return Err(404);
        }
        q.delivery_id.filter(|id| wire::valid(*id)).ok_or(404)
    }

    // Serialize the last check and actual response with control-plane changes.
    pub fn release(
        &self,
        peer: &Peer,
        revision: Option<u64>,
        retry: bool,
        mut response: Reply,
        io: &mut impl std::io::Write,
    ) {
        let Ok(mut j) = self.lock() else { return };
        let current = j.policy.revision;
        j.pending = false;
        if response.is_ok()
            && (j.retired
                || revision != Some(current)
                || j.policy.state != Phase::Active
                || !self.actors.live()
                || !peer.current()
                || (retry && self.role(peer) != "operator"))
        {
            response = Err(404);
        }
        let op = if retry { "retry" } else { "exchange" };
        if self
            .append(
                &mut j,
                self.role(peer),
                op,
                revision.unwrap_or(current),
                response.is_ok(),
            )
            .is_err()
        {
            response = Err(404);
        }
        let _ = wire::reply(io, response);
    }
}

struct Held<'a> {
    _guard: MutexGuard<'a, Journal>,
}
impl CommitGuard for Held<'_> {}
impl CommitFence for Control {
    fn acquire(
        &self,
        revision: u64,
    ) -> openhealthhub_durable_delivery::Result<Box<dyn CommitGuard + '_>> {
        Ok(Box::new(Held {
            _guard: self.hold(revision).map_err(|_| Error::Denied)?,
        }))
    }
}
