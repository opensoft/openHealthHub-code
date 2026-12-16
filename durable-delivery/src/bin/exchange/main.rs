//! Disposable single-route v1 pilot. Only the adapter owns native identities and facts.
mod control;
mod policy;
use control::Control;
use std::sync::Arc;
mod wire;
use openhealthhub_durable_delivery::{
    Error, EventData, Fault, Item, Lease, Ledger, Notice, Proof, State,
};
use openhealthhub_route_authorization::{self as ra, transport::Peer, Operation::*};
use policy::{Actors, Adapter, Grant};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, net::TcpListener};
use uuid::Uuid;
use wire::{decode, valid, Reply, Result};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Query {
    request_id: Uuid,
    route_id: Uuid,
    delivery_id: Uuid,
    encounter_ref: Uuid,
    link_id: Uuid,
    purpose: String,
    event_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    request_id: Uuid,
    packet: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Absence {
    absent: Uuid,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Evidence {
    Receipt(Proof),
    Absent(Absence),
}

struct Entry {
    item: Item,
    proof: Option<Proof>,
    lease: Option<Lease>,
}

struct Exchange {
    actors: Arc<Actors>,
    control: Arc<Control>,
    revision: u64,
    db: Ledger,
    adapter: Adapter,
    // Ephemeral routing index. PostgreSQL owns the actual states and replay fences.
    entries: BTreeMap<Uuid, Entry>,
}

fn storage(e: Error) -> u16 {
    match e {
        Error::Invalid => 422,
        Error::Conflict => 409,
        Error::Unavailable | Error::Interrupted => 503,
        _ => 404,
    }
}

fn format_valid(ids: &[Uuid], digest: &str) -> bool {
    ids.iter().copied().all(valid)
        && digest.len() == 64
        && digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl Exchange {
    fn handle(&mut self, peer: &Peer, r: wire::Request) -> Reply {
        let role = self.actors.identify(peer)?;
        if r.path == control::RETRY {
            let id = self.control.retry(peer, &r.body, self.revision)?;
            let entry = self.entries.get(&id).ok_or(404u16)?;
            if entry.proof.is_some() {
                return Err(404);
            }
            self.actors.check(peer, entry.item.event.work(), Retry)?;
            if entry.lease.is_some() {
                return self.retry_lookup(id);
            }
            self.dispatch(id, Some(peer))?;
            if self.entries.get(&id).is_none_or(|row| row.proof.is_none()) {
                return Err(404);
            }
            return Ok((200, Value::Null));
        }
        let b = self.actors.binding();
        let grant = self
            .adapter
            .ask::<Grant>(json!({"op":"grant","id":b.route_id}))?;
        let historical = matches!(grant, Grant::Historical(_));
        match grant {
            Grant::Ordinary(true) => self.actors.ordinary()?,
            Grant::Ordinary(false) => return Err(404),
            Grant::Historical(scope) => {
                if !matches!(r.path.as_str(), "/v1/events" | "/v1/receipts") {
                    return Err(404);
                }
                let prior = self.entries.get(&scope.original).ok_or(404u16)?;
                if prior.proof.is_none()
                    || self.db.status(&prior.item).map_err(storage)? != State::Acknowledged
                {
                    return Err(404);
                }
                self.actors.restrict(scope, &prior.item.event)?;
            }
        }
        match r.path.as_str() {
            "/v1/capabilities" => {
                self.actors
                    .check(peer, self.actors.discovery(), Capabilities)?;
                let (direction, ops) = if role == 0 {
                    ("outbound", vec!["events", "status", "capabilities"])
                } else {
                    (
                        "inbound",
                        vec!["receipts", "facts/read", "status", "capabilities"],
                    )
                };
                self.adapter.live("grant", b.route_id)?;
                Ok((
                    200,
                    json!({"profile":b.profile,"direction":direction,"operations":ops,"mapping_pin":b.mapping_pin}),
                ))
            }
            "/v1/events" if role == 0 => {
                let event: EventData = decode(&r.body)?;
                if historical {
                    // Conceal out-of-scope events before verification or conflict lookup.
                    self.actors.check(peer, event.work(), Event)?;
                }
                self.admit(peer, event)
            }
            "/v1/receipts" if role == 1 => self.receipt(peer, decode(&r.body)?),
            "/v1/facts/read" if role == 1 => self.read(peer, decode(&r.body)?),
            path => {
                let tail = path.strip_prefix("/v1/deliveries/").ok_or(404u16)?;
                let id = Uuid::parse_str(tail).map_err(|_| 404u16)?;
                if id.to_string() != tail || role > 1 {
                    return Err(404);
                }
                let entry = self.entries.get(&id).ok_or(404u16)?;
                self.actors.check(peer, entry.item.event.work(), Status)?;
                let state = self.db.status(&entry.item).map_err(storage)?;
                self.actors.check(peer, entry.item.event.work(), Status)?;
                self.adapter.live("grant", id)?;
                Ok((200, json!({"delivery_id":id,"state":state})))
            }
        }
    }

    fn admit(&mut self, peer: &Peer, event: EventData) -> Reply {
        let id = event.delivery_id;
        if event.route != *self.actors.binding()
            || ![
                id,
                event.source_event_id,
                event.message_id,
                event.encounter_ref,
            ]
            .into_iter()
            .all(valid)
        {
            return Err(422);
        }
        let item = self
            .adapter
            .ask::<Option<Item>>(json!({"op":"verify","id":id}))?
            .ok_or(422u16)?;
        if item.event != event {
            // Untrusted edits must not poison the original. Independently verified
            // conflicts pass through ingest, which commits the durable hold.
            return Err(if self.entries.contains_key(&id) {
                409
            } else {
                422
            });
        }
        self.actors.check(peer, event.work(), Event)?;
        let mut access = self
            .actors
            .access(item.clone())
            .managed(&*self.control, self.revision);
        self.adapter.live("grant", id)?;
        self.db
            .ingest(&mut access, Fault::Normal)
            .map_err(storage)?;
        self.entries.entry(id).or_insert(Entry {
            item,
            proof: None,
            lease: None,
        });
        self.dispatch(id, None)?;
        Ok((202, json!({"delivery_id":id})))
    }

    // Only the private receiver channel can establish absence or confirm an
    // expired lease's receipt. The operator cannot supply evidence or a result.
    fn retry_lookup(&mut self, id: Uuid) -> Reply {
        let entry = self.entries.get_mut(&id).ok_or(404u16)?;
        let lease = entry.lease.as_ref().ok_or(404u16)?;
        self.adapter.live("grant", id)?;
        let guard = self.control.fence(self.revision)?;
        self.adapter.send(json!({"op":"lookup","id":id}))?;
        drop(guard);
        let evidence = self.adapter.answer::<Option<Evidence>>()?.ok_or(404u16)?;
        self.adapter.live("grant", id)?;
        let mut access = self
            .actors
            .access(entry.item.clone())
            .managed(&*self.control, self.revision);
        match evidence {
            Evidence::Receipt(p) => {
                self.db
                    .confirm_lookup(&mut access, lease, &p)
                    .map_err(storage)?;
                entry.proof = Some(p);
                entry.lease = None;
                Ok((200, Value::Null))
            }
            Evidence::Absent(absence) if absence.absent == id => {
                let state = self.db.reconcile(&mut access).map_err(storage)?;
                if matches!(state, State::Retrying | State::Held) {
                    entry.lease = None;
                }
                // The request has not dispatched anything. Never skip backoff.
                Err(404)
            }
            _ => Err(404),
        }
    }

    fn dispatch(&mut self, id: Uuid, initiating_retry: Option<&Peer>) -> Result<()> {
        let entry = self.entries.get_mut(&id).ok_or(404u16)?;
        if entry.proof.is_some() {
            return Ok(());
        }
        let access = self.actors.access(entry.item.clone());
        self.adapter.live("grant", id)?;
        self.control.check(self.revision)?;
        let operation = if entry.lease.is_some() {
            // A failed reply may have followed an irreversible receiver commit.
            // Ask for the authenticated receipt only. Never replay on uncertainty.
            "lookup"
        } else {
            if !matches!(
                self.db.status(&entry.item).map_err(storage)?,
                State::Queued | State::Retrying
            ) {
                return Ok(());
            }
            "dispatch"
        };
        self.adapter.live("grant", id)?;
        if operation == "dispatch" {
            // PostgreSQL may wait for a connection or a lease row. Take the
            // management fence at commit, after those waits, so a direct pause
            // or revocation can proceed while the claim is blocked.
            let mut claim_access = self
                .actors
                .access(entry.item.clone())
                .managed(&*self.control, self.revision);
            let claim = if initiating_retry.is_some() {
                self.db.claim_for_retry(&mut claim_access)
            } else {
                self.db.claim(&mut claim_access)
            };
            match claim {
                Ok(lease) => entry.lease = Some(lease),
                Err(Error::Held) => return Ok(()),
                Err(e) => return Err(storage(e)),
            }
        }
        let guard = self.control.fence(self.revision)?;
        if let Some(peer) = initiating_retry {
            // The operator may expire after the database claim. Check the
            // exact initiating identity again under the send fence.
            if self.actors.identify(peer)? != 3 {
                return Err(404);
            }
        }
        self.adapter.send(json!({"op":operation,"id":id}))?;
        drop(guard);
        let response = self.adapter.answer::<Option<Proof>>()?;
        self.control.check(self.revision)?;
        let proof = response.ok_or(503u16)?;
        if entry.item.proof(proof.status).map_err(storage)? != proof {
            return Err(422);
        }
        self.adapter.live("grant", id)?;
        let mut access = access.managed(&*self.control, self.revision);
        let lease = entry.lease.as_ref().ok_or(503u16)?;
        entry.proof = Some(
            self.db
                .receive(&mut access, lease, proof.status, Fault::Normal)
                .map_err(storage)?,
        );
        entry.lease = None;
        Ok(())
    }

    fn receipt(&mut self, peer: &Peer, proof: Proof) -> Reply {
        let id = proof.delivery_id;
        if !format_valid(
            &[id, proof.recipient_id, proof.route_id],
            &proof.event_sha256,
        ) || !matches!(
            proof.action.as_str(),
            "read_final_facts" | "read_corrected_facts" | "review_withdrawal"
        ) {
            return Err(422);
        }
        let entry = self.entries.get(&id).ok_or(404u16)?;
        self.actors.check(peer, entry.item.event.work(), Receipt)?;
        if entry.lease.is_some() {
            self.dispatch(id, None)?;
        }
        let entry = self.entries.get(&id).ok_or(404u16)?;
        if entry.proof.as_ref() != Some(&proof) {
            return Err(422);
        }
        self.adapter.live("grant", id)?;
        let state = self
            .db
            .reconcile(
                &mut self
                    .actors
                    .access(entry.item.clone())
                    .managed(&*self.control, self.revision),
            )
            .map_err(storage)?;
        if state == State::Acknowledged {
            let next = self.entries.values().find(|candidate| {
                candidate.item.event.encounter_ref == entry.item.event.encounter_ref
                    && entry.item.sequence.checked_add(1) == Some(candidate.item.sequence)
            });
            if let Some(successor) = next {
                self.dispatch(successor.item.event.delivery_id, None)?;
            }
        }
        Ok((204, Value::Null))
    }

    fn read(&self, peer: &Peer, q: Query) -> Reply {
        let id = q.delivery_id;
        if !format_valid(
            &[id, q.route_id, q.request_id, q.link_id, q.encounter_ref],
            &q.event_sha256,
        ) || q.purpose != "billing"
        {
            return Err(422);
        }
        let row = self.entries.get(&id).ok_or(404u16)?;
        let e = &row.item.event;
        let receipt = row.proof.as_ref().ok_or(404u16)?;
        if q.route_id != e.route.route_id
            || q.link_id != e.route.link_id
            || q.encounter_ref != e.encounter_ref
            || q.event_sha256 != receipt.event_sha256
            || matches!(e.change, Notice::Withdrawal { .. })
            || self.entries.values().any(|v| {
                v.item.event.encounter_ref == e.encounter_ref && v.item.sequence > row.item.sequence
            })
        {
            return Err(404);
        }
        let mut a = self.actors.access(row.item.clone());
        let attempt = a
            .gate
            .begin(
                peer,
                ra::Request {
                    operation: Read,
                    binding: e.route.clone(),
                    work: e.work(),
                },
            )
            .map_err(|_| 404u16)?;
        let mut a = a.managed(&*self.control, self.revision);
        self.db.consume(&mut a, q.request_id).map_err(storage)?;
        let guard = self.control.fence(self.revision)?;
        self.adapter
            .send(json!({"op":"read","id":id,"request_id":q.request_id}))?;
        drop(guard);
        let result = self.adapter.answer::<Option<Answer>>()?.ok_or(404u16)?;
        if result.request_id != q.request_id
            || result.packet.is_empty()
            || result.packet.len() % 2 != 0
            || !result.packet.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(404);
        }
        if self.db.status(&row.item).map_err(storage)? != State::Acknowledged {
            return Err(404);
        }
        self.adapter.live("release", id)?;
        a.gate
            .finish(attempt, |_| (200, json!(result)))
            .map_err(|_| 404)
    }
}

fn run() -> Option<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
    let management = TcpListener::bind(("127.0.0.1", 0)).ok()?;
    let (gateway, actors) = policy::bootstrap(&listener, &management)?;
    actors
        .check(&actors.peers[0], actors.discovery(), Capabilities)
        .ok()?;
    let actors = Arc::new(actors);
    let gateway = Arc::new(gateway);
    let control = Arc::new(Control::new(actors.clone())?);
    let server = control.clone();
    let tls = gateway.clone();
    let db = Ledger::create(&actors.peers[3], &actors.peers[4]).ok()?;
    std::thread::spawn(move || server.serve(management, tls));
    let mut exchange = Exchange {
        actors,
        control: control.clone(),
        revision: 0,
        db,
        adapter: Adapter(std::time::Instant::now()),
        entries: BTreeMap::new(),
    };
    for socket in listener.incoming() {
        let Ok((peer, mut stream, deadline)) = gateway.accept(socket.ok()?) else {
            continue;
        };
        exchange.adapter = Adapter(deadline);
        let ticket = control.begin().ok();
        let request = wire::parse(&mut stream);
        let retry = request.as_ref().is_ok_and(|r| r.path == control::RETRY);
        let response = request.and_then(|r| {
            exchange.actors.identify(&peer)?;
            exchange.revision = ticket.ok_or(404u16)?;
            control.check(exchange.revision)?;
            exchange.handle(&peer, r)
        });
        control.release(&peer, ticket, retry, response, &mut stream);
    }
    Some(())
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    if run().is_none() {
        std::process::exit(1);
    }
}
