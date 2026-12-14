//! Disposable single-route v1 pilot. Only the adapter owns native identities and facts.
mod policy;
mod wire;
use openhealthhub_durable_delivery::{Error, EventData, Fault, Item, Ledger, Notice, Proof, State};
use openhealthhub_route_authorization::{self as ra, transport::Peer, Operation::*};
use policy::{ask, Actors};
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

struct Entry {
    item: Item,
    proof: Option<Proof>,
}

struct Exchange {
    actors: Actors,
    db: Ledger,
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

fn live(op: &str, id: Uuid) -> Result<()> {
    if ask::<bool>(json!({"op":op,"id":id}))? {
        Ok(())
    } else {
        Err(404)
    }
}

impl Exchange {
    fn handle(&mut self, peer: &Peer, r: wire::Request) -> Reply {
        let role = self.actors.identify(peer)?;
        let b = self.actors.binding();
        live("grant", b.route_id)?;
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
                Ok((
                    200,
                    json!({"profile":b.profile,"direction":direction,"operations":ops,"mapping_pin":b.mapping_pin}),
                ))
            }
            "/v1/events" if role == 0 => self.admit(peer, decode(&r.body)?),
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
        if self
            .entries
            .get(&id)
            .is_some_and(|old| old.item.event != event)
        {
            return Err(409);
        }
        let item = ask::<Option<Item>>(json!({"op":"verify","id":id}))?.ok_or(422u16)?;
        if item.event != event {
            return Err(422);
        }
        self.actors.check(peer, event.work(), Event)?;
        let mut access = self.actors.access(item.clone());
        live("grant", id)?;
        self.db
            .ingest(&mut access, Fault::Normal)
            .map_err(storage)?;
        let entry = self
            .entries
            .entry(id)
            .or_insert(Entry { item, proof: None });
        // A repeat cannot reapply a receiver action. A lost answer leaves the lease
        // fenced for reconciliation, never a speculative second dispatch.
        if self.db.status(&entry.item).map_err(storage)? == State::Queued {
            live("grant", id)?;
            match self.db.claim(&mut access) {
                Ok(lease) => {
                    let proof =
                        ask::<Option<Proof>>(json!({"op":"dispatch","id":id}))?.ok_or(503u16)?;
                    if entry.item.proof(proof.status).map_err(storage)? != proof {
                        return Err(422);
                    }
                    live("grant", id)?;
                    entry.proof = Some(
                        self.db
                            .receive(&mut access, &lease, proof.status, Fault::Normal)
                            .map_err(storage)?,
                    );
                }
                Err(Error::Held) => {}
                Err(e) => return Err(storage(e)),
            }
        }
        Ok((202, json!({"delivery_id":id})))
    }

    fn receipt(&self, peer: &Peer, proof: Proof) -> Reply {
        let id = proof.delivery_id;
        let entry = self.entries.get(&id).ok_or(404u16)?;
        self.actors.check(peer, entry.item.event.work(), Receipt)?;
        if entry.proof.as_ref() != Some(&proof) {
            return Err(422);
        }
        live("grant", id)?;
        self.db
            .reconcile(&mut self.actors.access(entry.item.clone()))
            .map_err(storage)?;
        Ok((204, Value::Null))
    }

    fn read(&self, peer: &Peer, q: Query) -> Reply {
        let id = q.delivery_id;
        let row = self.entries.get(&id).ok_or(404u16)?;
        let e = &row.item.event;
        let receipt = row.proof.as_ref().ok_or(404u16)?;
        if !valid(q.request_id) || q.purpose != "billing" {
            return Err(422);
        }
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
        self.db.consume(&mut a, q.request_id).map_err(storage)?;
        let result = ask::<Option<Answer>>(json!({"op":"read","id":id,"request_id":q.request_id}))?
            .ok_or(404u16)?;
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
        live("release", id)?;
        a.gate
            .finish(attempt, |_| (200, json!(result)))
            .map_err(|_| 404)
    }
}

fn run() -> Option<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
    let (gateway, actors) = policy::bootstrap(&listener)?;
    let db = Ledger::create(&actors.peers[3], &actors.peers[4]).ok()?;
    let mut exchange = Exchange {
        actors,
        db,
        entries: BTreeMap::new(),
    };
    for socket in listener.incoming() {
        let Ok((peer, mut stream)) = gateway.accept(socket.ok()?) else {
            continue;
        };
        let response = wire::parse(&mut stream).and_then(|r| exchange.handle(&peer, r));
        let _ = wire::reply(&mut stream, response);
    }
    Some(())
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    if run().is_none() {
        std::process::exit(1);
    }
}
