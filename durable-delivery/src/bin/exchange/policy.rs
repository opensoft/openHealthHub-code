//! Configuration is provisioned through inherited pipes, never via HTTPS.
use crate::wire::Result;
use openhealthhub_durable_delivery::{Access, EventData, Item, Kind, Notice};
use openhealthhub_route_authorization::{
    self as ra,
    transport::{Gateway, Peer},
    Operation::*,
    Role,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    io::{self, BufRead, Read, Write},
    net::TcpListener,
    time::{Duration, Instant},
};
use uuid::Uuid;

fn input<T: DeserializeOwned>() -> Result<T> {
    let mut line = Vec::new();
    io::stdin()
        .lock()
        .take(2_200_000)
        .read_until(b'\n', &mut line)
        .map_err(|_| 503u16)?;
    if line.last() != Some(&b'\n') {
        std::process::exit(1);
    }
    serde_json::from_slice(&line).map_err(|_| 503u16)
}

fn output(q: &Value) -> Result<()> {
    let mut pipe = io::stdout().lock();
    serde_json::to_writer(&mut pipe, q).map_err(|_| 503u16)?;
    pipe.write_all(b"\n")
        .and_then(|_| pipe.flush())
        .map_err(|_| 503u16)
}

/// A late response must never be interpreted as the next authorization.
/// Retire this disposable session if the private channel stops responding.
#[derive(Clone, Copy)]
pub struct Adapter(pub Instant);
impl Adapter {
    // Publish a small reference request while the caller holds its revision guard.
    // Never keep the guard while waiting for an untrusted adapter reply.
    pub fn send(&self, q: Value) -> Result<()> {
        self.bounded(move || output(&q))
    }
    pub fn answer<T: DeserializeOwned + Send + 'static>(&self) -> Result<T> {
        self.bounded(input::<T>)
    }
    pub fn ask<T: DeserializeOwned + Send + 'static>(&self, q: Value) -> Result<T> {
        self.send(q)?;
        self.answer()
    }
    fn bounded<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        if Instant::now() >= self.0 {
            std::process::exit(1);
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let until = self.0;
        std::thread::spawn(move || {
            if Instant::now() < until {
                let _ = tx.send(work());
            }
        });
        match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(result) if Instant::now() < until => result,
            _ => std::process::exit(1),
        }
    }
    pub fn live(&self, op: &str, id: Uuid) -> Result<()> {
        if self.ask::<bool>(serde_json::json!({"op":op,"id":id}))? {
            Ok(())
        } else {
            Err(404)
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Boot {
    binding: ra::Binding,
    leaves: [[u8; 32]; 7],
    actors: [Uuid; 3],
    probe: [Uuid; 4],
    operator_lifetime: u64,
}

/// A private grant references the original delivery. No public request
/// supplies either the grant or the evidence for that delivery.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Grant {
    Ordinary(bool),
    Historical(Ended),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ended {
    pub original: Uuid,
    pub withdrawal: Uuid,
    source_event: Uuid,
    message: Uuid,
}

struct Scope {
    grant: Ended,
    prior: ra::Publication,
}

pub struct Actors {
    ended: std::sync::Mutex<Option<Scope>>,
    pub peers: Vec<Peer>,
    config: Boot,
    expires: Instant,
    operator_until: Instant,
}

pub fn bootstrap(listener: &TcpListener, management: &TcpListener) -> Option<(Gateway, Actors)> {
    let config: Boot = input().ok()?;
    if config.leaves.iter().collect::<BTreeSet<_>>().len() != 7 {
        return None;
    }
    let gateway = Gateway::from_der(
        fs::read("ca.der").ok()?,
        fs::read("server.der").ok()?,
        fs::read("server.p8").ok()?,
    )
    .ok()?;
    let expires = Instant::now() + Duration::from_secs(240);
    output(&serde_json::json!({"port":listener.local_addr().ok()?.port(),"control_port":management.local_addr().ok()?.port()})).ok()?;
    let mut peers = Vec::new();
    for expected in config.leaves {
        let peer = gateway.authenticate(listener.accept().ok()?.0).ok()?;
        if peer.fingerprint() != expected {
            return None;
        }
        peers.push(peer);
    }
    Some((
        gateway,
        Actors {
            ended: std::sync::Mutex::new(None),
            peers,
            operator_until: expires
                .min(Instant::now() + Duration::from_secs(config.operator_lifetime.min(240))),
            config,
            expires,
        },
    ))
}

impl Actors {
    pub fn live(&self) -> bool {
        Instant::now() < self.expires && self.peers.iter().all(Peer::current)
    }
    pub fn identify(&self, peer: &Peer) -> Result<usize> {
        if !peer.current() || Instant::now() >= self.expires {
            return Err(401);
        }
        self.config
            .leaves
            .iter()
            .position(|f| *f == peer.fingerprint())
            .filter(|&i| i != 3 || Instant::now() < self.operator_until)
            .ok_or(401)
    }
    pub fn binding(&self) -> &ra::Binding {
        &self.config.binding
    }
    pub fn discovery(&self) -> ra::Work {
        let [event, message, delivery, encounter] = self.config.probe;
        ra::Work {
            event,
            message,
            delivery,
            encounter,
            change: ra::Change::Final,
        }
    }
    pub fn ordinary(&self) -> Result<()> {
        if self.ended.lock().map_err(|_| 404u16)?.is_some() {
            return Err(404);
        }
        Ok(())
    }

    pub fn restrict(&self, grant: Ended, original: &EventData) -> Result<()> {
        let targets = match &original.change {
            Notice::Final { targets } | Notice::Correction { targets, .. } => targets,
            Notice::Withdrawal { .. } => return Err(404),
        };
        if original.route != *self.binding() || original.delivery_id != grant.original {
            return Err(404);
        }
        let prior = ra::Publication {
            binding: original.route.clone(),
            event: original.source_event_id,
            encounter: original.encounter_ref,
            targets: targets
                .iter()
                .map(|point| ra::Pointer {
                    reference: point.reference,
                    version: point.version,
                    kind: match point.kind {
                        Kind::Encounter => ra::Kind::Encounter,
                        Kind::Procedure => ra::Kind::Procedure,
                        Kind::Condition => ra::Kind::Condition,
                    },
                })
                .collect(),
        };
        *self.ended.lock().map_err(|_| 404u16)? = Some(Scope { grant, prior });
        Ok(())
    }

    pub fn authority(&self, known: ra::Work) -> ra::Authority {
        let b = self.binding();
        let [worker, editor, approver] = self.config.actors;
        let services = [
            (
                Role::Publisher,
                b.source_id,
                vec![Event, Status, Capabilities],
            ),
            (
                Role::Recipient,
                b.destination_id,
                vec![Receipt, Read, Status, Capabilities],
            ),
            (Role::Worker, worker, vec![Dispatch]),
            (Role::Operator, editor, vec![Retry]),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (role, subject, grants))| ra::Service {
            leaf: self.config.leaves[index],
            role,
            subject,
            grants,
            tenant: b.tenant_id,
            audience: b.route_id,
            valid_until: if role == Role::Operator {
                self.operator_until
            } else {
                self.expires
            },
            can_pause: role == Role::Operator,
            generation: 1,
        })
        .collect();
        let mut linked = false;
        let mut historical = None;
        let mut publication = None;
        if let Ok(scope) = self.ended.lock() {
            linked = scope.is_none();
            if let Some(s) = scope
                .as_ref()
                .filter(|s| s.grant.withdrawal == known.delivery)
            {
                historical = Some(ra::History {
                    binding: b.clone(),
                    original_event: s.prior.event,
                    encounter: s.prior.encounter,
                    withdrawal: s.grant.source_event,
                    message: s.grant.message,
                    delivery: s.grant.withdrawal,
                    targets: s.prior.targets.clone(),
                });
                publication = Some(s.prior.clone());
            }
        }
        ra::Authority::new(ra::Policy {
            verification: ra::Verification::new(&self.peers[0], b, &known),
            binding: b.clone(),
            known,
            issuer: self.peers[0].issuer(),
            services,
            editor,
            approver,
            source_opt_in: true,
            destination_opt_in: true,
            pilot: true,
            linked,
            valid_until: self.expires,
            historical,
            publication,
        })
    }
    pub fn access(&self, item: Item) -> Access<'_> {
        Access::verified(
            self.authority(item.event.work()),
            item,
            &self.peers[0],
            &self.peers[2],
            &self.peers[1],
            &self.peers[3],
        )
    }
    pub fn check(&self, peer: &Peer, work: ra::Work, operation: ra::Operation) -> Result<()> {
        let mut gate = self.authority(work.clone());
        let attempt = gate
            .begin(
                peer,
                ra::Request {
                    binding: self.binding().clone(),
                    operation,
                    work,
                },
            )
            .map_err(|_| 404u16)?;
        gate.finish(attempt, |_| ()).map_err(|_| 404u16)
    }
}
