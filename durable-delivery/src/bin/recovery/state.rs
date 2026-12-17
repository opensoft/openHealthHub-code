use super::auth::Role;
use super::{require, Result};
use openhealthhub_durable_delivery::{Item, Notice, Proof};
#[path = "reconcile.rs"]
mod reconcile;
#[path = "workers.rs"]
mod workers;
use openhealthhub_route_authorization::Binding;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use uuid::Uuid;
use workers::Lease;

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Draft {},
    Grant {},
    Publish {},
    Pause {},
    Status {},
    Revoke {},
    Backup {},
    Restore {},
    Resume {},
    Fence {
        target: Path,
    },
    Hold {
        delivery: Uuid,
    },
    Consume {
        delivery: Uuid,
        request: Uuid,
    },
    Compare {
        intents: Vec<Item>,
        receipts: Vec<Proof>,
        consumed: Vec<Uuid>,
        held: Vec<Uuid>,
    },
    Admit {
        item: Box<Item>,
    },
    Acquire {
        delivery: Uuid,
    },
    Dispatch {
        lease: Lease,
    },
    Complete {
        lease: Lease,
        proof: Proof,
    },
    Resolve {
        lease: Lease,
        proof: Proof,
    },
    Absent {
        lease: Lease,
    },
    Effect {
        lease: Lease,
    },
    Missing {
        delivery: Uuid,
        attempt: u8,
    },
    Confirm {
        proof: Proof,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Path {
    Hub,
    Direct,
}

#[derive(Serialize, Deserialize)]
struct Job {
    item: Item,
    held: bool,
    attempts: u8,
    eligible: u64,
    sent: bool,
    permitted: bool,
    lease: Option<Lease>,
    proof: Option<Proof>,
}

#[derive(Serialize, Deserialize)]
pub struct State {
    binding: Binding,
    created: u64,
    boot: String,
    last: u64,
    pub link: Option<crate::journal::Link>,
    pub revision: u64,
    pub generation: u64,
    decisions: u8,
    drafted: bool,
    published: bool,
    paused: bool,
    path: Path,
    successor: Option<Path>,
    grants: BTreeSet<Role>,
    jobs: Vec<Job>,
    consumed: BTreeSet<Uuid>,
    matched: bool,
    blocked: bool,
    pub checkpoint: Option<String>,
    #[serde(skip)]
    pub restore_copy: Option<Vec<u8>>,
    #[serde(skip)]
    deadline: Option<u64>,
}

pub struct Outcome {
    pub result: &'static str,
    lease: Option<Lease>,
    delay: Option<u64>,
}
impl Outcome {
    pub fn ready() -> Self {
        Self {
            result: "ready",
            ..Self::ok()
        }
    }
    pub fn denied() -> Self {
        Self {
            result: "denied",
            ..Self::ok()
        }
    }
    fn ok() -> Self {
        Self {
            result: "ok",
            lease: None,
            delay: None,
        }
    }
}

fn uptime() -> Result<u64> {
    let text = fs::read_to_string("/proc/uptime")?;
    let (seconds, hundredths) = text
        .split_whitespace()
        .next()
        .ok_or("time")?
        .split_once('.')
        .ok_or("time")?;
    require(hundredths.len() == 2)?;
    Ok(seconds.parse::<u64>()? * 1000 + hundredths.parse::<u64>()? * 10)
}

fn boot() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?)
}

fn ids(item: &Item) -> [Uuid; 3] {
    let e = &item.event;
    [e.delivery_id, e.message_id, e.source_event_id]
}

impl State {
    pub fn fresh(binding: Binding) -> Result<Self> {
        let created = uptime()?;
        Ok(Self {
            binding,
            created,
            boot: boot()?,
            last: created,
            link: None,
            revision: 0,
            generation: 1,
            decisions: 0,
            drafted: false,
            published: false,
            paused: true,
            path: Path::Hub,
            successor: None,
            grants: BTreeSet::new(),
            jobs: Vec::new(),
            consumed: BTreeSet::new(),
            matched: false,
            blocked: false,
            checkpoint: None,
            restore_copy: None,
            deadline: None,
        })
    }

    pub fn clock(&self) -> Result<u64> {
        let now = uptime()?;
        require(self.boot == boot()? && now >= self.last && self.last >= self.created)?;
        Ok(now)
    }

    pub fn check_commit(&self) -> Result<()> {
        let now = self.clock()?;
        require(
            now - self.last < 2000
                && now - self.created < 240000
                && self.deadline.is_none_or(|limit| now < limit),
        )
    }

    fn enabled(&self, now: u64) -> bool {
        self.published
            && !self.paused
            && self.grants.len() == 2
            && self.decisions < 64
            && now - self.created < 240000
    }

    pub fn transition_inventory(&self) -> Result<Value> {
        require(self.paused && self.published && !self.matched && !self.jobs.is_empty())?;
        require(self.decisions < 64 && self.clock()? - self.created < 240000)?;
        let checkpoint = self.checkpoint.as_deref().ok_or("missing checkpoint")?;
        crate::journal::authenticated_copy(checkpoint)?;
        let mut queued = 0;
        let mut uncertain = 0;
        let mut held = 0;
        let mut receipts = 0;
        for job in &self.jobs {
            receipts += usize::from(job.proof.is_some());
            if job.held {
                held += 1;
            } else if job.proof.is_some() {
                continue;
            } else if job.sent || job.lease.is_some() {
                uncertain += 1;
            } else {
                queued += 1;
            }
        }
        let mut messages: Vec<_> = self.jobs.iter().map(|j| j.item.event.message_id).collect();
        messages.sort_unstable();
        let messages = Sha256::digest(serde_json::to_vec(&messages)?);
        let reads = Sha256::digest(serde_json::to_vec(&self.consumed)?);
        Ok(json!({
            "messages": format!("{messages:x}"), "reads": format!("{reads:x}"),
            "generation": self.generation, "revision": self.revision,
            "decisions": self.decisions, "expires": self.created + 240000,
            "jobs": self.jobs.len(), "consumed": self.consumed.len(),
            "receipts": receipts, "held": held, "queued": queued,
            "uncertain": uncertain, "revoked": self.blocked || self.grants.len() != 2,
            "attempts": self.jobs.iter().map(|job| job.attempts).collect::<Vec<_>>(),
            "checkpoint": checkpoint
        }))
    }

    pub fn report(&self, outcome: &Outcome, challenge: &str) -> Result<Value> {
        let clock = self.clock()?;
        let retired = self.decisions >= 64 || clock - self.created >= 240000;
        let path = if self.enabled(clock) {
            match self.path {
                Path::Hub => "hub",
                Path::Direct => "direct",
            }
        } else {
            "paused"
        };
        Ok(
            json!({"result":outcome.result,"generation":self.generation,"revision":self.revision,
           "challenge":challenge,"path":path,"expires":self.created+240000,"retired":retired,"jobs":self.jobs.len(),"decisions":self.decisions,
           "lease":outcome.lease, "delay":outcome.delay, "receipts":self.jobs.iter().filter(|j|j.proof.is_some()).count(),
           "consumed":self.consumed.len(),"discrepancy":self.blocked || (self.paused && !self.matched),
           "held":self.jobs.iter().filter(|j|j.held).count()}),
        )
    }

    pub fn apply(&mut self, role: Role, cmd: Command, live: bool) -> Result<Outcome> {
        let now = self.clock()?;
        if matches!(cmd, Command::Status {}) {
            return Ok(if role == Role::Auditor {
                Outcome::ok()
            } else {
                Outcome::denied()
            });
        }
        if now - self.created >= 240000 || self.decisions >= 64 {
            return Ok(Outcome::denied());
        }
        self.revision += 1;
        self.decisions += 1;
        self.last = now;
        // Only the very next live, authenticated approver decision may resume.
        if !live || role != Role::Approver || !matches!(cmd, Command::Resume {}) {
            self.matched = false;
        }
        if let Some(action) = self.restrict(role, &cmd) {
            return Ok(action);
        }

        if !live || self.decisions >= 64 {
            return Ok(Outcome::denied());
        }
        Ok(self.authorize(role, cmd, now))
    }

    fn authorize(&mut self, role: Role, cmd: Command, now: u64) -> Outcome {
        use Role::*;
        match (role, cmd) {
            (Editor, Command::Draft {}) if !self.drafted => self.drafted = true,
            (Source | Destination, Command::Grant {})
                if self.drafted && !self.published && !self.blocked =>
            {
                self.grants.insert(role);
            }
            (Approver, Command::Publish {})
                if !self.published && !self.blocked && self.grants.len() == 2 =>
            {
                self.published = true;
                self.paused = false;
            }
            (Operator, Command::Fence { target }) if self.enabled(now) && self.path != target => {
                self.paused = true;
                self.matched = false;
                self.generation += 1;
                self.successor = Some(target);
            }
            (Operator, Command::Hold { delivery }) if self.paused => {
                let Some(job) = self
                    .jobs
                    .iter_mut()
                    .find(|j| j.item.event.delivery_id == delivery && j.proof.is_none())
                else {
                    return Outcome::denied();
                };
                job.hold();
                self.matched = false;
            }
            (Operator, Command::Backup {}) if self.enabled(now) => return self.backup(),
            (
                Operator,
                Command::Compare {
                    intents,
                    receipts,
                    consumed,
                    held,
                },
            ) => return self.compare(intents, receipts, consumed, held),
            (Approver, Command::Resume {})
                if self.paused && self.matched && !self.blocked && self.grants.len() == 2 =>
            {
                if let Some(path) = self.successor.take() {
                    self.path = path;
                }
                self.matched = false;
                self.paused = false;
            }
            (Destination, Command::Confirm { proof }) if self.published && !self.blocked => {
                return self.confirm(proof)
            }
            (Destination, Command::Consume { delivery, request }) if self.enabled(now) => {
                return self.consume(delivery, request)
            }
            (Source, Command::Admit { item }) if self.enabled(now) => return self.admit(*item),
            (r, c) if self.enabled(now) => return self.work(r, c, now),
            _ => return Outcome::denied(),
        }
        Outcome::ok()
    }

    fn admit(&mut self, item: Item) -> Outcome {
        let keys = ids(&item);
        let valid = keys.iter().chain([&item.event.encounter_ref]).all(|id| {
            id.get_variant() == uuid::Variant::RFC4122 && (1..=8).contains(&id.get_version_num())
        });
        if !valid || item.event.route != self.binding || item.validate().is_err() {
            return Outcome::denied();
        }
        let mut disputed = BTreeSet::new();
        for job in &mut self.jobs {
            if job.item == item {
                return if job.held {
                    Outcome::denied()
                } else {
                    Outcome {
                        result: "known",
                        ..Outcome::ok()
                    }
                };
            }
            if ids(&job.item)
                .iter()
                .zip(keys)
                .any(|(&left, right)| left == right)
                || (job.item.sequence == item.sequence
                    && job.item.event.encounter_ref == item.event.encounter_ref)
            {
                disputed.insert(job.item.event.encounter_ref);
            }
            if disputed.contains(&job.item.event.encounter_ref) {
                job.hold();
            }
        }
        if !disputed.is_empty() {
            return Outcome::denied();
        }
        let held = !self.follows(&item);
        self.jobs.push(Job {
            item,
            held,
            attempts: 0,
            eligible: 0,
            sent: false,
            permitted: false,
            lease: None,
            proof: None,
        });
        Outcome::ok()
    }
}
