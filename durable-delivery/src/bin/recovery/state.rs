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
use std::collections::BTreeSet;
use std::fs;
use uuid::Uuid;
use workers::Lease;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Draft,
    Grant,
    Publish,
    Pause,
    Status,
    Revoke,
    Backup,
    Restore,
    Resume,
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
}

#[derive(Serialize, Deserialize)]
struct Job {
    item: Item,
    held: bool,
    attempts: u8,
    eligible: u64,
    sent: bool,
    lease: Option<Lease>,
    proof: Option<Proof>,
}

#[derive(Serialize, Deserialize)]
pub struct State {
    binding: Binding,
    created: u64,
    boot: String,
    last: u64,
    pub revision: u64,
    pub generation: u64,
    decisions: u8,
    drafted: bool,
    published: bool,
    paused: bool,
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
            revision: 0,
            generation: 1,
            decisions: 0,
            drafted: false,
            published: false,
            paused: true,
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

    pub fn report(&self, outcome: &Outcome, challenge: &str) -> Result<Value> {
        let path = if self.enabled(self.clock()?) {
            "hub"
        } else {
            "paused"
        };
        Ok(
            json!({"result":outcome.result,"generation":self.generation,"revision":self.revision,
           "challenge":challenge,"path":path,"jobs":self.jobs.len(),"decisions":self.decisions,
           "lease":outcome.lease, "delay":outcome.delay, "receipts":self.jobs.iter().filter(|j|j.proof.is_some()).count(),
           "consumed":self.consumed.len(),"discrepancy":self.blocked || (self.paused && !self.matched),
           "held":self.jobs.iter().filter(|j|j.held).count()}),
        )
    }

    pub fn apply(&mut self, role: Role, cmd: Command, live: bool) -> Result<Outcome> {
        let now = self.clock()?;
        if matches!(cmd, Command::Status) {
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
        if matches!(cmd, Command::Compare { .. }) {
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
            (Editor, Command::Draft) if !self.drafted => self.drafted = true,
            (Source | Destination, Command::Grant)
                if self.drafted && !self.published && !self.blocked =>
            {
                self.grants.insert(role);
            }
            (Approver, Command::Publish)
                if !self.published && !self.blocked && self.grants.len() == 2 =>
            {
                self.published = true;
                self.paused = false;
            }
            (Operator, Command::Backup) if self.enabled(now) => return self.backup(),
            (
                Operator,
                Command::Compare {
                    intents,
                    receipts,
                    consumed,
                    held,
                },
            ) => return self.compare(intents, receipts, consumed, held),
            (Approver, Command::Resume)
                if self.paused && self.matched && !self.blocked && self.grants.len() == 2 =>
            {
                self.matched = false;
                self.paused = false;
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
        let mut conflict = false;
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
                job.held = true;
                conflict = true;
            }
        }
        if conflict {
            return Outcome::denied();
        }
        let held = !self.follows(&item);
        self.jobs.push(Job {
            item,
            held,
            attempts: 0,
            eligible: 0,
            sent: false,
            lease: None,
            proof: None,
        });
        Outcome::ok()
    }
}
