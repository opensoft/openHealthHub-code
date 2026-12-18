use super::{nonce, Boot, Result};
use openhealthhub_durable_delivery::{Disposition, Item, Notice, Proof};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    delivery: Uuid,
    nonce: Uuid,
    consent: bool,
    finality: bool,
    revision: u64,
    source: Uuid,
    link: Uuid,
    lineage: String,
    mapping: String,
    facts: String,
    relationship: String,
    purpose: String,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Command {
    Start {
        worker: String,
        until: u64,
    },
    Fence,
    Pause,
    Resume,
    Revoke,
    Unlink,
    Retire,
    Check,
    Admit {
        item: Item,
    },
    History {
        item: Item,
        prior: Uuid,
    },
    Lease {
        delivery: Uuid,
    },
    Vote {
        delivery: Uuid,
        token: String,
    },
    Retry {
        delivery: Uuid,
        token: String,
        absent: bool,
    },
    Settle {
        token: String,
        proof: Proof,
    },
    Read(Review),
    Release(Review),
}

#[derive(Serialize, Deserialize)]
struct Job {
    item: Item,
    historical: bool,
    attempts: u8,
    eligible: u64,
    expires: u64,
    generation: u64,
    token: String,
    voted: bool,
    settled: bool,
    held: bool,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct State {
    pub generation: u64,
    pub worker: String,
    pub last: u64,
    used_keys: BTreeSet<String>,
    started: u64,
    until: u64,
    count: u8,
    fenced: bool,
    paused: bool,
    revoked: bool,
    unlinked: bool,
    predecessors: Vec<Generation>,
    retired: bool,
    jobs: Vec<Job>,
    spent: BTreeSet<Uuid>,
    pending: BTreeMap<Uuid, Review>,
}

#[derive(Serialize, Deserialize)]
struct Generation {
    number: u64,
    worker: String,
    started: u64,
    count: u8,
    fenced_at: u64,
    checkpoint: String,
}

fn ids(job: &Item) -> [Uuid; 3] {
    let e = &job.event;
    [e.delivery_id, e.message_id, e.source_event_id]
}

fn valid(id: Uuid) -> bool {
    id.get_variant() == uuid::Variant::RFC4122 && (1..=8).contains(&id.get_version_num())
}

fn answer(ok: bool) -> Value {
    json!({"ok":ok})
}

impl State {
    fn deadline(&self) -> u64 {
        self.until.min(self.started + 240000)
    }

    pub fn report(&self) -> Value {
        json!({"generation":self.generation,"started":self.started,"until":self.until,
               "prior_counts":self.predecessors.iter().rev().take(64).map(|g|g.count).collect::<Vec<_>>(),
               "chain":super::digest(&serde_json::to_vec(&self.predecessors).unwrap()),
               "deadline":self.deadline(),"count":self.count,"jobs":self.jobs.len(),
               "attempts":self.jobs.iter().map(|j|j.attempts as u64).sum::<u64>(),
               "settled":self.jobs.iter().filter(|j|j.settled).count(),"reads":self.spent.len(),
               "fenced":self.fenced,"paused":self.paused,"retired":self.retired})
    }

    pub fn limit(&self, cmd: &Command, expires: u64) -> u64 {
        match cmd {
            Command::Unlink
            | Command::Fence
            | Command::Revoke
            | Command::Retire
            | Command::Pause => expires,
            Command::Start { until, .. } => expires.min(*until),
            _ => expires.min(self.deadline()),
        }
    }

    pub fn apply(
        &mut self,
        cmd: Command,
        boot: &Boot,
        now: u64,
        checkpoint: &str,
    ) -> Result<(bool, Value)> {
        use Command::*;
        let denied = (false, answer(false));
        match cmd {
            Pause => {
                self.paused = true;
                self.pending.clear();
            }
            Retire => {
                self.retired = true;
                self.pending.clear();
            }
            Unlink => {
                self.unlinked = true;
                self.pending.clear();
            }
            Revoke => {
                self.revoked = true;
                self.pending.clear();
            }
            Fence if self.generation > 0 && !self.fenced => {
                self.predecessors.push(Generation {
                    number: self.generation,
                    worker: self.worker.clone(),
                    started: self.started,
                    count: self.count,
                    fenced_at: now,
                    checkpoint: checkpoint.to_owned(),
                });
                self.fenced = true;
                self.pending.clear();
            }
            Start { worker, until } => {
                let next_window = self.generation != 0 && self.until != until;
                if self.retired
                    || self.revoked
                    || until <= now
                    || until - now > 28_800_000
                    || (self.generation != 0 && !self.fenced)
                    || (next_window && now < self.until)
                    || !boot.key_valid(&worker)
                    || boot.roots.values().any(|k| k == &worker)
                    || self
                        .jobs
                        .iter()
                        .any(|j| j.voted && !j.settled && now < j.expires)
                    || !self.used_keys.insert(worker.clone())
                {
                    return Ok(denied);
                }
                // Only a fresh signed start after expiry can change the
                // window. A replacement cannot clear an existing pause.
                self.paused |= next_window;
                self.generation += 1;
                self.worker = worker;
                self.started = now;
                self.until = until;
                self.count = 0;
                self.fenced = false;
            }
            _ if self.generation == 0
                || self.revoked
                || self.retired
                || self.fenced
                || self.count >= 64
                || now >= self.deadline() =>
            {
                return Ok(denied)
            }
            Resume if self.paused && !self.revoked => {
                self.paused = false;
                self.count += 1;
            }
            _ if self.paused => return Ok(denied),
            operation => {
                self.count += 1;
                let outcome = self.decide(operation, boot, now)?;
                return Ok((true, outcome));
            }
        }
        Ok((true, answer(true)))
    }

    fn decide(&mut self, cmd: Command, boot: &Boot, now: u64) -> Result<Value> {
        use Command::*;
        let success = match cmd {
            Check => !self.revoked,
            Admit { item } => !self.unlinked && self.admit(boot, item, None),
            History { item, prior } => self.unlinked && self.admit(boot, item, Some(prior)),
            Lease { delivery } => {
                let generation = self.generation;
                let Some(job) = self.job(delivery) else {
                    return Ok(answer(false));
                };
                if job.attempts >= 3 || job.eligible > now || !job.token.is_empty() {
                    return Ok(answer(false));
                }
                job.attempts += 1;
                job.expires = now + 30000;
                job.token = nonce()?;
                job.generation = generation;
                return Ok(json!({"ok":true,"token":job.token}));
            }
            Vote { delivery, token } => {
                let generation = self.generation;
                let end = self.deadline();
                let Some(job) = self.job(delivery) else {
                    return Ok(answer(false));
                };
                if job.generation != generation
                    || job.token != token
                    || job.voted
                    || now >= job.expires
                {
                    return Ok(answer(false));
                }
                job.voted = true;
                // Give the native transaction only a short-lived, single vote.
                return Ok(json!({"ok":true,"expires":job.expires.min(end).min(now+1000)}));
            }
            Retry {
                delivery,
                token,
                absent,
            } => {
                let Some(job) = self.job(delivery) else {
                    return Ok(answer(false));
                };
                if !absent
                    || job.token.is_empty()
                    || job.token != token
                    || now < job.expires
                    || job.attempts >= 3
                {
                    return Ok(answer(false));
                }
                job.token.clear();
                job.voted = false;
                job.eligible = now + (1000u64 << job.attempts);
                true
            }
            Settle { token, proof } => {
                let Some(job) = self.job(proof.delivery_id) else {
                    return Ok(answer(false));
                };
                if !job.voted || token != job.token {
                    return Ok(answer(false));
                }
                if job.item.proof(Disposition::Accepted).ok().as_ref() != Some(&proof) {
                    job.held = true;
                    return Ok(answer(false));
                }
                job.settled = true;
                true
            }
            Read(request) => {
                if !self.reviewable(&request) || !self.spent.insert(request.nonce) {
                    false
                } else {
                    self.pending.insert(request.nonce, request);
                    true
                }
            }
            Release(request) => {
                self.pending.remove(&request.nonce).as_ref() == Some(&request)
                    && self.reviewable(&request)
            }
            _ => false,
        };
        Ok(answer(success))
    }

    fn job(&mut self, id: Uuid) -> Option<&mut Job> {
        self.jobs.iter_mut().find(|j| {
            j.item.event.delivery_id == id && !j.held && !j.settled && j.historical == self.unlinked
        })
    }

    fn admit(&mut self, boot: &Boot, item: Item, prior: Option<Uuid>) -> bool {
        let e = &item.event;
        let keys = ids(&item);
        if e.route != boot.binding
            || item.validate().is_err()
            || !valid(e.encounter_ref)
            || !keys.into_iter().all(valid)
            || keys.into_iter().collect::<BTreeSet<_>>().len() != 3
        {
            return false;
        }
        let mut disputed = BTreeSet::new();
        for job in &self.jobs {
            if job.item == item {
                return false;
            }
            if ids(&job.item).iter().any(|k| keys.contains(k))
                || (job.item.event.encounter_ref == e.encounter_ref
                    && item.sequence == job.item.sequence)
            {
                disputed.insert(job.item.event.encounter_ref);
            }
        }
        if !disputed.is_empty() {
            disputed.insert(e.encounter_ref);
            for job in &mut self.jobs {
                if disputed.contains(&job.item.event.encounter_ref) {
                    job.held = true;
                }
            }
            return false;
        }
        let previous = self
            .jobs
            .iter()
            .rev()
            .find(|j| j.item.event.encounter_ref == e.encounter_ref);
        if let Some(last) = previous {
            if !last.settled
                || last.held
                || item.follows(&last.item) != Ok(true)
                || prior.is_some_and(|id| {
                    !matches!(e.change, Notice::Withdrawal { .. })
                        || id != last.item.event.delivery_id
                })
            {
                return false;
            }
        } else if !matches!(e.change, Notice::Final { .. }) || item.sequence != 1 || prior.is_some()
        {
            return false;
        }
        self.jobs.push(Job {
            item,
            historical: prior.is_some(),
            attempts: 0,
            eligible: 0,
            expires: 0,
            generation: 0,
            token: String::new(),
            voted: false,
            settled: false,
            held: false,
        });
        true
    }

    fn reviewable(&self, r: &Review) -> bool {
        if self.unlinked
            || self.revoked
            || !valid(r.nonce)
            || !r.consent
            || !r.finality
            || r.facts != "2.0"
            || r.relationship != "1.0"
            || r.purpose != "billing"
        {
            return false;
        }
        let Some(j) = self
            .jobs
            .iter()
            .find(|j| j.item.event.delivery_id == r.delivery)
        else {
            return false;
        };
        let e = &j.item.event;
        j.settled
            && !j.held
            && !matches!(e.change, Notice::Withdrawal { .. })
            && e.route.link_id == r.link
            && e.route.source_id == r.source
            && e.route.mapping_pin == r.mapping
            && j.item.sequence == r.revision
            && j.item
                .proof(Disposition::Accepted)
                .is_ok_and(|proof| proof.event_sha256 == r.lineage)
            && !self.jobs.iter().any(|new| {
                new.item.event.encounter_ref == e.encounter_ref && new.item.sequence > r.revision
            })
    }
}
