use super::{Command, Item, Job, Notice, Outcome, Proof, Role, State};
use crate::auth::challenge;
use openhealthhub_durable_delivery::Disposition;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    delivery: Uuid,
    generation: u64,
    token: String,
    start: u64,
    expires: u64,
    attempt: u8,
}

impl Job {
    pub(super) fn hold(&mut self) {
        self.held = true;
        self.lease = None;
    }
    fn is_current(&self, lease: &Lease) -> bool {
        !self.held && self.proof.is_none() && self.lease.as_ref() == Some(lease)
    }
    fn claim(&mut self, generation: u64, now: u64) -> Outcome {
        if self.held
            || self.proof.is_some()
            || self.lease.is_some()
            || self.attempts >= 3
            || self.eligible > now
        {
            return Outcome::denied();
        }
        let Ok(token) = challenge() else {
            return Outcome::denied();
        };
        self.attempts += 1;
        let lease = Lease {
            delivery: self.item.event.delivery_id,
            generation,
            token,
            start: now,
            expires: now + 30000,
            attempt: self.attempts,
        };
        self.lease = Some(lease.clone());
        self.sent = false;
        self.permitted = false;
        Outcome {
            lease: Some(lease),
            ..Outcome::ok()
        }
    }

    fn accept(&mut self, proof: Proof) -> Outcome {
        if !self.sent {
            return Outcome::denied();
        }
        if self.item.proof(Disposition::Accepted).as_ref() != Ok(&proof) {
            self.hold();
            return Outcome::denied();
        }
        self.proof = Some(proof);
        self.lease = None;
        Outcome::ok()
    }

    fn absent(&mut self, now: u64) -> Outcome {
        self.lease = None;
        if self.attempts >= 3 {
            self.held = true;
            return Outcome::ok();
        }
        let delay = if self.attempts == 1 { 2 } else { 4 };
        self.eligible = now + delay * 1000;
        Outcome {
            delay: Some(delay),
            ..Outcome::ok()
        }
    }
}

impl State {
    pub(super) fn follows(&self, item: &Item) -> bool {
        let prior = self
            .jobs
            .iter()
            .rev()
            .find(|j| j.item.event.encounter_ref == item.event.encounter_ref);
        match prior {
            None => item.sequence == 1 && matches!(item.event.change, Notice::Final { .. }),
            Some(job) => !job.held && item.follows(&job.item) == Ok(true),
        }
    }
    // Only a fresh destination proof may recover a sent item across a
    // generation change. This never grants the old lease another dispatch.
    pub(super) fn confirm(&mut self, proof: Proof) -> Outcome {
        let Some(job) = self.jobs.iter_mut().find(|job| {
            job.sent
                && !job.held
                && job.proof.is_none()
                && job.item.event.delivery_id == proof.delivery_id
        }) else {
            return Outcome::denied();
        };
        job.accept(proof)
    }

    fn missing(&mut self, id: Uuid, attempt: u8, now: u64) -> Outcome {
        let Some(job) = self.jobs.iter_mut().find(|job| {
            !job.held
                && job.proof.is_none()
                && job.item.event.delivery_id == id
                && job.lease.as_ref().is_some_and(|l| {
                    l.attempt == attempt && l.generation == self.generation && now >= l.expires
                })
        }) else {
            return Outcome::denied();
        };
        job.absent(now)
    }

    fn acquire(&mut self, id: Uuid, now: u64) -> Outcome {
        if self
            .jobs
            .iter()
            .filter(|j| j.lease.as_ref().is_some_and(|l| l.expires > now))
            .count()
            >= 2
        {
            return Outcome::denied();
        }
        let Some(index) = self
            .jobs
            .iter()
            .position(|j| j.item.event.delivery_id == id)
        else {
            return Outcome::denied();
        };
        let encounter = self.jobs[index].item.event.encounter_ref;
        if self.jobs[..index]
            .iter()
            .any(|j| j.item.event.encounter_ref == encounter && (j.held || j.proof.is_none()))
        {
            return Outcome::denied();
        }
        self.jobs[index].claim(self.generation, now)
    }

    fn use_lease(
        &mut self,
        lease: Lease,
        now: u64,
        fresh: bool,
        act: impl FnOnce(&mut Job) -> Outcome,
    ) -> Outcome {
        if self.generation != lease.generation || (fresh && now >= lease.expires) {
            return Outcome::denied();
        }
        let Some(job) = self.jobs.iter_mut().find(|j| j.is_current(&lease)) else {
            return Outcome::denied();
        };
        if fresh {
            self.deadline = Some(lease.expires)
        }
        act(job)
    }

    pub(super) fn work(&mut self, role: Role, cmd: Command, now: u64) -> Outcome {
        let sender = match self.path {
            super::Path::Hub => Role::Worker,
            super::Path::Direct => Role::Direct,
        };
        match (role, cmd) {
            (actor, Command::Acquire { delivery }) if actor == sender => {
                self.acquire(delivery, now)
            }
            (actor, Command::Dispatch { lease }) if actor == sender => {
                self.use_lease(lease, now, true, |job| {
                    if job.sent {
                        return Outcome::denied();
                    }
                    job.sent = true;
                    Outcome::ok()
                })
            }
            (Role::Destination, Command::Effect { lease }) => {
                self.use_lease(lease, now, true, |job| {
                    if !job.sent || job.permitted {
                        return Outcome::denied();
                    }
                    job.permitted = true;
                    Outcome::ok()
                })
            }
            (Role::Destination, Command::Missing { delivery, attempt }) => {
                self.missing(delivery, attempt, now)
            }
            (Role::Destination, Command::Complete { lease, proof }) => {
                self.use_lease(lease, now, true, |job| job.accept(proof))
            }
            (Role::Destination, Command::Resolve { lease, proof }) => {
                self.use_lease(lease, now, false, |job| job.accept(proof))
            }
            (Role::Destination, Command::Absent { lease }) if now >= lease.expires => {
                self.use_lease(lease, now, false, |job| job.absent(now))
            }
            _ => Outcome::denied(),
        }
    }
}
