use super::{Command, Item, Notice, Outcome, Proof, Role, State};
use crate::journal::{authenticated_copy, checkpoint};
use std::collections::BTreeSet;
use uuid::Uuid;

fn same<T: PartialEq>(want: Vec<&T>, observed: &[T]) -> bool {
    want.len() == observed.len() && want.iter().all(|x| observed.contains(x))
}

impl State {
    pub(super) fn restrict(&mut self, role: Role, cmd: &Command) -> Option<Outcome> {
        match (role, cmd) {
            (Role::Operator, Command::Pause {}) => {}
            (Role::Source | Role::Destination, Command::Revoke {}) => {
                self.grants.remove(&role);
                self.blocked = true;
            }
            (Role::Operator, Command::Restore {}) if self.published && self.decisions < 64 => {
                self.generation += 1;
                self.restore_copy = self
                    .checkpoint
                    .as_ref()
                    .and_then(|digest| authenticated_copy(digest).ok());
                if self.restore_copy.is_none() {
                    self.paused = true;
                    self.matched = false;
                    self.blocked = true;
                    return Some(Outcome::denied());
                }
            }
            _ => return None,
        }
        self.paused = true;
        self.matched = false;
        Some(Outcome::ok())
    }

    pub(super) fn backup(&mut self) -> Outcome {
        if let Ok(digest) = checkpoint() {
            self.checkpoint = Some(digest);
            return Outcome::ok();
        }
        Outcome::denied()
    }

    pub(super) fn consume(&mut self, delivery: Uuid, request: Uuid) -> Outcome {
        let accepted = self.jobs.iter().enumerate().any(|(i, job)| {
            let event = &job.item.event;
            !job.held
                && job.proof.is_some()
                && event.delivery_id == delivery
                && !matches!(event.change, Notice::Withdrawal { .. })
                && !self.jobs[i + 1..]
                    .iter()
                    .any(|j| j.item.event.encounter_ref == event.encounter_ref)
        });
        if accepted
            && request.get_variant() == uuid::Variant::RFC4122
            && (1..=8).contains(&request.get_version_num())
            && self.consumed.insert(request)
        {
            return Outcome::ok();
        }
        Outcome::denied()
    }

    pub(super) fn compare(
        &mut self,
        intents: Vec<Item>,
        receipts: Vec<Proof>,
        consumed: Vec<Uuid>,
        held: Vec<Uuid>,
    ) -> Outcome {
        let unsettled = self.jobs.iter().any(|j| j.proof.is_none() && !j.held);
        if !self.published || self.blocked || !self.paused || self.grants.len() != 2 || unsettled {
            return Outcome::denied();
        }
        let items = self.jobs.iter().map(|j| &j.item).collect();
        let effects = self.jobs.iter().filter_map(|j| j.proof.as_ref()).collect();
        let stops = self
            .jobs
            .iter()
            .filter(|j| j.held)
            .map(|j| &j.item.event.delivery_id)
            .collect();
        let reads = consumed.len() == self.consumed.len()
            && consumed.into_iter().collect::<BTreeSet<_>>() == self.consumed;
        self.matched =
            reads && same(items, &intents) && same(effects, &receipts) && same(stops, &held);
        if self.matched {
            Outcome::ok()
        } else {
            Outcome::denied()
        }
    }

    pub fn includes(&self, prior: &State) -> bool {
        prior.created == self.created
            && prior.boot == self.boot
            && prior.binding == self.binding
            && prior.revision < self.revision
            && prior.generation < self.generation
            && prior.decisions <= self.decisions
            && prior.consumed.is_subset(&self.consumed)
            && prior.jobs.iter().all(|old| {
                self.jobs.iter().any(|job| {
                    job.item == old.item
                        && job.attempts >= old.attempts
                        && (old.proof.is_none() || old.proof == job.proof)
                        && (!old.held || job.held)
                })
            })
    }
}
