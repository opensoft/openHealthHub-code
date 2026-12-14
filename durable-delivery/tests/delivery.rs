#[path = "../../route-authorization/tests/common/mod.rs"]
mod common;
use common::Lab;
use openhealthhub_durable_delivery::*;
use openhealthhub_route_authorization::{self as ra, transport::Peer, Binding, Operation::*, Role};
use std::{
    sync::Barrier,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;
use Fault::*;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(0xaaaaaaaa_aaaa_4aaa_8aaa_000000000000 + n)
}
fn event(seq: u64) -> Item {
    let n = seq as u128 * 10;
    let target = |v| Target {
        kind: Kind::Condition,
        reference: id(12),
        version: v,
    };
    let change = match seq {
        1 => Notice::Final {
            targets: vec![target(1)],
        },
        2 => Notice::Correction {
            previous: vec![target(1)],
            targets: vec![target(2)],
        },
        _ => Notice::Withdrawal {
            reason: "withdrawn".into(),
            targets: vec![target(2)],
        },
    };
    Item {
        sequence: seq,
        event: EventData {
            route: Binding {
                tenant_id: id(1),
                route_id: id(2),
                source_id: id(3),
                destination_id: id(4),
                link_id: id(5),
                profile: "openchart-billing-v1".into(),
                purpose: "billing".into(),
                facts_pin: "716d24015cb1a25455241f54681435ee1b79bad0bc028c3438e1710b4317da73"
                    .into(),
                link_pin: "82d87592de7101a5aa0ac4a4c926a4c5ebced906f48508ca4961685905f600a3".into(),
                mapping_pin: "b29b3169874e0e5a372c8af6e90874ef360c635d81a443667d8891a5ee01168b"
                    .into(),
            },
            encounter_ref: id(9),
            source_event_id: id(100 + n),
            message_id: id(101 + n),
            delivery_id: id(102 + n),
            change,
        },
    }
}
struct Actors {
    publisher: Peer,
    worker: Peer,
    recipient: Peer,
    editor: Peer,
    approver: Peer,
}
impl Actors {
    fn fresh() -> Self {
        let lab = Lab::new();
        let leaf = |label| lab.connect(Some(lab.leaf(label))).unwrap();
        let people = Self {
            publisher: leaf("source.test"),
            worker: leaf("worker.test"),
            recipient: leaf("recipient.test"),
            editor: leaf("editor.test"),
            approver: leaf("approver.test"),
        };
        assert_eq!(people.publisher.issuer(), lab.issuer());
        people
    }
    fn db(&self) -> Ledger {
        Ledger::create(&self.editor, &self.approver).unwrap()
    }
    fn grant(&self, item: Item) -> Access<'_> {
        let b = item.event.route.clone();
        let work = item.event.work();
        let until = Instant::now() + Duration::from_secs(180);
        let services = [
            (&self.publisher, Role::Publisher, b.source_id, vec![Event]),
            (&self.worker, Role::Worker, id(31), vec![Dispatch]),
            (
                &self.recipient,
                Role::Recipient,
                b.destination_id,
                vec![Receipt, Read],
            ),
            (&self.editor, Role::Operator, id(32), vec![Retry]),
        ]
        .into_iter()
        .map(|(peer, role, subject, grants)| ra::Service {
            subject,
            role,
            grants,
            tenant: b.tenant_id,
            audience: b.route_id,
            leaf: peer.fingerprint(),
            generation: 1,
            can_pause: role == Role::Operator,
            valid_until: until,
        })
        .collect();
        let gate = ra::Authority::new(ra::Policy {
            verification: ra::Verification::new(&self.publisher, &b, &work),
            binding: b,
            issuer: self.publisher.issuer(),
            services,
            editor: id(32),
            approver: id(33),
            source_opt_in: true,
            destination_opt_in: true,
            pilot: true,
            linked: true,
            valid_until: until,
            known: work,
            historical: None,
            publication: None,
        });
        Access::verified(
            gate,
            item,
            &self.publisher,
            &self.worker,
            &self.recipient,
            &self.editor,
        )
    }
}
fn queued(db: &Ledger, a: &mut Access) {
    db.source(a, Normal).unwrap();
    let original = a.item.event.delivery_id;
    assert_eq!(db.sweep(a, Normal), Ok(original));
}
fn accept(db: &Ledger, a: &mut Access) {
    let lease = db.claim(a).unwrap();
    let proof = db
        .receive(a, &lease, Disposition::Accepted, Normal)
        .unwrap();
    db.record(a, &lease, &proof).unwrap();
}

#[test]
fn dd1_source_change_and_sweep_survive_interruption() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    assert_eq!(db.source(&mut a, BeforeCommit), Err(Error::Interrupted));
    assert_eq!(db.count("source"), 0);
    assert_eq!(db.sweep(&mut a, Normal), Err(Error::Missing));
    assert_eq!(db.source(&mut a, AfterCommit), Err(Error::Interrupted));
    assert_eq!(db.count("source"), 1);
    assert_eq!(db.count("delivery"), 0);
    assert_eq!(db.sweep(&mut a, Normal), Ok(id(112)));
    assert_eq!(db.sweep(&mut a, Normal), Ok(id(112)));
    assert_eq!(db.count("outbox"), 1);
}

#[test]
fn dd1_hub_never_acknowledges_an_uncommitted_delivery() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    assert_eq!(db.ingest(&mut a, BeforeCommit), Err(Error::Interrupted));
    for table in ["ingestion", "delivery", "outbox"] {
        assert_eq!(db.count(table), 0)
    }
    assert_eq!(db.ingest(&mut a, AfterCommit), Err(Error::Interrupted));
    assert_eq!(db.ingest(&mut a, Normal), Ok(id(112)));
    for table in ["ingestion", "delivery", "outbox"] {
        assert_eq!(db.count(table), 1)
    }
    assert!(db.encrypted(&a.item));
}

#[test]
fn dd1_raced_duplicates_and_conflicts_preserve_the_first_record() {
    for conflicting in [false, true] {
        let actors = Actors::fresh();
        let db = actors.db();
        let barrier = Barrier::new(2);
        let left = event(1);
        let mut right = left.clone();
        if conflicting {
            right.event.encounter_ref = id(44)
        }
        let submit = |e| {
            let mut a = actors.grant(e);
            barrier.wait();
            db.ingest(&mut a, Normal)
        };
        let (x, y) = thread::scope(|s| {
            let h = s.spawn(|| submit(left));
            let y = submit(right);
            (h.join().unwrap(), y)
        });
        assert_eq!(db.count("outbox"), 1);
        if conflicting {
            assert!(matches!(
                (x, y),
                (Ok(_), Err(Error::Conflict)) | (Err(Error::Conflict), Ok(_))
            ));
            let mut original = event(1);
            if y.is_ok() {
                original.event.encounter_ref = id(44)
            }
            assert_eq!(db.status(&original).unwrap(), State::Held);
            assert!(db.claim(&mut actors.grant(original)).is_err());
        } else {
            assert_eq!((x, y), (Ok(id(112)), Ok(id(112))))
        }
    }
}

#[test]
fn dd1_independent_recipients_and_changed_binding() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let mut other = event(1);
    other.event.route.route_id = id(50);
    other.event.route.destination_id = id(51);
    other.event.route.link_id = id(52);
    other.event.message_id = id(53);
    other.event.delivery_id = id(54);
    let mut b = actors.grant(other);
    queued(&db, &mut b);
    assert_eq!(
        (
            db.count("ingestion"),
            db.count("delivery"),
            db.count("outbox")
        ),
        (1, 2, 2)
    );
    let mut changed = event(1);
    changed.event.route.link_id = id(60);
    assert_eq!(
        db.ingest(&mut actors.grant(changed), Normal),
        Err(Error::Conflict)
    );
    assert_eq!(db.status(&a.item).unwrap(), State::Held);
    accept(&db, &mut b);
    assert_eq!(db.status(&b.item).unwrap(), State::Acknowledged);
}

#[test]
fn dd1_different_event_cannot_reuse_a_message_or_delivery() {
    for message in [true, false] {
        let actors = Actors::fresh();
        let db = actors.db();
        let mut a = actors.grant(event(1));
        queued(&db, &mut a);
        let mut other = event(2);
        if message {
            other.event.message_id = id(111)
        } else {
            other.event.delivery_id = id(112)
        }
        assert_eq!(
            db.ingest(&mut actors.grant(other), Normal),
            Err(Error::Conflict)
        );
        assert_eq!(db.count("delivery"), 1);
        assert_eq!(db.status(&a.item).unwrap(), State::Held);
    }
}

#[test]
fn dd2_ancestry_and_independent_progress() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    let mut b = actors.grant(event(2));
    queued(&db, &mut a);
    queued(&db, &mut b);
    let first = db.claim(&mut a).unwrap();
    assert!(db.claim(&mut b).is_err());
    let mut independent = event(1);
    independent.event.encounter_ref = id(600);
    independent.event.source_event_id = id(601);
    independent.event.delivery_id = id(602);
    independent.event.message_id = id(603);
    let mut c = actors.grant(independent);
    queued(&db, &mut c);
    accept(&db, &mut c);
    let receipt = db
        .receive(&mut a, &first, Disposition::Accepted, Normal)
        .unwrap();
    db.record(&mut a, &first, &receipt).unwrap();
    accept(&db, &mut b);
    let mut d = actors.grant(event(3));
    queued(&db, &mut d);
    accept(&db, &mut d);
    assert_eq!(db.count("effect"), 4);
}

#[test]
fn dd2_gap_and_wrong_versions_stay_held() {
    for missing in [true, false] {
        let actors = Actors::fresh();
        let db = actors.db();
        let mut bad = event(2);
        if !missing {
            let mut a = actors.grant(event(1));
            queued(&db, &mut a);
            accept(&db, &mut a);
            if let Notice::Correction { previous, targets } = &mut bad.event.change {
                previous[0].reference = id(15);
                targets[0].reference = id(15);
            }
        }
        let mut b = actors.grant(bad);
        queued(&db, &mut b);
        assert!(db.claim(&mut b).is_err());
        assert_eq!(db.status(&b.item).unwrap(), State::Held);
    }
}

#[test]
fn dd2_lease_deadline_rejects_a_late_commit() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let lease = db.claim(&mut a).unwrap();
    let proof = db
        .receive(&mut a, &lease, Disposition::Accepted, Normal)
        .unwrap();
    db.advance(30).unwrap();
    assert!(db.record(&mut a, &lease, &proof).is_err());
    assert!(db.claim(&mut a).is_err());
    assert_eq!(db.reconcile(&mut a).unwrap(), State::Acknowledged);
    assert_eq!(db.count("effect"), 1);
}

#[test]
fn dd2_absence_backoff_and_three_attempt_budget() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let mut last = 0;
    for delay in [2, 4, 0] {
        let lease = db.claim(&mut a).unwrap();
        assert!(lease.token() > last);
        last = lease.token();
        db.advance(30).unwrap();
        assert!(db.claim(&mut a).is_err());
        assert!(db
            .receive(&mut a, &lease, Disposition::Accepted, Normal)
            .is_err());
        let s = db.reconcile(&mut a).unwrap();
        if delay == 0 {
            assert_eq!(s, State::Held);
            break;
        }
        assert_eq!(s, State::Retrying);
        db.advance(delay - 1).unwrap();
        assert!(db.claim(&mut a).is_err());
        db.advance(1).unwrap();
    }
    db.advance(60).unwrap();
    assert!(db.claim(&mut a).is_err());
    assert_eq!(db.count("effect"), 0);
}

#[test]
fn dd2_pause_and_authority_outage_deny_release() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let lease = db.claim(&mut a).unwrap();
    a.gate.availability(false, true);
    assert!(db
        .receive(&mut a, &lease, Disposition::Accepted, Normal)
        .is_err());
    a.gate.availability(true, true);
    a.gate.pause(&actors.editor).unwrap();
    assert!(db
        .receive(&mut a, &lease, Disposition::Accepted, Normal)
        .is_err());
    assert_eq!(db.count("effect"), 0);
}

#[test]
fn dd3_lost_reply_and_inbox_rollback() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let lease = db.claim(&mut a).unwrap();
    assert!(matches!(
        db.receive(&mut a, &lease, Disposition::Accepted, BeforeCommit),
        Err(Error::Interrupted)
    ));
    assert_eq!((db.count("inbox"), db.count("effect")), (0, 0));
    assert!(matches!(
        db.receive(&mut a, &lease, Disposition::Accepted, AfterCommit),
        Err(Error::Interrupted)
    ));
    assert_eq!((db.count("inbox"), db.count("effect")), (1, 1));
    assert!(db.claim(&mut a).is_err());
    for _ in 0..2 {
        assert_eq!(db.reconcile(&mut a).unwrap(), State::Acknowledged)
    }
    assert_eq!(db.count("effect"), 1);
}

#[test]
fn dd3_receipt_must_match_and_success_cannot_regress() {
    let actors = Actors::fresh();
    for field in 0..5 {
        let db = actors.db();
        let mut a = actors.grant(event(1));
        queued(&db, &mut a);
        let l = db.claim(&mut a).unwrap();
        let receipt = db
            .receive(&mut a, &l, Disposition::Accepted, Normal)
            .unwrap();
        let mut wrong = receipt.clone();
        match field {
            0 => wrong.recipient_id = id(77),
            1 => wrong.route_id = id(77),
            2 => wrong.delivery_id = id(77),
            3 => wrong.action = "review_withdrawal".into(),
            _ => wrong.event_sha256 = "0".repeat(64),
        }
        assert_eq!(db.record(&mut a, &l, &wrong), Err(Error::Conflict));
        assert_eq!(db.status(&a.item).unwrap(), State::Held);
        assert_eq!(db.reconcile(&mut a).unwrap(), State::Acknowledged);
        let mut bad = receipt.clone();
        bad.status = Disposition::Retry;
        assert!(db.record(&mut a, &l, &bad).is_err());
        assert_eq!(db.status(&a.item).unwrap(), State::Acknowledged);
    }
}

#[test]
fn dd3_unavailable_or_wrong_recipient_never_proves_absence() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let l = db.claim(&mut a).unwrap();
    a.recipient = &actors.worker;
    assert!(db
        .receive(&mut a, &l, Disposition::Accepted, Normal)
        .is_err());
    db.advance(30).unwrap();
    assert!(db.reconcile(&mut a).is_err());
    a.recipient = &actors.recipient;
    db.online(PeerStore::Receiver, false).unwrap();
    assert!(db.reconcile(&mut a).is_err());
    assert!(db.claim(&mut a).is_err());
    db.online(PeerStore::Receiver, true).unwrap();
    assert_eq!(db.reconcile(&mut a).unwrap(), State::Retrying);
    db.advance(2).unwrap();
    accept(&db, &mut a);
    assert_eq!(db.count("effect"), 1);
}

#[test]
fn dd3_nonterminal_dispositions_do_not_release_work() {
    for (seq, answer) in [(2, Disposition::Retry), (3, Disposition::Reconcile)] {
        let actors = Actors::fresh();
        let db = actors.db();
        for n in 1..seq {
            let mut a = actors.grant(event(n));
            queued(&db, &mut a);
            accept(&db, &mut a)
        }
        let mut a = actors.grant(event(seq));
        queued(&db, &mut a);
        let l = db.claim(&mut a).unwrap();
        let response = db.receive(&mut a, &l, answer, Normal).unwrap();
        db.record(&mut a, &l, &response).unwrap();
        assert_eq!(db.status(&a.item).unwrap(), State::Held);
        assert_eq!(db.reconcile(&mut a).unwrap(), State::Held);
        assert!(db.claim(&mut a).is_err());
    }
}

#[test]
fn dd4_stale_backup_recovers_one_effect_and_requires_fresh_approval() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let l = db.claim(&mut a).unwrap();
    let backup = db.backup().unwrap();
    let proof = db
        .receive(&mut a, &l, Disposition::Accepted, Normal)
        .unwrap();
    db.record(&mut a, &l, &proof).unwrap();
    db.consume(&mut a, id(200)).unwrap();
    let next = Actors::fresh();
    db.restore(&backup, &next.editor, &next.approver).unwrap();
    let mut b = next.grant(event(1));
    assert!(db.record(&mut a, &l, &proof).is_err());
    assert!(db.resume(&mut b, &next.approver).is_err());
    db.compare().unwrap();
    assert_eq!(db.status(&b.item).unwrap(), State::Acknowledged);
    assert!(db.resume(&mut b, &next.editor).is_err());
    assert!(db.resume(&mut a, &actors.approver).is_err());
    db.resume(&mut b, &next.approver).unwrap();
    assert!(db.consume(&mut b, id(200)).is_err());
    assert!(db.ingest(&mut a, Normal).is_err());
    assert_eq!(db.ingest(&mut b, Normal), Ok(id(112)));
    assert_eq!(db.count("effect"), 1);
}

#[test]
fn dd4_revocation_survives_stale_snapshot_and_reissued_identity() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    let snapshot = db.backup().unwrap();
    queued(&db, &mut a);
    accept(&db, &mut a);
    db.revoke(&a.item).unwrap();
    let next = Actors::fresh();
    db.restore(&snapshot, &next.editor, &next.approver).unwrap();
    db.compare().unwrap();
    let mut b = next.grant(event(1));
    assert!(db.resume(&mut b, &next.approver).is_err());
    assert!(db.ingest(&mut b, Normal).is_err());
    assert_eq!(db.status(&b.item).unwrap(), State::Acknowledged);
    assert_eq!(db.count("effect"), 1);
}

#[test]
fn dd4_missing_peer_or_disagreement_blocks_even_approved_resume() {
    for problem in [PeerStore::Source, PeerStore::Receiver, PeerStore::Witness] {
        let actors = Actors::fresh();
        let db = actors.db();
        let mut a = actors.grant(event(1));
        queued(&db, &mut a);
        let snapshot = db.backup().unwrap();
        accept(&db, &mut a);
        let next = Actors::fresh();
        db.restore(&snapshot, &next.editor, &next.approver).unwrap();
        if problem == PeerStore::Witness {
            db.break_history().unwrap()
        } else {
            db.online(problem, false).unwrap()
        }
        assert!(db.compare().is_err());
        let mut b = next.grant(event(1));
        assert!(db.resume(&mut b, &next.approver).is_err());
        assert!(db.claim(&mut b).is_err());
        assert_eq!(db.count("effect"), 1);
    }
}

#[test]
fn dd4_old_or_foreign_backup_cannot_grant_authority() {
    let actors = Actors::fresh();
    let db = actors.db();
    let other = actors.db();
    let snapshot = db.backup().unwrap();
    let next = Actors::fresh();
    assert!(other
        .restore(&snapshot, &next.editor, &next.approver)
        .is_err());
    assert!(db
        .restore(&snapshot, &actors.editor, &actors.approver)
        .is_err());
}

#[test]
fn dd1_conflict_before_sweep_fences_the_unsent_intent() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    db.source(&mut a, Normal).unwrap();
    let mut changed = event(1);
    changed.event.encounter_ref = id(55);
    assert_eq!(
        db.source(&mut actors.grant(changed), Normal),
        Err(Error::Conflict)
    );
    assert!(db.sweep(&mut a, Normal).is_err());
    assert!(db.ingest(&mut a, Normal).is_err());
    assert_eq!(db.count("delivery"), 0);
}

#[test]
fn dd1_disputed_source_fences_all_destinations() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let mut other = event(1);
    other.event.route.route_id = id(50);
    other.event.route.destination_id = id(51);
    other.event.route.link_id = id(52);
    other.event.message_id = id(53);
    other.event.delivery_id = id(54);
    let mut b = actors.grant(other.clone());
    queued(&db, &mut b);
    other.event.encounter_ref = id(55);
    assert_eq!(
        db.ingest(&mut actors.grant(other), Normal),
        Err(Error::Conflict)
    );
    assert!(db.claim(&mut b).is_err());
    assert!(db.claim(&mut a).is_err());
}

#[test]
fn dd2_disputed_ancestor_invalidates_inflight_successor() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    accept(&db, &mut a);
    let mut b = actors.grant(event(2));
    queued(&db, &mut b);
    let l = db.claim(&mut b).unwrap();
    let mut conflict = event(1);
    conflict.event.message_id = id(55);
    assert_eq!(
        db.ingest(&mut actors.grant(conflict), Normal),
        Err(Error::Conflict)
    );
    assert!(db
        .receive(&mut b, &l, Disposition::Accepted, Normal)
        .is_err());
    assert_eq!(db.count("effect"), 1);
}

#[test]
fn dd2_leases_are_not_transferable_across_tenants() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut b = event(1);
    b.event.route.tenant_id = id(66);
    let mut b = actors.grant(b);
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    queued(&db, &mut b);
    db.advance(10).unwrap();
    let old = db.claim(&mut a).unwrap();
    let own = db.claim(&mut b).unwrap();
    assert!(db
        .receive(&mut b, &old, Disposition::Accepted, Normal)
        .is_err());
    db.receive(&mut b, &own, Disposition::Accepted, Normal)
        .unwrap();
}

#[test]
fn dd4_approval_cannot_follow_a_changed_link() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let snap = db.backup().unwrap();
    let next = Actors::fresh();
    db.restore(&snap, &next.editor, &next.approver).unwrap();
    db.compare().unwrap();
    let mut fresh = next.grant(event(1));
    db.resume(&mut fresh, &next.approver).unwrap();
    let mut change = event(2);
    change.event.route.link_id = id(900);
    assert!(db.source(&mut next.grant(change), Normal).is_err());
}

#[test]
fn dd4_approval_expires_when_recovery_witness_is_lost() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let snap = db.backup().unwrap();
    let next = Actors::fresh();
    db.restore(&snap, &next.editor, &next.approver).unwrap();
    db.compare().unwrap();
    let mut fresh = next.grant(event(1));
    db.resume(&mut fresh, &next.approver).unwrap();
    db.online(PeerStore::Witness, false).unwrap();
    db.online(PeerStore::Witness, true).unwrap();
    assert!(db.claim(&mut fresh).is_err());
    db.compare().unwrap();
    db.resume(&mut fresh, &next.approver).unwrap();
    db.claim(&mut fresh).unwrap();
}

#[test]
fn dd4_receipt_grant_alone_cannot_consume_a_read() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    accept(&db, &mut a);
    a.gate.update(|p| {
        p.services
            .iter_mut()
            .for_each(|s| s.grants.retain(|v| *v != Read))
    });
    assert!(db.consume(&mut a, id(201)).is_err());
}

#[test]
fn dd3_receipt_reuses_canonical_v1_digest() {
    use sha2::{Digest, Sha256};
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let l = db.claim(&mut a).unwrap();
    let p = db
        .receive(&mut a, &l, Disposition::Accepted, Normal)
        .unwrap();
    let value = serde_json::to_value(&a.item.event).unwrap();
    assert_eq!(value["change"]["targets"][0]["ref"], id(12).to_string());
    assert_eq!(value["change"]["type"], "final");
    assert_eq!(
        p.event_sha256,
        format!("{:x}", Sha256::digest(serde_json::to_vec(&value).unwrap()))
    );
    assert_eq!(p.action, "read_final_facts");
}

#[test]
fn dd1_modified_targets_after_verification_are_denied() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    if let Notice::Final { targets } = &mut a.item.event.change {
        targets[0].version += 1
    }
    assert!(db.ingest(&mut a, Normal).is_err());
    assert_eq!(db.count("outbox"), 0);
}

#[test]
fn dd4_restore_allows_a_verified_pending_chain_in_order() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    let mut b = actors.grant(event(2));
    queued(&db, &mut a);
    queued(&db, &mut b);
    let snap = db.backup().unwrap();
    let next = Actors::fresh();
    db.restore(&snap, &next.editor, &next.approver).unwrap();
    db.compare().unwrap();
    let mut first = next.grant(event(1));
    let mut second = next.grant(event(2));
    db.resume(&mut first, &next.approver).unwrap();
    assert!(db.claim(&mut second).is_err());
    accept(&db, &mut first);
    accept(&db, &mut second);
    assert_eq!(db.count("effect"), 2);
}

#[test]
fn dd2_elapsed_time_keeps_advancing_after_a_clock_jump() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    db.advance(3600).unwrap();
    let lease = db.claim(&mut a).unwrap();
    db.advance(29).unwrap();
    thread::sleep(Duration::from_millis(1100));
    assert!(db
        .receive(&mut a, &lease, Disposition::Accepted, Normal)
        .is_err());
}

#[test]
fn dd4_contradictory_or_orphaned_witness_denies_recovery() {
    for orphan in [true, false] {
        let actors = Actors::fresh();
        let db = actors.db();
        let mut a = actors.grant(event(1));
        queued(&db, &mut a);
        let snap = db.backup().unwrap();
        accept(&db, &mut a);
        let next = Actors::fresh();
        db.restore(&snap, &next.editor, &next.approver).unwrap();
        db.dispute(&a.item, orphan).unwrap();
        assert!(db.compare().is_err());
        let mut fresh = next.grant(event(1));
        assert!(db.resume(&mut fresh, &next.approver).is_err());
    }
}

#[test]
fn dd1_atomic_batch_and_reopened_sender_preserve_all_ids() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut second = event(1);
    second.event.route.route_id = id(50);
    second.event.route.destination_id = id(51);
    second.event.route.link_id = id(52);
    second.event.message_id = id(53);
    second.event.delivery_id = id(54);
    {
        let mut requests = [actors.grant(event(1)), actors.grant(second.clone())];
        for access in &mut requests {
            db.source(access, Normal).unwrap()
        }
        assert_eq!(
            db.ingest_all(&mut requests, BeforeCommit),
            Err(Error::Interrupted)
        );
        assert_eq!(db.count("outbox"), 0);
        requests[1].publisher = &actors.worker;
        assert!(db.ingest_all(&mut requests, Normal).is_err());
        assert_eq!(db.count("delivery"), 0);
    }
    // Sender and journal input are gone. Reopen inside the same run.
    drop(second);
    for _ in 0..2 {
        let mut ids = db.recover(|item| actors.grant(item)).unwrap();
        ids.sort();
        assert_eq!(ids, vec![id(54), id(112)]);
    }
    assert_eq!(db.count("ingestion"), 1);
    assert_eq!(db.count("outbox"), 2);
}

#[test]
fn dd1_batch_conflict_never_leaks_first_destination() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut second = event(1);
    second.event.route.route_id = id(50);
    second.event.route.destination_id = id(51);
    second.event.route.link_id = id(52);
    second.event.delivery_id = id(54);
    let mut group = [actors.grant(event(1)), actors.grant(second)];
    assert_eq!(db.ingest_all(&mut group, Normal), Err(Error::Conflict));
    assert_eq!(db.count("ingestion"), 0);
    assert_eq!(db.count("outbox"), 0);
}

#[test]
fn dd4_restore_after_source_commit_before_first_send_recovers_once() {
    let actors = Actors::fresh();
    let db = actors.db();
    let snap = db.backup().unwrap();
    let mut a = actors.grant(event(1));
    assert_eq!(db.source(&mut a, AfterCommit), Err(Error::Interrupted));
    assert_eq!(db.sweep(&mut a, BeforeCommit), Err(Error::Interrupted));
    assert_eq!(db.count("outbox"), 0);

    let next = Actors::fresh();
    db.restore(&snap, &next.editor, &next.approver).unwrap();
    let mut fresh = next.grant(event(1));
    assert!(db.resume(&mut fresh, &next.approver).is_err());
    db.compare().unwrap();
    db.compare().unwrap();
    assert_eq!(db.status(&fresh.item).unwrap(), State::Queued);
    assert_eq!(db.count("effect"), 0);
    assert!(db.claim(&mut fresh).is_err());
    assert!(db.resume(&mut fresh, &next.editor).is_err());
    assert!(db.resume(&mut a, &next.approver).is_err());
    db.resume(&mut fresh, &next.approver).unwrap();
    assert_eq!(db.recover(|i| next.grant(i)), Ok(vec![id(112)]));
    accept(&db, &mut fresh);
    assert_eq!(db.sweep(&mut fresh, Normal), Ok(id(112)));
    assert_eq!(db.count("outbox"), 1);
    assert_eq!(db.count("effect"), 1);
}

#[test]
fn dd4_unsent_sibling_cannot_block_or_inherit_the_accepted_routes_resume() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    queued(&db, &mut a);
    let snap = db.backup().unwrap();
    accept(&db, &mut a);
    let mut other = event(1);
    other.event.route.route_id = id(50);
    other.event.route.destination_id = id(51);
    other.event.route.link_id = id(52);
    other.event.message_id = id(53);
    other.event.delivery_id = id(54);
    db.source(&mut actors.grant(other.clone()), Normal).unwrap();
    let next = Actors::fresh();
    db.restore(&snap, &next.editor, &next.approver).unwrap();
    db.compare().unwrap();
    let mut first = next.grant(event(1));
    let mut second = next.grant(other);
    db.resume(&mut first, &next.approver).unwrap();
    assert_eq!(db.status(&first.item).unwrap(), State::Acknowledged);
    assert!(db.claim(&mut first).is_err());
    assert!(db.claim(&mut second).is_err());
    assert_eq!(db.count("effect"), 1);
    db.resume(&mut second, &next.approver).unwrap();
    let mut ids = db.recover(|i| next.grant(i)).unwrap();
    ids.sort();
    assert_eq!(ids, vec![id(54), id(112)]);
    accept(&db, &mut second);
    assert_eq!(db.count("effect"), 2);
}

#[test]
fn dd4_unsent_history_with_a_gap_or_dispute_rolls_back_comparison() {
    for fault in [None, Some(false), Some(true)] {
        let actors = Actors::fresh();
        let db = actors.db();
        let snap = db.backup().unwrap();
        let mut a = actors.grant(event(if fault.is_none() { 2 } else { 1 }));
        db.source(&mut a, Normal).unwrap();
        let next = Actors::fresh();
        db.restore(&snap, &next.editor, &next.approver).unwrap();
        if let Some(orphan) = fault {
            db.dispute(&a.item, orphan).unwrap();
        }
        assert_eq!(db.compare(), Err(Error::Conflict));
        assert_eq!(db.count("outbox"), 0);
        let mut fresh = next.grant(a.item.clone());
        assert!(db.resume(&mut fresh, &next.approver).is_err());
        assert!(db.claim(&mut fresh).is_err());
    }
}

#[test]
fn dd4_unsent_chain_stays_ordered_and_revocation_fences_its_resume() {
    let actors = Actors::fresh();
    let db = actors.db();
    let snap = db.backup().unwrap();
    for n in [1, 2] {
        db.source(&mut actors.grant(event(n)), Normal).unwrap();
    }
    let next = Actors::fresh();
    db.restore(&snap, &next.editor, &next.approver).unwrap();
    db.compare().unwrap();
    let mut first = next.grant(event(1));
    let mut second = next.grant(event(2));
    db.resume(&mut first, &next.approver).unwrap();
    assert!(db.claim(&mut second).is_err());
    accept(&db, &mut first);
    db.revoke(&second.item).unwrap();
    db.compare().unwrap();
    assert!(db.resume(&mut second, &next.approver).is_err());
    assert!(db.claim(&mut second).is_err());
    assert_eq!(db.count("effect"), 1);
}

#[test]
fn dd4_direct_intake_survives_lost_reply_and_stale_restore() {
    let actors = Actors::fresh();
    let db = actors.db();
    let snap = db.backup().unwrap();
    let mut a = actors.grant(event(1));
    assert_eq!(db.ingest(&mut a, AfterCommit), Err(Error::Interrupted));
    accept(&db, &mut a);
    let next = Actors::fresh();
    db.restore(&snap, &next.editor, &next.approver).unwrap();
    db.compare().unwrap();
    let mut fresh = next.grant(event(1));
    assert_eq!(db.status(&fresh.item).unwrap(), State::Acknowledged);
    assert!(db.ingest(&mut fresh, Normal).is_err());
    db.resume(&mut fresh, &next.approver).unwrap();
    assert_eq!(db.recover(|i| next.grant(i)), Ok(vec![id(112)]));
    assert_eq!(db.ingest(&mut fresh, Normal), Ok(id(112)));
    assert!(db.claim(&mut fresh).is_err());
    assert_eq!(db.count("effect"), 1);
    assert_eq!(db.count("outbox"), 1);
}

#[test]
fn dd4_direct_fanout_journals_all_or_none_before_restore() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut other = event(1);
    other.event.route.route_id = id(50);
    other.event.route.destination_id = id(51);
    other.event.route.link_id = id(52);
    other.event.message_id = id(53);
    other.event.delivery_id = id(54);
    let mut batch = [actors.grant(event(1)), actors.grant(other.clone())];
    assert_eq!(
        db.ingest_all(&mut batch, BeforeCommit),
        Err(Error::Interrupted)
    );
    for kind in ["source", "intent", "high", "delivery", "outbox"] {
        assert_eq!(db.count(kind), 0);
    }
    db.source(&mut batch[0], Normal).unwrap();
    let snap = db.backup().unwrap();
    assert_eq!(db.ingest_all(&mut batch, Normal), Ok(vec![id(112), id(54)]));
    let next = Actors::fresh();
    db.restore(&snap, &next.editor, &next.approver).unwrap();
    db.compare().unwrap();
    assert_eq!(db.count("source"), 1);
    for kind in ["intent", "high", "delivery", "outbox"] {
        assert_eq!(db.count(kind), 2);
    }
    let mut a = next.grant(event(1));
    let mut b = next.grant(other);
    db.resume(&mut a, &next.approver).unwrap();
    assert!(db.claim(&mut b).is_err());
    db.resume(&mut b, &next.approver).unwrap();
    accept(&db, &mut a);
    accept(&db, &mut b);
    assert_eq!(db.count("effect"), 2);
}

#[test]
fn dd1_direct_intake_needs_an_available_source() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    db.online(PeerStore::Source, false).unwrap();
    assert_eq!(db.ingest(&mut a, Normal), Err(Error::Unavailable));
    db.online(PeerStore::Source, true).unwrap();
    assert_eq!(db.count("delivery"), 0);
    assert_eq!(db.count("intent"), 0);
}

#[test]
fn dd1_direct_intake_must_match_an_unsent_source_event() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    db.source(&mut a, Normal).unwrap();
    let mut other = event(1);
    other.event.route.route_id = id(50);
    other.event.route.destination_id = id(51);
    other.event.route.link_id = id(52);
    other.event.message_id = id(53);
    other.event.delivery_id = id(54);
    other.event.encounter_ref = id(55);
    assert_eq!(
        db.ingest(&mut actors.grant(other), Normal),
        Err(Error::Conflict)
    );
    assert_eq!(db.count("intent"), 1);
    assert_eq!(db.count("delivery"), 0);
    assert!(db.sweep(&mut a, Normal).is_err());
}

#[test]
fn dd2_revoking_only_the_operator_during_a_retry_rolls_back_the_lease() {
    for attempt in [2, 3] {
        let actors = Actors::fresh();
        let db = actors.db();
        let mut a = actors.grant(event(1));
        queued(&db, &mut a);
        for token in 1..attempt {
            assert_eq!(db.claim(&mut a).unwrap().token(), token);
            db.advance(30).unwrap();
            assert_eq!(db.reconcile(&mut a).unwrap(), State::Retrying);
            db.advance(4).unwrap();
        }

        let mut other = event(1);
        other.event.route.route_id = id(60);
        let mut sibling = actors.grant(other);
        sibling
            .gate
            .update(|p| p.services.retain(|s| s.role == Role::Operator));
        let result = while_blocked(
            "witness",
            || db.claim(&mut a),
            || {
                sibling.gate.rotate();
                assert!(!actors.editor.current());
                assert!(actors.worker.current());
            },
        );
        assert!(
            matches!(result, Err(Error::Denied)),
            "issued retry lease after operator revocation"
        );
        assert_eq!(db.status(&a.item).unwrap(), State::Retrying);
        assert_eq!(db.count("effect"), 0);
        // Rebind only the operator grant. A denied attempt consumed no token.
        a.gate.update(|p| {
            let operator = p
                .services
                .iter_mut()
                .find(|s| s.role == Role::Operator)
                .unwrap();
            operator.leaf = actors.approver.fingerprint();
        });
        a.operator = &actors.approver;
        assert_eq!(db.claim(&mut a).unwrap().token(), attempt);
    }
}

// The disposable runner is serial. Block the current ledger's write or
// SELECT FOR UPDATE and wait for the database to confirm the lock wait.
fn while_blocked<T: Send>(
    table: &str,
    action: impl FnOnce() -> T + Send,
    change: impl FnOnce(),
) -> T {
    let mut conn = postgres::Client::connect(
        "host=/tmp/socket dbname=postgres user=nobody connect_timeout=3",
        postgres::NoTls,
    )
    .unwrap();
    let mut lock = conn.transaction().unwrap();
    let sql: String = lock
        .query_one(
            "SELECT format('LOCK TABLE %I.%I IN EXCLUSIVE MODE', nspname, $1::text)
         FROM pg_namespace WHERE nspname ~ '^pilot_[0-9a-f]{32}$'
         ORDER BY oid DESC LIMIT 1",
            &[&table],
        )
        .unwrap()
        .get(0);
    lock.batch_execute(&sql).unwrap();
    thread::scope(|scope| {
        let pending = scope.spawn(action);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !lock
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM pg_locks
             WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
                &[],
            )
            .unwrap()
            .get::<_, bool>(0)
        {
            assert!(
                Instant::now() < deadline,
                "transaction never reached the expected lock"
            );
            thread::sleep(Duration::from_millis(5));
        }
        change();
        lock.commit().unwrap();
        pending.join().unwrap()
    })
}

#[test]
fn dd4_resume_cannot_publish_if_either_signer_is_revoked_while_waiting() {
    for revoke_approver in [false, true] {
        let actors = Actors::fresh();
        let db = actors.db();
        queued(&db, &mut actors.grant(event(1)));
        let snap = db.backup().unwrap();
        let next = Actors::fresh();
        db.restore(&snap, &next.editor, &next.approver).unwrap();
        db.compare().unwrap();
        let mut a = next.grant(event(1));
        let mut other = event(1);
        other.event.route.route_id = id(60);
        let mut sibling = next.grant(other);
        let signer = if revoke_approver {
            &next.approver
        } else {
            &next.publisher
        };
        sibling.gate.update(|p| {
            p.services.retain(|s| s.role == Role::Operator);
            p.services[0].leaf = signer.fingerprint();
        });
        let result = while_blocked(
            "hub",
            || db.resume(&mut a, &next.approver),
            || {
                sibling.gate.rotate();
                assert!(!signer.current());
                assert_eq!(next.publisher.current(), revoke_approver);
                assert_eq!(next.approver.current(), !revoke_approver);
                assert!(next.worker.current());
            },
        );
        assert_eq!(
            result,
            Err(Error::Denied),
            "published approval after revocation"
        );
        assert!(db.claim(&mut a).is_err());
        assert_eq!(db.status(&a.item).unwrap(), State::Queued);
    }
}

#[test]
fn adm3_restore_decisions_are_redacted_and_outside_the_snapshot() {
    let actors = Actors::fresh();
    let db = actors.db();
    let mut a = actors.grant(event(1));
    db.ingest(&mut a, Normal).unwrap();
    let backup = db.backup().unwrap();
    assert!(db
        .restore(&backup, &actors.editor, &actors.approver)
        .is_err());
    let next = Actors::fresh();
    db.restore(&backup, &next.editor, &next.approver).unwrap();
    let trail = db.recovery_audit().unwrap();
    assert_eq!(trail.len(), 2);
    for (row, expected) in trail.iter().zip(["denied", "allowed"]) {
        assert_eq!(row["operation"], "restore");
        assert_eq!(row["outcome"], expected);
        assert_eq!(row["role"], "recovery");
        assert_eq!(row.as_object().unwrap().len(), 7);
        for field in [
            "time",
            "run",
            "role",
            "revision",
            "operation",
            "outcome",
            "counts",
        ] {
            assert!(row.get(field).is_some());
        }
    }
}

#[test]
fn adm3_unrecordable_restore_retires_authority() {
    let old = Actors::fresh();
    let db = old.db();
    let mut a = old.grant(event(1));
    queued(&db, &mut a);
    let backup = db.backup().unwrap();
    for _ in 0..63 {
        assert!(db.restore(&backup, &old.editor, &old.approver).is_err());
    }
    let next = Actors::fresh();
    db.restore(&backup, &next.editor, &next.approver).unwrap();
    let mut b = next.grant(event(1));
    assert!(db.restore(&backup, &next.editor, &next.approver).is_err());
    assert!(db.compare().is_err());
    assert!(db.resume(&mut b, &next.approver).is_err());
    assert!(db.claim(&mut b).is_err());
}
