mod common;
use common::Lab;
use openhealthhub_route_authorization::{transport::Peer, *};
use std::time::{Duration, Instant};
use uuid::Uuid;
use Operation::*;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(0xaaaaaaaa_aaaa_4aaa_8aaa_000000000000 + n)
}
fn reference() -> Binding {
    Binding {
        tenant_id: id(1),
        route_id: id(2),
        source_id: id(3),
        destination_id: id(4),
        link_id: id(5),
        profile: "openchart-billing-v1".into(),
        purpose: "billing".into(),
        facts_pin: "716d24015cb1a25455241f54681435ee1b79bad0bc028c3438e1710b4317da73".into(),
        link_pin: "82d87592de7101a5aa0ac4a4c926a4c5ebced906f48508ca4961685905f600a3".into(),
        mapping_pin: "b29b3169874e0e5a372c8af6e90874ef360c635d81a443667d8891a5ee01168b".into(),
    }
}
fn request(op: Operation) -> Request {
    Request {
        binding: reference(),
        operation: op,
        work: Work {
            event: id(6),
            message: id(7),
            delivery: id(8),
            encounter: id(9),
            change: Change::Final,
        },
    }
}
struct Fixture {
    peers: Vec<Peer>,
    policy: Policy,
}
impl Fixture {
    fn new() -> Self {
        Self::under(&Lab::new())
    }
    fn under(lab: &Lab) -> Self {
        let peers: Vec<_> = ["source", "recipient", "worker", "operator", "other"]
            .iter()
            .map(|s| lab.connect(Some(lab.leaf(&format!("{s}.test")))).unwrap())
            .collect();
        let binding = reference();
        let services = [
            Role::Publisher,
            Role::Recipient,
            Role::Worker,
            Role::Operator,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, role)| Service {
            leaf: peers[i].fingerprint(),
            subject: id(3 + i as u128),
            tenant: binding.tenant_id,
            audience: binding.route_id,
            role,
            grants: MATRIX
                .iter()
                .filter(|(_, roles)| roles.contains(&i))
                .map(|(op, _)| *op)
                .collect(),
            can_pause: role == Role::Operator,
            generation: 1,
            valid_until: Instant::now() + Duration::from_secs(120),
        })
        .collect();
        let policy = Policy {
            verification: Verification::new(&peers[0], &binding, &request(Event).work),
            binding,
            issuer: lab.issuer(),
            services,
            editor: id(21),
            approver: id(22),
            source_opt_in: true,
            destination_opt_in: true,
            pilot: true,
            linked: true,
            valid_until: Instant::now() + Duration::from_secs(120),
            known: request(Event).work,
            historical: None,
            publication: None,
        };
        Self { peers, policy }
    }
    fn verify(&mut self) {
        self.policy.verification =
            Verification::new(&self.peers[0], &self.policy.binding, &self.policy.known);
    }
    fn gate(&self) -> Authority {
        Authority::new(self.policy.clone())
    }
    fn check(&self, who: usize, req: Request) -> bool {
        let mut gate = self.gate();
        let Ok(attempt) = gate.begin(&self.peers[who], req) else {
            return false;
        };
        gate.finish(attempt, |_| ()).is_ok()
    }
    fn historical(&mut self) -> Request {
        let targets = vec![
            Pointer {
                kind: Kind::Condition,
                reference: id(11),
                version: 2,
            },
            Pointer {
                kind: Kind::Procedure,
                reference: id(12),
                version: 1,
            },
        ];
        let mut r = request(Event);
        r.work.change = Change::Withdrawal(targets.clone());
        self.policy.known = r.work.clone();
        self.policy.linked = false;
        self.policy.historical = Some(History {
            binding: reference(),
            original_event: id(10),
            encounter: id(9),
            withdrawal: id(6),
            message: id(7),
            delivery: id(8),
            targets: targets.clone(),
        });
        self.policy.publication = Some(Publication {
            binding: reference(),
            event: id(10),
            encounter: id(9),
            targets,
        });
        self.verify();
        r
    }
}
const MATRIX: [(Operation, &[usize]); 7] = [
    (Event, &[0]),
    (Dispatch, &[2]),
    (Retry, &[3]),
    (Receipt, &[1]),
    (Status, &[0, 1]),
    (Capabilities, &[0, 1]),
    (Read, &[1]),
];

#[test]
fn role_matrix_and_no_implicit_service_rights() {
    let f = Fixture::new();
    for (op, allowed) in MATRIX {
        for who in 0..5 {
            assert_eq!(
                f.check(who, request(op)),
                allowed.contains(&who),
                "{op:?} {who}"
            );
        }
    }
}
#[test]
fn closed_binding_and_exact_profile() {
    let f = Fixture::new();
    let mut json = serde_json::to_value(reference()).unwrap();
    json["grant"] = "active".into();
    assert!(serde_json::from_value::<Binding>(json).is_err());
    for field in [
        "tenant_id",
        "route_id",
        "source_id",
        "destination_id",
        "link_id",
        "facts_pin",
        "mapping_pin",
        "link_pin",
        "purpose",
        "profile",
    ] {
        let mut value = serde_json::to_value(reference()).unwrap();
        value[field] = id(99).to_string().into();
        let mut r = request(Event);
        r.binding = serde_json::from_value(value).unwrap();
        assert!(!f.check(0, r), "{field}");
    }
    let mut wrong = Fixture::new();
    wrong.policy.binding.facts_pin = "legacy".into();
    let mut r = request(Event);
    r.binding = wrong.policy.binding.clone();
    assert!(!wrong.check(0, r));
}
#[test]
fn same_reference_different_consumers() {
    let a = Fixture::new();
    let mut b = Fixture::new();
    b.policy.binding.destination_id = id(90);
    b.policy.binding.route_id = id(91);
    b.policy.binding.tenant_id = id(92);
    b.policy.services[1].subject = id(90);
    for s in &mut b.policy.services {
        s.audience = id(91);
        s.tenant = id(92);
    }
    b.verify();
    let mut r = request(Receipt);
    r.binding = b.policy.binding.clone();
    assert!(a.check(1, request(Receipt)) && b.check(1, r.clone()));
    assert!(!a.check(1, r.clone()) && !b.check(1, request(Receipt)));
    assert!(b.gate().begin(&a.peers[1], r).is_err());
    let mut other = request(Retry);
    other.work.delivery = id(30);
    assert!(!a.check(3, other));
}
#[test]
fn invalid_control_or_identity() {
    let mut f = Fixture::new();
    let approved = f.policy.clone();
    let cases: [fn(&mut Policy); 10] = [
        |p| p.source_opt_in = false,
        |p| p.destination_opt_in = false,
        |p| p.approver = p.editor,
        |p| p.pilot = false,
        |p| p.services[0].subject = id(44),
        |p| p.services[0].tenant = id(44),
        |p| p.services[0].audience = id(44),
        |p| p.issuer = [0; 32],
        |p| p.services[0].generation = 0,
        |p| p.services[0].valid_until = Instant::now(),
    ];
    for mutate in cases {
        f.policy = approved.clone();
        mutate(&mut f.policy);
        assert!(!f.check(0, request(Event)));
    }
}
#[test]
fn stale_work_never_reaches_effect() {
    let mutations: [fn(&mut Authority); 8] = [
        |g| g.update(|p| p.linked = false),
        |g| g.update(|p| p.valid_until = Instant::now()),
        |g| g.rotate(),
        |g| g.restore(),
        |g| g.availability(false, true),
        |g| g.availability(true, false),
        |g| {
            g.update(|p| p.pilot = false);
            g.update(|p| p.pilot = true);
        },
        |g| g.retire(),
    ];
    for change in mutations {
        let f = Fixture::new();
        let mut gate = f.gate();
        let pending = gate.begin(&f.peers[1], request(Read)).unwrap();
        change(&mut gate);
        let mut count = 0;
        assert!(gate.finish(pending, |_| count += 1).is_err());
        assert_eq!(count, 0);
    }
    let f = Fixture::new();
    let mut gate = f.gate();
    let pending = gate.begin(&f.peers[1], request(Read)).unwrap();
    assert!(f.gate().finish(pending, |_| panic!()).is_err());
}
#[test]
fn authority_and_pause_are_independent_of_ui() {
    let f = Fixture::new();
    let mut g = f.gate();
    assert!(g.pause(&f.peers[1]).is_err());
    let pending = g.begin(&f.peers[1], request(Read)).unwrap();
    g.pause(&f.peers[3]).unwrap();
    assert!(g.finish(pending, |_| panic!()).is_err());
    for (op, roles) in MATRIX {
        assert!(g.begin(&f.peers[roles[0]], request(op)).is_err());
    }
    for states in [(false, true), (true, false)] {
        let f = Fixture::new();
        let mut g = f.gate();
        g.availability(states.0, states.1);
        assert!(g.begin(&f.peers[0], request(Event)).is_err());
    }
    let f = Fixture::new();
    let mut gate = f.gate();
    gate.rotate();
    assert!(gate.begin(&f.peers[0], request(Event)).is_err());
}
#[test]
fn historical_scope_is_limited_to_one_withdrawal() {
    let mut f = Fixture::new();
    let mut w = f.historical();
    for (op, roles) in MATRIX {
        w.operation = op;
        assert_eq!(
            f.check(roles[0], w.clone()),
            matches!(op, Event | Receipt | Dispatch | Retry)
        );
    }
    w.operation = Event;
    assert!(!f.check(0, request(Event)));
    let mut correction = w.clone();
    correction.work.change = Change::Correction;
    assert!(!f.check(0, correction));
    let mut g = f.gate();
    g.pause(&f.peers[3]).unwrap();
    assert!(g.begin(&f.peers[0], w.clone()).is_err());
    let mut f = Fixture::new();
    let w = f.historical();
    f.policy.historical = None;
    assert!(!f.check(0, w));
}
#[test]
fn history_requires_complete_unique_versions_and_exact_context() {
    let mut f = Fixture::new();
    let w = f.historical();
    let original = f.policy.publication.clone().unwrap();
    let cases: [fn(&mut Publication); 8] = [
        |h| h.binding.tenant_id = id(43),
        |h| h.encounter = id(33),
        |h| h.event = id(45),
        |h| h.event = id(6),
        |h| h.targets[0].version += 1,
        |h| {
            h.targets.pop();
        },
        |h| h.targets.push(h.targets[0].clone()),
        |h| h.targets.clear(),
    ];
    for m in cases {
        let mut h = original.clone();
        m(&mut h);
        f.policy.publication = Some(h);
        assert!(!f.check(0, w.clone()));
    }
    let mut reordered = original;
    reordered.targets.reverse();
    f.policy.publication = Some(reordered);
    assert!(f.check(0, w.clone()));
    let mut altered = w;
    if let Change::Withdrawal(items) = &mut altered.work.change {
        items[0].version += 1;
    }
    assert!(!f.check(0, altered));
}

#[test]
fn no_new_work_on_retired_or_revoked_authority() {
    let f = Fixture::new();
    let mut gate = f.gate();
    let mut req = request(Read);
    req.binding.route_id = id(99);
    assert!(gate.begin(&f.peers[1], req).is_err());
    assert!(gate.begin(&f.peers[4], request(Read)).is_err());
    assert_eq!(gate.denials(), 2);
    gate.retire();
    assert!(gate.begin(&f.peers[1], request(Read)).is_err());
    let mut f = Fixture::new();
    f.policy.linked = false;
    for (op, roles) in MATRIX {
        assert!(!f.check(roles[0], request(op)));
    }
    let withdrawal = f.historical();
    f.policy.publication = None;
    assert!(!f.check(0, withdrawal));
}

#[test]
fn an_eligible_retry_is_scoped_to_the_same_work() {
    let mut f = Fixture::new();
    let mut r = request(Retry);
    f.policy.known.change = Change::Correction;
    r.work.change = Change::Correction;
    f.verify();
    assert!(f.check(3, r.clone()));
    r.work.message = id(42);
    assert!(!f.check(3, r));
    f.policy.known.change = Change::Final;
    f.verify();
    let mut other = f.policy.services[0].clone();
    other.role = Role::Worker;
    f.policy.services.push(other);
    assert!(!f.check(0, request(Event)));
}

#[test]
fn grant_expiry_without_a_policy_update_blocks_completion() {
    let mut f = Fixture::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    f.policy.valid_until = deadline;
    let mut g = f.gate();
    let start = g.begin(&f.peers[1], request(Read)).unwrap();
    g.advance_to(deadline);
    assert!(g.finish(start, |_| panic!()).is_err());
    assert!(g.begin(&f.peers[1], request(Read)).is_err());
}

#[test]
fn reject_noncanonical_binding_text() {
    for field in [
        "tenant_id",
        "route_id",
        "link_id",
        "source_id",
        "destination_id",
    ] {
        let mut json = serde_json::to_value(reference()).unwrap();
        json[field] = json[field].as_str().unwrap().to_ascii_uppercase().into();
        assert!(serde_json::from_value::<Binding>(json).is_err(), "{field}");
    }
}

#[test]
fn disabled_history_and_ambiguous_targets_fail_closed() {
    let mut f = Fixture::new();
    let mut w = f.historical();
    f.policy.pilot = false;
    assert!(!f.check(0, w.clone()));
    f.policy.pilot = true;
    let mut duplicate = f.policy.publication.as_ref().unwrap().targets[0].clone();
    duplicate.version += 1;
    if let Change::Withdrawal(items) = &mut w.work.change {
        items.push(duplicate.clone());
    }
    f.policy.known = w.work.clone();
    f.policy
        .publication
        .as_mut()
        .unwrap()
        .targets
        .push(duplicate);
    f.verify();
    assert!(!f.check(0, w));
}

#[test]
fn route_edits_fence_fresh_and_pending_work_even_after_reversion() {
    let edits: [fn(&mut Policy); 3] = [
        |p| p.binding.link_id = id(83),
        |p| {
            p.binding.destination_id = id(84);
            p.services[1].subject = id(84);
        },
        |p| p.binding.mapping_pin = "other".into(),
    ];
    for edit in edits {
        let mut changed = Fixture::new().policy;
        edit(&mut changed);
        for (op, who) in [(Read, 1), (Retry, 3), (Dispatch, 2)] {
            let f = Fixture::new();
            let mut g = f.gate();
            let peer = &f.peers[who];
            let attempt = g.begin(peer, request(op)).unwrap();
            g.update(edit);
            assert!(g.finish(attempt, |_| panic!()).is_err());
            let mut fresh = request(op);
            fresh.binding = changed.binding.clone();
            assert!(g.begin(peer, fresh).is_err(), "{op:?}");
            g.update(|p| *p = f.policy.clone());
            assert!(g.begin(peer, request(op)).is_err());
            assert!(g.reconcile(&changed.binding, &changed.known).is_err());
            g.reconcile(&f.policy.binding, &f.policy.known).unwrap();
            assert!(g.begin(peer, request(op)).is_ok());
        }
    }
}

#[test]
fn withdrawal_permit_cannot_follow_new_work_or_publication_versions() {
    let mut f = Fixture::new();
    let w = f.historical();
    let initial = f.policy.clone();
    for (message, delivery) in [(17, 8), (7, 18), (17, 18), (7, 6), (10, 8), (7, 7)] {
        f.policy = initial.clone();
        let mut changed = w.clone();
        changed.operation = Retry;
        changed.work.delivery = id(delivery);
        changed.work.message = id(message);
        f.policy.known = changed.work.clone();
        f.verify();
        assert!(!f.check(3, changed));
    }
    let mut altered = w;
    let Change::Withdrawal(targets) = &mut altered.work.change else {
        unreachable!()
    };
    targets[0].version += 1;
    f.policy.publication.as_mut().unwrap().targets = targets.clone();
    f.policy.known = altered.work.clone();
    f.verify();
    assert!(!f.check(0, altered));
}

#[test]
fn distinct_leaves_cannot_duplicate_role_or_actor() {
    let mut f = Fixture::new();
    let mut duplicate = f.policy.services[1].clone();
    duplicate.leaf = f.peers[4].fingerprint();
    f.policy.services.push(duplicate);
    assert!(!f.check(1, request(Read)));
    assert!(!f.check(4, request(Read)));
    f.policy.services.pop();
    f.policy.services[3].subject = f.policy.services[2].subject;
    assert!(!f.check(2, request(Dispatch)));
    assert!(!f.check(3, request(Retry)));
    assert!(f.gate().pause(&f.peers[3]).is_err());
}

#[test]
fn retirement_survives_policy_clones_and_other_authorities() {
    let f = Fixture::new();
    let saved = f.policy.clone();
    let mut concurrent = f.gate();
    let attempt = concurrent.begin(&f.peers[1], request(Read)).unwrap();
    f.gate().retire();
    assert!(Authority::new(saved)
        .begin(&f.peers[1], request(Read))
        .is_err());
    assert!(concurrent.finish(attempt, |_| panic!()).is_err());
    assert!(!f.peers[1].current());
    assert!(Fixture::new().check(1, request(Read)));
}

#[test]
fn role_and_grants_must_both_allow_each_action() {
    let f = Fixture::new();
    let mut g = f.gate();
    let peer = &f.peers[1];
    let pending = g.begin(peer, request(Read)).unwrap();
    g.update(|p| {
        p.services[1].grants = vec![Receipt, Event];
        p.services[3].can_pause = false;
    });
    assert!(g.finish(pending, |_| panic!()).is_err());
    for op in [Read, Status, Capabilities, Event] {
        assert!(g.begin(peer, request(op)).is_err());
    }
    let receipt = g.begin(peer, request(Receipt)).unwrap();
    g.finish(receipt, |_| ()).unwrap();
    assert!(g.pause(&f.peers[3]).is_err());
    assert!(!f.check(1, request(Read)), "saved policy superseded");
}

#[test]
fn same_tenant_and_issuer_isolate_all_operations() {
    let lab = Lab::new();
    let a = Fixture::under(&lab);
    let mut b = Fixture::under(&lab);
    b.policy.binding.destination_id = id(80);
    b.policy.binding.route_id = id(81);
    b.policy.binding.link_id = id(82);
    b.policy.services[1].subject = id(80);
    for row in &mut b.policy.services {
        row.audience = id(81);
    }
    b.policy.known.message = id(83);
    b.policy.known.delivery = id(84);
    b.verify();
    for (op, roles) in MATRIX {
        let ar = request(op);
        let br = Request {
            operation: op,
            binding: b.policy.binding.clone(),
            work: b.policy.known.clone(),
        };
        for &i in roles {
            assert!(a.check(i, ar.clone()) && b.check(i, br.clone()));
            assert!(!a.check(i, br.clone()) && !b.check(i, ar.clone()));
            assert!(a.gate().begin(&b.peers[i], ar.clone()).is_err());
            assert!(b.gate().begin(&a.peers[i], br.clone()).is_err());
            assert!(!a.check(
                i,
                Request {
                    work: br.work.clone(),
                    ..ar.clone()
                }
            ));
            assert!(!b.check(
                i,
                Request {
                    work: ar.work.clone(),
                    ..br.clone()
                }
            ));
        }
    }
    let mut gate = b.gate();
    for (op, roles) in MATRIX {
        let br = Request {
            operation: op,
            binding: b.policy.binding.clone(),
            work: b.policy.known.clone(),
        };
        for &i in roles {
            let ar = request(op);
            assert!(gate.begin(&b.peers[i], br.clone()).is_ok());
            gate.update(|p| p.services[i].grants.retain(|grant| *grant != op));
            assert!(gate.begin(&b.peers[i], br.clone()).is_err());
            assert!(a.check(i, ar.clone()));
            gate.update(|p| p.services[i].grants.push(op));
        }
    }
}

#[test]
fn collisions_are_denied_even_when_provisioned_in_the_permit() {
    for (original, event, message, delivery) in [
        (6, 6, 7, 8),
        (7, 6, 7, 8),
        (8, 6, 7, 8),
        (10, 6, 6, 8),
        (10, 6, 7, 6),
        (10, 6, 7, 7),
    ] {
        let mut f = Fixture::new();
        let mut w = f.historical();
        w.work.event = id(event);
        w.work.message = id(message);
        w.work.delivery = id(delivery);
        f.policy.known = w.work.clone();
        let h = f.policy.historical.as_mut().unwrap();
        h.original_event = id(original);
        h.withdrawal = id(event);
        h.message = id(message);
        h.delivery = id(delivery);
        f.policy.publication.as_mut().unwrap().event = id(original);
        f.verify();
        assert!(!f.check(0, w));
    }
}

#[test]
fn revoked_run_rejects_new_handshakes_and_pending_work_on_other_routes() {
    let lab = Lab::new();
    let a = Fixture::under(&lab);
    let b = Fixture::under(&lab);
    let mut gate = b.gate();
    let attempt = gate.begin(&b.peers[0], request(Event)).unwrap();
    a.gate().retire();
    assert!(gate.finish(attempt, |_| panic!()).is_err());
    assert!(lab.connect(Some(lab.leaf("new.test"))).is_none());
    assert!(Fixture::new().check(0, request(Event)));
}

#[test]
fn fresh_verifications_cannot_bypass_a_route_decision() {
    let changes: [fn(&mut Authority, &Fixture); 5] = [
        |gate, f| gate.pause(&f.peers[3]).unwrap(),
        |gate, _| gate.update(|p| p.linked = false),
        |gate, _| gate.update(|p| p.services[1].grants.clear()),
        |gate, _| gate.availability(false, true),
        |gate, _| gate.availability(true, false),
    ];
    for change in changes {
        let mut f = Fixture::new();
        let mut current = f.gate();
        f.verify();
        let mut sibling = f.gate();
        let pending = sibling.begin(&f.peers[1], request(Read)).unwrap();
        change(&mut current, &f);
        assert!(sibling
            .finish(pending, |_| panic!("stale release"))
            .is_err());
        sibling.update(|_| panic!("stale writer"));
        f.verify();
        assert!(!f.check(1, request(Read)));
        assert!(f.gate().pause(&f.peers[3]).is_err());
    }
}

#[test]
fn stale_control_cannot_retire_the_current_authority() {
    let f = Fixture::new();
    let mut current = f.gate();
    let mut stale = f.gate();
    current.update(|p| p.services[1].grants = vec![Read]);
    stale.retire();
    assert!(current.begin(&f.peers[1], request(Read)).is_ok());
    assert!(current.begin(&f.peers[1], request(Receipt)).is_err());
}

#[test]
fn a_retired_gate_cannot_be_reprovisioned() {
    let f = Fixture::new();
    let mut gate = f.gate();
    gate.retire();
    gate.update(|_| panic!("retired policy exposed"));
    gate.availability(true, true);
    gate.restore();
    gate.retire();
    assert!(gate.pause(&f.peers[3]).is_err());
}

#[test]
fn changing_a_generation_number_does_not_rotate_a_key() {
    let f = Fixture::new();
    let mut gate = f.gate();
    gate.rotate();
    let mut replacement = f.policy.services[0].clone();
    replacement.generation = 2;
    gate.update(|p| p.services.push(replacement));
    assert!(gate.begin(&f.peers[0], request(Event)).is_err());
    gate.update(|p| p.services[0].leaf = f.peers[4].fingerprint());
    let new = gate.begin(&f.peers[4], request(Event)).unwrap();
    gate.finish(new, |_| ()).unwrap();
}

#[test]
fn pause_rejects_expired_or_rebound_authority() {
    let changes: [fn(&mut Policy); 2] = [
        |p| p.valid_until = Instant::now(),
        |p| p.binding.link_id = id(82),
    ];
    for change in changes {
        let f = Fixture::new();
        let mut g = f.gate();
        g.update(change);
        assert!(g.pause(&f.peers[3]).is_err());
    }
}

#[test]
fn link_identity_is_separate_from_every_message_and_event() {
    for (original, event, message, delivery) in
        [(5, 6, 7, 8), (10, 5, 7, 8), (10, 6, 5, 8), (10, 6, 7, 5)]
    {
        let mut f = Fixture::new();
        let mut w = f.historical();
        w.work.event = id(event);
        w.work.message = id(message);
        w.work.delivery = id(delivery);
        f.policy.known = w.work.clone();
        let h = f.policy.historical.as_mut().unwrap();
        h.original_event = id(original);
        h.withdrawal = id(event);
        h.message = id(message);
        h.delivery = id(delivery);
        f.policy.publication.as_mut().unwrap().event = id(original);
        f.verify();
        assert!(!f.check(0, w));
    }
}

#[test]
fn historical_permission_never_replaces_the_operation_grant() {
    for (op, who) in [(Event, 0), (Dispatch, 2), (Receipt, 1), (Retry, 3)] {
        let mut f = Fixture::new();
        let mut w = f.historical();
        w.operation = op;
        let mut gate = f.gate();
        let pending = gate.begin(&f.peers[who], w.clone()).unwrap();
        gate.update(|p| p.services[who].grants.clear());
        assert!(gate.finish(pending, |_| panic!()).is_err());
        assert!(gate.begin(&f.peers[who], w).is_err());
    }
}

#[test]
fn pause_and_retry_are_independent_grants() {
    let f = Fixture::new();
    let mut gate = f.gate();
    gate.update(|p| p.services[3].can_pause = false);
    assert!(gate.pause(&f.peers[3]).is_err());
    assert!(gate.begin(&f.peers[3], request(Retry)).is_ok());
    gate.update(|p| {
        p.services[3].can_pause = true;
        p.services[3].grants.clear();
    });
    assert!(gate.begin(&f.peers[3], request(Retry)).is_err());
    gate.pause(&f.peers[3]).unwrap();
    assert!(gate.begin(&f.peers[1], request(Read)).is_err());
}

#[test]
fn sibling_pause_cannot_commit_between_release_check_and_effect() {
    use std::sync::mpsc::{channel, RecvTimeoutError};
    let f = Fixture::new();
    let mut reader = f.gate();
    let mut operator = f.gate();
    let pending = reader.begin(&f.peers[1], request(Read)).unwrap();
    let (start, wait_for_release) = channel();
    let (enter, pause_started) = channel();
    let (done, pause_committed) = channel();
    std::thread::scope(|scope| {
        let peer = &f.peers[3];
        scope.spawn(move || {
            wait_for_release
                .recv_timeout(Duration::from_secs(3))
                .unwrap();
            enter.send(()).unwrap();
            done.send(operator.pause(peer)).unwrap();
        });
        let mut effects = 0;
        reader
            .finish(pending, |_| {
                start.send(()).unwrap();
                pause_started.recv_timeout(Duration::from_secs(3)).unwrap();
                // Hold the local effect open briefly. The sibling may not return
                // a committed pause until the effect has finished.
                assert_eq!(
                    pause_committed.recv_timeout(Duration::from_millis(200)),
                    Err(RecvTimeoutError::Timeout)
                );
                effects += 1;
            })
            .unwrap();
        assert_eq!(effects, 1);
        pause_committed
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
    });
    assert!(reader.begin(&f.peers[1], request(Read)).is_err());
}

#[test]
fn a_pause_waiting_for_release_cannot_outlive_its_operator_grant() {
    use std::sync::mpsc::channel;
    let mut f = Fixture::new();
    let expires = Instant::now() + Duration::from_millis(750);
    f.policy.services[3].valid_until = expires;
    let mut reader = f.gate();
    let mut operator = f.gate();
    let pending = reader.begin(&f.peers[1], request(Read)).unwrap();
    let (start, wait) = channel();
    let (enter, started) = channel();
    std::thread::scope(|scope| {
        let peer = &f.peers[3];
        let pause = scope.spawn(move || {
            wait.recv_timeout(Duration::from_secs(3)).unwrap();
            enter.send(()).unwrap();
            operator.pause(peer)
        });
        reader
            .finish(pending, |_| {
                start.send(()).unwrap();
                started.recv_timeout(Duration::from_secs(3)).unwrap();
                std::thread::sleep(expires.saturating_duration_since(Instant::now()));
            })
            .unwrap();
        assert_eq!(pause.join().unwrap(), Err(Denied));
    });
    assert!(reader.begin(&f.peers[1], request(Read)).is_ok());
}
