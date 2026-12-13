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
        let lab = Lab::new();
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
            generation: 1,
            valid_until: Instant::now() + Duration::from_secs(120),
        })
        .collect();
        let policy = Policy {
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
        });
        self.policy.publication = Some(Publication {
            binding: reference(),
            event: id(10),
            encounter: id(9),
            targets,
        });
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
    let f = Fixture::new();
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
        let mut gate = f.gate();
        let pending = gate.begin(&f.peers[1], request(Read)).unwrap();
        change(&mut gate);
        let mut count = 0;
        assert!(gate.finish(pending, |_| count += 1).is_err());
        assert_eq!(count, 0);
    }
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
        let mut g = f.gate();
        g.availability(states.0, states.1);
        assert!(g.begin(&f.peers[0], request(Event)).is_err());
    }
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
    let mut f = Fixture::new();
    let mut gate = f.gate();
    let mut req = request(Read);
    req.binding.route_id = id(99);
    assert!(gate.begin(&f.peers[1], req).is_err());
    assert!(gate.begin(&f.peers[4], request(Read)).is_err());
    assert_eq!(gate.denials(), 2);
    gate.retire();
    assert!(gate.begin(&f.peers[1], request(Read)).is_err());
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
    assert!(f.check(3, r.clone()));
    r.work.message = id(42);
    assert!(!f.check(3, r));
    f.policy.known.change = Change::Final;
    let mut other = f.policy.services[0].clone();
    other.role = Role::Worker;
    f.policy.services.push(other);
    assert!(!f.check(0, request(Event)));
}

#[test]
fn grant_expiry_without_a_policy_update_blocks_completion() {
    let mut f = Fixture::new();
    let deadline = Instant::now() + Duration::from_millis(150);
    f.policy.valid_until = deadline;
    let mut g = f.gate();
    let start = g.begin(&f.peers[1], request(Read)).unwrap();
    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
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
    assert!(!f.check(0, w));
}
