//! Offline evidence checker. It has no keys, sockets, persistence or authority to deliver.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read};
use uuid::Uuid;

const FACTS: &str = "716d24015cb1a25455241f54681435ee1b79bad0bc028c3438e1710b4317da73";
const LINK: &str = "82d87592de7101a5aa0ac4a4c926a4c5ebced906f48508ca4961685905f600a3";
const MAPPING: &str = "b29b3169874e0e5a372c8af6e90874ef360c635d81a443667d8891a5ee01168b";
const LIMIT: u64 = 1_048_576;
type Verdict<T> = Result<T, &'static str>;

fn valid_id(s: &str) -> bool {
    Uuid::parse_str(s).is_ok_and(|u| {
        u.to_string() == s
            && (1..=8).contains(&u.get_version_num())
            && u.get_variant() == uuid::Variant::RFC4122
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    tenant_id: String,
    route_id: String,
    source_id: String,
    destination_id: String,
    link_id: String,
    profile: String,
    purpose: String,
    facts_pin: String,
    link_pin: String,
    mapping_pin: String,
    state: String,
    grant: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pointer {
    kind: String,
    r#ref: String,
    version: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Change {
    Final {
        targets: Vec<Pointer>,
    },
    Correction {
        targets: Vec<Pointer>,
        previous: Vec<Pointer>,
    },
    Withdrawal {
        targets: Vec<Pointer>,
        reason: String,
    },
}

fn index(items: &[Pointer]) -> Verdict<BTreeMap<(&str, &str), u64>> {
    if !(1..=128).contains(&items.len()) {
        return Err("target_count");
    }
    let mut seen = BTreeMap::new();
    for p in items {
        if !valid_id(&p.r#ref)
            || !matches!(p.kind.as_str(), "Condition" | "Procedure" | "Encounter")
            || !(1..=9_007_199_254_740_991).contains(&p.version)
            || seen
                .insert((p.kind.as_str(), p.r#ref.as_str()), p.version)
                .is_some()
        {
            return Err("invalid_pointer");
        }
    }
    Ok(seen)
}

impl Change {
    fn check(&self, encounter: &str) -> Verdict<&'static str> {
        let targets = match self {
            Self::Final { targets }
            | Self::Correction { targets, .. }
            | Self::Withdrawal { targets, .. } => targets,
        };
        let current = index(targets)?;
        if targets
            .iter()
            .any(|p| p.kind == "Encounter" && p.r#ref != encounter)
        {
            return Err("wrong_encounter");
        }
        match self {
            Self::Final { .. } => Ok("read_final_facts"),
            Self::Correction { previous, .. } => {
                let prior = index(previous)?;
                if current.len() != prior.len()
                    || !prior
                        .iter()
                        .all(|(id, v)| current.get(id).is_some_and(|n| n > v))
                {
                    return Err("lineage_mismatch");
                }
                Ok("read_corrected_facts")
            }
            Self::Withdrawal { reason, .. } => {
                if reason != "withdrawn"
                    && !(reason == "entered_in_error"
                        && targets.len() == 1
                        && targets[0].kind != "Encounter")
                {
                    return Err("withdrawal_scope");
                }
                Ok("review_withdrawal")
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    tenant_id: String,
    route_id: String,
    source_id: String,
    destination_id: String,
    link_id: String,
    profile: String,
    purpose: String,
    facts_pin: String,
    link_pin: String,
    mapping_pin: String,
    source_event_id: String,
    message_id: String,
    delivery_id: String,
    encounter_ref: String,
    change: Change,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    route_id: String,
    delivery_id: String,
    recipient_id: String,
    event_sha256: String,
    action: String,
    status: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    route: Route,
    event: Event,
    receipt: Receipt,
}

impl Evidence {
    fn check(&self) -> Verdict<&str> {
        let Self {
            route: r,
            event: e,
            receipt: a,
        } = self;
        if r.state != "pilot"
            || !(r.grant == "active"
                || (r.grant == "historical" && matches!(e.change, Change::Withdrawal { .. })))
        {
            return Err("route_denied");
        }
        if ![
            &e.route_id,
            &e.tenant_id,
            &e.source_id,
            &e.destination_id,
            &e.link_id,
            &e.source_event_id,
            &e.message_id,
            &e.delivery_id,
            &e.encounter_ref,
        ]
        .iter()
        .all(|s| valid_id(s))
            || e.source_id == e.destination_id
            || e.route_id != r.route_id
            || e.tenant_id != r.tenant_id
            || e.source_id != r.source_id
            || e.destination_id != r.destination_id
            || e.link_id != r.link_id
        {
            return Err("binding_mismatch");
        }
        if r.profile != "openchart-billing-v1"
            || e.profile != r.profile
            || r.purpose != "billing"
            || e.purpose != r.purpose
            || r.facts_pin != FACTS
            || e.facts_pin != FACTS
            || r.link_pin != LINK
            || e.link_pin != LINK
            || r.mapping_pin != MAPPING
            || e.mapping_pin != MAPPING
        {
            return Err("profile_mismatch");
        }
        let action = e.change.check(&e.encounter_ref)?;
        // All allowed values are ASCII tokens and safe integers. Value sorts object keys.
        let json = serde_json::to_value(e)
            .map_err(|_| "invalid_event")?
            .to_string();
        let digest = format!("{:x}", Sha256::digest(json.as_bytes()));
        if a.event_sha256 != digest
            || a.route_id != e.route_id
            || a.recipient_id != e.destination_id
            || a.delivery_id != e.delivery_id
            || a.action != action
        {
            return Err("receipt_mismatch");
        }
        match (a.status.as_str(), &e.change) {
            ("accepted", _)
            | ("retry", Change::Correction { .. })
            | ("reconcile", Change::Withdrawal { .. }) => Ok(&a.status),
            _ => Err("invalid_disposition"),
        }
    }
}

fn run() -> Verdict<()> {
    let mut buf = Vec::new();
    io::stdin()
        .take(LIMIT + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "read_error")?;
    if buf.len() as u64 > LIMIT {
        return Err("too_large");
    }
    let bundle: Evidence = serde_json::from_slice(&buf).map_err(|_| "invalid_shape")?;
    println!("{}", bundle.check()?);
    Ok(())
}
fn main() {
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "a38eeec4-26d6-4408-8e2e-63c2257e69a9";
    fn p(n: u64) -> Pointer {
        Pointer {
            kind: "Condition".into(),
            r#ref: ID.into(),
            version: n,
        }
    }
    #[test]
    fn pointer_version_bounds() {
        for n in [0, 9_007_199_254_740_992] {
            assert!(index(&[p(n)]).is_err());
        }
        assert!(index(&[p(1), p(2)]).is_err());
        assert!(index(&[]).is_err());
    }
    #[test]
    fn correction_advances_exactly_the_named_resource() {
        for n in [1, 2, 3] {
            let change = Change::Correction {
                targets: vec![p(n)],
                previous: vec![p(2)],
            };
            assert_eq!(change.check(ID).is_ok(), n > 2);
        }
        let other = Pointer {
            kind: "Procedure".into(),
            ..p(2)
        };
        assert!(Change::Correction {
            targets: vec![other],
            previous: vec![p(1)]
        }
        .check(ID)
        .is_err());
    }
    #[test]
    fn no_encounter_specific_reason() {
        let visit = Pointer {
            kind: "Encounter".into(),
            ..p(1)
        };
        assert!(Change::Withdrawal {
            targets: vec![visit],
            reason: "entered_in_error".into()
        }
        .check(ID)
        .is_err());
    }
    #[test]
    fn no_extra_content_or_duplicate_fields() {
        for s in [
            r#"{"type":"final","targets":[],"note":"x"}"#,
            r#"{"type":"final","targets":[],"targets":[]}"#,
        ] {
            assert!(serde_json::from_str::<Change>(s).is_err());
        }
    }
}
