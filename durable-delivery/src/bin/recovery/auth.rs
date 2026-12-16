use super::state::{Command, State};
use super::{require, Result};
use openhealthhub_route_authorization::Binding;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Editor,
    Source,
    Destination,
    Approver,
    Operator,
    Worker,
    Direct,
    Auditor,
    Pause,
}

type Key = [u8; 32];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Boot {
    pub binding: Binding,
    pub secret: Key,
    principals: BTreeMap<Role, Key>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    payload: String,
    signature: String,
    current: [String; 3],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    generation: u64,
    revision: u64,
    challenge: String,
    command: Command,
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "entropy")?;
    Ok(bytes)
}

pub fn challenge() -> Result<String> {
    Ok(format!("{:032x}", u128::from_be_bytes(random()?)))
}

fn authentic(k: &Key, message: &[u8], tag: &str) -> bool {
    if tag.len() != 64 || !tag.is_ascii() {
        return false;
    }
    let mut decoded = [0; 32];
    for (i, b) in decoded.iter_mut().enumerate() {
        let Ok(byte) = u8::from_str_radix(&tag[2 * i..2 * i + 2], 16) else {
            return false;
        };
        *b = byte;
    }
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, k), message, &decoded).is_ok()
}

impl Boot {
    pub fn validate(&self) -> Result<()> {
        let keys: BTreeSet<_> = self.principals.values().chain([&self.secret]).collect();
        require(
            self.binding.valid()
                && self.principals.len() == 9
                && keys.len() == 10
                && !keys.contains(&[0; 32]),
        )
    }
    pub fn fingerprint(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(&self.binding, &self.principals))?)
    }
    fn credential(&self, key: &Key, generation: u64) -> Key {
        if generation == 1 {
            return *key;
        }
        let input = [b"rotate/".as_slice(), &generation.to_be_bytes(), key].concat();
        let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &self.secret), &input);
        let mut derived = [0; 32];
        derived.copy_from_slice(mac.as_ref());
        derived
    }
    pub fn verify(&self, e: Envelope, challenge: &str, s: &State) -> Option<(Role, Command, bool)> {
        let frame = e.payload.as_bytes();
        let req: Request = serde_json::from_slice(frame).ok()?;
        if frame.len() > 65536 && !matches!(req.command, Command::Compare { .. }) {
            return None;
        }
        let observed: serde_json::Value = serde_json::from_slice(frame).ok()?;
        if serde_json::to_value(&req).ok()? != observed {
            return None;
        }
        if req.challenge != challenge
            || req.generation != s.generation
            || req.revision != s.revision
        {
            return None;
        }
        let role = self
            .principals
            .iter()
            .find(|(_, k)| authentic(&self.credential(k, s.generation), frame, &e.signature))?
            .0;
        let proof = [b"current/".as_slice(), frame].concat();
        let live = [Role::Source, Role::Destination, Role::Pause]
            .into_iter()
            .zip(e.current)
            .all(|(r, tag)| {
                authentic(
                    &self.credential(&self.principals[&r], s.generation),
                    &proof,
                    &tag,
                )
            });
        Some((*role, req.command, live))
    }
}
