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

#[derive(Deserialize)]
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
                && self.principals.len() == 8
                && keys.len() == 9
                && !keys.contains(&[0; 32]),
        )
    }
    pub fn fingerprint(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(&self.binding, &self.principals))?)
    }
    pub fn verify(&self, e: Envelope, challenge: &str, s: &State) -> Option<(Role, Command, bool)> {
        let frame = e.payload.as_bytes();
        let req: Request = serde_json::from_slice(frame).ok()?;
        if req.challenge != challenge
            || req.generation != s.generation
            || req.revision != s.revision
        {
            return None;
        }
        let role = self
            .principals
            .iter()
            .find(|(_, k)| authentic(k, frame, &e.signature))?
            .0;
        let proof = [b"current/".as_slice(), frame].concat();
        let live = [Role::Source, Role::Destination, Role::Pause]
            .into_iter()
            .zip(e.current)
            .all(|(r, tag)| authentic(&self.principals[&r], &proof, &tag));
        Some((*role, req.command, live))
    }
}
