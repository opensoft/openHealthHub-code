//! Private synthetic writer. Only signed commands on inherited descriptors.
mod journal;
mod state;

use journal::Journal;
use openhealthhub_route_authorization::Binding;
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use state::{Command, State};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Keys = BTreeMap<String, String>;
const DOMAIN: &[u8] = b"openHealthHub/persistent/writer/v1\0";
const LIVE: [&str; 5] = ["source", "destination", "approver", "operator", "observer"];

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or("held".into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn bytes<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn nonce() -> Result<String> {
    let mut raw = [0; 32];
    SystemRandom::new().fill(&mut raw).map_err(|_| "entropy")?;
    Ok(hex(&raw))
}

fn clock() -> Result<u64> {
    // Same boot clock as the native commit gate, rounded down to 10 ms.
    let text = std::fs::read_to_string("/proc/uptime")?;
    let (secs, ticks) = text
        .split_whitespace()
        .next()
        .and_then(|v| v.split_once('.'))
        .ok_or("time")?;
    require(ticks.len() == 2)?;
    Ok(secs.parse::<u64>()? * 1000 + ticks.parse::<u64>()? * 10)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Boot {
    binding: Binding,
    scope: String,
    roots: Keys,
    secret: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signatures: Keys,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    challenge: String,
    checkpoint: String,
    generation: u64,
    expires: u64,
    command: Command,
}

impl Boot {
    fn validate(&self) -> Result<()> {
        let roots: BTreeSet<_> = self.roots.keys().map(String::as_str).collect();
        require(
            roots == LIVE.into_iter().chain(["fence", "decision"]).collect()
                && self.binding.valid()
                && self.secret != [0; 32]
                && bytes::<32>(&self.scope).is_some()
                && self.roots.values().collect::<BTreeSet<_>>().len() == roots.len()
                && self.roots.values().all(|k| self.key_valid(k)),
        )
    }

    fn key_valid(&self, k: &str) -> bool {
        bytes::<32>(k).is_some_and(|v| v != [0; 32] && v != self.secret)
    }

    fn verify(
        &self,
        envelope: Envelope,
        state: &State,
        challenge: &str,
        checkpoint: &str,
        now: u64,
    ) -> Option<Request> {
        let payload = envelope.payload.as_bytes();
        let req: Request = serde_json::from_slice(payload).ok()?;
        if req.challenge != challenge
            || req.checkpoint != checkpoint
            || req.generation != state.generation
            || req.expires <= now
            || req.expires > now + 2000
            || serde_json::to_vec(&serde_json::to_value(&req).ok()?).ok()? != payload
        {
            return None;
        }
        let roles: &[&str] = match req.command {
            Command::Fence => &["fence"],
            Command::Pause => &["operator"],
            Command::Revoke | Command::Unlink => &["source"],
            Command::Retire => &["destination"],
            Command::Resume => &[
                "source",
                "destination",
                "approver",
                "operator",
                "observer",
                "decision",
            ],
            _ => &[
                "source",
                "destination",
                "approver",
                "operator",
                "observer",
                "worker",
                "decision",
            ],
        };
        if roles.len() != envelope.signatures.len() {
            return None;
        }
        let message = [DOMAIN, payload].concat();
        for &role in roles {
            let public = if role == "worker" {
                match &req.command {
                    Command::Start { worker, .. } => worker,
                    _ => &state.worker,
                }
            } else {
                self.roots.get(role)?
            };
            UnparsedPublicKey::new(&ED25519, bytes::<32>(public)?)
                .verify(&message, &bytes::<64>(envelope.signatures.get(role)?)?)
                .ok()?;
        }
        Some(req)
    }
}

fn line(input: &mut impl BufRead) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    input.take(262144).read_until(b'\n', &mut buf)?;
    require(buf.last() == Some(&b'\n'))?;
    Ok(buf)
}

fn run() -> Result<()> {
    let mut input = io::stdin().lock();
    let boot: Boot = serde_json::from_slice(&line(&mut input)?)?;
    boot.validate()?;
    let init = match std::env::args().nth(1).as_deref() {
        Some("init") => true,
        Some("open") => false,
        _ => return Err("mode".into()),
    };
    let mut journal = Journal::connect(&boot, init)?;
    // The independent observer pins this process key when the pipe opens.
    // A decision to sign a request is never evidence that it was accepted.
    let material = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| "entropy")?;
    let attestor = Ed25519KeyPair::from_pkcs8(material.as_ref()).map_err(|_| "attestor")?;
    // A non-listening, never-read socket exposes the public key's owning
    // process to the independent local observer for this writer's lifetime.
    let name = format!("ohh15-{}", hex(attestor.public_key().as_ref()));
    let address = SocketAddr::from_abstract_name(name.as_bytes())?;
    let _marker = UnixDatagram::bind_addr(&address)?;
    let mut outcome = json!({"ok":true});
    let mut request_hash = String::new();
    loop {
        let (state, checkpoint) = journal.read()?;
        let challenge = nonce()?;
        let mut reply = state.report();
        reply["attestor"] = json!(hex(attestor.public_key().as_ref()));
        reply["challenge"] = json!(challenge);
        reply["checkpoint"] = json!(checkpoint);
        // This is a signed observation of a freshly read journal. It carries
        // no acceptance, no patient data and no authority to resume.
        if !request_hash.is_empty() {
            reply["observed_at"] = json!(clock()?);
            reply["request_hash"] = json!(request_hash);
            let mut status = json!({});
            for name in [
                "checkpoint",
                "generation",
                "paused",
                "fenced",
                "challenge",
                "observed_at",
                "request_hash",
            ] {
                status[name] = reply[name].clone();
            }
            let mut message = b"openHealthHub/persistent/status/v1\0".to_vec();
            message.extend(serde_json::to_vec(&status)?);
            reply["observation"] = json!(hex(attestor.sign(&message).as_ref()));
        }
        reply
            .as_object_mut()
            .unwrap()
            .extend(outcome.as_object().unwrap().clone());
        writeln!(io::stdout().lock(), "{reply}")?;
        io::stdout().flush()?;
        if input.fill_buf()?.is_empty() {
            return Ok(());
        }
        let env: Envelope = serde_json::from_slice(&line(&mut input)?)?;
        let (mut state, current) = journal.read()?;
        require(current == checkpoint)?;
        let now = clock()?;
        outcome = json!({"ok":false});
        let payload = env.payload.clone();
        request_hash = digest(payload.as_bytes());
        if let Some(req) = boot.verify(env, &state, &challenge, &checkpoint, now) {
            let deadline = state.limit(&req.command, req.expires);
            let (changed, result) = state.apply(req.command, &boot, now, &checkpoint)?;
            if changed {
                journal.commit(state, &checkpoint, deadline)?;
            }
            if clock()? < deadline {
                outcome = result;
                if changed && outcome["ok"] == true {
                    let until = outcome["expires"]
                        .as_u64()
                        .unwrap_or(deadline)
                        .min(deadline);
                    let message = [
                        b"openHealthHub/persistent/accepted/v1\0".as_slice(),
                        &until.to_be_bytes(),
                        payload.as_bytes(),
                    ]
                    .concat();
                    outcome["accepted_until"] = json!(until);
                    outcome["accepted"] = json!(hex(attestor.sign(&message).as_ref()));
                }
            }
        }
    }
}

fn main() -> std::process::ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    if run().is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
