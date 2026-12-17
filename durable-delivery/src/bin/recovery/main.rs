//! Single-route recovery coordinator. Run only under the trusted supervisor.
//! No public listener, test clock, credential lookup or fault controls.
mod auth;
mod journal;
mod state;

use auth::{Boot, Envelope};
use journal::Journal;
use serde::de::DeserializeOwned;
use std::io::{self, BufRead, Write};
use std::process::ExitCode;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or("unverified recovery".into())
}

fn next<T: DeserializeOwned>(input: &mut impl BufRead) -> Result<T> {
    use std::io::Read;
    let mut bytes = Vec::new();
    // A bounded comparison can include 64 events, each with 128 current
    // and 128 prior targets, plus their escaped JSON and receipt proofs.
    input.take(4_194_304).read_until(b'\n', &mut bytes)?;
    require(bytes.last() == Some(&b'\n'))?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn run() -> Result<()> {
    let mode = std::env::args().nth(1);
    let initialize = match mode.as_deref() {
        Some("init") => true,
        Some("open" | "upgrade" | "preflight") => false,
        _ => return Err("mode".into()),
    };
    require(std::env::args().len() == 2)?;
    let mut input = io::stdin().lock();
    let boot: Boot = next(&mut input)?;
    boot.validate()?;
    if mode.as_deref() == Some("preflight") {
        let report = Journal::preflight(&boot, next(&mut input)?)?;
        serde_json::to_writer(io::stdout().lock(), &report)?;
        println!();
        return Ok(());
    }
    let mut journal = Journal::connect(&boot, initialize)?;
    if mode.as_deref() == Some("upgrade") {
        let report = journal.upgrade(next(&mut input)?)?;
        serde_json::to_writer(io::stdout().lock(), &report)?;
        println!();
        return Ok(());
    }
    let mut result = state::Outcome::ready();
    loop {
        let challenge = auth::challenge()?;
        let current = journal.verified()?;
        let response = current.report(&result, &challenge)?;
        let mut out = io::stdout().lock();
        serde_json::to_writer(&mut out, &response)?;
        writeln!(out)?;
        out.flush()?;
        drop(out);
        // The supervisor closes stdin between requests to end a clean session.
        if input.fill_buf()?.is_empty() {
            return Ok(());
        }
        let request: Envelope = next(&mut input)?;
        let mut durable = journal.verified()?;
        require(current.revision == durable.revision)?;
        let verified = boot.verify(request, &challenge, &durable);
        let Some((role, command, live)) = verified else {
            result = state::Outcome::denied();
            continue;
        };
        let revision = durable.revision;
        result = durable.apply(role, command, live)?;
        if durable.revision != revision {
            journal.commit(&mut durable, revision)?;
        }
    }
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
