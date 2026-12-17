//! One supervised process per PostgreSQL database. The witness and run
//! keys are excluded from any hub checkpoint.
#[path = "upgrade.rs"]
mod upgrade;
use super::auth::{random, Boot};
use super::state::State;
use super::{require, Result};
use postgres::{Client, NoTls, Transaction};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const WITNESS: &str = "witness";
const PENDING: &str = "pending";
const STAGED_COPY: &str = "checkpoint.staged";

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Link {
    transaction: String,
    previous: [u8; 32],
}

pub struct Journal {
    db: Client,
    cipher: LessSafeKey,
    context: Vec<u8>,
}

fn publish() -> Result<()> {
    fs::rename(PENDING, WITNESS)?;
    File::open(".")?.sync_all()?;
    Ok(())
}

fn stage(data: &[u8]) -> Result<()> {
    require(!Path::new(PENDING).try_exists()?)?;
    replace(PENDING, data)
}

fn replace(name: &str, data: &[u8]) -> Result<()> {
    let temporary = format!("{name}.new");
    // This private file has never been published. Only the exclusive
    // advisory-lock holder can start a new attempt.
    if Path::new(&temporary).try_exists()? {
        fs::remove_file(&temporary)?;
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .mode(0o600)
        .write(true)
        .open(&temporary)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::rename(temporary, name)?;
    File::open(".")?.sync_all()?;
    Ok(())
}

pub fn checkpoint() -> Result<String> {
    let bytes = fs::read(WITNESS)?;
    replace(STAGED_COPY, &bytes)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn finish_copy(current: Option<&str>) -> Result<()> {
    if Path::new(STAGED_COPY).try_exists()? {
        let hash = format!("{:x}", Sha256::digest(fs::read(STAGED_COPY)?));
        if current == Some(hash.as_str()) {
            fs::rename(STAGED_COPY, "checkpoint")?;
        } else {
            fs::remove_file(STAGED_COPY)?;
        }
        File::open(".")?.sync_all()?;
    }
    Ok(())
}

pub fn authenticated_copy(digest: &str) -> Result<Vec<u8>> {
    let bytes = fs::read("checkpoint")?;
    require(format!("{:x}", Sha256::digest(&bytes)) == digest)?;
    Ok(bytes)
}

fn rebuild(
    tx: &mut Transaction,
    old: &[u8],
    revision: i64,
    backup: &[u8],
    prior: i64,
) -> Result<()> {
    tx.batch_execute("LOCK TABLE public.recovery IN ACCESS EXCLUSIVE MODE")?;
    require(
        tx.query_opt(
            "SELECT 1 FROM public.recovery WHERE revision=$1 AND body=$2",
            &[&revision, &old],
        )?
        .is_some(),
    )?;
    replace("restored", backup)?;
    tx.batch_execute("TRUNCATE TABLE public.recovery")?;
    require(
        tx.execute(
            "INSERT INTO public.recovery(revision,body) VALUES ($1,$2)",
            &[&prior, &backup],
        )? == 1,
    )?;
    Ok(())
}

impl Journal {
    pub fn connect(boot: &Boot, initialize: bool) -> Result<Self> {
        let mut db = Client::connect(
            "host=/tmp/source/socket user=nobody dbname=postgres connect_timeout=3",
            NoTls,
        )?;
        db.batch_execute("SET search_path=pg_catalog,public; SET lock_timeout='4s'; SET statement_timeout='6s'; SET synchronous_commit=on;")?;
        require(
            db.query_one("SELECT pg_try_advisory_lock(11001)", &[])?
                .get(0),
        )?;
        let key = UnboundKey::new(&aead::AES_256_GCM, &boot.secret).map_err(|_| "key")?;
        let cluster: String = db
            .query_one(
                "SELECT system_identifier::text FROM pg_control_system()",
                &[],
            )?
            .get(0);
        let mut journal = Self {
            db,
            cipher: LessSafeKey::new(key),
            context: [boot.fingerprint()?, cluster.into_bytes()].concat(),
        };
        if initialize {
            journal.create(boot)?;
        }
        Ok(journal)
    }

    fn create(&mut self, boot: &Boot) -> Result<()> {
        require(!Path::new(WITNESS).try_exists()? && !Path::new(PENDING).try_exists()?)?;
        let bytes = Self::seal(
            &self.cipher,
            &self.context,
            &State::fresh(boot.binding.clone())?,
        )?;
        let mut tx = self.db.transaction()?;
        tx.batch_execute("CREATE TABLE public.recovery (singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),revision bigint NOT NULL,body bytea NOT NULL)")?;
        tx.execute(
            "INSERT INTO public.recovery (revision,body) VALUES (0,$1)",
            &[&bytes],
        )?;
        stage(&bytes)?;
        tx.commit()?;
        publish()
    }

    fn seal(cipher: &LessSafeKey, context: &[u8], state: &State) -> Result<Vec<u8>> {
        let iv = random()?;
        let mut body = serde_json::to_vec(state)?;
        cipher
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::from(context),
                &mut body,
            )
            .map_err(|_| "encryption")?;
        Ok([iv.as_slice(), &body].concat())
    }

    pub fn preflight(boot: &Boot, cluster: u64) -> Result<serde_json::Value> {
        require(!Path::new(PENDING).try_exists()? && !Path::new(STAGED_COPY).try_exists()?)?;
        let key = UnboundKey::new(&aead::AES_256_GCM, &boot.secret).map_err(|_| "key")?;
        let context = [boot.fingerprint()?, cluster.to_string().into_bytes()].concat();
        let cipher = LessSafeKey::new(key);
        let state = Self::read_state(&cipher, &context, &fs::read(WITNESS)?)?;
        let mut report = state.transition_inventory()?;
        report["migrated"] = serde_json::Value::Bool(false);
        Ok(report)
    }

    fn decrypt(&self, bytes: &[u8]) -> Result<State> {
        Self::read_state(&self.cipher, &self.context, bytes)
    }

    fn read_state(cipher: &LessSafeKey, context: &[u8], bytes: &[u8]) -> Result<State> {
        require((28..=4_194_304).contains(&bytes.len()))?;
        let (nonce, body) = bytes.split_at(12);
        let mut data = body.to_vec();
        let raw = cipher
            .open_in_place(
                Nonce::assume_unique_for_key(nonce.try_into()?),
                Aad::from(context),
                &mut data,
            )
            .map_err(|_| "authentication")?;
        Ok(serde_json::from_slice(raw)?)
    }

    fn recover_stage(&mut self, previous: &[u8], current: &[u8]) -> Result<()> {
        let prior = self.decrypt(previous)?;
        let staged = fs::read(PENDING)?;
        let next = self.decrypt(&staged)?;
        let link = next.link.ok_or("missing transaction")?;
        let digest: [u8; 32] = Sha256::digest(previous).into();
        require(link.previous == digest && prior.revision.checked_add(1) == Some(next.revision))?;
        let status: Option<String> = self
            .db
            .query_one(
                "SELECT pg_xact_status($1::text::xid8)::text",
                &[&link.transaction],
            )?
            .get(0);
        match status.as_deref() {
            Some("committed") if current == staged => publish(),
            Some("aborted") if current == previous => {
                fs::remove_file(PENDING)?;
                File::open(".")?.sync_all()?;
                Ok(())
            }
            _ => Err("unknown recovery outcome".into()),
        }
    }

    pub fn verified(&mut self) -> Result<State> {
        let record = self.db.query_one(
            "SELECT revision,body FROM public.recovery WHERE singleton",
            &[],
        )?;
        let revision: i64 = record.get(0);
        let bytes: Vec<u8> = record.get(1);
        let state = self.decrypt(&bytes)?;
        require(i64::try_from(state.revision)? == revision)?;
        let previous = fs::read(WITNESS)?;
        if Path::new(PENDING).try_exists()? {
            self.recover_stage(&previous, &bytes)?;
        } else {
            require(previous == bytes)?;
        }
        state.clock()?;
        finish_copy(state.checkpoint.as_deref())?;
        Ok(state)
    }

    pub fn commit(&mut self, state: &mut State, old: u64) -> Result<()> {
        let next = i64::try_from(state.revision)?;
        let revision = i64::try_from(old)?;
        let original = fs::read(WITNESS)?;
        require(self.decrypt(&original)?.revision == old && next == revision + 1)?;
        let base = match state.restore_copy.as_ref() {
            Some(backup) => {
                let prior = self.decrypt(backup)?;
                require(state.includes(&prior))?;
                Some((backup, i64::try_from(prior.revision)?))
            }
            None => None,
        };
        let mut tx = self.db.transaction()?;
        state.link = Some(Link {
            transaction: tx
                .query_one("SELECT pg_current_xact_id()::text", &[])?
                .get(0),
            previous: Sha256::digest(&original).into(),
        });
        let bytes = Self::seal(&self.cipher, &self.context, state)?;
        // Replay the separately witnessed high-water image over the authenticated
        // prior ledger, with no externally visible interval of stale authority.
        let (original, revision) = if let Some((backup, prior)) = base {
            rebuild(&mut tx, &original, revision, backup, prior)?;
            (backup, prior)
        } else {
            (&original, revision)
        };
        require(tx.execute("UPDATE public.recovery SET revision=$1, body=$2 WHERE singleton AND revision=$3 AND body=$4",
            &[&next,&bytes,&revision,&original])?==1)?;
        stage(&bytes)?;
        state.check_commit()?;
        tx.commit()?;
        publish()
    }
}
