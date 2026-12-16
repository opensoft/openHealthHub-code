//! One supervised process per PostgreSQL database. The witness and run
//! keys are excluded from any hub checkpoint.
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
    let mut file = OpenOptions::new()
        .create_new(true)
        .mode(0o600)
        .write(true)
        .open(PENDING)?;
    file.write_all(data)?;
    file.sync_all()?;
    File::open(".")?.sync_all()?;
    Ok(())
}

fn replace(name: &str, data: &[u8]) -> Result<()> {
    let temporary = format!("{name}.new");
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
    replace("checkpoint", &bytes)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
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
            "host=/tmp/socket user=nobody dbname=postgres connect_timeout=3",
            NoTls,
        )?;
        db.batch_execute("SET search_path=pg_catalog,public; SET lock_timeout='4s'; SET statement_timeout='6s'; SET synchronous_commit=on;")?;
        require(
            db.query_one("SELECT pg_try_advisory_lock(11001)", &[])?
                .get(0),
        )?;
        let key = UnboundKey::new(&aead::AES_256_GCM, &boot.secret).map_err(|_| "key")?;
        let mut journal = Self {
            db,
            cipher: LessSafeKey::new(key),
            context: boot.fingerprint()?,
        };
        if initialize {
            journal.create(boot)?;
        }
        Ok(journal)
    }

    fn create(&mut self, boot: &Boot) -> Result<()> {
        require(!Path::new(WITNESS).try_exists()? && !Path::new(PENDING).try_exists()?)?;
        let bytes = self.seal(&State::fresh(boot.binding.clone())?)?;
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

    fn seal(&self, state: &State) -> Result<Vec<u8>> {
        let iv = random()?;
        let mut body = serde_json::to_vec(state)?;
        self.cipher
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::from(&self.context),
                &mut body,
            )
            .map_err(|_| "encryption")?;
        Ok([iv.as_slice(), &body].concat())
    }

    fn decrypt(&self, bytes: &[u8]) -> Result<State> {
        require((28..=4_194_304).contains(&bytes.len()))?;
        let (nonce, body) = bytes.split_at(12);
        let mut data = body.to_vec();
        let raw = self
            .cipher
            .open_in_place(
                Nonce::assume_unique_for_key(nonce.try_into()?),
                Aad::from(&self.context),
                &mut data,
            )
            .map_err(|_| "authentication")?;
        Ok(serde_json::from_slice(raw)?)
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
            let old = self.decrypt(&previous)?;
            require(
                fs::read(PENDING)? == bytes && old.revision.checked_add(1) == Some(state.revision),
            )?;
            publish()?;
        } else {
            require(previous == bytes)?;
        }
        state.clock()?;
        Ok(state)
    }

    pub fn commit(&mut self, state: &State, old: u64) -> Result<()> {
        let bytes = self.seal(state)?;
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
        state.check_commit()?;
        stage(&bytes)?;
        tx.commit()?;
        publish()
    }
}
