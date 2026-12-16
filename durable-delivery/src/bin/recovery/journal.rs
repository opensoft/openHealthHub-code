//! One supervised process per PostgreSQL database. The witness and run
//! keys are excluded from any hub checkpoint.
use super::auth::{random, Boot};
use super::state::State;
use super::{require, Result};
use postgres::{Client, NoTls};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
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
        let mut tx = self.db.transaction()?;
        require(tx.execute("UPDATE public.recovery SET revision=$1, body=$2 WHERE singleton AND revision=$3 AND body=$4",
            &[&next,&bytes,&revision,&original])?==1)?;
        state.check_commit()?;
        stage(&bytes)?;
        tx.commit()?;
        publish()
    }
}
