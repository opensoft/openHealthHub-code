//! The private witness lives outside PostgreSQL backups. An interrupted
//! publication holds the writer, including after a database-only rollback.
use super::{clock, digest, nonce, require, Boot, Result, State};
use postgres::{Client, NoTls};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(super) struct Journal {
    db: Client,
    key: LessSafeKey,
    aad: Vec<u8>,
}

fn publish(body: &[u8]) -> Result<()> {
    let mut stage = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open("pending")?;
    stage.write_all(digest(body).as_bytes())?;
    stage.sync_all()?;
    fs::rename("pending", "witness")?;
    File::open(".")?.sync_all()?;
    Ok(())
}

impl Journal {
    pub fn connect(boot: &Boot, init: bool) -> Result<Self> {
        require(!Path::new("external-stop").try_exists()?)?;
        let mut db = Client::connect(
            "host=/tmp/source/socket user=nobody dbname=postgres connect_timeout=3",
            NoTls,
        )?;
        db.batch_execute("SET search_path=pg_catalog,public;SET lock_timeout='2s';SET statement_timeout='3s';SET synchronous_commit=on")?;
        require(
            db.query_one("SELECT pg_try_advisory_lock(15015)", &[])?
                .get(0),
        )?;
        let cluster: String = db
            .query_one(
                "SELECT system_identifier::text FROM pg_control_system()",
                &[],
            )?
            .get(0);
        let epoch = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let aad = serde_json::to_vec(&(
            "persistent/v1",
            cluster,
            epoch,
            &boot.scope,
            &boot.binding,
            &boot.roots,
        ))?;
        let key =
            LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, &boot.secret).map_err(|_| "key")?);
        let mut this = Self { db, key, aad };
        require(!Path::new("pending").try_exists()? && !Path::new("publishing").try_exists()?)?;
        if init {
            require(!Path::new("witness").try_exists()?)?;
            let data = this.seal(&State::default())?;
            let mut tx = this.db.transaction()?;
            tx.batch_execute("CREATE TABLE public.persistent (id int primary key check(id=1), body bytea not null)")?;
            tx.execute("INSERT INTO public.persistent VALUES(1,$1)", &[&data])?;
            tx.commit()?;
            publish(&data)?;
        }
        Ok(this)
    }

    fn seal(&self, state: &State) -> Result<Vec<u8>> {
        let mut body = serde_json::to_vec(state)?;
        let iv = super::bytes::<12>(&nonce()?[..24]).ok_or("entropy")?;
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::from(&self.aad),
                &mut body,
            )
            .map_err(|_| "seal")?;
        Ok([iv.as_slice(), &body].concat())
    }

    pub fn read(&mut self) -> Result<(State, String)> {
        let mut body: Vec<u8> = self
            .db
            .query_one("SELECT body FROM public.persistent", &[])?
            .get(0);
        let hash = digest(&body);
        require(
            body.len() > 28
                && fs::read_to_string("witness")? == hash
                && !Path::new("pending").try_exists()?
                && !Path::new("publishing").try_exists()?
                && !Path::new("external-stop").try_exists()?,
        )?;
        let iv = Nonce::try_assume_unique_for_key(&body[..12]).map_err(|_| "iv")?;
        let data = self
            .key
            .open_in_place(iv, Aad::from(&self.aad), &mut body[12..])
            .map_err(|_| "open")?;
        let state: State = serde_json::from_slice(data)?;
        require(clock()? >= state.last)?;
        Ok((state, hash))
    }

    pub fn commit(&mut self, mut state: State, prior: &str, deadline: u64) -> Result<()> {
        state.last = clock()?;
        let body = self.seal(&state)?;
        let mut tx = self.db.transaction()?;
        let old: Vec<u8> = tx
            .query_one("SELECT body FROM public.persistent FOR UPDATE", &[])?
            .get(0);
        require(digest(&old) == prior && fs::read_to_string("witness")? == prior)?;
        require(tx.execute("UPDATE public.persistent SET body=$1 WHERE id=1", &[&body])? == 1)?;
        let now = clock()?;
        require(now >= state.last && now < deadline)?;
        // The marker is intentionally retained on any indeterminate write.
        // Never reopen a late resume after a successful database commit.
        let marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open("publishing")?;
        marker.sync_all()?;
        let directory = File::open(".")?;
        directory.sync_all()?;
        require(!Path::new("external-stop").try_exists()?)?;
        tx.commit()?;
        publish(&body)?;
        require(!Path::new("external-stop").try_exists()?)?;
        require(clock()? < deadline)?;
        fs::remove_file("publishing")?;
        directory.sync_all()?;
        Ok(())
    }
}
