//! Test-only trust domain. The pilot has no public listener or host trust store.
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    server::{danger::ClientCertVerifier, WebPkiClientVerifier},
    RootCertStore, ServerConfig, ServerConnection,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(300);

/// A single, irreversible lifetime per trust domain. A saved policy or a
/// second authority can only retain this handle, never extend the deadline.
#[derive(Clone)]
pub struct Lifetime {
    start: Instant,
    state: Arc<Mutex<RunState>>,
}

#[derive(Default)]
struct RunState {
    retired: bool,
    revoked: BTreeSet<[u8; 32]>,
    revisions: BTreeMap<(uuid::Uuid, uuid::Uuid), u64>,
}
impl RunState {
    fn eligible(&self, peer: &Peer, expires: Instant) -> bool {
        !self.revoked.contains(&peer.leaf) && peer.valid_chain() && Instant::now() < expires
    }
    fn current(&self, binding: &crate::Binding, revision: u64) -> bool {
        !self.retired
            && self
                .revisions
                .get(&(binding.tenant_id, binding.route_id))
                .copied()
                .unwrap_or_default()
                == revision
    }
}

impl Lifetime {
    pub fn new(start: Instant) -> Self {
        Self {
            start,
            state: Arc::default(),
        }
    }
    pub fn live(&self, now: Instant) -> bool {
        if now
            .checked_duration_since(self.start)
            .is_none_or(|d| d >= LIMIT)
        {
            self.retire();
        }
        self.state.lock().is_ok_and(|state| !state.retired)
    }
    pub fn retire(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.retired = true;
            state.revoked.clear();
            state.revisions.clear();
        }
    }
    pub(crate) fn same_run(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }

    // All verifications for the same tenant and route share a revision.
    // A newly constructed policy always starts at zero, never the latest grant.
    pub(crate) fn current(&self, binding: &crate::Binding, revision: u64) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.current(binding, revision))
    }

    /// Hold the same mutex used by revisions, rotation and teardown until
    /// the bounded local effect commits. Never call back into this run.
    pub(crate) fn release<T>(
        &self,
        binding: &crate::Binding,
        revision: u64,
        peer: &Peer,
        expires: Instant,
        effect: impl FnOnce() -> T,
    ) -> Option<T> {
        let state = self.state.lock().ok()?;
        if !state.current(binding, revision)
            || !state.eligible(peer, expires.min(self.start + LIMIT))
        {
            return None;
        }
        let result = effect();
        drop(state);
        Some(result)
    }

    /// A single bounded commit may depend on multiple verified recipients.
    /// Keep all checks under one trust-domain lock, with no nested release.
    pub(crate) fn release_group<T>(
        &self,
        members: &[(&crate::Binding, u64, &Peer, Instant)],
        effect: impl FnOnce() -> T,
    ) -> Option<T> {
        let state = self.state.lock().ok()?;
        if members.is_empty()
            || !members.iter().all(|(binding, revision, peer, expires)| {
                self.same_run(peer.lifetime())
                    && state.current(binding, *revision)
                    && state.eligible(peer, (*expires).min(self.start + LIMIT))
            })
        {
            return None;
        }
        let result = effect();
        drop(state);
        Some(result)
    }

    pub(crate) fn advance(
        &self,
        binding: &crate::Binding,
        expected: u64,
        operator: Option<(&Peer, Instant)>,
    ) -> Option<u64> {
        let mut state = self.state.lock().ok()?;
        if state.retired
            || operator.is_some_and(|(peer, expires)| !state.eligible(peer, expires))
            || Instant::now() >= self.start + LIMIT
        {
            return None;
        }
        let revision = state
            .revisions
            .entry((binding.tenant_id, binding.route_id))
            .or_default();
        if *revision != expected {
            return None;
        }
        *revision = expected.checked_add(1)?;
        Some(*revision)
    }

    pub(crate) fn revoke(&self, keys: impl Iterator<Item = [u8; 32]>) {
        if let Ok(mut state) = self.state.lock() {
            if !state.retired {
                state.revoked.extend(keys);
            }
        }
    }

    fn accepts(&self, leaf: &[u8; 32]) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| !state.retired && !state.revoked.contains(leaf))
    }
}

/// rustls may read or write many fragments inside a single complete_io call.
/// Recompute the remaining budget immediately before every blocking syscall.
struct Handshake<'a> {
    socket: TcpStream,
    deadline: Instant,
    run: &'a Lifetime,
}

impl Handshake<'_> {
    fn remaining(&self) -> io::Result<Duration> {
        if !self.run.live(Instant::now()) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // Recompute after waiting for any committing effect on this run.
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}
impl Read for Handshake<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buf)
    }
}
impl Write for Handshake<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.flush()
    }
}

pub fn loopback(addr: SocketAddr) -> io::Result<SocketAddr> {
    if !addr.ip().is_loopback() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(addr)
}

/// Evidence is issued only after a verified handshake, never from request fields.
pub struct Peer {
    chain: Vec<CertificateDer<'static>>,
    verifier: Arc<dyn ClientCertVerifier>,
    leaf: [u8; 32],
    ca: [u8; 32],
    run: Lifetime,
}
impl Peer {
    pub fn fingerprint(&self) -> [u8; 32] {
        self.leaf
    }
    pub fn issuer(&self) -> [u8; 32] {
        self.ca
    }
    pub(crate) fn lifetime(&self) -> &Lifetime {
        &self.run
    }
    pub fn current(&self) -> bool {
        self.run.live(Instant::now()) && self.run.accepts(&self.leaf) && self.valid_chain()
    }
    fn valid_chain(&self) -> bool {
        self.verifier
            .verify_client_cert(
                &self.chain[0],
                &self.chain[1..],
                rustls::pki_types::UnixTime::now(),
            )
            .is_ok()
    }
}

pub struct Gateway {
    verifier: Arc<dyn ClientCertVerifier>,
    config: Arc<ServerConfig>,
    ca: [u8; 32],
    run: Lifetime,
}
impl Gateway {
    pub fn new(
        root: CertificateDer<'static>,
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let ca = Sha256::digest(root.as_ref()).into();
        let mut trust = RootCertStore::empty();
        trust.add(root)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(trust), provider.clone())
                .build()?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier.clone())
            .with_single_cert(vec![cert], key)?;
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        Ok(Self {
            config: Arc::new(config),
            verifier,
            ca,
            run: Lifetime::new(Instant::now()),
        })
    }

    /// Test issuer and leaf from the private run bootstrap. No system trust.
    pub fn from_der(
        root: Vec<u8>,
        cert: Vec<u8>,
        key: Vec<u8>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::new(
            root.into(),
            cert.into(),
            rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
        )
    }

    pub fn authenticate(&self, socket: TcpStream) -> io::Result<Peer> {
        self.accept(socket).map(|(peer, _, _)| peer)
    }

    /// Keep the absolute deadline across handshake, request and response.
    pub fn accept(&self, socket: TcpStream) -> io::Result<(Peer, impl Read + Write + '_, Instant)> {
        loopback(socket.local_addr()?)?;
        loopback(socket.peer_addr()?)?;
        let deadline = std::cmp::min(
            self.run.start + LIMIT,
            Instant::now() + Duration::from_secs(3),
        );
        let mut conn =
            ServerConnection::new(self.config.clone()).map_err(|_| io::ErrorKind::InvalidData)?;
        let mut io = Handshake {
            socket,
            deadline,
            run: &self.run,
        };
        while conn.is_handshaking() {
            conn.complete_io(&mut io)?;
        }
        io.remaining()?;
        let chain = conn
            .peer_certificates()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let leaf = chain.first().ok_or(io::ErrorKind::PermissionDenied)?;
        let leaf = Sha256::digest(leaf.as_ref()).into();
        if !self.run.accepts(&leaf) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let peer = Peer {
            chain: chain.to_vec(),
            verifier: self.verifier.clone(),
            leaf,
            ca: self.ca,
            run: self.run.clone(),
        };
        Ok((peer, rustls::StreamOwned::new(conn, io), deadline))
    }
}
