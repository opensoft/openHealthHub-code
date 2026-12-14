//! Test-only trust domain. The pilot has no public listener or host trust store.
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    server::{danger::ClientCertVerifier, WebPkiClientVerifier},
    RootCertStore, ServerConfig, ServerConnection,
};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(300);

/// A single, irreversible lifetime per trust domain. A saved policy or a
/// second authority can only retain this handle, never extend the deadline.
#[derive(Clone)]
pub struct Lifetime {
    start: Instant,
    retired: Arc<AtomicBool>,
}
impl Lifetime {
    pub fn new(start: Instant) -> Self {
        Self {
            start,
            retired: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn live(&self, now: Instant) -> bool {
        if now
            .checked_duration_since(self.start)
            .is_none_or(|d| d >= LIMIT)
        {
            self.retire();
        }
        !self.retired.load(Ordering::Acquire)
    }
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }
    pub(crate) fn same_run(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.retired, &other.retired)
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
        let now = Instant::now();
        if !self.run.live(now) || now >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(self.deadline - now)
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
        self.run.live(Instant::now())
            && self
                .verifier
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

    /// Authenticate an isolated pilot connection. No payload handling in 002.
    pub fn authenticate(&self, socket: TcpStream) -> io::Result<Peer> {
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
        Ok(Peer {
            chain: chain.to_vec(),
            verifier: self.verifier.clone(),
            leaf: Sha256::digest(leaf.as_ref()).into(),
            ca: self.ca,
            run: self.run.clone(),
        })
    }
}
