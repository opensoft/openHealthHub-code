//! Test-only trust domain. The pilot has no public listener or host trust store.
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    server::{danger::ClientCertVerifier, WebPkiClientVerifier},
    RootCertStore, ServerConfig, ServerConnection,
};
use sha2::{Digest, Sha256};
use std::{
    io,
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(300);

pub struct Lifetime(Option<Instant>);
impl Lifetime {
    pub fn new(start: Instant) -> Self {
        Self(Some(start))
    }
    pub fn live(&mut self, now: Instant) -> bool {
        if self
            .0
            .and_then(|s| now.checked_duration_since(s))
            .is_some_and(|d| d < LIMIT)
        {
            true
        } else {
            self.retire();
            false
        }
    }
    pub fn retire(&mut self) {
        self.0 = None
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
    until: Instant,
}
impl Peer {
    pub fn fingerprint(&self) -> [u8; 32] {
        self.leaf
    }
    pub fn issuer(&self) -> [u8; 32] {
        self.ca
    }
    pub fn current(&self) -> bool {
        Instant::now() < self.until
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
    until: Instant,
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
            until: Instant::now() + LIMIT,
        })
    }

    /// Authenticate an isolated pilot connection. No payload handling in 002.
    pub fn authenticate(&self, mut socket: TcpStream) -> io::Result<Peer> {
        loopback(socket.local_addr()?)?;
        loopback(socket.peer_addr()?)?;
        let deadline = std::cmp::min(self.until, Instant::now() + Duration::from_secs(3));
        let mut conn =
            ServerConnection::new(self.config.clone()).map_err(|_| io::ErrorKind::InvalidData)?;
        while conn.is_handshaking() {
            let left = deadline
                .checked_duration_since(Instant::now())
                .ok_or(io::ErrorKind::TimedOut)?;
            socket.set_read_timeout(Some(left))?;
            socket.set_write_timeout(Some(left))?;
            conn.complete_io(&mut socket)?;
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let chain = conn
            .peer_certificates()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let leaf = chain.first().ok_or(io::ErrorKind::PermissionDenied)?;
        Ok(Peer {
            chain: chain.to_vec(),
            verifier: self.verifier.clone(),
            leaf: Sha256::digest(leaf.as_ref()).into(),
            ca: self.ca,
            until: self.until,
        })
    }
}
