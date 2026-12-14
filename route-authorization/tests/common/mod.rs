use openhealthhub_route_authorization::transport::{loopback, Gateway, Peer};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    ClientConfig, ClientConnection, RootCertStore,
};
use sha2::{Digest, Sha256};
use std::{
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};
use time::OffsetDateTime;

pub struct Lab {
    ca: Certificate,
    key: KeyPair,
    pub gateway: Gateway,
}

fn params(name: &str) -> CertificateParams {
    let mut p = CertificateParams::new(vec![name.into()]).unwrap();
    let now = OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::minutes(1);
    p.not_after = now + time::Duration::minutes(5);
    p.distinguished_name.push(rcgen::DnType::CommonName, name);
    p
}

impl Lab {
    pub fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut p = params("pilot.test");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = p.self_signed(&key).unwrap();
        let server_key = KeyPair::generate().unwrap();
        let mut s = params("localhost");
        s.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server = s.signed_by(&server_key, &ca, &key).unwrap();
        let gateway = Gateway::new(
            ca.der().clone(),
            server.der().clone(),
            PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )
        .unwrap();
        Self { ca, key, gateway }
    }

    pub fn issuer(&self) -> [u8; 32] {
        Sha256::digest(self.ca.der().as_ref()).into()
    }

    pub fn leaf(&self, name: &str) -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
        let key = KeyPair::generate().unwrap();
        let mut p = params(name);
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = p.signed_by(&key, &self.ca, &self.key).unwrap();
        (
            cert.der().clone(),
            PrivatePkcs8KeyDer::from(key.serialize_der()),
        )
    }

    pub fn connect(
        &self,
        identity: Option<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>,
    ) -> Option<Peer> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.der().clone()).unwrap();
        let builder = ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
        let cfg = match identity {
            Some((cert, key)) => builder
                .with_client_auth_cert(vec![cert], key.into())
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        let listener =
            TcpListener::bind(loopback("127.0.0.1:0".parse().unwrap()).unwrap()).unwrap();
        let addr = loopback(listener.local_addr().unwrap()).unwrap();
        let mut socket = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (stream, _) = listener.accept().unwrap();
        let client = thread::spawn(move || {
            let mut conn =
                ClientConnection::new(cfg.into(), "localhost".try_into().unwrap()).unwrap();
            let result = conn.complete_io(&mut socket);
            (socket, result)
        });
        let verified = self.gateway.authenticate(stream).ok();
        let (_socket, result) = client.join().unwrap();
        if verified.is_some() {
            result.unwrap();
        }
        verified
    }
}
