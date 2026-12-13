mod common;

use common::Lab;
use openhealthhub_route_authorization::transport::{loopback, Lifetime};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

#[test]
fn no_non_local_destinations() {
    for addr in [
        "0.0.0.0:0",
        "192.0.2.1:443",
        "[::]:443",
        "[2001:db8::1]:443",
    ] {
        assert!(loopback(addr.parse().unwrap()).is_err());
    }
    assert!(loopback("127.0.0.1:0".parse().unwrap()).is_ok());
}

#[test]
fn run_deadline_and_teardown_are_final() {
    let start = Instant::now();
    let mut run = Lifetime::new(start);
    assert!(run.live(start));
    assert!(!run.live(start + Duration::from_secs(300)));
    assert!(!run.live(start));
    let mut abandoned = Lifetime::new(start);
    abandoned.retire();
    assert!(!abandoned.live(start));
}

#[test]
fn dedicated_client_trust_only() {
    let a = Lab::new();
    let b = Lab::new();
    let leaf = a.leaf("publisher.test");
    let expected: [u8; 32] = Sha256::digest(leaf.0.as_ref()).into();
    let peer = a.connect(Some(leaf)).unwrap();
    assert_eq!(peer.fingerprint(), expected);
    assert_eq!(peer.issuer(), a.issuer());
    assert!(a.connect(None).is_none());
    assert!(a.connect(Some(b.leaf("publisher.test"))).is_none());
}
