//! The client's `https` connections, before a spawned daemon: made by X25519
//! with ML-KEM-768 over TLS 1.3, or not made.
//!
//! The suite's TLS front stands where a hosted board's proxy does, and takes
//! one exchange at a time ([`Takes`]). The dialer is the shipped one but for
//! the root it trusts, the front's own certificate, so that no front is refused
//! for its certificate and what is told apart here is the exchange alone.

use std::io::empty;
use std::time::Duration;

use rustls::{NamedGroup, ProtocolVersion};
use skep_client::dial::{DialError, Dialer, Headers, Method, PlainHttp, Request, RequestHead};
use skep_client::Origin;

use crate::common::{spawn, tls_front_test_root, Takes, TlsFront};

/// Dials `front` for `/health` in both forms, and answers what each came to.
fn dialed(front: &TlsFront) -> [Result<u16, DialError>; 2] {
    let dialer = PlainHttp::new().trusting_test_root(&tls_front_test_root()).expect("the fixture certificate is a root");
    let origin = Origin::parse(&front.origin()).expect("canonical");
    let head = RequestHead { method: Method::Get, path: "/health".into(), headers: Vec::new(), content_length: None, awaited: 0 };
    [
        dialer.exchange(&origin, &Request::get("/health")).map(|answer| answer.status),
        dialer.stream(&origin, &head, &mut empty(), &mut |_: &Headers| {}).map(|answer| answer.status),
    ]
}

/// A server that knows the one exchange alone is reached, and the connection
/// says itself that it was made by it.
#[test]
fn a_connection_is_made_by_the_quantum_safe_exchange_over_tls_1_3() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let front = TlsFront::before(sd.port());
    assert_eq!(dialed(&front), [Ok(200), Ok(200)]);
    front.settled(Duration::ZERO);
    assert_eq!(front.made(), [(ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768); 2]);
    drop(front);
    sd.shutdown();
}

/// A server that knows an older exchange alone, or an older TLS, is refused in
/// both forms of the dial: no handshake is finished, and the daemon behind it is
/// never dialed, so no byte of the request left.
#[test]
fn a_server_of_an_older_exchange_or_an_older_tls_is_refused_and_sent_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    for takes in [Takes::X25519, Takes::P256, Takes::Tls12] {
        let front = TlsFront::taking(takes, sd.port());
        for refused in dialed(&front) {
            let refused = refused.expect_err("no older exchange is taken");
            assert!(matches!(refused, DialError::NotQuantumSafe(_)), "{takes:?}: {refused:?}");
            assert!(refused.unanswered() && !refused.reached(), "{takes:?}: a request the board never had: {refused:?}");
        }
        front.settled(Duration::ZERO);
        assert_eq!((front.carried(), front.refused(), front.made()), (0, 2, vec![]), "{takes:?}: one connection a dial, and no second try");
    }
    sd.shutdown();
}
