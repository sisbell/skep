//! What the built `skep` says of an `https` board that it does not reach: a
//! server that cannot make a quantum-safe connection, told apart from one whose
//! certificate does not fit, from a wrong address and from one that says
//! nothing.
//!
//! The binary is the shipped one, with no root of a suite's: a server that
//! cannot make the exchange is refused before its certificate is looked at, and
//! one that can is refused for its certificate, which no platform trusts.

use std::io::Read;
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use crate::common::{s, skep, Run};

/// The daemon suite's own: a TLS end that takes what a test names.
#[allow(dead_code)]
#[path = "../../../skepd/tests/it/common/tls_front.rs"]
mod tls_front;

use tls_front::{Takes, TlsFront};

/// A loopback port that nothing listens at: bound once, and let go.
fn dead_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").expect("a port").local_addr().expect("its address").port()
}

/// Runs `skep health` at `origin`: exit 4, and no data.
fn unreached(origin: &str, settings: &[(&str, &str)]) -> Run {
    let run = skep(&["health", "--board", origin], settings, None);
    assert!(run.code == 4 && run.out.is_empty(), "{run:?}");
    run
}

/// The words that say what is the matter, that nothing was sent, and what mends
/// it, stand at each server of an older exchange or an older TLS, and at no
/// other fault.
#[test]
fn a_server_that_cannot_make_a_quantum_safe_connection_is_told_apart_from_every_other_fault() {
    let quantum = "this server cannot make a quantum-safe connection";
    for takes in [Takes::X25519, Takes::P256, Takes::Tls12] {
        let front = TlsFront::taking(takes, dead_port());
        let run = unreached(&front.origin(), &[]);
        for said in [quantum, &front.origin(), "nothing was sent", "Caddy to 2.10.0 or later", "its Caddyfile names no `curves` and no `protocols`", "tell its operator"] {
            assert!(run.err.contains(said), "{takes:?}: `{said}`: {}", run.err);
        }
        assert!(!run.err.contains("may have taken"), "{takes:?}: {}", run.err);
        assert_eq!(front.settled(Duration::ZERO).refused(), 1, "{takes:?}: one try, and no other after it");
    }

    let front = TlsFront::taking(Takes::QuantumSafe, dead_port());
    let certificate = unreached(&front.origin(), &[]);
    assert!(certificate.err.contains("under a certificate this machine trusts"), "{}", certificate.err);

    let wrong = unreached(&format!("https://127.0.0.1:{}", dead_port()), &[]);
    assert!(wrong.err.contains("connect: ") && wrong.err.contains("check that a daemon serves that origin"), "{}", wrong.err);

    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let silent_at = format!("https://{}", listener.local_addr().expect("its address"));
    thread::spawn(move || {
        for client in listener.incoming() {
            // Read to the client's end, and never answered.
            let _ = client.map(|mut client| client.read_to_end(&mut Vec::new()));
        }
    });
    let silent = unreached(&silent_at, &[]);
    assert!(silent.err.contains("tls handshake timed out"), "{}", silent.err);

    for (fault, run) in [("the certificate", certificate), ("a wrong address", wrong), ("no answer", silent)] {
        assert!(!run.err.contains("quantum"), "{fault}: {}", run.err);
    }
}

/// A command that writes, one that moves a change and one that writes a sealed change out
/// say it as `health` does, and end 4: the board has nothing of theirs.
#[test]
fn each_command_says_so_and_ends_as_one_that_sent_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("store");
    assert_eq!(skep(&["keygen", "--label", "mine", "--dir", s(&store)], &[], None).code, 0);
    let front = TlsFront::taking(Takes::X25519, dead_port());
    let folder = dir.path().join("out");
    let yes = format!("--yes={}", "0".repeat(64));
    for line in [
        &["share", "--doc", "1.0.1.0.64", "--privash", &yes][..],
        &["change", "update", "--change", "1.0.1.0.65", "--tree", "1.0.1.0.64"],
        &["export", "--seal", "1.0.1.0.65", s(&folder)],
    ] {
        let run = skep(&[line, &["--board", &front.origin(), "--dir", s(&store), "--principal", "1"]].concat(), &[], None);
        assert_eq!(run.code, 4, "{line:?}: {run:?}");
        for said in ["this server cannot make a quantum-safe connection", "nothing of this request was sent", "Caddy to 2.10.0 or later"] {
            assert!(run.err.contains(said), "{line:?}: `{said}`: {}", run.err);
        }
        assert!(!run.err.contains("may stand") && !run.err.contains("the board refused"), "{line:?}: {}", run.err);
    }
    assert!(front.settled(Duration::ZERO).made().is_empty() && !folder.exists());
}

/// No variable by which other programs choose an exchange, a version, a
/// provider or a proxy has `skep` reach a server that it refuses.
#[test]
fn no_variable_has_an_older_exchange_taken() {
    let front = TlsFront::taking(Takes::X25519, dead_port());
    let proxy = format!("http://127.0.0.1:{}", dead_port());
    let run = unreached(
        &front.origin(),
        &[("OPENSSL_CONF", "/dev/null"), ("SSLKEYLOGFILE", "/dev/null"), ("RUSTLS_KX_GROUPS", "X25519"), ("SSL_VERSION", "tls1.2"), ("https_proxy", &proxy), ("ALL_PROXY", &proxy)],
    );
    assert!(run.err.contains("cannot make a quantum-safe connection"), "{}", run.err);
    assert!(front.settled(Duration::ZERO).made().is_empty());
}
