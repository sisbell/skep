use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;
use skep_febe::{Codec, Response};

use super::reply::SESSION_HEADER;
use super::*;

/// Every path the router serves. The list is the test's own — an
/// independent restatement, so a route added to [`path_is_known`] alone
/// (with no dispatch arm) is caught here rather than answering 405 for
/// every method.
const ROUTES: &[&str] = &[
    "/session",
    "/session/close",
    "/challenge",
    "/op",
    "/op-at",
    "/health",
    "/chain",
    "/kept",
    "/events",
    "/changes",
    "/blob",
    #[cfg(feature = "observe")]
    "/dump",
    #[cfg(feature = "client")]
    "/",
];

/// The methods this test asks every route about. Deliberately wider than
/// the set the daemon serves: the point is to DISCOVER which methods
/// dispatch rather than to restate them, so a method added to
/// [`Daemon::reply`] is caught here without anyone remembering to add it.
const PROBE_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// One route set, five consequences. A known path preflights `204`;
/// refuses an unsupported method with `405` and never `404`; dispatches
/// at least one method; refuses at least one, so the `405` arm is
/// exercised somewhere; and has every method it dispatches named by the
/// CORS preflight. An unknown path is `404` for every method including
/// `OPTIONS`.
///
/// The first four are the invariant [`path_is_known`] exists to keep — a
/// route stated in one table and forgotten in another breaks exactly one
/// of them. The last is [`Reply::preflight`]'s: a method the preflight
/// omits is one a browser will not send, which fails only cross-origin,
/// where every client in this suite writes onto a socket directly and so
/// never looks.
///
/// Every method is DISCOVERED rather than restated, so a route that
/// starts serving one — the blob upload [`MAX_REQUEST_BODY`] already
/// anticipates — is caught by the preflight check rather than by a
/// hardcoded expectation that the method is unsupported.
#[test]
fn the_route_set_agrees_across_preflight_dispatch_and_refusal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    let status = |method: &str, path: &str| status_of(&daemon, method, path);
    // Each path's OWN preflight: the fetch names its two methods, every
    // other known path the common three — read off the route rather than
    // restated, so a preflight that drifts from its dispatch is caught here.
    let allow_for = |path: &str| {
        let pre = if blob_routes::is_fetch_path(path) {
            Reply::preflight_fetch()
        } else {
            Reply::preflight()
        };
        pre.headers
            .iter()
            .find(|(k, _)| *k == "Access-Control-Allow-Methods")
            .map(|&(_, v)| v)
            .expect("the preflight names its allowed methods")
    };
    for path in ROUTES {
        let allow = allow_for(path);
        assert!(path_is_known(path), "{path} is served but not known");
        assert_eq!(status("OPTIONS", path), 204, "{path} must answer the CORS preflight");
        let mut served = false;
        let mut refused = false;
        for method in PROBE_METHODS {
            let answered = status(method, path);
            assert_ne!(
                answered, 404,
                "{path} is known, so {method} must be refused with 405, not 404"
            );
            // 405 is the daemon saying it does not serve this method
            // here; anything else is a dispatch, which the preflight
            // owes a name.
            if answered == 405 {
                refused = true;
                continue;
            }
            served = true;
            assert!(
                allow.split(',').any(|a| a.trim() == *method),
                "{path} dispatches {method}, which the preflight does not allow ({allow})"
            );
        }
        assert!(served, "{path} is known but no method dispatches");
        assert!(refused, "{path} serves every probed method; none exercises the 405 arm");
    }
    for unknown in ["/nope", "/op/", "/Health", "/blob/", "/blobs"] {
        assert!(!path_is_known(unknown), "{unknown} must not be known");
        assert_eq!(status("GET", unknown), 404, "{unknown}");
        assert_eq!(status("OPTIONS", unknown), 404, "an unknown path preflights nothing");
    }
}

/// Returns the status `daemon` answers a bare request of `method` at `path`.
///
/// The request carries no query, token, origin or body, from a loopback
/// peer — the probe the route-set tests discover dispatch with.
fn status_of(daemon: &Daemon, method: &str, path: &str) -> u16 {
    let bare = HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        query: None,
        session_token: None,
        origin: None,
        peer: Peer::Loopback,
        body: Vec::new(),
    };
    match daemon.route(&bare) {
        Routed::Reply(r) => r.status,
        // The non-reply routes: GET /events, which no probe asks for, and an
        // ADMITTED blob fetch, which a bare `/blob` with no query never is —
        // its refusal is a reply like any other.
        Routed::EventStream => 200,
        Routed::Fetch(fetch) => fetch.status(),
    }
}

/// Checks that a request's route is named in the router's words alone.
///
/// Every method some path dispatches — found by routing, as the route-set
/// test finds it — names `{method} {path}` at every path the router serves;
/// the upload family's own path reads as itself under each of the router's
/// six methods, the two its family alone dispatches among them, and every
/// path beneath it as `/blob/upload/{id}`, an identifier's tail or a
/// malformed one alike; and a method no path dispatches, a method the reader
/// admits and the router does not know, an unknown path and a path carrying
/// an address each read `an unknown route`, so no byte a client chose rides a
/// route name (SP-15).
#[test]
fn route_of_names_a_request_in_the_routers_words_and_nothing_of_its_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    let dispatched: Vec<&str> = PROBE_METHODS
        .iter()
        .copied()
        .filter(|method| ROUTES.iter().any(|path| status_of(&daemon, method, path) != 405))
        .collect();
    assert!(!dispatched.is_empty() && !dispatched.contains(&"PUT"), "{dispatched:?}");
    for method in &dispatched {
        for path in ROUTES {
            assert_eq!(route_of(method, path).to_string(), format!("{method} {path}"));
        }
    }
    for method in ["GET", "HEAD", "POST", "PATCH", "DELETE", "OPTIONS"] {
        assert_eq!(route_of(method, "/blob/upload").to_string(), format!("{method} /blob/upload"));
        for tail in ["0123456789abcdef0123456789abcdef", "not-an-identifier", ""] {
            let path = format!("/blob/upload/{tail}");
            let named = format!("{method} /blob/upload/{{id}}");
            assert_eq!(route_of(method, &path).to_string(), named, "{path}");
        }
    }
    for (method, path) in [
        ("PUT", "/op"),
        ("BREW", "/health"),
        ("GET", "/nope"),
        ("GET", "/op/"),
        ("GET", "/1.0.1.0.64"),
        ("GET", "/blob/1.0.1.0.64.0.1.1"),
    ] {
        assert_eq!(route_of(method, path).to_string(), "an unknown route", "{method} {path}");
    }
}

/// `body_cap` is the cap the daemon's own transport applies, for every
/// method and path, so a caller over its own transport that takes the bound
/// from here answers what the socket reader answers: the frame routes'
/// whatever the method, the blob upload's creation and resume at the blob
/// cap, and every other request — the rest of the blob family's included —
/// at the small cap.
#[test]
fn the_body_cap_is_the_transports_for_every_method_and_path() {
    let upload = "/blob/upload/0123456789abcdef0123456789abcdef";
    for (method, path, cap) in [
        ("POST", "/op", MAX_REQUEST_BODY),
        ("GET", "/op", MAX_REQUEST_BODY),
        ("POST", "/op-at", MAX_REQUEST_BODY),
        ("POST", "/blob/upload", MAX_BLOB_BYTES as usize),
        ("PATCH", upload, MAX_BLOB_BYTES as usize),
        ("GET", "/blob/upload", MAX_SMALL_BODY),
        ("GET", upload, MAX_SMALL_BODY),
        ("DELETE", upload, MAX_SMALL_BODY),
        ("OPTIONS", "/blob/upload", MAX_SMALL_BODY),
        ("GET", "/blob", MAX_SMALL_BODY),
        ("POST", "/session", MAX_SMALL_BODY),
    ] {
        assert_eq!(body_cap(method, path), cap, "{method} {path}");
    }
}

/// The guest policy at the route level: an absent token serves reads
/// and meets M10's own `Unauthenticated` on writes; an unknown token
/// additionally carries the death signal (AUTH-6.7) — an evicted or
/// stale token is never silently a guest.
#[test]
fn a_guest_reads_and_an_unknown_token_is_signalled() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    let post = |token: Option<&str>, body: &str| {
        let Routed::Reply(r) = daemon.route(&HttpRequest {
            method: "POST".to_string(),
            path: "/op".to_string(),
            query: None,
            session_token: token.map(str::to_string),
            origin: None,
            peer: Peer::Loopback,
            body: body.as_bytes().to_vec(),
        }) else {
            panic!("POST /op is not the event stream")
        };
        r
    };
    let read = post(None, r#"{"op":"next_account_prefix","parent":"1"}"#);
    let v: Value = serde_json::from_slice(read.bytes()).expect("json");
    assert_eq!(v["resp"].as_str(), Some("maybe_addr"), "a guest read serves: {v}");
    let write = post(None, r#"{"op":"fork"}"#);
    let v: Value = serde_json::from_slice(write.bytes()).expect("json");
    assert_eq!(v["code"].as_str(), Some("unauthenticated"), "a guest write refuses: {v}");
    assert!(
        !write.headers.iter().any(|(k, _)| *k == SESSION_HEADER),
        "no token presented, so nothing died and nothing signals"
    );
    // A well-formed but unknown token: the same refusal, WITH the
    // signal — a stale token is never silently a guest.
    let stale = "0123456789abcdef0123456789abcdef";
    let write = post(Some(stale), r#"{"op":"fork"}"#);
    let v: Value = serde_json::from_slice(write.bytes()).expect("json");
    assert_eq!(v["code"].as_str(), Some("unauthenticated"), "{v}");
    // EXACTLY ONCE, though two sites saw the death on this write — the
    // route's own resolution at the head, and the plain sequence's under the
    // lock — which is `with_signal`'s promise ("once, however many resolution
    // sites observed the death"). Doubled, a client reading the header through
    // `fetch` is handed `closed, closed`, never the `closed` wire.md specifies.
    let signals: Vec<&str> =
        write.headers.iter().filter(|(k, _)| *k == SESSION_HEADER).map(|&(_, v)| v).collect();
    assert_eq!(signals, ["closed"], "an unknown token's write carries Skepd-Session: closed, once");
    // An unparseable header value IS no token (AUTH-4.18): no signal.
    let junk = post(Some("not-a-token"), r#"{"op":"fork"}"#);
    assert!(
        !junk.headers.iter().any(|(k, _)| *k == SESSION_HEADER),
        "a value Token::parse refuses resolves NoToken — nothing to close"
    );
}

/// The two constructors take a path the std way — anything
/// `AsRef<Path>` — so a caller holding a `String` or a `&str` (a config
/// value, a CLI argument before conversion) opens without converting
/// first. Every other test in this crate hands them a `&Path`, which is
/// the same door; this is the half of it those do not exercise.
#[test]
fn a_daemon_opens_from_any_path_like() {
    let owned_dir = tempfile::tempdir().expect("tempdir");
    let borrowed_dir = tempfile::tempdir().expect("tempdir");
    let owned: String = owned_dir.path().to_str().expect("a UTF-8 temp path").to_string();
    let borrowed: &str = borrowed_dir.path().to_str().expect("a UTF-8 temp path");
    let from_string = Daemon::open(owned).expect("genesis open from a String");
    let from_str = Daemon::open(borrowed).expect("genesis open from a &str");
    assert_eq!(
        from_string.log_position().0,
        from_str.log_position().0,
        "two fresh data dirs open at one position, whatever kind of value named them"
    );
}

/// A server with no workers serves nothing, so asking for one is the
/// caller's bug and stops here — never a silent repair into a
/// one-worker server, which would teach callers that the stated
/// precondition is not the real one.
#[test]
#[should_panic(expected = "at least one worker")]
fn zero_workers_is_a_callers_bug() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    let _ = serve(daemon, 0, 0);
}

/// `serve`'s SECOND precondition: a daemon whose auth port is ALREADY BOUND —
/// a socket-free embedder's `bind_auth_port`, with which `serve` is exclusive
/// — stops here loudly, as a zero worker count does, and never serves under
/// loopback defaults derived from a port its listener is not on, where the
/// dialed origin is outside the bare set and a browser at it is refused every
/// session.
#[test]
#[should_panic(expected = "serve binds the auth port once")]
fn serving_a_daemon_whose_auth_port_is_bound_is_a_callers_bug() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    daemon.bind_auth_port(1).expect("a fresh daemon binds once");
    let _server = serve(daemon, 0, 1);
}

/// THE BIND BEFORE THE OPEN (`operations.md` §4 row 22): the bind is a door
/// of its own, so a held port is refused there — `AddrInUse`, the kind a
/// caller dispatches on — with no daemon opened and nothing created under
/// the data directory; released, the same port binds, and the listener
/// carries the number it bound.
#[test]
fn a_held_port_is_refused_at_the_bind_with_no_open_run() {
    let held = TcpListener::bind(("127.0.0.1", 0)).expect("hold a port");
    let port = held.local_addr().expect("the held port").port();
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let refused = bind(port).expect_err("a held port is refused at the bind");
    assert_eq!(refused.kind(), ErrorKind::AddrInUse, "{refused}");
    assert!(!data_dir.exists(), "the bind touches no directory: no open ran");
    drop(held);
    let listener = bind(port).expect("the released port binds");
    assert_eq!(listener.port(), port, "the listener carries the port it bound");
}

/// `serve` IS `bind` THEN `serve_bound` (§4 row 22's split): a listener
/// bound before the open holds its port through it — a connect meanwhile is
/// not refused but waits in the backlog, its request answered by the first
/// worker — and the server serves on that port.
#[test]
fn serve_bound_serves_over_the_listener_the_bind_answered_and_a_connect_during_the_open_waits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let listener = bind(0).expect("an ephemeral port");
    let port = listener.port();
    // A client during the open: the connect completes, the request is
    // written, and nothing answers it yet — no worker exists.
    let mut early = TcpStream::connect(("127.0.0.1", port))
        .expect("a connect while the port is bound and nothing accepts completes");
    early
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .expect("the request waits in the backlog");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    let server = serve_bound(daemon, listener, 1).expect("the workers over the bound listener");
    assert_eq!(server.port(), port, "the server serves on the port the bind answered");
    early.set_read_timeout(Some(Duration::from_secs(10))).expect("read timeout");
    let mut raw = Vec::new();
    early.read_to_end(&mut raw).expect("the queued request is answered once a worker accepts");
    assert!(raw.starts_with(b"HTTP/1.1 200 "), "{}", String::from_utf8_lossy(&raw));
    server.shutdown();
}

/// Checks that a refused worker retires the start and starts no checkpoint.
///
/// The seam refuses the first worker's thread (`operations.md` §4 row 23):
/// `serve_bound` answers that refusal, the port and the journal-directory
/// lock released — and, a checkpoint due before the serve, none ran: a start
/// being retired spawns neither the pruner nor the checkpoint thread.
#[test]
fn a_refused_worker_retires_the_start_and_starts_no_checkpoint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    let token = bare_session(&daemon, 0);
    let post = |body: &str| match daemon.route(&HttpRequest {
        method: "POST".to_string(),
        path: "/op".to_string(),
        query: None,
        session_token: Some(token.clone()),
        origin: None,
        peer: Peer::Loopback,
        body: body.as_bytes().to_vec(),
    }) {
        Routed::Reply(r) => serde_json::from_slice::<Value>(r.bytes()).expect("json"),
        _ => panic!("POST /op is a reply"),
    };
    daemon.set_checkpoint_bytes_bound(1);
    let read = post(r#"{"op":"next_account_prefix","parent":"1"}"#);
    let prefix = read["addr"].as_str().expect("a delegable prefix").to_string();
    let write = post(&format!(r#"{{"op":"delegate","new_prefix":"{prefix}","new_id":41}}"#));
    assert!(write["at"].is_u64(), "one commit past a one-byte bound: {write}");
    assert!(daemon.checkpoint_is_due_now(), "the premise: a checkpoint is due");
    daemon.refuse_the_next_worker_threads(1, "the test seam's refusal of a worker thread");
    let listener = bind(0).expect("an ephemeral port");
    let port = listener.port();
    let refused = serve_bound(daemon, listener, MIN_WORKERS).expect_err("the start is retired");
    assert_eq!(refused.to_string(), "the test seam's refusal of a worker thread");
    let rebound = bind(port).expect("the port is released before the refusal is answered");
    assert_eq!(rebound.port(), port);
    drop(rebound);
    // The journal-directory lock is released: a reopen takes it, the flock a
    // just-dropped kernel held given a moment to land under load, as the
    // embedding helper's retry gives it.
    let deadline = Instant::now() + Duration::from_secs(5);
    let reopened = loop {
        match Daemon::open(dir.path()) {
            Ok(daemon) => break daemon,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => panic!("the journal-directory lock is released: {e}"),
        }
    };
    assert!(reopened.newest_checkpoint().is_none(), "no checkpoint ran in a retired start");
}

/// THE STOP's WAKE CONNECT dials the address the listener bound — a listener
/// bound to one specific address answers there alone — and loopback where
/// the bind was unspecified (`0.0.0.0`, the hosted image's), which names no
/// one address to dial. The rule alone, pinned here; `stop_and_join` dials
/// through it.
#[test]
fn the_stops_wake_connect_dials_the_bound_address_and_loopback_for_an_unspecified_one() {
    use std::net::Ipv4Addr;

    use super::listen::wake_addr;

    assert_eq!(
        wake_addr(Ipv4Addr::UNSPECIFIED),
        Ipv4Addr::LOCALHOST,
        "0.0.0.0 is woken at loopback"
    );
    assert_eq!(
        wake_addr(Ipv4Addr::new(10, 0, 0, 5)),
        Ipv4Addr::new(10, 0, 0, 5),
        "a specific address is woken at itself, where loopback would miss it"
    );
    assert_eq!(wake_addr(Ipv4Addr::LOCALHOST), Ipv4Addr::LOCALHOST, "the loopback door at itself");
}

/// THE OPEN's TWO LINES' WORDS (`operations.md` §1.1 m7; §3.1 step 3),
/// pinned at fixed figures: the directory as the operator named it; the
/// base as the two warnings name it — `genesis` at `Seq(0)`, else the
/// checkpoint's file name — the committed head the open came back at, the
/// commits replayed and the engine's open in milliseconds; and an engine
/// that gave no account, said as a genesis that replayed nothing.
#[test]
fn the_opens_two_lines_carry_the_directory_the_base_the_replay_and_the_duration_in_their_words() {
    use skep_engine::Recovery;

    assert_eq!(
        DataDirLine(Path::new("/var/lib/skep/board")).to_string(),
        "data-dir /var/lib/skep/board"
    );
    assert_eq!(
        RecoveredLine { start_point: Seq(0), head: Seq(0), replayed: 0, duration_ms: 12 }
            .to_string(),
        "recovered from genesis to position 0, 0 commits replayed, in 12 ms"
    );
    let recovered = RecoveredLine {
        start_point: Seq(4096),
        head: Seq(4413),
        replayed: 317,
        duration_ms: 60_301,
    };
    assert_eq!(
        recovered.to_string(),
        "recovered from checkpoint.4096 to position 4413, 317 commits replayed, in 60301 ms"
    );
    let account = Recovery {
        start_point: Seq(2048),
        skipped: vec![],
        replayed: 9,
        tail_cut: 0,
        tail_cut_intact: 0,
        tail_cut_from: None,
        tail_cut_kept: vec![],
        tail_cut_claimed: None,
        began: false,
        runs_passed_over: 0,
        first_run_passed_over: None,
    };
    assert_eq!(
        RecoveredLine::of(Some(&account), Seq(2057), 5).to_string(),
        "recovered from checkpoint.2048 to position 2057, 9 commits replayed, in 5 ms"
    );
    assert_eq!(
        RecoveredLine::of(None, Seq(0), 5).to_string(),
        "recovered from genesis to position 0, 0 commits replayed, in 5 ms",
        "no account — an in-memory engine, which no daemon opens — is a genesis that replayed nothing"
    );
    // ONE rendering of the base: the landing's and the warnings' alike.
    assert_eq!(Base(Seq(0)).to_string(), "genesis");
    assert_eq!(Base(Seq(77)).to_string(), "checkpoint.77");
}

/// The open's beginning and its tail cut are pinned whole, in their words.
///
/// The beginning's line says no journal stood and what that means on a board
/// that had one; the tail cut's two arms say opposite things of the
/// acknowledged writes — a crash's tail under the report's own class, `open`,
/// and a tail holding intact frames no torn write leaves under `failure` —
/// each naming the file and the byte the cut began at and the position it
/// lies past, and the failure arm *which* write it may have taken: the
/// position an intact marker in the cut claimed, where that lies above the
/// head, and a position above the head where it does not or no marker was
/// read; and where its bytes are: the files the kernel's open kept them in
/// beside the journal, one or several, named, with the act — and, where the
/// kernel kept none, the copy taken before the open. An open that cut
/// nothing, or gave no account, says neither.
#[test]
fn the_opens_beginning_and_its_tail_cut_say_what_the_open_found_in_their_words() {
    use skep_engine::Recovery;

    assert_eq!(
        BeganLine.to_string(),
        "no journal stood in the data directory: this open began a new board at genesis — on a \
         board that had one, the directory named above is not where it lives (a volume not \
         mounted over it, a mistyped --data-dir): stop the daemon before a write lands on the new \
         board"
    );

    let account = |tail_cut: u64,
                   tail_cut_intact: u64,
                   tail_cut_claimed: Option<Seq>,
                   kept: &[&str]| Recovery {
        start_point: Seq(0),
        skipped: vec![],
        replayed: 2,
        tail_cut,
        tail_cut_intact,
        tail_cut_from: (tail_cut > 0).then(|| ("seg-1.wal".to_string(), 218)),
        tail_cut_kept: kept.iter().map(|name| name.to_string()).collect(),
        tail_cut_claimed,
        began: false,
        runs_passed_over: 0,
        first_run_passed_over: None,
    };
    assert_eq!(
        BeganUnderCreateLine.to_string(),
        "no journal stood in the data directory: this open began a new board at genesis, as \
         --create asked; start it again without --create"
    );

    let head = Seq(2);
    assert!(TailCutLine::of(None, head, head).is_none(), "no account, nothing cut");
    assert!(
        TailCutLine::of(Some(&account(0, 0, None, &[])), head, head).is_none(),
        "a clean close cut nothing"
    );

    let crash =
        TailCutLine::of(Some(&account(55, 0, None, &[])), head, head).expect("a crash's tail");
    assert!(matches!(crash.class(), Class::Open), "a crash's tail is the report's own line");
    assert_eq!(
        crash.to_string(),
        "journal tail cut (55 bytes, beginning at byte 218 of seg-1.wal, past position 2): the \
         un-acked tail a crash or a kill left past the last committed marker — a write caught \
         before its commit was durable, never acknowledged — removed by the open; every \
         acknowledged write stands"
    );

    let kept = ["seg-1.wal.cut-218"];
    let rot_at = |claimed: Option<Seq>, kept: &[&str], floor: Seq| {
        TailCutLine::of(Some(&account(109, 1, claimed, kept)), head, floor)
            .expect("a tail with an intact frame")
            .to_string()
    };
    let rot = TailCutLine::of(Some(&account(109, 1, Some(Seq(3)), &kept)), head, Seq(3))
        .expect("an intact tail");
    assert!(matches!(rot.class(), Class::Failure), "an acknowledged write may be among the cut");
    let opening = "journal tail cut (109 bytes, beginning at byte 218 of seg-1.wal, past position \
                   2), 1 of its frames intact on disk — a commit marker whose records failed their \
                   check, or a frame no writer of this format writes, the signature of rot in or a \
                   rewrite of the journal's last transaction rather than of a crash — cut under \
                   --cut-damaged-tail: a write this daemon acknowledged may be among the cut, ";
    let kept_in = "; the open kept the cut bytes in seg-1.wal.cut-218, beside the journal in the \
                   data directory, where no open reads, moves or removes it — copy it off the \
                   volume before you remove it";
    let device = "; check the volume and its device";
    // The claimed position above the head names the write — the position its
    // acknowledgement and the change feed named it by — the kept file names
    // where its bytes are, and the order starts past the claim where the
    // kernel trusted it.
    assert_eq!(
        rot.to_string(),
        format!(
            "{opening}at position 3, the position an intact commit marker in the cut claims\
             {kept_in}; positions (2, 3] are left a gap and the next write takes position 4, so a \
             client holding that acknowledgement is answered a missing write, never another's\
             {device}"
        )
    );
    // A claim the kernel did not trust leaves the floor at the head: the
    // next write takes the position after the head.
    assert_eq!(
        rot_at(Some(Seq(3)), &kept, head),
        format!(
            "{opening}at position 3, the position an intact commit marker in the cut claims\
             {kept_in}; the next write takes position 3{device}"
        ),
        "a claim not trusted"
    );
    // No marker read — an intact frame that does not decode — and a claim at
    // or below the head, a position that stands: the write is placed above
    // the head and never named by a position the journal still holds.
    for claimed in [None, Some(Seq(2)), Some(Seq(1))] {
        assert_eq!(
            rot_at(claimed, &kept, head),
            format!(
                "{opening}at a position above 2{kept_in}; the next write takes position 3{device}"
            ),
            "claimed {claimed:?}"
        );
    }
    // Several kept files — the cut segment's copy and the later segments
    // moved aside whole — are named as one list, in journal order.
    assert_eq!(
        rot_at(None, &["seg-1.wal.cut-218", "seg-5.wal.cut-0", "seg-9.wal.cut-0"], head),
        format!(
            "{opening}at a position above 2; the open kept the cut bytes in seg-1.wal.cut-218, \
             seg-5.wal.cut-0 and seg-9.wal.cut-0, beside the journal in the data directory, where \
             no open reads, moves or removes them — copy them off the volume before you remove \
             them; the next write takes position 3{device}"
        )
    );
    // A kept list the kernel left empty beside an intact frame — which no
    // accepted cut leaves — names no file.
    assert_eq!(
        rot_at(None, &[], head),
        format!("{opening}at a position above 2; the next write takes position 3{device}")
    );
    // The length tell: no frame intact, more bytes than one append leaves,
    // cut under the flag and kept — a failure, placed above the head.
    let long = TailCutLine::of(Some(&account(109, 0, None, &kept)), head, head)
        .expect("a long tail, kept");
    assert!(matches!(long.class(), Class::Failure), "kept bytes are damage's, never a crash's");
    assert_eq!(
        long.to_string(),
        format!(
            "journal tail cut (109 bytes, beginning at byte 218 of seg-1.wal, past position 2), \
             no frame of it intact and more of it than one interrupted append leaves — decay \
             over the journal's trailing bytes, or bytes no writer left, rather than a crash — \
             cut under --cut-damaged-tail: a write this daemon acknowledged may be among the \
             cut, at a position above 2{kept_in}; the next write takes position 3{device}"
        )
    );
}

/// The blob logs' lines, the kept-files line, the pruner's halt and the
/// daemon's refusal of a damaged tail, each a pure value in its words.
///
/// A torn last line is the open's own landing; a damaged cut, the lines
/// read as no record and a log absent beside a standing store are failures,
/// each naming what is lost and the cure, the damaged cut its kept file;
/// the leases' damage is the pruner's halt's reason. The kept files beside
/// the journal and the logs are one line with their count and names. And
/// the engine's refusal of a damaged tail gains the daemon's own flag.
#[test]
fn the_blob_logs_the_kept_files_and_the_damaged_tails_refusal_say_their_words() {
    use skep_blobs::{LogRead, Store};
    use skep_kernel::{DamagedTail, DamagedTailTell, OpenError};

    // The reads are a real store's: its two types are built by no caller,
    // so each case is a `blobs/leases.log` the open reads, keeps and cuts.
    // A `{"n":1}` line is a whole object that folds as no lease: the
    // `unread` count's own case, beside each cut's.
    // A store that stood is one a deposit had reached: its designation
    // directory under the root, as the daemon reads it ahead of the open.
    let read = |leases_log: Option<&str>, deposited: bool| -> (LogRead, bool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("blobs");
        if deposited || leases_log.is_some() {
            std::fs::create_dir(&root).expect("the root");
        }
        if deposited {
            std::fs::create_dir(root.join(DESIGNATION)).expect("the designation directory");
        }
        if let Some(bytes) = leases_log {
            std::fs::write(root.join("leases.log"), bytes).expect("the log");
        }
        let store_stood = [DESIGNATION, "uploads.log", "leases.log"]
            .iter()
            .any(|name| root.join(name).exists());
        let store = Store::open(&root, Duration::from_secs(1), 0).expect("the open");
        (store.opened().leases_log.clone(), store_stood)
    };
    let lines = |(read, store_stood): &(LogRead, bool)| {
        BlobLogLines { read, store_stood: *store_stood, each: "lease" }
            .lines()
            .into_iter()
            .map(|(class, line)| format!("{class}: {line}"))
            .collect::<Vec<_>>()
    };
    let damage = |(read, store_stood): &(LogRead, bool)| {
        BlobLogLines { read, store_stood: *store_stood, each: "lease" }.damage()
    };
    let whole = read(Some(""), true);
    assert_eq!(lines(&whole), Vec::<String>::new(), "read whole, nothing to say");
    assert_eq!(damage(&whole), None);
    let torn = read(Some("{\"n\":1}\n{\"n\":2"), true);
    assert_eq!(
        lines(&torn),
        [
            "open: blobs/leases.log: a torn last line cut (6 bytes), a crash's or a kill's, never \
             answered over; every acknowledged lease stands",
            "failure: blobs/leases.log: 1 lines read as no lease: lines another build wrote, or \
             damaged ones, removed by the open's compaction; each reads as none, cured by a \
             re-PUT",
        ],
        "a torn line is the open's own landing; the unread line a failure"
    );
    assert_eq!(
        damage(&torn).as_deref(),
        Some("blobs/leases.log's open read 1 lines as no lease"),
        "a crash's torn line is no damage; the unread line is"
    );
    let damaged = read(Some("{\"n\":1}\ngarbage\n{\"n\":3}\n{\"n\":4}\n"), true);
    assert_eq!(
        lines(&damaged),
        [
            "failure: blobs/leases.log: trust ends at byte 8 of 32; the 24 bytes after it are \
             cut, kept in blobs/leases.log.cut-8: a whole line that does not read, which no \
             crash leaves — damage to leases the store answered over, 2 whole lines after it cut \
             with it; each lost lease reads as none, cured by a re-PUT",
            "failure: blobs/leases.log: 1 lines read as no lease: lines another build wrote, or \
             damaged ones, removed by the open's compaction; each reads as none, cured by a \
             re-PUT",
        ]
    );
    assert_eq!(
        damage(&damaged).as_deref(),
        Some("blobs/leases.log's open cut a damaged line and the 2 whole lines after it, kept in \
              blobs/leases.log.cut-8")
    );
    let absent = read(None, true);
    assert_eq!(
        lines(&absent),
        ["failure: blobs/leases.log was absent beside a standing store, and is begun empty: \
          every lease it held reads as none, cured by a re-PUT"]
    );
    assert_eq!(
        damage(&absent).as_deref(),
        Some("blobs/leases.log was absent beside a standing store")
    );
    let fresh = read(None, false);
    assert_eq!(lines(&fresh), Vec::<String>::new(), "a root the open made held no log");
    assert_eq!(damage(&fresh), None);
    // A root standing with no deposit and no log — made by hand, or holding
    // a foreign directory alone — is a first start's too: nothing stood to
    // lose, so nothing is said and nothing halts the pruner.
    let planted = {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("blobs");
        std::fs::create_dir_all(root.join("sha256-tree")).expect("a planted directory");
        let store = Store::open(&root, Duration::from_secs(1), 0).expect("the open");
        (store.opened().leases_log.clone(), false)
    };
    assert!(planted.0.absent, "the log was absent");
    assert_eq!(lines(&planted), Vec::<String>::new(), "a root holding no store said nothing");
    assert_eq!(damage(&planted), None);
    assert_eq!(
        PrunerHaltedByLeaseDamageLine { reason: "blobs/leases.log's open read 2 lines as no lease" }
            .to_string(),
        "pruner: the unlink pass is halted for this uptime — blobs/leases.log's open read 2 \
         lines as no lease: a lease the open lost holds no file in memory, so the pass would \
         unlink files their depositors hold; expired partials are still removed and the logs \
         compacted at each pass; the next start, its open reading the log whole, lifts it"
    );
    let kept = ["blobs/leases.log.cut-80".to_string(), "seg-1.wal.cut-218".to_string()];
    assert_eq!(
        KeptFilesLine { kept: &kept }.to_string(),
        "kept files beside the journal and the logs: 2 — blobs/leases.log.cut-80, \
         seg-1.wal.cut-218; each holds bytes an open cut as damage: copy them off the volume, \
         and remove them once the writes they held are accounted for"
    );
    // The daemon's refusal: the kernel's sentence, then the flag the kernel
    // cannot name.
    let damaged_tail = DamagedTail {
        segment: "seg-1.wal".to_string(),
        byte: 218,
        head: Seq(2),
        bytes: 109,
        intact: 1,
        claimed: Some(Seq(3)),
        tell: DamagedTailTell::FrameDoesNotDecode { segment: "seg-1.wal".to_string(), byte: 300 },
    };
    let refused = DaemonError::Engine(EngineError::Open(OpenError::Corruption {
        at: Seq(3),
        cause: Some(Box::new(damaged_tail.clone())),
    }));
    let line = refused.to_string();
    assert!(
        line.starts_with(&format!(
            "engine open: durable committed data cannot be read; position 3 names the damage: \
             {damaged_tail}"
        )),
        "{line}"
    );
    assert!(
        line.ends_with(
            "; under skepd the one-start flag is --cut-damaged-tail (SKEPD_CUT_DAMAGED_TAIL=true), \
             given to one start and never kept in a unit file"
        ),
        "{line}"
    );
    let other =
        DaemonError::Engine(EngineError::Open(OpenError::Corruption { at: Seq(3), cause: None }));
    assert!(!other.to_string().contains("--cut-damaged-tail"), "another cause names no flag");
}

/// Checks the leftover files' line in its words and off a real store.
///
/// The line names the store's first failure, how many of the leftovers the
/// open met stand and of which kind, that the board serves, and what clears
/// them: a file of every kind left; a directory's fsync alone failed, where
/// no file stands; and the figures a real open answers where it removed one
/// orphan partial and could not remove another, a directory at its name.
/// A clean open says nothing.
#[test]
fn the_leftover_files_line_names_the_cause_what_stands_and_what_clears_it() {
    use skep_blobs::Store;

    let line = |cause, removed, expired_left, orphans_left, asides_left| {
        LeftoversLine { cause, removed, expired_left, orphans_left, asides_left }.to_string()
    };
    let clears = "and the board serves; once that cause is cleared, the pruner's next pass removes \
                  the expired partials and the next open the rest";
    let removal = "a partial in blobs/blake3/: remove: Operation not permitted (os error 1)";
    assert_eq!(
        line(removal, 3, 1, 1, 1),
        format!(
            "blob store: the open could not remove every leftover file: {removal}; 3 of the 6 it \
             found stand (1 expired partials, 1 orphan partials, 1 asides), {clears}"
        )
    );
    let fsync = "blobs/blake3/: fsync: Input/output error (os error 5)";
    assert_eq!(
        line(fsync, 2, 0, 0, 0),
        format!(
            "blob store: the open could not remove every leftover file: {fsync}; 0 of the 2 it \
             found stand (0 expired partials, 0 orphan partials, 0 asides), {clears}"
        ),
        "a directory's fsync alone failed: every removal went, and no file stands"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("blobs");
    let designation = root.join(DESIGNATION);
    std::fs::create_dir_all(&designation).expect("the designation directory");
    std::fs::write(designation.join(".upload-00000000000000000000000000000001"), b"gone")
        .expect("an orphan the open removes");
    let stuck = designation.join(".upload-00000000000000000000000000000002");
    std::fs::create_dir(&stuck).expect("a directory at an orphan's name");
    std::fs::write(stuck.join("held"), b"held").expect("a file inside it");
    let store = Store::open(&root, Duration::from_secs(1), 0).expect("the open serves");
    let opened = store.opened();
    let cause = opened.removal_failed.as_deref().expect("the orphan the open could not remove");
    assert!(cause.starts_with("a partial in blobs/blake3/: remove: "), "{cause}");
    assert_eq!(
        LeftoversLine::of(opened).map(|leftovers| leftovers.to_string()),
        Some(line(cause, 1, 0, 1, 0)),
        "one orphan removed and one left: {opened:?}"
    );
    let clean = tempfile::tempdir().expect("tempdir");
    let store = Store::open(clean.path().join("blobs"), Duration::from_secs(1), 0).expect("open");
    assert!(LeftoversLine::of(store.opened()).is_none(), "a clean open says nothing");
}

/// THE VERSION LINE's WORDS (`operations.md` §3.4 step 6's gap, closed),
/// pinned whole: the build's version — the workspace's one,
/// `CARGO_PKG_VERSION` — and its commit, or that none holds it
/// (`BUILT_FROM`), as `skepd --version` names them, so
/// two builds of one version are told apart on the stream; and the three
/// format stamps this build reads, the kernel's two as text and the engine's
/// as its refusal renders it. The stamps are SPELLED here, and the literals
/// asserted to be the crates' constants beside the line, so a stamp that
/// moves re-spells this pin rather than passing a line that names the old
/// one — and a render from a literal in the daemon, one byte off its
/// constant, fails on the first assertion. Last, the clause `built with
/// {features}`: the optional features this build carries — `observe`,
/// `client`, `test-hooks`, in that order — transcribed here from the build's
/// own cfgs rather than read through the daemon's function, or `no optional
/// feature`, the hosted image's.
#[test]
fn the_version_line_names_the_build_and_the_three_formats_it_reads() {
    let built: Vec<&str> = [
        ("observe", cfg!(feature = "observe")),
        ("client", cfg!(feature = "client")),
        ("test-hooks", cfg!(feature = "test-hooks")),
    ]
    .into_iter()
    .filter_map(|(feature, on)| on.then_some(feature))
    .collect();
    let built = if built.is_empty() { "no optional feature".to_string() } else { built.join(", ") };
    assert_eq!(
        VersionLine.to_string(),
        format!(
            "version {} ({}); this build reads journal format SKJ4, checkpoint format SKC4 and \
             world format 0x534b505700000001; built with {built}",
            env!("CARGO_PKG_VERSION"),
            BUILT_FROM
        )
    );
    assert_eq!(
        skep_kernel::JOURNAL_FORMAT,
        *b"SKJ4",
        "the journal's stamp moved: re-spell the pin"
    );
    assert_eq!(
        skep_kernel::CHECKPOINT_FORMAT,
        *b"SKC4",
        "the checkpoint's stamp moved: re-spell the pin"
    );
    assert_eq!(
        skep_engine::WORLD_FORMAT,
        0x534B_5057_0000_0001,
        "the World's stamp moved: re-spell the pin"
    );
}

/// THE CLASSED DOOR for the open's own lines (CUT 1 (a)): every line of the
/// open's report said from `open_under` under the report's own class — the
/// version's, the directory's, the recovery's, the beginning's, the stray
/// `checkpoint.tmp`'s, the tail cut's, the media limits', the volume's free
/// space and the upload setting's — goes out through `say_open_line`, which
/// emits under
/// `Class::Open`, and no site in the open spells that class itself — read
/// off the source, since no suite captures the stream in-process; the class
/// word on the stream itself is pinned by the child-process suite
/// (`tests/it/open.rs`), which reads `open:` on the binary's stderr. The
/// report's failures — the tail cut's failure arm, the blob logs' and the
/// leftover files' — said under their own class, stand beside the door; the
/// registry seed's `open:` line does too, said through the write path's
/// classed door so it stands in the record the suites read beside the
/// seed's own failure line (its own test, below). And the version line is
/// said FIRST, before the directory's.
#[test]
fn the_opens_own_lines_go_through_the_classed_door() {
    let source = include_str!("../server.rs");
    let start = source.find("fn open_under(").expect("open_under");
    let end =
        source[start..].find("fn write_the_claims_head_if_owed(").expect("the next fn") + start;
    let open_under = &source[start..end];
    assert_eq!(
        open_under.matches("say_open_line(").count(),
        14,
        "the fourteen lines — the version, the directory, the checkpoint settings, the recovery, \
         the beginning under --create and without it, the stray checkpoint.tmp, the tail cut, \
         the flag given to a start that needed none, the blob logs' torn-line landing, the kept \
         files, the media limits, the volume's free space, the upload setting — each through \
         the door"
    );
    assert!(
        open_under.find("say_open_line(DataDirLine(").expect("the directory's line")
            < open_under.find("say_open_line(CheckpointSettingsLine {").expect("the settings' line")
            && open_under.find("say_open_line(CheckpointSettingsLine {").expect("the settings' line")
                < open_under.find("Engine::open(").expect("the engine's open"),
        "the settings' line follows the directory's and precedes the engine's open"
    );
    assert!(
        open_under.contains("say_open_line(BeganLine)"),
        "the beginning's line is a rendered value through the door"
    );
    assert!(
        open_under.find("say_open_line(RecoveredLine::of(").expect("the landing")
            < open_under.find("say_open_line(BeganLine)").expect("the beginning's line"),
        "the beginning is said after the landing it qualifies"
    );
    assert!(
        !open_under.contains("notice::emit(Class::Open,"),
        "no line of the open's report spells `Class::Open` at its site: the door is the one emit"
    );
    assert!(
        open_under.find("say_open_line(VersionLine)").expect("the version line")
            < open_under.find("say_open_line(DataDirLine(").expect("the directory's line"),
        "the version line comes before the directory's"
    );
    assert!(
        open_under.find("say_open_line(DataDirLine(").expect("the directory's line")
            < open_under.find("Engine::open(").expect("the engine's open"),
        "the directory's line comes before the engine's open"
    );
    assert!(
        open_under.contains("say_open_line(UploadsLine {"),
        "the upload setting's line is a rendered value through the door"
    );
    assert!(
        open_under.find("say_open_line(media.startup_line())").expect("the media limits' line")
            < open_under.find("say_open_line(VolumeLine {").expect("the volume's line"),
        "the volume's free space follows the media limits' line, which names the floor"
    );
    let door = source.find("fn say_open_line(").expect("the door");
    assert!(
        source[door..door + 160].contains("notice::emit(Class::Open,"),
        "the door emits under Class::Open"
    );
}

/// THE CHECKPOINT SETTINGS' LINE at fixed settings (RUNBOOK §3 step 3's
/// item 4): the three in force, each with its flag, the reclamation clause
/// in its two arms, and the sentence that says they are this start's alone
/// — the words the runbook quotes, rendered from the start the open took,
/// the defaults rendering the two constants and the reclaiming word.
#[test]
fn the_checkpoint_settings_line_names_the_three_in_force() {
    let defaults = StartOptions::default();
    assert_eq!(
        CheckpointSettingsLine { start: &defaults }.to_string(),
        "checkpoint settings: a checkpoint every 1024 commits (--checkpoint-every), 2 retained \
         (--retain-checkpoints), the journal reclaimed below the oldest retained checkpoint \
         (--reclaim-journal below-oldest-checkpoint); read at this start alone, each the default \
         where neither its flag nor its variable was given"
    );
    let mut never = defaults;
    never.checkpoint_every = NonZeroU64::new(8).expect("a cadence");
    never.retain_checkpoints = NonZeroUsize::new(3).expect("a count");
    never.reclaim_journal = JournalReclamation::Never;
    assert_eq!(
        CheckpointSettingsLine { start: &never }.to_string(),
        "checkpoint settings: a checkpoint every 8 commits (--checkpoint-every), 3 retained \
         (--retain-checkpoints), the journal kept whole, never reclaimed (--reclaim-journal \
         never); read at this start alone, each the default where neither its flag nor its \
         variable was given"
    );
    // The word round-trips through the setting's own parse and render, and
    // the two constants are the defaults the start opens under.
    for word in [JournalReclamation::BelowOldestCheckpoint, JournalReclamation::Never] {
        assert_eq!(word.to_string().parse::<JournalReclamation>(), Ok(word));
    }
    assert_eq!("often".parse::<JournalReclamation>(), Err(()));
    assert_eq!(defaults.checkpoint_every, CHECKPOINT_EVERY_COMMITS);
    assert_eq!(defaults.retain_checkpoints, RETAINED_CHECKPOINTS);
}

/// THE REGISTRY ROOT KEEPS ITS JOURNAL (REG-3.15, REG-1.69): the one check
/// refuses a start whose node prefix is the address `1.1` — `1.01` is one
/// of its spellings — under any word but `never`, and admits every other
/// prefix, a subnode beneath the root's and `1.11` among them, and no
/// prefix, under either word. The refusal renders the binary's line, the
/// open's arm says the same words with the refusal as its `source`, and the
/// open's body makes the check after the directory's line and before the
/// kernel's configuration, the seeding check, the list's read, the store's
/// refusal and the engine's open.
#[test]
fn a_start_at_the_registry_root_is_refused_unless_it_never_reclaims() {
    let words = "--node-prefix 1.1: board 1.1 is the registry root, which keeps its journal from \
                 genesis (REG-3.15); start it with --reclaim-journal never (or \
                 SKEPD_RECLAIM_JOURNAL=never)";
    let prefix = |text: &str| text.parse::<NodePrefix>().expect("a node prefix");
    assert_eq!(prefix(REGISTRY_ROOT_PREFIX), prefix("1.1"), "the constant is the address 1.1");
    let both = [JournalReclamation::BelowOldestCheckpoint, JournalReclamation::Never];
    for root in ["1.1", "1.01"] {
        let refused =
            JournalReclamation::BelowOldestCheckpoint.refuse_a_reclaiming_root(Some(&prefix(root)));
        assert_eq!(refused, Err(ReclaimingRoot), "{root} under the reclaiming word is refused");
        assert_eq!(refused.map_err(|e| e.to_string()), Err(words.to_string()), "in its words");
        assert_eq!(
            JournalReclamation::Never.refuse_a_reclaiming_root(Some(&prefix(root))),
            Ok(()),
            "{root} under never is admitted"
        );
    }
    for other in ["1.1.3", "1.2", "1.3", "1.10", "1.11"] {
        for word in both {
            assert_eq!(
                word.refuse_a_reclaiming_root(Some(&prefix(other))),
                Ok(()),
                "{other} is another board, admitted under {word}"
            );
        }
    }
    for word in both {
        assert_eq!(word.refuse_a_reclaiming_root(None), Ok(()), "no prefix, admitted under {word}");
    }
    let arm = DaemonError::ReclaimingRoot(ReclaimingRoot);
    assert_eq!(arm.to_string(), words, "the open's arm says the refusal's words");
    assert!(
        std::error::Error::source(&arm)
            .is_some_and(|e| e.downcast_ref::<ReclaimingRoot>().is_some()),
        "and its source is the refusal"
    );
    let source = include_str!("../server.rs");
    let start = source.find("fn open_under_started(").expect("the open's body");
    let end =
        source[start..].find("fn write_the_claims_head_if_owed(").expect("the next fn") + start;
    let body = &source[start..end];
    let at = |what: &str| body.find(what).unwrap_or_else(|| panic!("{what} in the open's body"));
    let check = at(".refuse_a_reclaiming_root(opts.node_prefix.as_ref())");
    assert!(at("say_open_line(DataDirLine(") < check, "the check follows the directory's line");
    for later in [
        "KernelConfig {",
        "genesis_seeding_check()",
        "AuthStart::read(",
        "Store::refuse_links_and_special_files(",
        "Engine::open(",
    ] {
        assert!(check < at(later), "the registry root's check precedes {later}");
    }
}

/// THE SERVED PAGE's PARAGRAPH of the module doc says what `GET /` serves:
/// the read-only GUEST READER — no key, token or session — and no longer an
/// acting client that generates keys and opens signed sessions, which the
/// file at `clients/board.html` never did. Read off the source, as the
/// door's pin is; the wire document's own words are pinned by
/// `tests/it/wire_doc.rs`.
#[test]
fn the_module_doc_says_the_served_page_is_the_guest_reader() {
    let source = include_str!("../server.rs");
    let start = source.find("**The served client (wire v6").expect("the served-client paragraph");
    let end = source[start..].find("\n\n").map_or(source.len(), |n| n + start);
    let paragraph = source[start..end].to_lowercase();
    assert!(
        paragraph.contains("guest reader"),
        "the paragraph names the guest reader: {paragraph}"
    );
    for stale in ["generates keys", "opens signed sessions"] {
        assert!(!paragraph.contains(stale), "the paragraph no longer says {stale:?}: {paragraph}");
    }
}

/// Checks that `Skepd::shutdown`'s doc claims no bound its joins do not keep.
///
/// The stop joins each worker, the pruner and the checkpoint thread, and the
/// daemon's drop as it returns joins the change feed's walk, none of them
/// under a time bound: the doc says which of its waits are bounded and that
/// one that never returns makes the stop never return. And `http.rs`, whose
/// timeouts bound the waits that are, gives the stop no bound of its own.
/// Read off the source, as the served page's paragraph is.
#[test]
fn the_stops_doc_promises_no_bound_its_joins_do_not_keep() {
    let doc = |source: &str| -> String {
        let lines = source.lines().map(|line| {
            let line = line.trim_start();
            line.strip_prefix("///").unwrap_or(line)
        });
        lines.collect::<Vec<_>>().join(" ").split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let listen = include_str!("listen.rs");
    let start = listen.find("    /// Stops the server in order").expect("the stop's doc");
    let end = start + listen[start..].find("    pub fn shutdown(").expect("the stop's signature");
    let stop = doc(&listen[start..end]);
    for fact in [
        "Bounded only where what it waits on is bounded",
        "plus its handler's own time, which has no bound here",
        "A pruner pass and a checkpoint in flight are let finish",
        "lets the change feed's walk finish the step it is on",
        "makes this stop never return, and its caller waits with it",
    ] {
        assert!(stop.contains(fact), "the stop's doc says {fact:?}: {stop}");
    }
    assert!(!stop.contains("Bounded,"), "the stop's doc claims no bound for the whole: {stop}");
    let http = doc(include_str!("http.rs"));
    for claim in ["shutdown bounded", "Skepd::shutdown)'s bound"] {
        assert!(!http.contains(claim), "http.rs gives the stop no bound: {claim:?}");
    }
}

/// THE GRAMMAR's MOMENTS, as a warning's class word spells each — the four
/// the warning class is keyed by, `at reissue` the fourth (RULED at this
/// lane's cut) — one label per moment and no two alike; and ROW 20's HEADER,
/// which keeps its own ruled spelling for the list's three moments:
/// `reissued` where the warning class says `at reissue`.
#[test]
fn every_moment_spells_its_own_label_and_the_lists_header_keeps_its_own() {
    let labels: Vec<String> = [Moment::AtStart, Moment::AtClaim, Moment::AtOpen, Moment::AtReissue]
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(labels, ["at start", "at claim", "at open", "at reissue"]);
    assert_eq!(Class::Warning(Moment::AtReissue).to_string(), "warning (at reissue)");
    let path = Path::new("/etc/skepd/blocked.json");
    assert_eq!(
        ListHeader { when: Moment::AtStart, path }.to_string(),
        "blocked-prefix list (at start, /etc/skepd/blocked.json):"
    );
    assert_eq!(
        ListHeader { when: Moment::AtReissue, path }.to_string(),
        "blocked-prefix list (reissued, /etc/skepd/blocked.json):"
    );
    assert_eq!(
        ListHeader { when: Moment::AtClaim, path }.to_string(),
        "blocked-prefix list (at claim, /etc/skepd/blocked.json):"
    );
}

/// LINE 8's WORDS (`operations.md` §1.1 row 8) at each source: the switch's
/// state with the source the parse recorded — the default's phrase, the
/// flag as typed, the variable with its value — and, closed, what the
/// family answers.
#[test]
fn the_upload_settings_line_names_its_state_and_its_source() {
    assert_eq!(
        UploadsLine { open: true, source: Source::Default }.to_string(),
        "media uploads: open (the default)"
    );
    assert_eq!(
        UploadsLine { open: true, source: Source::Flag }.to_string(),
        "media uploads: open (--uploads)"
    );
    assert_eq!(
        UploadsLine { open: true, source: Source::Env }.to_string(),
        "media uploads: open (SKEPD_UPLOADS=true)"
    );
    let closed = "the creation and the resume are refused uploads_closed";
    assert_eq!(
        UploadsLine { open: false, source: Source::Flag }.to_string(),
        format!("media uploads: CLOSED (--no-uploads): {closed}")
    );
    assert_eq!(
        UploadsLine { open: false, source: Source::Env }.to_string(),
        format!("media uploads: CLOSED (SKEPD_UPLOADS=false): {closed}")
    );
    assert_eq!(
        UploadsLine { open: false, source: Source::Default }.to_string(),
        format!("media uploads: CLOSED (the default): {closed}"),
        "a caller that closes the switch and names no source: the default's phrase, as told"
    );
}

/// THE FLIP's LINE (m14) at fixed figures, each of `H.1`'s three arms: the
/// claimant as `/health` spells it, the claim's position, the mode's word,
/// and what became of the first head — written now, written before the
/// claim by the cadence (the state the design's two arms left unsaid), or
/// owed after the head writer's refusal.
#[test]
fn the_flips_line_names_the_account_the_position_the_mode_and_each_head_arm() {
    use skep_core::codec::wire_address;

    let claimant = wire_address("1.0.1").expect("an account address");
    let at = |head: FirstHead, mode: &str| {
        ClaimLine { claimant: &claimant, position: Seq(42), mode, head }.to_string()
    };
    assert_eq!(
        at(FirstHead::Written, "CLAIMED-ENFORCING"),
        "board claimed by 1.0.1 at position 42: the mode is now CLAIMED-ENFORCING; H.1 written"
    );
    assert_eq!(
        at(FirstHead::Stood, "CLAIMED-PERMISSIVE"),
        "board claimed by 1.0.1 at position 42: the mode is now CLAIMED-PERMISSIVE; H.1 written \
         before the claim"
    );
    assert_eq!(
        at(FirstHead::Refused, "CLAIMED-PERMISSIVE"),
        "board claimed by 1.0.1 at position 42: the mode is now CLAIMED-PERMISSIVE; H.1 owed — \
         the head writer refused it"
    );
}

/// THE REGISTRY SEED's LINE at fixed figures — a fresh board's, every type
/// written; an upgraded board's, the one type a later build added; and a
/// seed a refusal cut short, the rows before it — the registry document, the
/// counts and the duration in the stream's one spelling. Said through the
/// write path's classed door under `open:` where the seed wrote, which the
/// integration suite pins (`tests/it/vocabulary.rs`) and `open.rs` reads off
/// the binary's stderr; a reopen that writes nothing says nothing.
#[test]
fn the_registry_seeds_line_names_the_document_the_counts_and_the_duration() {
    let line = |written, stood, total, duration_ms| {
        RegistrySeededLine { seeded: &Seeded { written, stood, refused: None }, total, duration_ms }
            .to_string()
    };
    assert_eq!(
        line(94, 0, 94, 812),
        "link-type registry 1.1.0.1.0.1: 94 of 94 types written, 0 stood, in 812 ms"
    );
    assert_eq!(
        line(1, 93, 94, 40),
        "link-type registry 1.1.0.1.0.1: 1 of 94 types written, 93 stood, in 40 ms"
    );
    assert_eq!(
        line(2, 0, 94, 61),
        "link-type registry 1.1.0.1.0.1: 2 of 94 types written, 0 stood, in 61 ms"
    );
    // Its site: after the kept files' line and before the write path's
    // ordering is given to any session — inside `open_under`, through the
    // write path's door, said only where the seed wrote.
    let source = include_str!("../server.rs");
    let start = source.find("fn open_under(").expect("open_under");
    let end =
        source[start..].find("fn write_the_claims_head_if_owed(").expect("the next fn") + start;
    let open_under = &source[start..end];
    let seed = open_under.find("commits.seed_registry(&serial)").expect("the seed runs in the open");
    assert!(
        open_under.find("say_open_line(KeptFilesLine {").expect("the kept files' line") < seed,
        "the seed runs after the kept files' line"
    );
    assert!(
        seed < open_under.find("OperationSurface::new(").expect("the surface"),
        "the seed runs before the operation surface is assembled"
    );
    assert!(
        open_under.contains("commits.lines().say(Class::Open, RegistrySeededLine {"),
        "the line goes through the write path's classed door under the open's class"
    );
    assert!(
        open_under.contains("if seeded.written > 0 {"),
        "the line is said where the seed wrote, and a reopen says nothing"
    );
}

/// ROW 12's WORDS — THE FIRST HEAD WRITTEN AT OPEN — at fixed figures: where
/// `H.1`'s commits landed, how long its write took, and the committed pair it
/// names, the claim's own position where the crash split the claim from its
/// head. The line on the wire of a real reopen is the hazard suite's
/// (`tests/it/hazard.rs`, the claim window).
#[test]
fn the_head_written_at_open_names_where_it_landed_its_duration_and_the_pair_it_names() {
    assert_eq!(
        HeadAtOpenLine { landed: Seq(20), duration_ms: 9, named: Seq(12) }.to_string(),
        "the board is claimed and its journal held no head: H.1 written at open at position 20 \
         in 9 ms, naming the committed pair at position 12"
    );
}

/// ROW 22's and ROW 24's WORDS at fixed inputs: the checkpoint thread's
/// refusal with its cause, what still serves, the act and what is lost
/// until it; a reissue's refusal with its cause, what stands, what the next
/// start does and the lift's form, the supply's path named.
#[test]
fn the_two_refusal_lines_carry_their_ruled_words() {
    use std::io::Error;

    let refused = Error::new(ErrorKind::WouldBlock, "Resource temporarily unavailable");
    assert_eq!(
        CheckpointThreadRefusedLine(&refused).to_string(),
        "checkpoint thread: the OS refused it (Resource temporarily unavailable); the kernel's \
         backstop runs each second crossing's checkpoint inline on the committing thread \
         instead; until a restart re-spawns it, every checkpoint is the backstop's and says \
         nothing — no landing line and no failure line — and the cadence's byte bound and the \
         media floor stay at the open's figures; and no standing line will come: each state is \
         said at its transition alone"
    );
    let torn = Error::new(ErrorKind::InvalidData, "/etc/skepd/blocked.json: not a list");
    assert_eq!(
        ReissueRefusedLine { error: &torn, path: Path::new("/etc/skepd/blocked.json") }.to_string(),
        "blocked-prefix list: reissue REFUSED — /etc/skepd/blocked.json: not a list; the list \
         in force stands until a restart, and the next start REFUSES until a valid list stands \
         at /etc/skepd/blocked.json: an empty \"entries\" lifts every block, an absent file \
         lifts none"
    );
}

/// Checks that the configuration lines go through the classed door.
///
/// Every line of the daemon's own section (PATTERNS SP-9, the one door to
/// the operator's stream) — the warnings, the `auth:` line, the node
/// prefix, the blocked list or its absence, the reissue's refusal — goes
/// out through `Daemon::say` or `Daemon::say_lines`, which emit with the
/// class word each takes, and none through the un-classed `line` or
/// `lines`; the flip's line in `op.rs` and the checkpoint thread's refusal
/// in `listen.rs` take the classed door too. They are read off the sources,
/// since no suite captures the stream in-process; the class each line is
/// emitted under is pinned through `Daemon::lines_said` by the integration
/// suites.
#[test]
fn the_configuration_lines_go_through_the_classed_door_with_their_class_words() {
    let source = include_str!("../server.rs");
    let start = source.find("    fn log_config_warnings(").expect("the section's first method");
    let end = source[start..].find("// ── the checkpoint thread's work").expect("the section's end")
        + start;
    let section = &source[start..end];
    assert!(
        !section.contains("notice::line(") && !section.contains("notice::lines("),
        "no line of the section goes through the un-classed door"
    );
    for site in [
        "self.say(Class::Warning(when), w)",
        "self.say(Class::Open, self.auth.cfg.auth_line(",
        "self.say(Class::Open, self.auth.cfg.node_prefix_line(",
        "Moment::AtStart | Moment::AtOpen => Class::Open",
        "Moment::AtClaim | Moment::AtReissue => Class::Landing",
        "self.say(Class::Open, absent)",
        "self.log_blocked_prefixes(Moment::AtReissue)",
        "self.say(Class::Failure, ReissueRefusedLine {",
        "self.say(Class::Standing, line)",
        "self.say(Class::Failure, CheckpointThreadEndedLine)",
        "self.say(Class::Failure, PrunerThreadEndedLine)",
        "self.say(Class::Failure, WorkerThreadEndedLine {",
        "notice::emit(class, what)",
        "notice::emit_lines(class, head, rest)",
    ] {
        assert!(section.contains(site), "the section lacks `{site}`");
    }
    let op = include_str!("op.rs");
    let flip = op.find("    fn on_claim_flip(").expect("the flip");
    let flip = &op[flip..op[flip..].find("    pub(super) fn post_op(").expect("the next fn") + flip];
    assert!(flip.contains("self.say(Class::Landing, ClaimLine {"), "the flip's landing line");
    assert!(
        flip.find("self.say(Class::Landing, ClaimLine {").expect("the line")
            < flip.find("self.log_config_warnings(Moment::AtClaim)").expect("the warnings"),
        "the landing line is said before the claim-time warnings"
    );
    let listen = include_str!("listen.rs");
    assert!(
        listen.contains("notice::emit(Class::Failure, CheckpointThreadRefusedLine(&e))"),
        "row 22 through the classed door"
    );
    let serve_bound = listen.find("pub fn serve_bound(").expect("serve_bound");
    let order: Vec<usize> = [
        "daemon.bind_auth_port(port)",
        "daemon.log_config_warnings(Moment::AtStart)",
        "daemon.log_auth_line()",
        "daemon.log_node_prefix()",
        "daemon.log_blocked_prefixes(Moment::AtStart)",
        "thread::Builder::new().name(\"skepd-worker\"",
    ]
    .iter()
    .map(|site| listen[serve_bound..].find(site).unwrap_or_else(|| panic!("`{site}`")))
    .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "§3.1 step 3's order: {order:?}");
}

/// A bare session's token for `principal`, opened through the route itself.
fn bare_session(daemon: &Daemon, principal: u64) -> String {
    let Routed::Reply(r) = daemon.route(&HttpRequest {
        method: "POST".to_string(),
        path: "/session".to_string(),
        query: None,
        session_token: None,
        origin: None,
        peer: Peer::Loopback,
        body: format!("{{\"principal\":{principal}}}").into_bytes(),
    }) else {
        panic!("POST /session is not the event stream")
    };
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(r.bytes()));
    let v: Value = serde_json::from_slice(r.bytes()).expect("json");
    v["session"].as_str().expect("token").to_string()
}

/// The commit stream announces a position only from the section that
/// recorded it: a committing write announces ITS OWN position, and
/// nothing else announces at all.
///
/// The read is the load-bearing half, and the head is deliberately
/// pushed ahead of the stream first — through `febe` directly, the one
/// path that commits without announcing — because a daemon that
/// announced the CURRENT HEAD from any `/op` request would look
/// correct on a quiet socket and wrong under concurrency, leaking a
/// write another thread had committed but not yet recorded. Here that
/// gap is opened deliberately instead of raced for.
#[test]
fn only_a_committing_write_announces_and_only_its_own_position() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    let token = bare_session(&daemon, 0);
    let announced = || daemon.commits.announced();
    let post = |body: &str| match daemon.route(&HttpRequest {
        method: "POST".to_string(),
        path: "/op".to_string(),
        query: None,
        session_token: Some(token.clone()),
        origin: None,
        peer: Peer::Loopback,
        body: body.as_bytes().to_vec(),
    }) {
        Routed::Reply(r) => serde_json::from_slice::<Value>(r.bytes()).expect("json"),
        Routed::EventStream => panic!("POST /op is not the event stream"),
        Routed::Fetch(_) => panic!("POST /op is not the blob fetch"),
    };

    // Commit past the stream without announcing: this is the state a
    // concurrent write leaves behind between its commit and its record.
    // Driven through `febe` directly — the one path that commits
    // without announcing — so the daemon's own gates are deliberately
    // bypassed.
    let frame = br#"{"op":"register_node","addr":"1.9001"}"#;
    let req = daemon.codec.parse(frame).unwrap_or_else(|_| panic!("test frame parses"));
    let sid = daemon.febe.bootstrap_session();
    let ahead = match daemon.febe.execute(sid, req) {
        Response::AckAddr { at, .. } => at,
        // `Response` derives no Debug upstream; marshal to say what came back.
        other => panic!(
            "register_node acks an address: {}",
            String::from_utf8_lossy(&daemon.codec.marshal(&other))
        ),
    };
    assert!(ahead > announced(), "the head is now ahead of the commit stream");

    let read = post(r#"{"op":"next_account_prefix","parent":"1"}"#);
    assert_eq!(read["resp"].as_str(), Some("maybe_addr"), "a read was served: {read}");
    assert!(
        announced() < ahead,
        "a read commits nothing and must announce nothing — announcing the current \
         head would name a commit whose change-feed entry may not exist yet"
    );

    let bad = post(r#"{"op":"frobnicate"}"#);
    assert_eq!(bad["op"].as_str(), Some("unparseable"));
    assert!(announced() < ahead, "an unparseable frame announces nothing either");

    // A route-level write that commits pre-claim: the ceremony's own
    // delegate from principal 0 (the pre-claim gate admits it).
    let prefix = read["addr"].as_str().expect("a delegable prefix").to_string();
    let write = post(&format!(r#"{{"op":"delegate","new_prefix":"{prefix}","new_id":41}}"#));
    let at = write["at"].as_u64().unwrap_or_else(|| panic!("delegate commits: {write}"));
    assert_eq!(
        announced().0,
        at,
        "a committing write announces the position it committed, not the head"
    );
}

/// A connecting subscriber is told the last ANNOUNCED position, not the
/// kernel's head — `skep-core`'s `commits`' guarantee (every position a
/// subscriber hears is one `/changes` already carries) applied to the
/// connect event.
///
/// The two differ only between a write's commit and its change-feed
/// record, so the gap is opened deliberately rather than raced for: a
/// direct `febe.execute` is the one path that commits without
/// announcing, and nothing announces afterwards, so the state holds.
/// Told the head there, a client would ask `/changes` for a delta not
/// yet containing the position it was handed and show a stale view
/// until the next write.
#[test]
fn a_connecting_subscriber_is_told_the_announced_position_not_the_head() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    let server = serve(daemon, 0, 1).expect("bind an ephemeral port");
    let port = server.port();

    let (announced, ahead) = {
        let d = server.daemon();
        let sid = d.febe.bootstrap_session();
        let req = d
            .codec
            .parse(br#"{"op":"register_node","addr":"1.9001"}"#)
            .unwrap_or_else(|_| panic!("test frame parses"));
        let ahead = match d.febe.execute(sid, req) {
            Response::AckAddr { at, .. } => at,
            // `Response` derives no Debug upstream; marshal to say what came back.
            other => panic!(
                "register_node acks an address: {}",
                String::from_utf8_lossy(&d.codec.marshal(&other))
            ),
        };
        (d.commits.announced(), ahead)
    };
    assert!(announced < ahead, "the head is now ahead of the commit stream");

    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect /events");
    stream.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    stream
        .write_all(b"GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .expect("write the stream request");
    let mut buf: Vec<u8> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    let first = loop {
        if let Some(i) = buf.windows(6).position(|w| w == b"data: ") {
            if let Some(nl) = buf[i..].iter().position(|&b| b == b'\n') {
                let v: Value =
                    serde_json::from_slice(&buf[i + 6..i + nl]).expect("event data is JSON");
                break v["log_position"].as_u64().expect("log_position");
            }
        }
        assert!(Instant::now() < deadline, "no initial event: {:?}", String::from_utf8_lossy(&buf));
        let mut chunk = [0u8; 1024];
        match stream.read(&mut chunk) {
            Ok(0) => panic!("the stream closed before its first event"),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => {}
        }
    };
    assert_eq!(
        first, announced.0,
        "the connect event carries the announced position, which `/changes` already covers"
    );
    assert!(first < ahead.0, "and NOT the head, whose change-feed record does not exist yet");

    server.shutdown();
}

/// AUTH-2.86's startup warning, rendered from the open's report
/// ([`recovery_warnings`]): nothing for an in-memory engine or a start point
/// that loaded with nothing skipped; one line per SKIPPED checkpoint, naming
/// it by name, why — a checkpoint whose identity slice does not decode said
/// in the decode's own words, as any slice's is — and the start point the
/// world was resolved from: genesis, or the checkpoint that stood in. And
/// after them, one line where the open's scan PASSED OVER corrupt runs below
/// its start point, naming the start point, how many, and the kernel's
/// account of the first. The daemon writes each through the operator stream
/// at open, which no test can read back, so the rendering is pinned here
/// against the report the daemon renders it from.
#[test]
fn the_recovery_warnings_name_the_skipped_checkpoint_and_the_start_point() {
    use skep_engine::{Recovery, SkippedBase};

    assert!(recovery_warnings(None).is_empty(), "in memory, nothing to say");
    let carried = Recovery {
        start_point: Seq(2048),
        skipped: vec![],
        replayed: 0,
        tail_cut: 0,
        tail_cut_intact: 0,
        tail_cut_from: None,
        tail_cut_kept: vec![],
        tail_cut_claimed: None,
        began: false,
        runs_passed_over: 0,
        first_run_passed_over: None,
    };
    assert!(recovery_warnings(Some(&carried)).is_empty(), "a carried start point: nothing to say");

    let stepped_back = Recovery {
        start_point: Seq(0),
        skipped: vec![SkippedBase {
            seq: Seq(2048),
            why: "its identity slice does not decode under this build's layout".into(),
        }],
        replayed: 2048,
        tail_cut: 0,
        tail_cut_intact: 0,
        tail_cut_from: None,
        tail_cut_kept: vec![],
        tail_cut_claimed: None,
        began: false,
        runs_passed_over: 0,
        first_run_passed_over: None,
    };
    let lines = recovery_warnings(Some(&stepped_back));
    assert_eq!(lines.len(), 1, "{lines:?}");
    for needle in ["checkpoint.2048", "SKIPPED", "its identity slice does not decode", "resolved from genesis"] {
        assert!(lines[0].contains(needle), "{needle:?} missing from {:?}", lines[0]);
    }

    let two_skipped_one_stood = Recovery {
        start_point: Seq(1024),
        skipped: vec![
            SkippedBase {
                seq: Seq(3072),
                why: "its identity slice does not decode under this build's layout".into(),
            },
            SkippedBase {
                seq: Seq(2048),
                why: "checkpoint body failed its header checksum".into(),
            },
        ],
        replayed: 2048,
        tail_cut: 0,
        tail_cut_intact: 0,
        tail_cut_from: None,
        tail_cut_kept: vec![],
        tail_cut_claimed: None,
        began: false,
        runs_passed_over: 0,
        first_run_passed_over: None,
    };
    let lines = recovery_warnings(Some(&two_skipped_one_stood));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains("checkpoint.3072") && lines[0].contains("resolved from checkpoint.1024"),
        "{:?}",
        lines[0]
    );
    assert!(
        lines[1].contains("checkpoint.2048") && lines[1].contains("header checksum"),
        "{:?}",
        lines[1]
    );

    // The runs the open's scan PASSED OVER below its start point: one line,
    // after the skipped checkpoints', naming the start point and carrying
    // the kernel's account of the first — one run, and several.
    let account = "corrupt run in seg-1.wal from byte 0 to byte 64, holding no position above \
                   position 3: a history read from a base below position 3, or an open that falls \
                   back to one, meets it and refuses; the act";
    let passed_over = |runs: u64| Recovery {
        start_point: Seq(1024),
        skipped: vec![SkippedBase {
            seq: Seq(2048),
            why: "checkpoint body failed its header checksum".into(),
        }],
        replayed: 0,
        tail_cut: 0,
        tail_cut_intact: 0,
        tail_cut_from: None,
        tail_cut_kept: vec![],
        tail_cut_claimed: None,
        began: false,
        runs_passed_over: runs,
        first_run_passed_over: Some(account.to_string()),
    };
    let lines = recovery_warnings(Some(&passed_over(1)));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("SKIPPED"), "the skipped base speaks first: {:?}", lines[0]);
    assert_eq!(
        lines[1],
        format!(
            "a corrupt run lies below the start point checkpoint.1024 and was PASSED OVER — \
             {account}"
        )
    );
    let lines = recovery_warnings(Some(&passed_over(3)));
    assert_eq!(
        lines[1],
        format!(
            "3 corrupt runs lie below the start point checkpoint.1024 and were PASSED OVER — the \
             first: {account}"
        )
    );
}

/// THE CADENCE's BYTE BOUND (jw-R1): a quarter of the newest checkpoint's
/// size, never below the 24 MiB floor — the bound the media floor's
/// guarantee rests on (`MediaGate`'s `FLOOR_BYTES` card). No checkpoint yet,
/// and an empty one, are the floor alone; the crossover is at four times the
/// floor, one byte of share past it raising the bound; a large board's bound
/// is its share.
#[test]
fn the_cadence_byte_bound_is_a_quarter_of_the_newest_checkpoint_and_never_below_its_floor() {
    let mib = 1024 * 1024u64;
    for (newest, bound) in [
        (None, 24 * mib),
        (Some(0), 24 * mib),
        (Some(96 * mib), 24 * mib),
        (Some(96 * mib + 4), 24 * mib + 1),
        (Some(400 * mib), 100 * mib),
    ] {
        assert_eq!(cadence_bytes_for(newest).get(), bound, "newest checkpoint {newest:?}");
    }
}

/// What a landing moved, at fixed figures, as the three lines after a
/// landing carry it: both bounds, the volume's free space, a reading of the
/// resident set beside the largest of the uptime's, the write guard's takes
/// since the line before, what the change feed holds — its first position,
/// `commits.log`'s size, the window's count and its most — and what
/// `feed-attest.log` holds.
fn after_a_landing() -> AfterLanding {
    AfterLanding {
        bytes_bound: 25_165_824,
        floor: 268_435_456,
        free_space: Some(9_000_000_000),
        resident: ResidentRead { now: Some(412_000_256), most: Some(1_180_000_256) },
        guard: GuardTakes { figures: SerialFigures { takes: 1_204, waits: 17 }, since: Seq(3100) },
        feed: FeedFigures {
            first: Some(1),
            behind: None,
            bytes: 4_210_000,
            resident: 2_048,
            resident_most: 2_048,
        },
        attest: AttestStoreFigures { bytes: Some(20_700), slots: 3 },
    }
}

/// `after_a_landing`'s words, cut off ahead of the feed's clause.
const AFTER_A_LANDING: &str = "the cadence's byte bound 25165824, the media floor in force \
                               268435456, the volume's free space 9000000000; the process's \
                               resident set 412000256 bytes, the largest of this uptime's \
                               readings 1180000256 bytes; the write guard taken 1204 times \
                               since position 3100, 17 of them after a wait; the change feed ";

/// `after_a_landing`'s feed clause: what the feed holds.
const FEED_FIGURES: &str = "holds every line from position 1: commits.log 4210000 bytes, 2048 \
                            entries resident, the most this uptime 2048";

/// `after_a_landing`'s last clause, the attest store's figures.
const ATTEST_FIGURES: &str = "; feed-attest.log 20700 bytes, 3 slots resident";

/// Checks line 25's words at fixed figures (`operations.md` §1.1 row 25).
///
/// The line carries the position and the size, the duration in
/// milliseconds, the journal bytes reclaimed — or "nothing reclaimed" at
/// zero — each checkpoint file retention removed, by its name and its
/// length, both bounds, the volume's free space, a reading of the resident
/// set beside the largest of the uptime's readings — never called the
/// process's peak — what the change feed holds: the first position its
/// files hold a line for, or that they hold none yet, `commits.log`'s size
/// and the resident window's count beside the most it has held, what
/// `feed-attest.log` holds on disk and resident, and the inline clause
/// present only where the count moved. A header that did not answer reads
/// "size unread", and so does an attest store whose size did not answer; a
/// free space the host would not read reads "unread", never a figure; a
/// resident set never read reads "unread", and a reading the crate could
/// not make reads "unread" beside the largest one it made; a landing that
/// removed no checkpoint names none. A feed whose files opened with a hole
/// names the first line held above it, as the `floor` a `410` on
/// `/changes` names.
#[test]
fn the_landing_line_carries_row_25s_figures_in_its_words() {
    let full = LandingLine {
        position: Seq(4200),
        bytes: Some(1_048_576),
        duration_ms: 17,
        reclaimed: Reclaimed {
            bytes: 2_097_152,
            removed: vec![(Seq(1024), 900_000), (Seq(2048), 950_000)],
        },
        held: None,
        after: after_a_landing(),
        inline: Some(InlineRuns { runs: 2, since: Seq(3100) }),
    };
    assert_eq!(
        full.to_string(),
        "checkpoint at position 4200 landed (1048576 bytes) in 17 ms; 2097152 journal bytes \
         reclaimed; checkpoint.1024 removed (900000 bytes), checkpoint.2048 removed (950000 \
         bytes); the cadence's byte bound 25165824, the media floor in force 268435456, the \
         volume's free space 9000000000; the process's resident set 412000256 bytes, the \
         largest of this uptime's readings 1180000256 bytes; the write guard taken 1204 times \
         since position 3100, 17 of them after a wait; the change feed holds every line from \
         position 1: commits.log 4210000 bytes, 2048 entries resident, the most this uptime \
         2048; feed-attest.log 20700 bytes, 3 slots resident; 2 checkpoints ran inline on a \
         writer since position 3100"
    );
    // What was held back stands beside what was reclaimed, with each reason,
    // so a landing that gave nothing up for a row's sake never reads as one
    // that had nothing to give up.
    let held = LandingLine {
        reclaimed: Reclaimed { bytes: 0, removed: vec![] },
        held: Some(Held {
            checkpoint: Some(Seq(1024)),
            journal_bytes: 1_048_610,
            why: vec![
                HeldFor::Stopped(StoppedFile { name: "commits.log", since: 1_400 }),
                HeldFor::Rebuilding(FeedPending { region: Some((9, 12)), unsorted: None }),
            ],
        }),
        inline: None,
        ..full
    };
    let said = held.to_string();
    assert!(
        said.starts_with(
            "checkpoint at position 4200 landed (1048576 bytes) in 17 ms; nothing reclaimed; HELD \
             BACK: checkpoint.1024 and 1048610 journal bytes stay, since the change feed may \
             still have to be made from them: commits.log takes no line since position 1400, and \
             a restart makes it whole — clear its cause, then restart soon; the change feed is \
             still being rebuilt over positions (9, 12], and what is held goes as that ends; \
             the cadence's byte bound 25165824, "
        ),
        "{said}"
    );
    for (first, behind, words) in [
        (1, 1_399, "holds every line from position 1 to position 1399, and none on file above it yet"),
        (10, 9, "holds no line on file yet"),
    ] {
        let feed = FeedFigures { first: Some(first), behind: Some(behind), ..after_a_landing().feed };
        let said = AfterLanding { feed, ..after_a_landing() }.to_string();
        assert!(said.contains(&format!("the change feed {words}: commits.log ")), "{said}");
    }
    let hole = AfterLanding {
        feed: FeedFigures {
            first: Some(2_049),
            behind: None,
            bytes: 310_000,
            resident: 1_200,
            resident_most: 2_312,
        },
        ..after_a_landing()
    };
    assert_eq!(
        hole.to_string(),
        format!(
            "{AFTER_A_LANDING}holds every line from position 2049: commits.log 310000 bytes, \
             1200 entries resident, the most this uptime 2312{ATTEST_FIGURES}"
        ),
        "a hole an earlier build left: the first line held above it, and a window that once \
         outgrew its span, the writes a walk held"
    );
    let quiet = LandingLine {
        position: Seq(7),
        bytes: None,
        duration_ms: 0,
        reclaimed: Reclaimed { bytes: 0, removed: vec![] },
        held: None,
        after: AfterLanding {
            bytes_bound: 24 * 1024 * 1024,
            floor: 256 * 1024 * 1024,
            free_space: None,
            resident: ResidentRead { now: None, most: None },
            guard: GuardTakes { figures: SerialFigures::default(), since: Seq(7) },
            feed: FeedFigures::default(),
            attest: AttestStoreFigures { bytes: None, slots: 0 },
        },
        inline: None,
    };
    assert_eq!(
        quiet.to_string(),
        "checkpoint at position 7 landed (size unread) in 0 ms; nothing reclaimed; the \
         cadence's byte bound 25165824, the media floor in force 268435456, the volume's free \
         space unread; the process's resident set unread; the write guard taken 0 times since \
         position 7, 0 of them after a wait; the change feed holds no line yet: commits.log 0 \
         bytes, 0 entries resident, the most this uptime 0; feed-attest.log size unread, 0 \
         slots resident"
    );
    assert_eq!(
        ResidentRead { now: None, most: Some(1_180_000_256) }.to_string(),
        "the process's resident set unread, the largest of this uptime's readings 1180000256 \
         bytes",
        "a reading the crate could not make, beside the largest one it made"
    );
}

/// LINE 26's WORDS (row 26; §4 row 2) at each cause: the run's duration, the
/// head's position as an ordering, a full volume in the operator's words
/// beside the OS's text, every other cause its own text, and the trailer
/// keyed to the cause — an I/O cause retries at the next crossing, a
/// poisoned kernel takes no checkpoint until a restart, a world that will
/// not serialize refuses the same way until the build fixes it. A base that
/// LANDED opens the line on its position, its size and the run's duration,
/// names which of the three steps failed, in the daemon's words and never
/// the kernel's, the volume's words re-applied to its cause, then what the
/// re-reads off the base moved — the floor, the bound, the feed's fence —
/// and no reclaim figure, the kernel storing none for a call that failed; a
/// landed base whose header did not answer is placed at or above the head
/// the run began at, what moved still said.
#[test]
fn the_failure_line_keys_its_trailer_to_the_cause_and_names_a_landed_bases_step() {
    use std::io::{Error, ErrorKind};

    let at = Seq(90);
    let unlanded =
        |error| FailureLine::Unlanded { at, duration_ms: 2400, error, made_room: MadeRoom::default() };
    let retry = "; the journal is not reclaimed and holds every commit; the next attempt is at \
                 the cadence's next crossing";
    let full = CheckpointError::Io(Error::new(ErrorKind::StorageFull, "No space left on device"));
    assert_eq!(
        unlanded(&full).to_string(),
        format!(
            "checkpoint FAILED after 2400 ms (the head stood at position 90 when the run \
             began): the volume is full (No space left on device){retry}"
        )
    );
    let denied = CheckpointError::Io(Error::new(ErrorKind::PermissionDenied, "denied"));
    assert_eq!(
        unlanded(&denied).to_string(),
        format!(
            "checkpoint FAILED after 2400 ms (the head stood at position 90 when the run \
             began): denied{retry}"
        )
    );
    let poisoned = CheckpointError::Poisoned;
    assert_eq!(
        unlanded(&poisoned).to_string(),
        "checkpoint FAILED after 2400 ms (the head stood at position 90 when the run began): \
         kernel is poisoned; no checkpoint taken; no checkpoint is taken until a restart (the \
         kernel's halt, said above)"
    );
    let refused = CheckpointError::Serialize("the `m5` slice refused".into());
    assert_eq!(
        unlanded(&refused).to_string(),
        "checkpoint FAILED after 2400 ms (the head stood at position 90 when the run began): \
         checkpoint world serialization failed: the `m5` slice refused; every crossing refuses \
         the same way until the world encodes: the build's to fix"
    );
    let full_volume = Error::new(ErrorKind::StorageFull, "No space left on device");
    for (step, words) in [
        (LandedStep::DirectorySync, "the directory's sync"),
        (LandedStep::Retention, "retention"),
        (LandedStep::Reclamation, "the journal's reclamation"),
    ] {
        let line = FailureLine::Landed {
            at,
            duration_ms: 1200,
            base: Some(LandedBase { position: Seq(96), bytes: 1_048_576 }),
            step,
            cause: &full_volume,
            made_room: MadeRoom::default(),
            after: Box::new(after_a_landing()),
        }
        .to_string();
        assert_eq!(
            line,
            format!(
                "a checkpoint landed at position 96 (1048576 bytes) in 1200 ms but {words} \
                 failed: the volume is full (No space left on device); {AFTER_A_LANDING}\
                 {FEED_FIGURES}{ATTEST_FIGURES}{retry}"
            ),
            "{step:?}"
        );
        // The kernel's own words for the step never reach the line.
        assert!(!line.contains(&step.to_string()), "{line}");
    }
    let squatted = Error::other("a directory stands on the name");
    assert_eq!(
        FailureLine::Landed {
            at,
            duration_ms: 1200,
            base: None,
            step: LandedStep::Retention,
            cause: &squatted,
            made_room: MadeRoom::default(),
            after: Box::new(after_a_landing()),
        }
        .to_string(),
        format!(
            "a checkpoint landed at or above position 90 (its header unread) in 1200 ms but \
             retention failed: a directory stands on the name; {AFTER_A_LANDING}\
             {FEED_FIGURES}{ATTEST_FIGURES}{retry}"
        )
    );
    // A run that gave something up ahead of its base says so, and says of the
    // journal what is so once some of it went.
    let went = |gone| MadeRoom { gone: Some(gone), kept_to_open: false };
    let made_room = |bytes| FailureLine::Unlanded {
        at,
        duration_ms: 2400,
        error: &full,
        made_room: went(Reclaimed { bytes, removed: vec![(Seq(40), 900_000)] }),
    };
    let head = "checkpoint FAILED after 2400 ms (the head stood at position 90 when the run \
                began): the volume is full (No space left on device); it had made room first, and ";
    assert_eq!(
        made_room(0).to_string(),
        format!("{head}checkpoint.40 (900000 bytes) went{retry}")
    );
    assert_eq!(
        made_room(2_097_152).to_string(),
        format!(
            "{head}checkpoint.40 (900000 bytes) and 2097152 journal bytes went; the journal holds \
             every commit above the oldest checkpoint that stands; the next attempt is at the \
             cadence's next crossing"
        )
    );
    // One that could give nothing up without a risk to the next open says why
    // no room was made.
    let kept = FailureLine::Unlanded {
        at,
        duration_ms: 2400,
        error: &full,
        made_room: MadeRoom { gone: None, kept_to_open: true },
    };
    assert_eq!(
        kept.to_string(),
        format!(
            "checkpoint FAILED after 2400 ms (the head stood at position 90 when the run began): \
             the volume is full (No space left on device); nothing went to make room for it, \
             since no checkpoint that would have stayed was sure to open the board{retry}"
        )
    );
}

/// Checks the words said once what was held back has gone without a landing.
#[test]
fn the_line_of_what_was_held_back_names_what_went_and_the_room_it_left() {
    let gone = |bytes, removed| Reclaimed { bytes, removed };
    let said = |gone, free_space| HeldGoneLine { gone, free_space }.to_string();
    let head = "what was held back for the change feed is given up, nothing needing it now: ";
    assert_eq!(
        said(gone(2_097_152, vec![(Seq(12_723), 90_000_000)]), Some(41_000_000)),
        format!(
            "{head}checkpoint.12723 (90000000 bytes) and 2097152 journal bytes; the volume's free \
             space 41000000"
        )
    );
    assert_eq!(
        said(gone(1_048_576, vec![]), None),
        format!("{head}1048576 journal bytes; the volume's free space unread")
    );
}

/// THE BACKSTOP's LINE (m13): the runs since the position they are counted
/// from, and of the last of them the commit that ran it, by its position,
/// how long it held every write, and whether it landed and where or how it
/// failed, in the kernel's rendered words; a record the line could not read
/// is said as unread, never as a landing. Where the wake found the newest
/// checkpoint moved and took the landing's re-reads off it, the line goes on
/// to the base, what its landing reclaimed where the last inline run landed
/// it whole — never a reclaim figure for a base whose run then failed — and
/// what the re-reads moved, the floor and the feed's figures among them. The
/// kernel's own record, which only the kernel makes, reaches the line in the
/// integration suite (`tests/it/checkpoint.rs`), off a real backstop run.
#[test]
fn the_backstop_line_counts_the_inline_runs_from_a_position_and_says_how_the_last_ended() {
    let head = "checkpoint: the cadence outran the checkpoint thread; 1 checkpoints ran inline \
                on a writer since position 0, the last run by the commit at position 1026, \
                holding every write 412 ms, landed at position 1026";
    let landed = |newest| BackstopLine {
        runs: 1,
        since: Seq(0),
        last: Some(LastInlineRun {
            after: Seq(1026),
            held_ms: 412,
            outcome: Ok(Seq(1026)),
            made_room: MadeRoom::default(),
        }),
        newest,
    };
    assert_eq!(landed(None).to_string(), head, "a wake that took no re-read says none");
    assert_eq!(
        landed(Some(NewestLanded {
            base: Some(LandedBase { position: Seq(1026), bytes: 1_048_576 }),
            reclaimed: Some(Reclaimed { bytes: 2_097_152, removed: vec![(Seq(0), 4_096)] }),
            held: Some(Held {
                checkpoint: Some(Seq(512)),
                journal_bytes: 0,
                why: vec![HeldFor::InHand],
            }),
            after: after_a_landing(),
        }))
        .to_string(),
        format!(
            "{head}; the newest checkpoint at position 1026 (1048576 bytes): 2097152 journal \
             bytes reclaimed; checkpoint.0 removed (4096 bytes); HELD BACK: checkpoint.512 stays, \
             since the change feed may still have to be made from it: {}; {AFTER_A_LANDING}\
             {FEED_FIGURES}{ATTEST_FIGURES}",
            HeldFor::InHand
        )
    );
    let failed = |newest| BackstopLine {
        runs: 3,
        since: Seq(512),
        last: Some(LastInlineRun {
            after: Seq(2050),
            held_ms: 3,
            outcome: Err("checkpoint I/O failure: No space left on device".to_string()),
            made_room: MadeRoom {
                gone: Some(Reclaimed { bytes: 0, removed: vec![(Seq(512), 700)] }),
                kept_to_open: false,
            },
        }),
        newest,
    };
    let failed_head = "checkpoint: the cadence outran the checkpoint thread; 3 checkpoints ran \
                       inline on a writer since position 512, the last run by the commit at \
                       position 2050, holding every write 3 ms, FAILED: checkpoint I/O \
                       failure: No space left on device; it had made room first, and \
                       checkpoint.512 (700 bytes) went";
    assert_eq!(failed(None).to_string(), failed_head);
    assert_eq!(
        failed(Some(NewestLanded {
            base: Some(LandedBase { position: Seq(2048), bytes: 1_048_576 }),
            reclaimed: None,
            held: None,
            after: after_a_landing(),
        }))
        .to_string(),
        format!(
            "{failed_head}; the newest checkpoint at position 2048 (1048576 bytes): \
             {AFTER_A_LANDING}{FEED_FIGURES}{ATTEST_FIGURES}"
        ),
        "a base whose run then failed: what moved, and no reclaim figure"
    );
    assert_eq!(
        failed(Some(NewestLanded { base: None, reclaimed: None, held: None, after: after_a_landing() }))
            .to_string(),
        format!(
            "{failed_head}; the newest checkpoint's header unread: {AFTER_A_LANDING}\
             {FEED_FIGURES}{ATTEST_FIGURES}"
        )
    );
    assert_eq!(
        BackstopLine { runs: 1, since: Seq(0), last: None, newest: None }.to_string(),
        "checkpoint: the cadence outran the checkpoint thread; 1 checkpoints ran inline on a \
         writer since position 0, the last unread"
    );
}

/// m13's READ POINT: a checkpoint the kernel's backstop ran inline inside an
/// execute wakes the checkpoint thread through the write path's SECOND load
/// — the inline count against the count the write path last saw — with NO
/// due flag standing. Two writes made through M10 directly, past the write
/// path (the one path that commits without its record step, and so without
/// its wake), cross a one-byte bound twice: the first sets the flag, the
/// second finds it set and runs the backstop inline — the flag cleared, the
/// count moved — and nothing has raised the thread's signal, which a waiter
/// on it shows. Then the bound set wide and one write THROUGH the write
/// path, which crosses nothing: its record step finds the count moved and
/// raises, and the waiter is woken `Due`. Socket-free, so the signal is
/// observed and not consumed by a thread; the thread's own wake arm is the
/// integration suite's (`tests/it/checkpoint.rs`).
#[test]
fn a_write_whose_record_step_finds_the_inline_count_moved_wakes_the_checkpoint_thread() {
    use std::sync::mpsc;
    use std::time::Duration;

    use skep_core::commits::Woken;

    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    let token = bare_session(&daemon, 0);
    let past_the_write_path = |addr: &str| {
        let frame = format!(r#"{{"op":"register_node","addr":"{addr}"}}"#);
        let req = daemon.codec.parse(frame.as_bytes()).unwrap_or_else(|_| panic!("parses"));
        let sid = daemon.febe.bootstrap_session();
        match daemon.febe.execute(sid, req) {
            Response::AckAddr { .. } => {}
            other => panic!(
                "register_node acks an address: {}",
                String::from_utf8_lossy(&daemon.codec.marshal(&other))
            ),
        }
    };
    daemon.set_checkpoint_bytes_bound(1);
    past_the_write_path("1.9001");
    assert!(daemon.checkpoint_is_due(), "the first crossing set the flag, unserviced");
    assert_eq!(daemon.inline_checkpoints(), 0);
    past_the_write_path("1.9002");
    assert!(!daemon.checkpoint_is_due(), "the second crossing ran inline and cleared the flag");
    assert_eq!(daemon.inline_checkpoints(), 1, "the backstop, counted");
    assert!(daemon.newest_checkpoint().is_some(), "…and landed");
    assert!(daemon.checkpoint_lines().is_empty(), "no thread, nothing said");

    let signal = daemon.commits.checkpoint_signal();
    std::thread::scope(|scope| {
        let (woken, waiter) = mpsc::channel();
        scope.spawn(move || {
            let _ = woken.send(signal.wait());
        });
        assert!(
            waiter.recv_timeout(Duration::from_millis(300)).is_err(),
            "two writes past the write path raised nothing, the backstop's landing among them"
        );
        // THE BOUND WIDE, so the one write through the write path crosses
        // nothing: its record step raises on the moved count alone.
        daemon.set_checkpoint_bytes_bound(1 << 40);
        let read = daemon.route(&HttpRequest {
            method: "POST".to_string(),
            path: "/op".to_string(),
            query: None,
            session_token: Some(token.clone()),
            origin: None,
            peer: Peer::Loopback,
            body: br#"{"op":"next_account_prefix","parent":"1"}"#.to_vec(),
        });
        let Routed::Reply(read) = read else { panic!("POST /op is not the event stream") };
        let v: Value = serde_json::from_slice(read.bytes()).expect("json");
        let prefix = v["addr"].as_str().expect("a delegable prefix").to_string();
        let Routed::Reply(written) = daemon.route(&HttpRequest {
            method: "POST".to_string(),
            path: "/op".to_string(),
            query: None,
            session_token: Some(token.clone()),
            origin: None,
            peer: Peer::Loopback,
            body: format!(r#"{{"op":"delegate","new_prefix":"{prefix}","new_id":41}}"#)
                .into_bytes(),
        }) else {
            panic!("POST /op is not the event stream")
        };
        let v: Value = serde_json::from_slice(written.bytes()).expect("json");
        assert!(v["at"].is_u64(), "the write through the write path commits: {v}");
        assert!(!daemon.checkpoint_is_due(), "under the wide bound it crossed nothing");
        let woken = waiter.recv_timeout(Duration::from_secs(5));
        signal.stop();
        assert_eq!(woken, Ok(Woken::Due), "the record step raised on the moved count alone");
    });
}

/// THE CLASSED DOOR (CUT 1 (a)): every line of the checkpoint thread's
/// section goes out through `notice::emit` with its class word, and none
/// through the un-classed `line` or `lines` — read off the source, since no
/// suite captures the stream in-process; the class each line is emitted
/// under is pinned through `Daemon::checkpoint_lines` by the integration
/// suite (`tests/it/checkpoint.rs`).
#[test]
fn the_checkpoint_threads_lines_go_through_the_classed_door() {
    let source = include_str!("../server.rs");
    let start =
        source.find("// ── the checkpoint thread's work").expect("the section's marker");
    let end = source[start..]
        .find("/// AUTH-2.86's startup warning")
        .expect("the section's end")
        + start;
    let section = &source[start..end];
    assert!(section.contains("notice::emit("), "the section says its lines through `emit`");
    assert!(
        !section.contains("notice::line(") && !section.contains("notice::lines("),
        "no line of the section goes through the un-classed door"
    );
}

/// Checks the standing line's words at fixed reads.
///
/// The reads (`operations.md` §1, the rates; §1.1 m11) are: every clause
/// standing, each in the rates' words with its position or file, in the
/// rates' order, joined by `; ` — the cell index's with its place held, the
/// kernel's poison with the position its halt line named, and the journal
/// damage a history read met by its site, after the poison (RUNBOOK §2), the
/// workers gone after the pruner, and the panics the hook counted after the
/// feed walk, a route riding its clause; each of the two flag clauses alone,
/// the damage alone at each of its sites, and the workers gone and the
/// panics counted each alone; no clause, which is no line at all (`stands`
/// false); the floor's clause alone where the host refused the free space's
/// read, its cause in the store's words and no figure; and the unread
/// deposit's clause alone, the tick's own read's cause in the store's words,
/// the count and the age.
#[test]
fn the_standing_line_carries_each_clause_in_the_rates_words_and_order() {
    use skep_core::commits::StoppedFile;

    let corrupt = HistoryError::Corruption { at: Seq(9), cause: None };
    let unread_file =
        format!("blobs/blake3/{}: stat: Input/output error (os error 5)", "ab".repeat(32));
    let every = StandingLine {
        halted_at: Some(Seq(17)),
        poisoned: Some(Seq(17)),
        refused_producers: vec![
            skep_core::commits::ProducerRefusal {
                producer: "head",
                act: "insert",
                cause: "durability: the test seam's refusal".to_string(),
                position: 17,
                attempts: 3,
            },
            skep_core::commits::ProducerRefusal {
                producer: "registry",
                act: "make_link",
                cause: "poisoned".to_string(),
                position: 16,
                attempts: 1,
            },
        ],
        history_damaged: Some(JournalDamageSite(&corrupt).to_string()),
        stopped_files: vec![
            StoppedFile { name: "commits.log", since: 9 },
            StoppedFile { name: "feed-index.log", since: 12 },
        ],
        files_in_doubt: vec![skep_core::commits::FileInDoubt {
            name: "feed-attest.log",
            safe_through: 8,
            cause: "Input/output error (os error 5)".to_string(),
        }],
        held_back: Some(Seq(8)),
        pruner_gone: true,
        workers_gone: Some((2, 24)),
        feed_walk_gone: Some(FeedPending { region: Some((20, 48)), unsorted: None }),
        panics: UnsaidPanics::at_figures(
            &[
                (
                    "crates/skep-core/src/auth/entropy.rs:46:9",
                    Some(route_of("POST", "/session")),
                    59,
                ),
                ("crates/skepd/src/server/listen.rs:578:17", None, 23),
            ],
            0,
        ),
        index_failed: true,
        floor: Some(FloorBinding { free_space: Ok(1000), floor: 268_435_456 }),
        unread_deposit: Some(UnreadDeposit {
            cause: unread_file.clone(),
            age: Duration::from_micros(7_200_900),
            failed: 12,
        }),
        claimed_permissive: true,
        kept_files: Vec::new(),
    };
    assert!(every.stands());
    assert_eq!(
        every.to_string(),
        format!(
            "the write path is halted since position 17 (feed-attest.log); the kernel is poisoned \
             since position 17; the head producer's last shot was refused at its insert \
             (durability: the test seam's refusal) at position 17, 3 attempts refused since its \
             last landing; the registry producer's last shot was refused at its make_link \
             (poisoned) at position 16, 1 attempts refused since its last landing; a history read \
             found the journal unreadable at position 9; \
             commits.log stopped since position 9; feed-index.log stopped since position 12; \
             feed-attest.log may lack on the disk what it holds above position 8 (Input/output \
             error (os error 5)); the journal is held back above position 8 until a restart; the \
             pruner's thread is gone; 2 of 24 worker threads are gone; the feed walk's thread is \
             gone; positions (20, 48] stay uncovered; 59 more panics at \
             crates/skep-core/src/auth/entropy.rs:46:9 while serving POST /session since its last \
             line; 23 more panics at crates/skepd/src/server/listen.rs:578:17 since its last \
             line; the cell index failed to build; deposits refused at the floor (free space 1000 \
             below the floor in force 268435456); a deposit's file is unread ({unread_file}), 12 \
             reads failed over 7200 ms; CLAIMED-PERMISSIVE"
        )
    );
    let one = StandingLine {
        halted_at: None,
        poisoned: None,
        refused_producers: Vec::new(),
        history_damaged: None,
        stopped_files: Vec::new(),
        files_in_doubt: Vec::new(),
        held_back: None,
        pruner_gone: true,
        workers_gone: None,
        feed_walk_gone: None,
        panics: UnsaidPanics::default(),
        index_failed: false,
        floor: None,
        unread_deposit: None,
        claimed_permissive: false,
        kept_files: Vec::new(),
    };
    assert!(one.stands());
    assert_eq!(one.to_string(), "the pruner's thread is gone");
    let unreadable =
        HistoryError::Io(std::io::Error::other("seg-3.wal: read: Input/output error"));
    let damaged = StandingLine {
        history_damaged: Some(JournalDamageSite(&unreadable).to_string()),
        pruner_gone: false,
        ..one
    };
    assert!(damaged.stands(), "the journal damage alone stands");
    assert_eq!(
        damaged.to_string(),
        "a history read found the journal unreadable (seg-3.wal: read: Input/output error)",
        "an I/O failure's site is its file, its act and the OS's cause"
    );
    let poisoned = StandingLine {
        poisoned: Some(Seq(1203)),
        refused_producers: Vec::new(),
        history_damaged: None,
        claimed_permissive: true,
        ..damaged
    };
    assert_eq!(
        poisoned.to_string(),
        "the kernel is poisoned since position 1203; CLAIMED-PERMISSIVE",
        "the poison names the position the halt line named"
    );
    let none = StandingLine {
        halted_at: None,
        poisoned: None,
        refused_producers: Vec::new(),
        history_damaged: None,
        stopped_files: Vec::new(),
        files_in_doubt: Vec::new(),
        held_back: None,
        pruner_gone: false,
        workers_gone: None,
        feed_walk_gone: None,
        panics: UnsaidPanics::default(),
        index_failed: false,
        floor: None,
        unread_deposit: None,
        claimed_permissive: false,
        kept_files: Vec::new(),
    };
    assert!(!none.stands(), "nothing on a healthy board");
    assert_eq!(none.to_string(), "");
    // The kept files beside the journal and the logs: a standing state of
    // their own, last among the clauses, with their count and names.
    let kept = StandingLine {
        halted_at: None,
        poisoned: None,
        refused_producers: Vec::new(),
        history_damaged: None,
        stopped_files: Vec::new(),
        files_in_doubt: Vec::new(),
        held_back: None,
        pruner_gone: false,
        workers_gone: None,
        feed_walk_gone: None,
        panics: UnsaidPanics::default(),
        index_failed: false,
        floor: None,
        unread_deposit: None,
        claimed_permissive: false,
        kept_files: vec!["blobs/leases.log.cut-0".to_string(), "seg-1.wal.cut-218".to_string()],
    };
    assert!(kept.stands(), "a kept file stands until the operator removes it");
    assert_eq!(
        kept.to_string(),
        "kept files beside the journal and the logs: 2 (blobs/leases.log.cut-0, \
         seg-1.wal.cut-218)"
    );
    let unread = StandingLine {
        floor: Some(FloorBinding {
            free_space: Err(std::io::Error::other("blobs/: statvfs: Input/output error (os error 5)")),
            floor: 268_435_456,
        }),
        ..none
    };
    assert!(unread.stands(), "a read the host refused stands as the floor's clause");
    assert_eq!(
        unread.to_string(),
        "deposits refused at the floor (free space unread: blobs/: statvfs: Input/output error (os \
         error 5))",
        "the read's cause in the store's words, never a figure"
    );
    let unread_deposit = StandingLine {
        floor: None,
        unread_deposit: Some(UnreadDeposit {
            cause: format!(
                "blobs/blake3/{}: stat: Permission denied (os error 13)",
                "cd".repeat(32)
            ),
            age: Duration::from_millis(40),
            failed: 1,
        }),
        ..unread
    };
    assert!(unread_deposit.stands(), "a deposit's file the store cannot read stands alone");
    assert_eq!(
        unread_deposit.to_string(),
        format!(
            "a deposit's file is unread (blobs/blake3/{}: stat: Permission denied (os error 13)), 1 \
             reads failed over 40 ms",
            "cd".repeat(32)
        ),
        "the tick's read's cause in the store's words, the count with its fixed label, the age"
    );
    let workers =
        StandingLine { unread_deposit: None, workers_gone: Some((1, 24)), ..unread_deposit };
    assert!(workers.stands(), "a worker gone stands alone");
    assert_eq!(workers.to_string(), "1 of 24 worker threads are gone");
    let counted =
        StandingLine { workers_gone: None, panics: UnsaidPanics::at_figures(&[], 4), ..workers };
    assert!(counted.stands(), "panics counted past the bound stand alone");
    assert_eq!(counted.to_string(), "4 panics at sites past the hook's memory of 1024");
}

/// Checks that RUNBOOK §1 step 8 lists the standing line as it is written.
///
/// Every clause stands at sentinel figures, each figure put back as the
/// placeholder the runbook names it by: the render is the step's fence, its
/// lines joined by `; ` in their order — so a clause the line gains, loses
/// or moves fails here rather than leaving the runbook short of it. The
/// runbook is read at test runtime, as `tests/it/runbook_doc.rs` reads it.
#[test]
fn runbook_lists_the_standing_line_as_the_binary_writes_it() {
    use skep_core::commits::{FileInDoubt, StoppedFile};

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../RUNBOOK.md");
    let runbook = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let step = runbook
        .split("8. **Watch between the lines.**")
        .nth(1)
        .unwrap_or_else(|| panic!("RUNBOOK.md no longer carries §1 step 8"));
    let fence = step
        .split("```")
        .nth(1)
        .and_then(|block| block.split_once('\n'))
        .map(|(_, body)| body)
        .unwrap_or_else(|| panic!("§1 step 8 carries a fence:\n{step}"));
    let listed: Vec<&str> = fence.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let every = StandingLine {
        halted_at: Some(Seq(9001)),
        poisoned: Some(Seq(9001)),
        refused_producers: vec![skep_core::commits::ProducerRefusal {
            producer: "{producer}",
            act: "{act}",
            cause: "{cause}".to_string(),
            position: 9001,
            attempts: 9006,
        }],
        history_damaged: Some("at position 9001".to_string()),
        stopped_files: vec![StoppedFile { name: "{file}", since: 9001 }],
        files_in_doubt: vec![FileInDoubt {
            name: "{file}",
            safe_through: 9009,
            cause: "{cause}".to_string(),
        }],
        held_back: Some(Seq(9009)),
        pruner_gone: true,
        workers_gone: Some((9006, 9008)),
        feed_walk_gone: Some(FeedPending { region: Some((9002, 9003)), unsorted: None }),
        panics: UnsaidPanics::at_figures(
            &[("{location}", Some(route_of("POST", "/op")), 9006)],
            9006,
        ),
        index_failed: true,
        floor: Some(FloorBinding { free_space: Ok(9004), floor: 9005 }),
        unread_deposit: Some(UnreadDeposit {
            cause: "{cause}".to_string(),
            age: Duration::from_millis(9007),
            failed: 9006,
        }),
        claimed_permissive: true,
        kept_files: vec!["{names}".to_string()],
    };
    let written = [
        ("9001", "{position}"),
        ("9002", "{low}"),
        ("9003", "{head}"),
        ("9004", "{free}"),
        ("9005", "{floor}"),
        ("9006", "{n}"),
        ("9007", "{ms}"),
        ("9008", "{workers}"),
        ("9009", "{above}"),
        // The route a panic's thread was serving, one route standing in for
        // any the router names.
        ("POST /op", "{route}"),
        // The kept files' count, one name standing in for the list.
        ("logs: 1 ({names})", "logs: {n} ({names})"),
    ]
    .into_iter()
    .fold(every.to_string(), |line, (figure, named)| line.replace(figure, named));
    assert_eq!(listed.join("; "), written, "RUNBOOK §1 step 8's fence:\n{fence}");
}

/// m10's WORDS and ROW 41's THREE CONSEQUENCE LINES at fixed inputs: the
/// kernel's halt with its position, the kernel's own cause — or the class
/// of its three causes where it kept none — and the act; the pruner's
/// verbatim; the checkpoint thread's opening on row 41's words, verbatim,
/// then what the board lost beside them and the act — the feed's
/// compaction, the standing line, a restart — as row 22's line says them for
/// the thread refused at start; and a worker's, naming its panic by the site
/// its hook noted and the literal where one rode, then the workers left.
#[test]
fn the_halt_line_and_the_three_catches_lines_carry_their_ruled_words() {
    use skep_core::commits::KernelHaltLine;

    let cause = "the commit of position 1204 failed (seg-3.wal: barrier: Input/output error), \
                 and the truncation that repairs it failed too (seg-3.wal: truncate: Input/output \
                 error): its frames may stand on disk, so the next open decides whether it stands";
    assert_eq!(
        KernelHaltLine { at: Seq(1203), cause: Some(cause) }.to_string(),
        format!(
            "the kernel halted its write paths at position 1203: {cause}; every write is refused \
             poisoned until a restart; reads serve; check the volume and the device, then restart"
        ),
        "the kernel's own cause rides the line"
    );
    assert_eq!(
        KernelHaltLine { at: Seq(1203), cause: None }.to_string(),
        "the kernel halted its write paths at position 1203: every write is refused poisoned \
         until a restart; reads serve. The cause is one of three the kernel did not report — a \
         commit that could not be rolled back durably, an unwind past the durability barrier, or \
         the sequence order exhausted; check the volume and the device, then restart",
        "with no cause kept, the three classes"
    );
    let ended = CheckpointThreadEndedLine.to_string();
    assert!(
        ended.starts_with(
            "checkpoint thread ended: every checkpoint from here is the backstop's, unsaid; the \
             byte bound and the floor stay where they were"
        ),
        "row 41's ruled words open the line: {ended}"
    );
    assert_eq!(
        ended,
        "checkpoint thread ended: every checkpoint from here is the backstop's, unsaid; the \
         byte bound and the floor stay where they were; until a restart re-spawns it, no \
         standing line will come: each state is said at its transition alone"
    );
    assert_eq!(
        PrunerThreadEndedLine.to_string(),
        "pruner thread ended: no pass runs until a restart; the blob logs' compaction and the \
         lapsed tail's reclaim stop"
    );
    // A worker's death names the panic as its catch caught it, the hook's
    // part played here: this suite's process runs std's own hook.
    let at = std::panic::Location::caller();
    let literal = skep_util::caught::catch(|| {
        skep_util::caught::note_site(Some(at));
        panic!("the test seam's worker fault, outside the handler's catch");
    })
    .expect_err("the body panics");
    assert_eq!(
        WorkerThreadEndedLine { caught: &literal, left: 23, workers: 24 }.to_string(),
        format!(
            "a worker thread ended on a panic at {at}: the test seam's worker fault, outside the \
             handler's catch; 23 of 24 workers serve, and none is replaced before a restart"
        )
    );
    let n = std::hint::black_box(7);
    let formatted = skep_util::caught::catch(|| {
        skep_util::caught::note_site(Some(at));
        panic!("formatted at {n}");
    })
    .expect_err("the body panics");
    assert_eq!(
        WorkerThreadEndedLine { caught: &formatted, left: 0, workers: 24 }.to_string(),
        format!(
            "a worker thread ended on a panic at {at}; 0 of 24 workers serve, and none is \
             replaced before a restart"
        ),
        "a formatted payload rides no death line"
    );
}

/// THE JOURNAL DAMAGE's LINE (RUNBOOK §2) at fixed inputs: the kernel's own
/// words for the damage — corruption at rest naming its position, an I/O
/// failure naming its file, its act and the OS's cause — then what serves
/// on, why the next start may refuse, and the act; and, for damage at rest
/// alone, the wait for a checkpoint above it, which an open from that
/// checkpoint passes over, where no copy holds the file whole.
#[test]
fn the_history_damage_line_names_the_kernels_account_what_serves_and_the_act() {
    let before = "; reads at the head and every write serve on, since neither reads the journal \
                  back, but the next start's open reads the journal above its start point and may \
                  refuse on the same file: copy the data directory, run skepd inventory over the \
                  copy (its open reads the journal as a start does), and restore what it refuses \
                  from a copy before the board restarts";
    let passed_over = "; where no copy holds that file whole, keep the board serving and do not \
                       restart it until the next checkpoint lands: an open then starts above the \
                       damage and passes it over";
    let device = "; check the volume and its device";
    let corrupt = HistoryError::Corruption { at: Seq(9), cause: None };
    assert_eq!(
        HistoryDamageLine(&corrupt).to_string(),
        format!(
            "history: journal corrupt at rest; position 9 names the damage{before}{passed_over}\
             {device}"
        )
    );
    let unreadable =
        HistoryError::Io(std::io::Error::other("seg-3.wal: read: Input/output error"));
    assert_eq!(
        HistoryDamageLine(&unreadable).to_string(),
        format!(
            "history: history read I/O failure: seg-3.wal: read: Input/output error{before}\
             {device}"
        ),
        "an I/O failure in the active segment stops every open: no wait is named"
    );
}

/// A HISTORY READ THAT MEETS THE JOURNAL's DAMAGE SAYS SO ONCE (RUNBOOK §2):
/// the reader is answered as before — `500 history_corrupt` — and the
/// operator stream says ONE `failure: history: …` line for the uptime, never
/// one per read; a refusal that is no damage — the saturation, a segment a
/// reclamation removed, a position beyond the head — says nothing; and the
/// standing line re-says the damage at its tick by the site the first line
/// named — the position, never a later read's file — alone on a board with
/// nothing else standing.
#[test]
fn a_history_read_that_meets_the_journals_damage_says_so_once_and_is_re_said_while_it_stands() {
    use crate::history::Unavailable;

    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::open(dir.path()).expect("genesis open");
    daemon.set_media_free_space(Some(u64::MAX));
    let said = |prefix: &str| -> Vec<String> {
        daemon.lines_said().into_iter().filter(|l| l.starts_with(prefix)).collect()
    };
    for no_damage in [
        Unavailable::Busy,
        Unavailable::Journal(HistoryError::Io(std::io::Error::from(ErrorKind::NotFound))),
        Unavailable::Journal(HistoryError::BeyondHead { head: Seq(3) }),
    ] {
        let _ = daemon.refuse_history(no_damage);
    }
    assert_eq!(said("failure: history: "), Vec::<String>::new(), "no damage, nothing said");
    daemon.say_the_standing_line();
    assert_eq!(said("standing: "), Vec::<String>::new(), "nothing stands before the damage");
    let corrupt = || HistoryError::Corruption { at: Seq(9), cause: None };
    for _ in 0..2 {
        let reply = daemon.refuse_history(Unavailable::Journal(corrupt()));
        let v: Value = serde_json::from_slice(reply.bytes()).expect("json");
        assert_eq!((reply.status, v["error"].as_str()), (500, Some("history_corrupt")), "{v}");
    }
    let unreadable =
        HistoryError::Io(std::io::Error::other("seg-3.wal: read: Input/output error"));
    let _ = daemon.refuse_history(Unavailable::Journal(unreadable));
    assert_eq!(
        said("failure: history: "),
        [format!("failure: {}", HistoryDamageLine(&corrupt()))],
        "the first damage said once for the uptime, never per read"
    );
    daemon.say_the_standing_line();
    assert_eq!(
        said("standing: "),
        ["standing: a history read found the journal unreadable at position 9"]
    );
}

/// Checks the volume's line (`operations.md` §1.1 m4) at fixed figures.
///
/// It carries the free space at start in bytes, and, where it stands below
/// the floor in force — the creation's own test, so at the floor exactly a
/// deposit is admitted — the floor beside it, what is refused and what
/// serves; and, where the host refused the read, the free space unread with
/// the store's account of the refusal, what is refused and what serves —
/// never a figure the host did not give.
#[test]
fn the_volume_line_names_the_free_space_and_where_the_floor_binds_what_it_refuses() {
    assert_eq!(
        VolumeLine { free_space: Ok(9_000_000_000), floor: 268_435_456 }.to_string(),
        "the volume's free space at start: 9000000000 bytes"
    );
    assert_eq!(
        VolumeLine { free_space: Ok(268_435_456), floor: 268_435_456 }.to_string(),
        "the volume's free space at start: 268435456 bytes",
        "at the floor exactly, deposits are admitted"
    );
    assert_eq!(
        VolumeLine { free_space: Ok(1_000), floor: 268_435_456 }.to_string(),
        "the volume's free space at start: 1000 bytes, below the floor in force 268435456: \
         every deposit is refused until room stands; every other write serves"
    );
    let refused = std::io::Error::other("blobs/: statvfs: Permission denied (os error 13)");
    assert_eq!(
        VolumeLine { free_space: Err(refused), floor: 268_435_456 }.to_string(),
        "the volume's free space at start: unread (blobs/: statvfs: Permission denied (os error \
         13)): every deposit is refused until the read answers; every other write serves",
        "a read the host refused: its cause, never a figure"
    );
}

/// THE LIVE STREAMS' THREAD PAIR's WORDS at fixed inputs: the OS's refusal
/// in its own text, what it costs, what serves and the act; and the landing.
/// The edges themselves are the edge suite's (`tests/it/edges.rs`), driven
/// through the daemon's seam.
#[test]
fn the_stream_thread_pair_says_the_oss_cause_what_serves_the_act_and_the_landing() {
    let refused = std::io::Error::new(ErrorKind::WouldBlock, "Resource temporarily unavailable");
    assert_eq!(
        StreamThreadLine::Refused(&refused).to_string(),
        "live stream: the OS refused its thread (Resource temporarily unavailable); the stream \
         was closed before its head, and so is every new one while the OS refuses threads; \
         reads, writes and /health serve; the act: room under the host's thread limit (a \
         container's pids limit, the user's process limit)"
    );
    assert_eq!(
        StreamThreadLine::Again.to_string(),
        "live stream: the OS gives the streams their threads again"
    );
}
