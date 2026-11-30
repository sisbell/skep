//! Checks the verifying resolver against a live board.
//!
//! `skep-resolve` is taken as a library by this suite, where boards are
//! spawned and registered. Its cells:
//!
//! - the reference cell: the resolver's verdict on every row equals the
//!   daemon's admission (rm-2, REG-1.86 (e));
//! - the suppress of a body the daemon never admitted, and of one a seam
//!   tampered;
//! - the courier vector (REG-3.13; R5 (b));
//! - the root move's resume and its refusals (REG-3.18, REG-3.19,
//!   REG-3.42);
//! - no negative cache (REG-3.10);
//! - the chain walk's recovery of an un-arranged atom (REG-3.25);
//! - the end-to-end walk from the hint (REG-3.7);
//! - the guest-reading resolve's binding home (REG-2.5, REG-2.6): the
//!   binding-typed records an org deposits in its own doc 1 bind nothing,
//!   for the guest as for the mirror;
//! - the mirror over `https` (REG-3.2, REG-3.12): an `https` root reached
//!   from genesis through the client's dialer, behind the suite's TLS front;
//! - the root hint printed (REG-3.2, REG-3.39): the fixture board's line
//!   read off the board as a guest by the read `skep hint` prints, equal to
//!   the line this suite composes from its own keys, a cold mirror opened
//!   from it;
//! - a cross-board address resolved (REG-1.63, REG-3.7, REG-3.10): the call
//!   `skep resolve` makes, its node field the prefix and its local form the
//!   prefix swapped for `1`, the registry read afresh at every call over one
//!   held copy;
//! - the recording of the resolver crate's own fixture;
//! - the measurements (the registry seam investigation §3.1, §3.3, §3.4),
//!   reported and never asserted.
//!
//! Every board here is the suite's own claimed board: its registrar is the
//! claimant, its console the claimant's signed session, its genesis set the
//! ceremony's two keys. So one realm id names every board the suite spawns,
//! and a board of another genesis is made by hand where a refusal needs one.
//!
//! Every one of them is also enforcing ([`spawn_enforcing`]): local trust
//! off and the claim ahead of the first write, so no bare session binds and
//! only signed sessions write (wire.md §Identity; REG-1.32's "no permissive
//! state"). An org's node account is `delegate`d from principal 0's signed
//! session (REG-4.110), and the console asserts the mode as it opens
//! ([`console`]), so a cell whose board is left permissive fails; the
//! resolver reads as a guest, as on any board. The board of another genesis
//! alone is not enforcing: it is claimed by hand from an unclaimed start,
//! and nothing is written on it past its claim.

use crate::common;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use serde_json::{json, Value};
use skep_address::Address;
use skep_identity::{canonical_record, Fingerprint};
use skep_registry::{encode, Body, BodyKind};
use skep_resolve::{
    guest_resolve, resolve, Board, BoardError, Cause, Http, MemberOutcome, Method, Mirror,
    MirrorError, NameResolver, Opened, Origin, RealmId, Refusal, Resolution, RootHint, Term,
    Transport, TransportError, Transports, Unreachable, Verdict,
};
use skep_signature::Seed as SigningKey;

/// The orgs' principals, above every other suite's ids; an org's key seed is
/// its own number.
const ORG_PRINCIPAL_BASE: u64 = 1_000;

fn addr(s: &str) -> Address {
    skep_resolve::parse_address(s).unwrap_or_else(|| panic!("{s} is an address"))
}

/// THE REALM every board this suite spawns belongs to, an unforked lineage's
/// and so its genesis fingerprint alone (REG-3.39, REG-3.40): the
/// fingerprint of the ceremony's genesis set, the paper anchor and the
/// notebook device key.
fn suite_realm() -> Fingerprint {
    RealmId::genesis_fingerprint(&[Fingerprint::of(&public_key_of(&anchor_key())), Fingerprint::of(&public_key_of(&device_key()))])
}

/// THE ROOT HINT for a board at `port` (REG-3.2): its loopback origin and
/// the suite's realm, no fork point.
fn hint_for(port: u16) -> RootHint {
    RootHint::new(vec![Origin::parse(&format!("http://127.0.0.1:{port}")).expect("canonical")], suite_realm(), None)
        .expect("one origin")
}

/// The registrar's console: the claimant's signed session (REG-4.108), on
/// the ENFORCING board every walk of this suite runs on — the mode asserted
/// here, ahead of the walk's first write ([`assert_enforcing`]), so a walk
/// whose board is left permissive fails at its console.
fn console(port: u16) -> String {
    assert_enforcing(port);
    open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key())
}

/// A deterministic key per org — bytes no other suite's seed carrier takes.
fn org_key(i: u64) -> SigningKey {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&i.to_le_bytes());
    seed[8] = 0x5a;
    SigningKey::from_bytes(&seed)
}

/// One registered org: its node account on the registrar's board, keyed and
/// bound, its doc 1 minted, its endpoint where one was deposited.
struct Org {
    principal: u64,
    prefix: String,
    account: String,
    doc1: String,
    key: SigningKey,
    node_signed: String,
    binding: String,
    endpoint: Option<String>,
    extra_keys: Vec<SigningKey>,
}

/// Mint the node account's doc 1 published (REG-1.51).
fn mint_doc_one(port: u16, signed: &str, account: &str) -> String {
    acked_addr(&op(port, Some(signed), &create_frame(account, Some(true))))
}

/// A record atom inserted DECLARED under `ty` at `home`'s next position from
/// `signed`, then its `make_link` to `to` — both asserted.
fn land_and_link(port: u16, signed: &str, home: &str, ty: &str, to: &[&str], atom: &str) -> String {
    let ordinal = next_content_ordinal(port, Some(signed), home);
    let v = op(
        port,
        Some(signed),
        &format!(
            r#"{{"op":"insert","doc":"{home}","at":{{"subspace":"1","ordinal":"{ordinal}"}},"values":[{{"atom":{atom}}}],"deposit":"{ty}"}}"#
        ),
    );
    let atom_addr = acked_addr(&v);
    acked_addr(&op(port, Some(signed), &typed_link_frame(home, &[atom_addr.as_str()], to, ty)))
}

/// A KEY ACT of the org's own: one more device key enrolled into its doc 1
/// from its own signed session (AUTH-2.69's holder arm).
fn enroll_extra_key(port: u16, org: &Org, extra: &SigningKey) {
    let atom = signed_atom(port, &org.node_signed, &org.doc1, T_ENROLL, &[&org.account], &enroll_atom(&[extra]));
    land_and_link(port, &org.node_signed, &org.doc1, T_ENROLL, &[&org.account], &atom);
}

/// REGISTER one org as the registrar's console does (REG-1.1; the walk
/// `registry.rs` drives): the node account delegated from principal 0's
/// signed session (REG-4.110), keyed by a hire into the registrar's doc 1,
/// bound at `prefix`, its doc 1 minted, its endpoint deposited where
/// `origins` names one, then `key_acts` further keys enrolled — every write
/// from a signed session.
fn register_org(port: u16, console: &str, i: u64, prefix: &str, origins: Option<&[&str]>, key_acts: usize) -> Org {
    let principal = ORG_PRINCIPAL_BASE + i;
    let key = org_key(principal);
    let account = signed_bootstrap_delegate(port, principal);
    let node_signed = hire(port, console, CLAIMANT_DOC1, &account, principal, &key);
    let binding = deposit_binding(port, console, prefix, Some(&account), None);
    let doc1 = mint_doc_one(port, &node_signed, &account);
    let endpoint = origins.map(|o| deposit_endpoint(port, &node_signed, &doc1, o, None));
    let mut org = Org { principal, prefix: prefix.to_string(), account, doc1, key, node_signed, binding, endpoint, extra_keys: Vec::new() };
    for j in 0..key_acts {
        let extra = org_key(principal * 100 + j as u64 + 1);
        enroll_extra_key(port, &org, &extra);
        org.extra_keys.push(extra);
    }
    org
}

/// The table this resolver's own resolution of a name answers from — fixed,
/// so no test dials the network (REG-3.35: the term is met by an address and
/// never by a name; whose address is the resolver's own business).
struct Names(BTreeMap<&'static str, Vec<IpAddr>>);

impl NameResolver for Names {
    fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok(self.0.get(host).cloned().unwrap_or_default())
    }
}

fn names() -> Names {
    let public: IpAddr = "93.184.216.34".parse().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let mut t = BTreeMap::new();
    for host in [
        "acme.example", "acme.example.net", "stale.example", "four.example", "five.example", "six.example",
        "seven.example", "eleven.example", "thirteen.example", "fourteen.example", "moved.example",
        "org.example",
    ] {
        t.insert(host, vec![public]);
    }
    t.insert("loop.example", vec![loopback]);
    t.insert("dead.example", Vec::new());
    Names(t)
}

/// A cold mirror of the board at `port` under `dir`, through the shipped
/// dial.
fn cold_mirror(port: u16, dir: &Path) -> Mirror {
    Mirror::open(&hint_for(port), dir, &skep_resolve::dial_http).unwrap_or_else(|e| panic!("a cold mirror: {e}"))
}

fn resolve_prefix(mirror: &mut Mirror, prefix: &str) -> Resolution {
    resolve(mirror, &addr(prefix), &names(), &Transports::default()).unwrap_or_else(|e| panic!("resolve {prefix}: {e}"))
}

/// The dial member a BOUND face would take, as `(index, origin)`.
fn dial_of(r: &Resolution) -> Option<(usize, String)> {
    match r {
        Resolution::Bound { dial, .. } => Some((dial.member_index, dial.origin.as_str().to_string())),
        _ => None,
    }
}

// ── the seam: a transport that records, and may tamper ─────────────────────

/// How a recorded delivery is tampered on its way to the mirror (a seam in
/// THIS SUITE's transport and never in the daemon, which admits no such
/// record): a binding's `sig` zeroed at its width, or its body spaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tamper {
    ZeroSig,
    Space,
}

/// The HTTP transport with every exchange logged and the named bindings'
/// deliveries tampered.
struct Recording {
    inner: Http,
    log: Option<Rc<RefCell<Vec<Value>>>>,
    tamper: Rc<Vec<(String, Tamper)>>,
}

impl Transport for Recording {
    fn exchange(&self, method: Method, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        let (status, mut response) = self.inner.exchange(method, path, body)?;
        if path == "/op" && status == 200 && !self.tamper.is_empty() {
            response = tamper_delivery(&response, &self.tamper);
        }
        if let Some(log) = &self.log {
            log.borrow_mut().push(json!({
                "method": method.as_str(),
                "path": path,
                "request": String::from_utf8_lossy(body),
                "status": status,
                "response": String::from_utf8_lossy(&response),
            }));
        }
        Ok((status, response))
    }
}

/// A delivery's binding atom at a tampered prefix, rewritten.
fn tamper_delivery(response: &[u8], tamper: &[(String, Tamper)]) -> Vec<u8> {
    let Ok(mut v) = serde_json::from_slice::<Value>(response) else { return response.to_vec() };
    if v["resp"].as_str() != Some("delivery") {
        return response.to_vec();
    }
    let Some(items) = v["items"].as_array_mut() else { return response.to_vec() };
    for item in items {
        let Some(text) = item["atom"].as_str().map(str::to_string) else { continue };
        let Ok(record) = skep_registry::parse(BodyKind::Binding, text.as_bytes()) else { continue };
        let Body::Binding(b) = &record.body else { continue };
        for (prefix, mode) in tamper {
            if b.prefix.to_string() == *prefix {
                let rewritten = match mode {
                    Tamper::ZeroSig => encode(&record.body, Some(&"0".repeat(record.sig.as_deref().map_or(0, str::len)))),
                    Tamper::Space => text.replacen(':', ": ", 1),
                };
                item["atom"] = Value::String(rewritten);
            }
        }
    }
    v.to_string().into_bytes()
}

/// A dial through [`Recording`]: logged where `log` is given, tampered where
/// `tamper` names a prefix.
fn recording_dial(
    log: Option<Rc<RefCell<Vec<Value>>>>,
    tamper: Vec<(String, Tamper)>,
) -> impl Fn(&Origin) -> Result<Box<dyn Transport>, TransportError> {
    let tamper = Rc::new(tamper);
    move |o: &Origin| -> Result<Box<dyn Transport>, TransportError> {
        Ok(Box::new(Recording { inner: Http::for_origin(o)?, log: log.clone(), tamper: tamper.clone() }))
    }
}

/// Copy a data directory whole — a root move's new address serves the same
/// journal (REG-3.18).
fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let to = dst.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), &to).expect("copy");
        }
    }
}

// ── the fixture board, and its recording ───────────────────────────────────

/// The onion address the self-authenticating cells use.
const ONION: &str = "http://vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion";

/// THE FIXTURE BOARD: fourteen orgs, each the producer of one face or one
/// arm of the replay matrix; the prefix each takes is its own number under
/// `1`.
fn fixture_board(port: u16) -> BTreeMap<String, Org> {
    let console = console(port);
    let mut orgs = BTreeMap::new();
    let mut keep = |o: Org| {
        orgs.insert(o.prefix.clone(), o);
    };
    // 1.2 — BOUND, with the endpoint's currency: e2 replaces e1 and is
    // current, e3 names e1 again and is inert (REG-1.10).
    let o2 = register_org(port, &console, 2, "1.2", Some(&["https://acme.example"]), 0);
    let e1 = o2.endpoint.clone().expect("deposited");
    let _e2 = deposit_endpoint(port, &o2.node_signed, &o2.doc1, &["https://acme.example.net"], Some(&e1));
    let _e3 = deposit_endpoint(port, &o2.node_signed, &o2.doc1, &["https://stale.example"], Some(&e1));
    keep(o2);
    // 1.3 — BOUND-BUT-UNREACHABLE: no endpoint deposit yet.
    keep(register_org(port, &console, 3, "1.3", None, 0));
    // 1.4 — tampered on record: its binding's `sig` zeroed, so the resolver
    // suppresses it (UNSIGNED) and answers UNREGISTERED.
    keep(register_org(port, &console, 4, "1.4", Some(&["https://four.example"]), 0));
    // 1.5 — RETIRED-WITH-HISTORY: a targetless binding replaces the allocation.
    let o5 = register_org(port, &console, 5, "1.5", Some(&["https://five.example"]), 0);
    deposit_binding(port, &console, "1.5", None, Some(&o5.binding));
    keep(o5);
    // 1.6 — THE REPLAY MATRIX: a double allocation (inert), a same-account
    // binding naming the stale state (inert), the restoration naming the
    // current state (honored).
    let o6 = register_org(port, &console, 6, "1.6", Some(&["https://six.example"]), 0);
    let b6 = signed_bootstrap_delegate(port, ORG_PRINCIPAL_BASE + 600);
    let inert = deposit_binding(port, &console, "1.6", Some(&b6), None);
    deposit_binding(port, &console, "1.6", Some(&o6.account), Some(&inert));
    deposit_binding(port, &console, "1.6", Some(&o6.account), Some(&o6.binding));
    keep(o6);
    // 1.7 — the org's own nullify (REG-1.11): e2 (plaintext) replaces e1,
    // then e2 is nullified and e1 stands current again.
    let o7 = register_org(port, &console, 7, "1.7", Some(&["https://seven.example"]), 0);
    let e7 = o7.endpoint.clone().expect("deposited");
    let e7_2 = deposit_endpoint(port, &o7.node_signed, &o7.doc1, &["http://plain.example"], Some(&e7));
    expect_resp(&op(port, Some(&o7.node_signed), &nullify_frame(&o7.doc1, &e7_2)), "ack_addr");
    keep(o7);
    // 1.8 — unreachable-by-policy on the SCHEME term (REG-3.34).
    keep(register_org(port, &console, 8, "1.8", Some(&["http://plain.example"]), 0));
    // 1.9 — unreachable-by-policy on the HOST term at a literal (REG-3.35).
    keep(register_org(port, &console, 9, "1.9", Some(&["https://127.0.0.1"]), 0));
    // 1.10 — THE DIAL NOT MADE: an onion member on a client with no onion
    // transport (RES-28).
    keep(register_org(port, &console, 10, "1.10", Some(&[ONION]), 0));
    // 1.11 — the one precedence: the onion is not dialed, the https member
    // after it is.
    keep(register_org(port, &console, 11, "1.11", Some(&[ONION, "https://eleven.example"]), 0));
    // 1.12 — the HOST term at a NAME this resolver resolves to a loopback.
    keep(register_org(port, &console, 12, "1.12", Some(&["https://loop.example"]), 0));
    // 1.13 — BOUND, an ordinary org.
    keep(register_org(port, &console, 13, "1.13", Some(&["https://thirteen.example"]), 0));
    // 1.14 — tampered on record: its binding's body spaced, no record under
    // the canonical rule (malformed), UNREGISTERED at the resolver.
    keep(register_org(port, &console, 14, "1.14", Some(&["https://fourteen.example"]), 0));
    // 1.15 — a dead origin: a name this resolver resolves to nothing.
    keep(register_org(port, &console, 15, "1.15", Some(&["https://dead.example"]), 0));
    // THE REGISTRAR'S ROTATION, last: a third key enrolled into the
    // claimant's doc 1 from the console, then the console's own device key
    // retired from the new key's session — so every binding above was signed
    // by a key the live table no longer holds, and verifies AS OF its
    // position alone (REG-1.86 (e); "never the live table").
    let k3 = rotated_registrar_key();
    let atom = signed_atom(port, &console, CLAIMANT_DOC1, T_ENROLL, &[CLAIMANT_ACCOUNT], &enroll_atom(&[&k3]));
    land_and_link(port, &console, CLAIMANT_DOC1, T_ENROLL, &[CLAIMANT_ACCOUNT], &atom);
    let k3_signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &k3);
    let retire = canonical_record(&[Fingerprint::of(&public_key_of(&device_key()))], None);
    let atom = signed_atom(port, &k3_signed, CLAIMANT_DOC1, T_RETIRE, &[CLAIMANT_ACCOUNT], &json_atom(&retire));
    land_and_link(port, &k3_signed, CLAIMANT_DOC1, T_RETIRE, &[CLAIMANT_ACCOUNT], &atom);
    orgs
}

/// The registrar's third key, enrolled at the fixture board's end.
fn rotated_registrar_key() -> SigningKey {
    distinct_key(63)
}

/// The prefixes the fixture's readers resolve, in the order the recording
/// resolves them.
const FIXTURE_PREFIXES: [&str; 16] = [
    "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "1.10", "1.11", "1.12", "1.13", "1.14", "1.15",
    "1.99", "1.2.3",
];

/// THE FACES the fixture board renders, asserted live and then recorded as
/// the resolver crate's fixture where `SKEP_RESOLVE_FIXTURE_WRITE` is set —
/// the one command that regenerates `crates/skep-resolve/tests/fixtures/
/// feed.json`. Two bindings are tampered on their way to the mirror by this
/// suite's own transport seam (never by the daemon, which admits no such
/// record): 1.4's `sig` zeroed, 1.14's body spaced.
#[test]
fn the_fixture_board_resolves_live_and_is_recorded_on_demand() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    let port = sd.port();
    let orgs = fixture_board(port);
    let log = Rc::new(RefCell::new(Vec::new()));
    let tamper = vec![("1.4".to_string(), Tamper::ZeroSig), ("1.14".to_string(), Tamper::Space)];
    let dial = recording_dial(Some(log.clone()), tamper);
    let mdir = tempfile::tempdir().expect("tempdir");
    let hint = hint_for(port);
    let mut mirror = Mirror::open(&hint, mdir.path(), &dial).unwrap_or_else(|e| panic!("the mirror: {e}"));
    assert_eq!(mirror.sync().expect("an empty delta"), 0);
    let suppressed = mirror.index().suppressed().to_vec();
    assert_eq!(suppressed.len(), 2, "{suppressed:?}");
    assert!(suppressed.iter().any(|s| s.link == addr(&orgs["1.4"].binding) && s.cause == Cause::Verdict(Verdict::Unsigned)));
    assert!(suppressed.iter().any(|s| s.link == addr(&orgs["1.14"].binding) && matches!(s.cause, Cause::Malformed(skep_registry::ParseRefusal::NotCanonical))));
    let faces: Vec<(&str, Resolution)> =
        FIXTURE_PREFIXES.iter().map(|p| (*p, resolve_prefix(&mut mirror, p))).collect();
    for (prefix, face) in &faces {
        match (*prefix, face) {
            ("1.2", Resolution::Bound { dial, endpoint, .. }) => {
                assert_eq!(dial.origin.as_str(), "https://acme.example.net");
                assert_eq!(endpoint.record.origins, ["https://acme.example.net"]);
            }
            ("1.3", Resolution::BoundButUnreachable { cause: Unreachable::NoEndpointYet, .. }) => {}
            ("1.4" | "1.14" | "1.99", Resolution::Unregistered { .. }) => {}
            ("1.5", Resolution::RetiredWithHistory { standing, successor: None }) => {
                assert_eq!(standing.history.len(), 2);
                assert_eq!(standing.current.record.account, None);
            }
            ("1.6", Resolution::Bound { standing, .. }) => {
                let honored: Vec<bool> = standing.history.iter().map(|b| b.record.honored).collect();
                assert_eq!(honored, [true, false, false, true]);
                assert_eq!(standing.current.record.account.as_ref().map(ToString::to_string), Some(orgs["1.6"].account.clone()));
            }
            ("1.7", Resolution::Bound { dial, .. }) => assert_eq!(dial.origin.as_str(), "https://seven.example"),
            ("1.8", Resolution::UnreachableByPolicy { term: Term::Scheme, member, .. }) => assert_eq!(member, "http://plain.example"),
            ("1.9", Resolution::UnreachableByPolicy { term: Term::Host { yielded }, .. }) => {
                assert_eq!(yielded, &["127.0.0.1".parse::<IpAddr>().unwrap()]);
            }
            ("1.10", Resolution::DialNotMade { member, .. }) => assert_eq!(member, ONION),
            ("1.11", Resolution::Bound { dial, members, .. }) => {
                assert_eq!(dial.member_index, 1);
                assert!(matches!(members[0], MemberOutcome::NotDialed { .. }));
            }
            ("1.12", Resolution::UnreachableByPolicy { term: Term::Host { yielded }, .. }) => {
                assert_eq!(yielded, &["127.0.0.1".parse::<IpAddr>().unwrap()], "this resolver's own yield at a name");
            }
            ("1.13", Resolution::Bound { dial, .. }) => assert_eq!(dial.origin.as_str(), "https://thirteen.example"),
            ("1.15", Resolution::BoundButUnreachable { cause: Unreachable::DeadOrigin { member }, .. }) => assert_eq!(member, "https://dead.example"),
            ("1.2.3", Resolution::HopNotMade { parent, .. }) => assert!(matches!(**parent, Resolution::Bound { .. })),
            (prefix, face) => panic!("{prefix}: {} unexpected: {face:?}", face.face()),
        }
    }
    // THE SET AS OF THE POSITION: every binding was signed by the device key
    // the registrar has since retired; the claimant's current set — off the
    // mirror's own filtered table, never the board's `key_set` — holds the
    // anchor and the rotated key alone.
    let device = Fingerprint::of(&public_key_of(&device_key()));
    for (prefix, face) in &faces {
        if let Some(standing) = face.standing() {
            assert_eq!(standing.current.verdict, Verdict::Signed(device), "{prefix}");
        }
    }
    let claimant = mirror.claim().map(|(_, c)| c.clone()).expect("the claim");
    let current: Vec<Fingerprint> = mirror
        .current_keys(&claimant)
        .expect("read")
        .expect("the table at the head")
        .into_iter()
        .map(|e| Fingerprint::of(&e.key))
        .collect();
    assert!(!current.contains(&device), "the device key is retired: {current:?}");
    assert!(current.contains(&Fingerprint::of(&public_key_of(&rotated_registrar_key()))));
    // THE RESUME, so the recording holds the check's reads too (REG-3.18):
    // the copy re-opened against the same source.
    let rows = mirror.stats().rows;
    drop(mirror);
    let resumed = Mirror::open(&hint, mdir.path(), &dial).expect("resumed");
    assert_eq!(*resumed.opened(), Opened::Resumed { checked_rows: rows });
    if std::env::var_os("SKEP_RESOLVE_FIXTURE_WRITE").is_some() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../skep-resolve/tests/fixtures/feed.json");
        let fixture = json!({
            "note": "THE RECORDED FEED the resolver crate's suite replays: every wire exchange a cold mirror made against this daemon suite's fixture board (fourteen orgs under the registrar, one face or one arm of the replay matrix each, then the registrar's key rotation: a third key enrolled and the device key that signed every binding retired), then one empty sync and one resolve per prefix below. Two deliveries are tampered on record by the suite's transport seam, never by the daemon: 1.4's binding carries a zeroed sig (UNSIGNED, suppressed) and 1.14's a spaced body (malformed, suppressed). Regenerate with SKEP_RESOLVE_FIXTURE_WRITE=1 (the resolver crate's README names the command).",
            "hint": hint.to_string(),
            "tampered": { "unsigned": "1.4", "malformed": "1.14" },
            "prefixes": FIXTURE_PREFIXES,
            "exchanges": *log.borrow(),
        });
        fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
        fs::write(&path, serde_json::to_string_pretty(&fixture).expect("json")).expect("write the fixture");
    }
    sd.shutdown();
}

// ── the reference cell and the suppress ────────────────────────────────────

/// Every record-deposit link the feed carries, by its kind, read by the
/// suite's own `read_link`: `(kind, link)`.
fn registry_links(port: u16) -> Vec<(BodyKind, String)> {
    let (st, body) = http(port, "GET", "/changes?since=0", None, b"");
    assert_eq!(st, 200);
    let mut out = Vec::new();
    for row in json(&body)["changes"].as_array().expect("changes") {
        if row["op"].as_str() != Some("make_link") || row.get("attest").is_some() {
            continue;
        }
        let Some(address) = row["link"].as_str() else { continue };
        let stored = read_link(port, None, address);
        let ty: Vec<&str> = stored["slots"][2].as_array().map(|s| s.iter().filter_map(|x| x["start"].as_str()).collect()).unwrap_or_default();
        match ty.as_slice() {
            [t] if *t == T_BINDING => out.push((BodyKind::Binding, address.to_string())),
            [t] if *t == T_ENDPOINT => out.push((BodyKind::Endpoint, address.to_string())),
            _ => {}
        }
    }
    out
}

/// THE REFERENCE CELL (rm-2; REG-1.86 (e); the seam investigation's Q7):
/// the resolver's verdict on every row of a generated board equals the
/// daemon's admission — every binding and endpoint link the daemon committed
/// is in the index SIGNED, nothing is suppressed, and a record the daemon
/// REFUSED (a binding signed by a key outside the claimant's set, its atom an
/// orphan no link names) reaches no index: the two refusals never meet a row.
#[test]
fn the_resolvers_verdict_equals_the_daemons_admission_on_every_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    let port = sd.port();
    let console = console(port);
    let orgs: Vec<Org> =
        (2..5).map(|i| register_org(port, &console, i, &format!("1.{i}"), Some(&["https://org.example"]), 1)).collect();
    // A binding the daemon refuses at its link: signed by a foreign key.
    let foreign = hybrid_signer(&distinct_key(77));
    let body = binding_body("1.9", None);
    let text = signed_registry_text(port, &foreign, CLAIMANT_DOC1, T_BINDING, &[&orgs[0].account], &body).expect("composes");
    let ordinal = next_content_ordinal(port, Some(&console), CLAIMANT_DOC1);
    let v = op(
        port,
        Some(&console),
        &format!(
            r#"{{"op":"insert","doc":"{CLAIMANT_DOC1}","at":{{"subspace":"1","ordinal":"{ordinal}"}},"values":[{{"atom":{}}}],"deposit":"{T_BINDING}"}}"#,
            json_atom(&text)
        ),
    );
    let orphan = acked_addr(&v);
    let v = op(port, Some(&console), &typed_link_frame(CLAIMANT_DOC1, &[&orphan], &[&orgs[0].account], T_BINDING));
    assert_eq!(v["code"].as_str(), Some("registry_refused"), "{v}");

    let mdir = tempfile::tempdir().expect("tempdir");
    let mirror = cold_mirror(port, mdir.path());
    let index = mirror.index();
    let committed = registry_links(port);
    assert_eq!(committed.len(), 6, "three bindings and three endpoints: {committed:?}");
    for (kind, link) in &committed {
        let link = addr(link);
        let verdict = match kind {
            BodyKind::Binding => index.bindings().find(|b| b.link == link).map(|b| b.verdict.clone()),
            BodyKind::Endpoint => index.all_endpoints().find(|e| e.link == link).map(|e| e.verdict.clone()),
        };
        assert!(matches!(verdict, Some(Verdict::Signed(_))), "{kind:?} {link}: {verdict:?}");
    }
    let counts = index.counts();
    assert_eq!((counts.bindings, counts.endpoints), (3, 3));
    assert!(index.suppressed().is_empty(), "{:?}", index.suppressed());
    assert!(index.bindings().all(|b| b.verdict == Verdict::Signed(Fingerprint::of(&public_key_of(&device_key())))), "every binding the console's key signed");
    for org in &orgs {
        assert!(index.all_endpoints().any(|e| e.home == addr(&org.doc1) && e.verdict == Verdict::Signed(Fingerprint::of(&public_key_of(&org.key)))));
    }
    assert!(!index.bindings().any(|b| b.record.prefix == addr("1.9")), "the refused binding's orphan reaches no index");
    // THE TABLE EQUALS THE FOLD on a conforming board (the signed-ops design
    // record §4.5's induction): the signature-filtered table the mirror
    // folded for itself from the credential records — the claimant's
    // genesis, each org's hire and each org's own key act — holds, at the
    // head, exactly the set the board's fold serves under `key_set`, for the
    // claimant and every org; and the board was never asked for a key set.
    let mut mirror = mirror;
    let live_set = |account: &str| -> Vec<String> {
        let live = op(port, None, &format!(r#"{{"op":"key_set","account":"{account}"}}"#));
        let mut fps: Vec<String> = live["enrolled"].as_array().unwrap().iter().map(|e| e["fingerprint"].as_str().unwrap().to_string()).collect();
        fps.sort();
        fps
    };
    for account in std::iter::once(CLAIMANT_ACCOUNT.to_string()).chain(orgs.iter().map(|o| o.account.clone())) {
        let keys = mirror.current_keys(&addr(&account)).expect("no wire read").expect("the table at the head");
        let mut table: Vec<String> = keys.iter().map(|e| Fingerprint::of(&e.key).to_hex()).collect();
        table.sort();
        assert_eq!(table, live_set(&account), "{account}: the filtered table equals the fold's set");
    }
    let s = mirror.stats();
    assert_eq!(s.reads.key_set, 0, "the board's key set was never asked");
    assert_eq!(s.credential_records, 1 + 2 * orgs.len() as u64, "the claimant's genesis, each org's hire and each org's one key act");
    sd.shutdown();
}

/// THE SUPPRESS (rm-2; the investigation §2.5): a body the daemon never
/// admitted cannot reach a committed row on a conforming board, so the one
/// a verifying resolver meets arrives through a SEAM — this suite's own
/// transport, which zeroes one binding's `sig` on its way to the mirror —
/// and is SUPPRESSED from the index, counted UNSIGNED, and the prefix
/// answers UNREGISTERED; the untouched binding beside it resolves.
#[test]
fn a_tampered_body_is_suppressed_by_the_verifying_resolver() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    let port = sd.port();
    let console = console(port);
    let o2 = register_org(port, &console, 2, "1.2", Some(&["https://org.example"]), 0);
    let o3 = register_org(port, &console, 3, "1.3", Some(&["https://org.example"]), 0);
    let dial = recording_dial(None, vec![("1.3".to_string(), Tamper::ZeroSig)]);
    let mdir = tempfile::tempdir().expect("tempdir");
    let mut mirror = Mirror::open(&hint_for(port), mdir.path(), &dial).expect("the mirror");
    assert!(matches!(resolve_prefix(&mut mirror, "1.2"), Resolution::Bound { .. }));
    assert!(matches!(resolve_prefix(&mut mirror, "1.3"), Resolution::Unregistered { .. }));
    assert_eq!(mirror.index().suppressed().len(), 1);
    assert_eq!(mirror.index().suppressed()[0].link, addr(&o3.binding));
    assert_eq!(mirror.index().suppressed()[0].cause, Cause::Verdict(Verdict::Unsigned));
    assert!(mirror.index().bindings().any(|b| b.link == addr(&o2.binding)));
    sd.shutdown();
}

// ── provenance: the courier vector, the root move, no negative cache ───────

/// THE COURIER VECTOR (REG-3.13; R5 (b)): an image of the feed copy with a
/// row omitted, two rows swapped, or a row replayed — every row in it a
/// genuine one — is REFUSED by provenance at the first position that
/// differs from the root's own feed; the untouched copy resumes.
#[test]
fn a_couriers_image_that_omits_reorders_or_replays_rows_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    let port = sd.port();
    let console = console(port);
    register_org(port, &console, 2, "1.2", Some(&["https://org.example"]), 0);
    register_org(port, &console, 3, "1.3", Some(&["https://org.example"]), 0);
    let own = tempfile::tempdir().expect("tempdir");
    let mirror = cold_mirror(port, own.path());
    let rows = mirror.stats().rows;
    drop(mirror);
    let feed = fs::read_to_string(own.path().join(skep_resolve::FEED_COPY)).expect("the feed copy");
    let lines: Vec<&str> = feed.lines().collect();
    let row_lines: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| l.starts_with("{\"row\":")).map(|(i, _)| i).collect();
    assert_eq!(row_lines.len() as u64, rows);
    let mid = row_lines[row_lines.len() / 2];
    let image = |mutate: &dyn Fn(&mut Vec<String>)| -> PathBuf {
        let courier = tempfile::Builder::new().prefix("courier").tempdir_in(dir.path()).expect("tempdir").keep();
        let mut owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
        mutate(&mut owned);
        fs::write(courier.join(skep_resolve::FEED_COPY), owned.join("\n") + "\n").expect("write");
        fs::copy(own.path().join(skep_resolve::FETCH_CACHE), courier.join(skep_resolve::FETCH_CACHE)).expect("copy");
        courier
    };
    let at_of = |line: &str| -> u64 { serde_json::from_str::<Value>(line).unwrap()["row"]["at"].as_u64().unwrap() };
    let expected_at = at_of(lines[mid]);
    let omitted = image(&|l| {
        l.remove(mid);
    });
    let swapped = image(&|l| l.swap(mid, mid + 1));
    let replayed = image(&|l| l.insert(mid + 1, l[mid].clone()));
    let next_at = at_of(lines[mid + 1]);
    // The refusal names the HELD row at the first index where the copy and
    // the source part: the row after the omitted one, the later of the two
    // swapped, and the replayed row itself.
    for (what, courier, at) in [("omitted", omitted, next_at), ("swapped", swapped, next_at), ("replayed", replayed, expected_at)] {
        let refused = Mirror::open(&hint_for(port), &courier, &skep_resolve::dial_http).err();
        assert_eq!(refused, Some(MirrorError::Refused(Refusal::Diverged { at })), "{what}");
    }
    let untouched = image(&|_| {});
    let resumed = Mirror::open(&hint_for(port), &untouched, &skep_resolve::dial_http).expect("the untouched copy");
    assert_eq!(*resumed.opened(), Opened::Resumed { checked_rows: rows });
    sd.shutdown();
}

/// THE ROOT MOVE (REG-3.18, REG-3.19; R5 (b)): the same lineage served at a
/// second origin RESUMES by the byte-identical check — every held row and
/// head pair answered the same, the delta synced; a source whose head is
/// BELOW the mirror's position (a root brought up from a backup) is
/// refused as SOURCE BEHIND; a source whose frontier DIVERGES below the
/// mirror's head is refused as DIVERGED; a root of another GENESIS is
/// refused at the base as a REALM MISMATCH (REG-3.42), the hint's genesis
/// fingerprint and the one found both named.
#[test]
fn a_root_move_under_the_same_lineage_resumes_and_its_refusals_are_named() {
    let dir_a = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir_a.path());
    let port = sd.port();
    let console = console(port);
    register_org(port, &console, 2, "1.2", Some(&["https://org.example"]), 0);
    sd.shutdown();
    let early = tempfile::tempdir().expect("tempdir");
    copy_dir(dir_a.path(), early.path());
    // The lineage goes on at A: a second org.
    let sd = spawn_enforcing(dir_a.path());
    let port = sd.port();
    let console_again = self::console(port);
    register_org(port, &console_again, 3, "1.3", Some(&["https://org.example"]), 0);
    let mdir = tempfile::tempdir().expect("tempdir");
    let mut mirror = cold_mirror(port, mdir.path());
    assert!(matches!(resolve_prefix(&mut mirror, "1.3"), Resolution::Bound { .. }));
    let held = mirror.head();
    let rows = mirror.stats().rows;
    drop(mirror);
    sd.shutdown();

    // THE MOVE: the same journal at a new address.
    let dir_b = tempfile::tempdir().expect("tempdir");
    copy_dir(dir_a.path(), dir_b.path());
    let sd_b = spawn_enforcing(dir_b.path());
    let mut moved = Mirror::open(&hint_for(sd_b.port()), mdir.path(), &skep_resolve::dial_http).expect("resumed");
    assert_eq!(*moved.opened(), Opened::Resumed { checked_rows: rows });
    assert_eq!(moved.head(), held);
    assert!(matches!(resolve_prefix(&mut moved, "1.3"), Resolution::Bound { .. }));
    // The delta after the move is synced.
    let console_b = self::console(sd_b.port());
    register_org(sd_b.port(), &console_b, 4, "1.4", Some(&["https://org.example"]), 0);
    assert!(moved.sync().expect("sync") > 0);
    assert!(matches!(resolve_prefix(&mut moved, "1.4"), Resolution::Bound { .. }));
    drop(moved);
    sd_b.shutdown();

    // SOURCE BEHIND: a root brought up from the early backup.
    let behind_dir = tempfile::tempdir().expect("tempdir");
    copy_dir(early.path(), behind_dir.path());
    let sd_behind = spawn_enforcing(behind_dir.path());
    // No console opens on this board, so the mode is asserted here.
    assert_enforcing(sd_behind.port());
    let refused = Mirror::open(&hint_for(sd_behind.port()), mdir.path(), &skep_resolve::dial_http).err();
    assert!(matches!(refused, Some(MirrorError::Refused(Refusal::SourceBehind { .. }))), "{refused:?}");
    sd_behind.shutdown();

    // DIVERGED: the early backup, written past the fork with another act.
    let diverged_dir = tempfile::tempdir().expect("tempdir");
    copy_dir(early.path(), diverged_dir.path());
    let sd_div = spawn_enforcing(diverged_dir.path());
    let console_d = self::console(sd_div.port());
    register_org(sd_div.port(), &console_d, 93, "1.3", Some(&["https://other.example"]), 0);
    let refused = Mirror::open(&hint_for(sd_div.port()), mdir.path(), &skep_resolve::dial_http).err();
    assert!(matches!(refused, Some(MirrorError::Refused(Refusal::Diverged { .. }))), "{refused:?}");
    sd_div.shutdown();

    // A DIFFERENT GENESIS: a board claimed under other keys, read cold under
    // this suite's realm. Made by hand from an unclaimed start — the
    // ceremony's own bare steps under keys of its own — so it is the one
    // board here that is not ENFORCING; nothing is written past its claim.
    let other_dir = tempfile::tempdir().expect("tempdir");
    let sd_c = spawn_unclaimed(other_dir.path());
    let (other_anchor, other_device) = (distinct_key(60), distinct_key(61));
    let seat = seed_partial(sd_c.port(), CLAIMANT_PRINCIPAL, &[(&other_anchor, true), (&other_device, false)]);
    let signed = open_signed_session(sd_c.port(), CLAIMANT_PRINCIPAL, &other_device);
    expect_resp(&op(sd_c.port(), Some(&signed), &claim_frame(&seat.doc1, &seat.account)), "ack_addr");
    assert!(claimed(sd_c.port()));
    let fresh = tempfile::tempdir().expect("tempdir");
    let refused = Mirror::open(&hint_for(sd_c.port()), fresh.path(), &skep_resolve::dial_http).err();
    let found = RealmId::genesis_fingerprint(&[Fingerprint::of(&public_key_of(&other_anchor)), Fingerprint::of(&public_key_of(&other_device))]);
    assert_eq!(refused, Some(MirrorError::Refused(Refusal::RealmMismatch { expected: suite_realm(), found })));
    assert!(!fresh.path().join(skep_resolve::FEED_COPY).exists(), "a refused base writes no copy");
    sd_c.shutdown();
}

/// NO NEGATIVE CACHE (REG-3.10): a prefix no binding names is UNREGISTERED
/// now and asked again at the next delta — bound meanwhile, it resolves
/// after one sync, never remembered as absent.
#[test]
fn a_missing_binding_is_re_asked_at_the_next_delta() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    let port = sd.port();
    let console = console(port);
    register_org(port, &console, 2, "1.2", Some(&["https://org.example"]), 0);
    let mdir = tempfile::tempdir().expect("tempdir");
    let mut mirror = cold_mirror(port, mdir.path());
    assert!(matches!(resolve_prefix(&mut mirror, "1.3"), Resolution::Unregistered { .. }));
    assert!(matches!(resolve_prefix(&mut mirror, "1.3"), Resolution::Unregistered { .. }));
    register_org(port, &console, 3, "1.3", Some(&["https://org.example"]), 0);
    assert!(matches!(resolve_prefix(&mut mirror, "1.3"), Resolution::Unregistered { .. }), "not yet synced");
    assert!(mirror.sync().expect("sync") > 0);
    assert!(matches!(resolve_prefix(&mut mirror, "1.3"), Resolution::Bound { .. }));
    sd.shutdown();
}

// ── the chain walk and the end-to-end ──────────────────────────────────────

/// REARRANGE the registrar's doc 1 so every binding atom is un-arranged at
/// the head (REG-3.25's case): a first shot carrying the ceremony atom and
/// the binding atoms mints `D.1`, the version that arranged them; a second
/// carrying the ceremony atom alone mints `D.2`, the head, where no binding
/// atom stands.
/// The hires' enroll atoms are arranged in neither member: the daemon's fold
/// reads a credential record by its link's address and never by its
/// arrangement, and the walk's subjects here are the bindings. The shots
/// carry their copied atoms by value in the signed body, so each is kept
/// under the daemon's entry-body budget by taking one class of atom at a
/// time. Answers the two members.
fn un_arrange_bindings(port: u16, console: &str, bindings: &[&str]) -> (String, String) {
    let extent = content_extent(port, None, CLAIMANT_DOC1);
    let binding_ordinals: Vec<u64> = bindings
        .iter()
        .map(|link| {
            let stored = read_link(port, None, link);
            let from = stored["slots"][0][0]["start"].as_str().expect("from");
            from.rsplit('.').next().expect("ordinal").parse().expect("a count")
        })
        .collect();
    // The ceremony atom rides both shots: the second shot's signer reads
    // the values it places off the head the first shot leaves.
    let ceremony = [ispan(CLAIMANT_DOC1, &format!("{CLAIMANT_DOC1}.0.1.1"), 1)];
    let first: Vec<String> = ceremony
        .iter()
        .cloned()
        .chain(binding_ordinals.iter().map(|n| ispan(CLAIMANT_DOC1, &format!("{CLAIMANT_DOC1}.0.1.{n}"), 1)))
        .collect();
    let v = op(port, Some(console), &publish_frame(CLAIMANT_DOC1, None, None, &first));
    assert_eq!(v["resp"].as_str(), Some("ack_addr"), "the first shot, {} runs: {v}", first.len());
    let d1 = acked_addr(&v);
    assert_eq!(content_extent(port, None, &d1), first.len() as u64);
    let v = op(port, Some(console), &publish_frame(CLAIMANT_DOC1, Some((&d1, first.len() as u64)), None, &ceremony));
    assert_eq!(v["resp"].as_str(), Some("ack_addr"), "the second shot: {v}");
    let d2 = acked_addr(&v);
    assert!(extent > bindings.len() as u64);
    (d1, d2)
}

/// THE CHAIN WALK (REG-3.25; REG-3.26; rs-Q11): every binding atom
/// un-arranged at the registrar's doc 1's head is recovered by the walk
/// down the home's chain — the head missed, `D.2` missed, `D.1` held it —
/// never off the arranged head and never by the position read; every
/// binding resolves as before. The two hires' enroll atoms — the credential
/// records the mirror's key table is folded from, arranged in neither member
/// — are walked too, both members missed, and recovered by the position read
/// (REG-3.26), the walk's last recourse.
#[test]
fn an_un_arranged_atom_is_recovered_by_the_homes_chain_walk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    let port = sd.port();
    let console = console(port);
    let orgs: Vec<Org> =
        (2..4).map(|i| register_org(port, &console, i, &format!("1.{i}"), Some(&["https://org.example"]), 0)).collect();
    let bindings: Vec<&str> = orgs.iter().map(|o| o.binding.as_str()).collect();
    let (d1, d2) = un_arrange_bindings(port, &console, &bindings);
    assert_eq!(content_extent(port, None, CLAIMANT_DOC1), content_extent(port, None, &d2), "the bare address floats to the head");
    assert_eq!((content_extent(port, None, &d1), content_extent(port, None, &d2)), (3, 1), "the bindings in D.1 beside the ceremony atom, the ceremony atom alone at the head");
    let mdir = tempfile::tempdir().expect("tempdir");
    let mut mirror = cold_mirror(port, mdir.path());
    let walk = mirror.stats().chain_walk;
    assert_eq!(walk.atoms, 2, "the two bindings, held by D.1: {walk:?}");
    assert_eq!(walk.versions_visited, 8, "D.2 missed and D.1 held it, twice; both missed, twice, for the hires' enroll atoms: {walk:?}");
    assert_eq!(walk.position_reads, 2, "the position read for the two enroll atoms no version holds, and never where one does: {walk:?}");
    assert!(walk.reads >= 4, "{walk:?}");
    for org in &orgs {
        let keys = mirror.current_keys(&addr(&org.account)).expect("no wire read").expect("the org's table, its genesis recovered by the position read");
        assert_eq!(keys.iter().map(|e| Fingerprint::of(&e.key)).collect::<Vec<_>>(), [Fingerprint::of(&public_key_of(&org.key))], "{}", org.prefix);
    }
    assert_eq!(mirror.chain_members_of(&addr(CLAIMANT_DOC1)), [addr(&d1), addr(&d2)]);
    for org in &orgs {
        assert!(matches!(resolve_prefix(&mut mirror, &org.prefix), Resolution::Bound { .. }), "{}", org.prefix);
    }
    assert!(mirror.index().suppressed().is_empty());
    sd.shutdown();
}

/// THE END-TO-END (REG-3.7, REG-3.9; the seam investigation's §0 walk): one
/// org registered by the registrar's console — its account hired, its prefix
/// bound, its doc 1 minted, its endpoint deposited — resolved from the ROOT
/// HINT alone by a cold resolver in a fresh directory: BOUND, with the
/// account's key set off the mirror's own signature-filtered table — equal,
/// on a conforming board, to the set the board folds — the endpoint current,
/// the member it would dial and the verdicts beside every record.
#[test]
fn one_org_registered_by_the_console_resolves_from_the_hint_by_a_cold_resolver() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    let port = sd.port();
    let console = console(port);
    let org = register_org(port, &console, 5, "1.5", Some(&["https://acme.example", "https://acme.example.net"]), 0);
    let mdir = tempfile::tempdir().expect("tempdir");
    let hint = RootHint::parse(&hint_for(port).to_string()).expect("the one line parses back");
    let mut mirror = Mirror::open(&hint, mdir.path(), &skep_resolve::dial_http).expect("a cold resolver");
    assert_eq!(*mirror.opened(), Opened::Bootstrapped);
    assert_eq!(mirror.claim().map(|(_, c)| c.to_string()).as_deref(), Some(CLAIMANT_ACCOUNT));
    match resolve_prefix(&mut mirror, "1.5") {
        Resolution::Bound { standing, keys, endpoint, dial, members } => {
            assert_eq!(standing.current.link, addr(&org.binding));
            assert_eq!(standing.current.record.account, Some(addr(&org.account)));
            assert_eq!(standing.current.verdict, Verdict::Signed(Fingerprint::of(&public_key_of(&device_key()))));
            assert_eq!(standing.history.len(), 1);
            let live = op(port, None, &format!(r#"{{"op":"key_set","account":"{}"}}"#, org.account));
            let live: Vec<String> = live["enrolled"].as_array().unwrap().iter().map(|e| e["fingerprint"].as_str().unwrap().to_string()).collect();
            let keys = keys.as_ref().expect("the table at the head");
            assert_eq!(keys.iter().map(|e| Fingerprint::of(&e.key).to_hex()).collect::<Vec<_>>(), live, "the filtered table equals the set the board folds");
            assert_eq!(endpoint.link, addr(org.endpoint.as_ref().unwrap()));
            assert_eq!(endpoint.verdict, Verdict::Signed(Fingerprint::of(&public_key_of(&org.key))));
            assert_eq!(endpoint.record.origins, ["https://acme.example", "https://acme.example.net"]);
            assert_eq!((dial.member_index, dial.origin.as_str()), (0, "https://acme.example"));
            assert_eq!(dial.addresses, ["93.184.216.34".parse::<IpAddr>().unwrap()]);
            assert_eq!(members.len(), 2);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(resolve_prefix(&mut mirror, "1.6"), Resolution::Unregistered { .. }));
    sd.shutdown();
}

// ── the guest-reading resolve ──────────────────────────────────────────────

/// Checks that the guest resolve reads bindings from the binding home alone.
///
/// The console registers org 5 at `1.5` and org 6 at `1.6`. Org 6 then
/// deposits two binding-typed records into its own doc 1 from its own
/// signed session, and the board admits both: one names org 5's binding in
/// `replaces` and no account, the other allocates `1.77` to org 6's own
/// account. Neither is a binding: resolution reads bindings from the
/// binding home alone, the claimant's doc 1 (REG-2.5), and a binding-typed
/// record any other account deposits in its own doc 1 is that account's
/// content (REG-2.6).
///
/// So the guest resolve answers `1.5` bound to org 5's binding, dialing org
/// 5's origin, and `1.77` unregistered, after scanning the claimant's two
/// bindings and nothing of org 6's. A cold mirror of the same board answers
/// both faces the same, with the same dial, and counts org 6's two records
/// apart, as binding-typed records outside the home.
#[test]
fn the_guest_resolve_reads_bindings_from_the_binding_home_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    let port = sd.port();
    let console = console(port);
    let o5 = register_org(port, &console, 5, "1.5", Some(&["https://acme.example"]), 0);
    let o6 = register_org(port, &console, 6, "1.6", Some(&["https://six.example"]), 0);
    let records = [(binding_body("1.5", Some(&o5.binding)), Vec::new()), (binding_body("1.77", None), vec![o6.account.as_str()])];
    for (body, to) in &records {
        let (_, v) = deposit_registry_record(port, &o6.node_signed, &o6.doc1, T_BINDING, to, body);
        assert_eq!(v["resp"].as_str(), Some("ack_addr"), "the board admits {body} into {}: {v}", o6.doc1);
    }
    let board = Board::new(skep_resolve::dial_http(&hint_for(port).origins()[0]).expect("http"));
    let guest = |prefix: &str| {
        guest_resolve(&board, &addr(prefix), &names(), &Transports::default())
            .unwrap_or_else(|e| panic!("the guest resolve of {prefix}: {e}"))
    };
    let (bound, cost) = guest("1.5");
    match &bound {
        Resolution::Bound { standing, dial, .. } => {
            assert_eq!(standing.current.link, addr(&o5.binding));
            assert_eq!(dial.origin.as_str(), "https://acme.example");
        }
        other => panic!("1.5 is org 5's, and {} here: {other:?}", other.face()),
    }
    assert_eq!(cost.candidate_bindings_scanned, 2, "the claimant's two bindings, and nothing of org 6's");
    let (allocated, _) = guest("1.77");
    assert!(matches!(&allocated, Resolution::Unregistered { prefix } if *prefix == addr("1.77")), "{allocated:?}");
    let mdir = tempfile::tempdir().expect("tempdir");
    let mut mirror = cold_mirror(port, mdir.path());
    let mirrored = resolve_prefix(&mut mirror, "1.5");
    assert_eq!((mirrored.face(), dial_of(&mirrored)), (bound.face(), dial_of(&bound)), "the mirror's face and dial");
    assert_eq!(resolve_prefix(&mut mirror, "1.77").face(), allocated.face());
    assert_eq!(mirror.stats().binding_typed_outside_home, 2, "org 6's two records, counted apart");
    sd.shutdown();
}

// ── a cross-board address, resolved ────────────────────────────────────────

/// Checks that a cross-board address resolves to its board and local form.
///
/// The call is the one `skep resolve` makes (`skep_client::resolve`'s
/// `resolve_address`), over the client's mirror dialer and this suite's own
/// resolution of a name — the system's resolves none of the suite's hosts,
/// so BOUND is reached here and never through the binary — against a
/// registry with one org registered at `1.5`, its mirror kept under one
/// directory across every call.
///
/// An address under the org is BOUND: the prefix resolved is its node field
/// alone, `1.5`, the member to dial the org's first, and its local form the
/// address with that prefix swapped for `1` (REG-1.63). What the command
/// prints of it is the answer's own rendering: stdout's one line, the
/// origin and then the local address, and `--json`'s object, the face with
/// its binding, its key set, its endpoint and the dial. A bare prefix
/// resolves the same way and has no local form; a node field deeper than
/// any standing here is resolved whole and answered THE HOP NOT MADE under
/// its bound parent (REG-3.82).
///
/// No negative cache (REG-3.10): a prefix no binding names is UNREGISTERED;
/// the org is then registered on the board, and the next call over the same
/// directory answers BOUND — the held copy checked and resumed, never begun
/// again, and read to the registry's later head (the mutant that answers a
/// held copy with no open against the root answers UNREGISTERED still).
#[test]
fn a_cross_board_address_resolves_to_its_board_and_local_form_off_a_registry_read_afresh() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    let port = sd.port();
    let console = console(port);
    let org = register_org(port, &console, 5, "1.5", Some(&["https://acme.example", "https://acme.example.net"]), 0);
    let hint = hint_for(port);
    let mdir = tempfile::tempdir().expect("tempdir");
    let ask = |address: &str| {
        skep_client::resolve::resolve_address(Arc::new(skep_client::resolve::mirror_dialer()), &hint, mdir.path(), &addr(address), &names(), &Transports::default())
            .unwrap_or_else(|h| panic!("resolve {address}: {h}"))
    };
    let said = |address: &Address| address.to_string();

    // BOUND: the org's dial origin, and the address in its local form.
    let bound = ask("1.5.0.1.0.64");
    assert_eq!(bound.opened, Opened::Bootstrapped, "no copy was held");
    assert_eq!(bound.root.as_ref().map(Origin::as_str), Some(format!("http://127.0.0.1:{port}").as_str()));
    assert_eq!(bound.head, head_position(port), "read to the registry's head");
    assert_eq!((said(&bound.address), said(&bound.prefix), bound.local.as_ref().map(said)), ("1.5.0.1.0.64".to_string(), "1.5".to_string(), Some("1.0.1.0.64".to_string())));
    match &bound.resolution {
        Resolution::Bound { standing, endpoint, dial, members, .. } => {
            assert_eq!(standing.current.link, addr(&org.binding));
            assert_eq!(standing.current.record.account, Some(addr(&org.account)));
            assert_eq!(endpoint.link, addr(org.endpoint.as_ref().unwrap()));
            assert_eq!((dial.member_index, dial.origin.as_str(), members.len()), (0, "https://acme.example", 2));
        }
        other => panic!("{} unexpected: {other:?}", other.face()),
    }
    // What the command prints of it: stdout's one line, and --json's object.
    assert_eq!(bound.line().as_deref(), Some("https://acme.example 1.0.1.0.64"));
    let object = bound.object();
    let signed_by = |key: &SigningKey| Fingerprint::of(&public_key_of(key)).to_hex();
    let binding = json!({ "link": org.binding, "position": object["binding"]["position"], "home": CLAIMANT_DOC1, "account": org.account, "replaces": null, "honored": true, "verdict": "SIGNED", "signed_by": signed_by(&device_key()) });
    let expected = json!({
        "face": "BOUND",
        "address": "1.5.0.1.0.64",
        "prefix": "1.5",
        "local": "1.0.1.0.64",
        "account": org.account,
        "binding": binding,
        "history": [binding],
        "keys": [{ "fingerprint": signed_by(&org.key), "anchor": false }],
        "endpoint": {
            "link": org.endpoint,
            "position": object["endpoint"]["position"],
            "home": org.doc1,
            "origins": ["https://acme.example", "https://acme.example.net"],
            "replaces": null,
            "verdict": "SIGNED",
            "signed_by": signed_by(&org.key),
        },
        "dial": { "origin": "https://acme.example", "member": 0, "kind": "https", "addresses": ["93.184.216.34"] },
        "members": [
            { "member": "https://acme.example", "outcome": "would_dial", "kind": "https", "addresses": ["93.184.216.34"] },
            { "member": "https://acme.example.net", "outcome": "would_dial", "kind": "https", "addresses": ["93.184.216.34"] },
        ],
    });
    assert_eq!(object, expected);
    assert!(object["binding"]["position"].as_u64().is_some_and(|at| at > 0 && at < object["endpoint"]["position"].as_u64().unwrap_or(0)), "the binding, then the org's deposit: {object}");

    // NO NEGATIVE CACHE: unregistered, then registered, then asked again
    // over the same directory — the resolution judged first, so a copy
    // answered with no fresh read is caught as the stale face it gives.
    let absent = ask("1.6.0.1.0.64");
    assert!(matches!(&absent.resolution, Resolution::Unregistered { prefix } if *prefix == addr("1.6")), "{:?}", absent.resolution);
    assert_eq!((absent.line(), absent.object()), (None, json!({ "face": "UNREGISTERED", "address": "1.6.0.1.0.64", "prefix": "1.6" })));
    let six = register_org(port, &console, 6, "1.6", Some(&["https://six.example"]), 0);
    let again = ask("1.6.0.1.0.64");
    match &again.resolution {
        Resolution::Bound { standing, dial, .. } => {
            assert_eq!(standing.current.record.account, Some(addr(&six.account)));
            assert_eq!(dial.origin.as_str(), "https://six.example");
        }
        other => panic!("bound since the last call, and {} still: {other:?}", other.face()),
    }
    assert!(matches!(again.opened, Opened::Resumed { checked_rows } if checked_rows > 0), "resumed, never begun again: {:?}", again.opened);
    assert!(again.head > absent.head && again.head == head_position(port), "read to the registry's later head: {} then {}", absent.head, again.head);
    assert_eq!(again.line().as_deref(), Some("https://six.example 1.0.1.0.64"));

    // A bare prefix: the same board, and no place on it.
    let bare = ask("1.5");
    assert_eq!((said(&bare.prefix), &bare.local, bare.line().as_deref()), ("1.5".to_string(), &None, Some("https://acme.example")));
    assert_eq!(bare.object()["local"], Value::Null);

    // A node field deeper than any standing here: resolved whole.
    let deeper = ask("1.5.3.0.1.0.64");
    assert!(matches!(&deeper.resolution, Resolution::HopNotMade { prefix, parent } if *prefix == addr("1.5.3") && matches!(**parent, Resolution::Bound { .. })), "{:?}", deeper.resolution);
    assert_eq!((said(&deeper.prefix), deeper.local.as_ref().map(said), deeper.line()), ("1.5.3".to_string(), Some("1.0.1.0.64".to_string()), None));
    sd.shutdown();
}

// ── the root hint, printed ─────────────────────────────────────────────────

/// Checks that the fixture board's root hint is read off the board.
///
/// The read is the one `skep hint` prints (`skep_client::resolve`'s
/// `root_hint`), made as a guest over the client's mirror dialer. Its line
/// equals, byte for byte, the one this suite composes from the ceremony's
/// own keys ([`hint_for`]): the board's origin and the fingerprint of the
/// claimant's genesis set (REG-3.39). The fixture's registrar has rotated
/// since — a third key enrolled, the device key retired — so the set the
/// claimant holds now fingerprints to another realm, and a printer that
/// read the living set would print another line. The read stops at the
/// claim: one page of a feed that runs to several, and no key set or
/// position read asked of the board. A cold mirror opens from the printed
/// line, parsed back, and reaches the head.
///
/// Behind the suite's TLS front the same board prints the same realm over
/// `https`, the front's origin first and the daemon's own after it as
/// given, every read riding the front; and a cold mirror opens from that
/// line at the `https` root.
#[test]
fn the_fixture_boards_root_hint_is_read_off_the_board_and_a_cold_mirror_opens_from_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    let port = sd.port();
    fixture_board(port);
    let board = skep_client::Origin::parse(&format!("http://127.0.0.1:{port}")).expect("canonical");
    let read = |dialer: skep_client::PlainHttp, board: &skep_client::Origin, also: &[skep_client::Origin]| {
        skep_client::resolve::root_hint(Arc::new(dialer), board, also, None).unwrap_or_else(|h| panic!("the root hint of {board}: {h}"))
    };
    let (hint, genesis) = read(skep_client::resolve::mirror_dialer(), &board, &[]);
    let line = hint.to_string();
    assert_eq!(line, hint_for(port).to_string(), "byte for byte the line the suite composes from its own keys");
    assert_eq!(genesis.claimant.to_string(), CLAIMANT_ACCOUNT);
    assert_eq!(genesis.fingerprint, suite_realm());
    // The genesis set, never the living one: the registrar has rotated.
    let live = op(port, None, &format!(r#"{{"op":"key_set","account":"{CLAIMANT_ACCOUNT}"}}"#));
    let living: Vec<Fingerprint> =
        live["enrolled"].as_array().expect("enrolled").iter().map(|e| Fingerprint::parse_hex(e["fingerprint"].as_str().expect("a fingerprint")).expect("64 hex")).collect();
    assert!(living.contains(&Fingerprint::of(&public_key_of(&rotated_registrar_key()))) && !living.contains(&Fingerprint::of(&public_key_of(&device_key()))), "the registrar rotated: {living:?}");
    assert_ne!(RealmId::genesis_fingerprint(&living), suite_realm(), "the living set fingerprints to another realm");
    // The read stops at the claim.
    let head = head_position(port);
    let (_, page) = http(port, "GET", "/changes?since=0", None, b"");
    assert_eq!(json(&page)["more"].as_bool(), Some(true), "the feed runs past its first page");
    assert!(genesis.claim_at < json(&page)["last"].as_u64().expect("last") && genesis.claim_at < head, "the claim stands near the board's start: {genesis:?}");
    let reads = genesis.reads;
    assert_eq!((reads.changes, reads.key_set, reads.op_at), (1, 0, 0), "one page, and no key set or position read: {reads:?}");
    // A cold mirror opens from the printed line and reaches the head.
    let printed = RootHint::parse(&line).expect("the printed line parses back");
    assert_eq!(printed.to_string(), line);
    let mdir = tempfile::tempdir().expect("tempdir");
    let mirror = Mirror::open(&printed, mdir.path(), &skep_resolve::dial_http).unwrap_or_else(|e| panic!("a cold mirror from the printed line: {e}"));
    assert_eq!(*mirror.opened(), Opened::Bootstrapped);
    assert_eq!(mirror.claim().map(|(at, c)| (at, c.to_string())), Some((genesis.claim_at, CLAIMANT_ACCOUNT.to_string())), "the claim the read stopped at");
    assert_eq!(mirror.head(), head, "the mirror reaches the head");
    drop(mirror);

    // The same board over https, the daemon's own origin after the front's.
    let front = TlsFront::before(port);
    let https = skep_client::Origin::parse(&front.origin()).expect("canonical");
    let trusting = skep_client::resolve::mirror_dialer().trusting_test_root(&tls_front_test_root()).expect("the fixture certificate is a root");
    let (fronted, over_https) = read(trusting, &https, std::slice::from_ref(&board));
    assert_eq!(fronted.to_string(), format!("{https} {board} realm:{}", suite_realm().to_hex()), "the origins in the order given, and the one realm");
    let front_reads = front.settled(Duration::ZERO);
    assert!(front_reads.refused() == 0 && (over_https.reads.total()..=over_https.reads.total() + over_https.reads.busy_retries).contains(&front_reads.carried()), "every read rode the front: {} carried, {:?}", front_reads.carried(), over_https.reads);
    let fdir = tempfile::tempdir().expect("tempdir");
    let mirror = Mirror::open(&fronted, fdir.path(), &dial_trusting_the_front()).unwrap_or_else(|e| panic!("a cold mirror from the line read over https: {e}"));
    assert_eq!(mirror.root().map(Origin::as_str), Some(https.as_str()), "the first origin of the line answers");
    assert_eq!(mirror.head(), head);
    drop(mirror);
    drop(front);
    sd.shutdown();
}

// ── the mirror over https ──────────────────────────────────────────────────

/// One registered board behind the suite's TLS front.
///
/// The board is the end-to-end cell's: ENFORCING, one org registered by the
/// console at `1.5` with two origins. The front stands before it as a
/// hosted board's proxy does ([`TlsFront`]), so the one board is reached at
/// two origins: the front's `https` one and the daemon's own `http` one.
struct Fronted {
    _dir: tempfile::TempDir,
    sd: skepd::Skepd,
    front: TlsFront,
    org: Org,
}

impl Fronted {
    fn spawn() -> Fronted {
        let dir = tempfile::tempdir().expect("tempdir");
        let sd = spawn_enforcing(dir.path());
        let console = console(sd.port());
        let org = register_org(sd.port(), &console, 5, "1.5", Some(&["https://acme.example", "https://acme.example.net"]), 0);
        let front = TlsFront::before(sd.port());
        Fronted { _dir: dir, sd, front, org }
    }

    /// The board over `https`: the front's origin.
    fn https(&self) -> Origin {
        Origin::parse(&self.front.origin()).expect("canonical")
    }

    /// The board over plain `http`: the daemon's own origin.
    fn http(&self) -> Origin {
        Origin::parse(&format!("http://127.0.0.1:{}", self.sd.port())).expect("canonical")
    }

    fn shutdown(self) {
        drop(self.front);
        self.sd.shutdown();
    }
}

/// The root hint naming `origins` in order, under the suite's realm.
fn hint_of(origins: &[&Origin]) -> RootHint {
    RootHint::new(origins.iter().map(|o| (*o).clone()).collect(), suite_realm(), None).expect("an origin")
}

/// The client's dial for a mirror, the front's certificate its one test root.
///
/// It is the shipped mirror dial (`skep_client::resolve::mirror_dial`) but
/// for the root its dialer trusts: the same dialer under the resolver's
/// bounds, both schemes through it.
fn dial_trusting_the_front() -> impl Fn(&Origin) -> Result<Box<dyn Transport>, TransportError> {
    let dialer = skep_client::resolve::mirror_dialer()
        .trusting_test_root(&tls_front_test_root())
        .expect("the fixture certificate is a root");
    skep_client::resolve::dial(Arc::new(dialer))
}

/// Every line of the feed copy under `dir` but its header.
///
/// The header names the root that answered; the lines after it are the
/// board's rows as it served them and the head pairs.
fn copied_feed(dir: &Path) -> Vec<String> {
    let feed = fs::read_to_string(dir.join(skep_resolve::FEED_COPY)).expect("the feed copy");
    feed.lines().skip(1).map(str::to_string).collect()
}

/// The handshake's refusal of a certificate, as the resolver is told it.
///
/// The dialer's `DialError::Tls` reaches the resolver as a connection never
/// made, its text led by `tls:` and naming the handshake and the
/// certificate. The platform's own words after that are its own: no trust
/// store holds the fixture's root, and macOS's policy refuses a server
/// certificate that runs a hundred years before it says so.
fn is_a_certificate_the_platform_refused(e: &BoardError) -> bool {
    matches!(e, BoardError::Transport(TransportError::Connect(text))
        if text.starts_with("tls: ") && text.contains("tls handshake") && text.to_lowercase().contains("certificate"))
}

/// Checks that a cold mirror reaches an `https` root from genesis.
///
/// The hint names the board at the front's `https` origin alone (REG-3.2),
/// and the mirror opens through the client's dialer, the fixture
/// certificate its one test root: the base is established from genesis at
/// that root (REG-3.12), the copy line for line the one a mirror over plain
/// `http` holds of the same board, through the same head; every read the
/// mirror made rode the front and nothing else did; and the registered org
/// resolves as the end-to-end cell resolves it over plain `http`.
#[test]
fn a_cold_mirror_reaches_an_https_root_from_genesis_through_the_clients_dialer() {
    let board = Fronted::spawn();
    let port = board.sd.port();
    let hint = RootHint::parse(&hint_of(&[&board.https()]).to_string()).expect("the one line parses back");
    let mdir = tempfile::tempdir().expect("tempdir");
    let mut mirror = Mirror::open(&hint, mdir.path(), &dial_trusting_the_front()).unwrap_or_else(|e| panic!("a cold mirror over https: {e}"));
    assert_eq!(*mirror.opened(), Opened::Bootstrapped);
    assert_eq!(mirror.root(), Some(&board.https()), "the root that answered");
    assert_eq!(mirror.claim().map(|(_, c)| c.to_string()).as_deref(), Some(CLAIMANT_ACCOUNT));
    let reads = mirror.stats().reads;
    let carried = board.front.settled(Duration::ZERO).carried();
    assert!(
        reads.total() > 0 && (reads.total()..=reads.total() + reads.busy_retries).contains(&carried),
        "every read the mirror made rode the front, and nothing else did: {carried} carried, {reads:?}"
    );
    assert_eq!(board.front.refused(), 0, "no handshake was turned away");
    // From genesis through the head: the copy a mirror over plain http holds.
    let plain_dir = tempfile::tempdir().expect("tempdir");
    let mut plain = cold_mirror(port, plain_dir.path());
    assert!(mirror.head() > 0 && mirror.head() == plain.head(), "{} over https, {} over http", mirror.head(), plain.head());
    assert_eq!(mirror.stats().rows, plain.stats().rows);
    assert_eq!(copied_feed(mdir.path()), copied_feed(plain_dir.path()), "row for row and head pair for head pair");
    let face = resolve_prefix(&mut mirror, "1.5");
    assert_eq!(face, resolve_prefix(&mut plain, "1.5"), "the face a mirror over plain http resolves");
    match face {
        Resolution::Bound { standing, keys, endpoint, dial, members } => {
            let org = &board.org;
            assert_eq!(standing.current.link, addr(&org.binding));
            assert_eq!(standing.current.record.account, Some(addr(&org.account)));
            assert_eq!(standing.current.verdict, Verdict::Signed(Fingerprint::of(&public_key_of(&device_key()))));
            assert_eq!(standing.history.len(), 1);
            let live = op(port, None, &format!(r#"{{"op":"key_set","account":"{}"}}"#, org.account));
            let live: Vec<String> = live["enrolled"].as_array().unwrap().iter().map(|e| e["fingerprint"].as_str().unwrap().to_string()).collect();
            let keys = keys.as_ref().expect("the table at the head");
            assert_eq!(keys.iter().map(|e| Fingerprint::of(&e.key).to_hex()).collect::<Vec<_>>(), live, "the filtered table equals the set the board folds");
            assert_eq!(endpoint.link, addr(org.endpoint.as_ref().unwrap()));
            assert_eq!(endpoint.verdict, Verdict::Signed(Fingerprint::of(&public_key_of(&org.key))));
            assert_eq!(endpoint.record.origins, ["https://acme.example", "https://acme.example.net"]);
            assert_eq!((dial.member_index, dial.origin.as_str()), (0, "https://acme.example"));
            assert_eq!(dial.addresses, ["93.184.216.34".parse::<IpAddr>().unwrap()]);
            assert_eq!(members.len(), 2);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(resolve_prefix(&mut mirror, "1.6"), Resolution::Unregistered { .. }));
    board.shutdown();
}

/// Checks that the shipped dialer refuses the front's certificate.
///
/// Without the test root the client's dialer hands the certificate to the
/// platform's verifier, which no platform's passes: the dial is refused in
/// the handshake, before a byte of any request is written, and the mirror
/// names the root beside that refusal. The front saw one handshake that did
/// not finish and carried nothing, so no byte reached the daemon; its log
/// position stands where it stood, and no line of a copy is written. The
/// same hint through the dialer holding the test root then opens, so the
/// certificate's judge is the one thing between the two.
#[test]
fn an_https_root_whose_certificate_the_platform_does_not_trust_is_refused_in_the_handshake() {
    let board = Fronted::spawn();
    let port = board.sd.port();
    let https = board.https();
    let hint = hint_of(&[&https]);
    let before = head_position(port);
    let mdir = tempfile::tempdir().expect("tempdir");
    let refused = Mirror::open(&hint, mdir.path(), &skep_client::resolve::mirror_dial()).unwrap_err();
    let tried = match refused {
        MirrorError::Unreachable { tried } => tried,
        other => panic!("no root answers: {other:?}"),
    };
    assert_eq!(tried.len(), 1);
    assert_eq!(tried[0].0, https);
    assert!(is_a_certificate_the_platform_refused(&tried[0].1), "{:?}", tried[0].1);
    let front = board.front.settled(Duration::ZERO);
    assert_eq!((front.refused(), front.carried()), (1, 0), "one handshake that did not finish, and no connection to the daemon");
    assert_eq!(head_position(port), before, "the daemon's log position");
    assert!(!mdir.path().join(skep_resolve::FEED_COPY).exists(), "nothing written");
    let mirror = Mirror::open(&hint, mdir.path(), &dial_trusting_the_front()).unwrap_or_else(|e| panic!("with the test root: {e}"));
    assert_eq!(mirror.root(), Some(&https));
    assert!(board.front.settled(Duration::ZERO).carried() > 0);
    drop(mirror);
    board.shutdown();
}

/// Checks that the resolver's own dial refuses an `https` root by name.
///
/// `skep-resolve` links no TLS library: through its shipped dial the same
/// hint is the transport this build does not hold, refused before any
/// connection — the front accepts none — and nothing is written.
#[test]
fn the_resolvers_own_dial_refuses_the_https_root_by_name() {
    let board = Fronted::spawn();
    let https = board.https();
    let mdir = tempfile::tempdir().expect("tempdir");
    let refused = Mirror::open(&hint_of(&[&https]), mdir.path(), &skep_resolve::dial_http).unwrap_err();
    assert_eq!(refused, MirrorError::Unreachable { tried: vec![(https, BoardError::Transport(TransportError::NotHeld("https".into())))] });
    let front = board.front.settled(Duration::from_millis(200));
    assert_eq!((front.refused(), front.carried()), (0, 0), "no connection reached the front");
    assert!(!mdir.path().join(skep_resolve::FEED_COPY).exists(), "nothing written");
    board.shutdown();
}

/// Checks that a hint's `https` root and `http` root are walked in order.
///
/// Both origins serve the one board, and both ride the client's dialer.
/// Trusted, the first answers and is the root. Untrusted — the dialer
/// without the test root — the first is refused in its handshake and the
/// second is dialed, answers and is the root, the org resolving off it. And
/// where no origin answers, each one tried is named beside its own error in
/// the hint's order: the `https` root its certificate's refusal, the `http`
/// one, here a port nothing listens on, its refused connection.
#[test]
fn a_hint_naming_an_https_root_and_an_http_root_is_walked_in_order() {
    let board = Fronted::spawn();
    let (https, http) = (board.https(), board.http());
    let hint = hint_of(&[&https, &http]);
    // The first origin answers.
    let first_dir = tempfile::tempdir().expect("tempdir");
    let mut mirror = Mirror::open(&hint, first_dir.path(), &dial_trusting_the_front()).unwrap_or_else(|e| panic!("the first origin: {e}"));
    assert_eq!(mirror.root(), Some(&https), "the first origin answers");
    assert!(matches!(resolve_prefix(&mut mirror, "1.5"), Resolution::Bound { .. }));
    let front = board.front.settled(Duration::ZERO);
    let carried = front.carried();
    assert!(carried > 0 && front.refused() == 0);
    // The first made untrusted: the second is dialed.
    let second_dir = tempfile::tempdir().expect("tempdir");
    let mut mirror = Mirror::open(&hint, second_dir.path(), &skep_client::resolve::mirror_dial()).unwrap_or_else(|e| panic!("the second origin: {e}"));
    assert_eq!(mirror.root(), Some(&http), "the second origin is dialed");
    assert!(matches!(resolve_prefix(&mut mirror, "1.5"), Resolution::Bound { .. }));
    let front = board.front.settled(Duration::ZERO);
    assert_eq!((front.refused(), front.carried()), (1, carried), "the first origin's one handshake did not finish, and it carried nothing more");
    assert_eq!(copied_feed(first_dir.path()), copied_feed(second_dir.path()), "the one board at either origin");
    // No origin answers: each is named beside its own error.
    let down = Origin::parse("http://127.0.0.1:1").unwrap();
    let none_dir = tempfile::tempdir().expect("tempdir");
    let refused = Mirror::open(&hint_of(&[&https, &down]), none_dir.path(), &skep_client::resolve::mirror_dial()).unwrap_err();
    assert!(refused.to_string().starts_with(&format!("no root answered: {https}: connect: tls: ")), "{refused}");
    let tried = match refused {
        MirrorError::Unreachable { tried } => tried,
        other => panic!("no root answers: {other:?}"),
    };
    assert_eq!(tried.len(), 2);
    assert_eq!(tried[0].0, https);
    assert!(is_a_certificate_the_platform_refused(&tried[0].1), "{:?}", tried[0].1);
    assert_eq!(tried[1].0, down);
    assert!(matches!(&tried[1].1, BoardError::Transport(TransportError::Connect(text)) if !text.starts_with("tls: ")), "{:?}", tried[1].1);
    assert!(!none_dir.path().join(skep_resolve::FEED_COPY).exists(), "nothing written");
    board.shutdown();
}

// ── the measurements (reported, never asserted) ────────────────────────────

/// Where a measurement cell appends its line beside printing it.
fn report(line: &str) {
    println!("{line}");
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/resolve-measurements.txt");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(f, "{line}");
    }
}

fn ms(d: Duration) -> String {
    format!("{:.1}ms", d.as_secs_f64() * 1000.0)
}

fn secs(d: Duration) -> String {
    format!("{:.2}s", d.as_secs_f64())
}

/// THE BOARD GENERATOR's record signer: a registry or credential record's
/// text SIGNED at the record grade over the frame the daemon composes —
/// `H.1`'s pair, the home's account by address arithmetic, the home, the
/// type, the target, the sig-less canonical body — with no read of the
/// board: the harness holds every member already. Sent WITHOUT an entry
/// `attest`, as a conforming client sends a record deposit (the atom's
/// insert is exempt where it parses as a record carrying its `sig`, and the
/// link takes the record's own sequence), so each record costs one hybrid
/// signature instead of the suite helpers' three.
struct RecordSigner {
    board: skep_identity::BoardTerm,
    alg: &'static str,
}

impl RecordSigner {
    fn at(port: u16) -> RecordSigner {
        RecordSigner {
            board: board_term(port).expect("a claimed board has its H.1"),
            alg: skep_identity::SigAlgRow::of_tag(FIXTURE_TAG).expect("tag 1").token,
        }
    }

    fn sign(&self, signer: &skep_signature::HybridSigner, home: &str, ty: &str, to: &[&str], sigless: &str) -> String {
        let home = addr(home);
        let account = skep_resolve::account_of_document(&home).expect("a doc 1's account");
        let ty = addr(ty);
        let to: Vec<Address> = to.iter().map(|a| addr(a)).collect();
        let body = skep_identity::entry_body_record(skep_identity::RecordRows {
            ty: &ty,
            to: &to,
            replaces: None,
            lineage_fork_point: None,
            sigless_canonical_record: sigless.as_bytes(),
        });
        let frame = skep_identity::entry_frame(self.alg, self.board, &account, skep_identity::DocTerm::One(&home), &body);
        hex(&signer.sign(&frame))
    }

    /// A registry body signed for a deposit in `home` typed `ty` naming `to`.
    fn registry(&self, signer: &skep_signature::HybridSigner, home: &str, ty: &str, to: &[&str], body: &str) -> String {
        let kind = if ty == T_BINDING { BodyKind::Binding } else { BodyKind::Endpoint };
        let record = skep_registry::parse(kind, body.as_bytes()).expect("canonical");
        let sig = self.sign(signer, home, ty, to, &record.canonical_sigless());
        encode(&record.body, Some(&sig))
    }

    /// An enroll record of one device-flagged key, signed for a deposit in
    /// `home` naming `to`.
    fn enroll(&self, signer: &skep_signature::HybridSigner, home: &str, to: &str, key: &SigningKey) -> String {
        let entries = [skep_identity::Enrollment::new(public_key_of(key), false, None).expect("no label")];
        let sigless = canonical_record(&entries, None);
        let sig = self.sign(signer, home, T_ENROLL, &[to], &sigless);
        canonical_record(&entries, Some(&sig))
    }
}

/// How long a write of the generator's keeps retrying the write pool's
/// refusal before the harness gives up on it, and the pause between two
/// attempts, doubling from the first to the cap.
const WRITE_BUSY_PATIENCE: Duration = Duration::from_secs(60);
const WRITE_BUSY_BACKOFF_FIRST: Duration = Duration::from_millis(1);
const WRITE_BUSY_BACKOFF_CAP: Duration = Duration::from_millis(64);

/// The writes the generator sent again after the pool refused them, counted
/// for the report line beside the seeding's wall time, which the retries'
/// pauses are part of.
static WRITE_BUSY_RETRIES: AtomicU64 = AtomicU64::new(0);

/// One op frame POSTed as written, THE WRITE POOL's REFUSAL RETRIED: the
/// daemon admits at most `skepd::MAX_CONCURRENT_WRITES` writes at once and
/// refuses the next `503 write_busy` before any lock, nothing committed
/// (`operations.md` §4 rows 25, 27) — a retry-class token, so the frame is
/// sent again as written after [`WRITE_BUSY_BACKOFF_FIRST`], doubling to
/// [`WRITE_BUSY_BACKOFF_CAP`], until it is answered otherwise or
/// [`WRITE_BUSY_PATIENCE`] runs out, as a client copes; any other transport
/// status fails here as `op_as_written` fails. The generator's door alone:
/// every other cell of this suite writes serially and never meets the pool,
/// and the suite's shared `op_as_written` keeps its 200 assertion.
fn op_as_written_retrying_write_busy(port: u16, token: &str, frame: &str) -> Value {
    // Typed at the head read now where the frame names no state, as the
    // suite's doors type a burst.
    let frame = &typed_at_head(port, frame);
    let deadline = Instant::now() + WRITE_BUSY_PATIENCE;
    let mut backoff = WRITE_BUSY_BACKOFF_FIRST;
    loop {
        let (st, body) = http(port, "POST", "/op", Some(token), frame.as_bytes());
        if st == 200 {
            return json(&body);
        }
        let busy = st == 503 && json(&body)["error"].as_str() == Some("write_busy");
        assert!(busy, "op transport failed: {}", String::from_utf8_lossy(&body));
        assert!(
            Instant::now() < deadline,
            "write_busy past {WRITE_BUSY_PATIENCE:?}: {}",
            String::from_utf8_lossy(&body)
        );
        WRITE_BUSY_RETRIES.fetch_add(1, Ordering::Relaxed);
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(WRITE_BUSY_BACKOFF_CAP);
    }
}

/// A record deposit as the generator makes it: the atom inserted DECLARED
/// under `ty` at `ordinal` of `home`, then its link to `to` — both frames
/// sent as written, no entry `attest`, the pool's refusal retried.
fn deposit_as_written(port: u16, token: &str, home: &str, ordinal: u64, ty: &str, to: &[&str], text: &str) -> String {
    let v = op_as_written_retrying_write_busy(
        port,
        token,
        &format!(
            r#"{{"op":"insert","doc":"{home}","at":{{"subspace":"1","ordinal":"{ordinal}"}},"values":[{{"atom":{}}}],"deposit":"{ty}"}}"#,
            json_atom(text)
        ),
    );
    let atom = acked_addr(&v);
    let v = op_as_written_retrying_write_busy(port, token, &typed_link_frame(home, &[atom.as_str()], to, ty));
    acked_addr(&v)
}

/// How many orgs' own doc-1 writes run at once in the generator's second
/// phase: every org's home is its own, so the writes never meet at a
/// document, and the client-side signing — the harness's dominant cost in a
/// debug build — runs on every core. They do meet THE WRITE PERMIT POOL,
/// of width `skepd::MAX_CONCURRENT_WRITES` (4): at most that many are
/// admitted at once and the rest are refused `503 write_busy`, which the
/// generator's door retries ([`op_as_written_retrying_write_busy`]) — the
/// count stays above the pool's width on purpose, so the signing keeps
/// every core and the refusal is met and coped with as a client copes.
const GENERATOR_THREADS: usize = 8;

/// A generated registry board of `n` orgs with `k` key acts each (the
/// investigation §3.1's harness): each org a `delegate` from principal 0's
/// signed session, a genesis enroll, a binding atom + link, a doc-1 mint,
/// an endpoint atom + link and `k` key acts — the same rows `register_org`
/// writes, by a faster hand: the registrar's doc-1 writes serial in one
/// phase, each org's own doc-1 writes in parallel in a second. Progress is
/// printed per thousand so a run cut at a cap still reports how far it
/// reached.
fn generate_board(port: u16, console: &str, n: u64, k: usize) -> Vec<Org> {
    let t = Instant::now();
    let retries_before = WRITE_BUSY_RETRIES.load(Ordering::Relaxed);
    let signer = RecordSigner::at(port);
    let console_key = hybrid_signer(&device_key());
    // Principal 0's signed session (REG-4.110), opened once for every org's
    // `delegate`: 0's subject is the claimant's set, and no bare one binds.
    let boot = open_signed_session(port, 0, &device_key());
    // PHASE ONE, serial: the account, its hire and its binding, every one a
    // write into the registrar's doc 1.
    let mut ordinal = content_extent(port, None, CLAIMANT_DOC1) + 1;
    let mut next_account = next_prefix_under(port, Some(&boot), "1");
    let mut seeds: Vec<(u64, String, String, String)> = Vec::with_capacity(n as usize);
    for i in 0..n {
        let principal = ORG_PRINCIPAL_BASE + i + 2;
        let prefix = format!("1.{}", i + 2);
        let account = next_account.clone();
        expect_resp(
            &op(port, Some(&boot), &format!(r#"{{"op":"delegate","new_prefix":"{account}","new_id":{principal}}}"#)),
            "ack_addr",
        );
        next_account = next_prefix_under(port, Some(&boot), "1");
        let key = org_key(principal);
        let enroll = signer.enroll(&console_key, CLAIMANT_DOC1, &account, &key);
        deposit_as_written(port, console, CLAIMANT_DOC1, ordinal, T_ENROLL, &[&account], &enroll);
        ordinal += 1;
        let body = binding_body(&prefix, None);
        let text = signer.registry(&console_key, CLAIMANT_DOC1, T_BINDING, &[&account], &body);
        let binding = deposit_as_written(port, console, CLAIMANT_DOC1, ordinal, T_BINDING, &[&account], &text);
        ordinal += 1;
        seeds.push((principal, prefix, account, binding));
        if n >= 1_000 && (i + 1) % 1_000 == 0 {
            report(&format!("  … N={n} k={k}: {} orgs hired and bound in {}", i + 1, secs(t.elapsed())));
        }
    }
    // PHASE TWO, parallel: each org's own session, doc 1, endpoint and key
    // acts.
    let chunk = (seeds.len() / GENERATOR_THREADS).max(1);
    let signer = &signer;
    let orgs: Vec<Org> = std::thread::scope(|scope| {
        let handles: Vec<_> = seeds
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    let mut out = Vec::with_capacity(part.len());
                    for (principal, prefix, account, binding) in part {
                        let key = org_key(*principal);
                        let node_signed = open_signed_session(port, *principal, &key);
                        // The mint through the generator's door: the frame
                        // `mint_doc_one` sends, attested as a first mint from
                        // a signed session is (PUB-6.43), the pool's refusal
                        // retried.
                        let doc1 = acked_addr(&op_as_written_retrying_write_busy(
                            port,
                            &node_signed,
                            &attach_attest(port, &node_signed, &create_frame(account, Some(true))),
                        ));
                        let own = hybrid_signer(&key);
                        // The key acts first, the endpoint signed by the latest
                        // key: so the endpoint's epoch reaches the head, and a
                        // board that reclaims its early journal still answers
                        // the table as of the deposit (the mirror's floor
                        // clause).
                        let mut extra_keys = Vec::with_capacity(k);
                        for j in 0..k {
                            let extra = org_key(principal * 100 + j as u64 + 1);
                            let enroll = signer.enroll(&own, &doc1, account, &extra);
                            deposit_as_written(port, &node_signed, &doc1, 1 + j as u64, T_ENROLL, &[account], &enroll);
                            extra_keys.push(extra);
                        }
                        let (latest, latest_session) = match extra_keys.last() {
                            Some(latest) => (hybrid_signer(latest), open_signed_session(port, *principal, latest)),
                            None => (hybrid_signer(&key), node_signed.clone()),
                        };
                        let body = endpoint_body(&["https://org.example"], None);
                        let text = signer.registry(&latest, &doc1, T_ENDPOINT, &[], &body);
                        let endpoint = deposit_as_written(port, &latest_session, &doc1, 1 + k as u64, T_ENDPOINT, &[], &text);
                        out.push(Org {
                            principal: *principal,
                            prefix: prefix.clone(),
                            account: account.clone(),
                            doc1,
                            key,
                            node_signed,
                            binding: binding.clone(),
                            endpoint: Some(endpoint),
                            extra_keys,
                        });
                    }
                    out
                })
            })
            .collect();
        let mut orgs = Vec::with_capacity(seeds.len());
        for h in handles {
            orgs.extend(h.join().expect("a generator thread"));
        }
        orgs
    });
    let mut orgs = orgs;
    orgs.sort_by_key(|o| o.principal);
    if n >= 1_000 {
        report(&format!(
            "  … N={n} k={k}: every org's doc 1, endpoint and key acts written in {}, {} writes \
             retried past the pool",
            secs(t.elapsed()),
            WRITE_BUSY_RETRIES.load(Ordering::Relaxed) - retries_before
        ));
    }
    orgs
}

/// ONE MEASUREMENT CELL (the investigation §3.1, §3.3, §3.4), debug build:
/// the board generated; a cold mirror from the hint alone — the feed's rows,
/// bytes and pages, every fetch by kind, the verify time per record, the
/// signature-filtered table's cost (the credential records handed to it,
/// the signature checks it ran, the time inside it and per check — a
/// verify per credential record at bootstrap, N orgs × k acts), the
/// fold, the wall time to the first resolve; the warm `since=N` delta for
/// one endpoint change; the guest-reading resolve of one prefix with no
/// mirror (REG-3.24); and, where `chain_walk` is asked, the registrar's doc
/// 1 rearranged so every binding atom is un-arranged at the head and the
/// walk's reads and time per atom against a direct value read (§3.3). The
/// per-row verify is the native hybrid verify alone: no WASM build exists in
/// this workspace, so §3.4's ratio is not measured.
fn measure(n: u64, k: usize, chain_walk: bool) {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_enforcing(dir.path());
    // The measure is a COLD mirror opened from genesis over `n` commits. The
    // feed is kept whole from genesis, so a mirror opens at any age; the
    // cadence is parked for the measure's life all the same, so the
    // board's STATES stay whole for the history reads the measure's
    // verify takes at any position, and no landing's line lands among the
    // figures.
    sd.daemon().park_the_cadence();
    let port = sd.port();
    let console = console(port);
    let t = Instant::now();
    let retries_before = WRITE_BUSY_RETRIES.load(Ordering::Relaxed);
    let orgs = generate_board(port, &console, n, k);
    let generated = t.elapsed();
    // The seeding's wall time holds the pauses of every write the pool
    // refused and the generator sent again, so the figure carries the count.
    let retried = WRITE_BUSY_RETRIES.load(Ordering::Relaxed) - retries_before;
    let feed_rows = head_position(port);

    // THE COLD BOOTSTRAP from the hint alone.
    let mdir = tempfile::tempdir().expect("tempdir");
    let t = Instant::now();
    let mut mirror = cold_mirror(port, mdir.path());
    let cold = t.elapsed();
    let s = mirror.stats();
    let t = Instant::now();
    let first = resolve_prefix(&mut mirror, &orgs[0].prefix);
    let first_resolve = t.elapsed();
    assert!(matches!(first, Resolution::Bound { .. }), "{}", first.face());
    let per_record = if s.records > 0 { s.verify_time / s.records as u32 } else { Duration::ZERO };
    let per_credential_verify = if s.credential_verifies > 0 { s.credential_time / s.credential_verifies as u32 } else { Duration::ZERO };
    report(&format!(
        "N={n} k={k} | generated in {} ({feed_rows} positions; {retried} writes retried past the pool) | COLD: rows={} pages={} bytes={} fetches={} (read_link={} retrieve={} image={} span_set={} key_set={} find_links={} op_at={} chain={} health={}) records={} verify={} total ({} per record) | TABLE: credential_records={} verifies={} time={} ({} per verify) | fold={} bootstrap={} first_resolve={} copy_bytes={} suppressed={}",
        secs(generated),
        s.rows,
        s.pages,
        s.feed_bytes,
        s.reads.total(),
        s.reads.read_link,
        s.reads.retrieve,
        s.reads.image,
        s.reads.span_set,
        s.reads.key_set,
        s.reads.find_links,
        s.reads.op_at,
        s.reads.chain,
        s.reads.health,
        s.records,
        ms(s.verify_time),
        ms(per_record),
        s.credential_records,
        s.credential_verifies,
        ms(s.credential_time),
        ms(per_credential_verify),
        ms(s.fold_time),
        secs(cold),
        ms(first_resolve),
        s.copy_bytes,
        mirror.index().suppressed().len(),
    ));

    // THE WARM DELTA: one endpoint change, signed by the org's latest key.
    let signer = match orgs[0].extra_keys.last() {
        Some(latest) => open_signed_session(port, orgs[0].principal, latest),
        None => orgs[0].node_signed.clone(),
    };
    let moved = deposit_endpoint(port, &signer, &orgs[0].doc1, &["https://moved.example"], orgs[0].endpoint.as_deref());
    let before = mirror.stats();
    let t = Instant::now();
    let rows = mirror.sync().expect("the delta");
    let warm = t.elapsed();
    let after = mirror.stats();
    let r = resolve_prefix(&mut mirror, &orgs[0].prefix);
    match &r {
        Resolution::Bound { endpoint, .. } => assert_eq!(endpoint.link, addr(&moved)),
        other => panic!("{other:?}"),
    }
    report(&format!(
        "N={n} k={k} | WARM since={}: rows={rows} fetches={} bytes={} time={}",
        before.rows,
        after.reads.total() - before.reads.total(),
        after.feed_bytes - before.feed_bytes,
        ms(warm),
    ));

    // THE GUEST-READING RESOLVE with no mirror.
    let board = Board::new(skep_resolve::dial_http(&hint_for(port).origins()[0]).expect("http"));
    let target = &orgs[orgs.len() / 2];
    let (guest, cost) = guest_resolve(&board, &addr(&target.prefix), &names(), &Transports::default()).expect("the guest resolve");
    assert_eq!(dial_of(&guest), dial_of(&resolve_prefix(&mut mirror, &target.prefix)), "the guest and the mirror agree on the dial");
    report(&format!(
        "N={n} k={k} | GUEST (no mirror, REG-3.24): candidate_bindings_scanned={} atoms_read={} reads={} time={}",
        cost.candidate_bindings_scanned, cost.atoms_read, cost.reads, ms(cost.time),
    ));

    // THE CHAIN WALK (§3.3) against a direct value read.
    if chain_walk {
        let t = Instant::now();
        let direct_reads = 20u32;
        for pos in 2..2 + direct_reads as u64 {
            let v = board.op(&json!({ "op": "retrieve_v", "specs": [{ "doc": CLAIMANT_DOC1, "span": { "start": format!("1.{pos}"), "width": "0.1" } }] })).expect("a read");
            assert_eq!(v["resp"].as_str(), Some("delivery"));
        }
        let direct = t.elapsed() / direct_reads;
        let bindings: Vec<&str> = orgs.iter().map(|o| o.binding.as_str()).collect();
        let t = Instant::now();
        let (_, _) = un_arrange_bindings(port, &console, &bindings);
        let rearranged = t.elapsed();
        let wdir = tempfile::tempdir().expect("tempdir");
        let t = Instant::now();
        let walked = cold_mirror(port, wdir.path());
        let cold2 = t.elapsed();
        let w = walked.stats().chain_walk;
        let per_atom = if w.atoms > 0 { w.time / w.atoms as u32 } else { Duration::ZERO };
        report(&format!(
            "N={n} k={k} | CHAIN WALK (REG-3.25): rearranged in {} | atoms={} versions_visited={} reads={} ({:.2} per atom) time/atom={} position_reads={} | direct value read={} | bootstrap over the rearranged board={}",
            secs(rearranged),
            w.atoms,
            w.versions_visited,
            w.reads,
            if w.atoms > 0 { w.reads as f64 / w.atoms as f64 } else { 0.0 },
            ms(per_atom),
            w.position_reads,
            ms(direct),
            secs(cold2),
        ));
    }
    sd.shutdown();
}

#[test]
fn measure_n10_k0() {
    measure(10, 0, true);
}

#[test]
fn measure_n10_k2() {
    measure(10, 2, false);
}

#[test]
fn measure_n10_k8() {
    measure(10, 8, false);
}

#[test]
fn measure_n1000_k0() {
    measure(1_000, 0, false);
}

#[test]
fn measure_n1000_k2() {
    measure(1_000, 2, false);
}

/// The cells too heavy for the gate, run ALONE by their own command:
/// `SKEP_RESOLVE_MEASURE_ALONE=1 cargo nextest run -p skepd --profile full
/// -E 'test(/^resolve::measure_alone_/)'`. Without the variable each passes
/// at once, saying so. An `#[ignore]` would not keep them out: the gate of
/// record runs with `--run-ignored all`, and the `full` profile caps a test
/// at 600 s — N = 1,000 at eight key acts is daemon-bound at eight minutes
/// alone on this Mac, N = 100,000's generation is hours, and the chain walk
/// at N = 1,000 pays a position read — three `/op-at` reconstructions over a
/// twenty-thousand-position journal — for each of the thousand hires' enroll
/// records the rearranged board arranges in no member, which the mirror's
/// key table is folded from.
fn alone() -> bool {
    if std::env::var_os("SKEP_RESOLVE_MEASURE_ALONE").is_some() {
        return true;
    }
    report("  (a measurement cell run alone by its own command: set SKEP_RESOLVE_MEASURE_ALONE=1)");
    false
}

#[test]
fn measure_alone_n1000_k0_chain_walk() {
    if alone() {
        measure(1_000, 0, true);
    }
}

#[test]
fn measure_alone_n1000_k8() {
    if alone() {
        measure(1_000, 8, false);
    }
}

/// The N = 100,000 cell: the board's generation alone is a hundred thousand
/// orgs of signed writes, so under the `full` profile's cap the progress
/// lines are what a run reports.
#[test]
fn measure_alone_n100000_k2() {
    if alone() {
        measure(100_000, 2, false);
    }
}



