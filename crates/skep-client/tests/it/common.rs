//! The fixture: a daemon in-process on an ephemeral port (the daemon's own
//! start, `skepd::embed` — the port bound first and held through the open,
//! the journal lock's race retried), a `Board` over the one dialer, a
//! recording dialer for the tests that pin WHAT WAS DIALED AND IN WHAT
//! ORDER, a redirecting one for a board dialed at a served origin, and the
//! scripts the claim walk's person answers.

#![allow(dead_code)]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use skep_client::board::{sole_entry, Board};
use skep_client::ceremony::claim::{self, ClaimOutcome, Claimed, NotebookOptions};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::dial::{DialError, Dialer, Headers, PlainHttp, Request, RequestHead, Response, StreamedResponse};
use skep_client::leak_gate::{look, Judged, Matter, OwnSecrets};
use skep_client::person::scripted::{Script, Scripted};
use skep_client::sheet::Label;
use skep_client::store::{FileStore, KeyStore};
use skep_client::Origin;
use skep_identity::Fingerprint;
use skepd::{embed, AuthOptions, MediaOptions, Skepd, DEFAULT_WORKERS};
use tempfile::TempDir;

/// The daemon suite's own: a fresh board whose registry is seeded already.
#[path = "../../../skepd/tests/it/common/seeded.rs"]
pub mod seeded;

/// Spawn a daemon over `dir` with ONE configured origin — its own loopback
/// port — and `local_trust` as given: `false` flips the board into ENFORCING
/// at the claim, `true` into CLAIMED-PERMISSIVE. The daemon's own start
/// (`skepd::embed`), the port bound first and named in the origin, then the
/// wait for its cell index.
pub fn spawn(dir: &Path, local_trust: bool) -> Skepd {
    spawn_with(dir, local_trust, MediaOptions::default())
}

/// [`spawn`] with no origin configured, as a daemon started without `--origin`: once
/// it is claimed it refuses every signed session.
pub fn spawn_with_no_origin(dir: &Path) -> Skepd {
    let own = |_: u16| {
        let mut opts = AuthOptions::default();
        opts.local_trust = true;
        opts.configured = Vec::new();
        opts
    };
    seeded::lay(dir);
    let sd = embed(dir, 0, own, MediaOptions::default(), DEFAULT_WORKERS).unwrap_or_else(|e| panic!("daemon start at {}: {e}", dir.display()));
    sd.wait_for_the_index(Duration::from_secs(60)).unwrap_or_else(|e| panic!("{e}"));
    sd
}

/// [`spawn`] under a media setting of the test's own: a board that takes no
/// uploads among them.
pub fn spawn_with(dir: &Path, local_trust: bool, media: MediaOptions) -> Skepd {
    let own = |port: u16| {
        let mut opts = AuthOptions::default();
        opts.local_trust = local_trust;
        opts.configured = vec![skepd::Origin::parse(&format!("http://127.0.0.1:{port}")).expect("a canonical loopback origin")];
        opts
    };
    seeded::lay(dir);
    let sd = embed(dir, 0, own, media, DEFAULT_WORKERS).unwrap_or_else(|e| panic!("daemon start at {}: {e}", dir.display()));
    sd.wait_for_the_index(Duration::from_secs(60)).unwrap_or_else(|e| panic!("{e}"));
    sd
}

/// The secrets of an actor with no key store.
pub static NO_KEYS: OwnSecrets = OwnSecrets::none();

/// Returns `ispans` as the check for secrets judged them: over `words`, the
/// new ones they place, in which it finds nothing.
pub fn judged(words: &[u8], ispans: Vec<Value>) -> Judged {
    judged_values(&words.chunks(1).collect::<Vec<_>>(), ispans)
}

/// [`judged`] over values, one a position.
pub fn judged_values(values: &[&[u8]], ispans: Vec<Value>) -> Judged {
    let answer = look(Matter::of_values("words typed by a test", values.iter().copied(), &NO_KEYS)).expect("no secret in them");
    answer.over_values(values.iter().copied(), ispans).expect("the words looked through")
}

/// The daemon's own origin.
pub fn origin_of(port: u16) -> Origin {
    Origin::parse(&format!("http://127.0.0.1:{port}")).expect("canonical")
}

/// The one entry of a list answer of one — a `read_link`'s or a
/// `doc_metadata`'s — as the read of the one address answers it.
pub fn sole(v: &Value) -> Value {
    sole_entry(v).cloned().unwrap_or_else(|| panic!("a list answer of one: {v}"))
}

/// A board over the plain dialer.
pub fn board(port: u16) -> Board {
    Board::new(origin_of(port), PlainHttp::patient())
}

/// THE RECORDING DIALER: every exchange logged as `METHOD path[ op]`, the
/// frame's `op` member appended for a `/op`, so a test can pin the ORDER of
/// what was dialed — the pre-check's reads AHEAD of the `/challenge`.
pub struct Recording {
    inner: PlainHttp,
    pub log: Arc<Mutex<Vec<String>>>,
}

impl Dialer for Recording {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let mut line = format!("{} {}", req.method.as_str(), req.path);
        if req.path == "/op" || req.path == "/op-at" {
            if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                let op = v["op"].as_str().or_else(|| v["frame"]["op"].as_str()).unwrap_or("?");
                line.push(' ');
                line.push_str(op);
            }
        }
        self.log.lock().expect("log").push(line);
        self.inner.exchange(origin, req)
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.log.lock().expect("log").push(format!("{} {} (stream)", head.method.as_str(), head.path));
        self.inner.stream(origin, head, body, on_interim)
    }
}

/// A board over the recording dialer, and its log.
pub fn recording_board(origin: Origin) -> (Board, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let board = Board::new(origin, Recording { inner: PlainHttp::patient(), log: log.clone() });
    (board, log)
}

/// One request a [`Traced`] dialer served: the recording dialer's line,
/// whether `Skepd-Session` rode it, and the body — so a test pins the CLASS
/// a read was made at and what its body carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    pub line: String,
    pub token: bool,
    pub body: Vec<u8>,
}

/// THE TRACING DIALER: [`Recording`]'s line beside the token's presence and
/// the body, for the search suites' fence tests — the published index fed
/// token-free, the supplement under the session's token, no body carrying a
/// query's words.
pub struct Traced {
    inner: PlainHttp,
    pub traces: Arc<Mutex<Vec<Trace>>>,
}

impl Dialer for Traced {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let mut line = format!("{} {}", req.method.as_str(), req.path);
        if req.path == "/op" || req.path == "/op-at" {
            if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                let op = v["op"].as_str().or_else(|| v["frame"]["op"].as_str()).unwrap_or("?");
                line.push(' ');
                line.push_str(op);
            }
        }
        let token = req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("Skepd-Session"));
        self.traces.lock().expect("traces").push(Trace { line, token, body: req.body.clone() });
        self.inner.exchange(origin, req)
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        let token = head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("Skepd-Session"));
        self.traces.lock().expect("traces").push(Trace { line: format!("{} {} (stream)", head.method.as_str(), head.path), token, body: Vec::new() });
        self.inner.stream(origin, head, body, on_interim)
    }
}

/// A board over the tracing dialer, and its traces.
pub fn traced_board(origin: Origin) -> (Board, Arc<Mutex<Vec<Trace>>>) {
    let traces = Arc::new(Mutex::new(Vec::new()));
    let board = Board::new(origin, Traced { inner: PlainHttp::patient(), traces: traces.clone() });
    (board, traces)
}

/// One request a [`Watched`] dialer served, with what the board answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchange {
    /// `METHOD path`.
    pub line: String,
    /// The bytes of body it carried, or that its head declared.
    pub body: u64,
    /// The `Content-Type`s its caller named.
    pub types: Vec<String>,
    /// The status, or `None` where no answer reached the caller.
    pub status: Option<u16>,
    /// The answer, where it is a document.
    pub answer: Value,
}

/// How a [`Watched`] dialer breaks the line under a streamed body.
#[derive(Debug, Clone, Copy)]
pub enum Cut {
    /// In mid-body: `taken` bytes are read off the body's source, `passed` of
    /// them reach the board, and the connection closes.
    Body { taken: usize, passed: usize },
    /// After the body: the whole request is made, and its answer dropped.
    Answer,
}

/// THE WATCHING DIALER: every exchange kept with its body's length, the types
/// its caller named and the board's answer, and the lines of its streamed
/// bodies cut as the test has them, one cut a body from the next — so a suite
/// pins what a send asks after a line that broke, against the running board.
pub struct Watched {
    inner: PlainHttp,
    pub log: Shared<Exchange>,
    pub cuts: Shared<Cut>,
}

impl Watched {
    fn keep(&self, method: &str, path: &str, headers: &[(String, String)], body: u64, answer: Option<(u16, &[u8])>) {
        let types = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Content-Type")).map(|(_, v)| v.clone()).collect();
        let document = answer.and_then(|(_, body)| serde_json::from_slice(body).ok()).unwrap_or(Value::Null);
        self.log.lock().expect("log").push(Exchange { line: format!("{method} {path}"), body, types, status: answer.map(|(status, _)| status), answer: document });
    }
}

impl Dialer for Watched {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let answer = self.inner.exchange(origin, req);
        self.keep(req.method.as_str(), &req.path, &req.headers, req.body.len() as u64, answer.as_ref().ok().map(|resp| (resp.status, resp.body.as_slice())));
        answer
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("the line was cut"))
            }
        }
        let declared = head.content_length.unwrap_or(0);
        let cut = head.content_length.and_then(|_| {
            let mut cuts = self.cuts.lock().expect("cuts");
            (!cuts.is_empty()).then(|| cuts.remove(0))
        });
        let answer = match cut {
            Some(Cut::Body { taken, passed }) => {
                let mut part = vec![0; taken];
                body.read_exact(&mut part).expect("the source holds as much");
                self.inner.stream(origin, head, &mut part[..passed].chain(Broken), on_interim)
            }
            _ => self.inner.stream(origin, head, body, on_interim),
        };
        let whole = match (answer, cut) {
            (Ok(_), Some(_)) => Err(DialError::Io("the line was cut".into())),
            // A refusal is read here, and handed on as it came.
            (Ok(resp), None) if resp.status != 200 => resp.whole(1 << 20).map(|resp| {
                let body = std::io::Cursor::new(resp.body.clone());
                (StreamedResponse { status: resp.status, headers: resp.headers, body: Box::new(body) }, resp.body)
            }),
            (answer, _) => answer.map(|resp| (resp, Vec::new())),
        };
        self.keep(head.method.as_str(), &head.path, &head.headers, declared, whole.as_ref().ok().map(|(resp, said)| (resp.status, said.as_slice())));
        whole.map(|(resp, _)| resp)
    }
}

/// A list a dialer and the test that holds it share.
pub type Shared<T> = Arc<Mutex<Vec<T>>>;

/// A board over the watching dialer, with its log and the cuts to come.
pub fn watched_board(origin: Origin) -> (Board, Shared<Exchange>, Shared<Cut>) {
    let (log, cuts) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let board = Board::new(origin, Watched { inner: PlainHttp::patient(), log: log.clone(), cuts: cuts.clone() });
    (board, log, cuts)
}

/// THE REDIRECT: every request, in both forms, carried to the daemon at `to`
/// through the plain arm, whatever origin the board dials — so a board
/// dialed at a SERVED origin reads the in-process daemon, and a walk meets
/// the served cell of the A4 table.
pub struct Redirect {
    to: Origin,
    inner: PlainHttp,
}

impl Redirect {
    pub fn to(to: Origin) -> Redirect {
        Redirect { to, inner: PlainHttp::patient() }
    }
}

impl Dialer for Redirect {
    fn exchange(&self, _origin: &Origin, req: &Request) -> Result<Response, DialError> {
        self.inner.exchange(&self.to, req)
    }

    fn stream(&self, _origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.inner.stream(&self.to, head, body, on_interim)
    }
}

/// One DEVICE key generated into `store` under `label`.
pub fn keygen(store: &FileStore, label: &str) -> Fingerprint {
    store.generate(Some(Label::new(label).expect("a label in the domain"))).expect("generate").0
}

/// The notebook walk's options: the two anchor destinations under
/// `anchors`, no paper, the display name given so no question is asked.
pub fn opts(anchors: &Path) -> NotebookOptions {
    NotebookOptions {
        principal: None,
        display_name: Some("a display name".into()),
        anchor_out: vec![anchors.join("a"), anchors.join("b")],
        paper: false,
        host_name: "testhost".into(),
        date: "2026-10-04".into(),
    }
}

/// The script a plain claim's person needs: the two anchor boxes, answered
/// with their per-run defaults.
pub fn claim_script() -> Vec<Script> {
    vec![Script::LabelDefault, Script::LabelDefault]
}

/// The notebook walk run to its OURS end.
pub fn claim(board: &Board, store: &FileStore, anchors: &Path) -> (Claimed, Scripted) {
    let mut person = Scripted::new(claim_script());
    let outcome = claim::notebook(board, store, &mut person, &opts(anchors)).unwrap_or_else(|h| panic!("the claim halted: {h}\n{}", person.transcript.join("\n")));
    match outcome {
        ClaimOutcome::Ours(done) => (done, person),
        ClaimOutcome::Stranger { claimant } => panic!("a stranger's board: {claimant}"),
    }
}

/// The key files written under `dir`, by name.
pub fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).map(|rd| rd.filter_map(Result::ok).map(|e| e.path()).collect()).unwrap_or_default();
    v.sort();
    v
}

// ── THE WIRE TRANSCRIPT, re-driven: another hand's acts ──────────────────
//
// A "thief" or "another hand" in a test is the daemon's own helper's shape
// (`open_signed_session_as`, `hire`, the retire helpers of skepd's suite) run
// from the test over the board's raw frames — never a client ceremony.

use skep_client::address::parse_address;
use skep_client::board::{acked_addr, frames, Answer, KeySetAnswer, Opened, Scope, SessionBody, Token, T_ENROLL, T_RETIRE};
use skep_client::ceremony::deposit::next_content_ordinal;
use skep_client::person::{Abandoned, Confirmation, Consent, Destination, HandedPath, Import, Imported, KeptOrPlaced, LabelBox, Person, Public, Question, Retype, Retyped, Secret, Sheet, Statement};
use skep_client::sheet::KeyFile;
use skep_client::sign::{session_payload, sig_hex, signer_from_seed, RecordFrame, Signer};
use skep_identity::{canonical_record, entry_body_empty, entry_body_nullify, entry_frame, unit_span, ContentFreeOp, DocTerm, Enrollment, EntrySlot, LinkSlots, RecordEntry};
use skep_signature::HybridSigner;

/// A FULL signed session under `signer` for `principal`, as skepd's
/// `open_signed_session_as` opens one: the challenge, the v1 bytes signed,
/// the body posted.
pub fn wire_session(board: &Board, principal: u64, signer: &HybridSigner) -> Token {
    let challenge = board.challenge(principal).expect("challenge");
    let payload = session_payload(board.signed(), &challenge.nonce, principal, Scope::Full);
    let sig = sig_hex(&HybridSigner::sign(signer, &payload));
    match board.session_open(SessionBody::Signed { principal, nonce: &challenge.nonce, sig_hex: &sig, scope: Scope::Full }).expect("session") {
        Opened::Token(t) => t,
        other => panic!("the wire session answered {other:?}"),
    }
}

/// A credential record SIGNED at the record grade by `hand` (skepd's
/// `signed_atom`), inserted DECLARED at `home`'s next free content ordinal
/// and linked to `subject` under `ty` — the daemon's `hire` shape. Answers
/// the link's address, or the refusal's token.
fn wire_deposit<T: RecordEntry>(board: &Board, token: &Token, hand: &HybridSigner, home: &str, subject: &str, ty: &str, entries: &[T]) -> Result<String, String> {
    let term = board.board_term().expect("term").expect("H.1");
    let home_account = board.effective_owner(home).expect("owner").expect("owned").prefix;
    let sigless = canonical_record(entries, None);
    let alg = HybridSigner::public_key(hand).alg();
    let frame = RecordFrame { alg, board: term, home_account: &home_account, home, ty, to: &[subject], sigless: sigless.as_bytes() }.compose().expect("frame");
    let text = canonical_record(entries, Some(&sig_hex(&HybridSigner::sign(hand, &frame))));
    let (ordinal, as_of) = next_content_ordinal(board, Some(token), home).expect("ordinal");
    let Answer::Document(v) = board.op(Some(token), &frames::insert_atom(home, ordinal, &text, ty, as_of, None)).expect("insert") else { return Err("closed".into()) };
    let Some(atom) = acked_addr(&v).map(str::to_string) else { return Err(v.to_string()) };
    let Answer::Document(v) = board.op(Some(token), &frames::make_link(home, &[&atom], &[subject], ty, None)).expect("link") else { return Err("closed".into()) };
    acked_addr(&v).map(str::to_string).ok_or_else(|| v.to_string())
}

/// Another hand ENROLLS `entries` at `subject`, homed in `home`.
pub fn wire_enroll(board: &Board, token: &Token, hand: &HybridSigner, home: &str, subject: &str, entries: &[Enrollment]) -> Result<String, String> {
    wire_deposit(board, token, hand, home, subject, T_ENROLL, entries)
}

/// Another hand RETIRES `fps` at `subject`, homed in `home`.
pub fn wire_retire(board: &Board, token: &Token, hand: &HybridSigner, home: &str, subject: &str, fps: &[Fingerprint]) -> Result<String, String> {
    wire_deposit(board, token, hand, home, subject, T_RETIRE, fps)
}

/// A `delegate` from `token`'s session.
pub fn wire_delegate(board: &Board, token: &Token, new_prefix: &str, new_id: u64) -> Result<String, String> {
    let Answer::Document(v) = board.op(Some(token), &frames::delegate(new_prefix, new_id, None)).expect("delegate") else { return Err("closed".into()) };
    acked_addr(&v).map(str::to_string).ok_or_else(|| v.to_string())
}

/// `account`'s home minted from `token`'s SIGNED session under `signer`, as
/// the ceremonies mint one: `frames::create_home` carrying the `attest` over
/// the empty body, `doc` the account — a first mint from a signed session
/// is publish-class (PUB-6.43). Answers the home's address, or the refusal's
/// token.
pub fn wire_home(board: &Board, token: &Token, signer: &HybridSigner, account: &str) -> Result<String, String> {
    let term = board.board_term().expect("term").expect("H.1");
    let alg = HybridSigner::public_key(signer).alg();
    let parent = parse_address(account).expect("an address");
    let bytes = entry_frame(alg, term, &parent, DocTerm::One(&parent), &entry_body_empty(ContentFreeOp::CreateNewDocument));
    let mut frame = frames::create_home(account, None);
    frame["attest"] = serde_json::json!({"alg": alg, "sig": sig_hex(&HybridSigner::sign(signer, &bytes))});
    let Answer::Document(v) = board.op(Some(token), &frame).expect("mint") else { return Err("closed".into()) };
    acked_addr(&v).map(str::to_string).ok_or_else(|| v.to_string())
}

/// The retraction class's reserved ghost tumbler: the type slot of the link
/// a `nullify` deposits (`skep_links::retraction_tuple`).
const T_RETRACTION: &str = "1.1.0.1.0.1.0.1.5";

/// A `nullify` of `target` from `home`, sent from `token`'s SIGNED session
/// as `account` under `signer`, carrying the `attest` skepd's own composer
/// signs: the entry frame over the retraction link the write would deposit,
/// `(unit(home), unit(target), retraction)` (`entry_body_nullify`), `doc`
/// the home. A signed `nullify` into the published world meets the
/// write-path check ahead of the class (signed ops), so with its `attest`
/// the board's answer is the class's own. Answers the retraction's address,
/// or the refusal's document.
pub fn wire_nullify(board: &Board, token: &Token, signer: &HybridSigner, account: &str, home: &str, target: &str) -> Result<String, String> {
    let term = board.board_term().expect("term").expect("H.1");
    let alg = HybridSigner::public_key(signer).alg();
    let address = |a: &str| parse_address(a).expect("an address");
    let (from, to, ty) = ([unit_span(&address(home))], [unit_span(&address(target))], [unit_span(&address(T_RETRACTION))]);
    let body = entry_body_nullify(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) });
    let bytes = entry_frame(alg, term, &address(account), DocTerm::One(&address(home)), &body);
    let attest = serde_json::json!({"alg": alg, "sig": sig_hex(&HybridSigner::sign(signer, &bytes))});
    let frame = serde_json::json!({"op": "nullify", "home": home, "target": target, "attest": attest});
    let Answer::Document(v) = board.op(Some(token), &frame).expect("nullify") else { return Err("closed".into()) };
    acked_addr(&v).map(str::to_string).ok_or_else(|| v.to_string())
}

/// The set at `1.0.1` filled to the enrolled-set cap (16) from `token`'s
/// session under `hand`: fresh device keys, one record each.
pub fn fill_to_the_cap(board: &Board, token: &Token, hand: &HybridSigner) {
    let KeySetAnswer::Set(set) = board.key_set("1.0.1").expect("key_set") else { panic!("1.0.1 is no account") };
    for k in 20..20 + (16 - set.enrolled.len() as u8) {
        let filler = Enrollment::new(HybridSigner::public_key(&signer_from_seed(&[k; 32])).clone(), false, Some(format!("filler {k}"))).expect("a label");
        wire_enroll(board, token, hand, "1.0.1.0.1", "1.0.1", &[filler]).expect("a filler");
    }
}

/// Whether `token` is dead: a write under it answers `unauthenticated` with
/// the death signal.
pub fn token_dead(board: &Board, token: &Token) -> bool {
    matches!(board.op(Some(token), &frames::span_set("1.0.1.0.1")), Ok(Answer::Closed))
}

/// A device-key entry for a store key.
pub fn entry_of(file: &KeyFile, label: &str) -> Enrollment {
    Enrollment::new(file.public.clone(), false, Some(label.into())).expect("a label in the domain")
}

/// The store's one key file.
pub fn key_file(store: &FileStore, fp: &Fingerprint) -> KeyFile {
    store.load(&store.key_path(fp)).expect("the key file")
}

/// The anchor file under `anchors/<which>`, parsed.
pub fn anchor_file(anchors: &Path, which: &str) -> (PathBuf, KeyFile) {
    let files = files_in(&anchors.join(which));
    assert_eq!(files.len(), 1, "one anchor file under {which}");
    let file = KeyFile::parse(&std::fs::read(&files[0]).unwrap()).expect("an anchor file");
    (files[0].clone(), file)
}

/// THE HOOKED PERSON: the scripted person with a hand that acts at a moment
/// — `on_confirm` fires with the confirmation's index before it is answered,
/// `on_say` with every statement's rule and text — so a test can plant a
/// key between a walk's rounds, or pull a file from under its read-back.
pub struct Hooked {
    pub inner: Scripted,
    pub confirms: usize,
    pub on_confirm: Box<dyn FnMut(usize, &str)>,
    pub on_say: Box<dyn FnMut(&str, &str)>,
}

impl Hooked {
    pub fn new(script: Vec<Script>) -> Hooked {
        Hooked { inner: Scripted::new(script), confirms: 0, on_confirm: Box::new(|_, _| {}), on_say: Box::new(|_, _| {}) }
    }
}

impl Person for Hooked {
    fn say(&mut self, m: Public<Statement>) {
        (self.on_say)(m.0.rule, &m.0.text);
        self.inner.say(m);
    }
    fn label(&mut self, m: Public<LabelBox>) -> Result<String, Abandoned> {
        self.inner.label(m)
    }
    fn ask(&mut self, m: Public<Question>) -> Result<String, Abandoned> {
        self.inner.ask(m)
    }
    fn yes_no(&mut self, m: Public<Question>) -> Result<bool, Abandoned> {
        self.inner.yes_no(m)
    }
    fn sheet(&mut self, m: Secret<Sheet>) -> Result<(), Abandoned> {
        self.inner.sheet(m)
    }
    fn dismiss(&mut self) {
        self.inner.dismiss()
    }
    fn retype(&mut self, m: Secret<Retype>) -> Result<Retyped, Abandoned> {
        self.inner.retype(m)
    }
    fn destination(&mut self, m: Secret<Destination>) -> Result<PathBuf, Abandoned> {
        self.inner.destination(m)
    }
    fn confirm_typed(&mut self, m: Consent<Confirmation>) -> Result<String, Abandoned> {
        let i = self.confirms;
        self.confirms += 1;
        (self.on_confirm)(i, &m.0.text);
        self.inner.confirm_typed(m)
    }
    fn import(&mut self, m: Secret<Import>) -> Result<Imported, Abandoned> {
        self.inner.import(m)
    }
    fn kept_or_placed(&mut self, m: Secret<HandedPath>) -> Result<KeptOrPlaced, Abandoned> {
        self.inner.kept_or_placed(m)
    }
}

/// `Signer::fingerprint` on a hybrid signer, disambiguated.
pub fn fp_of(signer: &HybridSigner) -> Fingerprint {
    Signer::fingerprint(signer)
}

// ── THE SEARCH SUITES' BOARD ─────────────────────────────────────────────
//
// A claimed board in CLAIMED-PERMISSIVE mode, so bare sessions still write
// drafts on loopback and the claimant's bare session mints and fills the
// documents the index reads back; the claimant's device key opens the
// signed sessions the search half takes.

/// A BARE session as `principal` — the per-byte writes' door on a
/// permissive board.
pub fn bare(board: &Board, principal: u64) -> Token {
    match board.session_open(SessionBody::Bare { principal }).expect("bare session") {
        Opened::Token(t) => t,
        other => panic!("the bare bind answered {other:?}"),
    }
}

/// A new directory, in memory where the system has a folder there, else where any
/// other test has its own.
///
/// An export and an import have the disk hold each step before the next, some
/// hundred steps a run, and a test makes a run stop at every one of them: behind
/// other work on the disk that was minutes a test. What the tests ask is which
/// step comes before which and what is left where a run stops, and that is the
/// same wherever the folder stands.
fn folder_in_memory() -> TempDir {
    let memory = Path::new("/dev/shm");
    let made = if memory.is_dir() { tempfile::tempdir_in(memory) } else { tempfile::tempdir() };
    made.expect("tempdir")
}

/// A directory with a claimed board in it (`board`), no daemon at work over
/// it yet, the store whose device key claimed it (`store`) and the claim's
/// anchors (`anchors`), with that key's fingerprint.
///
/// It is a copy of one that [`a_claimed_board_is_started_again`] made
/// ([`seeded`]).
pub fn claimed_dir() -> (TempDir, FileStore, Fingerprint) {
    let dir = folder_in_memory();
    seeded::lay_made_by("common::a_claimed_board_is_started_again", dir.path());
    claimed_at(dir)
}

/// [`claimed_dir`] with a claim of its own, for a test that sets two boards
/// against each other.
pub fn claimed_dir_of_its_own() -> (TempDir, FileStore, Fingerprint) {
    let dir = folder_in_memory();
    claim_at(dir.path());
    claimed_at(dir)
}

/// Claims a board in `at`, which is to hold what [`claimed_dir`] answers.
fn claim_at(at: &Path) {
    let sd = spawn(&at.join("board"), true);
    let store = FileStore::open(at.join("store"));
    keygen(&store, "notebook");
    claim(&board(sd.port()), &store, &at.join("anchors"));
    seeded::note_where_it_was_claimed(at, &origin_of(sd.port()).to_string());
    sd.shutdown();
}

/// Starts a daemon over a claimed board laid in `dir`, a directory that holds
/// nothing yet, under `local_trust`: the daemon over its `board`, the store that
/// claimed it (`store`), said to have done so where it is served now, and that
/// store's key. The claim's anchors stand under `anchors`.
pub fn claimed_in(dir: &Path, local_trust: bool) -> (Skepd, FileStore, Fingerprint) {
    seeded::lay_made_by("common::a_claimed_board_is_started_again", dir);
    let sd = spawn(&dir.join("board"), local_trust);
    seeded::claimed_at(dir, &dir.join("store"), &dir.join("anchors"), &origin_of(sd.port()).to_string());
    let store = FileStore::open(dir.join("store"));
    let fp = store.load(&store.list().expect("the store's keys")[0].path).expect("the device key").fingerprint;
    (sd, store, fp)
}

fn claimed_at(dir: TempDir) -> (TempDir, FileStore, Fingerprint) {
    let store = FileStore::open(dir.path().join("store"));
    let keys = store.list().expect("the store's keys");
    assert_eq!(keys.len(), 1, "the one key that claimed the board");
    let fp = store.load(&keys[0].path).expect("the device key").fingerprint;
    (dir, store, fp)
}

/// A claimed board is started again, at another port, and its key opens a
/// session there.
///
/// It is also the test that makes the board of [`claimed_dir`].
#[test]
fn a_claimed_board_is_started_again() {
    if let Some(at) = seeded::made_at() {
        return claim_at(&at);
    }
    let (_dir, _sd, board, _, session, token, _) = claimed_and_signed_in(1);
    assert!(matches!(board.op(Some(&token), &frames::span_set("1.0.1.0.1")), Ok(Answer::Document(_))));
    session.close().expect("it closes");
}

/// A claimed permissive board over a fresh directory, the device key's
/// content session open on it as `principal`, that session's token and the
/// claimant's bare token, made in that order.
///
/// The board is leaked, so that the session can borrow it for the rest of
/// the test. Bound in the order answered, the session closes first, then
/// the daemon stops, and the directory goes last.
pub fn claimed_and_signed_in(principal: u64) -> (TempDir, Skepd, &'static Board, HybridSigner, Session<'static>, Token, Token) {
    let (dir, store, fp) = claimed_dir();
    let sd = spawn(&dir.path().join("board"), true);
    let board: &'static Board = Box::leak(Box::new(board(sd.port())));
    let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
    let session = handshake(board, Scope::Content, &device, principal, Site::Session).expect("a content session");
    let token = session.token().clone();
    let bare_token = bare(board, principal);
    (dir, sd, board, device, session, token, bare_token)
}

/// `create_new_document` into `account` from `token`'s session — a private
/// draft, or a published document with `published`; the minted address.
pub fn mint(board: &Board, token: &Token, account: &str, published: bool) -> String {
    let mut frame = serde_json::json!({"op": "create_new_document", "account": account});
    if published {
        frame["published"] = Value::Bool(true);
    }
    let Answer::Document(v) = board.op(Some(token), &frame).expect("mint") else { panic!("closed") };
    acked_addr(&v).unwrap_or_else(|| panic!("the mint was refused: {v}")).to_string()
}

/// The document state a burst frame built here is typed against (skep #442):
/// the `as_of` of a read of `doc` made now — its span set, the read a
/// writer places its text against — which is the board's committed head.
pub fn typed_at(board: &Board, token: &Token, doc: &str) -> u64 {
    let Answer::Document(v) = board.op(Some(token), &frames::span_set(doc)).expect("the span set read") else { panic!("closed") };
    v["as_of"].as_u64().unwrap_or_else(|| panic!("the read names where it sits: {v}"))
}

/// `insert` of `text` PER-BYTE at content ordinal `ordinal` of `doc` — the
/// `str` form, one single-byte value per byte (wire.md §Value encodings) —
/// as the budgets suite feeds its board; the ack's position.
pub fn insert_text(board: &Board, token: &Token, doc: &str, ordinal: u64, text: &str) -> u64 {
    let as_of = typed_at(board, token, doc);
    let frame = serde_json::json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": ordinal.to_string()}, "values": [text], "as_of": as_of});
    let Answer::Document(v) = board.op(Some(token), &frame).expect("insert") else { panic!("closed") };
    skep_client::board::acked_at(&v).unwrap_or_else(|| panic!("the insert was refused: {v}"))
}

/// A grant-typed link in `home_doc1` from `token`'s SIGNED session: `from`
/// the content prefix, `to` the grantee account — or every bound principal
/// where `None` (wire.md §The read predicate). The link's address, or the
/// refusal.
pub fn wire_grant(board: &Board, token: &Token, home_doc1: &str, from: &str, to: Option<&str>) -> Result<String, String> {
    let to: Vec<&str> = to.into_iter().collect();
    let Answer::Document(v) = board.op(Some(token), &frames::make_link(home_doc1, &[from], &to, T_GRANT, None)).expect("grant") else { return Err("closed".into()) };
    acked_addr(&v).map(str::to_string).ok_or_else(|| v.to_string())
}

/// The GRANTS class type address (wire.md §The read predicate).
pub const T_GRANT: &str = "1.1.0.1.0.1.0.3.90";

/// A sub-account of the claimant's delegated and keyed: `1.0.1.<n>` minted
/// from the claimant's session and its first key — `signer` — enrolled by
/// the claimant's ANCHOR, a handoff's genesis homed in the claimant's doc 1
/// (AUTH-5.90; the recovery suite's shape). Answers the new account.
pub fn keyed_sub_account(board: &Board, anchors: &Path, owner: &HybridSigner, n: u64, new_id: u64, signer: &HybridSigner, label: &str) -> String {
    let account = format!("1.0.1.{n}");
    let as_owner = wire_session(board, 1, owner);
    wire_delegate(board, &as_owner, &account, new_id).expect("delegated");
    board.session_close(&as_owner).unwrap();
    let (_, anchor) = anchor_file(anchors, "a");
    let anchor = anchor.signer();
    let as_anchor = wire_session(board, 1, &anchor);
    let entry = Enrollment::new(HybridSigner::public_key(signer).clone(), false, Some(label.into())).expect("a label");
    wire_enroll(board, &as_anchor, &anchor, "1.0.1.0.1", &account, &[entry]).expect("the genesis");
    board.session_close(&as_anchor).unwrap();
    account
}

// ── ANOTHER ACCOUNT's OVERSIZED LINK ─────────────────────────────────────
//
// Any account on a board may write a link in a published document of its own
// whose type, ends and count of addresses are its to choose. The board takes
// it as an ordinary link where its type is not exactly a credential's.

/// The daemon, waited on for as long as a build with no optimisation takes
/// over a frame of megabytes, on a machine with other work: the client's own
/// dialer gives up after ten seconds.
///
/// `past` is whether it is asked for a past state. Where it is not, every read
/// of one is answered as by a board that keeps none, its history reclaimed to
/// its head, so a walk goes by the keys' labels alone and is spared the
/// bisection of each record's position over a journal that holds such frames.
pub struct Patient {
    pub past: bool,
}

/// A board at `sd`'s port over [`Patient`].
pub fn patient_board(port: u16, past: bool) -> Board {
    Board::new(origin_of(port), Patient { past })
}

impl Dialer for Patient {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        use std::io::Write;
        if req.path == "/op-at" && !self.past {
            return Ok(Response { status: 410, headers: Headers::default(), body: br#"{"error":"history_reclaimed","floor":1000000}"#.to_vec() });
        }
        let io = |e: std::io::Error| DialError::Io(e.to_string());
        let mut stream = std::net::TcpStream::connect((origin.dial_host(), origin.port())).map_err(io)?;
        stream.set_read_timeout(Some(Duration::from_secs(240))).map_err(io)?;
        let mut head = format!("{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nContent-Length: {}\r\n", req.method.as_str(), req.path, origin.dial_host(), origin.port(), req.body.len());
        for (name, value) in &req.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        stream.write_all(format!("{head}\r\n").as_bytes()).and_then(|()| stream.write_all(&req.body)).map_err(io)?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).map_err(io)?;
        let end = answer.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| DialError::Response("no head".into()))?;
        let head = String::from_utf8_lossy(&answer[..end]).into_owned();
        let mut lines = head.lines();
        let status = lines.next().and_then(|line| line.split(' ').nth(1)).and_then(|code| code.parse().ok()).ok_or_else(|| DialError::Response("no status".into()))?;
        let headers = Headers(lines.filter_map(|line| line.split_once(':')).map(|(name, value)| (name.trim().to_string(), value.trim().to_string())).collect());
        Ok(Response { status, headers, body: answer.split_off(end + 4) })
    }

    fn stream(&self, _: &Origin, _: &RequestHead, _: &mut dyn Read, _: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        unreachable!("no walk here streams")
    }
}

/// As many addresses as one end of a link holds, each so long that no answer
/// carries the value of a link that names them all: 100 components and some
/// 1,950 characters apiece, which is a frame of eight megabytes.
pub fn long_addresses() -> Vec<String> {
    let run = format!("{}.", "1".repeat(19)).repeat(92);
    (0..frames::MAX_WIRE_LIST).map(|k| format!("1.0.1.0.1.0.1.{run}{}", 10_000 + k)).collect()
}

/// A link of `from`, `to` and the types `ty`, homed in `home`, from `token`'s
/// SIGNED session as `account` under `signer`: a `make_link` in the address
/// form carrying the `attest` a link into a published document carries (the
/// entry frame over its slots). Answers the link's address with the frame's
/// length as sent, or the refusal's document.
#[allow(clippy::too_many_arguments)] // the board, the session, the hand, the home and the link's own slots
pub fn wire_link(board: &Board, token: &Token, signer: &HybridSigner, account: &str, home: &str, from: &[String], to: &[String], ty: &[String]) -> Result<(String, usize), String> {
    let term = board.board_term().expect("term").expect("H.1");
    let alg = HybridSigner::public_key(signer).alg();
    let address = |a: &str| parse_address(a).expect("an address");
    let spans = |end: &[String]| end.iter().map(|a| unit_span(&address(a))).collect::<Vec<_>>();
    let (from_spans, to_spans, ty_spans) = (spans(from), spans(to), spans(ty));
    let body = skep_identity::entry_body_make_link(LinkSlots { from: EntrySlot(&from_spans), to: EntrySlot(&to_spans), ty: EntrySlot(&ty_spans) });
    let bytes = entry_frame(alg, term, &address(account), DocTerm::One(&address(home)), &body);
    let attest = serde_json::json!({"alg": alg, "sig": sig_hex(&HybridSigner::sign(signer, &bytes))});
    let frame = serde_json::json!({"op": "make_link", "home": home, "from": {"addrs": from}, "to": {"addrs": to}, "ty": {"addrs": ty}, "attest": attest});
    let sent = frame.to_string().len();
    let Answer::Document(v) = board.op(Some(token), &frame).expect("the link") else { return Err("closed".into()) };
    acked_addr(&v).map(|link| (link.to_string(), sent)).ok_or_else(|| v.to_string())
}

/// The types of the links another account writes over a person's records, each
/// beside the type whose search answers it: one beneath the enrollment's, the
/// enrollment's beside another, and one beneath the retirement's.
pub fn types_beside_a_credentials() -> [(&'static str, Vec<String>); 3] {
    [(T_ENROLL, vec![format!("{T_ENROLL}.1")]), (T_ENROLL, vec![T_ENROLL.to_string(), "1.1.0.1.0.1.0.3.12".to_string()]), (T_RETIRE, vec![format!("{T_RETIRE}.1")])]
}

/// ANOTHER ACCOUNT's heavy links, one of each of `types`
/// ([`types_beside_a_credentials`]), each naming `subject` as a credential
/// record's link does, with [`long_addresses`] as its `from`. They are written
/// by the account `1.0.1.<n>`, delegated and keyed for it, from its own signed
/// session into its own published home.
///
/// The premise is asserted here: that search answers the link, and the board
/// refuses the link's own read for its weight.
pub fn plant_heavy_links(board: &Board, anchors: &Path, owner: &HybridSigner, n: u64, subject: &str, types: &[(&'static str, Vec<String>)]) {
    let stranger = signer_from_seed(&[200 + n as u8; 32]);
    let id = 5_000 + n;
    let account = keyed_sub_account(board, anchors, owner, n, id, &stranger, "another's");
    let token = wire_session(board, id, &stranger);
    let home = wire_home(board, &token, &stranger, &account).expect("the other account's own home");
    let from = long_addresses();
    // Each is signed and judged over megabytes, so they go side by side.
    std::thread::scope(|scope| {
        let (token, stranger, account, home, from) = (&token, &stranger, &account, &home, &from);
        for (searched, ty) in types {
            scope.spawn(move || {
                let (link, sent) = wire_link(board, token, stranger, account, home, from, &[subject.to_string()], ty).unwrap_or_else(|refused| panic!("the board takes no link typed {ty:?}: {refused}"));
                let found = board.guest(&frames::find_links_ftt(searched, subject)).expect("the search");
                assert!(found["addrs"].as_array().is_some_and(|addrs| addrs.iter().any(|a| *a == link)), "the premise: a search for {subject}'s records finds {link}: {found}");
                assert_too_heavy(board, &link);
                println!("MEASURE a link typed {ty:?}: {sent} bytes sent, its `from` {} bytes of an answer", value_bytes(from));
            });
        }
    });
    board.session_close(&token).expect("the close");
}

/// The premise of an oversized link: the board refuses its read, alone, for
/// its weight.
pub fn assert_too_heavy(board: &Board, link: &str) {
    let read = board.guest(&frames::read_link(&[link])).expect("the link's read");
    assert_eq!((read["resp"].as_str(), read["code"].as_str()), (Some("rejected"), Some("too_many_items")), "the premise: no answer carries {link}");
}

/// The bytes the spans of `end` take in a `read_link` answer.
fn value_bytes(end: &[String]) -> usize {
    end.iter().map(|a| frames::unit_span(a)[0].to_string().len() + 1).sum()
}

// ── THE CONSOLE SUITE's HANDS ────────────────────────────────────────────
//
// A request is written by an intake home's own hand and a policy version by
// the door's, each re-driven here over the board's raw frames — never the
// console's own compositions, which are the suite's subject.

/// A registration record — `body`, the row's canonical text with no `sig` —
/// SIGNED at the record grade by `hand` for a deposit homed in `home`, typed
/// `ty` and naming `to`, then inserted declared and linked: skepd's
/// `deposit_registry_record`, for a row of the registration kind. Answers
/// the link's address, or the refusal's document.
pub fn wire_registration(board: &Board, token: &Token, hand: &HybridSigner, home: &str, ty: &str, to: &[&str], body: &str) -> Result<String, String> {
    let kind = skep_registry::RegistrationKind::at(&parse_address(ty).expect("a type address")).expect("a body-bearing registration row");
    let record = skep_registry::parse_registration(kind, body.as_bytes()).map_err(|refusal| format!("no record of the row: {refusal}"))?;
    let term = board.board_term().expect("term").expect("H.1");
    let home_account = board.effective_owner(home).expect("owner").expect("owned").prefix;
    let sigless = record.canonical_sigless();
    let alg = HybridSigner::public_key(hand).alg();
    let frame = RecordFrame { alg, board: term, home_account: &home_account, home, ty, to, sigless: sigless.as_bytes() }.compose().expect("frame");
    let text = skep_registry::encode_registration(&record.body, Some(&sig_hex(&HybridSigner::sign(hand, &frame))));
    let (ordinal, as_of) = next_content_ordinal(board, Some(token), home).expect("ordinal");
    let Answer::Document(v) = board.op(Some(token), &frames::insert_atom(home, ordinal, &text, ty, as_of, None)).expect("insert") else { return Err("closed".into()) };
    let Some(atom) = acked_addr(&v).map(str::to_string) else { return Err(v.to_string()) };
    let Answer::Document(v) = board.op(Some(token), &frames::make_link(home, &[&atom], to, ty, None)).expect("link") else { return Err("closed".into()) };
    acked_addr(&v).map(str::to_string).ok_or_else(|| v.to_string())
}

/// A BINDING written as another console writes one: the canonical body
/// signed at the record grade by `hand`, inserted declared and linked from
/// `token`'s session into `home`. Answers the link's address.
pub fn wire_binding(board: &Board, token: &Token, hand: &HybridSigner, home: &str, prefix: &str, account: Option<&str>, replaces: Option<&str>) -> Result<String, String> {
    let ty = skep_registry::t_binding().to_string();
    let body = skep_registry::Body::Binding(skep_registry::Binding { prefix: parse_address(prefix).expect("a prefix"), replaces: replaces.map(|r| parse_address(r).expect("an address")) });
    let term = board.board_term().expect("term").expect("H.1");
    let home_account = board.effective_owner(home).expect("owner").expect("owned").prefix;
    let to: Vec<&str> = account.into_iter().collect();
    let sigless = skep_registry::encode(&body, None);
    let alg = HybridSigner::public_key(hand).alg();
    let frame = RecordFrame { alg, board: term, home_account: &home_account, home, ty: &ty, to: &to, sigless: sigless.as_bytes() }.compose().expect("frame");
    let text = skep_registry::encode(&body, Some(&sig_hex(&HybridSigner::sign(hand, &frame))));
    let (ordinal, as_of) = next_content_ordinal(board, Some(token), home).expect("ordinal");
    let Answer::Document(v) = board.op(Some(token), &frames::insert_atom(home, ordinal, &text, &ty, as_of, None)).expect("insert") else { return Err("closed".into()) };
    let Some(atom) = acked_addr(&v).map(str::to_string) else { return Err(v.to_string()) };
    let Answer::Document(v) = board.op(Some(token), &frames::make_link(home, &[&atom], &to, &ty, None)).expect("link") else { return Err("closed".into()) };
    acked_addr(&v).map(str::to_string).ok_or_else(|| v.to_string())
}

/// ANY WORDS published as the next version of `door`'s policy document, by
/// the raw frames — the document created where it is absent, a draft staged
/// from it, `words` inserted as text, and the draft's new words published
/// off the head — so a suite can stand a version the policy command refuses
/// to write: one that does not parse. `atom` writes the words as ONE
/// composite value in the text's place. Answers the version's address.
pub fn wire_policy_version(board: &Board, token: &Token, signer: &HybridSigner, door: &str, words: &str, atom: bool) -> Result<String, String> {
    use skep_identity::{entry_body_publication, entry_body_publish, ShotBase, ShotSegmentPiece};
    let document = format!("{door}.0.5");
    let term = board.board_term().expect("term").expect("H.1");
    let alg = HybridSigner::public_key(signer).alg();
    let address = |a: &str| parse_address(a).expect("an address");
    let attest = |doc: &str, body: &skep_identity::EntryBody| {
        let bytes = entry_frame(alg, term, &address(door), DocTerm::One(&address(doc)), body);
        serde_json::json!({"alg": alg, "sig": sig_hex(&HybridSigner::sign(signer, &bytes))})
    };
    let sent = |frame: &Value| -> Result<Value, String> {
        match board.op(Some(token), frame).expect("the op") {
            Answer::Document(v) => Ok(v),
            Answer::Closed => Err("closed".into()),
        }
    };
    let acked = |v: Value| acked_addr(&v).map(str::to_string).ok_or_else(|| v.to_string());
    let created = frames::create_well_known_document(door, 5, Some(attest(&document, &entry_body_empty(ContentFreeOp::CreateWellKnownDocument))), None);
    acked(sent(&created)?)?;
    let draft = acked(sent(&frames::stage(&document, None))?)?;
    let staged = sole(&sent(&frames::doc_metadata(&[&draft]))?);
    let base = staged["base"].as_str().filter(|base| *base != document).map(str::to_string);
    let copied: u64 = staged["base_copied"].as_str().and_then(|n| n.parse().ok()).unwrap_or(0);
    let (ordinal, as_of) = next_content_ordinal(board, Some(token), &draft).expect("ordinal");
    let insert = if atom { frames::insert_plain_atom(&draft, ordinal, words, as_of, None) } else { frames::insert_text(&draft, ordinal, words, as_of, None) };
    let first = acked(sent(&insert)?)?;
    let values: Vec<&[u8]> = if atom { vec![words.as_bytes()] } else { words.as_bytes().chunks(1).collect() };
    let base_address = base.as_deref().map(address);
    let shot_base = base_address.as_ref().map(|member| ShotBase { member, extent: copied });
    let body = entry_body_publication(entry_body_publish(values.iter().map(|value| ShotSegmentPiece::Value(value)), shot_base), &[]);
    let judged = judged_values(&values, vec![frames::shot_ispan(&draft, &first, values.len() as u64)]);
    let frame = frames::publication(&frames::PublishFrame {
        judged: &judged,
        members: frames::PublishMembers {
            doc: Some(&document),
            draft: Some(&draft),
            base: base.as_deref().map(|member| (member, copied)),
            ..frames::PublishMembers::default()
        },
        attest: Some(attest(&document, &body)),
        id: None,
    });
    acked(sent(&frame)?)
}
