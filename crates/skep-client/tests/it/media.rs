//! Files sent to the running board and fetched back by `skep_client::media`:
//! what a send asks and in what order, a line cut under it, a limit that
//! refuses it as it is written, and the files its account has standing; then
//! the upload's whole vector set, `uploads.json`, played by the module's own
//! acts as the daemon's suite plays it by raw requests.

use std::collections::{BTreeSet, HashMap};
use std::io::{Cursor, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use skep_cell::Cell;
use skep_client::address::parse_address;
use skep_client::board::frames;
use skep_client::board::{acked_addr, Answer, Board, Rejection, Token};
use skep_client::media::fetch::{FetchFault, Fetcher};
use skep_client::media::upload::{self, ActFault, Deposits, LimitSource, Resumed, Scope, SendFault, Sender, Upload, UploadId, Why};
use skepd::{MediaOptions, Skepd};
use tempfile::TempDir;

use crate::common::{bare, board, claim, claimed_and_signed_in, keygen, mint, origin_of, spawn_with, typed_at, watched_board, wire_delegate, Cut, Exchange, Shared};

const ACCOUNT: &str = "1.0.1";
const MIB: usize = 1 << 20;

/// `n` bytes from `seed`: SplitMix64's, as the vector set's bodies are made.
fn seeded(n: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 8);
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    while out.len() < n {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes());
    }
    out.truncate(n);
    out
}

fn cell_of(file: &[u8]) -> Cell {
    Cell { hash: *blake3::hash(file).as_bytes(), size: file.len() as u64 }
}

fn hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../skepd/tests/it/fixtures/media/uploads.json");
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))).expect("the set is JSON")
}

/// A claimed board, its owner's session, and a dialer over it that is watched.
struct Rig {
    board: Board,
    log: Shared<Exchange>,
    cuts: Shared<Cut>,
    token: Token,
    daemon: Skepd,
    dir: TempDir,
}

impl Rig {
    fn new() -> Rig {
        let (dir, daemon, _, _, session, _, token) = claimed_and_signed_in(1);
        drop(session);
        let (board, log, cuts) = watched_board(origin_of(daemon.port()));
        Rig { board, log, cuts, token, daemon, dir }
    }

    fn send(&self, file: &[u8]) -> Result<Cell, SendFault> {
        Sender::new(&self.board, &self.token)?.send(&mut Cursor::new(file), file.len() as u64)
    }

    fn deposits(&self) -> Deposits {
        upload::deposits(&self.board, Some(&self.token)).expect("the deposit read")
    }

    /// Returns the requests made since the last call.
    fn asked(&self) -> Vec<Exchange> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }

    /// Places `value` alone in a new draft, and returns its permanent address.
    fn place(&self, value: &str) -> String {
        let draft = mint(&self.board, &self.token, ACCOUNT, false);
        let frame = frames::insert_plain_atom(&draft, 1, value, typed_at(&self.board, &self.token, &draft), None);
        let Answer::Document(v) = self.board.op(Some(&self.token), &frame).expect("the insert") else { panic!("closed") };
        acked_addr(&v).unwrap_or_else(|| panic!("the door refused: {v}")).to_string()
    }

    /// Where the board keeps the file of `cell`.
    fn kept(&self, cell: &Cell) -> PathBuf {
        self.dir.path().join("board/blobs/blake3").join(hex(&cell.hash))
    }
}

/// An exchange's method, and what it was asked at past the family's path: the
/// upload's identifier is `<id>`.
fn word(exchange: &Exchange) -> String {
    let (method, path) = exchange.line.split_once(' ').unwrap();
    match path.strip_prefix("/blob/upload/") {
        Some(rest) => format!("{method} <id>{}", &rest[32..]),
        None => format!("{method} {path}"),
    }
}

fn words(log: &[Exchange]) -> Vec<String> {
    log.iter().map(word).collect()
}

// ── the send ──────────────────────────────────────────────────────────────

/// A send asks the board's word on uploads, creates its upload with no body,
/// and sends the bytes only once it holds the identifier, by one resume from
/// the start whose body is not called JSON: a file of a few bytes, one of
/// several MiB and one of none alike. The cell it answers is one the board's
/// own door takes, and the file then counts as used and no longer as pending.
#[test]
fn a_file_is_sent_in_two_steps_and_its_cell_is_one_the_door_takes() {
    let rig = Rig::new();
    for (k, file) in [b"hello".to_vec(), seeded(3 * MIB, 1), Vec::new()].iter().enumerate() {
        rig.asked();
        let cell = rig.send(file).unwrap_or_else(|fault| panic!("a file of {}: {fault}", file.len()));
        assert_eq!(cell, cell_of(file));
        let log = rig.asked();
        assert_eq!(log[1].body, 0, "no byte goes with the creation");
        assert_eq!(words(&log), ["GET /health".to_string(), format!("POST /blob/upload?length={}", file.len()), "PATCH <id>?offset=0".into()]);
        assert_eq!(log[2].body, file.len() as u64, "the whole of the file goes by the one resume");
        let id = log[1].answer["upload"].as_str().expect("the creation answers the identifier");
        assert!(log[2].line.contains(id), "the bytes go to the upload it named");
        if !file.is_empty() {
            assert_eq!(log[2].types, ["application/octet-stream"]);
        }

        // Sent and not placed, it is found by its hash and its size.
        let read = rig.deposits();
        let found = read.find(&cell).expect("the file stands among the account's");
        assert!(!found.lapsed && found.expires > 0);
        assert_eq!((read.uploads.len(), read.pending), (0, file.len() as u64), "file {k}");
        assert_eq!(read.limit, LimitSource::Default, "no one wrote a limit");
        assert_eq!(read.room(), read.per_account.map(|limit| limit - read.base - read.pending));
        let before = read.base;
        rig.place(&skep_cell::encode(&cell));
        let read = rig.deposits();
        assert_eq!((read.base, read.pending), (before + file.len() as u64, 0), "its cell placed");
    }
}

/// Every resume after the first states an offset the board named: at the
/// progress read, which the send asks as soon as a line breaks, or in the
/// refusal of a resume that came before the board had settled the last one.
#[test]
fn a_line_cut_in_mid_body_is_taken_up_where_the_board_says() {
    let rig = Rig::new();
    let file = seeded(5 * MIB, 2);
    // Another hand's upload of the same length stands, and this send does not
    // hold its identifier.
    let standing = upload::create(&rig.board, Some(&rig.token), file.len() as u64).expect("a creation");
    rig.asked();
    // More is read off the file than reaches the board, both times.
    rig.cuts.lock().unwrap().extend([Cut::Body { taken: 4 * MIB, passed: 2 * MIB + 77 }, Cut::Body { taken: MIB, passed: MIB / 2 }]);
    assert_eq!(rig.send(&file), Ok(cell_of(&file)));
    let log = rig.asked();
    let asked = words(&log);
    assert_eq!(asked[..3], ["GET /health".to_string(), format!("POST /blob/upload?length={}", file.len()), "PATCH <id>?offset=0".into()]);
    assert_eq!(asked[3], "GET <id>", "a line that broke is asked about first: {asked:?}");
    assert_eq!(asked.iter().filter(|word| word.starts_with("POST")).count(), 1, "{asked:?}");
    let mut named = Vec::new();
    let mut past_nothing = false;
    for exchange in &log[3..] {
        match exchange.line.rsplit_once("?offset=") {
            Some((_, stated)) => {
                let stated: u64 = stated.parse().unwrap();
                assert!(named.contains(&stated), "the resume states {stated}, which the board never named: {named:?}");
                past_nothing |= stated > 0;
            }
            None => assert_eq!(exchange.status, Some(200)),
        }
        named.extend(exchange.answer["offset"].as_u64());
    }
    assert!(past_nothing, "what had arrived was not sent again: {asked:?}");

    let read = rig.deposits();
    assert!(read.find(&cell_of(&file)).is_some(), "the board has the file whole");
    assert_eq!(read.uploads, [standing], "the other's upload is as it stood");
}

/// A finish whose answer is lost is no lost file: the board knows the upload
/// no longer, the file stands among the account's deposits, and nothing is
/// sent again.
#[test]
fn a_finish_whose_answer_is_lost_is_found_among_the_deposits() {
    let rig = Rig::new();
    rig.cuts.lock().unwrap().push(Cut::Answer);
    let file = seeded(MIB, 4);
    assert_eq!(rig.send(&file), Ok(cell_of(&file)));
    let asked = words(&rig.asked());
    assert_eq!(asked, ["GET /health".to_string(), format!("POST /blob/upload?length={MIB}"), "PATCH <id>?offset=0".into(), "GET <id>".into(), "GET /blob/upload".into()]);
}

/// A limit that fires as the body is written is heard as that refusal, with
/// its scope and that the upload was ended, over the plain dialer and the
/// daemon's own socket: never as a line that broke, and nothing is sent again.
#[test]
fn a_refusal_given_while_the_body_is_written_is_heard() {
    let rig = Rig::new();
    rig.daemon.daemon().install_media_limits(None, Some(MIB as u64), None, None, None).expect("the limits");
    let fault = rig.send(&seeded(8 * MIB, 3)).unwrap_err();
    let SendFault::Refused(refusal) = &fault else { panic!("the board's refusal: {fault:?}") };
    let Why::DepositRefused { scope: Scope::Venue, ended: true, offset } = refusal.why else { panic!("the venue's limit: {refusal:?}") };
    assert!(offset <= MIB as u64);
    assert_eq!(words(&rig.asked()), ["GET /health".to_string(), format!("POST /blob/upload?length={}", 8 * MIB), "PATCH <id>?offset=0".into()]);
    let read = rig.deposits();
    assert_eq!((read.uploads.len(), read.pending), (0, 0), "nothing of it is kept");
}

/// A board started with its uploads closed says so in its health, and is
/// asked for nothing else.
#[test]
fn a_board_that_takes_no_uploads_is_asked_for_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut media = MediaOptions::default();
    media.uploads = false;
    let daemon = spawn_with(dir.path(), true, media);
    let (board, log, _) = watched_board(origin_of(daemon.port()));
    let token = Token::parse(&"a".repeat(32)).unwrap();
    assert_eq!(Sender::new(&board, &token).err(), Some(SendFault::Closed));
    assert_eq!(words(&log.lock().unwrap()), ["GET /health"]);
}

// ── the fetch ─────────────────────────────────────────────────────────────

/// A file sent comes back byte for byte by the address of its cell. What the
/// board cannot give, and what is no file, is each told by its own name: a
/// guest at a draft's cell, a blind document's cell, a value that is no cell,
/// an address that holds nothing, a file altered in the board's store and one
/// gone from it.
#[test]
fn a_file_sent_comes_back_whole_and_each_that_does_not_says_why() {
    let rig = Rig::new();
    let file = seeded(2 * MIB + 5, 5);
    let cell = rig.send(&file).expect("sent");
    let at = rig.place(&skep_cell::encode(&cell));
    let fetch = |token: Option<&Token>, at: &str| {
        let mut into = Vec::new();
        Fetcher::new(&rig.board, token).fetch(&parse_address(at).expect("an address"), &cell, &mut into).map(|()| into)
    };
    let owner = Some(&rig.token);
    assert!(fetch(owner, &at).expect("the file") == file, "byte for byte");
    assert_eq!(fetch(None, &at), Err(FetchFault::Withheld));
    let blind = skep_cell::blind::encode(&skep_cell::blind::BlindCell { commitment: [7; 32] });
    assert_eq!(fetch(owner, &rig.place(&blind)), Err(FetchFault::BlindCell));
    let words = rig.place("words, and no cell");
    assert_eq!(fetch(owner, &words), Err(FetchFault::NotACell));
    let (chain, last) = words.rsplit_once('.').unwrap();
    assert_eq!(fetch(owner, &format!("{chain}.{}", last.parse::<u64>().unwrap() + 100)), Err(FetchFault::NoValue));
    let other = cell_of(b"another file");
    assert_eq!(Fetcher::new(&rig.board, owner).fetch(&parse_address(&at).unwrap(), &other, &mut Vec::new()), Err(FetchFault::OtherLength { declared: cell.size, size: other.size }));

    let kept = rig.kept(&cell);
    let mut altered = file;
    altered[MIB] ^= 1;
    std::fs::write(&kept, &altered).expect("the board's copy");
    assert_eq!(fetch(owner, &at), Err(FetchFault::Damaged));
    std::fs::remove_file(&kept).expect("the board's copy");
    assert_eq!(fetch(owner, &at), Err(FetchFault::Missing));
}

// ── the vector set ────────────────────────────────────────────────────────

/// A step's body: a string's bytes, seeded ones, or none.
fn body_of(v: &Value) -> Vec<u8> {
    match v {
        Value::Null => Vec::new(),
        Value::String(text) => text.as_bytes().to_vec(),
        seed => seeded(seed["bytes"].as_u64().expect("bytes") as usize, seed["seed"].as_u64().expect("a seed")).split_off(seed["from"].as_u64().unwrap_or(0) as usize),
    }
}

/// One raw request on a socket of the test's own, every write error passed
/// over: a creation that carries its body, and a request no client makes.
fn raw(port: u16, method: &str, path: &str, token: Option<&Token>, body: &[u8]) -> (u16, Value) {
    let mut stream = open(port, method, path, token, body.len());
    let _ = stream.write_all(body);
    answer(stream)
}

fn open(port: u16, method: &str, path: &str, token: Option<&Token>, declared: usize) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(60))).expect("a bound");
    let session = token.map(|token| format!("Skepd-Session: {}\r\n", token.as_str())).unwrap_or_default();
    let _ = stream.write_all(format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {declared}\r\n{session}\r\n").as_bytes());
    stream
}

fn answer(mut stream: TcpStream) -> (u16, Value) {
    let _ = stream.shutdown(Shutdown::Write);
    let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
    // A reset after the answer ends it as a close does.
    while let Ok(n @ 1..) = stream.read(&mut buf) {
        got.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8(got).expect("the family answers text");
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no answer: {text:?}"));
    (head.split(' ').nth(1).and_then(|status| status.parse().ok()).expect("a status"), serde_json::from_str(body).unwrap_or(Value::Null))
}

fn record(upload: &Upload) -> Value {
    json!({"upload": upload.id.as_str(), "offset": upload.offset, "length": upload.length, "expires": upload.expires})
}

/// What an act of the module's answered, each figure as the module read it,
/// under the names the set gives them.
fn told<T>(answer: Result<T, ActFault>, said: impl Fn(T) -> Value) -> Value {
    let refusal = match answer {
        Ok(answer) => return said(answer),
        Err(ActFault::Refused(refusal)) => refusal,
        Err(fault) => panic!("no answer: {fault}"),
    };
    let named = |name: &str| json!({"error": name, "detail": refusal.detail});
    match refusal.why {
        Why::MalformedBlob => named("malformed_blob"),
        Why::UploadRefused => named("upload_refused"),
        Why::NoUpload => named("no_upload"),
        Why::UploadHeld => named("upload_held"),
        Why::UploadOffset { offset } => json!({"error": "upload_offset", "offset": offset}),
        Why::UploadLength => named("upload_length"),
        Why::PayloadTooLarge => named("payload_too_large"),
        Why::DepositRefused { scope, ended, offset } => {
            let scope = match scope {
                Scope::Own => "own",
                Scope::Venue => "venue",
                Scope::Floor => "floor",
                Scope::Standing => "standing",
            };
            json!({"error": "deposit_refused", "scope": scope, "ended": ended, "offset": offset, "detail": refusal.detail})
        }
        Why::BlobIo => named("blob_io"),
        Why::IndexRebuilding => named("index_rebuilding"),
        Why::IndexFailed => named("index_failed"),
        Why::UploadBusy => named("upload_busy"),
        other => panic!("a refusal this player does not spell: {other:?}"),
    }
}

fn read(deposits: Deposits) -> Value {
    let files: Vec<Value> = deposits.deposits.iter().map(|d| json!({"designation": d.designation, "hash": hex(&d.hash), "size": d.size, "lapsed": d.lapsed})).collect();
    json!({"base": deposits.base, "pending": deposits.pending, "per_account": deposits.per_account, "deposits": files, "uploads": deposits.uploads.iter().map(record).collect::<Vec<_>>()})
}

/// What the steps of one vector have bound and sent so far.
#[derive(Default)]
struct Scene<'d> {
    uploads: HashMap<String, UploadId>,
    /// What each upload has been sent, by its name in the vector.
    sent: HashMap<String, Vec<u8>>,
    expiries: HashMap<String, u64>,
    streams: HashMap<String, (TcpStream, String)>,
    held: Vec<skepd::Permit<'d>>,
}

impl Scene<'_> {
    fn id(&self, name: &str) -> UploadId {
        self.uploads.get(name).cloned().unwrap_or_else(|| UploadId::parse(name).unwrap_or_else(|| panic!("no upload is named {name}")))
    }

    /// Holds an answer to what its step expects, `whole` the bytes a finish's
    /// hash covers, and keeps what the step binds.
    fn judge(&mut self, step: &Value, at: &str, default_limit: u64, (status, v): (u16, Value), whole: &[u8]) {
        let finished = json!({"designation": "blake3", "hash": hex(&cell_of(whole).hash), "size": whole.len()});
        let bodies = |v: &Value| v.as_array().expect("bodies").iter().map(|body| hex(&cell_of(&body_of(body)).hash)).collect::<BTreeSet<_>>();
        let listed = |list: &str, member: &str| v[list].as_array().expect("a list").iter().map(|entry| entry[member].as_str().expect("text").to_string()).collect::<BTreeSet<_>>();
        for (name, wanted) in step["expect"].as_object().expect("an expectation") {
            let at = format!("{at}: {name}: {v}");
            match name.as_str() {
                "status" => assert_eq!(json!(status), *wanted, "{at}"),
                "finish" => assert_eq!(v, finished, "{at}"),
                "upload" => assert!(v["upload"].as_str().is_some_and(|id| UploadId::parse(id).is_some()), "{at}"),
                "per_account" if wanted == "default" => assert_eq!(v["per_account"], json!(default_limit), "{at}"),
                "expires_eq" => assert_eq!(v["expires"], json!(self.expiries[wanted.as_str().unwrap()]), "{at}"),
                "expires_gt" => assert!(v["expires"].as_u64() > Some(self.expiries[wanted.as_str().unwrap()]), "{at}"),
                "deposits" => {
                    assert_eq!(listed("deposits", "hash"), bodies(wanted), "{at}");
                    assert!(v["deposits"].as_array().unwrap().iter().all(|entry| entry["lapsed"] == json!(false) && entry["designation"] == "blake3"), "{at}");
                }
                "uploads" => assert_eq!(listed("uploads", "upload"), wanted.as_array().unwrap().iter().map(|name| self.id(name.as_str().unwrap()).to_string()).collect(), "{at}"),
                "error" | "detail" | "scope" | "ended" | "offset" | "length" | "pending" | "base" | "per_account" => assert_eq!(v[name], *wanted, "{at}"),
                other => panic!("{at}: an expectation this player does not read: {other}"),
            }
        }
        if let Some(name) = step["bind"].as_str() {
            self.uploads.insert(name.to_string(), UploadId::parse(v["upload"].as_str().expect("an identifier")).expect("32 hex"));
            self.sent.insert(name.to_string(), whole.to_vec());
        }
        if let Some(name) = step["bind_expires"].as_str() {
            self.expiries.insert(name.to_string(), v["expires"].as_u64().expect("an expiry"));
        }
    }
}

/// Plays one vector against a board of its own. A step that a client of this
/// kind makes is made by the module's act: a creation with no body, a resume,
/// the progress read, the end and the deposit read. A creation that carries a
/// body, a request that is malformed and a stream held open are raw.
fn play(vector: &Value, pins: &Value) {
    let name = vector["name"].as_str().expect("a name");
    let dir = tempfile::tempdir().expect("tempdir");
    let mut media = MediaOptions::default();
    media.uploads = vector["board"].as_str() != Some("uploads_closed");
    let daemon = spawn_with(&dir.path().join("board"), true, media);
    let (port, hooks) = (daemon.port(), daemon.daemon());
    let plain = board(port);
    let store = skep_client::store::FileStore::open(dir.path().join("store"));
    keygen(&store, "notebook");
    claim(&plain, &store, &dir.path().join("anchors"));
    let (a, boot) = (bare(&plain, 1), bare(&plain, 0));
    let theirs = plain.next_account_prefix("1").expect("the frontier").expect("an account to give");
    wire_delegate(&plain, &boot, &theirs, 971).expect("delegated");
    let b = bare(&plain, 971);
    // The account's first document is its home, published: a draft comes after.
    mint(&plain, &b, &theirs, false);
    let session = |who: &Value| match who.as_str().expect("a hand") {
        "a" => Some(&a),
        "b" => Some(&b),
        "boot" => Some(&boot),
        "guest" => None,
        other => panic!("{name}: no hand named {other}"),
    };
    let pin = |name: &str| pins[name].as_u64().expect("a pin");
    let floor = pin("default_limit_floor_bytes");
    let default_limit = hooks.media_capacity().map_or(floor, |capacity| (capacity / pin("default_limit_share")).max(floor));

    // The acts go by a watched board, for the status each was answered.
    let (acts, log, _) = watched_board(origin_of(port));
    let answered = |v: Value| (log.lock().unwrap().last().and_then(|exchange| exchange.status).expect("an answer"), v);
    let mut scene = Scene::default();
    for (k, step) in vector["steps"].as_array().expect("steps").iter().enumerate() {
        let at = format!("{name} step {k}");
        let (act, s) = step.as_object().unwrap().iter().find(|(key, _)| !matches!(key.as_str(), "expect" | "bind" | "bind_expires" | "bind_stream")).expect("an act");
        match act.as_str() {
            "create" => {
                let (token, body) = (session(&s["as"]), body_of(&s["body"]));
                let answer = match (s["query"].as_str(), s["length"].as_u64()) {
                    (None, Some(length)) if body.is_empty() => answered(told(upload::create(&acts, token, length), |upload| record(&upload))),
                    (Some(query), _) => raw(port, "POST", &format!("/blob/upload?{query}"), token, &body),
                    (None, Some(length)) => raw(port, "POST", &format!("/blob/upload?length={length}"), token, &body),
                    (None, None) => raw(port, "POST", "/blob/upload", token, &body),
                };
                scene.judge(step, &at, default_limit, answer, &body);
            }
            "append" => {
                let (upload, offset, body) = (s["upload"].as_str().unwrap(), s["offset"].as_u64().unwrap(), body_of(&s["body"]));
                let resumed = upload::resume(&acts, session(&s["as"]), &scene.id(upload), offset, body.len() as u64, &mut &body[..]);
                let answer = answered(told(resumed, |resumed| match resumed {
                    Resumed::Standing(upload) => record(&upload),
                    Resumed::Finished(file) => json!({"designation": "blake3", "hash": hex(&file.hash), "size": file.size}),
                }));
                let mut whole = scene.sent.get(upload).cloned().unwrap_or_default();
                // The board takes the bytes where it answers for them, and where
                // the finish failed past them.
                if answer.0 == 200 || answer.1["error"] == "blob_io" {
                    whole.truncate(offset as usize);
                    whole.extend_from_slice(&body);
                    scene.sent.insert(upload.to_string(), whole.clone());
                }
                scene.judge(step, &at, default_limit, answer, &whole);
            }
            "progress" => {
                let answer = answered(told(upload::progress(&acts, session(&s["as"]), &scene.id(s["upload"].as_str().unwrap())), |upload| record(&upload)));
                scene.judge(step, &at, default_limit, answer, &[]);
            }
            "end" => {
                let answer = answered(told(upload::end(&acts, session(&s["as"]), &scene.id(s["upload"].as_str().unwrap())), |()| Value::Null));
                scene.judge(step, &at, default_limit, answer, &[]);
            }
            "read" => {
                let answer = answered(told(upload::deposits(&acts, session(&s["as"])), read));
                scene.judge(step, &at, default_limit, answer, &[]);
            }
            "insert_cell" => {
                let (token, body) = (session(&s["as"]).expect("a principal"), body_of(&s["body"]));
                let cell = Cell { size: s["size"].as_u64().unwrap_or(body.len() as u64), ..cell_of(&body) };
                let draft = mint(&plain, token, if s["as"] == "a" { ACCOUNT } else { &theirs }, false);
                let frame = frames::insert_plain_atom(&draft, 1, &skep_cell::encode(&cell), typed_at(&plain, token, &draft), None);
                let Answer::Document(v) = plain.op(Some(token), &frame).expect("the insert") else { panic!("{at}: closed") };
                assert_eq!(json!(Rejection::of(&v).map_or("ok".to_string(), |rejection| rejection.token())), step["expect"]["verdict"], "{at}: {v}");
            }
            "raw" => {
                let path = scene.uploads.iter().fold(s["path"].as_str().unwrap().to_string(), |path, (name, id)| path.replace(&format!("{{{name}}}"), id.as_str()));
                let answer = raw(port, s["method"].as_str().unwrap(), &path, session(&s["as"]), &body_of(&s["body"]));
                scene.judge(step, &at, default_limit, answer, &[]);
            }
            "stream_open" => {
                let (upload, send) = (s["upload"].as_str().unwrap(), body_of(&s["send"]));
                let id = scene.id(upload);
                let mut stream = open(port, "PATCH", &format!("/blob/upload/{id}?offset={}", s["offset"]), session(&s["as"]), s["declare"].as_u64().unwrap() as usize);
                stream.write_all(&send).expect("the first bytes");
                scene.sent.entry(upload.to_string()).or_default().extend_from_slice(&send);
                scene.streams.insert(step["bind_stream"].as_str().unwrap().to_string(), (stream, upload.to_string()));
                // The next steps are refused for this stream's hold, which the
                // board has once a resume at no offset of its own meets it.
                let held = (0..1000).any(|_| {
                    let answer = upload::resume(&plain, session(&s["as"]), &id, u64::MAX >> 1, 0, &mut std::io::empty());
                    std::thread::sleep(Duration::from_millis(10));
                    matches!(answer, Err(ActFault::Refused(refusal)) if refusal.why == Why::UploadHeld)
                });
                assert!(held, "{at}: the stream holds its upload");
            }
            "stream_send" => {
                let (stream, upload) = scene.streams.get_mut(s["stream"].as_str().unwrap()).expect("an open stream");
                stream.write_all(&body_of(&s["body"])).expect("more bytes");
                scene.sent.entry(upload.clone()).or_default().extend(body_of(&s["body"]));
            }
            "stream_finish" => {
                let (stream, upload) = scene.streams.remove(s["stream"].as_str().unwrap()).expect("an open stream");
                let whole = scene.sent[&upload].clone();
                scene.judge(step, &at, default_limit, answer(stream), &whole);
            }
            "clock" => {
                // The pass that the daemon makes by itself as it starts judges the
                // leases by the clock it started at.
                while hooks.prune_passes_completed() == 0 {
                    std::thread::sleep(Duration::from_millis(20));
                }
                hooks.advance_media_clock_ms(s.as_u64().expect("milliseconds"))
            }
            "limits" => hooks
                .install_media_limits(s["per_account"].as_u64(), s["venue_total"].as_u64(), s["lease_interval_ms"].as_u64(), s["per_file_cap"].as_u64(), s["address"].as_str().map(str::to_string))
                .unwrap_or_else(|refused| panic!("{at}: {refused}")),
            "free_space" => hooks.set_media_free_space(s.as_u64()),
            "fail_finish_at" => hooks.fail_blob_finish_at(s.as_str().map(|step| match step {
                "rename" => skep_blobs::Step::Rename,
                other => panic!("{at}: a step of a finish this player does not name: {other}"),
            })),
            "hold" if s.is_null() => scene.held.clear(),
            "hold" => {
                assert_eq!(s, "upload_pool", "{at}");
                scene.held = std::iter::from_fn(|| hooks.try_hold_upload_permit()).collect();
                assert_eq!(scene.held.len() as u64, pin("upload_pool"), "{at}: every place of the pool");
            }
            other => panic!("{at}: a step this player does not make: {other}"),
        }
    }
}

/// Every vector of the upload's set, met step by step by this module's own
/// acts against the running board.
///
/// Four boards stand at once, so that the set takes seconds; no vector shares
/// a board with another.
#[test]
fn the_uploads_vector_set_is_played_by_the_modules_own_acts() {
    let set = vectors();
    let vectors = set["vectors"].as_array().expect("vectors");
    assert_eq!(vectors.len(), 20);
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while let Some(vector) = vectors.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                    play(vector, &set["pins"]);
                }
            });
        }
    });
}
