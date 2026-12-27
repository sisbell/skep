//! A project's files brought onto the running board as a private tree by
//! `skep_client::tree::import`, and read back: the act whole, each check that
//! refuses it, each request of it lost in turn, the run that goes on after a
//! stop, the giving up, and the second look.
//!
//! [`Bench`] is a claimed board with its owner's key; [`Wire`] is a dialer
//! that keeps every request with its frame and its answer, and loses the ones
//! a test names; [`Hand`] is whoever makes the import.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Read};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use skep_client::board::frames::{T_EXECUTABLE, T_PATH, T_SYMLINK, T_TITLE};
use skep_client::board::Scope;
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::dial::{DialError, Dialer, Headers, PlainHttp, Request, RequestHead, Response, StreamedResponse};
use skep_client::leak_gate::OwnSecrets;
use skep_client::media::fetch::{FetchFault, Fetcher};
use skep_client::media::upload::{self, Upload};
use skep_client::share::{share, Issuer};
use skep_client::store::FileStore;
use skep_client::tree::import::{abandon, import, without_a_kind, Act, Answer as Ended, Ending, Next, Opened, Seat, SourceAt, Stopped, Wanted};
use skep_client::tree::names::Entry;
use skep_client::tree::home::trees;
use skep_client::tree::plan::Plan;
use skep_client::tree::read::{Notice, Reader, Refusal};
use skep_client::tree::record::{self, Filesystem, Spot, System};
use skep_client::tree::source::class::Rule;
use skep_client::{Halt, Origin};
use skep_client::sign::signer_from_seed;
use skep_identity::Fingerprint;

use skepd::MediaOptions;

use super::*;
use crate::common::{bare, board, claim, keyed_sub_account, keygen, origin_of, spawn_with, wire_home, Shared};

// ── THE WIRE ──────────────────────────────────────────────────────────────

/// A request that was made, with what the caller was answered.
#[derive(Debug, Clone)]
pub(super) struct Went {
    /// `METHOD path`, and the frame's operation.
    pub(super) line: String,
    pub(super) frame: Value,
    /// The answer's document, a null where none came.
    answer: Value,
}

impl Went {
    fn op(&self) -> &str {
        self.frame["op"].as_str().unwrap_or_default()
    }

    fn made(&self) -> Option<&str> {
        acked_addr(&self.answer)
    }

    /// Returns whether it is a write that the board took.
    fn wrote(&self) -> bool {
        matches!(self.answer["resp"].as_str(), Some("ack" | "ack_addr"))
    }
}

/// What becomes of a request.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Fate {
    Passes,
    /// The board takes it, and what it says is lost.
    AnswerLost,
    /// No connection stands to carry it.
    NotSent,
    /// The board is sent this frame in its place.
    Becomes(Value),
}

/// Judges a request by its line and its frame.
pub(super) type Judge = Box<dyn FnMut(&str, &Value) -> Fate + Send>;

struct Wire {
    inner: PlainHttp,
    went: Shared<Went>,
    judge: Mutex<Judge>,
}

impl Wire {
    fn judged(&self, line: &str, frame: &Value) -> Fate {
        (self.judge.lock().expect("the judge"))(line, frame)
    }

    fn keep(&self, line: String, frame: Value, body: &[u8]) {
        let answer = serde_json::from_slice(body).unwrap_or(Value::Null);
        self.went.lock().expect("the log").push(Went { line, frame, answer });
    }
}

impl Dialer for Wire {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let frame: Value = if req.path.starts_with("/op") { serde_json::from_slice(&req.body).unwrap_or(Value::Null) } else { Value::Null };
        let mut line = format!("{} {}", req.method.as_str(), req.path);
        if let Some(op) = frame["op"].as_str() {
            line = format!("{line} {op}");
        }
        let answer = match self.judged(&line, &frame) {
            Fate::Passes => self.inner.exchange(origin, req),
            Fate::AnswerLost => {
                self.inner.exchange(origin, req)?;
                Err(DialError::Io("the answer was lost".into()))
            }
            Fate::NotSent => Err(DialError::Connect("no connection".into())),
            Fate::Becomes(other) => self.inner.exchange(origin, &Request { body: other.to_string().into_bytes(), ..req.clone() }),
        };
        self.keep(line, frame, answer.as_ref().map_or(b"", |resp| &resp.body[..]));
        answer
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        let line = format!("{} {}", head.method.as_str(), head.path);
        let answer = match self.judged(&line, &Value::Null) {
            Fate::Passes => self.inner.stream(origin, head, body, on_interim),
            Fate::AnswerLost => {
                self.inner.stream(origin, head, body, on_interim)?.whole(1 << 20)?;
                Err(DialError::Io("the answer was lost".into()))
            }
            Fate::NotSent => Err(DialError::Connect("no connection".into())),
            Fate::Becomes(_) => panic!("a stream carries no frame"),
        };
        self.keep(line, Value::Null, b"");
        answer
    }
}

/// A judge that lets every request pass.
pub(super) fn passes() -> Judge {
    Box::new(|_, _| Fate::Passes)
}

// ── THE BENCH ─────────────────────────────────────────────────────────────

/// A claimed board, the owner's key, and a place for folders beside it.
pub(super) struct Bench {
    pub(super) device: HybridSigner,
    pub(super) fp: Fingerprint,
    /// The owner's bare session, by which a test reads as they do.
    pub(super) bare: Token,
    pub(super) daemon: Option<Skepd>,
    pub(super) dir: TempDir,
}

impl Bench {
    pub(super) fn new() -> Bench {
        Bench::taking(MediaOptions::default())
    }

    pub(super) fn taking(media: MediaOptions) -> Bench {
        let dir = tempfile::tempdir().expect("a temp dir");
        let daemon = spawn_with(&dir.path().join("board"), true, media);
        let plain = board(daemon.port());
        let store = FileStore::open(dir.path().join("store"));
        let fp = keygen(&store, "notebook");
        claim(&plain, &store, &dir.path().join("anchors"));
        let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
        let bare = bare(&plain, 1);
        Bench { device, fp, bare, daemon: Some(daemon), dir }
    }

    /// Loads the owner's key a second time.
    pub(super) fn device_again(&self) -> HybridSigner {
        let store = FileStore::open(self.dir.path().join("store"));
        store.load(&store.key_path(&self.fp)).expect("the device key").signer()
    }

    /// Ends the daemon and starts another over the same board.
    pub(super) fn again(&mut self, media: MediaOptions) {
        drop(self.daemon.take());
        self.daemon = Some(spawn_with(&self.dir.path().join("board"), true, media));
        self.bare = bare(&self.board(), 1);
    }

    pub(super) fn origin(&self) -> Origin {
        origin_of(self.daemon.as_ref().expect("a daemon").port())
    }

    pub(super) fn board(&self) -> Board {
        Board::new(self.origin(), PlainHttp::new())
    }

    /// Returns a board over a wire that `judge` judges, with what goes over it.
    pub(super) fn wired(&self, judge: Judge) -> (Board, Shared<Went>) {
        let went: Shared<Went> = Shared::default();
        (Board::new(self.origin(), Wire { inner: PlainHttp::new(), went: went.clone(), judge: Mutex::new(judge) }), went)
    }

    /// Makes a folder of these files beside the board.
    pub(super) fn folder(&self, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let at = self.dir.path().join(name);
        fs::create_dir_all(&at).expect("a folder");
        let at = fs::canonicalize(at).expect("it stands");
        for (path, bytes) in files {
            put(&at.join(path), bytes);
        }
        at
    }

    /// Makes the import `wanted` over a wire that loses nothing.
    pub(super) fn made(&self, wanted: &Wanted) -> (Ended, Vec<Went>) {
        self.made_as(wanted, passes(), &mut Hand::of(self))
    }

    /// Makes it over a wire that `judge` judges.
    pub(super) fn made_as(&self, wanted: &Wanted, judge: Judge, hand: &mut Hand<'_>) -> (Ended, Vec<Went>) {
        let (board, went) = self.wired(judge);
        let answer = import(Some(&board), wanted, &mut hand.at(&board), &System);
        let went = std::mem::take(&mut *went.lock().expect("the log"));
        (answer, went)
    }

    /// Makes the import, and asks that it landed.
    pub(super) fn landed(&self, wanted: &Wanted) -> (Ended, Vec<Went>) {
        let (answer, went) = self.made(wanted);
        assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
        (answer, went)
    }

    /// Reads the current state of `tree` as its owner does: what stands at each
    /// path, with its mode.
    pub(super) fn holds(&self, tree: &str) -> BTreeMap<String, (String, Vec<u8>)> {
        held(&self.board(), &self.bare, tree)
    }

    /// Makes another account on the board, the `n`th beneath the owner's, with
    /// its home where `home` says so.
    pub(super) fn another(&self, n: u64, home: bool) -> Another {
        let (board, device, principal) = (self.board(), signer_from_seed(&[50 + n as u8; 32]), 700 + n);
        let account = keyed_sub_account(&board, &self.dir.path().join("anchors"), &self.device, n, principal, &device, "another");
        if home {
            let session = handshake(&board, Scope::Content, &device, principal, Site::Session).expect("a session");
            wire_home(&board, session.token(), &device, &account).expect("its home");
            session.close().expect("it closes");
        }
        Another { account, principal, device }
    }

    pub(super) fn deposits(&self) -> upload::Deposits {
        upload::deposits(&self.board(), Some(&self.bare)).expect("the deposit read")
    }
}

/// Another account of a board, and its key.
pub(super) struct Another {
    pub(super) account: String,
    pub(super) principal: u64,
    pub(super) device: HybridSigner,
}

/// The setting of a board that takes no uploads.
pub(super) fn no_uploads() -> MediaOptions {
    let mut media = MediaOptions::default();
    media.uploads = false;
    media
}

/// Puts a file there, with the folders above it.
pub(super) fn put(at: &Path, bytes: &[u8]) {
    fs::create_dir_all(at.parent().expect("a folder")).expect("the folders above it");
    fs::write(at, bytes).expect("it is written");
}

pub(super) fn may_run(at: &Path) {
    fs::set_permissions(at, fs::Permissions::from_mode(0o755)).expect("its mode");
}

/// Reads the current state of `tree` under `token`.
pub(super) fn held(board: &Board, token: &Token, tree: &str) -> BTreeMap<String, (String, Vec<u8>)> {
    let mut reader = Reader::new(board, Some(token));
    let found = reader.current(tree).unwrap_or_else(|refusal| panic!("the state of {tree}: {refusal}"));
    let row = |entry: &Entry| match entry {
        Entry::File(file) => {
            let read = reader.bytes(&found, &file.path, 1 << 24).unwrap_or_else(|refusal| panic!("{}: {refusal}", file.path));
            (file.path.clone(), (if file.executable.is_some() { "100755" } else { "100644" }.to_string(), read.bytes))
        }
        Entry::Symlink(link) => (link.path.clone(), ("120000".to_string(), link.target.clone())),
    };
    found.state.names().iter().map(row).collect()
}

// ── WHOEVER MAKES THE IMPORT ──────────────────────────────────────────────

/// What is done once the plan is shown.
pub(super) type AtThePlan<'h> = Box<dyn FnMut() + 'h>;

/// Whoever makes an import: what they sign in with, what they were shown and
/// told, and what they answer.
pub(super) struct Hand<'h> {
    device: &'h HybridSigner,
    principal: u64,
    /// The key store whose keys what comes in is compared with.
    store: Option<FileStore>,
    /// The plans shown.
    plans: Vec<Plan>,
    at_the_plan: Option<AtThePlan<'h>>,
    waited: usize,
    /// What the question on open uploads said, each time it was asked.
    asked: Vec<Vec<String>>,
    /// Whether they end the uploads they are asked about.
    ends: bool,
    told: Vec<String>,
    sent: Vec<(u64, u64)>,
    came: Vec<(u64, u64)>,
}

impl<'h> Hand<'h> {
    pub(super) fn of(bench: &'h Bench) -> Hand<'h> {
        Hand::holding(&bench.device, 1)
    }

    pub(super) fn holding(device: &'h HybridSigner, principal: u64) -> Hand<'h> {
        Hand { device, principal, store: None, plans: Vec::new(), at_the_plan: None, waited: 0, asked: Vec::new(), ends: false, told: Vec::new(), sent: Vec::new(), came: Vec::new() }
    }

    pub(super) fn at<'b>(&'b mut self, board: &'b Board) -> At<'b, 'h> {
        At { hand: self, board, session: None }
    }
}

/// What an import is told of a session.
pub(super) fn opened(session: &Session<'_>) -> Opened {
    Opened { token: session.token().clone(), principal: session.principal(), account: session.account().to_string() }
}

/// A hand at one board, with its session, which ends where this does.
pub(super) struct At<'b, 'h> {
    hand: &'b mut Hand<'h>,
    board: &'b Board,
    session: Option<Session<'b>>,
}

impl Seat for At<'_, '_> {
    fn session(&mut self) -> Result<Opened, Halt> {
        let session = handshake(self.board, Scope::Content, self.hand.device, self.hand.principal, Site::Session)?;
        Ok(opened(self.session.insert(session)))
    }

    fn own_secrets(&self) -> OwnSecrets {
        self.hand.store.as_ref().map_or_else(OwnSecrets::none, FileStore::own_secrets)
    }

    fn shown(&mut self, plan: &Plan) {
        self.hand.plans.push(plan.clone());
        if let Some(then) = &mut self.hand.at_the_plan {
            then();
        }
    }

    fn waiting(&mut self) {
        self.hand.waited += 1;
    }

    fn ends(&mut self, said: &[String], open: &[Upload]) -> bool {
        assert!(said.len() > open.len(), "each is named: {said:?}");
        self.hand.asked.push(said.to_vec());
        self.hand.ends
    }

    fn told(&mut self, line: &str) {
        self.hand.told.push(line.to_string());
    }

    fn sent(&mut self, files: u64, of: u64) {
        self.hand.sent.push((files, of));
    }

    fn came(&mut self, files: u64, of: u64) {
        self.hand.came.push((files, of));
    }
}

/// A private import of the folder at `folder`, under no option.
pub(super) fn look_at(folder: &Path) -> Wanted {
    Wanted { source: SourceAt::Folder(folder.to_path_buf()), published: false, rule: Rule::default(), name: None, act: Act::Make }
}

fn going_on(wanted: &Wanted) -> Wanted {
    Wanted { act: Act::Continue, ..wanted.clone() }
}

pub(super) fn excluding(wanted: &Wanted, patterns: &[&str]) -> Wanted {
    let patterns = patterns.iter().map(|pattern| pattern.as_bytes().to_vec()).collect();
    Wanted { rule: Rule::new(patterns, Vec::new(), wanted.rule.per_file_cap()).expect("patterns"), ..wanted.clone() }
}

/// `n` bytes that are no text, told apart by `seed`.
pub(super) fn binary(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|k| if k == 0 { 0 } else { (k as u8).wrapping_mul(31).wrapping_add(seed) }).collect()
}

/// The folder most tests bring in: a text, one that runs, one in a folder
/// whose name is not ASCII, one that holds nothing, one that goes by the
/// upload, and a symlink.
pub(super) fn project(bench: &Bench) -> PathBuf {
    let at = bench.folder("project", &[("a.txt", b"one\n"), ("run.sh", b"#!/bin/sh\nexec true\n"), ("s\u{e9}/main.rs", "fn main() { \u{e9} }\n".as_bytes()), ("docs/empty", b""), ("logo.png", &binary(300, 7))]);
    may_run(&at.join("run.sh"));
    symlink("run.sh", at.join("latest")).expect("a symlink");
    at
}

/// What a look at [`project`] holds.
pub(super) fn of_the_project() -> BTreeMap<String, (String, Vec<u8>)> {
    let rows: [(&str, &str, Vec<u8>); 6] = [
        ("a.txt", "100644", b"one\n".to_vec()),
        ("docs/empty", "100644", Vec::new()),
        ("latest", "120000", b"run.sh".to_vec()),
        ("logo.png", "100644", binary(300, 7)),
        ("run.sh", "100755", b"#!/bin/sh\nexec true\n".to_vec()),
        ("s\u{e9}/main.rs", "100644", "fn main() { \u{e9} }\n".as_bytes().to_vec()),
    ];
    rows.into_iter().map(|(path, mode, bytes)| (path.to_string(), (mode.to_string(), bytes))).collect()
}

/// The requests of a log that the board took as writes.
fn writes(went: &[Went]) -> Vec<&Went> {
    went.iter().filter(|went| went.wrote()).collect()
}

/// Asks that a run that ended before its first write sent nothing at all: no
/// file, and no write.
fn sent_nothing(answer: &Ended, went: &[Went]) {
    let sent: Vec<&str> = went.iter().filter(|went| went.wrote() || went.line.starts_with("POST /blob") || went.line.starts_with("PATCH")).map(|went| went.line.as_str()).collect();
    assert!(sent.is_empty() && !answer.wrote, "{sent:?} went at {:?}", answer.said);
}

/// What is done to a folder between two acts.
type Change = fn(&Path);

/// A place in a folder: its mode, its size, when it was written and when it
/// was changed, and its bytes.
pub(super) type Place = (u32, u64, (i64, i64), (i64, i64), Vec<u8>);

/// Returns every place in the folder at `at` but skep's own.
pub(super) fn all_of(at: &Path) -> BTreeMap<PathBuf, Place> {
    let mut all = BTreeMap::new();
    let mut folders = vec![at.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).expect("a folder lists") {
            let path = entry.expect("an entry").path();
            if path == at.join(record::FOLDER) {
                continue;
            }
            let seen = fs::symlink_metadata(&path).expect("it stands");
            let bytes = if seen.is_file() { fs::read(&path).expect("it reads") } else { Vec::new() };
            if seen.is_dir() {
                folders.push(path.clone());
            }
            all.insert(path, (seen.mode(), seen.size(), (seen.mtime(), seen.mtime_nsec()), (seen.ctime(), seen.ctime_nsec()), bytes));
        }
    }
    all
}

/// Reads the folder's record at `at`.
pub(super) fn recorded(at: &Path) -> record::Record {
    match record::look(at).expect("it reads") {
        record::Standing::Record(record) => record,
        other => panic!("no record stands: {other:?}"),
    }
}

// ── THE ACT ───────────────────────────────────────────────────────────────

/// A folder comes in whole and is read back as its owner reads it. Every page
/// it made is private and no frame of it is signed, the words and the cell
/// stand in one draft, and each link is of the type, with the ends and the
/// home, that a private tree's has: its own document for a home, and the
/// files' documents and no version of them.
#[test]
fn a_folder_is_brought_in_whole_and_each_link_is_one_of_a_private_trees() {
    let bench = Bench::new();
    let folder = project(&bench);
    let (answer, went) = bench.landed(&look_at(&folder));
    let (tree, record, snapshot) = (answer.tree.as_deref().expect("a tree"), answer.record.as_deref().expect("a record"), answer.snapshot.clone().expect("a snapshot"));
    assert_eq!(bench.holds(tree), of_the_project());

    let wrote = writes(&went);
    let minted: Vec<&str> = wrote.iter().filter(|went| went.op() == "create_new_document").filter_map(|went| went.made()).collect();
    assert_eq!((minted.len(), minted[0], minted[1]), (7, tree, record), "the tree, its record and a draft a file");
    for went in &went {
        assert!(went.frame.get("attest").is_none() && went.frame["published"] != true, "{} is signed, or published", went.frame);
        assert!(went.op() != "publish" && went.frame["home"] != LISTING && went.frame.get("replaces").is_none(), "{}", went.frame);
    }
    let board = bench.board();
    for document in &minted {
        let entry = sole(&read(&board, Some(&bench.bare), &frames::doc_metadata(&[*document])));
        assert_eq!(entry["published"], json!(false), "{document}: {entry}");
    }

    // Where the record's words stand: after the list and the statement.
    let label = "project\n";
    let paths = ["a.txt", "docs/empty", "latest", "logo.png", "run.sh", "s\u{e9}/main.rs"];
    let words = |before: &str, text: &str| (format!("{record}.0.1.{}", 3 + before.len()), text.len() as u64);
    let path = |k: usize| words(&format!("{label}{}", paths[..k].iter().map(|path| format!("{path}\n")).collect::<String>()), paths[k]);
    let every = paths.iter().map(|path| format!("{path}\n")).collect::<String>();
    let target = words(&format!("{label}{every}"), "run.sh");
    // The other words are the texts, and one position for the cell.
    let all = 1 + (label.len() + every.len() + "run.sh\n".len()) as u64 + 4 + 1 + 20 + "fn main() { \u{e9} }\n".len() as u64;

    let one = |address: &str| (address.to_string(), 1);
    let files: Vec<&str> = minted[2..].to_vec();
    let of = |k: usize| files[[0, 1, 9, 2, 3, 4][k]];
    let links: Vec<(&str, LinkValue)> = wrote.iter().filter(|went| went.op() == "make_link").filter_map(|went| went.made()).map(|link| (link, link_value(&sole(&read(&board, Some(&bench.bare), &frames::read_link(&[link])))).flatten().expect("a link"))).collect();
    let mut rows = links.iter().map(|(link, value)| {
        assert!(link.starts_with(&format!("{tree}.0.2.")), "{link} is homed in the tree");
        slots(value)
    });
    let mut next = || rows.next().expect("a link more");
    assert_eq!(next(), [vec![one(LISTING)], vec![one(tree)], vec![one(T_TREE_DESIGNATION)]]);
    assert_eq!(next(), [vec![words("", "project")], vec![one(tree)], vec![one(T_TITLE)]]);
    for (k, own) in paths.iter().enumerate() {
        if *own == "latest" {
            assert_eq!(next(), [vec![path(k)], vec![target.clone()], vec![one(T_SYMLINK)]]);
            continue;
        }
        assert_eq!(next(), [vec![path(k)], vec![one(of(k))], vec![one(T_PATH)]], "{own}");
        if *own == "run.sh" {
            assert_eq!(next(), [vec![], vec![one(of(k))], vec![one(T_EXECUTABLE)]]);
        }
    }
    let rest: Vec<[Vec<(String, u64)>; 3]> = rows.collect();
    let (last, pieces) = rest.split_last().expect("the snapshot");
    assert!(!pieces.is_empty() && pieces.iter().all(|[from, to, ty]| from.is_empty() && !to.is_empty() && ty == &vec![one(T_PIECE)]), "{pieces:?}");
    assert_eq!((&last[0], &last[2]), (&vec![(format!("{record}.0.1.2"), all)], &vec![one(T_SNAPSHOT)]));
    let named: Vec<&str> = pieces.iter().flat_map(|piece| &piece[1]).chain(&last[1]).map(|(address, _)| address.as_str()).collect();
    for file in &files {
        assert!(named.contains(file), "{file} is named by its document: {named:?}");
    }
    assert_eq!(links.last().map(|(link, _)| *link), Some(snapshot.snapshot.as_str()));

    // The cell stands among the record's words, and is fetched from there.
    let cell = format!("GET /blob?i={record}.0.1.");
    assert_eq!(went.iter().filter(|went| went.line.starts_with(&cell)).count(), 1);
    assert_eq!(answer.said[0], format!("{} is now the folder of the private tree {tree}, a look at its 6 files, whose state is {}.", folder.display(), snapshot.snapshot));
    assert!(answer.said[1].contains("it pins nothing") && answer.said[1].contains("stays on it") && !answer.said.concat().contains("becomes"), "{:?}", answer.said);
    assert_eq!((answer.exit_code(), answer.next.as_ref(), answer.sent.len()), (0, None, 0));
}

/// Nothing of a tree is on the board before the last of the files is, nothing
/// is sent before the plan was shown and the folder's lock taken, and until
/// the last write the tree has no state.
#[test]
fn the_steps_of_an_import_stand_in_one_order() {
    let bench = Bench::new();
    let folder = bench.folder("three", &[("a.txt", b"one\n"), ("d/one.bin", &binary(40, 1)), ("three.bin", &binary(60, 3)), ("two.bin", &binary(50, 2))]);
    let shown = Arc::new(Mutex::new(false));
    let came: Shared<&'static str> = Shared::default();
    let judge: Judge = {
        let (shown, came, plain, bare, lock) = (shown.clone(), came.clone(), bench.board(), bench.bare.clone(), folder.join(".skep/lock"));
        Box::new(move |line, frame| {
            let writes = matches!(frame["op"].as_str(), Some("create_new_document" | "make_link" | "insert" | "reinstate"));
            if writes || line.starts_with("POST /blob") {
                assert!(*shown.lock().unwrap(), "{line} went before the plan was shown");
                let file = fs::File::open(&lock).expect("the lock file");
                assert!(matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock)), "{line} went with the folder's lock free");
            }
            if writes {
                let trees = trees(&Reader::new(&plain, Some(&bare)), ACCOUNT).expect("the account's trees");
                came.lock().unwrap().extend(trees.iter().map(|tree| tree.came.word()));
            }
            Fate::Passes
        })
    };
    let mut hand = Hand::of(&bench);
    hand.at_the_plan = Some(Box::new(|| *shown.lock().unwrap() = true));
    let (answer, went) = bench.made_as(&look_at(&folder), judge, &mut hand);
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    assert_eq!((hand.plans.len(), &hand.sent[..], &hand.came[..]), (1, &[(1, 3), (2, 3), (3, 3)][..], &[(1, 4), (2, 4), (3, 4), (4, 4)][..]));

    let at = |line: &str| went.iter().position(|went| went.line.starts_with(line)).unwrap_or_else(|| panic!("no {line} went"));
    let last_file = went.iter().rposition(|went| went.line.starts_with("PATCH")).expect("a file went");
    assert!(at("GET /health") < at("GET /blob/upload") && at("GET /blob/upload") < at("POST /blob/upload"));
    assert!(last_file < at("POST /op create_new_document"));

    // How far the tree came, as its owner is told before each write.
    let mut steps = came.lock().unwrap().clone();
    steps.dedup();
    assert_eq!(steps, ["tree", "label", "names", "pieces"]);
    let [tree] = &trees(&Reader::new(&bench.board(), Some(&bench.bare)), ACCOUNT).expect("the account's trees")[..] else { panic!("one tree") };
    assert_eq!((tree.came.word(), &tree.came.snapshot().expect("a state").0), ("finished", &answer.snapshot.expect("a snapshot").snapshot.as_str()));
}

/// The board took the snapshot, and then no read of it is answered: the run
/// does not say that the tree has landed. The same line, run again, finds the
/// tree whole and writes what is missing: the folder's record.
#[test]
fn a_snapshot_that_is_not_read_back_is_not_said_to_have_landed() {
    let bench = Bench::new();
    let folder = bench.folder("one", &[("a.txt", b"one\n")]);
    let mut gone = false;
    let judge: Judge = Box::new(move |_, frame| {
        let fate = if gone { Fate::NotSent } else { Fate::Passes };
        gone |= frame["type"] == T_SNAPSHOT || frame["ty"] == T_SNAPSHOT || frame.to_string().contains(T_SNAPSHOT) && frame["op"] == "make_link";
        fate
    });
    let (answer, went) = bench.made_as(&look_at(&folder), judge, &mut Hand::of(&bench));
    assert_eq!((answer.ending, answer.exit_code(), answer.next.as_ref()), (Ending::Stopped, 3, Some(&Next::Same)), "{:?}", answer.said);
    let snapshot = answer.snapshot.expect("the snapshot stands").snapshot;
    assert_eq!(writes(&went).last().and_then(|went| went.made()), Some(snapshot.as_str()));
    assert!(answer.said.iter().any(|line| line.contains(&snapshot)), "{:?}", answer.said);
    assert!(matches!(record::look(&folder), Ok(record::Standing::Unfinished)));

    let (again, went) = bench.made(&look_at(&folder));
    assert_eq!((again.ending, writes(&went).len()), (Ending::Unchanged, 0), "{:?}", again.said);
    let config = recorded(&folder).config;
    assert_eq!((Some(config.tree), config.base.map(|base| base.snapshot), config.made_by), (again.tree, Some(snapshot), record::MadeBy::Import));
}

/// The folder's record is written last and says what stood at each path just
/// before it was read, though a file is saved over while the import goes on;
/// and nothing of the folder outside it has moved.
#[test]
fn a_folders_record_says_what_was_read_and_nothing_else_of_the_folder_moves() {
    let bench = Bench::new();
    let folder = project(&bench);
    let before = all_of(&folder);
    let (answer, _) = bench.landed(&look_at(&folder));
    assert_eq!(all_of(&folder), before);

    let record = recorded(&folder);
    let snapshot = answer.snapshot.clone().expect("a snapshot");
    let chain = bench.board().board_term().expect("the term").expect("H.1 stands").chain;
    let config = record::Config {
        origin: bench.origin().to_string(),
        chain: chain.iter().map(|b| format!("{b:02x}")).collect(),
        tree: answer.tree.clone().expect("a tree"),
        principal: Some(1),
        change: None,
        sealed: None,
        base: Some(record::Base { snapshot: snapshot.snapshot.clone(), position: snapshot.position }),
        going: None,
        passed: Vec::new(),
        made_by: record::MadeBy::Import,
    };
    assert_eq!(record.config, config);
    assert_eq!(fs::read(folder.join(".skep/.gitignore")).expect("it reads"), b"*\n");

    let files = record.files.expect("the list");
    assert_eq!(files.iter().map(|file| file.path.as_str()).collect::<Vec<_>>(), of_the_project().keys().map(String::as_str).collect::<Vec<_>>());
    let state = Reader::new(&bench.board(), Some(&bench.bare)).current(&config.tree).expect("the state").state;
    let names = state.names();
    for file in &files {
        let (_, size, modified, changed, bytes) = &before[&folder.join(&file.path)];
        let (stat, looked) = file.stat.expect("it was looked at");
        assert_eq!((stat.size, stat.modified, stat.changed), (*size, *modified, *changed), "{}", file.path);
        assert!(looked.0 > 1_600_000_000 && file.version.is_none() && file.at == snapshot.position, "{file:?}");
        let document = match names.at(&file.path).expect("it is in the state") {
            Entry::File(named) => Some(named.document.clone()),
            Entry::Symlink(_) => None,
        };
        let bytes = if document.is_some() { bytes.clone() } else { b"run.sh".to_vec() };
        assert_eq!((&file.document, &file.hash), (&document, &record::Hash::of(&bytes)), "{}", file.path);
    }

    // A file saved over once its words are on the board, before the end.
    let other = bench.folder("other", &[("a.txt", b"one\n"), ("b.txt", b"two\n")]);
    let before = all_of(&other);
    let judge: Judge = {
        let at = other.join("a.txt");
        Box::new(move |_, frame| {
            if frame["op"] == "make_link" && frame.to_string().contains(T_SNAPSHOT) {
                fs::write(&at, b"another text\n").expect("it is saved over");
            }
            Fate::Passes
        })
    };
    let (answer, _) = bench.made_as(&look_at(&other), judge, &mut Hand::of(&bench));
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    let file = recorded(&other).files.expect("the list").remove(0);
    let (_, size, modified, changed, _) = &before[&other.join("a.txt")];
    let (stat, _) = file.stat.expect("it was looked at");
    assert_eq!((stat.size, stat.modified, stat.changed, file.hash), (*size, *modified, *changed, record::Hash::of(b"one\n")));
}

// ── THE CHECKS ────────────────────────────────────────────────────────────

/// A record of a working folder, written there by hand.
fn put_config(folder: &Path, bench: &Bench, tree: &str, principal: u64) {
    let chain: String = bench.board().board_term().expect("the term").expect("H.1 stands").chain.iter().map(|b| format!("{b:02x}")).collect();
    let config = json!({
        "version": 1, "origin": bench.origin().to_string(), "chain": chain, "tree": tree, "principal": principal, "change": null,
        "sealed": null, "base": {"address": format!("{tree}.0.2.9"), "position": 9}, "going": null, "passed": [], "made_by": "export",
    });
    put(&folder.join(".skep/config"), config.to_string().as_bytes());
}

/// Whatever is refused is refused before a file is sent or a write goes, says
/// why, and leaves the folder as it was, skep's own part of it too.
#[test]
fn an_import_that_a_check_refuses_sends_nothing_and_leaves_the_folder_as_it_was() {
    let bench = Bench::new();
    let files: [(&str, &[u8]); 2] = [("a.txt", b"one\n"), ("logo.png", &binary(300, 7))];
    let folder = bench.folder("refused", &files);
    let wanted = look_at(&folder);
    let refused = |what: &str, wanted: &Wanted, board: &Board, went: &Shared<Went>, hand: &mut Hand<'_>, says: &str, next: Option<Next>| {
        let answer = import(Some(board), wanted, &mut hand.at(board), &System);
        assert_eq!((answer.ending, answer.next.as_ref()), (Ending::Refused, next.as_ref()), "{what}: {:?}", answer.said);
        assert!(answer.said.join("\n").contains(says), "{what}: {:?}", answer.said);
        sent_nothing(&answer, &went.lock().unwrap());
        assert!(hand.plans.is_empty(), "{what}: no plan was shown");
        assert!(!folder.join(".skep").exists(), "{what}: nothing is left in the folder");
        answer
    };

    let unclaimed = tempfile::tempdir().expect("a temp dir");
    let daemon = spawn_with(unclaimed.path(), true, MediaOptions::default());
    let went: Shared<Went> = Shared::default();
    let board = Board::new(origin_of(daemon.port()), Wire { inner: PlainHttp::new(), went: went.clone(), judge: Mutex::new(passes()) });
    let answer = refused("no claim", &wanted, &board, &went, &mut Hand::of(&bench), "has not been claimed", None);
    assert_eq!(answer.exit_code(), 3);

    let stranger = signer_from_seed(&[9; 32]);
    let (board, went) = bench.wired(passes());
    refused("no session", &wanted, &board, &went, &mut Hand::holding(&stranger, 1), "", None);

    let homeless = bench.another(2, false);
    let (board, went) = bench.wired(passes());
    let answer = refused("no home", &wanted, &board, &went, &mut Hand::holding(&homeless.device, homeless.principal), "This account has no home page yet. Run `skep bind` first; it makes one.", Some(Next::Bind));
    assert_eq!(answer.exit_code(), 3);

    let (board, went) = bench.wired(passes());
    let long = excluding(&wanted, &[&"x".repeat(9 << 20)]);
    refused("past a bound", &long, &board, &went, &mut Hand::of(&bench), "fewer `--exclude` patterns", None);

    let (board, went) = bench.wired(passes());
    let none = excluding(&wanted, &["*"]);
    refused("no file", &none, &board, &went, &mut Hand::of(&bench), "No file here comes in", None);

    // One name each: more than one line, and none.
    for name in [&b"two\nlines"[..], b""] {
        let (board, went) = bench.wired(passes());
        let named = Wanted { name: Some(name.to_vec()), ..wanted.clone() };
        refused("a name", &named, &board, &went, &mut Hand::of(&bench), "one line of 1 to 1024 bytes", None);
    }

    let (board, went) = bench.wired(passes());
    let gone = look_at(&folder.join("gone"));
    refused("no folder", &gone, &board, &went, &mut Hand::of(&bench), "is no folder to import", None);

    // No board at all: a stop at the first request, with nothing written.
    let (answer, went) = bench.made_as(&wanted, Box::new(|_, _| Fate::NotSent), &mut Hand::of(&bench));
    assert_eq!((answer.ending, answer.exit_code(), answer.next.as_ref()), (Ending::Stopped, 4, Some(&Next::Same)), "{:?}", answer.said);
    sent_nothing(&answer, &went);
}

/// Whose the folder's `.skep` is, is looked at first: what an import left
/// there is taken, a person's keys are left as they are, and of the records of
/// trees a look's of the same account alone gives way.
#[test]
fn whose_a_folders_own_record_is_decides_what_an_import_may_do_there() {
    let bench = Bench::new();
    let folder = |name: &str| bench.folder(name, &[("a.txt", b"one\n")]);
    let look = |folder: &Path| record::look(folder).expect("it reads");

    let unfinished = folder("unfinished");
    put(&unfinished.join(".skep/lock"), b"");
    put(&unfinished.join(".skep/files"), b"{\"version\":1,\"tree\":\"1.0.1.0.9\"}\n");
    bench.landed(&look_at(&unfinished));
    assert!(matches!(look(&unfinished), record::Standing::Record(_)));

    let keys = folder("home");
    put(&keys.join(".skep/lock"), b"");
    put(&keys.join(".skep/notebook.key"), b"not to be touched");
    let before = all_of(&keys.join(".skep"));
    let (answer, went) = bench.made(&look_at(&keys));
    assert_eq!((answer.ending, answer.exit_code(), answer.next.as_ref()), (Ending::Refused, 3, None));
    assert!(answer.said[0].contains("holds notebook.key, as the one that holds a person's keys does") && answer.said[0].contains("A folder beneath this one can be imported"), "{:?}", answer.said);
    sent_nothing(&answer, &went);
    assert_eq!(all_of(&keys.join(".skep")), before);
    let other = folder("other");
    put(&other.join(".skep/notes"), b"somebody's");
    let (answer, _) = bench.made(&look_at(&other));
    assert!(answer.said[0].contains("it holds notes. It is left as it is") && !answer.said[0].contains("keys"), "only where it holds some: {:?}", answer.said);

    // The account's document 1 is a published document, as a published tree is.
    let published = folder("published");
    put_config(&published, &bench, LISTING, 1);
    let (answer, went) = bench.made(&look_at(&published));
    assert_eq!((answer.ending, answer.tree.as_deref(), answer.next.as_ref()), (Ending::Refused, Some(LISTING), Some(&Next::WithNoKind)), "{:?}", answer.said);
    assert!(answer.said[0].contains(LISTING), "{:?}", answer.said);
    sent_nothing(&answer, &went);

    // The look of another account, which that account alone goes on with.
    let theirs = folder("theirs");
    let another = bench.another(2, true);
    let mut hand = Hand::holding(&another.device, another.principal);
    let (made, _) = bench.made_as(&look_at(&theirs), passes(), &mut hand);
    assert_eq!(made.ending, Ending::Landed, "{:?}", made.said);
    let (answer, went) = bench.made(&look_at(&theirs));
    assert_eq!((answer.ending, answer.tree.as_ref(), answer.next.as_ref()), (Ending::Refused, made.tree.as_ref(), Some(&Next::As(another.principal))), "{:?}", answer.said);
    assert!(answer.said[0].contains(&another.account) && answer.said[0].contains(&format!("principal {}", another.principal)) && answer.said[0].contains("without its `.skep`"), "{:?}", answer.said);
    sent_nothing(&answer, &went);

    // One's own look gives way, and which act made the folder stays said.
    let own = folder("own");
    let (first, _) = bench.landed(&look_at(&own));
    let config = String::from_utf8(fs::read(own.join(".skep/config")).expect("it reads")).expect("text");
    fs::write(own.join(".skep/config"), config.replace("\"made_by\":\"import\"", "\"made_by\":\"export\"")).expect("it is written");
    put(&own.join(".skep/aside/kept.txt"), b"kept");
    put(&own.join("b.txt"), b"two\n");
    let (second, _) = bench.landed(&look_at(&own));
    assert_ne!(first.tree, second.tree);
    let config = recorded(&own).config;
    assert_eq!((Some(config.tree), config.made_by), (second.tree.clone(), record::MadeBy::Export));
    assert_eq!((&second.kept_files[..], fs::read(own.join(".skep/aside/kept.txt")).expect("it stays")), (&["kept.txt".to_string()][..], b"kept".to_vec()));

    // A record that this build does not read stops the act with its path.
    for (config, says) in [("{\"version\":2}", "newer build"), ("{\"version\":1}", "older form, which this build does not read"), ("{", "does not read")] {
        let odd = folder("odd");
        put(&odd.join(".skep/config"), config.as_bytes());
        let (answer, went) = bench.made(&look_at(&odd));
        assert!(answer.ending == Ending::Refused && answer.said[0].contains(says) && answer.said[0].contains(".skep/config"), "{:?}", answer.said);
        assert_eq!(answer.said[0].contains(&format!("Move {} out of the folder, and run the same line again.", odd.join(".skep").display())), says.contains("older"), "{:?}", answer.said);
        sent_nothing(&answer, &went);
    }
}

/// An import says nothing of a folder's record that it could not stand behind:
/// a board whose chain was not read and one that gives none each stop it before
/// a write, each by its own words; and the record of an export that has not
/// ended stops a look, a plan and a line with neither kind alike.
#[test]
fn an_import_stops_where_the_folders_record_could_not_be_told_or_is_half_written() {
    let bench = Bench::new();
    let folder = bench.folder("project", &[("a.txt", b"one\n")]);
    let read = Arc::new(Mutex::new(Vec::new()));
    let kept = read.clone();
    // Which read gives the chain, by a run that loses nothing.
    let (plain, went) = bench.wired(Box::new(move |_, frame| {
        kept.lock().unwrap().push(frame.clone());
        Fate::Passes
    }));
    plain.board_term().expect("the term").expect("it stands");
    assert!(!went.lock().unwrap().is_empty());
    let term = read.lock().unwrap().iter().find(|frame| frame["op"] == "retrieve_v").cloned().expect("one read gives it");

    let lost = term.clone();
    let (answer, went) = bench.made_as(&look_at(&folder), Box::new(move |_, frame| if *frame == lost { Fate::NotSent } else { Fate::Passes }), &mut Hand::of(&bench));
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Stopped, 4), "{:?}", answer.said);
    sent_nothing(&answer, &went);
    // The board says that no document is there, as one with no head does.
    let mut none = term.clone();
    none["specs"][0]["doc"] = json!("1.0.1.0.999");
    let (answer, went) = bench.made_as(&look_at(&folder), Box::new(move |_, frame| if *frame == term { Fate::Becomes(none.clone()) } else { Fate::Passes }), &mut Hand::of(&bench));
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{:?}", answer.said);
    assert!(answer.said[0].contains("gives no chain"), "{:?}", answer.said);
    sent_nothing(&answer, &went);
    assert!(!folder.join(".skep").exists());

    // A record that an export is still behind.
    put_config(&folder, &bench, LISTING, 1);
    let config = folder.join(".skep/config");
    let going = fs::read_to_string(&config).expect("it reads").replace("\"going\":null", "\"going\":{\"address\":\"1.0.1.0.1.0.2.12\",\"position\":12}");
    fs::write(&config, going).expect("it is written");
    // A copy that the stopped export set aside is told of by whoever comes next.
    put(&folder.join(".skep/aside/1/a.txt"), b"mine\n");
    let next = Some(Next::Export { tree: LISTING.to_string(), folder: folder.clone(), at: "1.0.1.0.1.0.2.12".to_string() });
    for act in [Act::Make, Act::Plan] {
        let (answer, went) = bench.made(&Wanted { act, ..look_at(&folder) });
        assert_eq!((answer.ending, &answer.next), (Ending::Refused, &next), "{act:?}: {:?}", answer.said);
        assert!(answer.said[0].contains("1.0.1.0.1.0.2.12 has not ended"), "{:?}", answer.said);
        assert_eq!((&answer.kept_files[..], answer.said.last().map(String::as_str)), (&["1/a.txt".to_string()][..], Some("Set aside in `.skep/aside` before, and left there: 1/a.txt.")), "{act:?}");
        sent_nothing(&answer, &went);
    }
    let answer = without_a_kind(Some(&bench.board()), &SourceAt::Folder(folder.clone()));
    assert_eq!((answer.ending, &answer.next, &answer.kept_files[..]), (Ending::Refused, &next, &["1/a.txt".to_string()][..]), "{:?}", answer.said);

    // Files staged with no record yet are an export's, and no import's.
    fs::remove_file(&config).expect("the test's own");
    put(&folder.join(".skep/staging/1"), b"one\n");
    let (answer, went) = bench.made(&look_at(&folder));
    assert!(answer.ending == Ending::Refused && answer.said[0].contains("an export that stopped before it wrote the folder's record"), "{:?}", answer.said);
    sent_nothing(&answer, &went);
    // An import's own trial of the disk, left by a kill, is no sign of one;
    // and what was set aside there is named.
    fs::remove_file(folder.join(".skep/staging/1")).expect("the test's own");
    put(&folder.join(".skep/staging/trial-one"), b"one");
    put(&folder.join(".skep/aside/2/b.txt"), b"kept");
    let (answer, _) = bench.landed(&look_at(&folder));
    assert_eq!(answer.kept_files, ["1/a.txt", "2/b.txt"]);
}

/// A filesystem of a test's own: one that exchanges no two files, or one that
/// says that a path stands on another.
struct Odd {
    exchanges: bool,
    apart: Option<PathBuf>,
}

impl Filesystem for Odd {
    fn exchange(&self, one: Spot<'_>, other: Spot<'_>) -> io::Result<()> {
        if self.exchanges { System.exchange(one, other) } else { Err(io::ErrorKind::Unsupported.into()) }
    }

    fn device(&self, path: &Path, seen: u64) -> u64 {
        if self.apart.as_deref() == Some(path) { seen + 1 } else { seen }
    }
}

/// A folder that could hold no working folder is refused before anything is
/// sent, and nothing is left in it.
#[test]
fn a_folder_whose_files_cannot_be_exchanged_is_refused_before_anything_is_sent() {
    let bench = Bench::new();
    let folder = project(&bench);
    // Told by the folder that a file stands in, and never by the file.
    let far = folder.join("s\u{e9}");
    for (odd, says) in [(Odd { exchanges: false, apart: None }, "cannot exchange two files in one step"), (Odd { exchanges: true, apart: Some(far) }, "on another filesystem than the folder itself, where no file can be put in its place in one step: s\u{e9}/main.rs")] {
        for act in [Act::Make, Act::Plan] {
            let (board, went) = bench.wired(passes());
            let mut hand = Hand::of(&bench);
            let answer = import(Some(&board), &Wanted { act, ..look_at(&folder) }, &mut hand.at(&board), &odd);
            // Whether two files are exchanged takes a write to tell, which a
            // plan makes none of.
            if act == Act::Plan && !odd.exchanges {
                assert_eq!(answer.ending, Ending::Done);
            } else {
                assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{act:?}: {:?}", answer.said);
                assert!(answer.said[0].to_lowercase().contains(says), "{act:?}: {:?}", answer.said);
            }
            sent_nothing(&answer, &went.lock().unwrap());
            assert!(!folder.join(".skep").exists());
        }
    }
}

/// While one run is at work in a folder another waits, and sends no file and
/// no write: over files that go by the upload, and over texts alone. It then
/// meets what the first made.
#[test]
fn a_second_run_in_a_folder_waits_for_the_first_and_writes_nothing_till_then() {
    let bench = Bench::new();
    let logo = binary(300, 7);
    let files: [(&str, &[u8]); 2] = [("a.txt", b"one\n"), ("logo.png", &logo)];
    for (name, files, first_write) in [("with-uploads", &files[..], "POST /blob/upload"), ("texts", &files[..1], "POST /op create_new_document")] {
        let folder = bench.folder(name, files);
        // The first run stops at its first write till the second has come to
        // the lock, or has ended without.
        let (at_work, go_on) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
        let (at_work_tx, go_on_rx) = (at_work.0, go_on.1);
        let mut held = false;
        let judge: Judge = Box::new(move |line, _| {
            if line.starts_with(first_write) && !std::mem::replace(&mut held, true) {
                at_work_tx.send(()).expect("the test listens");
                let _ = go_on_rx.recv();
            }
            Fate::Passes
        });
        let (origin, device) = (bench.origin(), &bench.device);
        let wanted = look_at(&folder);
        std::thread::scope(|scope| {
            let (one, _) = bench.wired(judge);
            let first = scope.spawn({
                let wanted = wanted.clone();
                move || import(Some(&one), &wanted, &mut Hand::holding(device, 1).at(&one), &System)
            });
            at_work.1.recv().expect("the first run writes");
            let went: Shared<Went> = Shared::default();
            let two = Board::new(origin, Wire { inner: PlainHttp::new(), went: went.clone(), judge: Mutex::new(passes()) });
            let go_on = go_on.0;
            let mut waited = Waits { hand: Hand::holding(device, 1), go_on: Some(go_on), went: went.clone(), then: 0, meanwhile: None };
            let second = import(Some(&two), &wanted, &mut WaitsAt { waits: &mut waited, board: &two, session: None }, &System);
            drop(waited.go_on.take());
            let first = first.join().expect("the first run");
            assert_eq!(first.ending, Ending::Landed, "{name}: {:?}", first.said);
            assert_eq!((second.ending, &second.tree), (Ending::Unchanged, &first.tree), "{name}: {:?}", second.said);
            assert!(waited.then > 0, "{name}: it waited");
            sent_nothing(&second, &went.lock().unwrap());
        });
    }
}

/// A hand that lets the first run go on once this one waits.
struct Waits<'h> {
    hand: Hand<'h>,
    go_on: Option<std::sync::mpsc::Sender<()>>,
    went: Shared<Went>,
    /// How many requests had gone when it waited.
    then: usize,
    /// What is done while it waits, once the first run goes on.
    meanwhile: Option<Box<dyn FnOnce() + 'h>>,
}

struct WaitsAt<'b, 'h> {
    waits: &'b mut Waits<'h>,
    board: &'b Board,
    session: Option<Session<'b>>,
}

impl Seat for WaitsAt<'_, '_> {
    fn session(&mut self) -> Result<Opened, Halt> {
        let session = handshake(self.board, Scope::Content, self.waits.hand.device, self.waits.hand.principal, Site::Session)?;
        Ok(opened(self.session.insert(session)))
    }

    fn own_secrets(&self) -> OwnSecrets {
        OwnSecrets::none()
    }

    fn shown(&mut self, plan: &Plan) {
        self.waits.hand.plans.push(plan.clone());
    }

    fn waiting(&mut self) {
        self.waits.then = self.waits.went.lock().unwrap().len();
        drop(self.waits.go_on.take());
        if let Some(meanwhile) = self.waits.meanwhile.take() {
            meanwhile();
        }
    }
}

/// What is published is published for good, so the library itself makes no
/// published tree and goes on with none, whoever calls it: no request is made.
/// Its plan is shown all the same.
#[test]
fn a_published_import_is_refused_before_any_request() {
    let bench = Bench::new();
    let folder = bench.folder("made", &[("a.txt", b"one\n")]);
    let wanted = Wanted { published: true, ..look_at(&folder) };
    for wanted in [wanted.clone(), going_on(&wanted)] {
        let (answer, went) = bench.made(&wanted);
        assert_eq!((answer.ending, answer.exit_code(), went.len(), answer.next.as_ref()), (Ending::Refused, 3, 0, None), "{:?}", answer.said);
        assert!(answer.said[0].contains("does not have the published import yet") && !answer.said[0].contains("the check"), "{:?}", answer.said);
        assert!(!folder.join(".skep").exists());
    }
    let (answer, went) = bench.made(&Wanted { act: Act::Plan, ..wanted });
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Done, 0), "{:?}", answer.said);
    sent_nothing(&answer, &went);
    let said = answer.plan.expect("a plan").said().join("\n");
    assert!(said.contains("Published: anyone can read it") && said.contains(&format!("This writes to {}, as {ACCOUNT}.", bench.origin())), "{said}");
}

// ── WHAT THE CHECK FOR SECRETS FINDS ──────────────────────────────────────

/// A token of a service's, put together as the test runs.
fn a_token() -> String {
    ["gh", "p_", &"a1B2c3".repeat(6)].concat()
}

/// A PRIVATE IMPORT IS TOLD WHAT WAS FOUND AND GOES ON. A token in a file and a
/// key file of the person's own store that does not read are shown in the plan,
/// ahead of the first write, and stand in the answer, and the tree lands whole.
/// Run again with nothing changed the import shows no plan, and tells them all
/// the same.
#[test]
fn a_private_import_tells_each_secret_and_goes_on_and_no_ending_is_silent() {
    let bench = Bench::new();
    let token = a_token();
    let text = format!("one\nkey {token}\n");
    let folder = bench.folder("made", &[("a.txt", text.as_bytes())]);
    let store = FileStore::open(bench.dir.path().join("store"));
    fs::write(bench.dir.path().join("store/keys/old.key"), "{\"type\":").expect("a key file cut short");
    let hand = || Hand { store: Some(FileStore::open(bench.dir.path().join("store"))), ..Hand::of(&bench) };
    assert_eq!(store.own_secrets().unread().len(), 1, "the premise: one key file does not read");

    let mut first = hand();
    let went: Shared<String> = Shared::default();
    let noted = went.clone();
    let judge: Judge = Box::new(move |line, _| {
        noted.lock().unwrap().push(line.to_string());
        Fate::Passes
    });
    // Which writes had gone when the plan was shown.
    first.at_the_plan = Some(Box::new(move || {
        let went = went.lock().unwrap();
        assert!(!went.iter().any(|line| line.ends_with(" create_new_document") || line.ends_with(" insert")), "shown before a write: {went:?}");
    }));
    let (answer, _) = bench.made_as(&look_at(&folder), judge, &mut first);
    assert_eq!((answer.ending, answer.exit_code(), first.plans.len()), (Ending::Landed, 0, 1), "{:?}", answer.said);
    let told = |lines: &[String]| {
        for line in ["  a.txt, line 2: a token of GitHub's", "  not judged: `old.key` in this machine's key store: it holds no key that skep can read"] {
            assert!(lines.iter().any(|said| said.starts_with(line)), "{line}: {lines:?}");
        }
        assert!(!lines.join("\n").contains(&token), "no word of it: {lines:?}");
    };
    told(&first.plans[0].before_the_act());
    told(&answer.said);
    let tree = answer.tree.as_deref().expect("a tree");
    assert_eq!(bench.holds(tree), BTreeMap::from([("a.txt".to_string(), ("100644".to_string(), text.clone().into_bytes()))]), "it came in whole");

    let mut second = hand();
    let (answer, went) = bench.made_as(&look_at(&folder), passes(), &mut second);
    assert_eq!((answer.ending, answer.exit_code(), second.plans.len()), (Ending::Unchanged, 0, 0), "{:?}", answer.said);
    sent_nothing(&answer, &went);
    told(&answer.said);
    let document = answer.document(None, None);
    assert_eq!((&document["matches"][0]["path"], &document["matches"][0]["line"], &document["stopped_by"]), (&"a.txt".into(), &2.into(), &Value::Null), "{document}");
}

/// A PLAN MADE AGAIN IS SHOWN AGAIN WHERE IT IS ANOTHER ONE. The second of two
/// runs in one folder waits for the first. A token put in a file meanwhile
/// makes its plan another, which is shown, the token in it, before anything of
/// it is written; where nothing changed but the first run's own look, nothing
/// is shown twice.
#[test]
fn a_plan_made_again_after_a_wait_is_shown_again_where_it_differs() {
    let bench = Bench::new();
    let token = a_token();
    for (name, changes) in [("changed", true), ("as-it-was", false)] {
        let folder = bench.folder(name, &[("a.txt", b"one\n")]);
        let (at_work_tx, at_work_rx) = std::sync::mpsc::channel();
        let (go_on_tx, go_on_rx) = std::sync::mpsc::channel::<()>();
        let mut held = false;
        let judge: Judge = Box::new(move |line, _| {
            if line.starts_with("POST /op create_new_document") && !std::mem::replace(&mut held, true) {
                at_work_tx.send(()).expect("the test listens");
                let _ = go_on_rx.recv();
            }
            Fate::Passes
        });
        let (origin, device, wanted) = (bench.origin(), &bench.device, look_at(&folder));
        std::thread::scope(|scope| {
            let (one, _) = bench.wired(judge);
            let first = scope.spawn({
                let wanted = wanted.clone();
                move || import(Some(&one), &wanted, &mut Hand::holding(device, 1).at(&one), &System)
            });
            at_work_rx.recv().expect("the first run writes");
            let went: Shared<Went> = Shared::default();
            let two = Board::new(origin, Wire { inner: PlainHttp::new(), went: went.clone(), judge: Mutex::new(passes()) });
            let at = folder.join("a.txt");
            let text = format!("one\n{token}\n");
            // The first run ends, and only then is the file another one.
            let meanwhile = move || {
                let first = first.join().expect("the first run");
                assert_eq!(first.ending, Ending::Landed, "{name}: {:?}", first.said);
                if changes {
                    put(&at, text.as_bytes());
                }
            };
            let mut waited = Waits { hand: Hand::holding(device, 1), go_on: Some(go_on_tx), went, then: 0, meanwhile: Some(Box::new(meanwhile)) };
            let second = import(Some(&two), &wanted, &mut WaitsAt { waits: &mut waited, board: &two, session: None }, &System);
            drop(waited.go_on.take());
            assert!(waited.then > 0, "{name}: it waited");
            let plans: Vec<bool> = waited.hand.plans.iter().map(|plan| plan.before_the_act().iter().any(|line| line == "  a.txt, line 2: a token of GitHub's")).collect();
            if changes {
                assert_eq!((second.ending, plans), (Ending::Landed, vec![false, true]), "{name}: {:?}", second.said);
            } else {
                assert_eq!((second.ending, plans), (Ending::Unchanged, vec![false]), "{name}: {:?}", second.said);
            }
        });
    }
}

// ── THE FILES THAT GO BY THE UPLOAD ───────────────────────────────────────

/// Where the board keeps the file of these bytes.
pub(super) fn kept(bench: &Bench, bytes: &[u8]) -> PathBuf {
    bench.dir.path().join("board/blobs/blake3").join(blake3::hash(bytes).to_hex().as_str())
}

/// How many uploads a log began.
fn begun(went: &[Went]) -> usize {
    went.iter().filter(|went| went.line.starts_with("POST /blob/upload")).count()
}

/// Where every place for an upload is taken, a file that is still to be sent
/// has none: the import is refused with each upload and its day, unless a
/// person ends them, and then the same import goes on. A plan ends none and
/// asks nothing. Where nothing is to be sent, no place is wanted.
#[test]
fn with_no_place_for_an_upload_an_import_waits_for_a_persons_word() {
    let bench = Bench::new();
    let folder = bench.folder("made", &[("a.txt", b"one\n"), ("logo.png", &binary(300, 7))]);
    let wanted = look_at(&folder);
    let stand = |n: usize| (0..n).map(|_| upload::create(&bench.board(), Some(&bench.bare), 1000).expect("an upload begins")).collect::<Vec<Upload>>();
    let open = stand(8);

    let (answer, went) = bench.made(&wanted);
    assert_eq!((answer.ending, answer.exit_code(), answer.next.as_ref()), (Ending::Refused, 3, Some(&Next::Same)), "{:?}", answer.said);
    assert_eq!((answer.said[0].as_str(), answer.said.len()), ("This account has no place left for another upload.", 10));
    let day = answer.said[1].strip_prefix("0 bytes of 1000 bytes, lapses on ").expect("a line an upload");
    assert_eq!(answer.said[9], format!("The first lapses on {day}. From that day the same line can go on."));
    sent_nothing(&answer, &went);

    // A plan ends as the act would, and asks nothing.
    let mut hand = Hand { ends: true, ..Hand::of(&bench) };
    let (answer, went) = bench.made_as(&Wanted { act: Act::Plan, ..wanted.clone() }, passes(), &mut hand);
    assert_eq!((answer.ending, answer.exit_code(), hand.asked.len()), (Ending::Refused, 3, 0), "{:?}", answer.said);
    sent_nothing(&answer, &went);
    assert_eq!(bench.deposits().uploads.len(), 8);

    // One of them is still being sent: its stream is held open, which the
    // board says once an act meets it.
    let port = bench.daemon.as_ref().expect("a daemon").port();
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let head = format!("PATCH /blob/upload/{}?offset=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: 1000\r\nSkepd-Session: {}\r\n\r\n", open[3].id, bench.bare.as_str());
    io::Write::write_all(&mut stream, format!("{head}{}", "x".repeat(100)).as_bytes()).expect("the first bytes");
    let held = (0..1000).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(10));
        matches!(upload::resume(&bench.board(), Some(&bench.bare), &open[3].id, u64::MAX >> 1, 0, &mut io::empty()), Err(upload::ActFault::Refused(refusal)) if refusal.why == upload::Why::UploadHeld)
    });
    assert!(held, "the stream holds its upload");
    let (answer, _) = bench.made_as(&wanted, passes(), &mut hand);
    assert_eq!((answer.ending, hand.asked.len(), hand.asked[0].len()), (Ending::Landed, 1, 9), "{:?}", answer.said);
    assert!(hand.told.iter().any(|line| line.starts_with("Still being sent, and left: ")) && hand.told.contains(&"The uploads are ended, and the import goes on.".to_string()), "{:?}", hand.told);
    assert_eq!(bench.deposits().uploads.iter().map(|upload| &upload.id).collect::<Vec<_>>(), [&open[3].id]);
    drop(stream);

    // Its file is on the board, so nothing is to be sent.
    let other = bench.folder("other", &[("b.txt", b"two\n"), ("same.png", &binary(301, 7))]);
    let sender = Sender::new(&bench.board(), &bench.bare).and_then(|sender| sender.send(&mut Cursor::new(binary(301, 7)), 301));
    sender.expect("the file is sent");
    let standing = bench.deposits().uploads.len();
    stand(8 - standing);
    let mut hand = Hand::of(&bench);
    let (answer, went) = bench.made_as(&look_at(&other), passes(), &mut hand);
    assert_eq!((answer.ending, hand.asked.len(), begun(&went)), (Ending::Landed, 0, 0), "{:?}", answer.said);
}

/// The board refuses one file of five: no tree is made, the answer names that
/// file and the ones sent before it with the day each lapses, and the same
/// line sends what is left and nothing twice.
#[test]
fn a_refused_file_leaves_nothing_of_a_tree_and_the_next_run_sends_what_is_left() {
    let bench = Bench::new();
    let sizes = [("a.bin", 100), ("b.bin", 101), ("c.bin", 5000), ("d.bin", 102), ("e.bin", 103)];
    let files: Vec<(&str, Vec<u8>)> = sizes.iter().map(|(path, size)| (*path, binary(*size, 5))).collect();
    let folder = bench.folder("five", &files.iter().map(|(path, bytes)| (*path, &bytes[..])).collect::<Vec<_>>());
    let limits = |cap: Option<u64>| bench.daemon.as_ref().expect("a daemon").daemon().install_media_limits(None, None, None, cap, None).expect("the limits");
    let mut hand = Hand::of(&bench);
    hand.at_the_plan = Some(Box::new(|| limits(Some(1000))));
    let (answer, went) = bench.made_as(&look_at(&folder), passes(), &mut hand);
    assert_eq!((answer.ending, answer.exit_code(), answer.wrote, writes(&went).len()), (Ending::Refused, 3, false, 0), "{:?}", answer.said);
    assert!(answer.said[0].starts_with("The board did not take c.bin: ") && answer.said[0].ends_with("No tree was made."), "{:?}", answer.said);
    let leased = bench.deposits();
    let sent: Vec<(&str, u64, Option<u64>)> = answer.sent.iter().map(|sent| (sent.path.as_str(), sent.size, sent.expires)).collect();
    let expires = |bytes: &[u8]| leased.find(&Cell { hash: *blake3::hash(bytes).as_bytes(), size: bytes.len() as u64 }).map(|deposit| deposit.expires);
    assert_eq!(sent, [("a.bin", 100, expires(&files[0].1)), ("b.bin", 101, expires(&files[1].1))]);
    assert!(sent.iter().all(|(_, _, expires)| expires.is_some()));
    assert!(answer.said[1].starts_with("Sent and not yet placed, each counted against the account until the board lets it go: a.bin until 20"), "{:?}", answer.said);
    assert!(trees(&Reader::new(&bench.board(), Some(&bench.bare)), ACCOUNT).expect("the trees").is_empty() && !folder.join(".skep").exists());

    limits(None);
    let (answer, went) = bench.landed(&look_at(&folder));
    let begun: Vec<&str> = went.iter().filter_map(|went| went.line.strip_prefix("POST /blob/upload?length=")).collect();
    assert_eq!((begun, answer.sent.len()), (vec!["5000", "102", "103"], 0));
    assert_eq!(bench.holds(answer.tree.as_deref().expect("a tree")).values().map(|(_, bytes)| bytes.len()).collect::<Vec<_>>(), [100, 101, 5000, 102, 103]);
}

/// A board that takes no uploads takes the rest of a project, each file it
/// lacks named in the plan before the first write; and a project of texts
/// alone asks a board nothing about uploads but its health.
#[test]
fn uploads_are_asked_about_only_where_a_file_goes_by_one() {
    let texts = Bench::new();
    let folder = texts.folder("texts", &[("a.txt", b"one\n")]);
    let (_, went) = texts.landed(&look_at(&folder));
    assert!(!went.iter().any(|went| went.line.contains("/blob")), "{:?}", went.iter().map(|went| &went.line).collect::<Vec<_>>());
    assert!(went.iter().any(|went| went.line == "GET /health"));

    let bench = Bench::taking(no_uploads());
    let folder = project(&bench);
    let mut hand = Hand::of(&bench);
    let (answer, went) = bench.made_as(&look_at(&folder), passes(), &mut hand);
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    let [plan] = &hand.plans[..] else { panic!("one plan was shown") };
    assert!(plan.rows().iter().any(|row| row.starts_with("left out  binary   logo.png")), "{}", plan.rows().join("\n"));
    let statement: Value = serde_json::from_str(&plan.statement).expect("a statement");
    assert_eq!((&statement["no_uploads"], &statement["left_out"]["binary"]), (&json!(true), &json!(1)));
    let mut holds = of_the_project();
    holds.remove("logo.png");
    assert_eq!(bench.holds(answer.tree.as_deref().expect("a tree")), holds);
    assert!(!went.iter().any(|went| went.line.contains("/blob")));

    // Where every file goes by one, nothing is left to look at.
    let folder = bench.folder("pictures", &[("logo.png", &binary(300, 7))]);
    let (answer, went) = bench.made(&look_at(&folder));
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3));
    assert!(answer.said[0].contains("every one of them goes by the upload"), "{:?}", answer.said);
    sent_nothing(&answer, &went);
}

/// What was shown is what is brought in: a file that is another by the time
/// it is read to be sent stops the import, and is named, with the files that
/// went before it. So does a text that is another before the first write.
#[test]
fn a_file_that_is_another_than_the_plan_read_stops_the_import() {
    let bench = Bench::new();
    let changes: [(&str, Change); 5] = [
        ("changed at an equal length", |at| fs::write(at.join("b.bin"), binary(100, 9)).expect("it is written")),
        ("grown", |at| fs::write(at.join("b.bin"), binary(140, 2)).expect("it is written")),
        ("gone", |at| fs::remove_file(at.join("b.bin")).expect("it goes")),
        ("a symlink now", |at| {
            fs::remove_file(at.join("b.bin")).expect("it goes");
            symlink("a.bin", at.join("b.bin")).expect("a symlink");
        }),
        ("a text changed", |at| fs::write(at.join("t.txt"), "two\n").expect("it is written")),
    ];
    for (k, (what, change)) in changes.iter().enumerate() {
        let folder = bench.folder(&format!("made-{k}"), &[("a.bin", &binary(100, 20 + k as u8)), ("b.bin", &binary(100, 40 + k as u8)), ("c.bin", &binary(100, 60 + k as u8)), ("t.txt", b"one\n")]);
        let mut hand = Hand::of(&bench);
        hand.at_the_plan = Some(Box::new(|| change(&folder)));
        let (answer, went) = bench.made_as(&look_at(&folder), passes(), &mut hand);
        assert_eq!((answer.ending, answer.exit_code(), answer.next.as_ref(), writes(&went).len()), (Ending::Refused, 3, Some(&Next::Same), 0), "{what}: {:?}", answer.said);
        let (differs, sent): (&str, &[&str]) = if k == 4 { ("t.txt", &["a.bin", "b.bin", "c.bin"]) } else { ("b.bin", &["a.bin"]) };
        assert_eq!((&answer.differing_files[..], answer.sent.iter().map(|sent| sent.path.as_str()).collect::<Vec<_>>()), (&[differs.to_string()][..], sent.to_vec()), "{what}");
        assert!(answer.said[0].starts_with(&format!("Not as the plan read it: {differs}.")) && answer.said[1].contains("a.bin until 20"), "{what}: {:?}", answer.said);
        assert_eq!(begun(&went), sent.len(), "{what}");
    }
}

/// Each content is sent once and fetched back once, whoever sent it, and is
/// held to its hash as it comes: a file that the board damaged stops the
/// import before the tree has a state.
#[test]
fn each_content_is_fetched_back_once_and_one_damaged_on_the_board_is_met() {
    let bench = Bench::new();
    let sent = Sender::new(&bench.board(), &bench.bare).and_then(|sender| sender.send(&mut Cursor::new(binary(80, 1)), 80));
    sent.expect("an earlier run's file");
    let folder = bench.folder("made", &[("a.bin", &binary(70, 1)), ("again/a.bin", &binary(70, 1)), ("earlier.bin", &binary(80, 1))]);
    let (answer, went) = bench.landed(&look_at(&folder));
    let fetched = |went: &[Went]| went.iter().filter(|went| went.line.starts_with("GET /blob?i=")).count();
    assert_eq!((begun(&went), fetched(&went)), (1, 2));
    assert_eq!(bench.holds(answer.tree.as_deref().expect("a tree")).len(), 3);

    let damaged = bench.folder("damaged", &[("a.txt", b"one\n"), ("d.bin", &binary(90, 1))]);
    let at = kept(&bench, &binary(90, 1));
    let judge: Judge = Box::new(move |line, _| {
        if line.ends_with("create_new_document") && fs::read(&at).expect("the board keeps it") == binary(90, 1) {
            fs::set_permissions(&at, fs::Permissions::from_mode(0o644)).expect("its mode");
            fs::write(&at, binary(90, 2)).expect("it is damaged");
        }
        Fate::Passes
    });
    let (answer, went) = bench.made_as(&look_at(&damaged), judge, &mut Hand::of(&bench));
    assert_eq!((answer.ending, answer.exit_code(), answer.next.as_ref()), (Ending::Mismatched, 3, Some(&Next::Continue)), "{:?}", answer.said);
    assert_eq!((&answer.differing_files[..], fetched(&went)), (&["d.bin".to_string()][..], 1));
    assert!(answer.snapshot.is_none() && !went.iter().any(|went| went.op() == "make_link" && went.frame.to_string().contains(T_SNAPSHOT)), "no state was made");
}

// ── AN ANSWER LOST, AND A RUN THAT ENDS ───────────────────────────────────

/// The least project that takes a write of each kind: a text that runs in a
/// folder, a symlink, a file that holds nothing, and one that goes by the
/// upload.
fn little(bench: &Bench, name: &str, seed: u8) -> PathBuf {
    let at = bench.folder(name, &[("d/run.sh", b"#!/bin/sh\n"), ("empty", b""), ("logo.png", &binary(300, seed))]);
    may_run(&at.join("d/run.sh"));
    symlink("d/run.sh", at.join("latest")).expect("a symlink");
    at
}

/// What a look at [`little`] holds.
fn of_the_little(seed: u8) -> BTreeMap<String, (String, Vec<u8>)> {
    let rows: [(&str, &str, Vec<u8>); 4] =
        [("d/run.sh", "100755", b"#!/bin/sh\n".to_vec()), ("empty", "100644", Vec::new()), ("latest", "120000", b"d/run.sh".to_vec()), ("logo.png", "100644", binary(300, seed))];
    rows.into_iter().map(|(path, mode, bytes)| (path.to_string(), (mode.to_string(), bytes))).collect()
}

/// The writes of an import of [`little`], in their order.
const STEPS: [&str; 21] = [
    "the tree's mint", "the designation", "the draft's mint", "the list", "the statement", "the title", "the words", "a draft of d/run.sh", "its words", "a draft of empty", "a draft of logo.png", "its cell",
    "the path of d/run.sh", "its mode", "the path of empty", "latest", "the path of logo.png", "the files of d", "the names of d", "the names of the root", "the snapshot",
];

/// The step after which the tree is named after its source.
const TITLED: usize = 6;

/// Whether a request is a write of a tree's.
fn is_a_write(frame: &Value) -> bool {
    matches!(frame["op"].as_str(), Some("create_new_document" | "make_link" | "insert" | "reinstate" | "nullify"))
}

/// A judge that lets `n` writes pass, and then no request at all: the run has
/// ended there.
fn ended_after(n: usize) -> Judge {
    let mut wrote = 0;
    Box::new(move |_, frame| {
        if is_a_write(frame) {
            wrote += 1;
        }
        // Its reads between the last write that passed and the next are made.
        if wrote > n { Fate::NotSent } else { Fate::Passes }
    })
}

/// Every write of the account past `since`, oldest first: each row's op.
fn written(bench: &Bench, since: u64) -> Vec<String> {
    let query = skep_client::board::ChangesQuery { since, under: Some(ACCOUNT), limit: Some(4096), ..Default::default() };
    match bench.board().changes(Some(&bench.bare), &query).expect("the feed") {
        skep_client::board::ChangesAnswer::Page(page) => {
            assert!(!page.more, "one page");
            page.changes.iter().map(|row| row["op"].as_str().expect("an op").to_string()).collect()
        }
        _ => panic!("no page"),
    }
}

fn head(bench: &Bench) -> u64 {
    typed_at(&bench.board(), &bench.bare, LISTING)
}

fn listed(bench: &Bench) -> Vec<skep_client::tree::home::Listed> {
    trees(&Reader::new(&bench.board(), Some(&bench.bare)), ACCOUNT).expect("the account's trees")
}

/// Each write of an import, its answer lost, is asked again once as it was
/// and leaves one of each thing on the board. Where the second answer is lost
/// too the run ends there, says that it does not know, and sends nothing more.
#[test]
fn a_write_whose_answer_is_lost_is_asked_again_once_and_leaves_one_copy() {
    let bench = Bench::new();
    let plain = little(&bench, "plain", 0);
    let since = head(&bench);
    let (_, went) = bench.landed(&look_at(&plain));
    let whole = written(&bench, since);
    assert_eq!((writes(&went).len(), whole.len()), (STEPS.len(), STEPS.len()), "{:?}", writes(&went).iter().map(|went| went.op()).collect::<Vec<_>>());

    for (n, step) in STEPS.iter().enumerate() {
        let folder = little(&bench, &format!("lost-{n}"), 1);
        let since = head(&bench);
        let mut wrote = 0;
        let judge: Judge = Box::new(move |_, frame| {
            wrote += usize::from(is_a_write(frame));
            if is_a_write(frame) && wrote == n + 1 { Fate::AnswerLost } else { Fate::Passes }
        });
        let (answer, went) = bench.made_as(&look_at(&folder), judge, &mut Hand::of(&bench));
        assert_eq!(answer.ending, Ending::Landed, "{step}: {:?}", answer.said);
        assert_eq!(written(&bench, since), whole, "{step}: one copy of each");
        let sent: Vec<&Value> = went.iter().map(|went| &went.frame).filter(|frame| is_a_write(frame)).collect();
        assert_eq!((sent.len(), sent[n]), (STEPS.len() + 1, sent[n + 1]), "{step}: asked again as it was");
        assert_eq!(bench.holds(answer.tree.as_deref().expect("a tree")), of_the_little(1), "{step}");
    }

    for (n, step) in STEPS.iter().enumerate().filter(|(n, _)| [0, 1, 4, 5, 8, 12, 17, 20].contains(n)) {
        let folder = little(&bench, &format!("twice-{n}"), 1);
        let mut wrote = 0;
        let judge: Judge = Box::new(move |_, frame| {
            wrote += usize::from(is_a_write(frame));
            if is_a_write(frame) && (wrote == n + 1 || wrote == n + 2) { Fate::AnswerLost } else { Fate::Passes }
        });
        let (answer, went) = bench.made_as(&look_at(&folder), judge, &mut Hand::of(&bench));
        assert_eq!((answer.ending, answer.exit_code(), answer.wrote, answer.next.as_ref()), (Ending::Unknown, 3, true, Some(&Next::Same)), "{step}: {:?}", answer.said);
        assert_eq!(went.iter().filter(|went| is_a_write(&went.frame)).count(), n + 2, "{step}: nothing went after it");
        assert!(answer.said[0].starts_with("Whether the board took a `"), "{step}: {:?}", answer.said);
    }
}

/// A file whose last answer is lost is looked for and not sent again, and a
/// creation whose answer is lost ends the run with no tree begun.
#[test]
fn a_file_whose_answer_is_lost_is_looked_for_and_not_sent_again() {
    let bench = Bench::new();
    let folder = bench.folder("made", &[("logo.png", &binary(300, 1))]);
    let mut lost = false;
    let judge: Judge = Box::new(move |line, _| if line.starts_with("PATCH") && !std::mem::replace(&mut lost, true) { Fate::AnswerLost } else { Fate::Passes });
    let (answer, went) = bench.made_as(&look_at(&folder), judge, &mut Hand::of(&bench));
    assert_eq!((answer.ending, begun(&went), went.iter().filter(|went| went.line.starts_with("PATCH")).count()), (Ending::Landed, 1, 1), "{:?}", answer.said);

    let folder = bench.folder("begun", &[("logo.png", &binary(300, 2))]);
    let judge: Judge = Box::new(|line, _| if line.starts_with("POST /blob/upload") { Fate::AnswerLost } else { Fate::Passes });
    let (answer, went) = bench.made_as(&look_at(&folder), judge, &mut Hand::of(&bench));
    assert_eq!((answer.ending, answer.exit_code(), begun(&went), writes(&went).len()), (Ending::Stopped, 4, 1, 0), "{:?}", answer.said);
    // What the board began is told by the next run's plan, with its day.
    let mut hand = Hand::of(&bench);
    let (answer, _) = bench.made_as(&look_at(&folder), passes(), &mut hand);
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    let said = hand.plans[0].said();
    let open = said.iter().position(|line| line == "1 unfinished upload stands in this account:").unwrap_or_else(|| panic!("{said:?}"));
    assert!(said[open + 1].starts_with("0 bytes of 300 bytes, lapses on 20"), "{said:?}");
}

/// An import ended after each of its writes in turn. Up to the title nothing
/// on the board says what the tree is of: the next start says that such a
/// tree stands, with the one line that gives it up, and makes another. After
/// it the next start is refused, and names the tree, its newest write and both
/// ways on; to go on finds everything that landed, by the source alone, and
/// leaves one of each thing.
#[test]
fn an_import_is_gone_on_with_wherever_it_stopped() {
    let bench = Bench::new();
    for (n, step) in STEPS.iter().enumerate().map(|(n, _)| (n, if n == 0 { "the uploads" } else { STEPS[n - 1] })) {
        let folder = little(&bench, &format!("stopped-{n}"), 1);
        let since = head(&bench);
        let before = listed(&bench).len();
        let (stopped, went) = bench.made_as(&look_at(&folder), ended_after(n), &mut Hand::of(&bench));
        assert_eq!((stopped.ending, stopped.exit_code(), writes(&went).len()), (Ending::Stopped, if n == 0 { 4 } else { 3 }, n), "after {step}: {:?}", stopped.said);
        let next = match (n, &stopped.tree) {
            (0 | 1, _) => Next::Same,
            (_, tree) if n < TITLED => Next::Abandon { tree: tree.clone() },
            _ => Next::Continue,
        };
        assert_eq!(stopped.next, Some(next), "after {step}");
        assert_eq!(listed(&bench).len(), before + usize::from(n > 1), "after {step}");

        let mut hand = Hand::of(&bench);
        let (again, went) = bench.made_as(&look_at(&folder), passes(), &mut hand);
        if n < TITLED {
            assert_eq!(again.ending, Ending::Landed, "after {step}: {:?}", again.said);
            assert_ne!(again.tree, stopped.tree, "after {step}");
            let said = hand.plans[0].said();
            let named = said.iter().any(|line| stopped.tree.as_ref().is_some_and(|tree| line.contains(&format!("`skep import --abandon --tree {tree}`")) && line.contains("was made on 20")));
            assert_eq!(named, n > 1, "after {step}: {said:?}");
            if n > 1 {
                let which = Stopped::Tree(stopped.tree.clone().expect("a tree"));
                let (board, _) = bench.wired(passes());
                let given_up = abandon(&board, &which, &mut Hand::of(&bench).at(&board));
                assert_eq!((given_up.ending, given_up.exit_code()), (Ending::Done, 0), "after {step}: {:?}", given_up.said);
                assert_eq!(listed(&bench).len(), before + 1, "after {step}");
            }
            continue;
        }

        sent_nothing(&again, &went);
        assert_eq!((again.ending, again.exit_code(), &again.tree, again.next.as_ref()), (Ending::Refused, 3, &stopped.tree, Some(&Next::Continue)), "after {step}: {:?}", again.said);
        let tree = again.tree.as_deref().expect("a tree");
        let said = again.said.join("\n");
        let newest = again.trees[0].newest.expect("its newest write");
        assert!(newest.at > since && newest.at <= head(&bench) && newest.time.is_some());
        for part in [tree, again.record.as_deref().expect("a record"), &format!("Its newest write is at position {}, 20", newest.at), "`skep import --continue`", "`skep import --abandon`"] {
            assert!(said.contains(part), "after {step}, {part}: {said}");
        }

        let (whole, _) = bench.made(&going_on(&look_at(&folder)));
        assert_eq!((whole.ending, &whole.tree, &whole.record), (Ending::Landed, &again.tree, &again.record), "after {step}: {:?}", whole.said);
        assert_eq!(bench.holds(tree), of_the_little(1), "after {step}");
        assert_eq!((listed(&bench).len(), written(&bench, since).len()), (before + 1, STEPS.len()), "after {step}: one of each");
        let (adopted, landed) = (whole.adopted.expect("what it found"), whole.landed.expect("what it made"));
        // The drafts that stood, one with no words yet among them.
        let files = [8, 10, 11].iter().filter(|made| n >= **made).count() as u64;
        let names = (13..=17).filter(|made| n >= *made).count() as u64;
        let pieces = (18..=20).filter(|made| n >= *made).count() as u64;
        assert_eq!(((adopted.files, adopted.names, adopted.pieces), (landed.files, landed.names, landed.pieces)), ((files, names, pieces), (3 - files, 5 - names, 3 - pieces)), "after {step}");
        assert!(whole.said.iter().any(|line| line.starts_with(&format!("Found from the run before and kept: {files} of the files' drafts"))), "{:?}", whole.said);
        assert_eq!(recorded(&folder).config.tree, tree, "after {step}");
    }
}

// ── WHAT IS READ BACK ─────────────────────────────────────────────────────

/// A judge that puts another frame in the place of the first that `alters`
/// gives one for.
fn altering(mut alters: impl FnMut(&Value) -> Option<Value> + Send + 'static) -> Judge {
    let mut done = false;
    Box::new(move |_, frame| match alters(frame).filter(|_| !done) {
        Some(other) => {
            done = true;
            Fate::Becomes(other)
        }
        None => Fate::Passes,
    })
}

/// What the board holds is what is judged, and never what was sent to it: one
/// byte changed at an equal length, a folder missing from the piece above it,
/// a cell of another file, and one file's page over another's words. Each ends
/// the import with the paths that differ and no state; and a run that goes on
/// and meets the same names the giving up.
#[test]
fn a_state_that_reads_back_as_another_is_never_made() {
    let bench = Bench::new();
    let files: [(&str, &[u8]); 6] = [("a.txt", b"one\n"), ("b.txt", b"two\n"), ("d/c.txt", b"three\n"), ("d/e/f.txt", b"four\n"), ("x.bin", &binary(50, 1)), ("y.bin", &binary(50, 2))];
    let spelled = |bytes: &[u8]| skep_cell::encode(&Cell { hash: *blake3::hash(bytes).as_bytes(), size: bytes.len() as u64 });
    let (x, y) = (spelled(files[4].1), spelled(files[5].1));
    let with = |frame: &Value, one: &str, other: &str| {
        let text = frame.to_string();
        let one = Value::from(one).to_string();
        let one = &one[1..one.len() - 1];
        let other = Value::from(other).to_string();
        text.contains(one).then(|| serde_json::from_str(&text.replacen(one, &other[1..other.len() - 1], 1)).expect("a frame"))
    };
    type Alters = Box<dyn FnMut(&Value) -> Option<Value> + Send>;
    // Returns the `n`th piece with what `keep` lets go taken out of it.
    let less = |n: usize, keep: fn(usize, &str) -> bool| -> Alters {
        let mut pieces = 0;
        Box::new(move |frame| {
            if frame["op"] != "make_link" || !frame["ty"].to_string().contains(T_PIECE) {
                return None;
            }
            pieces += 1;
            if pieces != n {
                return None;
            }
            let mut other = frame.clone();
            let names = other["to"]["addrs"].as_array().expect("its addresses").iter().enumerate().filter(|(k, name)| keep(*k, name.as_str().expect("an address"))).map(|(_, name)| name.clone()).collect();
            other["to"]["addrs"] = Value::Array(names);
            Some(other)
        })
    };
    let mut window = Vec::new();
    let mut cells: Vec<Value> = Vec::new();
    let cases: [(&str, Alters, &[&str]); 6] = [
        ("one byte", Box::new(move |frame| (frame["op"] == "insert").then(|| with(frame, "one\n", "onf\n")).flatten()), &["a.txt"]),
        ("a cell of another file", Box::new({
            let (x, y) = (x.clone(), y.clone());
            move |frame| (frame["op"] == "insert").then(|| with(frame, &x, &y)).flatten()
        }), &["x.bin"]),
        ("a page over another's words", Box::new(move |frame| {
            if frame["op"] != "reinstate" {
                return None;
            }
            window.push(frame.clone());
            // The second file's page takes the words of the first.
            (window.len() == 2).then(|| {
                let mut other = frame.clone();
                other["ispans"] = window[0]["ispans"].clone();
                other
            })
        }), &["b.txt"]),
        ("a page over another's cell", Box::new(move |frame| {
            if frame["op"] != "reinstate" {
                return None;
            }
            cells.push(frame.clone());
            (cells.len() == 6).then(|| {
                let mut other = frame.clone();
                other["ispans"] = cells[4]["ispans"].clone();
                other
            })
        }), &["y.bin"]),
        // Two pieces a folder, the ones beneath first: the third is the first
        // of `d`, and names a file's page and the two of `d/e`.
        ("a folder missing from its parent's", less(3, |_, name| !name.contains(".0.2.")), &["d/e/f.txt"]),
        // The fifth is the names of the top folder.
        ("a page that no name leads to", less(5, |k, _| k > 0), &[]),
    ];
    for (k, (what, alters, differs)) in cases.into_iter().enumerate() {
        let folder = bench.folder(&format!("made-{k}"), &files);
        let (answer, went) = bench.made_as(&look_at(&folder), altering(alters), &mut Hand::of(&bench));
        let snapshots = |went: &[Went]| went.iter().filter(|went| went.op() == "make_link" && went.frame.to_string().contains(T_SNAPSHOT)).count();
        let shown = || format!("{what}: {:?} {:?}", answer.said, answer.differing_files);
        if differs.is_empty() {
            // It is a state that no reader takes.
            assert_eq!((answer.ending, answer.exit_code(), snapshots(&went)), (Ending::Stopped, 3, 0), "{}", shown());
            continue;
        }
        assert_eq!((answer.ending, answer.exit_code(), answer.next.as_ref(), snapshots(&went)), (Ending::Mismatched, 3, Some(&Next::Continue), 0), "{}", shown());
        assert_eq!(answer.differing_files, differs, "{what}");
        assert!(answer.said[0].starts_with("What the board holds is not what was read, at: "), "{}", shown());
        assert!(!matches!(record::look(&folder), Ok(record::Standing::Record(_))), "{what}: the folder has no record");

        let (again, went) = bench.made(&going_on(&look_at(&folder)));
        if k == 4 {
            // A piece is found by what it names, so the one that lacks the
            // folder is passed over and a whole one made.
            assert_eq!((again.ending, snapshots(&went), again.landed.map(|landed| landed.pieces)), (Ending::Landed, 1, Some(1)), "{what}: {:?}", again.said);
            continue;
        }
        assert_eq!((again.exit_code(), again.next.as_ref(), snapshots(&went)), (3, Some(&Next::Abandon { tree: None }), 0), "{what}: {:?}", again.said);
        assert_eq!(again.ending, if k < 2 { Ending::Refused } else { Ending::Mismatched }, "{what}: {:?}", again.said);
    }
}

/// A stored file that does not come back in time, or under which the line breaks
/// each time, says nothing of what the board holds: the import stops, and the
/// line it names goes on with it, at the first start and at each later one. One
/// under which the line broke once comes back.
#[test]
fn a_file_that_is_not_read_back_in_time_stops_the_import_to_be_gone_on_with() {
    /// What a fetch comes to, by its number: the board's own where it is none.
    type Gives = Box<dyn Fn(usize) -> Option<Result<&'static [u8], DialError>> + Send + Sync>;
    /// A board whose fetches come to what its [`Gives`] has.
    struct Reads(PlainHttp, Gives, Mutex<usize>);
    impl Dialer for Reads {
        fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
            self.0.exchange(origin, req)
        }
        fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
            if head.path.starts_with("/blob?i=") {
                let mut met = self.2.lock().expect("one run");
                *met += 1;
                if let Some(given) = (self.1)(*met) {
                    return given.map(|bytes| StreamedResponse { status: 200, headers: Headers::default(), body: Box::new(std::io::Cursor::new(bytes)) });
                }
            }
            self.0.stream(origin, head, body, on_interim)
        }
    }
    let bench = Bench::new();
    let folder = bench.folder("slow", &[("a.txt", b"one\n"), ("x.bin", &binary(300, 7))]);
    let runs = |wanted: &Wanted, gives: Gives| {
        let board = Board::new(bench.origin(), Reads(PlainHttp::new(), gives, Mutex::new(0)));
        let mut hand = Hand::of(&bench);
        let answer = import(Some(&board), wanted, &mut hand.at(&board), &System);
        answer
    };
    let late = || Box::new(|_: usize| Some(Err(DialError::Timeout("read: too long".into()))));
    let broken = || Box::new(|_: usize| Some(Ok(&b"\0"[..])));
    let going = going_on(&look_at(&folder));
    let first = runs(&look_at(&folder), late());
    assert_eq!((first.ending, first.exit_code(), &first.next), (Ending::Stopped, 3, &Some(Next::Continue)), "{:?}", first.said);
    assert!(first.said[0].starts_with("The file x.bin, 300 bytes, was not read back after") && first.differing_files.is_empty(), "{:?}", first.said);
    for gives in [late() as Gives, broken()] {
        // It is the line that goes on with it, once more.
        let again = runs(&going, gives);
        assert_eq!((again.ending, &again.next, again.differing_files.len()), (Ending::Stopped, &Some(Next::Same), 0), "{:?}", again.said);
        assert!(!again.said.iter().any(|line| line.contains("--abandon") || line.contains("not what was read")), "{:?}", again.said);
    }
    let done = runs(&going, Box::new(|n| (n == 1).then_some(Ok(&b"\0"[..]))));
    assert_eq!(done.ending, Ending::Landed, "{:?}", done.said);
}

/// The moment of each entry is the folder's own filesystem's, as its lock file
/// was given it, and never the machine's clock (SOURCE-CLIENT-1653).
#[test]
fn an_imports_entries_take_their_moment_from_the_folders_own_filesystem() {
    use std::os::unix::fs::MetadataExt;
    let bench = Bench::new();
    let folder = bench.folder("moment", &[("a.txt", b"one\n"), ("b.txt", b"two\n")]);
    bench.landed(&look_at(&folder));
    let lock = fs::metadata(folder.join(".skep/lock")).expect("the lock's file");
    for entry in recorded(&folder).files.expect("a list") {
        let (_, looked) = entry.stat.expect("its figures");
        assert_eq!(looked, (lock.mtime(), lock.mtime_nsec()), "{}", entry.path);
    }
}

/// Another write into the staging draft while an import fills it: the draft is
/// read again before anything more goes into it, so the same words of another
/// run leave one record, and other words stop the import.
#[test]
fn two_runs_that_fill_one_draft_leave_one_record() {
    let bench = Bench::new();
    let files: [(&str, &[u8]); 2] = [("a.txt", b"one\n"), ("b.txt", b"two\n")];
    // The insert of the words, made first by another hand, whole, or in part,
    // or with other words.
    for (what, cut, lands) in [("the same words", 0, true), ("the first of them", 6, true), ("other words", usize::MAX, false)] {
        let folder = bench.folder(&what.replace(' ', "-"), &files);
        let (plain, bare) = (bench.board(), bench.bare.clone());
        let mut inserts = 0;
        let judge: Judge = Box::new(move |_, frame| {
            inserts += usize::from(frame["op"] == "insert");
            if frame["op"] == "insert" && inserts == 3 {
                let mut theirs = frame.clone();
                theirs.as_object_mut().expect("a frame").remove("id");
                let text = frame["values"][0].as_str().expect("one text").to_string();
                theirs["values"] = json!([match cut {
                    0 => text,
                    usize::MAX => "not these".to_string(),
                    cut => text[..cut].to_string(),
                }]);
                acked(plain.op(Some(&bare), &theirs));
            }
            Fate::Passes
        });
        let (answer, went) = bench.made_as(&look_at(&folder), judge, &mut Hand::of(&bench));
        let refused = went.iter().filter(|went| went.answer["code"] == "arrangement_moved").count();
        assert_eq!(refused, 1, "{what}");
        if !lands {
            assert_eq!((answer.ending, answer.exit_code(), answer.next.as_ref()), (Ending::Stopped, 3, Some(&Next::Abandon { tree: None })), "{what}: {:?}", answer.said);
            assert!(answer.said[0].contains("holds other words than this import's"), "{what}: {:?}", answer.said);
            continue;
        }
        assert_eq!(answer.ending, Ending::Landed, "{what}: {:?}", answer.said);
        let record = answer.record.as_deref().expect("a record");
        let count = sole(&read(&bench.board(), Some(&bench.bare), &frames::doc_metadata(&[record])))["own_count"].clone();
        let words = 1 + 1 + what.len() + 1 + "a.txt\nb.txt\none\ntwo\n".len();
        assert_eq!(count.as_str().map(str::to_string).or(count.as_u64().map(|n| n.to_string())), Some(words.to_string()), "{what}: one record's words");
    }
}

// ── A CONTINUE, AND A GIVING UP ───────────────────────────────────────────

/// A run goes on over the folder as it was, under the options it was started
/// with, and for the account that started it: else it is refused with what
/// differs, and nothing is written. An empty page of a person's own is not
/// taken for a file's.
#[test]
fn a_continue_holds_the_folder_and_the_options_to_the_first_start() {
    let bench = Bench::new();
    let folder = bench.folder("made", &[("a.txt", b"one\n"), ("b.txt", b"two\n"), ("logo.png", &binary(300, 1))]);
    let wanted = look_at(&folder);
    let (nothing, went) = bench.made(&going_on(&wanted));
    assert_eq!((nothing.ending, nothing.next.as_ref()), (Ending::Refused, Some(&Next::Same)), "{:?}", nothing.said);
    assert!(nothing.said[0].starts_with("No import of this stopped"), "{:?}", nothing.said);
    sent_nothing(&nothing, &went);

    // Ended before its words went in, so that the cell is on the board and in
    // no draft.
    let (stopped, _) = bench.made_as(&wanted, ended_after(TITLED), &mut Hand::of(&bench));
    assert_eq!(stopped.next, Some(Next::Continue), "{:?}", stopped.said);
    let own = mint(&bench.board(), &bench.bare, ACCOUNT, false);
    let tree = stopped.tree.clone().expect("a tree");
    let changes: [(&str, Change, Change, &str); 5] = [
        ("changed", |at| fs::write(at.join("a.txt"), "ONE\n").expect("written"), |at| fs::write(at.join("a.txt"), "one\n").expect("written"), "a.txt (changed)"),
        ("gone", |at| fs::remove_file(at.join("b.txt")).expect("gone"), |at| fs::write(at.join("b.txt"), "two\n").expect("written"), "b.txt (gone)"),
        ("new", |at| fs::write(at.join("c.txt"), "three\n").expect("written"), |at| fs::remove_file(at.join("c.txt")).expect("gone"), "c.txt (new)"),
        ("runs", |at| may_run(&at.join("a.txt")), |at| fs::set_permissions(at.join("a.txt"), fs::Permissions::from_mode(0o644)).expect("its mode"), "a.txt (changed)"),
        ("a file sent", |at| fs::write(at.join("logo.png"), binary(300, 2)).expect("written"), |at| fs::write(at.join("logo.png"), binary(300, 1)).expect("written"), "logo.png (changed)"),
    ];
    for (what, change, back, says) in changes {
        change(&folder);
        let (answer, went) = bench.made(&going_on(&wanted));
        assert_eq!((answer.ending, answer.exit_code(), answer.next.as_ref(), answer.tree.as_ref()), (Ending::Refused, 3, Some(&Next::Abandon { tree: None }), Some(&tree)), "{what}: {:?}", answer.said);
        assert!(answer.said[0].contains(says), "{what}: {:?}", answer.said);
        assert_eq!(answer.differing_files, [says.split(' ').next().expect("a path")], "{what}");
        sent_nothing(&answer, &went);
        assert!(!went.iter().any(|went| went.line.starts_with("GET /blob?")), "{what}: nothing is fetched");
        back(&folder);
    }
    for (other, option) in [(excluding(&wanted, &["*.o"]), "--exclude"), (Wanted { name: Some(b"another".to_vec()), ..wanted.clone() }, "--name")] {
        for act in [Act::Continue, Act::Make] {
            let (answer, went) = bench.made(&Wanted { act, ..other.clone() });
            assert_eq!((answer.ending, &answer.differing_options[..]), (Ending::Refused, &[option.to_string()][..]), "{option}: {:?}", answer.said);
            assert!(answer.said.join(" ").contains(&format!("`{option}` differ")), "{:?}", answer.said);
            sent_nothing(&answer, &went);
        }
    }
    let another = bench.another(2, true);
    let (answer, went) = bench.made_as(&going_on(&wanted), passes(), &mut Hand::holding(&another.device, another.principal));
    assert_eq!(answer.ending, Ending::Refused, "{:?}", answer.said);
    assert!(answer.said[0].starts_with("No import of this stopped"), "{:?}", answer.said);
    sent_nothing(&answer, &went);

    let (whole, went) = bench.made(&going_on(&wanted));
    assert_eq!((whole.ending, whole.tree.as_ref(), begun(&went)), (Ending::Landed, Some(&tree), 0), "{:?}", whole.said);
    let entry = sole(&read(&bench.board(), Some(&bench.bare), &frames::doc_metadata(&[&own])));
    assert!(entry.to_string().contains("\"own_count\":0") || entry["own_count"] == "0", "the person's own page is left empty: {entry}");
}

/// A stopped import is given up by its source or by its tree's address: the
/// tree is on no list any more, and the answer says what stays. A run that was
/// still at work meets it before its snapshot, and makes no state.
#[test]
fn an_import_given_up_is_on_no_list_and_one_at_work_makes_no_state() {
    let bench = Bench::new();
    let give_up = |which: &Stopped| {
        let (board, went) = bench.wired(passes());
        let mut hand = Hand::of(&bench);
        let answer = abandon(&board, which, &mut hand.at(&board));
        let went = went.lock().unwrap().clone();
        (answer, went, hand.told)
    };
    let folder = bench.folder("made", &[("a.txt", b"one\n"), ("logo.png", &binary(300, 1))]);
    let of_it = Stopped::Of(SourceAt::Folder(folder.clone()));
    let (answer, went, _) = give_up(&of_it);
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3));
    assert!(answer.said[0].starts_with("No import of this stopped") && answer.said[0].contains("`--tree`"), "{:?}", answer.said);
    sent_nothing(&answer, &went);

    // Of its source, the file it sent still placed by nothing.
    let (stopped, _) = bench.made_as(&look_at(&folder), ended_after(TITLED), &mut Hand::of(&bench));
    let (tree, record) = (stopped.tree.clone().expect("a tree"), stopped.record.clone().expect("a record"));
    let (answer, went, told) = give_up(&of_it);
    assert_eq!((answer.ending, answer.exit_code(), answer.tree.as_ref(), writes(&went).len()), (Ending::Done, 0, Some(&tree), 1), "{:?}", answer.said);
    assert!(told[0].starts_with("What landed of this import stays on this board for good, private, and counts against 1.0.1: ") && told[0].contains(&record), "{told:?}");
    assert!(answer.said.join("\n").contains("This account has 300 bytes of files on the board that nothing names, what this import sent among them. The board lets them go by 20"), "{:?}", answer.said);
    assert!(listed(&bench).is_empty());

    // The folder can be brought in again, and a whole tree is not given up.
    let (whole, _) = bench.landed(&look_at(&folder));
    let whole = whole.tree.expect("a tree");
    for which in [of_it.clone(), Stopped::Tree(whole.clone())] {
        let (answer, went, _) = give_up(&which);
        assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{:?}", answer.said);
        assert!(answer.said[0].starts_with(&format!("{whole} is whole")), "{:?}", answer.said);
        sent_nothing(&answer, &went);
    }
    let (answer, went, _) = give_up(&Stopped::Tree("1.0.1.0.7777".to_string()));
    assert!(answer.ending == Ending::Refused && answer.said[0].contains("is no tree of your account 1.0.1"), "{:?}", answer.said);
    sent_nothing(&answer, &went);

    // One that is still at work.
    let live = bench.folder("live", &[("a.txt", b"one\n")]);
    let judge: Judge = {
        let (plain, bare) = (bench.board(), bench.bare.clone());
        let mut done = false;
        Box::new(move |_, frame| {
            if frame["op"] == "retrieve_v" && !done && trees(&Reader::new(&plain, Some(&bare)), ACCOUNT).expect("the trees").iter().any(|tree| tree.came.word() == "pieces") {
                done = true;
                let which = trees(&Reader::new(&plain, Some(&bare)), ACCOUNT).expect("the trees").into_iter().find(|tree| tree.came.word() == "pieces").expect("it");
                let designation = read(&plain, Some(&bare), &frames::find_links_ftt_home(T_TREE_DESIGNATION, &which.tree.address));
                let designation = designation["addrs"][0].as_str().expect("its designation").to_string();
                acked(plain.op(Some(&bare), &frames::nullify(&which.tree.address, &designation, None)));
            }
            Fate::Passes
        })
    };
    let (answer, went) = bench.made_as(&look_at(&live), judge, &mut Hand::of(&bench));
    assert_eq!((answer.ending, answer.exit_code(), answer.snapshot.as_ref()), (Ending::Stopped, 3, None), "{:?}", answer.said);
    assert!(answer.said[0].contains("given up while this import went on"), "{:?}", answer.said);
    assert!(!went.iter().any(|went| went.op() == "make_link" && went.frame.to_string().contains(T_SNAPSHOT)));
    assert_eq!(listed(&bench).len(), 1, "the whole one alone");
}

// ── WHO READS A LOOK ──────────────────────────────────────────────────────

/// The owner's list names a private tree, and nobody else's does: a guest and
/// another account are told of none, with nothing to say that one was kept
/// back. Who is granted its staging draft fetches each file from there, and
/// every answer over it says that it pins nothing.
#[test]
fn a_private_tree_is_told_of_to_its_owner_alone_and_read_by_a_grant() {
    let bench = Bench::new();
    let (owner, other) = (bench.another(2, true), bench.another(3, true));
    let folder = project(&bench);
    let (answer, _) = bench.made_as(&look_at(&folder), passes(), &mut Hand::holding(&owner.device, owner.principal));
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    let (tree, record) = (answer.tree.clone().expect("a tree"), answer.record.clone().expect("a record"));
    let board = bench.board();
    let (own, others) = (bare(&board, owner.principal), bare(&board, other.principal));
    let of = |token: Option<&Token>| trees(&Reader::new(&board, token), &owner.account).expect("the list");
    assert_eq!(of(Some(&own)).iter().map(|listed| listed.tree.address.clone()).collect::<Vec<_>>(), std::slice::from_ref(&tree));
    assert_eq!((of(Some(&others)).len(), of(None).len()), (0, 0));

    let mut reader = Reader::new(&board, Some(&own));
    let found = reader.current(&tree).expect("the state");
    let cell = reader.cell(&found, "logo.png").expect("its cell");
    for acted in [&found.acted, reader.bytes(&found, "a.txt", 100).expect("its bytes").acted, cell.acted, found.at("run.sh").expect("a path").acted] {
        assert!(acted.notices.contains(&Notice::PinsNothing), "{:?}", acted.notices);
    }
    let cell = cell.cell.expect("a cell");
    let at = read(&board, Some(&own), &frames::image(cell_page(&found), 1, 1));
    let at = parse_address(at["ispans"][0]["i_start"].as_str().expect("where it stands")).expect("an address");
    assert!(at.to_string().starts_with(&format!("{record}.0.1.")), "the cell stands in the staging draft");
    let fetch = |token: Option<&Token>| {
        let mut got = Vec::new();
        Fetcher::new(&board, token).fetch(&at, &cell, &mut got).map(|()| got)
    };
    assert_eq!((fetch(Some(&own)), fetch(Some(&others)), fetch(None)), (Ok(binary(300, 7)), Err(FetchFault::Withheld), Err(FetchFault::Withheld)));
    assert!(matches!(Reader::new(&board, Some(&others)).current(&tree), Err(Refusal::Withheld { .. })));

    let session = handshake(&board, Scope::Content, &owner.device, owner.principal, Site::Session).expect("a session");
    let issuer = Issuer { token: session.token(), account: session.account(), signer: &owner.device };
    for document in [&tree, &record] {
        share(&board, &issuer, &addr(document), &addr(&other.account)).expect("it is granted");
    }
    assert_eq!(fetch(Some(&others)), Ok(binary(300, 7)));
    assert_eq!(of(Some(&others)).len(), 1);
    // A page of its own gives no word of what it holds away.
    share(&board, &issuer, &addr(&owner.account), &addr(&other.account)).expect("the whole account is granted");
    assert_eq!(held(&board, &others, &tree), of_the_project());
    session.close().expect("it closes");

    // The next look's plan names who reads it from its first word.
    put(&folder.join("more.txt"), b"more\n");
    let mut hand = Hand::holding(&owner.device, owner.principal);
    let (answer, _) = bench.made_as(&look_at(&folder), passes(), &mut hand);
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    let said = hand.plans[0].said();
    assert!(said.contains(&format!("{} holds a grant of this whole account and can read the look from its first word.", other.account)), "{said:?}");
}

/// The page of `logo.png` in a state.
fn cell_page(found: &skep_client::tree::read::Found) -> &str {
    match found.at("logo.png").expect("its path").entry {
        Entry::File(file) => &file.document,
        Entry::Symlink(_) => panic!("a file"),
    }
}

/// One folder on two empty boards is one state: the same paths, modes, bytes
/// and statement, with nothing in it of when it was made.
#[test]
fn one_folder_is_given_the_same_state_on_two_boards() {
    let one = Bench::new();
    let folder = project(&one);
    let (first, _) = one.landed(&look_at(&folder));
    let said = |bench: &Bench, answer: &Ended| {
        let record = answer.record.as_deref().expect("a record");
        let frame = json!({"op": "retrieve_v", "specs": [{"doc": record, "span": frames::v_span(2, 1)}]});
        read(&bench.board(), Some(&bench.bare), &frame)["items"].clone()
    };
    let (holds, statement) = (one.holds(first.tree.as_deref().expect("a tree")), said(&one, &first));
    assert!(statement.to_string().contains("first_import"), "{statement}");
    // Its record is of the first board, and a folder is one tree's.
    let two = Bench::new();
    let (refused, went) = two.made(&look_at(&folder));
    assert!(refused.ending == Ending::Refused && refused.said[0].contains("on another board"), "{:?}", refused.said);
    sent_nothing(&refused, &went);
    // Whatever that record calls its board stays in the one line.
    let config = folder.join(".skep/config");
    let text = fs::read_to_string(&config).expect("it reads").replace(&one.origin().to_string(), "x\\n  next: y");
    fs::write(&config, text).expect("it is written");
    let (refused, _) = two.made(&look_at(&folder));
    assert!(refused.said[0].contains("x\\n  next: y") && !refused.said[0].contains('\n'), "{:?}", refused.said);
    fs::remove_dir_all(folder.join(".skep")).expect("the test's own folder");
    let (second, _) = two.landed(&look_at(&folder));
    assert_eq!((two.holds(second.tree.as_deref().expect("a tree")), said(&two, &second)), (holds, statement));
}

// ── A SECOND LOOK ─────────────────────────────────────────────────────────

/// A folder looked at again: where nothing differs the look that stands is
/// named and nothing is written, and where a file has come, gone or changed, or
/// an option differs, another is made beside it, the older one named in the
/// plan. A record the folder lacks, or one of an older look, is written anew;
/// and a path the record names comes in again, whatever a `.gitignore` written
/// since says of it.
#[test]
fn a_second_look_is_made_only_where_something_differs() {
    let bench = Bench::new();
    let folder = bench.folder("made", &[("a.txt", b"one\n"), ("b.txt", b"two\n"), ("logo.png", &binary(300, 1))]);
    let wanted = look_at(&folder);
    let unchanged = |wanted: &Wanted, look: &str, what: &str| {
        let since = head(&bench);
        let (answer, went) = bench.made(wanted);
        assert_eq!((answer.ending, answer.exit_code(), answer.tree.as_deref()), (Ending::Unchanged, 0, Some(look)), "{what}: {:?}", answer.said);
        assert_eq!(answer.said[0], format!("Nothing has changed since your look {look}. Nothing was written."));
        assert!(answer.said[1].contains("it pins nothing"));
        sent_nothing(&answer, &went);
        assert!(written(&bench, since).is_empty(), "{what}");
        assert_eq!(recorded(&folder).config.tree, look, "{what}");
    };
    let mut hand = Hand::of(&bench);
    let (first, _) = bench.made_as(&wanted, passes(), &mut hand);
    assert_eq!(first.ending, Ending::Landed, "{:?}", first.said);
    assert!(!hand.plans[0].said().iter().any(|line| line.contains("Your look")), "none stands before it");
    let mut look = first.tree.clone().expect("a tree");
    let config = |at: &Path| [".skep/config", ".skep/files"].map(|name| fs::read(at.join(name)).expect("it reads"));
    let older = config(&folder);
    unchanged(&wanted, &look, "nothing changed");
    // Under a lower cap for one file, and as a plan.
    let capped = Wanted { rule: Rule::new(Vec::new(), Vec::new(), 100).expect("no pattern"), ..wanted.clone() };
    unchanged(&capped, &look, "a cap lowered since");
    unchanged(&Wanted { act: Act::Plan, ..wanted.clone() }, &look, "a plan");

    type Change = fn(&Path);
    let changes: [(&str, Change); 4] = [
        ("a file has come", |at| fs::write(at.join("c.txt"), "three\n").expect("written")),
        ("a file has changed", |at| fs::write(at.join("c.txt"), "THREE\n").expect("written")),
        ("a file runs", |at| may_run(&at.join("a.txt"))),
        ("a file has gone", |at| fs::remove_file(at.join("b.txt")).expect("gone")),
    ];
    let again = |wanted: &Wanted, look: &mut String, what: &str| {
        let before = listed(&bench).len();
        let mut hand = Hand::of(&bench);
        let (answer, went) = bench.made_as(wanted, passes(), &mut hand);
        assert_eq!((answer.ending, listed(&bench).len(), begun(&went)), (Ending::Landed, before + 1, 0), "{what}: {:?}", answer.said);
        let said = hand.plans[0].said();
        assert!(said.iter().any(|line| line.starts_with("Your look of 20") && line.ends_with(&format!(", {look}, stays on this board for good and counts against 1.0.1."))), "{what}: {said:?}");
        assert!(answer.said.contains(&format!("Your older look {look} stays beside it.")), "{what}: {:?}", answer.said);
        *look = answer.tree.expect("a tree");
        assert_eq!(recorded(&folder).config.tree, *look, "{what}");
    };
    for (what, change) in changes {
        change(&folder);
        again(&wanted, &mut look, what);
        unchanged(&wanted, &look, what);
    }
    // An option that shapes the tree, though it leaves nothing out.
    let other = excluding(&wanted, &["*.o"]);
    again(&other, &mut look, "another option");
    unchanged(&other, &look, "another option");
    assert_eq!(bench.holds(&look).keys().map(String::as_str).collect::<Vec<_>>(), ["a.txt", "c.txt", "logo.png"]);

    fs::remove_dir_all(folder.join(".skep")).expect("the test's own folder");
    unchanged(&other, &look, "no record in the folder");
    assert_eq!(recorded(&folder).files.expect("the list").len(), 3);
    for (name, bytes) in ["config", "files"].iter().zip(&older) {
        fs::write(folder.join(".skep").join(name), bytes).expect("written");
    }
    assert_eq!(recorded(&folder).config.tree, first.tree.expect("a tree"));
    unchanged(&other, &look, "the record of an older look");
    // A line written since leaves out nothing that the record names.
    fs::write(folder.join(".gitignore"), "c.txt\nnotes\n").expect("written");
    fs::write(folder.join("notes"), "mine\n").expect("written");
    again(&other, &mut look, "an ignore file has come");
    assert_eq!(bench.holds(&look).keys().map(String::as_str).collect::<Vec<_>>(), [".gitignore", "a.txt", "c.txt", "logo.png"]);
}

/// What a look lacks for want of an upload has come once the board takes them;
/// what a board that takes none would leave out has not gone.
#[test]
fn a_look_that_lacks_a_file_for_want_of_an_upload_is_made_anew_once_they_are_taken() {
    let mut bench = Bench::taking(no_uploads());
    let folder = bench.folder("made", &[("a.txt", b"one\n"), ("logo.png", &binary(300, 1))]);
    let wanted = look_at(&folder);
    let (first, _) = bench.landed(&wanted);
    assert_eq!(bench.holds(first.tree.as_deref().expect("a tree")).len(), 1);
    assert_eq!(bench.made(&wanted).0.ending, Ending::Unchanged);

    bench.again(MediaOptions::default());
    let (second, went) = bench.landed(&wanted);
    assert_eq!((bench.holds(second.tree.as_deref().expect("a tree")).len(), begun(&went)), (2, 1));
    assert_ne!(first.tree, second.tree);

    bench.again(no_uploads());
    let (third, went) = bench.made(&wanted);
    assert_eq!((third.ending, third.tree), (Ending::Unchanged, second.tree), "{:?}", third.said);
    assert!(writes(&went).is_empty());
}

/// Of two looks at one folder the newest is the one whose snapshot landed
/// last, though its tree was made first.
#[test]
fn the_newest_look_is_the_one_that_landed_last() {
    let bench = Bench::new();
    let folder = bench.folder("made", &[("a.txt", b"one\n")]);
    // While the first waits before its title another run looks at the folder
    // and lands: one that this folder's lock does not hold back, as a copy of
    // the board's client on another machine is not.
    let judge: Judge = {
        let (plain, own, folder) = (bench.board(), bench.device_again(), folder.clone());
        let mut done = false;
        Box::new(move |_, frame| {
            if frame["op"] == "make_link" && frame.to_string().contains(T_TITLE) && !std::mem::replace(&mut done, true) {
                fs::rename(folder.join(".skep"), folder.with_extension("skep")).expect("out of its way");
                let answer = import(Some(&plain), &look_at(&folder), &mut Hand::holding(&own, 1).at(&plain), &System);
                assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
            }
            Fate::Passes
        })
    };
    let (last, _) = bench.made_as(&look_at(&folder), judge, &mut Hand::of(&bench));
    assert_eq!(last.ending, Ending::Landed, "{:?}", last.said);
    let looks = listed(&bench);
    let [one, other] = &looks[..] else { panic!("two looks") };
    let (last, early) = if last.tree.as_ref() == Some(&one.tree.address) { (one, other) } else { (other, one) };
    assert!(last.started.expect("its mint").at < early.started.expect("its mint").at, "the premise: it was made first");
    assert!(last.came.snapshot().expect("a state").1 > early.came.snapshot().expect("a state").1, "and landed last");
    let (answer, went) = bench.made(&look_at(&folder));
    assert_eq!((answer.ending, answer.tree.as_ref()), (Ending::Unchanged, Some(&last.tree.address)), "{:?}", answer.said);
    assert!(writes(&went).is_empty());
}

// ── A COMMIT ──────────────────────────────────────────────────────────────

/// The variable by which a child of this binary knows itself.
const CHILD: &str = "SKEP_TREE_IMPORT_TEST_CHILD";

/// Makes the claims of the test `name` in a child of this binary, whose git
/// goes by no settings of the machine's.
fn away_from_the_machine(name: &str, claims: impl FnOnce()) {
    const HELD: &str = "the child's claims held";
    if std::env::var_os(CHILD).is_some() {
        claims();
        println!("{HELD}");
        return;
    }
    let module = module_path!().split_once("::").expect("a module of the suite").1;
    let out = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([&format!("{module}::{name}"), "--exact", "--nocapture", "--test-threads=1"])
        .envs([(CHILD, "1"), ("GIT_CONFIG_GLOBAL", "/dev/null"), ("GIT_CONFIG_NOSYSTEM", "1")])
        .output()
        .expect("run the child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && stdout.contains(HELD), "the child's claims did not all run and hold:\n{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
}

/// Runs the suite's own git in the repository at `at`.
fn git(at: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(at)
        .args(["-c", "user.name=skep", "-c", "user.email=skep@example.invalid", "-c", "commit.gpgSign=false", "-c", "core.hooksPath=/dev/null", "-c", "maintenance.auto=false"])
        .args(args)
        .output()
        .expect("git runs");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("text").trim().to_string()
}

/// A commit comes in as git stores it and leaves no record in the folder. It
/// is one look however often it is asked for and by whatever names it; other
/// options make another; and one that stopped is gone on with and given up as
/// a folder's is.
#[test]
fn a_commit_is_one_look_unless_the_options_differ() {
    away_from_the_machine("a_commit_is_one_look_unless_the_options_differ", || {
        let bench = Bench::new();
        let folder = project(&bench);
        git(&folder, &["init", "-q", "-b", "main"]);
        git(&folder, &["add", "-A"]);
        git(&folder, &["commit", "-q", "-m", "one"]);
        let commit = git(&folder, &["rev-parse", "HEAD"]);
        // The folder moves on, and the commit does not.
        put(&folder.join("a.txt"), b"another\n");
        let at = |revision: &str| Wanted { source: SourceAt::Commit { folder: folder.clone(), revision: revision.to_string() }, ..look_at(&folder) };
        let no_record = || assert!(!folder.join(".skep").exists(), "a commit's look leaves no record");

        let (first, _) = bench.landed(&at("main"));
        let look = first.tree.clone().expect("a tree");
        assert_eq!(bench.holds(&look), of_the_project());
        assert!(first.said[0].starts_with(&format!("Commit {commit} is in the private tree {look}, a look at its 6 files")), "{:?}", first.said);
        assert_eq!(first.git_version(), Some(git(&folder, &["version"]).trim_start_matches("git version ").split(' ').next().expect("a version")));
        no_record();
        // Its record begins with its statement: the commit names its files.
        let frame = json!({"op": "retrieve_v", "specs": [{"doc": first.record, "span": frames::v_span(1, 1)}]});
        let opening = read(&bench.board(), Some(&bench.bare), &frame).to_string();
        assert!(opening.contains(&commit) && !opening.contains("source_took"), "{opening}");

        for revision in ["main", "HEAD", &commit, &commit[..12]] {
            let (again, went) = bench.made(&at(revision));
            assert_eq!((again.ending, again.tree.as_ref()), (Ending::Unchanged, Some(&look)), "{revision}: {:?}", again.said);
            sent_nothing(&again, &went);
        }
        let other = excluding(&at("main"), &["logo.png"]);
        let (second, _) = bench.landed(&other);
        assert_ne!(second.tree, first.tree);
        assert_eq!(bench.holds(second.tree.as_deref().expect("a tree")).len(), 5);
        no_record();

        git(&folder, &["commit", "-q", "-a", "-m", "two"]);
        let (stopped, _) = bench.made_as(&at("main"), ended_after(8), &mut Hand::of(&bench));
        assert_eq!(stopped.next, Some(Next::Continue), "{:?}", stopped.said);
        assert_eq!(bench.made(&at("main")).0.next, Some(Next::Continue));
        let (whole, _) = bench.made(&going_on(&at("main")));
        assert_eq!((whole.ending, whole.tree), (Ending::Landed, stopped.tree), "{:?}", whole.said);
        no_record();

        git(&folder, &["commit", "-q", "--allow-empty", "-m", "three"]);
        let (stopped, _) = bench.made_as(&at("main"), ended_after(8), &mut Hand::of(&bench));
        let (board, _) = bench.wired(passes());
        let given_up = abandon(&board, &Stopped::Of(at("HEAD").source), &mut Hand::of(&bench).at(&board));
        assert_eq!((given_up.ending, given_up.tree), (Ending::Done, stopped.tree), "{:?}", given_up.said);
        no_record();
    });
}
