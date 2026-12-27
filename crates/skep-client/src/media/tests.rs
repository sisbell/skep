//! The sending and the fetch over a scripted board: a store of files given as
//! data, answering the upload family as the wire gives it, with what a test
//! has it say or lose put in the place of an answer. The suite over a real
//! board is `tests/it/media.rs`.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Cursor};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use skep_cell::Cell;

use super::fetch::{FetchFault, Fetcher};
use super::upload::*;
use super::*;
use crate::address::parse_address;
use crate::board::fake::{self, Fake};
use crate::board::Board;
use crate::dial::{DialError, Dialer, Headers, Method, Request, RequestHead, Response, StreamedResponse};

/// Bounds that end a wait in some milliseconds.
const SHORT: Patience = Patience { pause: Duration::from_millis(1), longest_pause: Duration::from_millis(2), pauses: Duration::from_millis(12), breaks: 5, asks: None };

/// What the board does in an answer's place, once.
type Odd = Result<Response, DialError>;

/// The board's store.
#[derive(Default)]
struct Store {
    /// Each standing upload: its length and what arrived of it.
    uploads: BTreeMap<String, (u64, Vec<u8>)>,
    deposits: Vec<Value>,
    made: u32,
    /// What the next requests of a method come to, in order.
    odd: BTreeMap<&'static str, VecDeque<Odd>>,
    /// What the store changes of the next finishes' answers.
    finishes: VecDeque<fn(&mut Value)>,
    /// Members the deposit read holds in place of the store's own.
    read: BTreeMap<&'static str, Option<Value>>,
}

fn refusal(name: &str) -> Response {
    let mut body = json!({"error": name});
    let status = match name {
        "deposit_refused" => {
            body = json!({"error": name, "scope": "own", "ended": false, "offset": 0});
            507
        }
        "upload_offset" => {
            body = json!({"error": name, "offset": 0});
            409
        }
        _ => 503,
    };
    fake::json(status, body)
}

fn hex(file: &[u8]) -> String {
    blake3::hash(file).to_hex().to_string()
}

fn deposit(file: &[u8]) -> Value {
    json!({"designation": "blake3", "hash": hex(file), "size": file.len(), "expires": 9000, "lapsed": false})
}

impl Store {
    fn answer(&mut self, req: &Request) -> Odd {
        if req.path == "/health" {
            return Ok(fake::json(200, json!({"log_position": 9, "media": {"uploads": true}})));
        }
        let (path, query) = req.path.split_once('?').unwrap_or((&req.path, ""));
        let id = path.strip_prefix("/blob/upload").expect("the family").trim_start_matches('/').to_string();
        let kind = match (req.method, id.is_empty()) {
            (Method::Get, true) => "deposits",
            (method, _) => method.as_str(),
        };
        if let Some(odd) = self.odd.get_mut(kind).and_then(VecDeque::pop_front) {
            return odd;
        }
        let number = |name: &str| query.strip_prefix(name).and_then(|n| n.parse::<u64>().ok()).expect("the query");
        let record = |id: &str, (length, came): &(u64, Vec<u8>)| json!({"upload": id, "length": length, "offset": came.len(), "expires": 7000});
        Ok(match kind {
            "deposits" => {
                let uploads: Vec<Value> = self.uploads.iter().map(|(id, upload)| record(id, upload)).collect();
                let mut read = json!({"base": 0, "pending": 0, "limits": null, "per_account": 1000, "deposits": self.deposits, "uploads": uploads});
                for (member, value) in &self.read {
                    match value {
                        Some(value) => read[*member] = value.clone(),
                        None => drop(read.as_object_mut().unwrap().remove(*member)),
                    }
                }
                fake::json(200, read)
            }
            "POST" => {
                assert!(req.body.is_empty(), "a creation carries no body");
                self.made += 1;
                let id = format!("{:032x}", self.made);
                self.uploads.insert(id.clone(), (number("length="), Vec::new()));
                fake::json(200, record(&id, &self.uploads[&id]))
            }
            _ if !self.uploads.contains_key(&id) => fake::json(404, json!({"error": "no_upload"})),
            "GET" => fake::json(200, record(&id, &self.uploads[&id])),
            "DELETE" => {
                self.uploads.remove(&id);
                Response { status: 204, headers: Headers::default(), body: Vec::new() }
            }
            "PATCH" => {
                let (length, came) = self.uploads.get_mut(&id).unwrap();
                if number("offset=") != came.len() as u64 {
                    return Ok(fake::json(409, json!({"error": "upload_offset", "offset": came.len()})));
                }
                came.extend_from_slice(&req.body);
                if (came.len() as u64) < *length {
                    return Ok(fake::json(200, record(&id, &self.uploads[&id])));
                }
                let (_, came) = self.uploads.remove(&id).unwrap();
                self.deposits.push(deposit(&came));
                let mut finished = json!({"designation": "blake3", "hash": hex(&came), "size": came.len()});
                if let Some(change) = self.finishes.pop_front() {
                    change(&mut finished);
                }
                fake::json(200, finished)
            }
            other => panic!("the family has no {other}"),
        })
    }
}

/// A board over a store the test goes on changing.
struct Scripted {
    store: Arc<Mutex<Store>>,
    fake: Arc<Fake>,
    board: Board,
    token: Token,
}

impl Scripted {
    fn new() -> Scripted {
        let store = Arc::new(Mutex::new(Store::default()));
        let answering = store.clone();
        let fake = Fake::failing(move |req| answering.lock().unwrap().answer(req));
        let board = fake::board(&fake);
        Scripted { store, fake, board, token: Token::parse(&"a".repeat(32)).unwrap() }
    }

    /// Returns a board that does `odd` at the next requests of `kind`.
    fn at(kind: &'static str, odd: impl IntoIterator<Item = Odd>) -> Scripted {
        let scripted = Scripted::new();
        scripted.store.lock().unwrap().odd.insert(kind, odd.into_iter().collect());
        scripted
    }

    fn cut(self, cuts: &[u64]) -> Scripted {
        self.fake.cuts.lock().unwrap().extend(cuts);
        self
    }

    fn send(&self, file: &[u8]) -> Result<Cell, SendFault> {
        self.send_from(&mut Cursor::new(file), file.len() as u64)
    }

    fn send_from(&self, source: &mut (impl io::Read + io::Seek), length: u64) -> Result<Cell, SendFault> {
        Sender::new(&self.board, &self.token)?.with_patience(SHORT).send(source, length)
    }

    /// Returns the requests made, `/health` aside: each method, with `*` for
    /// the deposit read and the offset a resume states.
    fn asked(&self) -> String {
        let word = |line: String| match line.split_once(' ').unwrap() {
            ("GET", "/health") => None,
            ("GET", "/blob/upload") => Some("*".to_string()),
            ("PATCH", path) => Some(format!("PATCH@{}", path.rsplit_once('=').unwrap().1)),
            (method, _) => Some(method.to_string()),
        };
        self.fake.log().into_iter().filter_map(word).collect::<Vec<_>>().join(" ")
    }
}

fn cell_of(file: &[u8]) -> Cell {
    Cell { hash: *blake3::hash(file).as_bytes(), size: file.len() as u64 }
}

fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../skepd/tests/it/fixtures/media").join(name);
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))).expect("the fixture is JSON")
}

fn off_the_wire(fault: &SendFault) -> bool {
    matches!(fault, SendFault::Halt(Halt::Dial(DialError::Response(_))))
}

// ── the setting ───────────────────────────────────────────────────────────

/// The board's own word on uploads is read before anything is asked of it: of
/// a board that takes none, that does not say, or whose word is no truth
/// value no sender is made, and no creation is asked for.
#[test]
fn no_upload_is_asked_of_a_board_that_does_not_say_it_takes_them() {
    let token = Token::parse(&"a".repeat(32)).unwrap();
    for health in [json!({"log_position": 9, "media": {"uploads": false}}), json!({"log_position": 9, "auth": {}}), json!({"log_position": 9, "media": {"uploads": "yes"}})] {
        let said = health.clone();
        let fake = Fake::new(move |_| fake::json(200, said.clone()));
        let board = fake::board(&fake);
        let sent = Sender::new(&board, &token).and_then(|sender| sender.send(&mut Cursor::new(b"hello"), 5));
        assert_eq!((sent, fake.log()), (Err(SendFault::Closed), vec!["GET /health".to_string()]), "{health}");
    }
}

// ── the send ──────────────────────────────────────────────────────────────

/// What the board answers of a finished file is compared with this client's
/// own hash and size, and is never the cell: a board that answers another hash
/// or another size is sent the file once more and no third time, and the send
/// then fails with the file as it was read and what the board answered each
/// time. One that is right the second time gives this client's cell.
#[test]
fn a_board_that_answers_another_file_is_sent_it_twice_and_never_believed() {
    let other_hash = |finished: &mut Value| finished["hash"] = json!("0".repeat(64));
    let other_size = |finished: &mut Value| finished["size"] = json!(6);
    let own = cell_of(b"hello");
    let once = "POST PATCH@0";
    /// What the board changes of a finish's answer.
    type Change = fn(&mut Value);
    let cases: [(&str, [Change; 2], [Finished; 2]); 2] = [
        ("another hash", [other_hash; 2], [Finished { hash: [0; 32], size: 5 }, Finished { hash: [0; 32], size: 5 }]),
        ("another size, then another hash", [other_size, other_hash], [Finished { hash: own.hash, size: 6 }, Finished { hash: [0; 32], size: 5 }]),
    ];
    for (what, finishes, answered) in cases {
        let scripted = Scripted::new();
        scripted.store.lock().unwrap().finishes.extend(finishes);
        let fault = scripted.send(b"hello").unwrap_err();
        assert_eq!((&fault, scripted.asked()), (&SendFault::Differs { taken: own.clone(), answered: Box::new(answered) }, format!("{once} {once}")), "{what}");
        let told = fault.to_string();
        assert!(told.contains(&hex(b"hello")) && told.contains(&"0".repeat(64)) && told.contains("published no contact"), "{told}");
    }
    let scripted = Scripted::new();
    scripted.store.lock().unwrap().finishes.push_back(other_hash);
    assert_eq!((scripted.send(b"hello"), scripted.asked()), (Ok(own), format!("{once} {once}")));
}

/// Each refusal the family gives meets what a send does about it, at the
/// creation and at the resume. A board that is busy is asked again within the
/// bound, and past it ends the send by the name of what was waited on; an
/// offset that is not the upload's is gone on from; every other ends the send
/// by its name, with its scope, and the upload that still stands is ended. A
/// name the vector set gains fails here until it is given its class.
#[test]
fn each_refusal_is_waited_on_gone_on_from_or_ends_the_send_by_its_name() {
    let whys: BTreeMap<&str, Why> = [
        ("malformed_blob", Why::MalformedBlob),
        ("upload_refused", Why::UploadRefused),
        ("no_upload", Why::NoUpload),
        ("upload_held", Why::UploadHeld),
        ("upload_offset", Why::UploadOffset { offset: 0 }),
        ("upload_length", Why::UploadLength),
        ("payload_too_large", Why::PayloadTooLarge),
        ("deposit_refused", Why::DepositRefused { scope: Scope::Own, ended: false, offset: 0 }),
        ("blob_io", Why::BlobIo),
        ("index_rebuilding", Why::IndexRebuilding),
        ("index_failed", Why::IndexFailed),
        ("upload_busy", Why::UploadBusy),
    ]
    .into();
    let file = fixture("uploads.json");
    for name in file["refusals"].as_object().expect("refusals").keys() {
        let why = *whys.get(name.as_str()).unwrap_or_else(|| panic!("the set names `{name}`, which is given no class"));
        let given = Refusal { why, detail: None };
        let met = |kind: &'static str, times: usize| {
            let scripted = Scripted::at(kind, std::iter::repeat_with(|| Ok(refusal(name))).take(times));
            (scripted.send(b"hello"), scripted.asked())
        };
        let sent = Ok(cell_of(b"hello"));
        match name.as_str() {
            "index_rebuilding" | "upload_busy" | "upload_held" => {
                assert_eq!(met("POST", 2), (sent.clone(), "POST POST POST PATCH@0".into()), "{name}");
                assert_eq!(met("PATCH", 2), (sent, "POST PATCH@0 PATCH@0 PATCH@0".into()), "{name}");
                for kind in ["POST", "PATCH"] {
                    let (fault, asked) = met(kind, 1000);
                    assert_eq!(fault, Err(SendFault::StillBusy(given.clone())), "{name} at {kind}");
                    assert!(asked.matches(kind).count() < 20, "{name} at {kind}: asked within the bound");
                    assert_eq!(asked.ends_with("DELETE"), kind == "PATCH", "{name} at {kind}: {asked}");
                }
            }
            "upload_offset" => {
                assert_eq!(met("PATCH", 1), (sent, "POST PATCH@0 PATCH@0".into()));
                let (fault, asked) = met("PATCH", 1000);
                assert_eq!((fault, asked.matches("PATCH").count()), (Err(SendFault::Refused(given)), SHORT.breaks as usize), "an offset that does not move is a line that breaks");
            }
            "no_upload" => assert_eq!(met("PATCH", 1), (Err(SendFault::EndedUnread), "POST PATCH@0 *".into()), "what became of it is asked"),
            _ => {
                assert_eq!(met("POST", 1), (Err(SendFault::Refused(given.clone())), "POST".into()), "{name}");
                assert_eq!(met("PATCH", 1), (Err(SendFault::Refused(given)), "POST PATCH@0 DELETE".into()), "{name}");
            }
        }
    }
    for (name, scope) in [("own", Scope::Own), ("venue", Scope::Venue), ("floor", Scope::Floor), ("standing", Scope::Standing)] {
        for ended in [true, false] {
            let body = json!({"error": "deposit_refused", "scope": name, "ended": ended, "offset": 3, "detail": "why"});
            let scripted = Scripted::at("PATCH", [Ok(fake::json(507, body))]);
            let why = Why::DepositRefused { scope, ended, offset: 3 };
            assert_eq!(scripted.send(b"hello"), Err(SendFault::Refused(Refusal { why, detail: Some("why".into()) })));
            assert_eq!(scripted.asked(), if ended { "POST PATCH@0" } else { "POST PATCH@0 DELETE" }, "an upload the board ended is not ended again");
        }
    }
    // One the family does not give, or without what its name carries, is the
    // board's own word whole.
    for body in [json!({"error": "deposit_refused", "scope": "moon", "ended": true, "offset": 1}), json!({"error": "upload_offset"}), json!({"error": "no_such_endpoint"})] {
        let fault = Scripted::at("PATCH", [Ok(fake::json(404, body.clone()))]).send(b"hello").unwrap_err();
        assert!(matches!(&fault, SendFault::Halt(Halt::Refused(refused)) if refused.body == body), "{fault:?}");
    }
}

/// A line that breaks is taken up from the offset the board names, and from no
/// other. Five breaks running with that offset not moved end the send as the
/// fault it was; one that moved begins the count again. The board's word that
/// the body did not arrive is such a break.
#[test]
fn a_line_that_breaks_is_taken_up_where_the_board_says_and_not_for_ever() {
    let file: Vec<u8> = (0..100).collect();
    let lost = || Err(DialError::Io("the line".into()));
    // Forty bytes had gone when the line was cut, and the board says 25.
    let scripted = Scripted::at("GET", [Ok(fake::json(200, json!({"upload": format!("{:032x}", 1), "length": 100, "offset": 25, "expires": 1})))]).cut(&[40]);
    // This store kept none of them, and says so at the resume: the second word
    // is gone by as the first was.
    assert_eq!((scripted.send(&file), scripted.asked()), (Ok(cell_of(&file)), "POST PATCH@0 GET PATCH@25 PATCH@0".into()));

    let undelivered = || Ok(fake::json(400, json!({"error": "malformed_http", "detail": "request body not delivered: the transfer ran past its deadline"})));
    let scripted = Scripted::at("PATCH", [undelivered()]);
    assert_eq!((scripted.send(&file), scripted.asked()), (Ok(cell_of(&file)), "POST PATCH@0 GET PATCH@0".into()));

    let scripted = Scripted::new().cut(&[10; 9]);
    let fault = scripted.send(&file).unwrap_err();
    assert!(matches!(&fault, SendFault::Halt(Halt::Dial(DialError::Io(_)))), "{fault:?}");
    assert_eq!(scripted.asked(), "POST PATCH@0 GET PATCH@0 GET PATCH@0 GET PATCH@0 GET PATCH@0 GET DELETE");

    // The asking breaks too, and counts with the rest.
    let scripted = Scripted::at("GET", std::iter::repeat_with(lost).take(9)).cut(&[10]);
    assert!(matches!(scripted.send(&file), Err(SendFault::Halt(Halt::Dial(DialError::Io(_))))));
    assert_eq!(scripted.asked(), "POST PATCH@0 GET GET GET GET DELETE");

    // A creation whose answer is lost is not sent again.
    let scripted = Scripted::at("POST", [lost()]);
    assert!(matches!(scripted.send(&file), Err(SendFault::Halt(Halt::Dial(DialError::Io(_))))));
    assert_eq!(scripted.asked(), "POST");

    // The board says that it has more than was sent.
    let ahead = json!({"upload": format!("{:032x}", 1), "length": 100, "offset": 80, "expires": 1});
    let scripted = Scripted::at("GET", [Ok(fake::json(200, ahead))]).cut(&[40]);
    let fault = scripted.send(&file).unwrap_err();
    assert!(off_the_wire(&fault), "{fault:?}");
    assert_eq!(scripted.asked(), "POST PATCH@0 GET DELETE");
}

/// An upload the board knows no longer is told from one that finished by the
/// deposit read, asked only where the whole file had been read. Neither is
/// begun again.
#[test]
fn an_upload_the_board_no_longer_knows_is_found_sent_or_is_not_sent_again() {
    let gone = || Ok(fake::json(404, json!({"error": "no_upload"})));
    let part = Scripted::at("GET", [gone()]).cut(&[3]);
    assert_eq!((part.send(b"hello"), part.asked()), (Err(SendFault::EndedUnread), "POST PATCH@0 GET".into()), "part of the file sent");
    let whole = Scripted::at("GET", [gone()]).cut(&[5]);
    assert_eq!((whole.send(b"hello"), whole.asked()), (Err(SendFault::EndedUnread), "POST PATCH@0 GET *".into()), "all of it sent, and none kept");
    let kept = Scripted::at("GET", [gone()]).cut(&[5]);
    kept.store.lock().unwrap().deposits.push(deposit(b"hello"));
    assert_eq!((kept.send(b"hello"), kept.asked()), (Ok(cell_of(b"hello")), "POST PATCH@0 GET *".into()), "the finish's answer was lost");
}

/// A session that ends under a send ends it as itself, and nothing more is
/// asked under its token.
#[test]
fn a_dead_session_ends_the_send_as_itself() {
    let scripted = Scripted::at("PATCH", [Ok(fake::closed())]);
    assert_eq!((scripted.send(b"hello"), scripted.asked()), (Err(SendFault::SessionEnded), "POST PATCH@0".into()));
    // A guest presents no token to end.
    let board = Scripted::at("deposits", [Ok(fake::closed())]);
    assert!(matches!(deposits(&board.board, None), Err(ActFault::Halt(Halt::Halt(_)))));
}

/// A source that fails in the middle.
struct Failing(Cursor<Vec<u8>>);

impl io::Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.position() {
            0 => { let n = buf.len().min(3); io::Read::read(&mut self.0, &mut buf[..n]) }
            _ => Err(io::Error::other("the disk")),
        }
    }
}

impl io::Seek for Failing {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        self.0.seek(to)
    }
}

/// A source that fails, that ends short of the length its caller gave or that
/// goes on past it ends the send by its own name, and the upload on the board
/// with it. A board is never given the whole of one that is longer.
#[test]
fn a_source_that_is_not_what_its_caller_said_ends_the_send_and_the_upload() {
    let ended = |scripted: &Scripted| {
        assert_eq!(scripted.asked(), "POST PATCH@0 DELETE");
        assert!(scripted.store.lock().unwrap().deposits.is_empty());
    };
    let scripted = Scripted::new();
    assert_eq!(scripted.send_from(&mut Failing(Cursor::new(b"hello".to_vec())), 5), Err(SendFault::Source(SourceFault::Failed("the disk".into()))));
    ended(&scripted);
    let scripted = Scripted::new();
    assert_eq!(scripted.send_from(&mut Cursor::new(b"hell"), 5), Err(SendFault::Source(SourceFault::Short { length: 5, ends: 4 })));
    ended(&scripted);
    let scripted = Scripted::new();
    assert_eq!(scripted.send_from(&mut Cursor::new(b"hello!"), 5), Err(SendFault::Source(SourceFault::Long { length: 5 })));
    ended(&scripted);
    let scripted = Scripted::new();
    assert_eq!(scripted.send_from(&mut Cursor::new(b"!"), 0), Err(SendFault::Source(SourceFault::Long { length: 0 })));
    assert_eq!(scripted.asked(), "POST DELETE");
    // The end waits on a board that still holds the upload, and what fails of
    // it leaves the send's own fault the answer.
    let held = Scripted::at("DELETE", [Ok(refusal("upload_held")), Err(DialError::Io("the line".into()))]);
    assert_eq!(held.send_from(&mut Cursor::new(b"hell"), 5), Err(SendFault::Source(SourceFault::Short { length: 5, ends: 4 })));
    assert_eq!(held.asked(), "POST PATCH@0 DELETE DELETE");
}

// ── what was sent, and the room ───────────────────────────────────────────

/// The room is what the board will let by: the limit less what is used and
/// what is pending, never below nothing, and none said where the account has
/// no limit. A limit no one wrote is said to be the software's own.
#[test]
fn the_room_is_the_limit_less_what_is_used_and_what_is_pending() {
    let read = |base: u64, pending: u64, per_account: Value, limits: Value| {
        let scripted = Scripted::new();
        scripted.store.lock().unwrap().read = [("base", Some(json!(base))), ("pending", Some(json!(pending))), ("per_account", Some(per_account)), ("limits", Some(limits))].into();
        let read = deposits(&scripted.board, Some(&scripted.token)).expect("the deposit read");
        (read.room(), read.limit)
    };
    assert_eq!(read(60, 30, json!(100), Value::Null), (Some(10), LimitSource::Default));
    assert_eq!(read(60, 50, json!(100), json!("1.0.1.0.65.1")), (Some(0), LimitSource::Record("1.0.1.0.65.1".into())));
    assert_eq!(read(60, 30, Value::Null, json!("1.0.1.0.65.1")), (None, LimitSource::Record("1.0.1.0.65.1".into())));
    assert_eq!(fixture("uploads.json")["pins"]["per_file_cap"].as_u64(), Some(MAX_FILE_BYTES), "the board's own cap for one file");
}

/// A file sent and not placed is found by its hash and its size together, with
/// the time its lease ends. One the board lists as lapsed is not found, nor is
/// one of the same size and another hash, or the same hash and another size.
#[test]
fn a_file_sent_and_not_placed_is_found_by_its_hash_and_its_size() {
    let scripted = Scripted::new();
    let mut lapsed = deposit(b"lapsed");
    lapsed["lapsed"] = json!(true);
    scripted.store.lock().unwrap().deposits = vec![deposit(b"other"), lapsed, deposit(b"hello")];
    let sender = Sender::new(&scripted.board, &scripted.token).unwrap();
    let read = sender.deposits().expect("the deposit read");
    assert_eq!(read.find(&cell_of(b"hello")).map(|found| found.expires), Some(9000));
    assert_eq!(read.find(&cell_of(b"lapsed")), None);
    assert_eq!(read.find(&cell_of(b"jello")), None);
    assert_eq!(read.find(&Cell { size: 6, ..cell_of(b"hello") }), None);
}

/// A deposit read is answered whole or said unread: one entry of either list
/// that lacks a member, a list that is missing or no list, and a limit of
/// another type are each no answer the wire gives, and never fewer deposits.
#[test]
fn a_deposit_read_is_answered_whole_or_said_unread() {
    let without = |mut entry: Value, member: &str| {
        entry.as_object_mut().unwrap().remove(member);
        Some(json!([deposit(b"hello"), entry]))
    };
    let upload = json!({"upload": "0".repeat(32), "length": 5, "offset": 0, "expires": 1});
    let of_uploads = |member: &str| {
        let mut entry = upload.clone();
        entry.as_object_mut().unwrap().remove(member);
        Some(json!([upload, entry]))
    };
    let unread: [(&str, &'static str, Option<Value>); 9] = [
        ("a deposit with no hash", "deposits", without(deposit(b"other"), "hash")),
        ("a deposit that does not say whether it lapsed", "deposits", without(deposit(b"other"), "lapsed")),
        ("an upload with no offset", "uploads", of_uploads("offset")),
        ("no deposits", "deposits", None),
        ("deposits that are no list", "deposits", Some(json!({}))),
        ("no uploads", "uploads", None),
        ("a limit of another type", "per_account", Some(json!("1000"))),
        ("no limit said", "per_account", None),
        ("no limits record said", "limits", None),
    ];
    for (what, member, value) in unread {
        let scripted = Scripted::new();
        scripted.store.lock().unwrap().read.insert(member, value);
        let fault = deposits(&scripted.board, Some(&scripted.token)).unwrap_err();
        assert!(matches!(&fault, ActFault::Halt(Halt::Dial(DialError::Response(said))) if said.contains(member)), "{what}: {fault:?}");
    }
    let empty = deposits(&Scripted::new().board, None).expect("an account that sent nothing");
    assert_eq!((empty.deposits.len(), empty.uploads.len(), empty.pending), (0, 0, 0));
}

// ── the fetch ─────────────────────────────────────────────────────────────

/// Fetches the file of `cell` from a board that gives `answers` in turn, and
/// returns what came of it, what was written and how often it was asked.
fn fetched(cell: &Cell, answers: Vec<Response>) -> (Result<(), FetchFault>, Vec<u8>, usize) {
    let answers = Mutex::new(VecDeque::from(answers));
    let fake = Fake::new(move |_| {
        let mut answers = answers.lock().unwrap();
        if answers.len() > 1 { answers.pop_front().unwrap() } else { answers[0].clone() }
    });
    let board = fake::board(&fake);
    let mut into = Vec::new();
    let came = Fetcher::new(&board, None).with_patience(SHORT).fetch(&parse_address("1.0.1.0.64.0.1.1").unwrap(), cell, &mut into);
    let log = fake.log();
    assert!(log.iter().all(|line| line == "GET /blob?i=1.0.1.0.64.0.1.1"), "{log:?}");
    (came, into, log.len())
}

fn served(body: &[u8], declared: Option<usize>) -> Response {
    Response { status: 200, headers: Headers(declared.map(|n| ("Content-Length".to_string(), n.to_string())).into_iter().collect()), body: body.to_vec() }
}

/// A fetched file is good only where every byte is the cell's: other bytes of
/// the right length, too few, too many, and a head that declares another
/// length each fail by their own name, the last with nothing written and the
/// one before it with nothing past the cell's size.
#[test]
fn a_fetched_file_is_held_to_its_cell() {
    let cell = cell_of(b"hello");
    assert_eq!(fetched(&cell, vec![served(b"hello", Some(5))]), (Ok(()), b"hello".to_vec(), 1));
    assert_eq!(fetched(&cell_of(b""), vec![served(b"", Some(0))]), (Ok(()), Vec::new(), 1));
    assert_eq!(fetched(&cell, vec![served(b"jello", Some(5))]).0, Err(FetchFault::OtherBytes));
    assert_eq!(fetched(&cell, vec![served(b"hel", Some(5))]).0, Err(FetchFault::TooFew { came: 3, size: 5 }));
    let (fault, written, _) = fetched(&cell, vec![served(b"hello and more", None)]);
    assert_eq!(fault, Err(FetchFault::TooMany { size: 5 }));
    assert!(written.len() <= 5);
    assert_eq!(fetched(&cell, vec![served(b"hello!", Some(6))]), (Err(FetchFault::OtherLength { declared: 6, size: 5 }), Vec::new(), 1));

    struct Full;
    impl io::Write for Full {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("no space"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let board = fake::board(&Fake::new(|_| served(b"hello", Some(5))));
    assert_eq!(Fetcher::new(&board, None).fetch(&parse_address("1.0.1.0.64.0.1.1").unwrap(), &cell, &mut Full), Err(FetchFault::Unwritten("no space".into())));
}

/// Each refusal of the fetch is told apart: every name the vector set lists,
/// the gate's rejection, which carries no `error`, and any other as the
/// board's own word. A board with no place free is asked again within the
/// bound. A name the set gains fails here until it is told.
#[test]
fn each_refusal_of_a_fetch_is_told_apart_and_a_busy_board_is_asked_again() {
    let cell = cell_of(b"hello");
    let refused = |status: u16, body: Value| fetched(&cell, vec![fake::json(status, body)]);
    for (name, status) in fixture("fetch.json")["refusals"].as_object().expect("refusals") {
        let said = refused(status.as_u64().unwrap() as u16, json!({"error": name})).0.unwrap_err();
        let told = match name.as_str() {
            "no_value" => FetchFault::NoValue,
            "not_a_cell" => FetchFault::NotACell,
            "unknown_cell_schema" => FetchFault::UnknownSchema,
            "blind_cell" => FetchFault::BlindCell,
            "blob_missing" => FetchFault::Missing,
            "blob_damaged" => FetchFault::Damaged,
            "fetch_busy" => FetchFault::StillBusy,
            other => panic!("the set names `{other}`, which is not told"),
        };
        assert_eq!(said, told);
    }
    let gate = |code: &str| json!({"resp": "rejected", "op": "retrieve_i", "code": code, "disposition": "permanent"});
    assert_eq!(refused(403, gate("withheld")).0, Err(FetchFault::Withheld));
    for (status, body) in [(404, gate("doc_not_registered")), (500, json!({"error": "blob_io"})), (400, json!({"error": "malformed_blob"}))] {
        let fault = refused(status, body.clone()).0.unwrap_err();
        assert!(matches!(&fault, FetchFault::Halt(Halt::Refused(said)) if said.body == body), "{fault:?}");
    }
    let busy = || fake::json(503, json!({"error": "fetch_busy"}));
    assert_eq!(fetched(&cell, vec![busy(), busy(), served(b"hello", Some(5))]), (Ok(()), b"hello".to_vec(), 3));
}

/// A board that sends a byte now and then holds nobody for longer than the fetch
/// is given, be it in the file or in a refusal; one that falls silent is told
/// apart, since the line may bring the file yet; and the first wait goes by the
/// file's own size, which is what the dialer is told.
#[test]
fn a_fetch_comes_to_an_end_and_says_nothing_of_the_file() {
    /// A body of a byte each 5 ms, or of nothing.
    struct Trickles(bool);
    impl io::Read for Trickles {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_millis(5));
            if self.0 {
                buf[0] = b' ';
                return Ok(1);
            }
            Err(io::ErrorKind::WouldBlock.into())
        }
    }
    type Answers = Box<dyn Fn() -> Result<(u16, bool), DialError> + Send + Sync>;
    struct Slow(Answers, Arc<Mutex<Vec<u64>>>);
    impl Dialer for Slow {
        fn exchange(&self, _: &crate::Origin, _: &Request) -> Result<Response, DialError> {
            unreachable!("a fetch is streamed")
        }
        fn stream(&self, _: &crate::Origin, head: &RequestHead, _: &mut dyn io::Read, _: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
            self.1.lock().unwrap().push(head.awaited);
            (self.0)().map(|(status, trickles)| StreamedResponse { status, headers: Headers::default(), body: Box::new(Trickles(trickles)) })
        }
    }
    let size = 3 << 20;
    let fetched = |answers: Answers| {
        let asked = Arc::default();
        let board = Board::new(fake::origin(), Slow(answers, Arc::clone(&asked)));
        // The first wait of its size and the margin are taken off again, so
        // that the whole is some milliseconds.
        let fetcher = Fetcher::new(&board, None).with_patience(SHORT).with_longest(Duration::from_millis(60));
        let came = fetcher.fetch(&parse_address("1.0.1.0.64.0.1.1").unwrap(), &Cell { size, ..cell_of(b"x") }, &mut io::sink());
        let asked = asked.lock().unwrap().clone();
        (came.unwrap_err(), asked)
    };
    let (fault, asked) = fetched(Box::new(|| Ok((200, true))));
    assert!(matches!(&fault, FetchFault::OutOfTime { size: 3145728, waited } if *waited >= Duration::from_millis(60)) && !fault.is_the_line(), "{fault:?}");
    assert_eq!(asked, [size], "the dialer is told the size, and asked once");
    assert_eq!(fetched(Box::new(|| Ok((200, false)))).0, FetchFault::Silent { came: 0, size });
    for answers in [Box::new(|| Ok((503u16, true))) as Answers, Box::new(|| Err(DialError::Timeout("read".into())))] {
        let (fault, asked) = fetched(answers);
        assert!(matches!(fault, FetchFault::OutOfTime { .. }) && asked.len() == 1, "{fault:?}");
    }
    // What the board itself brings to its end is given its time: the first wait,
    // the pauses, the board's ten minutes with the half minute that they may run
    // over, and no more than three minutes past the first two.
    let board = fake::board(&Fake::new(|_| served(b"", None)));
    let (first, whole) = (crate::dial::first_wait(64 << 20), Fetcher::new(&board, None).longest(64 << 20));
    assert_eq!(first, Duration::from_secs(266));
    assert!(whole >= first + Duration::from_secs(120 + 630) && whole + crate::dial::IO_TIMEOUT <= first + Duration::from_secs(780), "{whole:?}");
}
