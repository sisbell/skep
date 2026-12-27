//! The owner's line past the check for secrets, on a real daemon.
//!
//! The suite holds what no unit test can: that a line lets one exact value out
//! and no other; that nobody but the owner lets one pass, whatever they write
//! and wherever; that a line taken back stops the value, in an act that is under
//! way too, a publication or a merge; what stands after an act that was stopped at each of its writes, and
//! that a second run writes no second line and no second key; and what a clean
//! publication asks the board, and how many requests the lines take whoever has
//! linked to the owner's document.

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use skep_address::Address;
use skep_client::address::parse_address;
use skep_client::allow::values::{in_document, Values};
use skep_client::allow::Lines;
use skep_client::board::{acked_addr, frames, Answer, Board, Scope, Token};
use skep_client::ceremony::allow_line::{take_back, write, NoPlace, Place, TakenBack, Unfinished, Written};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::ceremony::hire::{hire, HireOptions};
use skep_client::dial::{DialError, Dialer, Headers, PlainHttp, Request, RequestHead, Response, StreamedResponse};
use skep_client::person::scripted::{Script, Scripted};
use skep_client::leak_gate::{look_past, Matter, Out, Stopped};
use skep_client::merge::{self, compose, Answers, Landed, Landing, Merger};
use skep_client::publication::{self, build, enumerate, panel, Built, Confirmed, Inputs, Ispan, Publisher, Refusal, Request as Shot, Sent};
use skep_client::sign::{sig_hex, RecordFrame, Signer};
use skep_client::store::FileStore;
use skep_client::Origin;
use skep_identity::{framed, ALLOW_LINE_TAG};
use skep_registry::{encode_allow_line, AllowLine, Day, Hex64};
use skep_signature::HybridSigner;

use crate::common::{claim, claimed_and_signed_in, entry_of, insert_text, key_file, keyed_sub_account, keygen, mint, origin_of, sole, spawn, wire_delegate, wire_home, wire_link, wire_nullify, wire_retire, wire_session, NO_KEYS};
use crate::merge::{draft_shot, Staged};

const ACCOUNT: &str = "1.0.1";
const HOME: &str = "1.0.1.0.1";
const T_ALLOW_LINE: &str = "1.1.0.1.0.1.0.3.64";

fn addr(text: &str) -> Address {
    parse_address(text).expect("an address")
}

/// A made token of GitHub's that ends in `end`: all of them begin alike.
fn token(end: &str) -> String {
    let fill = "a1B2c3d4E5f6g7H8i9J0k1L2m3N4o5P6q7R8";
    ["gh", "p_", &fill[..36 - end.len()], end].concat()
}

/// A made private key in OpenSSH's form: its first line is every other one's, and
/// its last ends in `end`.
fn ssh_key(end: &str) -> String {
    let line = |word: &str| format!("-----{word} OPENSSH PRIV{}-----", "ATE KEY");
    let common = ["b3BlbnNzaC1r", "ZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"].concat();
    let rest = "QyNTUxOQAAACDq7Kd2xW9Rb4Tn6Yh8Lc3Vg5Mj1FsPkGtHvBxNzWrQmCaDeEfUiOoJ0";
    format!("{}\n{common}\n{rest}\nAAAA{end}==\n{}\n", line("BEGIN"), line("END"))
}

/// The draft of the claimant's that holds `text`.
fn draft_of(board: &Board, bare: &Token, text: &str) -> String {
    let draft = mint(board, bare, ACCOUNT, false);
    insert_text(board, bare, &draft, 1, text);
    draft
}

/// The request of a first publication of `draft` whole into a document of its
/// own, judged, or what stopped it.
fn built(p: &Publisher<'_>, draft: &str, width: u64) -> (Inputs, Result<Box<Shot>, Stopped>) {
    let inputs = Inputs { doc: None, mint: Some(addr(p.account)), claim: true, base: None, draft: addr(draft), also: Vec::new(), selection: vec![Ispan::new(addr(draft), 1, width)], notes: Vec::new(), readable_drafts: vec![addr(draft)], published: Vec::new(), supersede: Vec::new(), merge_landing: false };
    let en = enumerate(p, &inputs).expect("enumerated");
    let pn = panel(p, &inputs, &en).expect("the panel");
    let built = match build(p, &inputs, &en, &pn, &Confirmed::default()).expect("built") {
        Built::Request(request) => Ok(request),
        Built::Refused(refusal) => match *refusal {
            Refusal::LeakGate(stopped) => Err(stopped),
            other => panic!("{other:?}"),
        },
        Built::Inert(inert) => panic!("{inert:?}"),
    };
    (inputs, built)
}

/// Publishes `draft` whole, and answers what became public, or what stopped it.
fn published(p: &Publisher<'_>, draft: &str, width: usize) -> Result<Vec<String>, Stopped> {
    let (inputs, built) = built(p, draft, width as u64);
    let mut request = built?;
    match publication::send(p, &inputs, &mut request).expect("sent") {
        Sent::Acknowledged(_) => Ok(request.answer.expect("judged").let_pass().iter().map(|one| one.by.to_string()).collect()),
        Sent::Refused(Refusal::LeakGate(stopped)) => Err(stopped),
        other => panic!("{other:?}"),
    }
}

/// What `document` holds that the check would stop, or that a line lets pass.
fn values(board: &Board, token: &Token, place: &Place, document: &str) -> Values {
    in_document(board, token, &addr(document), &NO_KEYS, &place.lines(board, token).expect("the lines")).expect("read")
}

/// Lets the `n`th value of `document` pass by the owner's own act.
fn let_pass(board: &Board, session: &Session<'_>, signer: &dyn Signer, document: &str, n: usize) -> Result<Written, Unfinished> {
    let place = Place::of(board, session.account()).expect("the owner's own place");
    let found = values(board, session.token(), &place, document);
    write(board, session, signer, &place, &found.values[n], None)
}

fn line_of(written: Written) -> Address {
    let Written::Line { line, .. } = written else { panic!("{written:?}") };
    line
}

/// How many lines and how many keys of lines an account holds: links of the
/// type, whether taken back or not, and drafts that hold a key.
fn lines_and_keys(board: &Board, token: &Token) -> (usize, usize) {
    let links: Vec<String> = (1..200).map(|n| format!("{HOME}.0.2.{n}")).collect();
    let Answer::Document(v) = board.op(Some(token), &frames::read_link(&links)).expect("read") else { panic!("closed") };
    let is_line = |entry: &&Json| entry["link"]["slots"][2][0]["start"] == T_ALLOW_LINE;
    let lines = v["links"].as_array().expect("links").iter().filter(is_line).count();
    let holds_a_key = |n: &u64| {
        let Answer::Document(v) = board.op(Some(token), &frames::retrieve_v(&format!("{ACCOUNT}.0.{n}"), 1, 82)).expect("read") else { panic!("closed") };
        v["items"][0]["content"].as_str().is_some_and(|text| text.starts_with("skep-allow-key-v1:"))
    };
    (lines, (64..120).filter(holds_a_key).count())
}

/// ONE EXACT VALUE GOES OUT, and each other of its kind is stopped as before:
/// tokens that begin alike, and whole private keys of one type, whose first lines
/// are every such key's own. The answer names the line, in the draft that was
/// looked through and in any other.
#[test]
fn a_line_lets_one_exact_value_out_and_no_other_that_begins_like_it() {
    let (_dir, _sd, board, device, session, signed, bare) = claimed_and_signed_in(1);
    let p = Publisher::new(board, &signed, ACCOUNT, &device, &NO_KEYS);
    for (allowed, others) in [
        (token("Z9Y8"), vec![token("Z9Y7"), token("Z9Y88"), format!("{}x", token("Z9Y8")), format!("{}-more", token("Z9Y8")), token("Y8")]),
        (ssh_key("Q1w2"), vec![ssh_key("Q1w3"), ssh_key("Q1w2x"), ssh_key("Q1w2").replace("OPENSSH", "EC"), ssh_key("Q1w2").replace('\n', "\r\n")]),
    ] {
        let page = format!("a page\n{allowed}\nand its end\n");
        let draft = draft_of(board, &bare, &page);
        let stopped = published(&p, &draft, page.len()).expect_err("stopped with no line");
        assert_eq!(stopped.matches.len(), 1);
        let line = line_of(let_pass(board, &session, &device, &draft, 0).unwrap_or_else(|e| panic!("{e}")));
        assert_eq!(published(&p, &draft, page.len()).as_deref(), Ok(&[line.to_string()][..]), "it goes out, by that line");
        let elsewhere = format!("another page: {allowed} ");
        assert_eq!(published(&p, &draft_of(board, &bare, &elsewhere), elsewhere.len()).as_deref(), Ok(&[line.to_string()][..]), "wherever it stands");
        for other in others {
            let page = format!("a page\n{other}\nand its end\n");
            let stopped = published(&p, &draft_of(board, &bare, &page), page.len()).expect_err("another value is stopped");
            assert_eq!((stopped.matches.len(), stopped.let_pass.len()), (1, 0), "{other:?}");
            let both = format!("{allowed}\n and \n{other}\n");
            let stopped = published(&p, &draft_of(board, &bare, &both), both.len()).expect_err("beside the one let pass too");
            assert_eq!((stopped.matches.len(), stopped.let_pass.len()), (1, 1), "{other:?}");
        }
    }
    assert_eq!(lines_and_keys(board, &signed), (2, 1), "two lines, under one key");
    session.close().expect("closed");
}

/// A record signed by `hand`, homed in `home`, written as any program can write
/// one: its link, or the refusal.
fn wire_line(board: &Board, session: &Token, hand: &HybridSigner, home: &str, line: &AllowLine) -> Result<String, String> {
    let home_account = home.strip_suffix(".0.1").expect("a first document");
    let term = board.board_term().expect("term").expect("H.1");
    let sigless = encode_allow_line(line, None);
    let frame = RecordFrame { alg: HybridSigner::public_key(hand).alg(), board: term, home_account, home, ty: T_ALLOW_LINE, to: &[], sigless: sigless.as_bytes() }.compose().expect("frame");
    let text = encode_allow_line(line, Some(&sig_hex(&HybridSigner::sign(hand, &frame))));
    let (ordinal, as_of) = skep_client::ceremony::deposit::next_content_ordinal(board, Some(session), home).expect("ordinal");
    let Answer::Document(v) = board.op(Some(session), &frames::insert_atom(home, ordinal, &text, T_ALLOW_LINE, as_of, None)).expect("insert") else { return Err("closed".into()) };
    let Some(atom) = acked_addr(&v).map(str::to_string) else { return Err(v.to_string()) };
    let Answer::Document(v) = board.op(Some(session), &frames::make_link(home, &[&atom], &[], T_ALLOW_LINE, None)).expect("link") else { return Err("closed".into()) };
    acked_addr(&v).map(str::to_string).ok_or_else(|| v.to_string())
}

/// A line over `value` as another program works one out from the rules: BLAKE3
/// keyed by `key`, over the value framed under the line's tag.
fn a_line(value: &str, key: [u8; 32], at: &str, replaces: Option<&Address>) -> AllowLine {
    let print = blake3::keyed_hash(&key, &framed(ALLOW_LINE_TAG, &[value.as_bytes()]));
    AllowLine { fingerprint: Hex64::new(print.to_hex().to_string()).expect("hex"), key: addr(at), dead_since: None, replaces: replaces.cloned() }
}

/// A draft of `account`'s that holds `key` as a line's key is written: the
/// address of its first character.
fn key_draft(board: &Board, session: &Token, account: &str, key: [u8; 32]) -> String {
    let digits: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    let draft = mint(board, session, account, false);
    insert_text(board, session, &draft, 1, &format!("skep-allow-key-v1:{digits}"));
    format!("{draft}.0.1.1")
}

/// Who lets `value` pass for `account`'s acts, as the check reads it.
fn by(board: &Board, token: &Token, account: &str, value: &str) -> Option<String> {
    Lines::read_for(board, token, account).by(value.as_bytes()).map(|line| line.to_string())
}

/// NOBODY BUT THE OWNER LETS A VALUE PASS. Each line here is over the very value
/// and well made, and lets it pass for nobody: a stranger's in their own first
/// document; an agent's in its account's; one that whoever gave an account away
/// had left in it; words that read like a line; one whose key cannot be read or
/// is none; and one whose key was retired since. The owner's own holds for their
/// agent, and for nobody they gave an account to.
#[test]
fn nobody_but_the_owner_lets_a_value_pass() {
    let (dir, _sd, board, device, session, signed, _bare) = claimed_and_signed_in(1);
    let (value, key) = (token("Q0R1"), [7u8; 32]);
    let anchors = dir.path().join("anchors");

    // An account given away, with a line that its giver signed there before.
    let given = "1.0.1.2";
    wire_delegate(board, &signed, given, 40).expect("delegated");
    // Until it is given away its giver's own key signs in to it.
    let as_giver = wire_session(board, 40, &device);
    let held = wire_home(board, &as_giver, &device, given).unwrap_or_else(|e| panic!("{e}"));
    let left = wire_line(board, &as_giver, &device, &held, &a_line(&value, key, &key_draft(board, &signed, ACCOUNT, key), None));
    let left = left.unwrap_or_else(|e| panic!("the giver's own key opens it still: {e}"));
    assert_eq!(by(board, &signed, given, &value), None, "until then the giver's first document counts for it, which has no line");
    let holder = HybridSigner::from_seed(1, &[41; 32]).expect("a key");
    let (_, anchor) = crate::common::anchor_file(&anchors, "a");
    let anchor = anchor.signer();
    let as_anchor = wire_session(board, 1, &anchor);
    let entry = skep_identity::Enrollment::new(HybridSigner::public_key(&holder).clone(), false, Some("theirs".into())).expect("a label");
    crate::common::wire_enroll(board, &as_anchor, &anchor, HOME, given, &[entry]).expect("given away");
    let as_holder = wire_session(board, 40, &holder);
    assert!(by(board, &as_holder, given, &value).is_none(), "the giver's line {left} lets nothing pass there");

    // The owner's own line, for the owner and not for whom they gave it to.
    let at = key_draft(board, &signed, ACCOUNT, key);
    let own = wire_line(board, &signed, &device, HOME, &a_line(&value, key, &at, None)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(by(board, &signed, ACCOUNT, &value), Some(own.clone()));
    assert_eq!(by(board, &as_holder, given, &value), None, "an account given away goes by its own lines");

    // An agent, hired by its owner: its own line counts for nothing, and its
    // owner's does.
    let owner = FileStore::open(dir.path().join("store"));
    let theirs = FileStore::open(dir.path().join("agent"));
    let fp = keygen(&theirs, "agent");
    let worker = key_file(&theirs, &fp).signer();
    let custody = dir.path().join("custody");
    let options = HireOptions {
        principal: 1,
        payload: format!("{}\n", skep_identity::encode_enroll(&[entry_of(&key_file(&theirs, &fp), "agent")])).into_bytes(),
        anchorless: false,
        replaces: None,
        anchor_out: vec![custody.join("a"), custody.join("b")],
        paper: false,
        host_name: "testhost".into(),
        date: "2026-12-26".into(),
    };
    let hired = hire(board, &owner, &mut Scripted::new(vec![Script::LabelDefault, Script::LabelDefault, Script::Confirm(true)]), &options).unwrap_or_else(|e| panic!("{e}"));
    let agent = hired.facts.account;
    let as_worker = wire_session(board, hired.facts.principal, &worker);
    let other = token("A6E7");
    let agents_home = format!("{agent}.0.1");
    let agents = wire_line(board, &as_worker, &worker, &agents_home, &a_line(&other, key, &key_draft(board, &as_worker, &agent, key), None));
    assert!(agents.is_ok(), "the board takes it: {agents:?}");
    assert_eq!(by(board, &as_worker, &agent, &other), None, "and it lets nothing pass");
    assert_eq!(by(board, &as_worker, &agent, &value), Some(own.clone()), "its owner's line holds for it");
    assert!(matches!(Place::of(board, &agent), Err(NoPlace::Anothers { owner, .. }) if owner == ACCOUNT), "and it is told whose act it is");
    let into_the_owners = wire_line(board, &as_worker, &worker, HOME, &a_line(&other, key, &at, None));
    assert!(into_the_owners.is_err_and(|refusal| refusal.contains("not_owner")), "nor can it write in its owner's document");

    // Words that read like a line, and a line whose key cannot be read.
    let cut_short = format!("{}.0.1.1", draft_of(board, &signed, &format!("skep-allow-key-v1:{}", "07".repeat(31))));
    for (what, line) in [("no key", a_line(&other, key, &format!("{HOME}.0.1.1"), None)), ("a key nobody wrote", a_line(&other, key, "1.0.1.0.900.0.1.1", None)), ("a key cut short", a_line(&other, key, &cut_short, None))] {
        wire_line(board, &signed, &device, HOME, &line).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(by(board, &signed, ACCOUNT, &other), None, "{what}");
    }
    let text = encode_allow_line(&a_line(&other, key, &at, None), None);
    let words = draft_of(board, &signed, &text);
    assert_eq!(by(board, &signed, ACCOUNT, &other), None, "words in {words} let nothing pass");

    // A second key of the owner's, which signs a line and is then retired.
    let second = HybridSigner::from_seed(1, &[43; 32]).expect("a key");
    let entry = skep_identity::Enrollment::new(HybridSigner::public_key(&second).clone(), false, Some("lost".into())).expect("a label");
    crate::common::wire_enroll(board, &wire_session(board, 1, &device), &device, HOME, ACCOUNT, &[entry]).expect("enrolled");
    let as_second = wire_session(board, 1, &second);
    let third = token("K3L4");
    let lost = wire_line(board, &as_second, &second, HOME, &a_line(&third, key, &at, None)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(by(board, &signed, ACCOUNT, &third), Some(lost));
    wire_retire(board, &as_anchor, &anchor, HOME, ACCOUNT, &[Signer::fingerprint(&second)]).unwrap_or_else(|e| panic!("retired: {e}"));
    assert_eq!(by(board, &signed, ACCOUNT, &third), None, "a line that a key wrote ends with that key");
    session.close().expect("closed");
}

/// AN OLDER LINE NEVER COUNTS AGAIN: not once the newer one is taken back, and
/// not as a copy of its very words sent again; and what is taken back says so.
#[test]
fn an_older_line_and_a_copy_of_one_count_no_more() {
    let (_dir, _sd, board, device, session, signed, _bare) = claimed_and_signed_in(1);
    let (value, key) = (token("M5N6"), [9u8; 32]);
    let at = key_draft(board, &signed, ACCOUNT, key);
    let now = || by(board, &signed, ACCOUNT, &value);
    let first = a_line(&value, key, &at, None);
    let one = wire_line(board, &signed, &device, HOME, &first).unwrap_or_else(|e| panic!("{e}"));
    let two = wire_line(board, &signed, &device, HOME, &a_line(&value, key, &at, Some(&addr(&one)))).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(now(), Some(two.clone()), "the newer one counts");
    assert_eq!(take_back(board, &session, &device, &addr(&two)), Ok(TakenBack::Now));
    assert_eq!(take_back(board, &session, &device, &addr(&two)), Ok(TakenBack::Already));
    assert_eq!(now(), None, "taken back, and the older one stays away");
    let copy = wire_line(board, &signed, &device, HOME, &first).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(now(), None, "a copy of the first, {copy}, names nothing it replaces");
    // The owner's own act names the latest, and its line counts.
    let draft = draft_of(board, &signed, &format!("a page {value} \n"));
    let Written::Line { line, replaces, .. } = let_pass(board, &session, &device, &draft, 0).unwrap_or_else(|e| panic!("{e}")) else { panic!("written") };
    assert_eq!((replaces, now()), (Some(addr(&two)), Some(line.to_string())));
    assert_eq!(let_pass(board, &session, &device, &draft, 0), Ok(Written::Unchanged { line: line.clone() }), "and stands: nothing more is written");
    // One that says since when it is dead is a new line that names it.
    let place = Place::of(board, ACCOUNT).expect("the owner's");
    let found = values(board, &signed, &place, &draft);
    let dead = write(board, &session, &device, &place, &found.values[0], Day::new("2026-01-02").as_ref()).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(&dead, Written::Line { replaces: Some(old), .. } if *old == line), "{dead:?}");
    session.close().expect("closed");
}

/// What a [`Meddled`] dialer does with one request.
enum Meddle {
    /// Hands it on.
    Pass,
    /// Fails ahead of it: the board never sees it.
    Refuse,
    /// Hands it on and drops the answer.
    Lose,
}

/// THE MEDDLING DIALER: each request's frame is shown to the test before it
/// goes, which says what comes of it.
struct Meddled {
    inner: PlainHttp,
    says: Arc<Mutex<Says>>,
}

type Says = Box<dyn FnMut(&Json) -> Meddle + Send>;

impl Dialer for Meddled {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let frame = serde_json::from_slice(&req.body).unwrap_or(Json::Null);
        let says = (self.says.lock().expect("the test's word"))(&frame);
        match says {
            Meddle::Pass => self.inner.exchange(origin, req),
            Meddle::Refuse => Err(DialError::Connect("the line is down".into())),
            Meddle::Lose => {
                self.inner.exchange(origin, req)?;
                Err(DialError::Io("the answer was lost".into()))
            }
        }
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.inner.stream(origin, head, body, on_interim)
    }
}

fn meddled(origin: Origin, says: impl FnMut(&Json) -> Meddle + Send + 'static) -> (Board, Arc<Mutex<Says>>) {
    let says: Arc<Mutex<Says>> = Arc::new(Mutex::new(Box::new(says)));
    (Board::new(origin, Meddled { inner: PlainHttp::new(), says: says.clone() }), says)
}

fn is_write(frame: &Json) -> bool {
    matches!(frame["op"].as_str(), Some("create_new_document" | "insert" | "make_link" | "nullify" | "publish"))
}

/// A LINE TAKEN BACK WHILE A PUBLICATION IS UNDER WAY STOPS IT: after it was
/// judged and before it is sent; and where the answer to the first send was lost,
/// ahead of the second, which then goes nowhere. Nothing of it is public, and
/// the act says what it knows.
#[test]
fn a_line_taken_back_stops_a_publication_that_is_under_way() {
    let (dir, sd, board, device, session, signed, bare) = claimed_and_signed_in(1);
    for lose_the_first in [false, true] {
        let value = token(if lose_the_first { "T1U2" } else { "T1U3" });
        let page = format!("a page {value} \n");
        let draft = draft_of(board, &bare, &page);
        let line = line_of(let_pass(board, &session, &device, &draft, 0).unwrap_or_else(|e| panic!("{e}")));
        let sent = Arc::new(Mutex::new(0));
        let (cut, says) = meddled(origin_of(sd.port()), |_| Meddle::Pass);
        let p = Publisher::new(&cut, &signed, ACCOUNT, &device, &NO_KEYS);
        let (inputs, request) = built(&p, &draft, page.len() as u64);
        let mut request = request.expect("let pass, and built");
        if lose_the_first {
            // The first send never arrives, and the owner takes the line back.
            let (count, first) = (sent.clone(), line.clone());
            let (origin, token) = (origin_of(sd.port()), signed.clone());
            let hand = key_file(&FileStore::open(dir.path().join("store")), &Signer::fingerprint(&device)).signer();
            *says.lock().expect("the word") = Box::new(move |frame| {
                if frame["op"] != "publish" {
                    return Meddle::Pass;
                }
                *count.lock().expect("a count") += 1;
                let board = Board::new(origin.clone(), PlainHttp::new());
                wire_nullify(&board, &token, &hand, ACCOUNT, HOME, &first.to_string()).expect("taken back");
                Meddle::Refuse
            });
        } else {
            assert_eq!(take_back(board, &session, &device, &line), Ok(TakenBack::Now));
        }
        let before = board.health().expect("health").log_position();
        let Sent::Refused(Refusal::LeakGate(stopped)) = publication::send(&p, &inputs, &mut request).expect("answered") else { panic!("stopped") };
        assert_eq!((stopped.matches.len(), stopped.let_pass.len()), (1, 0));
        assert_eq!(*sent.lock().expect("a count"), usize::from(lose_the_first), "no second send");
        assert_eq!(matches!(stopped.out, Out::NotKnown(_)), lose_the_first, "{:?}", stopped.out);
        let Answer::Document(v) = board.op(None, &frames::doc_metadata(&[format!("{draft}")])).expect("read") else { panic!("closed") };
        assert_eq!(sole(&v)["code"], "withheld", "the draft is no stranger's to read");
        if !lose_the_first {
            assert_eq!(board.health().expect("health").log_position(), before, "nothing was written");
        }
        assert!(!stopped.to_string().contains(&value), "and no word of it is told");
    }
    session.close().expect("closed");
}

/// A MERGE SAYS WHAT GOES OUT BY A LINE, AND A LINE TAKEN BACK STOPS ONE THAT IS
/// UNDER WAY: composed with the line standing and landed without it; and with the
/// first send lost, ahead of the second. Landed again, the answer that finds the
/// landing standing says nothing of the check, since it sent nothing.
#[test]
fn a_line_taken_back_stops_a_merge_that_is_under_way() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum When {
        Never,
        Composed,
        FirstSendLost,
    }
    for when in [When::Never, When::Composed, When::FirstSendLost] {
        let dir = tempfile::tempdir().expect("a folder");
        let shot = draft_shot(dir.path(), "the cat sat", &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }]);
        let (board, device) = (&shot.board, &shot.device);
        let value = token("M3R4");
        insert_text(board, &shot.bare_token, &shot.draft.to_string(), 12, &format!("\nkey {value}"));
        let session = handshake(board, Scope::Content, device, 1, Site::Session).expect("a session");
        let line = line_of(let_pass(board, &session, device, &shot.draft.to_string(), 0).unwrap_or_else(|e| panic!("{e}")));
        let (cut, says) = meddled(board.dialed().clone(), |_| Meddle::Pass);
        let merged = compose(&cut, Some(session.token()), &shot.inputs()).expect("composed");
        let sent = Arc::new(Mutex::new(0));
        let (count, origin, token) = (sent.clone(), board.dialed().clone(), session.token().clone());
        let hand = key_file(&FileStore::open(dir.path().join("store")), &Signer::fingerprint(device)).signer();
        let taken = line.to_string();
        *says.lock().expect("the word") = Box::new(move |frame| {
            if frame["op"] != "publish" {
                return Meddle::Pass;
            }
            *count.lock().expect("a count") += 1;
            if when != When::FirstSendLost {
                return Meddle::Pass;
            }
            wire_nullify(&Board::new(origin.clone(), PlainHttp::new()), &token, &hand, ACCOUNT, HOME, &taken).expect("taken back");
            Meddle::Refuse
        });
        if when == When::Composed {
            assert_eq!(take_back(board, &session, device, &line), Ok(TakenBack::Now));
        }
        let land = || merge::land(&cut, &merged, Landing::Shot { merger: Merger::new(session.token(), session.account(), device, &NO_KEYS), draft: None, answers: Answers::default(), journal: None });
        let landed = land();
        let member = format!("{}.3", shot.d);
        let public = |text: &str| {
            let Ok(Answer::Document(v)) = board.op(None, &frames::retrieve_v(&member, 1, 60)) else { panic!("read") };
            v.to_string().contains(text)
        };
        match when {
            When::Never => {
                let Ok(Landed::Member { address, said: Some(said), .. }) = &landed else { panic!("{landed:?}") };
                assert_eq!((address.to_string(), said.let_pass.len()), (member.clone(), 1));
                assert_eq!((said.let_pass[0].by.clone(), said.none_found()), (line.clone(), None));
                assert!(said.told()[1].contains(&format!("draft {}, line 2", shot.draft)) && public(&value), "{:?}", said.told());
                let Ok(Landed::Member { said: None, .. }) = land() else { panic!("found standing") };
                assert_eq!(*sent.lock().expect("a count"), 1);
            }
            _ => {
                let Err(merge::Refusal::LeakGate(stopped)) = landed else { panic!("{when:?}: {landed:?}") };
                assert_eq!((stopped.matches.len(), stopped.let_pass.len()), (1, 0));
                assert_eq!(*sent.lock().expect("a count"), usize::from(when == When::FirstSendLost), "{when:?}: no second send");
                assert_eq!(matches!(stopped.out, Out::NotKnown(_)), when == When::FirstSendLost, "{when:?}: {:?}", stopped.out);
                assert!(!public(&value) && !stopped.to_string().contains(&value), "{when:?}");
            }
        }
        session.close().expect("closed");
    }
}

/// STOPPED AT EACH OF ITS WRITES, whether the board never saw the write or its
/// answer was lost, `allow` says what stands, and the same act again ends with one
/// line and one key; and so does `--undo`.
#[test]
fn an_act_stopped_at_any_of_its_writes_is_gone_on_with_and_leaves_nothing_twice() {
    for lose in [false, true] {
        for at in 0..4 {
            let dir = tempfile::tempdir().expect("a folder");
            let sd = spawn(&dir.path().join("board"), true);
            let store = FileStore::open(dir.path().join("store"));
            let device = keygen(&store, "a laptop");
            let plain = Board::new(origin_of(sd.port()), PlainHttp::new());
            claim(&plain, &store, &dir.path().join("anchors"));
            let device = key_file(&store, &device).signer();
            let value = token("V7W8");
            let bare = crate::common::bare(&plain, 1);
            let draft = draft_of(&plain, &bare, &format!("a page {value} \n"));
            let writes = Arc::new(Mutex::new(0));
            let count = writes.clone();
            let (cut, says) = meddled(origin_of(sd.port()), |_| Meddle::Pass);
            let session = handshake(&cut, Scope::Content, &device, 1, Site::Session).expect("a session");
            *says.lock().expect("the word") = Box::new(move |frame| {
                if !is_write(frame) {
                    return Meddle::Pass;
                }
                let mut n = count.lock().expect("a count");
                *n += 1;
                match (*n - 1 == at, lose) {
                    (true, true) => Meddle::Lose,
                    (true, false) => Meddle::Refuse,
                    _ => Meddle::Pass,
                }
            });
            let first = let_pass(&cut, &session, &device, &draft, 0);
            let stopped_at = format!("write {at}, lost: {lose}");
            match &first {
                Err(stop) => {
                    let said = stop.to_string();
                    assert!(!said.contains(&value) && !said.contains("skep-allow-key-v1:"), "{stopped_at}: {said}");
                    let stands = lines_and_keys(&plain, session.token());
                    assert_eq!(said.contains("Nothing was written."), stands == (0, 0) && at == 0, "{stopped_at}: {stands:?}: {said}");
                    assert_eq!(stands.0, 0, "{stopped_at}: a stop says that no line was written, and none was: {said}");
                }
                Ok(Written::Line { .. }) => assert!(lose, "{stopped_at}: a lost answer is read back"),
                other => panic!("{stopped_at}: {other:?}"),
            }
            let again = let_pass(&cut, &session, &device, &draft, 0).unwrap_or_else(|e| panic!("{stopped_at}: {e}"));
            assert_eq!(lines_and_keys(&plain, session.token()), (1, 1), "{stopped_at}: one line and one key");
            let line = match again {
                Written::Line { line, .. } | Written::Unchanged { line } => line,
            };
            let records = |board: &Board| {
                let Answer::Document(v) = board.op(None, &frames::span_set(HOME)).expect("read") else { panic!("closed") };
                v["set"][0]["width"].clone()
            };
            let held = records(&plain);
            // And taken back, stopped the same two ways.
            let cut_once = Arc::new(Mutex::new(false));
            *says.lock().expect("the word") = Box::new(move |frame| {
                let mut done = cut_once.lock().expect("a flag");
                if frame["op"] != "nullify" || std::mem::replace(&mut *done, true) {
                    return Meddle::Pass;
                }
                if lose { Meddle::Lose } else { Meddle::Refuse }
            });
            let first = take_back(&cut, &session, &device, &line);
            assert_eq!(first.is_ok(), lose, "{stopped_at}: {first:?}");
            if let Err(stop) = first {
                assert!(stop.to_string().contains("was not taken back, and lets its value pass still"), "{stop}");
                assert!(by(&plain, session.token(), ACCOUNT, &value).is_some(), "as it says");
            }
            assert!(take_back(&cut, &session, &device, &line).is_ok());
            assert_eq!(by(&plain, session.token(), ACCOUNT, &value), None);
            assert_eq!(records(&plain), held, "no record written twice");
            session.close().expect("closed");
        }
    }
}

/// A CLEAN PUBLICATION ASKS THE BOARD NOTHING OF LINES; and where a value is
/// found, the requests are as many however many links strangers have made to the
/// owner's first document.
#[test]
fn a_clean_act_asks_nothing_of_lines_and_strangers_links_cost_nothing() {
    let (dir, sd, board, device, session, signed, bare) = claimed_and_signed_in(1);
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = asked.clone();
    let (counted, _) = meddled(origin_of(sd.port()), move |frame| {
        log.lock().expect("the log").push(format!("{} {}", frame["op"].as_str().unwrap_or("-"), frame["q"]["ty"][0]["start"].as_str().unwrap_or_default()));
        Meddle::Pass
    });
    counted.board_term().expect("the head, once");
    let take = || std::mem::take(&mut *asked.lock().expect("the log"));
    let p = Publisher::new(&counted, &signed, ACCOUNT, &device, &NO_KEYS);
    take();
    assert_eq!(published(&p, &draft_of(board, &bare, "plain words\n"), 12), Ok(Vec::new()));
    let clean = take();
    assert!(!clean.iter().any(|one| one.contains(T_ALLOW_LINE) || one.starts_with("key_set") || one.starts_with("retrieve_i")), "{clean:?}");
    let page = format!("a page {} \n", token("X5Y6"));
    let draft = draft_of(board, &bare, &page);
    let line = line_of(let_pass(board, &session, &device, &draft, 0).unwrap_or_else(|e| panic!("{e}")));
    let read = |token: &Token| {
        take();
        let lines = Lines::read_for(&counted, token, ACCOUNT);
        assert_eq!(lines.by(self::token("X5Y6").as_bytes()), Some(line.clone()));
        take().len()
    };
    let before = read(&signed);
    // A stranger, whose links name the owner's document, its words and its line.
    let stranger = HybridSigner::from_seed(1, &[51; 32]).expect("a key");
    let theirs = keyed_sub_account(board, &dir.path().join("anchors"), &device, 2, 50, &stranger, "a stranger");
    let as_stranger = wire_session(board, 50, &stranger);
    let home = wire_home(board, &as_stranger, &stranger, &theirs).unwrap_or_else(|e| panic!("{e}"));
    for n in 0..40 {
        let to = [HOME.to_string(), line.to_string(), format!("{HOME}.0.1.1")][n % 3].clone();
        let ty = if n % 2 == 0 { "1.1.0.1.0.1.0.3.13" } else { "1.1.0.1.0.1.0.3.42" };
        wire_link(board, &as_stranger, &stranger, &theirs, &home, &[home.clone()], &[to], &[ty.to_string()]).unwrap_or_else(|e| panic!("{e}"));
    }
    assert_eq!(read(&signed), before, "as many requests as before");
    assert!(before <= 8, "{before} requests");
    session.close().expect("closed");
}

/// THE KEY OF THE LINES IS A SECRET ITSELF, and what a match is made over is the
/// whole of it wherever it is read: a text that is looked through by itself and
/// one that is published give one value.
#[test]
fn the_key_of_the_lines_is_stopped_and_is_let_out_like_any_other() {
    let (_dir, _sd, board, device, session, signed, bare) = claimed_and_signed_in(1);
    let draft = draft_of(board, &bare, &format!("{}\n", token("G1H2")));
    let Written::Line { key, .. } = let_pass(board, &session, &device, &draft, 0).unwrap_or_else(|e| panic!("{e}")) else { panic!("written") };
    let p = Publisher::new(board, &signed, ACCOUNT, &device, &NO_KEYS);
    let stopped = published(&p, &key, 82).expect_err("the draft of the key is stopped");
    let kinds: BTreeSet<&str> = stopped.matches.iter().map(|one| one.kind.told()).collect();
    assert_eq!(kinds, BTreeSet::from(["the key that your lines of `skep allow` are made under"]));
    let said = stopped.to_string();
    assert!(!said.contains("useless where it was issued") && said.contains("nothing makes it useless"), "{said}");
    let Answer::Document(v) = board.op(Some(&signed), &frames::retrieve_v(&key, 1, 82)).expect("read") else { panic!("closed") };
    let text = v["items"][0]["content"].as_str().expect("a key").to_string();
    assert!(!said.contains(&text[18..]) && !said.contains(&text[18..34]), "and no part of it is told");
    let Answer::Document(v) = board.op(None, &frames::retrieve_v(&key, 1, 82)).expect("read") else { panic!("closed") };
    assert_eq!(v["items"][0].get("content"), None, "a guest reads none of it: {v}");
    let matter = || Matter::of_text("a page", text.as_bytes(), &NO_KEYS);
    assert!(look_past(matter(), || Lines::read_for(board, &signed, ACCOUNT)).is_err());
    assert_eq!(json!(stopped.let_pass.len()), json!(0));
    session.close().expect("closed");
}
