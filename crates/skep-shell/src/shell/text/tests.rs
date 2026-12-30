//! The text edit's unit suite: the edit against a scripted board
//! (`Script`, the edit's [`Calls`]) — its one frame, the board's verdict
//! on it, a lost answer asked again and settled from the change feed — and
//! the edit through the shell's rows scripted (`Rowed`, its [`Rows`]): a
//! death followed to its re-open, the error member, the halts left for the
//! row to say. The scripted boards serve the child suites of `text.edit`,
//! `text.move` and `text.mark` too (`edit/tests.rs`, `moving/tests.rs`,
//! `mark/tests.rs`). The rows themselves, their order and their door, run
//! against the daemon in `shell/tests/text.rs`; the find, the trim and the text
//! itself in the library's own suite.

use std::cell::RefCell;
use std::collections::VecDeque;

use skep_client::dial::{DialError, MAX_ANSWER_BYTES};
use skep_client::halt::Refused;
use skep_client::search::MAX_DELIVERY_ITEMS;
use skep_client::text::draft::ERROR;

use super::*;

/// The draft every scripted edit names.
pub(super) const DOC: &str = "1.0.1.0.64";

/// The text the scripted drafts hold: each word an edit names stands once.
pub(super) const CODE: &str = "fn main() {\n    let total = add(left, right);\n    println!(\"{total}\");\n}\n";

/// Returns the content ordinal at which `word` begins in `text`.
pub(super) fn ordinal_of(text: &str, word: &str) -> u64 {
    text.find(word).unwrap_or_else(|| panic!("`{word}` stands in the text")) as u64 + 1
}

/// Returns the text a delivery's `items` hold.
pub(super) fn text_of(items: Value) -> Text {
    let mut text = Text::default();
    for item in items.as_array().expect("items") {
        text.push(item).expect("an item the text counts");
    }
    text
}

// ── the edit, against a scripted board ──────────────────────────────────

/// A board answered from a script: each call's answer in order, each call
/// kept.
pub(super) struct Script {
    answers: RefCell<VecDeque<Result<Value, Refusal>>>,
    pub(super) sent: RefCell<Vec<Value>>,
    /// The key the session signs under, as a feed row names it; none for a
    /// session holding no key.
    pub(super) key: Option<String>,
}

/// The fingerprint of the key the scripted session signs under.
pub(super) fn own_key() -> String {
    "ab".repeat(32)
}

impl Script {
    /// Returns a board that answers its calls with `answers`, in order,
    /// under a session signing with [`own_key`].
    pub(super) fn of(answers: Vec<Result<Value, Refusal>>) -> Script {
        Script { answers: RefCell::new(answers.into()), sent: RefCell::new(Vec::new()), key: Some(own_key()) }
    }

    /// Keeps `call` and answers it with the script's next answer.
    fn next(&self, call: Value) -> Result<Value, Refusal> {
        let answer = self.answers.borrow_mut().pop_front().unwrap_or_else(|| panic!("the script holds no answer for {call}"));
        self.sent.borrow_mut().push(call);
        answer
    }

    /// Returns the calls made past the first `skip`, the script's every
    /// answer spent.
    pub(super) fn sent_past(&self, skip: usize) -> Vec<Value> {
        assert!(self.answers.borrow().is_empty(), "every scripted answer was asked for: {:?}", self.answers.borrow());
        self.sent.borrow()[skip..].to_vec()
    }
}

impl Calls for Script {
    fn op(&self, frame: Value) -> Result<Value, Refusal> {
        self.next(frame)
    }

    fn held(&self) -> Result<Value, Refusal> {
        self.next(json!({"call": "held"}))
    }

    fn drop_held(&self, held: u64) -> Result<Value, Refusal> {
        self.next(json!({"call": "drop", "held": held}))
    }

    fn changes(&self, doc: &str, since: u64) -> Result<Value, Refusal> {
        self.next(feed_read(doc, since))
    }

    fn key(&self) -> Option<String> {
        self.key.clone()
    }
}

/// The scripted call a read of the change feed under `doc` past `since` is
/// kept as.
pub(super) fn feed_read(doc: &str, since: u64) -> Value {
    json!({"call": "changes", "doc": doc, "since": since})
}

/// A page of the change feed whose first entry is a row of `op` at `at`
/// under the key `key`.
pub(super) fn feed_page(op: &str, key: &str, at: u64) -> Result<Value, Refusal> {
    Ok(json!({"entries": [{"at": at, "position": at, "op": op, "docs": [DOC], "key": key, "class": "drafts"}], "next": at, "head": at}))
}

/// An answer lost once the request left: the write may have landed.
pub(super) fn lost() -> Refusal {
    Refusal::Unreachable(DialError::Timeout("no answer".into()))
}

/// The board's verdict `code` on an `edit`, as the `op` row refuses with it.
pub(super) fn refused_edit(code: &str) -> Refusal {
    let body = json!({"resp": "rejected", "op": "edit", "code": code, "disposition": "permanent"});
    Refusal::Board(Refused { status: 200, code: code.into(), detail: None, op: Some("edit".into()), body })
}

/// Returns a sent `edit` frame less its `id`, the `id` checked: the shell's
/// own, drawn for the call.
pub(super) fn less_id(frame: &Value) -> Value {
    let mut frame = frame.clone();
    let id = frame.as_object_mut().expect("a frame").remove("id").expect("an `id` on the call's one write");
    assert!(id.as_str().is_some_and(|id| DialId::parse(id).is_some()), "the shell's own id: {id}");
    frame
}

/// The one `edit` frame of `changes` typed against the scripted read.
pub(super) fn edit_frame(changes: &[Value]) -> Value {
    frames::edit(DOC, changes, READ_AT, None)
}

/// The position the scripted draft is read at.
pub(super) const READ_AT: u64 = 40;

/// The address the scripted insert mints its first byte at.
pub(super) const MINTED: &str = "1.0.1.0.64.0.1.80";

/// The three reads every scripted edit of [`CODE`] opens with, answered.
///
/// The delivery's `as_of` is past the extent's: a commit elsewhere on the
/// board landed between the two reads.
pub(super) fn reads_of(text: &str) -> Vec<Result<Value, Refusal>> {
    vec![
        Ok(json!({"resp": "doc_metadata", "as_of": READ_AT - 1, "docs": [{"doc": DOC, "published": false}]})),
        Ok(json!({"resp": "span_set", "as_of": READ_AT, "set": [{"start": "1.1", "width": format!("0.{}", text.len())}]})),
        Ok(json!({"resp": "delivery", "as_of": READ_AT + 2, "items": [{"content": text}]})),
    ]
}

/// The frames of [`reads_of`]'s three reads.
pub(super) fn read_frames(text: &str) -> Vec<Value> {
    vec![frames::doc_metadata(&[DOC]), frames::span_set(DOC), text_read(1, text.len() as u64)]
}

/// The frame one part of the draft's text is read by: `width` positions from
/// `from`, no atom's bytes asked.
pub(super) fn text_read(from: u64, width: u64) -> Value {
    frames::with_longest_value(frames::retrieve_v(DOC, from, width), 0)
}

/// The board's refusal of a content read `op` of more than its budget in
/// bytes, `fits` of the positions asked within it.
pub(super) fn past_the_budget(op: &str, fits: u64) -> Refusal {
    let body = json!({"resp": "rejected", "op": op, "code": "too_many_items", "disposition": "permanent", "site": {"budget": MAX_ANSWER_BYTES, "fits": fits}});
    Refusal::Board(Refused { status: 200, code: "too_many_items".into(), detail: None, op: Some(op.into()), body })
}

/// Returns the edit `text.replace` makes of `args` through `calls`: its
/// members read as the row reads them, then the edit made.
fn replace_text(calls: &impl Calls, args: &Value) -> Result<Answer, Refusal> {
    replace(calls, Asked::read(args)?)
}

/// Returns the edit's outcome over a board answering `after` past the three
/// reads of [`CODE`], and the calls made past them.
fn edit(old: &str, new: &str, after: Vec<Result<Value, Refusal>>) -> (Result<Answer, Refusal>, Vec<Value>) {
    let script = Script::of(reads_of(CODE).into_iter().chain(after).collect());
    let args = json!({"doc": DOC, "old": old, "new": new});
    let outcome = replace_text(&script, &args);
    assert_eq!(script.sent.borrow()[..3], read_frames(CODE)[..], "the three reads, in order");
    (outcome, script.sent_past(3))
}

/// A held answer, as the shell's `op` row gives a burst it holds.
pub(super) fn held_answer(held: u64, cause: &str) -> Result<Value, Refusal> {
    Ok(json!({"resp": "held", "held": held, "cause": cause}))
}

/// The board's verdict on a write typed against an older state.
pub(super) fn moved_verdict(op: &str, as_of: u64, current: u64) -> Value {
    json!({"resp": "rejected", "op": op, "code": "arrangement_moved", "disposition": "permanent", "site": {"as_of": as_of, "current": current}})
}

/// The `held` row's answer listing line `held` with `refusal` beside it.
pub(super) fn lines(held: u64, cause: &str, refusal: Value) -> Result<Value, Refusal> {
    Ok(json!([{"held": held + 7, "doc": "1.0.1.0.65", "cause": "moved", "refusal": moved_verdict("insert", 1, 2)}, {"held": held, "doc": DOC, "cause": cause, "sent": false, "refusal": refusal}]))
}

/// The two calls that settle a held line: the list, then the drop.
pub(super) fn settling(held: u64) -> Vec<Value> {
    vec![json!({"call": "held"}), json!({"call": "drop", "held": held})]
}

/// An edit is one frame of one change, typed against the first read.
///
/// An edit that only inserts, one that only removes and one that does both
/// each send ONE `edit` frame of one change — the old bytes' positions and
/// the new bytes in their place — under an `id` of the shell's own, typed
/// against the `as_of` of the read the extent came from, though a later read
/// of the same call answered a later position. No image is read and nothing
/// follows the frame: a replacement is one commit, no state standing
/// between its removal and its insert (the mutant that sends the insert and
/// then the removal sends two frames, and the one that types the write
/// against a read made just before it sends that read's position).
#[test]
fn an_edit_is_one_frame_of_one_change_typed_against_the_first_read() {
    let word = ordinal_of(CODE, "add");
    let (answer, sent) = edit("add(", "addition(", vec![Ok(json!({"resp": "ack_addr", "addr": MINTED, "at": 44, "committed": true}))]);
    assert_eq!(sent.iter().map(less_id).collect::<Vec<_>>(), [edit_frame(&[frames::minted(word + 3, 0, "ition")])]);
    assert_eq!(
        answer.expect("an answer"),
        Answer { value: json!({"outcome": "replaced", "doc": DOC, "ordinal": (word + 3).to_string(), "removed": "0", "inserted": "5", "addr": MINTED, "at": 44}), is_error: false }
    );
    let (answer, sent) = edit("total = add", "add", vec![Ok(json!({"resp": "ack", "at": 45}))]);
    assert_eq!(sent.iter().map(less_id).collect::<Vec<_>>(), [edit_frame(&[frames::minted(ordinal_of(CODE, "total"), 8, "")])]);
    assert_eq!(
        answer.expect("an answer"),
        Answer { value: json!({"outcome": "replaced", "doc": DOC, "ordinal": ordinal_of(CODE, "total").to_string(), "removed": "8", "inserted": "0", "at": 45}), is_error: false }
    );
    let (answer, sent) = edit("add", "subtract", vec![Ok(json!({"resp": "ack_addr", "addr": MINTED, "at": 46, "committed": true}))]);
    assert_eq!(sent.iter().map(less_id).collect::<Vec<_>>(), [edit_frame(&[frames::minted(word, 3, "subtract")])], "one frame: the three old bytes removed and the eight new minted in one change");
    assert_eq!(
        answer.expect("an answer"),
        Answer { value: json!({"outcome": "replaced", "doc": DOC, "ordinal": word.to_string(), "removed": "3", "inserted": "8", "addr": MINTED, "at": 46}), is_error: false }
    );
    assert!(sent.iter().all(|frame| frame["op"] == "edit"), "no image read and no burst: {sent:?}");
}

/// The same text for old and new is found, and nothing is written.
#[test]
fn the_same_text_for_old_and_new_is_found_and_nothing_is_written() {
    let (answer, sent) = edit("add", "add", Vec::new());
    assert!(sent.is_empty());
    assert_eq!(answer.expect("an answer"), Answer { value: json!({"outcome": "unchanged", "doc": DOC, "ordinal": ordinal_of(CODE, "add").to_string(), "as_of": READ_AT}), is_error: false });
    let (answer, _) = edit("subtract", "subtract", Vec::new());
    assert_eq!(answer.expect("an answer").value["cause"], "not_found", "a text the draft does not hold is not found, though it would change nothing");
}

/// A refusal a read decides is answered before any write.
///
/// A text that stands nowhere, twice, or only across an atom, and a changed
/// text past one insert's cap, are each refused as data with the position
/// the draft was read at, and no write is sent.
#[test]
fn a_refusal_a_read_decides_is_answered_before_any_write() {
    let refused = |old: &str, new: &str, detail: Value| {
        let (answer, sent) = edit(old, new, Vec::new());
        assert!(sent.is_empty(), "no write: {sent:?}");
        let mut expected = json!({"outcome": "refused", "doc": DOC});
        expected.as_object_mut().expect("an object").extend(detail.as_object().expect("an object").clone());
        assert_eq!(answer.expect("an answer"), Answer { value: expected, is_error: false });
    };
    refused("subtract", "add", json!({"cause": "not_found", "count": 0, "as_of": READ_AT}));
    refused("total", "sum", json!({"cause": "not_unique", "count": 2, "as_of": READ_AT}));
    refused("fn", &format!("fn{}", "x".repeat(MAX_NEW_BYTES + 1)), json!({"cause": "too_large", "what": "new", "bytes": (MAX_NEW_BYTES + 1).to_string(), "cap": MAX_NEW_BYTES.to_string()}));
    let with_an_atom = vec![
        Ok(json!({"resp": "doc_metadata", "docs": [{"doc": DOC, "published": false}]})),
        Ok(json!({"resp": "span_set", "as_of": READ_AT, "set": [{"start": "1.1", "width": "0.5"}]})),
        Ok(json!({"resp": "delivery", "as_of": READ_AT, "items": [{"content": "ab"}, {"atom": "v"}, {"content": "cd"}]})),
    ];
    let script = Script::of(with_an_atom);
    let answer = replace_text(&script, &json!({"doc": DOC, "old": "bc", "new": "x"})).expect("an answer");
    assert_eq!(answer, Answer { value: json!({"outcome": "refused", "cause": "crosses_atom", "doc": DOC, "ordinal": "3", "kind": "atom", "as_of": READ_AT}), is_error: false });
    assert_eq!(script.sent_past(3), Vec::<Value>::new());
}

/// A published document is refused at the first read.
///
/// The one call made is the read that says it is published: none of its
/// text is read and nothing is written (the mutant that does not ask reads
/// on and writes).
#[test]
fn a_published_document_is_refused_at_the_first_read() {
    let script = Script::of(vec![Ok(json!({"resp": "doc_metadata", "docs": [{"doc": "1.0.1.0.7", "published": true}]}))]);
    let answer = replace_text(&script, &json!({"doc": "1.0.1.0.7.2", "old": "a", "new": "b"})).expect("an answer");
    assert_eq!(answer, Answer { value: json!({"outcome": "refused", "cause": "published", "doc": "1.0.1.0.7.2", "published": "1.0.1.0.7"}), is_error: false });
    assert_eq!(script.sent_past(0), [frames::doc_metadata(&["1.0.1.0.7.2"])]);
}

/// A member of the wrong form is refused before any call.
#[test]
fn a_member_of_the_wrong_form_is_refused_before_any_call() {
    for (args, what) in [
        (json!({"old": "a", "new": "b"}), "doc"),
        (json!({"doc": 7, "old": "a", "new": "b"}), "doc"),
        (json!({"doc": "1..2", "old": "a", "new": "b"}), "doc"),
        (json!({"doc": "01.0.1", "old": "a", "new": "b"}), "doc"),
        (json!({"doc": DOC, "new": "b"}), "old"),
        (json!({"doc": DOC, "old": "", "new": "b"}), "old"),
        (json!({"doc": DOC, "old": ["a"], "new": "b"}), "old"),
        (json!({"doc": DOC, "old": "a"}), "new"),
        (json!({"doc": DOC, "old": "a", "new": null}), "new"),
    ] {
        let script = Script::of(Vec::new());
        let refusal = replace_text(&script, &args).expect_err("a refusal");
        assert_eq!(refusal.to_value(), Refusal::malformed(what).to_value(), "{args}");
        assert!(script.sent_past(0).is_empty());
    }
}

/// A write the board refuses is answered with its verdict, nothing written.
///
/// The board refuses the frame as typed against an older state, or for any
/// other cause: the edit answers the verdict as data, its cause the board's
/// code and the verdict under `refusal`, and sends nothing more — a verdict
/// is the board's judgment of the frame, never an answer lost, so the frame
/// is not asked again and no feed is read.
#[test]
fn a_write_the_board_refuses_is_answered_with_its_verdict() {
    for code in ["arrangement_moved", "not_owner", "withheld"] {
        let refusal = refused_edit(code);
        let Refusal::Board(Refused { body: verdict, .. }) = refusal.clone() else { unreachable!() };
        let (answer, sent) = edit("add", "subtract", vec![Err(refusal)]);
        assert_eq!(sent.len(), 1, "{code}: the one frame, never asked again");
        assert_eq!(answer.expect("an answer"), Answer { value: json!({"outcome": "refused", "cause": code, "doc": DOC, "refusal": verdict}), is_error: false }, "{code}");
    }
}

/// A lost answer is asked again once, the same frame under the same `id`.
///
/// The frame's answer is lost once the request left, so it may have landed:
/// the same frame is sent again, byte for byte, its `id` and the position it
/// is typed against unchanged, and the board's answer to it — its memo's
/// acknowledgment where it applied the first, a first landing where it never
/// met it — is the edit's, addresses and all. An answer that left nothing
/// sent is no lost answer, and is the call's refusal with nothing asked
/// again (the mutants that never ask again, that ask again under a fresh
/// `id`, and that type the re-ask against a later state, which lands a
/// second time what the first landed).
#[test]
fn a_lost_answer_is_asked_again_once_under_the_same_id() {
    let word = ordinal_of(CODE, "add");
    let (answer, sent) = edit("add", "subtract", vec![Err(lost()), Ok(json!({"resp": "ack_addr", "addr": MINTED, "at": 44, "committed": true}))]);
    assert_eq!(sent.len(), 2, "the frame and its one re-ask");
    assert_eq!(sent[0], sent[1], "the same frame: its id and its typed position unchanged");
    assert_eq!(less_id(&sent[0]), edit_frame(&[frames::minted(word, 3, "subtract")]));
    assert_eq!(answer.expect("an answer").value, json!({"outcome": "replaced", "doc": DOC, "ordinal": word.to_string(), "removed": "3", "inserted": "8", "addr": MINTED, "at": 44}));
    let unsent = || Refusal::Unreachable(DialError::Connect("refused".into()));
    let (outcome, sent) = edit("add", "subtract", vec![Err(unsent())]);
    assert_eq!((outcome.expect_err("the refusal").to_value(), sent.len()), (unsent().to_value(), 1), "a request that never left landed nothing");
}

/// A lost answer its re-ask does not settle is settled from the change feed.
///
/// The frame's answer is lost, and the re-ask's too — or the re-ask is
/// refused as typed against an older state, the board's memo gone at a
/// restart and the draft moved by the frame's own commit, or the shell
/// refuses to send it. The draft's first row past the typed position is
/// read: an `edit` under the session's own key is the frame's own commit,
/// and the edit answers landed at that row's position, the address its
/// acknowledgment named unread — never refused for its own effect (the
/// mutant that answers the re-ask's `arrangement_moved` as the edit's
/// refusal says nothing was written of an edit that stands).
#[test]
fn a_lost_answer_the_re_ask_does_not_settle_is_read_off_the_change_feed() {
    let word = ordinal_of(CODE, "add");
    let stopped = || Refusal::shell(Name::STOPPED, json!({"op": "edit"}));
    for again in [refused_edit("arrangement_moved"), lost(), stopped()] {
        let (answer, sent) = edit("add", "subtract", vec![Err(lost()), Err(again.clone()), feed_page("edit", &own_key(), 47)]);
        assert_eq!(sent.len(), 3, "{again}: the frame, its re-ask, the feed's read");
        assert_eq!((sent[0] == sent[1], &sent[2]), (true, &feed_read(DOC, READ_AT)), "{again}: the feed read under the draft past the typed position");
        assert_eq!(
            answer.expect("an answer"),
            Answer { value: json!({"outcome": "replaced", "doc": DOC, "ordinal": word.to_string(), "removed": "3", "inserted": "8", "at": 47}), is_error: false },
            "{again}: landed at its own row's position, no address named"
        );
    }
}

/// A lost answer no row settles is `answer_lost`, naming the typed position.
///
/// The draft's first row past the typed position is another writer's, or the
/// session's own of another kind; the feed names no row, or names one with
/// no position; its read is refused; or the session holds no key, so no row
/// is its own. Each leaves the edit unsettled: the answer is `answer_lost`,
/// an error naming `as_of`, the position the frame was typed against, and
/// what lost the answer — no verdict on the edit — and nothing is sent after
/// the read (the mutants that read any row of the session's key, or any
/// `edit` row, as the frame's own answer an edit that never landed as
/// landed).
#[test]
fn a_lost_answer_no_row_settles_is_answer_lost_naming_the_typed_position() {
    let unsettled = |feed: Option<Result<Value, Refusal>>, key: Option<String>, what: &str| {
        let after = [Err(lost()), Err(refused_edit("arrangement_moved"))].into_iter().chain(feed.clone());
        let mut script = Script::of(reads_of(CODE).into_iter().chain(after).collect());
        script.key = key;
        let answer = replace_text(&script, &json!({"doc": DOC, "old": "add", "new": "subtract"})).expect("an answer");
        let sent = script.sent_past(3);
        assert_eq!(sent.len(), 2 + usize::from(feed.is_some()), "{what}: nothing sent after the read");
        let value = json!({"outcome": "answer_lost", "doc": DOC, "as_of": READ_AT, "cause": "unreachable", "refusal": lost().to_value()});
        assert_eq!(answer, Answer { value, is_error: true }, "{what}");
        crate::shapes::assert_declared("TextAnswerLost", &answer.into_value());
    };
    let other = "cd".repeat(32);
    unsettled(Some(feed_page("edit", &other, 47)), Some(own_key()), "another writer's edit");
    unsettled(Some(feed_page("edit", "bare", 47)), Some(own_key()), "a bare session's edit");
    unsettled(Some(feed_page("insert", &own_key(), 47)), Some(own_key()), "the session's own write of another kind");
    unsettled(Some(Ok(json!({"entries": [], "next": READ_AT, "head": READ_AT}))), Some(own_key()), "no row past the typed position");
    unsettled(Some(Ok(json!({"entries": [{"op": "edit", "key": own_key()}], "next": READ_AT, "head": READ_AT}))), Some(own_key()), "a row naming no position");
    unsettled(Some(Err(lost())), Some(own_key()), "a feed read the board does not answer");
    unsettled(None, None, "a session holding no key, no row its own: the feed is not read");
}

/// A re-ask refused for another cause is the edit's refusal.
///
/// The frame's answer is lost and its re-ask is judged afresh and refused
/// for a cause that is not the draft having moved: the verdict is the
/// frame's, and the edit answers it as data, no feed read.
#[test]
fn a_re_ask_refused_for_another_cause_is_the_edits_refusal() {
    let refusal = refused_edit("not_owner");
    let Refusal::Board(Refused { body: verdict, .. }) = refusal.clone() else { unreachable!() };
    let (answer, sent) = edit("add", "subtract", vec![Err(lost()), Err(refusal)]);
    assert_eq!(sent.len(), 2, "the frame and its re-ask: no feed read");
    assert_eq!(answer.expect("an answer"), Answer { value: json!({"outcome": "refused", "cause": "not_owner", "doc": DOC, "refusal": verdict}), is_error: false });
}

/// A refusal of a read is the call's refusal, and the shell's of the write.
#[test]
fn a_refusal_of_a_read_or_the_shells_of_the_write_is_the_calls_refusal() {
    let withheld = || Refusal::Board(Refused { status: 200, code: "withheld".into(), detail: None, op: Some("doc_metadata".into()), body: json!({"resp": "rejected", "code": "withheld"}) });
    let script = Script::of(vec![Err(withheld())]);
    let refusal = replace_text(&script, &json!({"doc": DOC, "old": "a", "new": "b"})).expect_err("the read's refusal");
    assert_eq!(refusal.to_value(), withheld().to_value());
    for at in 1..3 {
        let mut answers = reads_of(CODE);
        answers.truncate(at);
        answers.push(Err(Refusal::shell(Name::SESSION_ENDED, json!({"session": "s-1"}))));
        let script = Script::of(answers);
        let refusal = replace_text(&script, &json!({"doc": DOC, "old": "add", "new": "sub"})).expect_err("the read's refusal");
        assert_eq!(refusal.name(), "session_ended", "read {at}");
    }
    for name in [Name::ANOTHER_WINDOW, Name::STOPPED, Name::HELD_LINES] {
        let (outcome, sent) = edit("add", "subtract", vec![Err(Refusal::shell(name, json!({"op": "edit"})))]);
        assert_eq!((outcome.expect_err("the write's refusal").name(), sent.len()), (name.as_str(), 1), "the shell's refusal of the write: nothing written, nothing asked again");
    }
}

/// An answer the adapter does not read is never taken for a draft's.
///
/// A metadata answer that says neither published nor draft, an extent with
/// no position or no span set, and a delivery with no items are each
/// refused `unread`, `isError`, naming the read — never read as a draft, an
/// empty one, or a text that holds no match (SP-14) — and a delivery item
/// whose positions cannot be counted is refused naming its kind.
#[test]
fn an_answer_the_adapter_does_not_read_is_never_taken_for_a_drafts() {
    let run = |answers: Vec<Result<Value, Refusal>>| {
        let script = Script::of(answers);
        let answer = replace_text(&script, &json!({"doc": DOC, "old": "add", "new": "sub"})).expect("an answer");
        assert!(script.sent_past(0).iter().all(|call| !["insert", "delete", "edit"].contains(&call["op"].as_str().unwrap_or_default())), "no write");
        answer
    };
    let unread = |op: &str| Answer { value: json!({"outcome": "refused", "cause": "unread", "doc": DOC, "op": op}), is_error: true };
    assert_eq!(run(vec![Ok(json!({"resp": "doc_metadata", "docs": [{"doc": DOC}]}))]), unread("doc_metadata"));
    assert_eq!(run(vec![Ok(json!({"resp": "doc_metadata", "docs": [{"published": "no"}]}))]), unread("doc_metadata"));
    let draft = || Ok(json!({"resp": "doc_metadata", "docs": [{"doc": DOC, "published": false}]}));
    assert_eq!(run(vec![draft(), Ok(json!({"resp": "span_set", "set": []}))]), unread("retrieve_doc_v_span_set"));
    assert_eq!(run(vec![draft(), Ok(json!({"resp": "span_set", "as_of": 4}))]), unread("retrieve_doc_v_span_set"));
    let extent = |n: u64| Ok(json!({"resp": "span_set", "as_of": READ_AT, "set": [{"start": "1.1", "width": format!("0.{n}")}]}));
    assert_eq!(run(vec![draft(), extent(3), Ok(json!({"resp": "delivery", "as_of": READ_AT}))]), unread("retrieve_v"));
    let uncounted = run(vec![draft(), extent(3), Ok(json!({"resp": "delivery", "items": [{"content": "ab"}, {"future": {"origin": "1.0.9"}}]}))]);
    assert_eq!(uncounted, Answer { value: json!({"outcome": "refused", "cause": "unknown_item", "doc": DOC, "kind": "future"}), is_error: false });
    let empty = run(vec![draft(), Ok(json!({"resp": "span_set", "as_of": READ_AT, "set": []}))]);
    assert_eq!(empty.value, json!({"outcome": "refused", "cause": "not_found", "doc": DOC, "count": 0, "as_of": READ_AT}), "an empty draft is read, and holds no match");
}

/// A draft past one delivery is read in parts, typed against the first read.
///
/// Each part asks the delivery budget's positions, the last what is left;
/// the edge runs a part boundary cut arrive as hex and are one stretch; and
/// a word past the boundary is written at its own ordinal, typed against
/// the extent's read. Parts that hold other than the extent's positions are
/// a draft that changed between the reads, refused with nothing written;
/// and a draft past the cap is refused before any part is read.
#[test]
fn a_draft_past_one_delivery_is_read_in_parts_typed_against_the_first_read() {
    let budget = MAX_DELIVERY_ITEMS as usize;
    let text = format!("{}é\nlet word = 1;\n", "a".repeat(budget - 1));
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let extent = |n: u64| Ok(json!({"resp": "span_set", "as_of": READ_AT, "set": [{"start": "1.1", "width": format!("0.{n}")}]}));
    let draft = || Ok(json!({"resp": "doc_metadata", "docs": [{"doc": DOC, "published": false}]}));
    let parts = || {
        vec![
            Ok(json!({"resp": "delivery", "as_of": READ_AT + 1, "items": [{"hex": hex(&text.as_bytes()[..budget])}]})),
            Ok(json!({"resp": "delivery", "as_of": READ_AT + 2, "items": [{"hex": hex(&text.as_bytes()[budget..])}]})),
        ]
    };
    let script = Script::of([vec![draft(), extent(text.len() as u64)], parts(), vec![Ok(json!({"resp": "ack_addr", "addr": MINTED, "at": 60, "committed": true}))]].concat());
    let answer = replace_text(&script, &json!({"doc": DOC, "old": "let word", "new": "let name"})).expect("an answer");
    let word = ordinal_of(&text, "word");
    assert_eq!(answer.value, json!({"outcome": "replaced", "doc": DOC, "ordinal": word.to_string(), "removed": "4", "inserted": "4", "addr": MINTED, "at": 60}));
    let rest = text.len() as u64 - MAX_DELIVERY_ITEMS;
    let sent = script.sent_past(2);
    assert_eq!(sent[..2], [text_read(1, MAX_DELIVERY_ITEMS), text_read(MAX_DELIVERY_ITEMS + 1, rest)]);
    assert_eq!(sent[2..].iter().map(less_id).collect::<Vec<_>>(), [edit_frame(&[frames::minted(word, 4, "name")])]);
    let script = Script::of([vec![draft(), extent(text.len() as u64 + 1)], parts()].concat());
    let answer = replace_text(&script, &json!({"doc": DOC, "old": "let word", "new": "let name"})).expect("an answer");
    assert_eq!(
        answer,
        Answer { value: json!({"outcome": "refused", "cause": "arrangement_moved", "doc": DOC, "as_of": READ_AT}), is_error: false },
        "the parts hold one position fewer than the extent named"
    );
    let script = Script::of(vec![draft(), extent(MAX_DRAFT_POSITIONS + 1)]);
    let answer = replace_text(&script, &json!({"doc": DOC, "old": "a", "new": "b"})).expect("an answer");
    assert_eq!(
        answer,
        Answer {
            value: json!({"outcome": "refused", "cause": "too_large", "doc": DOC, "what": "draft", "positions": (MAX_DRAFT_POSITIONS + 1).to_string(), "cap": MAX_DRAFT_POSITIONS.to_string()}),
            is_error: false
        }
    );
    assert_eq!(script.sent_past(0).len(), 2, "no part of the text is read");
    assert_eq!(MAX_DRAFT_POSITIONS, 64 * MAX_DELIVERY_ITEMS, "the cap is sixty-four reads of the delivery budget");
}

/// A part of a draft too large for one answer is asked again as fewer.
///
/// The first part refused with what fits is asked as that many positions and
/// then the rest; the rest, answered past what the client reads, is asked as
/// its halves. Each asks no atom's bytes, every position is read once and in
/// order — a word across two of the parts stands at its own ordinal — and
/// the edit is typed against the extent's position. A refusal of a part for
/// anything else is the call's, whole, and so is one position refused for
/// its size: nothing asked past either, and nothing written.
#[test]
fn a_part_refused_for_its_size_is_asked_again_by_what_fits_and_one_too_long_in_halves() {
    let text = "alpha beta gamma delta epsilon";
    let extent = || Ok(json!({"resp": "span_set", "as_of": READ_AT, "set": [{"start": "1.1", "width": format!("0.{}", text.len())}]}));
    let draft = || Ok(json!({"resp": "doc_metadata", "docs": [{"doc": DOC, "published": false}]}));
    let part = |from: usize, width: usize| Ok(json!({"resp": "delivery", "as_of": READ_AT + 1, "items": [{"content": text[from - 1..from - 1 + width]}]}));
    let too_long = || Err(Refusal::Unreachable(DialError::TooLarge { cap: MAX_ANSWER_BYTES }));
    let args = json!({"doc": DOC, "old": "gamma", "new": "omega"});
    let script = Script::of(vec![
        draft(),
        extent(),
        Err(past_the_budget("retrieve_v", 8)),
        part(1, 8),
        too_long(),
        part(9, 11),
        part(20, 11),
        Ok(json!({"resp": "ack_addr", "addr": MINTED, "at": 60, "committed": true})),
    ]);
    let answer = replace_text(&script, &args).unwrap_or_else(|refusal| panic!("an answer: {refusal}"));
    assert_eq!((answer.value["outcome"].as_str(), answer.value["ordinal"].as_str()), (Some("replaced"), Some("12")), "{}", answer.value);
    let sent = script.sent_past(2);
    assert_eq!(sent[..5], [text_read(1, 30), text_read(1, 8), text_read(9, 22), text_read(9, 11), text_read(20, 11)], "by what fits, then in halves, no atom's bytes asked");
    assert!(sent[..5].iter().all(|frame| frame["longest_value"] == 0), "{sent:?}");
    assert_eq!(sent[5..].iter().map(|frame| frame["as_of"].clone()).collect::<Vec<_>>(), [json!(READ_AT)], "typed against the extent's position");
    // Another refusal of a part is the call's, as the row gave it.
    let withheld = || {
        let body = json!({"resp": "rejected", "op": "retrieve_v", "code": "withheld", "disposition": "reorder", "site": {"addr": DOC}});
        Refusal::Board(Refused { status: 200, code: "withheld".into(), detail: None, op: Some("retrieve_v".into()), body })
    };
    let script = Script::of(vec![draft(), extent(), Err(past_the_budget("retrieve_v", 8)), part(1, 8), Err(withheld())]);
    assert_eq!(replace_text(&script, &args).expect_err("the part's refusal").to_value(), withheld().to_value());
    assert_eq!(script.sent_past(0).len(), 5, "nothing asked past it");
    // One position refused for its size ends the read as the board's refusal.
    let one = || Ok(json!({"resp": "span_set", "as_of": READ_AT, "set": [{"start": "1.1", "width": "0.1"}]}));
    let script = Script::of(vec![draft(), one(), Err(past_the_budget("retrieve_v", 0))]);
    assert_eq!(replace_text(&script, &args).expect_err("the position's refusal").to_value(), past_the_budget("retrieve_v", 0).to_value());
    let script = Script::of(vec![draft(), one(), too_long()]);
    assert_eq!(replace_text(&script, &args).expect_err("the position's refusal").name(), "unreachable");
}

/// An atom given by its length is an atom to the edit.
///
/// The draft's read asks no atom's bytes, so each comes by its length: it
/// takes the one position it held, and a text that reads across it is refused
/// `crosses_atom` with the kind an atom has always been told by.
#[test]
fn an_atom_given_by_its_length_is_told_as_an_atom_one_position_wide() {
    let items = json!([{"content": "alpha "}, {"long_value": {"bytes": 3_000_000, "width": "1"}}, {"content": " beta"}]);
    let reads = || {
        vec![
            Ok(json!({"resp": "doc_metadata", "docs": [{"doc": DOC, "published": false}]})),
            Ok(json!({"resp": "span_set", "as_of": READ_AT, "set": [{"start": "1.1", "width": "0.12"}]})),
            Ok(json!({"resp": "delivery", "as_of": READ_AT, "items": items})),
        ]
    };
    let across = replace_text(&Script::of(reads()), &json!({"doc": DOC, "old": "alpha  beta", "new": "x"})).expect("an answer");
    assert_eq!((across.value["cause"].as_str(), across.value["kind"].as_str(), across.value["ordinal"].as_str()), (Some("crosses_atom"), Some("atom"), Some("7")), "{}", across.value);
    let script = Script::of([reads(), vec![Ok(json!({"resp": "ack_addr", "addr": MINTED, "at": 60, "committed": true}))]].concat());
    let landed = replace_text(&script, &json!({"doc": DOC, "old": "beta", "new": "zeta"})).expect("an answer");
    assert_eq!((landed.value["outcome"].as_str(), landed.value["ordinal"].as_str()), (Some("replaced"), Some("9")), "one position, whatever its length: {}", landed.value);
}

// ── the edit through the shell's rows ──────────────────────────────────

/// A board answering an edit's rows from a script: each call kept with the
/// row and the session it named, the sessions that stand given.
pub(super) struct Rowed {
    answers: RefCell<VecDeque<Result<Value, Refusal>>>,
    named: RefCell<Vec<(Row, String)>>,
    standing: Vec<&'static str>,
}

impl Rowed {
    /// Returns a board answering with `answers`, in order, at which the
    /// sessions `standing` stand.
    pub(super) fn of(answers: Vec<Result<Value, Refusal>>, standing: Vec<&'static str>) -> Rowed {
        Rowed { answers: RefCell::new(answers.into()), named: RefCell::new(Vec::new()), standing }
    }

    /// Returns the sessions the calls named, in order, the script spent.
    pub(super) fn sessions(&self) -> Vec<String> {
        assert!(self.answers.borrow().is_empty(), "every scripted answer was asked for: {:?}", self.answers.borrow());
        self.named.borrow().iter().map(|(_, session)| session.clone()).collect()
    }
}

impl Rows for Rowed {
    fn answer(&self, row: Row, args: &Value) -> Result<Value, Refusal> {
        self.named.borrow_mut().push((row, args["session"].as_str().unwrap_or_default().to_string()));
        self.answers.borrow_mut().pop_front().unwrap_or_else(|| panic!("the script holds no answer for {row:?} {args}"))
    }

    fn stands(&self, session: &str) -> bool {
        self.standing.contains(&session)
    }

    fn key(&self, _: &str) -> Option<String> {
        Some(own_key())
    }
}

/// The death of `s-1`, the restart arm having re-opened `reopened` where it
/// names one.
pub(super) fn died(reopened: Option<&str>) -> Result<Value, Refusal> {
    let reason = match reopened {
        Some(session) => json!({"arm": "restart", "reopened": true, "session": session}),
        None => json!({"arm": "restart", "reopened": false}),
    };
    Err(Refusal::shell(Name::SESSION_DIED, json!({"session": "s-1", "reason": reason})))
}

/// Returns the edit of `add` into `addition` through `rows`, under `s-1`.
fn through(rows: &Rowed) -> Result<Answer, Refusal> {
    replace(&Under::new(rows, "s-1"), Asked { doc: DOC, old: "add", new: "addition" })
}

/// A call that meets a death the restart arm re-opened is made again under
/// the re-open, and the edit stands under it from then on.
///
/// The draft's first read meets the death: it is made once more under `s-2`,
/// which stands, and every later call names `s-2`, the edit landing as one
/// no death met; a death naming a re-open that does not stand, or none, is
/// the call's refusal, nothing written; and a second death of the same call
/// is answered as it stands, never followed again (the mutants that answer
/// every death, follow a re-open no session stands under, go back to the
/// dead session, or follow without end).
#[test]
fn a_call_that_meets_a_death_the_restart_arm_re_opened_is_made_again_under_the_re_open() {
    let ack = || Ok(json!({"resp": "ack_addr", "addr": MINTED, "at": 44, "committed": true}));
    let rows = Rowed::of([vec![died(Some("s-2"))], reads_of(CODE), vec![ack()]].concat(), vec!["s-2"]);
    let answer = through(&rows).expect("an answer");
    assert_eq!(answer.value["outcome"], "replaced", "{}", answer.value);
    assert_eq!(rows.sessions(), ["s-1", "s-2", "s-2", "s-2", "s-2"], "the read made again under the re-open, every call after it under it too");
    for (reopened, standing) in [(Some("s-2"), vec![]), (None, vec!["s-2"])] {
        let rows = Rowed::of(vec![died(reopened)], standing);
        assert_eq!(through(&rows), Err(died(reopened).unwrap_err()), "{reopened:?}: the death is the call's refusal");
        assert_eq!(rows.sessions(), ["s-1"]);
    }
    let second = || Err(Refusal::shell(Name::SESSION_DIED, json!({"session": "s-2", "reason": {"arm": "restart", "reopened": true, "session": "s-3"}})));
    let rows = Rowed::of(vec![died(Some("s-2")), second()], vec!["s-2", "s-3"]);
    assert_eq!(through(&rows), Err(second().unwrap_err()), "a second death is answered as it stands");
    assert_eq!(rows.sessions(), ["s-1", "s-2"]);
}

/// A lost answer's re-ask that meets the session's death is made under the
/// re-open, and the feed is read under it.
///
/// The board restarted between the frame and its re-ask: the re-ask meets
/// the death, is made once more under the session the restart arm re-opened,
/// and is refused there as typed against an older state, the board's memo
/// gone with its session; the feed's read then names the re-open, and the
/// frame's own row — the key the same under both sessions — is the edit's
/// landing.
#[test]
fn a_re_ask_that_meets_the_sessions_death_is_made_and_settled_under_the_re_open() {
    let after = vec![Err(lost()), died(Some("s-2")), Err(refused_edit("arrangement_moved")), feed_page("edit", &own_key(), 47)];
    let rows = Rowed::of([reads_of(CODE), after].concat(), vec!["s-2"]);
    let answer = through(&rows).expect("an answer");
    assert_eq!((&answer.value["outcome"], &answer.value["at"], answer.value.get("addr")), (&json!("replaced"), &json!(47), None), "{}", answer.value);
    assert_eq!(rows.named.borrow().iter().skip(3).map(|(row, _)| *row).collect::<Vec<_>>(), [Row::Op, Row::Op, Row::Op, Row::Changes]);
    assert_eq!(rows.sessions()[3..], ["s-1", "s-1", "s-2", "s-2"], "the re-ask made again under the re-open, the feed read under it");
}

/// An error answer carries the error member, and a data answer none.
///
/// The row's answer is the edit's object, `error: true` set in it exactly
/// where the edit's answer is an error — a read it does not read, an answer
/// lost that no read settled — and nothing beside it in every other (the
/// mutants that set the member on every answer, on none, or as another
/// value).
#[test]
fn an_error_answer_carries_the_error_member_and_a_data_answer_none() {
    let data = json!({"outcome": "refused", "cause": "not_found", "doc": DOC, "count": 0, "as_of": READ_AT});
    assert_eq!(Answer::data(data.clone()).into_value(), data, "data stands as the edit built it");
    let (answer, _) = edit("add", "addition", vec![Err(lost()), Err(lost()), Ok(json!({"entries": []}))]);
    assert_eq!(answer.expect("an answer").into_value(), json!({"outcome": "answer_lost", "doc": DOC, "as_of": READ_AT, "cause": "unreachable", "refusal": lost().to_value(), "error": true}));
    let (answer, _) = edit("add", "addition", vec![Err(refused_edit("arrangement_moved"))]);
    assert_eq!(answer.expect("an answer").into_value().get(ERROR), None, "the board's verdict is data");
    let (answer, _) = edit("add", "addition", vec![Ok(json!({"resp": "ack_addr", "addr": MINTED, "at": 44, "committed": true}))]);
    assert_eq!(answer.expect("an answer").into_value().get(ERROR), None, "a landing is data");
}

/// A halt naming a file the edit met and is not answered with is the row's
/// to say.
///
/// The read of the feed that settles a lost answer meets a halt about a
/// file: the edit answers `answer_lost`, and the halt is left for the row to
/// say on `Talk`, once, however often the edit met it; a halt the edit is
/// answered with is `Shell::call`'s to say, and the row leaves it; and a
/// halt naming no file is no one's to say (the mutants that keep no halt,
/// keep the one the call answers too, or keep one twice).
#[test]
fn a_halt_naming_a_file_the_edit_met_and_is_not_answered_with_is_the_rows_to_say() {
    let face = |path: Option<&str>| skep_client::halt::Face { state: "the key file does not read".into(), cause: "c".into(), act: "a".into(), path: path.map(Into::into) };
    let about_a_file = || Err(Refusal::named(Name::STORE_UNREADABLE, face(Some("/store/keys/k"))));
    let unsettled = vec![Err(lost()), Err(lost()), about_a_file()];
    let rows = Rowed::of([reads_of(CODE), unsettled].concat(), vec![]);
    let under = Under::new(&rows, "s-1");
    let answered = replace(&under, Asked { doc: DOC, old: "add", new: "subtract" });
    assert_eq!(answered.as_ref().map(|answer| answer.value["outcome"].clone()), Ok(json!("answer_lost")));
    assert_eq!(under.unsaid(&answered), [about_a_file().unwrap_err()], "the halt the feed's read met");
    let rows = Rowed::of(vec![about_a_file()], vec![]);
    let under = Under::new(&rows, "s-1");
    let answered = replace(&under, Asked { doc: DOC, old: "add", new: "subtract" });
    assert_eq!(answered, Err(about_a_file().unwrap_err()));
    assert!(under.unsaid(&answered).is_empty(), "the call's own refusal is the call's to say");
    let twice = Rowed::of(vec![about_a_file(), about_a_file()], vec![]);
    let under = Under::new(&twice, "s-1");
    assert!(under.op(json!({})).is_err() && under.op(json!({})).is_err());
    assert_eq!(under.unsaid(&Ok(Answer::data(json!({})))).len(), 1, "one halt met twice is said once");
    let pathless = Rowed::of(vec![Err(Refusal::named(Name::STORE_UNREADABLE, face(None)))], vec![]);
    let under = Under::new(&pathless, "s-1");
    assert!(under.op(json!({})).is_err());
    assert!(under.unsaid(&Ok(Answer::data(json!({})))).is_empty(), "a face naming no file has no path to say");
}
