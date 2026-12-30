//! The shell alone, with no daemon behind it.
//!
//! The suite checks an `/op-at` refusal rebuilt into the board's verdict
//! under the wire's status; the dispatch naming every call by its own
//! spelling — `fetch` answered `streamed_call` through it — and logging each
//! as one entry of its outcome and sizes, and `fetch` logging its own call,
//! a stream's as its body is dropped; a present argument of another form
//! refused before any dial, `fetch`'s address among them, and every optional
//! argument a call row declares read in its declared form; a close's list
//! of another form refused before anything is sent; the guest form
//! refusing every write kind of the wire undialed and reading the board its
//! reference or its origin names, the reference first and the target before
//! the frame; a bare session refusing every write kind undialed, its
//! `/op-at` form and its `resolve(send)` too, while its read is dialed and a
//! signed session's write goes out; a burst whose `id` takes the prefix of
//! the ids the hold resends a line under refused undialed (skep #971); the
//! shell's one write door asking its
//! four questions in one order — the bare session, another window, the
//! standing hold, the draft's held lines — over two shells on one store; a
//! search's `opts` read as one value, and
//! its query held to the shell's bound at every target; a listing where no
//! index stands its whole shape with no document; a `select` of two keys or
//! none refused by its name, a label the box refuses `empty_label` naming
//! its cause, a face about a file crossing as its three words, its path
//! said on `Talk`, and the signed mode's check naming a keyless store; a
//! probe of an own node that does not answer `unreachable`; the shell's
//! options printing no seed and the open's preconditions stopped loudly;
//! the notebook's three acts refused where the shell runs no node, a start
//! the node's control refuses leaving the notebook unstarted, its path said
//! on `Talk` alone, and a second window starting none, nor restarting one;
//! every day dated as the calendar counts it; and the stop abandoning a
//! walk that waits on the page, a walk begun after it asking the page
//! nothing, and a search or a listing after it answered `feed_stopped`.

use std::io::{Read, Write};

use skep_client::store::{FileStore, KeyId, KeyStore};

use super::*;
use crate::held::{anchors_spelled, MAX_ANCHOR_BYTES};
use crate::sessions::{Facts, Open};
use crate::shapes::{Field, CALL_ROWS};

/// Checks that an `/op-at` refusal is the board's verdict under its status.
///
/// The `/op-at` refusals `skep-client` answers as values are the board's
/// verdicts again, each under the status and error document the wire gives
/// it, a member the variant knows riding the body and one it does not left
/// out.
#[test]
fn an_op_at_refusal_is_the_boards_verdict_under_the_wires_status() {
    let verdict = |a: AtAnswer| {
        let v = at_refusal(a).to_value();
        (v["kind"].as_str().map(str::to_string), v["status"].as_u64(), v["body"].clone())
    };
    let refused = |status: u64, body: Value| (Some("refused".to_string()), Some(status), body);
    assert_eq!(verdict(AtAnswer::HistoryReclaimed { floor: Some(5) }), refused(410, json!({"error": "history_reclaimed", "floor": 5})));
    assert_eq!(verdict(AtAnswer::HistoryReclaimed { floor: None }), refused(410, json!({"error": "history_reclaimed"})));
    assert_eq!(verdict(AtAnswer::BeyondHead { head: Some(12) }), refused(400, json!({"error": "beyond_head", "head": 12})));
    assert_eq!(verdict(AtAnswer::NotAPosition { nearest: Some(7) }), refused(400, json!({"error": "not_a_position", "nearest": 7})));
    assert_eq!(verdict(AtAnswer::Busy), refused(503, json!({"error": "history_busy"})));
    assert_eq!(at_refusal(AtAnswer::Busy).name(), "history_busy");
}

/// Checks that every call is named by its own spelling.
///
/// Every call parses back from its own spelling, so no two calls share one;
/// `CALLS` is those spellings in §4b.1's order — `node.start`, `node.stop` and
/// `node.restart` after `probe`, whose answer each gives, the publication
/// family after `op`, its two reads closing it, the merge family after it, `history.past` and
/// `history.restore` closing the merge row ahead of the media rows, the read
/// before the write, `held.show` after `held`, `text.replace`, `text.edit`,
/// `text.move`, `text.mark` and `text.diff` after the rows they are made of
/// and `changes` last — the
/// document index's listing
/// `places` beside `search`; a name of no call names none, and `call` answers
/// it `unknown_call`; and `fetch`, which streams on its transport's own route,
/// is answered `streamed_call` through the door, whatever its arguments.
#[test]
fn every_call_is_named_by_its_own_spelling() {
    for call in Call::ALL {
        assert_eq!(Call::named(call.as_str()), Some(call));
    }
    assert_eq!(CALLS.map(Call::named), Call::ALL.map(Some));
    assert_eq!((CALLS.len(), CALLS[0], CALLS[44]), (45, "boards", "changes"));
    assert_eq!(&CALLS[14..19], ["probe", "node.start", "node.stop", "node.restart", "op"], "the notebook's three acts stand after `probe`, whose answer each gives");
    assert_eq!((CALLS[34], CALLS[35]), ("search", "places"));
    assert_eq!(&CALLS[36..39], ["held", "held.show", "resolve"], "`held.show` stands after `held`, whose row owes it");
    assert_eq!(
        &CALLS[39..44],
        ["text.replace", "text.edit", "text.move", "text.mark", "text.diff"],
        "the text family stands after the rows it is made of, its one edit before its several, its move after them, then the mark and the diff since one, the change feed's page last"
    );
    assert_eq!(
        &CALLS[19..25],
        ["publication.open", "publication.count", "publication.confirm", "publication.cancel", "publication.standing", "publication.price"],
        "the publication family stands after `op`, whose publish arm it carries, its two reads closing it: a draft's standing, and a price with no panel stood"
    );
    assert_eq!(&CALLS[25..29], ["merge.compose", "merge.land", "merge.undo", "merge.withdraw"], "the merge family stands after the publication family, whose shot its landing rides");
    assert_eq!(
        &CALLS[29..34],
        ["history.past", "history.restore", "upload", "fetch", "restore"],
        "the past state's read and its restore close the merge row, the read first, apart from the media rows' `restore`"
    );
    assert_eq!(Call::named("verify"), None);
    let (dir, (talk, _)) = (TempDir::new().unwrap(), talk());
    let shell = Shell::open(ShellOptions::new(Vec::new(), dir.path().join("store"), SessionMode::Bare { principal: 1 }, talk));
    assert_eq!(shell.call("verify", &json!({})).unwrap_err().name(), "unknown_call");
    assert_eq!(shell.call("fetch", &json!({"session": "s-x", "i": "1.0.1.0.1.0.1.1"})).unwrap_err().name(), "streamed_call");
}

/// Checks that a shell's options print no seed.
///
/// They print what they name and nothing secret: the boards, the store, the
/// mode, the arm — a script's typed seed as `…` — and the own node, the
/// `Talk` sink left out.
#[test]
fn a_shells_options_print_no_seed() {
    let (talk, _) = talk();
    let mut opts = ShellOptions::new(vec![Origin::parse("http://127.0.0.1:8642").unwrap()], PathBuf::from("/tmp/store"), SessionMode::Signed { principal: 3 }, talk);
    opts.arm = ArmConfig::Script(vec![script::Answer::ImportTyped { seed_hex: "5e".repeat(32), fingerprint_prefix: "abcd".into() }]);
    let shown = format!("{opts:?}");
    assert!(shown.starts_with("ShellOptions { boards: [") && shown.contains("Signed { principal: 3 }") && shown.contains("ImportTyped") && shown.ends_with(", .. }"), "{shown}");
    assert!(!shown.contains("5e5e"), "{shown}");
}

/// Checks that an own node outside the boards is the caller's bug.
///
/// The open's preconditions are its caller's, stopped loudly before
/// anything starts.
#[test]
#[should_panic(expected = "own_node")]
fn an_own_node_outside_the_boards_is_the_callers_bug() {
    let (talk, _) = talk();
    let mut opts = ShellOptions::new(Vec::new(), PathBuf::from("/nonexistent/store"), SessionMode::Bare { principal: 1 }, talk);
    opts.own_node = Some(Origin::parse("http://127.0.0.1:9").unwrap());
    let _ = Shell::open(opts);
}

/// Checks that a node control without an own node is the caller's bug.
///
/// A start and a stop handed to a shell that names no own node would start
/// a node no board of the shell's is; the open refuses it loudly before
/// anything starts.
#[test]
#[should_panic(expected = "node_control")]
fn a_node_control_without_an_own_node_is_the_callers_bug() {
    let (talk, _) = talk();
    let mut opts = ShellOptions::new(vec![Origin::parse("http://127.0.0.1:9").unwrap()], PathBuf::from("/nonexistent/store"), SessionMode::Bare { principal: 1 }, talk);
    opts.node_control = Some(Control::over(Path::new("/nonexistent/notebook")) as Arc<dyn NodeControl>);
    let _ = Shell::open(opts);
}

/// Checks that a board listed twice is the caller's bug.
///
/// A board listed twice — two feeds and two held stores over one chain —
/// breaks one of the open's preconditions.
#[test]
#[should_panic(expected = "distinct")]
fn a_board_listed_twice_is_the_callers_bug() {
    let (talk, _) = talk();
    let origin = Origin::parse("http://127.0.0.1:9").unwrap();
    let _ = Shell::open(ShellOptions::new(vec![origin.clone(), origin], PathBuf::from("/nonexistent/store"), SessionMode::Bare { principal: 1 }, talk));
}

/// Checks that the notebook's three acts are refused at a shell that runs none.
///
/// A shell opened with no node control — the verb starting and stopping
/// its node itself, or running none — refuses `node.start`, `node.stop` and
/// `node.restart` `no_own_node`, each naming its call, and its `boards()`
/// stands as it stood, the own node's board listed (the mutant that answers
/// the probe tells the page a notebook began, or stopped, that nothing
/// started or stopped).
#[test]
fn the_notebooks_three_acts_are_refused_at_a_shell_that_runs_none() {
    let (dir, origin) = (TempDir::new().unwrap(), nowhere());
    let (talk, _) = talk();
    let mut opts = ShellOptions::new(vec![Origin::parse(&origin).unwrap()], dir.path().join("own-store"), SessionMode::Bare { principal: 1 }, talk);
    opts.own_node = Some(Origin::parse(&origin).unwrap());
    let own = Shell::open(opts);
    let (other, _) = open_shell(&origin, &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    for shell in [&own, &other] {
        let listed = shell.call("boards", &json!({})).unwrap();
        assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed}");
        for call in ["node.start", "node.stop", "node.restart"] {
            let refused = shell.call(call, &json!({})).unwrap_err().to_value();
            crate::shapes::assert_declared("NoOwnNodeRefusal", &refused);
            assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("no_own_node"), Some(call)), "{refused}");
        }
        assert_eq!(shell.call("boards", &json!({})).unwrap(), listed, "the list stands as it stood");
    }
}

/// Checks that a start the control refuses leaves the notebook unstarted.
///
/// The control's halt, a face about the node's data directory, is the
/// call's refusal as its three words, the directory's path in no member
/// and said on `Talk` beside the call (§4b.3; SP-15); the node stands
/// `stopped`, no `daemon` event is said, and its board stays out of
/// `boards()` (the mutant that says `Running` before the control's start
/// answers lists a board whose node never ran).
#[test]
fn a_start_the_control_refuses_leaves_the_notebook_unstarted() {
    let dir = TempDir::new().unwrap();
    let control = Control::refusing(Halt::face_at("/a/notebook", "the daemon could not open its data directory", "another daemon holds its lock", "stop the daemon that holds it"));
    let (shell, lines) = notebook_shell(&control, &dir.path().join("store"));
    let rx = shell.subscribe();
    let refused = shell.call("node.start", &json!({})).unwrap_err().to_value();
    assert_eq!(
        refused,
        json!({"kind": "halt", "name": "halt", "state": "the daemon could not open its data directory", "cause": "another daemon holds its lock", "act": "stop the daemon that holds it"}),
        "the face's three words, the path in none of them"
    );
    assert!(lines.lock().unwrap().iter().any(|l| l.starts_with("node.start: ") && l.contains("/a/notebook")), "the path said in the shell's own window: {:?}", lines.lock().unwrap());
    assert_eq!(shell.call("probe", &json!({})).unwrap()["daemon"], "stopped");
    assert_eq!(shell.call("boards", &json!({})).unwrap(), json!([]), "the board stays out of the list");
    assert!(rx.try_iter().all(|e| e.name != EventName::Daemon), "nothing is said of a node that did not start");
    assert_eq!(control.counts(), (1, 0));
}

/// Checks that a second window starts no notebook.
///
/// Two shells over one data directory: the first's start touches the
/// notebook's held store at its door, taking its lock, and the second's
/// start and restart are refused `another_window`, each naming its call,
/// its control never asked — the door a ceremony asks, since the start is
/// the claim ceremony's first act, and the restart asks it before it stops
/// anything (§3c.3; skep #829); the second window's stop answers `stopped`,
/// its node one it never started. The first window's start goes on to its
/// control.
#[test]
fn a_second_window_starts_no_notebook() {
    let dir = TempDir::new().unwrap();
    let refusal = Halt::face("the daemon could not start", "a test's control", "none");
    let first = Control::refusing(refusal.clone());
    let (shell, _) = notebook_shell(&first, &dir.path().join("store"));
    assert_eq!(shell.call("node.start", &json!({})).unwrap_err().name(), "halt", "the first window's start reaches its control");
    let second = Control::refusing(refusal);
    let (talk, _) = talk();
    let origin = Origin::parse(&first.origin()).unwrap();
    let mut opts = ShellOptions::new(vec![origin.clone()], dir.path().join("store"), SessionMode::Bare { principal: 1 }, talk);
    opts.own_node = Some(origin);
    opts.node_control = Some(Arc::clone(&second) as Arc<dyn NodeControl>);
    let window = Shell::open(opts);
    for call in ["node.start", "node.restart"] {
        let refused = window.call(call, &json!({})).unwrap_err().to_value();
        assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("another_window"), Some(call)), "{refused}");
    }
    assert_eq!(window.call("node.stop", &json!({})).unwrap()["daemon"], "stopped", "the second window's node, never started, stands stopped");
    assert_eq!((first.counts(), second.counts()), ((1, 0), (0, 0)), "the second window's control is never asked");
}

/// Returns an origin nothing answers at: a port bound and let go.
pub(super) fn nowhere() -> String {
    let port = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    format!("http://127.0.0.1:{port}")
}

/// Checks that a present argument of another form is never read as absent.
///
/// It is refused `malformed_args` naming it, never read as absent and so
/// never the row's default: a principal spelled as a string or past
/// 2^53 − 1, a label, a select, a paper flag, a lost fingerprint, a search
/// limit of another type, a listing's `opts` of no object, its `under` and a
/// catch-up's of no address or of another spelling, an `op` naming neither
/// form or both, and an `op`'s `anchors` of no object, naming one anchor,
/// carrying a member beside the three, an anchor that is no I-address, a span
/// of no list, of a run whose start is no I-address or of a width spelled as a
/// number, or anchors one byte past their bound, or an anchor's piece of a
/// `burst` of no string or past its bound, of no natural `offset`, or with a
/// member beside its two (skep #969); and an `op`'s `after` of no
/// string or past its bound, beside an `/op-at` frame or a frame that follows
/// nothing — an insert, a copy, a reinstate or a rearrange among them — or in
/// the guest form, a piece of a follower's end in a `make_link`'s `ty`,
/// outside the I-span form of its `to`, in a `nullify`'s target or a
/// delete's `p`, naming another burst, of no natural offset, of a zero width,
/// carrying a member beside its three, or in a frame with no `after`, and a
/// delete follower's anchors naming another burst by a run or an anchor
/// piece, or holding a run piece of a zero width or a member beside its three
/// (skep #984) — the session form's two optional members, read in their
/// forms before the session is looked up, which the single-form cell below
/// does not reach — each before any dial, the shell's board one nothing
/// answers at, where a dial would answer `unreachable`, and the guest origin
/// a listener counting every dial (the mutants that read such a member as
/// absent act as the mode's principal, open the label box, list every key or
/// the whole index, or dial a guest read the page never asked for; the ones
/// that read a span of another form shift a burst by units the page never
/// named; the one that admits anchors past their bound holds a page's bytes
/// without bound beside its burst; the one that reads no `after` sends a
/// follower ahead of the words it names, and the board refuses a piece it
/// cannot parse; the one that admits a delete's piece of another burst
/// deletes words the follower was never handed with). A `null` is the row's
/// default: the session opens as the mode's principal and meets the board's
/// silence.
#[test]
fn a_present_argument_of_another_form_is_refused_never_read_as_absent() {
    let dir = TempDir::new().unwrap();
    let (shell, _) = open_shell(&nowhere(), &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let _answerer = answer_moments(shell.subscribe(), Arc::clone(&shell.pending), Arc::new(Mutex::new(Vec::new())));
    let board = shell.board_references().remove(0);
    let (listener, dials) = counting_listener();
    let read = json!({"op": "doc_metadata", "docs": ["1.0.1.0.1"]});
    // A follower's mark, its `to` the I-span form holding `piece`.
    let mark = |piece: Value| json!({"op": "make_link", "home": "1.0.1.0.1", "from": {"spans": []}, "to": {"spans": [piece]}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}});
    let piece = json!({"burst": "b-1", "offset": 0, "width": 1});
    // A follower's delete, and the position the other bursts write at.
    let position = json!({"subspace": "1", "ordinal": "1"});
    let delete = json!({"op": "delete", "doc": "1.0.1.0.1", "p": position, "width": "1", "as_of": 3});
    let cases = [
        ("session", json!({"board": board, "principal": "1"}), "principal"),
        ("session", json!({"board": board, "principal": 1u64 << 53}), "principal"),
        ("keygen", json!({"label": 7}), "label"),
        ("fingerprint", json!({"select": 7}), "select"),
        ("claim", json!({"board": board, "paper": "yes"}), "paper"),
        ("recover", json!({"board": board, "lost": [7]}), "lost"),
        ("search", json!({"guest": true, "board": board, "query": "x", "opts": {"limit": "5"}}), "opts.limit"),
        ("places", json!({"guest": true, "board": board, "opts": 7}), "opts"),
        ("places", json!({"guest": true, "board": board, "opts": {"under": 7}}), "opts.under"),
        ("places", json!({"guest": true, "board": board, "opts": {"under": "01.0.1"}}), "opts.under"),
        ("op", json!({"origin": listener, "frame": read}), "session"),
        ("op", json!({"guest": true, "session": "s-x", "origin": listener, "frame": read}), "session"),
        // The session form's `anchors`, read in its form before the session
        // is looked up: no object, one anchor, a member beside the three, an
        // anchor that is no I-address, a span of no list, a span run whose
        // start is no I-address, one whose width is a number, and anchors
        // one byte past their bound.
        ("op", json!({"session": "s-x", "frame": read, "anchors": 7}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": null}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": null, "after": null, "edge": 1}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": "x", "after": null}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": null, "after": null, "span": 1}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": null, "after": null, "span": [{"start": "x", "width": "1"}]}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": null, "after": null, "span": [{"start": "1.0.1.0.1.0.1.2", "width": 2}]}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": anchors_spelled(MAX_ANCHOR_BYTES + 1)}), "anchors"),
        // An anchor's piece (skep #969), read in its form there too: a
        // `burst` of no string or past its bound, an `offset` negative, spelled
        // or absent, and a member beside the two.
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": {"burst": 7, "offset": 0}, "after": null}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": {"burst": "b".repeat(crate::held::MAX_BURST_ID_BYTES + 1), "offset": 0}, "after": null}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": null, "after": {"burst": "b-1", "offset": -1}}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": null, "after": {"burst": "b-1", "offset": "0"}}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": null, "after": {"burst": "b-1"}}}), "anchors"),
        ("op", json!({"session": "s-x", "frame": read, "anchors": {"before": {"burst": "b-1", "offset": 0, "width": 1}, "after": null}}), "anchors"),
        // The session form's `after`, read with its frame before the session
        // is looked up: no string, past its bound, beside an `/op-at` frame
        // and beside a read, which follows nothing; then a follower's piece
        // in its `ty`, in a V-spec list, in a `nullify`'s target, naming
        // another burst, of a negative or a spelled offset, of a zero width,
        // with a member beside its three, and a piece with no `after`; and
        // `after` in the guest form, before its target is dialed.
        ("op", json!({"session": "s-x", "frame": mark(piece.clone()), "after": 7}), "after"),
        ("op", json!({"session": "s-x", "frame": mark(piece.clone()), "after": "b".repeat(crate::held::MAX_BURST_ID_BYTES + 1)}), "after"),
        ("op", json!({"session": "s-x", "frame": {"at": 3, "frame": mark(piece.clone())}, "after": "b-1"}), "after"),
        ("op", json!({"session": "s-x", "frame": read, "after": "b-1"}), "after"),
        ("op", json!({"session": "s-x", "frame": {"op": "make_link", "home": "1.0.1.0.1", "from": {"spans": []}, "to": {"spans": []}, "ty": {"spans": [piece.clone()]}}, "after": "b-1"}), "frame.ty"),
        ("op", json!({"session": "s-x", "frame": {"op": "make_link", "from": {"spans": []}, "to": [piece.clone()]}, "after": "b-1"}), "frame.to"),
        ("op", json!({"session": "s-x", "frame": {"op": "nullify", "home": "1.0.1.0.1", "target": piece.clone()}, "after": "b-1"}), "frame.target"),
        ("op", json!({"session": "s-x", "frame": mark(piece.clone()), "after": "b-2"}), "frame.to"),
        ("op", json!({"session": "s-x", "frame": mark(json!({"burst": "b-1", "offset": -1, "width": 1})), "after": "b-1"}), "frame.to"),
        ("op", json!({"session": "s-x", "frame": mark(json!({"burst": "b-1", "offset": "0", "width": 1})), "after": "b-1"}), "frame.to"),
        ("op", json!({"session": "s-x", "frame": mark(json!({"burst": "b-1", "offset": 0, "width": 0})), "after": "b-1"}), "frame.to"),
        ("op", json!({"session": "s-x", "frame": mark(json!({"burst": "b-1", "offset": 0, "width": 1, "start": "1.0.1.0.1.0.1.1"})), "after": "b-1"}), "frame.to"),
        ("op", json!({"session": "s-x", "frame": mark(piece.clone())}), "after"),
        ("op", json!({"guest": true, "origin": listener, "frame": read, "after": "b-1"}), "after"),
        // A delete follower (skep #984), its anchors read in the follower's
        // form before the session is looked up: a run piece or an anchor
        // piece naming another burst, a piece in the delete's own `p`, a
        // run piece of a zero width or with a member beside its three; the
        // other bursts' `after`, which follows nothing; and a run piece on a
        // delete sent with no `after`, of no form the anchors take.
        ("op", json!({"session": "s-x", "frame": delete, "after": "b-1", "anchors": {"before": null, "after": null, "span": [{"burst": "b-2", "offset": 0, "width": 1}]}}), "anchors.span"),
        ("op", json!({"session": "s-x", "frame": delete, "after": "b-1", "anchors": {"before": null, "after": {"burst": "b-2", "offset": 0}}}), "anchors.after"),
        ("op", json!({"session": "s-x", "frame": {"op": "delete", "doc": "1.0.1.0.1", "p": piece.clone(), "width": "1", "as_of": 3}, "after": "b-1"}), "frame.p"),
        ("op", json!({"session": "s-x", "frame": delete, "after": "b-1", "anchors": {"before": null, "after": null, "span": [{"burst": "b-1", "offset": 0, "width": 0}]}}), "anchors"),
        (
            "op",
            json!({"session": "s-x", "frame": delete, "after": "b-1", "anchors": {"before": null, "after": null, "span": [{"burst": "b-1", "offset": 0, "width": 1, "start": "1.0.1.0.1.0.1.1"}]}}),
            "anchors",
        ),
        ("op", json!({"session": "s-x", "frame": {"op": "insert", "doc": "1.0.1.0.1", "at": position, "values": ["x"], "as_of": 3}, "after": "b-1"}), "after"),
        ("op", json!({"session": "s-x", "frame": {"op": "copy", "doc": "1.0.1.0.1", "at": position, "specs": [], "as_of": 3}, "after": "b-1"}), "after"),
        ("op", json!({"session": "s-x", "frame": {"op": "reinstate", "doc": "1.0.1.0.1", "at": position, "ispans": [], "as_of": 3}, "after": "b-1"}), "after"),
        ("op", json!({"session": "s-x", "frame": {"op": "rearrange", "doc": "1.0.1.0.1", "cuts": [position, position], "as_of": 3}, "after": "b-1"}), "after"),
        ("op", json!({"session": "s-x", "frame": delete, "anchors": {"before": null, "after": null, "span": [piece.clone()]}}), "anchors"),
        // `changes`' two forms: `class` of another value or form, and `under`
        // of no address or of another spelling, read before the session is
        // looked up; `class` in the guest form, a guest `limit` of another
        // form and a guest `under` of no address, each before the target is
        // dialed; the guest form's `board` of another form.
        ("changes", json!({"session": "s-x", "since": 0, "class": "published"}), "class"),
        ("changes", json!({"session": "s-x", "since": 0, "class": 7}), "class"),
        ("changes", json!({"session": "s-x", "since": 0, "under": 7}), "under"),
        ("changes", json!({"session": "s-x", "since": 0, "under": "01.0.1"}), "under"),
        ("changes", json!({"guest": true, "origin": listener, "since": 0, "class": "drafts"}), "class"),
        ("changes", json!({"guest": true, "origin": listener, "since": 0, "limit": "5"}), "limit"),
        ("changes", json!({"guest": true, "origin": listener, "since": 0, "under": "1..2"}), "under"),
        ("changes", json!({"guest": true, "board": 7, "since": 0}), "board"),
        // `text.diff`'s two forms: `stat` and `hunk` of another form beside
        // a draft and beside I-spans, and `ispans` of no form — no list, an
        // ispan of a numeric width — each read before the session is looked
        // up.
        ("text.diff", json!({"session": "s-x", "doc": "1.0.1.0.64", "since": "1.0.1.0.65", "stat": "x"}), "stat"),
        ("text.diff", json!({"session": "s-x", "doc": "1.0.1.0.64", "since": "1.0.1.0.65", "hunk": "x"}), "hunk"),
        ("text.diff", json!({"session": "s-x", "ispans": [], "since": "1.0.1.0.65", "stat": "x"}), "stat"),
        ("text.diff", json!({"session": "s-x", "ispans": [], "since": "1.0.1.0.65", "hunk": "x"}), "hunk"),
        ("text.diff", json!({"session": "s-x", "ispans": "x", "since": "1.0.1.0.65"}), "ispans"),
        ("text.diff", json!({"session": "s-x", "ispans": [{"i_start": "1.0.1.0.64.0.1.1", "width": 1}], "since": "1.0.1.0.65"}), "ispans"),
        // `publication.price`'s panel form: each optional member of
        // `publication.open`'s and of `publication.count`'s of another form,
        // read before the session is looked up. Its frame form's members are
        // the board's to read: the shell hands them on as they stand.
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": 7}), "doc"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "mint": 7}), "mint"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "claim": "x"}), "claim"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "selection": "x"}), "selection"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "notes": [7]}), "notes"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "readable_drafts": [7]}), "readable_drafts"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "published": [7]}), "published"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "also": [7]}), "also"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "switches": "x"}), "switches"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "switches": {"on": "x"}}), "switches.on"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "answers": "x"}), "answers"),
        ("publication.price", json!({"session": "s-x", "draft": 7, "doc": "1.0.1.0.65"}), "draft"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64"}), "doc or mint"),
        ("publication.price", json!({"session": "s-x", "draft": "1.0.1.0.64", "doc": "1.0.1.0.65", "mint": "1.0.1"}), "mint"),
    ];
    for (call, args, member) in cases {
        let refused = shell.call(call, &args).unwrap_err();
        let v = refused.to_value();
        assert_eq!((refused.name(), v["what"].as_str()), ("malformed_args", Some(member)), "{call} {args}: {v}");
    }
    assert_eq!(dials.load(Ordering::SeqCst), 0, "no dial for a refused argument");
    let pieces = json!({"before": {"burst": "b".repeat(crate::held::MAX_BURST_ID_BYTES), "offset": 0}, "after": {"burst": "b-1", "offset": 3}});
    let admitted = shell.call("op", &json!({"session": "s-x", "frame": read, "anchors": pieces})).unwrap_err();
    assert_eq!(admitted.name(), "session_ended", "anchors of pieces at their bound are of the form, and the call goes on to the session");
    let undone = json!({"before": {"burst": "b-1", "offset": 0}, "after": "1.0.1.0.1.0.1.9", "span": [{"burst": "b-1", "offset": 1, "width": 2}, {"start": "1.0.1.0.1.0.1.4", "width": "1"}]});
    let follower = shell.call("op", &json!({"session": "s-x", "frame": delete, "after": "b-1", "anchors": undone})).unwrap_err();
    assert_eq!(follower.name(), "session_ended", "a delete follower's anchors of the follower's form, and the call goes on to the session");
    let defaulted = shell.call("session", &json!({"board": board, "principal": null})).unwrap_err();
    assert_eq!(defaulted.name(), "unreachable", "a null is the row's default, and the call goes on to the board");
}

/// Checks that every optional argument a call row declares is read in its form.
///
/// For each row of one form in the declarations' `CALL_ROWS`, each optional
/// member it names — sent in a form no reader of its declared type takes,
/// beside the row's required members in theirs — is refused `malformed_args`
/// naming it, before any dial and before any moment (the mutants that stop
/// reading a declared member, or read it in another form than the declared
/// one, answer otherwise; the rows of two forms keep their cells in
/// `a_present_argument_of_another_form_is_refused_never_read_as_absent`).
#[test]
fn every_declared_optional_argument_is_read_in_its_form() {
    let dir = TempDir::new().unwrap();
    let (shell, _) = open_shell(&nowhere(), &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let _answerer = answer_moments(shell.subscribe(), Arc::clone(&shell.pending), Arc::new(Mutex::new(Vec::new())));
    let board = shell.board_references().remove(0);
    let in_form = |field: &Field| match (field.name, field.ty) {
        ("board", _) => json!(board),
        // A row that reads its `doc`, or the document it compares it with,
        // before its optional members takes an address in its one spelling.
        ("doc" | "since", _) => json!("1.0.1.0.64"),
        (_, "number") => json!(1),
        _ => json!("x"),
    };
    let in_no_form = |field: &Field| match field.ty {
        "string" => json!(7),
        "string[]" => json!([7]),
        // An object-typed member in no form: a string where an object or a
        // list of objects is declared.
        _ => json!("x"),
    };
    let mut asked = 0;
    for row in CALL_ROWS {
        let [form] = row.forms else { continue };
        for member in form.iter().filter(|f| !f.required) {
            let mut args: serde_json::Map<String, Value> = form.iter().filter(|f| f.required).map(|f| (f.name.to_string(), in_form(f))).collect();
            args.insert(member.name.to_string(), in_no_form(member));
            let args = Value::Object(args);
            let refused = match shell.call(row.name, &args) {
                Ok(v) => panic!("{} {args}: answered {v}", row.name),
                Err(r) => r.to_value(),
            };
            assert_eq!((refused["name"].as_str(), refused["what"].as_str()), (Some("malformed_args"), Some(member.name)), "{} {args}: {refused}", row.name);
            asked += 1;
        }
    }
    assert_eq!(asked, 52, "the optional members of the eighteen rows of one form that declare any: the publication family's seventeen and the merge family's ten among them, `publication.open`'s and `publication.standing`'s `also`, `merge.compose`'s `fork` and `into`, `merge.land`'s `answers`, the `resolutions` and the `as_of` of the three acts that take a choice at a gap, `close`'s `after` and `frames` and `text.move`'s `last` and `before` included");
}

/// Checks that a close's list of another form is refused, nothing sent.
///
/// A close's `after` is a list of burst `id`s within their bound, and its
/// `frames` a list of entries each carrying a frame of the session form: an
/// `after` of no list or naming an `id` past the bound, an entry of no
/// object, one with no frame, one of the `/op-at` form, and a follower naming
/// a frame after it in the list are each refused `malformed_args` naming the
/// member before the session is looked up (the mutant that admits a follower
/// of a later frame sends it ahead of the burst it waits on, which reaches
/// the table only after the follower's wait: `no_such_burst`, and the words
/// it takes back stand). A follower naming a frame before it, an `id` at the
/// bound, and an entry whose own anchors are of no form — refused in its own
/// `sent` entry as `op` refuses it — are of the list's form, and the call
/// goes on to the session.
#[test]
fn a_closes_list_of_another_form_is_refused_before_anything_is_sent() {
    let dir = TempDir::new().unwrap();
    let (shell, _) = open_shell(&nowhere(), &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let insert = |id: &str| json!({"op": "insert", "id": id, "doc": "1.0.1.0.1", "at": {"subspace": "1", "ordinal": "1"}, "values": ["x"], "as_of": 3});
    let undo = json!({"op": "delete", "doc": "1.0.1.0.1", "p": {"subspace": "1", "ordinal": "1"}, "width": "1", "as_of": 3});
    let undone = json!({"before": null, "after": null, "span": [{"burst": "b-1", "offset": 0, "width": 1}]});
    let cases = [
        (json!({"session": "s-x", "after": "b-1"}), "after"),
        (json!({"session": "s-x", "after": ["b".repeat(crate::held::MAX_BURST_ID_BYTES + 1)]}), "after"),
        (json!({"session": "s-x", "frames": [7]}), "frames"),
        (json!({"session": "s-x", "frames": [{"anchors": null}]}), "frames"),
        (json!({"session": "s-x", "frames": [{"frame": {"at": 3, "frame": {"op": "doc_metadata", "docs": ["1.0.1.0.1"]}}}]}), "frames"),
        (json!({"session": "s-x", "frames": [{"frame": undo, "anchors": undone, "after": "b-1"}, {"frame": insert("b-1")}]}), "frames"),
    ];
    for (args, member) in cases {
        let refused = shell.call("close", &args).unwrap_err().to_value();
        assert_eq!((refused["name"].as_str(), refused["what"].as_str()), (Some("malformed_args"), Some(member)), "{args}: {refused}");
    }
    for args in [
        json!({"session": "s-x", "after": ["b".repeat(crate::held::MAX_BURST_ID_BYTES)], "frames": [{"frame": insert("b-1")}, {"frame": undo, "anchors": undone, "after": "b-1"}]}),
        json!({"session": "s-x", "frames": [{"frame": insert("b-2"), "anchors": 7}]}),
    ] {
        assert_eq!(shell.call("close", &args).unwrap_err().name(), "session_ended", "of the list's form, and the call goes on to the session: {args}");
    }
}

/// Checks that an ended or another run's reference is answered its reason,
/// and one never issued `session_ended`.
///
/// Two shells are two runs. A reference the first shell issued and closed
/// is answered, at a later call, `session_died` with the `closed` arm (skep
/// #532); a reference the first shell issued, standing or closed, is
/// answered by the second `session_died` with the restart arm, not
/// re-opened — a page that survived the shell's restart learns the cause
/// (skep #625); a well-formed reference of the second shell's own run it
/// never issued, one of the old form and plain text are each
/// `session_ended`, the pin's stale-reference refusal; and a second close of
/// a closed session is `session_ended` too, the close's own row unchanged
/// (the mutants that answer every unknown reference `session_ended` leave
/// the page unable to tell a restart from a typo; the one that reads any
/// `s-` as another run's answers a typo with a restart).
#[test]
fn an_ended_or_another_runs_reference_is_answered_its_reason_and_one_never_issued_session_ended() {
    let (dir, other) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (first, _) = open_shell(&nowhere(), &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let (second, _) = open_shell(&nowhere(), &other.path().join("store"), SessionMode::Bare { principal: 1 });
    assert_ne!(first.sessions.run(), second.sessions.run(), "two shells are two runs");
    let register = |shell: &Shell| -> String {
        let facts = Facts { principal: 1, account: Some("1.0.1".into()), kind: SessionKind::Bare };
        let open = Open { token: Token::parse(&"9f".repeat(16)).unwrap(), facts, opened_at: 7 };
        let board = shell.board_references().remove(0);
        shell.sessions.register(&shell.boards[0], open, &mut shell.feed(&board)).reference.clone()
    };
    let (standing, closed) = (register(&first), register(&first));
    assert_eq!(first.call("close", &json!({"session": closed})).unwrap(), json!({}));
    let later = first.call("held", &json!({"session": closed})).unwrap_err().to_value();
    assert_eq!((later["name"].as_str(), later["session"].as_str(), later["reason"].clone()), (Some("session_died"), Some(closed.as_str()), json!({"arm": "closed"})), "a later call on the closed reference learns the close: {later}");
    for reference in [&standing, &closed] {
        let restart = second.call("held", &json!({"session": reference})).unwrap_err().to_value();
        assert_eq!((restart["name"].as_str(), restart["session"].as_str(), restart["reason"].clone()), (Some("session_died"), Some(reference.as_str()), json!({"arm": "restart", "reopened": false})), "another run's reference: {restart}");
    }
    let own_never_issued = format!("s-{}-{}", second.sessions.run(), "0".repeat(24));
    for reference in [own_never_issued, format!("s-{}", "0".repeat(24)), "s-gone".to_string()] {
        let refused = second.call("held", &json!({"session": reference})).unwrap_err();
        assert_eq!(refused.name(), "session_ended", "{reference}: {refused}");
    }
    assert_eq!(first.call("close", &json!({"session": closed})).unwrap_err().name(), "session_ended", "a second close is the close's own refusal");
    assert!(first.call("held", &json!({"session": standing})).is_ok(), "the standing session stands");
}

/// Checks that a guest search reads the board its reference or origin names.
///
/// It is §4b.1's `search` row: the shell's own board's origin is that board
/// — the target its reference is — and a reference is read first, an origin
/// beside it unread; an origin the shell holds no board at answers with no
/// index, a non-canonical one is refused `not_canonical`, and a guest form
/// naming neither is refused `malformed_args` (the mutants that answer every
/// origin with no index, read the origin ahead of the reference, or read a
/// missing target as a search with no index).
#[test]
fn a_guest_search_reads_the_board_its_reference_or_origin_names() {
    let dir = TempDir::new().unwrap();
    let own = nowhere();
    let (shell, _) = open_shell(&own, &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let board = shell.board_references().remove(0);
    for args in [json!({"guest": true, "board": board}), json!({"guest": true, "origin": own}), json!({"guest": true, "board": board, "origin": "not an origin"})] {
        assert!(matches!(shell.guest_target(&args), Ok(GuestTarget::Board(entry)) if entry.reference == board), "{args}");
    }
    let answer = shell.call("search", &json!({"guest": true, "origin": "http://127.0.0.1:9", "query": "x"})).unwrap();
    assert_eq!(answer["state"]["arm"], "none", "{answer}");
    let refused = shell.call("search", &json!({"guest": true, "origin": "not an origin", "query": "x"})).unwrap_err();
    assert_eq!(refused.name(), "not_canonical", "{refused}");
    let refused = shell.call("search", &json!({"guest": true, "query": "x"})).unwrap_err();
    assert_eq!((refused.name(), refused.to_value()["what"].as_str()), ("malformed_args", Some("board or origin")), "{refused}");
}

/// Checks a listing where no index stands: its whole shape, no document.
///
/// At an origin this shell holds no board at, and at its own board whose
/// index never opened, prefix or none, the listing (A-255) is `{docs: [],
/// counts: [], state: none}`; and the guest form naming no target is refused
/// as `search`'s is. The mutants that answer the search's shape, or read the
/// foreign origin as a refusal, hand the page a listing it cannot draw.
#[test]
fn a_listing_where_no_index_stands_is_its_whole_shape_with_no_document() {
    let dir = TempDir::new().unwrap();
    let (shell, _) = open_shell(&nowhere(), &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let board = shell.board_references().remove(0);
    let empty = json!({"docs": [], "counts": [], "state": {"arm": "none"}});
    for args in [json!({"guest": true, "origin": "http://127.0.0.1:9"}), json!({"guest": true, "board": board}), json!({"guest": true, "board": board, "opts": {"under": "1.0.1"}})] {
        let listing = shell.call("places", &args).unwrap();
        crate::shapes::assert_declared("PlacesAnswer", &listing);
        assert_eq!(listing, empty, "{args}");
    }
    let refused = shell.call("places", &json!({"guest": true})).unwrap_err();
    assert_eq!((refused.name(), refused.to_value()["what"].as_str()), ("malformed_args", Some("board or origin")), "{refused}");
}

/// Checks that a query past the bound is refused at every target.
///
/// The query's bound is the shell's, asked of the call's text at every
/// target (§4b.1's `search` row: "length-bounded … then parsed"): a query a
/// byte past `QUERY_BOUND` is refused `query_too_long`, naming the bound and
/// the length and nothing of the text, at an origin this shell holds no
/// index for and at its own board alike, while a query at the bound is
/// answered (the mutant that leaves the bound to the library's index answers
/// the first `state: none`).
#[test]
fn a_query_past_the_bound_is_refused_at_every_target() {
    let dir = TempDir::new().unwrap();
    let (shell, _) = open_shell(&nowhere(), &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let board = shell.board_references().remove(0);
    let past = "x".repeat(QUERY_BOUND + 1);
    for args in [json!({"guest": true, "origin": "http://127.0.0.1:9", "query": past}), json!({"guest": true, "board": board, "query": past})] {
        let refused = shell.call("search", &args).unwrap_err().to_value();
        assert_eq!((refused["name"].as_str(), refused["bound"].as_u64(), refused["length"].as_u64()), (Some("query_too_long"), Some(1024), Some(1025)), "{refused}");
        assert!(!refused.to_string().contains("xxxxxxxx"), "the refusal holds no query text: {refused}");
    }
    let at = shell.call("search", &json!({"guest": true, "origin": "http://127.0.0.1:9", "query": "x".repeat(QUERY_BOUND)})).unwrap();
    assert_eq!(at["state"]["arm"], "none", "{at}");
}

/// Checks that a `search` call's `opts` are one value, as the bridge declares.
///
/// Absent, they are the defaults — the library's bounds and no refresh;
/// present, each member is read into its place, the bounds the library takes
/// and the refresh beside them, a bound past `usize` saturating and never
/// wrapping to a smaller one (the mutant that reads `reindex` as absent
/// searches an index the page asked to refresh first; the one that narrows a
/// bound with `as` wraps a 32-bit target's offset of 2^32 + 5 back to the
/// sixth hit).
#[test]
fn a_searchs_opts_are_one_value_as_the_bridge_declares_them() {
    assert_eq!(search_opts(&json!({"query": "x"})).unwrap(), BridgeSearchOpts::default());
    let opts = search_opts(&json!({"query": "x", "opts": {"limit": 5, "offset": 10, "reindex": true}})).unwrap();
    assert_eq!(opts, BridgeSearchOpts { bounds: SearchOpts { limit: 5, offset: 10 }, reindex: true });
    let wide = (1u64 << 32) + 5;
    let opts = search_opts(&json!({"query": "x", "opts": {"limit": wide, "offset": wide}})).unwrap();
    let kept = |bound: usize| bound == usize::MAX || u64::try_from(bound).is_ok_and(|b| b >= wide);
    assert!(kept(opts.bounds.limit) && kept(opts.bounds.offset), "a bound past `usize` saturates, never wraps: {opts:?}");
}

/// Returns a shell over no board, its store a throwaway directory.
///
/// It has no feed thread, so nothing of its own dials.
fn boardless(dir: &TempDir) -> Shell {
    let (talk, _) = talk();
    Shell::open(ShellOptions::new(Vec::new(), dir.path().join("store"), SessionMode::Bare { principal: 1 }, talk))
}

/// Checks that every call is one log entry naming its outcome and sizes.
///
/// It is the call log the page's gate reads: a result, an armed refusal, a
/// call of no name and `fetch` through the door each placed once, in order,
/// its outcome the one it answered and its sizes the compact JSON of its
/// arguments and of its answer — the refusal as the page renders it — and
/// the call of no name kept as `<unknown>` by its name's length (the mutants
/// that log results alone, swap the two outcomes, skip a call of no name,
/// keep its bytes, or measure a refusal by its text).
#[test]
fn every_call_is_one_log_entry_naming_its_outcome_and_sizes() {
    let dir = TempDir::new().unwrap();
    let shell = boardless(&dir);
    let calls = [
        ("boards", json!({})),
        ("probe", json!({})),
        ("health", json!({"board": "b-nowhere"})),
        ("verify", json!({})),
        ("fetch", json!({"session": "s-gone", "i": "1.0.1.0.1.0.1.1"})),
        ("held", json!({"session": "s-gone"})),
    ];
    let mut expected = Vec::new();
    for (name, args) in &calls {
        let (outcome, bytes_out) = match shell.call(name, args) {
            Ok(v) => ("result", v.to_string().len()),
            Err(r) => ("refused", r.to_value().to_string().len()),
        };
        // A name the bridge does not spell is logged by its length alone.
        let logged_as = if CALLS.contains(name) { *name } else { "<unknown>" };
        expected.push(json!({"kind": "call", "call": logged_as, "outcome": outcome, "bytes_in": args.to_string().len(), "bytes_out": bytes_out}));
    }
    let outcomes: Vec<&str> = expected.iter().map(|e| e["outcome"].as_str().unwrap()).collect();
    assert_eq!(outcomes, ["result", "result", "refused", "refused", "refused", "refused"]);
    let logged: Vec<Value> =
        shell.log().entries().iter().map(|e| json!({"kind": e["kind"], "call": e["call"], "outcome": e["outcome"], "bytes_in": e["bytes_in"], "bytes_out": e["bytes_out"]})).collect();
    assert_eq!(logged, expected, "one entry per call, in order");
    assert_eq!(shell.log().entries()[3]["name_bytes"], "verify".len(), "the unknown name's length, never its bytes");
}

/// Returns a board answering one `/blob` read with `body`.
///
/// Its `200` declares the body's length.
fn one_blob(body: &'static [u8]) -> String {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else { return };
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return,
            }
        }
        let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        let _ = stream.write_all(body);
    });
    origin
}

/// Checks that a fetch logs its own call, as `call` logs every row.
///
/// A refusal is logged at once, its sizes the compact JSON of its arguments
/// and of the refusal; a stream as its body is dropped — never while the
/// body is read — `bytes_out` the bytes its reader took (the mutants that
/// leave the entry to the transport, which a page hanging up mid-stream
/// skips, or write it as `fetch` returns, before a byte is read).
#[test]
fn a_fetch_logs_its_own_call() {
    let dir = TempDir::new().unwrap();
    let shell = boardless(&dir);
    let fetches = || -> Vec<Value> { shell.log().entries().into_iter().filter(|e| e["kind"] == "call" && e["call"] == "fetch").collect() };
    let gone = json!({"session": "s-gone", "i": "1.0.1.0.1.0.1.1"});
    let refused = shell.fetch(&gone).unwrap_err();
    let logged = fetches();
    assert_eq!(logged.len(), 1, "{logged:?}");
    let sizes = |e: &Value| (e["outcome"].as_str().map(str::to_string), e["bytes_in"].as_u64(), e["bytes_out"].as_u64());
    assert_eq!(sizes(&logged[0]), (Some("refused".into()), Some(gone.to_string().len() as u64), Some(refused.to_value().to_string().len() as u64)), "{}", logged[0]);
    let guest = json!({"guest": true, "origin": one_blob(b"hello"), "i": "1.0.1.0.1.0.1.1"});
    let mut fetched = shell.fetch(&guest).unwrap();
    let mut read = [0u8; 2];
    fetched.body.read_exact(&mut read).unwrap();
    assert_eq!(&read, b"he");
    assert_eq!(fetches().len(), 1, "no entry while the body is read");
    drop(fetched);
    let logged = fetches();
    assert_eq!(logged.len(), 2, "{logged:?}");
    assert_eq!(sizes(&logged[1]), (Some("stream".into()), Some(guest.to_string().len() as u64), Some(2)), "{}", logged[1]);
}

/// Checks that a fetch's address is read before any dial.
///
/// It is `fetch`'s row: `i` an address, else `malformed_args` naming it, so
/// no page's text reaches the request line the shell sends: an address
/// carrying a second query member, one carrying a line break and a header of
/// its own, one in another spelling and one of another type are each refused
/// naming `i` while a listener at the named origin counts no connection —
/// and an address in its one spelling there is dialed (the mutant that drops
/// the check splices the page's text into the request the board is sent).
#[test]
fn a_fetchs_address_is_read_before_any_dial() {
    let dir = TempDir::new().unwrap();
    let shell = boardless(&dir);
    let (origin, dials) = counting_listener();
    let fetch = |i: Value| shell.fetch(&json!({"guest": true, "origin": origin, "i": i}));
    for i in [json!("1.0.1.0.1.0.1.1&i=1.0.2.0.1.0.1.1"), json!("1.0.1.0.1.0.1.1 HTTP/1.1\r\nX-Injected: 1"), json!("01.0.1.0.1.0.1.1"), json!(7)] {
        let refused = fetch(i.clone()).unwrap_err().to_value();
        assert_eq!((refused["name"].as_str(), refused["what"].as_str()), (Some("malformed_args"), Some("i")), "{i}: {refused}");
    }
    assert_eq!(dials.load(Ordering::SeqCst), 0, "no address of another form is dialed");
    assert_eq!(fetch(json!("1.0.1.0.1.0.1.1")).unwrap_err().name(), "unreachable", "the listener answers nothing");
    let deadline = Instant::now() + Duration::from_secs(5);
    while dials.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(dials.load(Ordering::SeqCst) >= 1, "an address in its one spelling is dialed");
}

/// Checks that a probe of a node that does not answer is `unreachable`.
///
/// It is `probe()`'s row: a shell whose own node is a board nothing answers
/// at names that node, dialed and signed at itself, and its state
/// `unreachable`; a shell over no board names none (the mutant that reads
/// the node's silence as `running` tells the page a node it cannot reach
/// stands).
#[test]
fn a_probe_of_a_node_that_does_not_answer_is_unreachable() {
    let (dir, other) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let own = nowhere();
    let (talk, _) = talk();
    let mut opts = ShellOptions::new(vec![Origin::parse(&own).unwrap()], dir.path().join("store"), SessionMode::Bare { principal: 1 }, talk);
    opts.own_node = Some(Origin::parse(&own).unwrap());
    let shell = Shell::open(opts);
    assert_eq!(shell.call("probe", &json!({})).unwrap(), json!({"daemon": "unreachable", "dialed": own, "signed": own}));
    assert_eq!(boardless(&other).call("probe", &json!({})).unwrap(), json!({"daemon": "unreachable", "dialed": null, "signed": null}));
}

/// Returns a listener that accepts every connection, counts it and drops it.
///
/// It is a board that answers nothing and says how many dials reached it.
fn counting_listener() -> (String, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let dials = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&dials);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (origin, dials)
}

/// Returns a listener that keeps every request's JSON body and answers none.
///
/// It accepts every connection, reads its one request — its head through
/// the blank line, its body as long as its `Content-Length` says — keeps the
/// body's JSON, and drops the connection: a board that answers nothing and
/// says what frames reached it. The client reads the close as
/// `DialError::Io`, a connection broken before the answer's head and never
/// an answer, so every dial through it — a signed write's read of the
/// board's head record among them — is `unreachable` (skep #758). It keeps
/// the shell's own frames as it keeps a call's: the board's feed thread
/// reads `H.1` through `/op` at its consumer's open, at the thread's start
/// and at each session's widen, on its own clock, so a cell that asserts
/// nothing was dialed measures from a count taken once those have landed —
/// after a call the feed thread answers behind the widen — never from
/// empty.
pub(super) fn recording_listener() -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let frames = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&frames);
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let kept = Arc::clone(&kept);
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let declared = head.lines().filter_map(|line| line.split_once(':')).find(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, n)| n.trim().parse().ok()).unwrap_or(0);
                let mut body = vec![0u8; declared];
                if stream.read_exact(&mut body).is_ok() {
                    if let Ok(frame) = serde_json::from_slice::<Value>(&body) {
                        kept.lock().unwrap().push(frame);
                    }
                }
            });
        }
    });
    (origin, frames)
}

/// A pass-through to a daemon that keeps what was asked of it.
///
/// It is bound before the daemon it relays to starts, so the daemon is
/// configured with its origin beside the daemon's own ([`Relay::bind`],
/// [`Relay::origins`]) and a session signed at the relay's origin is one the
/// daemon admits; [`Relay::to`] then carries every connection's bytes both
/// ways unchanged, and keeps each request's path and JSON body in the order
/// the requests arrived. A count of a call's frames is a difference of two
/// readings ([`Relay::ops`]), the shell's own reads on its feed thread's
/// clock — `/health`, `/changes` — being no op.
pub(super) struct Relay {
    /// The listener, until the relay starts.
    listener: Option<std::net::TcpListener>,
    /// The origin a client dials to reach the daemon through the relay.
    pub(super) origin: String,
    /// Every request's path and body, in order.
    asked: Arc<Mutex<Vec<(String, Value)>>>,
    /// What is done at the next op of a kind, once ([`Relay::meets`]).
    meets: Arc<Mutex<Option<Meeting>>>,
    /// Whether no connection is relayed for now ([`Relay::up`]).
    down: Arc<AtomicBool>,
}

/// The op a [`Relay`] waits for, and what is done as it arrives.
type Meeting = (&'static str, Box<dyn FnOnce() -> After + Send>);

/// What a [`Relay`] does with an op it met.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum After {
    /// It is passed on, and its answer too.
    Pass,
    /// It is passed on and its answer is lost, the daemon out of reach from then
    /// until [`Relay::up`].
    Lose,
    /// It never arrives, the daemon out of reach from then until [`Relay::up`].
    Cut,
}

impl Relay {
    /// Returns a relay bound at a port of its own, relaying nothing yet.
    pub(super) fn bind() -> Relay {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        Relay { listener: Some(listener), origin, asked: Arc::new(Mutex::new(Vec::new())), meets: Arc::new(Mutex::new(None)), down: Arc::new(AtomicBool::new(false)) }
    }

    /// Does `act` as the next `op` arrives, before it is passed on: a board op by
    /// its name, or, where it begins with a `/`, a request whose path holds all of
    /// its parts, which a `*` parts.
    pub(super) fn meets(&self, op: &'static str, act: impl FnOnce() -> After + Send + 'static) {
        *self.meets.lock().unwrap() = Some((op, Box::new(act)));
    }

    /// Relays again after an answer was lost.
    pub(super) fn up(&self) {
        self.down.store(false, Ordering::SeqCst);
    }

    /// Returns the origins a daemon at `port` behind the relay is configured
    /// with: its own, and the relay's.
    pub(super) fn origins(&self, port: u16) -> Vec<skepd::Origin> {
        vec![skepd::Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap(), skepd::Origin::parse(&self.origin).unwrap()]
    }

    /// Starts relaying to the daemon at `port`.
    pub(super) fn to(&mut self, port: u16) {
        let listener = self.listener.take().expect("a relay starts once");
        let (asked, meets, down) = (Arc::clone(&self.asked), Arc::clone(&self.meets), Arc::clone(&self.down));
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                if down.load(Ordering::SeqCst) {
                    continue;
                }
                let Ok(daemon) = std::net::TcpStream::connect(("127.0.0.1", port)) else { continue };
                let (Ok(mut answers_from), Ok(mut answers_to)) = (daemon.try_clone(), client.try_clone()) else { continue };
                let lost = Arc::new(AtomicBool::new(false));
                let answer_lost = Arc::clone(&lost);
                thread::spawn(move || {
                    let mut chunk = [0u8; 16 * 1024];
                    while let Ok(read) = answers_from.read(&mut chunk) {
                        if read == 0 || answer_lost.load(Ordering::SeqCst) || std::io::Write::write_all(&mut answers_to, &chunk[..read]).is_err() {
                            break;
                        }
                    }
                    let _ = answers_to.shutdown(if answer_lost.load(Ordering::SeqCst) { std::net::Shutdown::Both } else { std::net::Shutdown::Write });
                });
                let (asked, meets, down) = (Arc::clone(&asked), Arc::clone(&meets), Arc::clone(&down));
                let (mut client, mut daemon) = (client, daemon);
                thread::spawn(move || {
                    let (mut seen, mut chunk, mut cut) = (Vec::new(), [0u8; 16 * 1024], false);
                    loop {
                        let read = match client.read(&mut chunk) {
                            Ok(read) if read > 0 => read,
                            _ => break,
                        };
                        seen.extend_from_slice(&chunk[..read]);
                        // Every request the bytes so far hold whole: its
                        // head through the blank line, its body as long as
                        // its `Content-Length` says.
                        while let Some(head_end) = seen.windows(4).position(|window| window == b"\r\n\r\n").map(|at| at + 4) {
                            let head = String::from_utf8_lossy(&seen[..head_end]).into_owned();
                            let declared: usize =
                                head.lines().filter_map(|line| line.split_once(':')).find(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, n)| n.trim().parse().ok()).unwrap_or(0);
                            if seen.len() < head_end + declared {
                                break;
                            }
                            let path = head.split_whitespace().nth(1).unwrap_or_default().to_string();
                            let body = serde_json::from_slice::<Value>(&seen[head_end..head_end + declared]).unwrap_or(Value::Null);
                            let is = |op: &str| arrives(op, &path, &body);
                            let met = meets.lock().unwrap().take_if(|(op, _)| is(op));
                            asked.lock().unwrap().push((path, body));
                            seen.drain(..head_end + declared);
                            let after = met.map_or(After::Pass, |(_, act)| act());
                            if after != After::Pass {
                                cut = after == After::Cut;
                                lost.store(true, Ordering::SeqCst);
                                down.store(true, Ordering::SeqCst);
                            }
                        }
                        // Passed on only once it is kept: an answer in the
                        // caller's hands is then always one whose request
                        // [`Relay::frames`] already holds.
                        if cut || std::io::Write::write_all(&mut daemon, &chunk[..read]).is_err() {
                            break;
                        }
                    }
                    let _ = daemon.shutdown(std::net::Shutdown::Write);
                });
            }
        });
    }

    /// Returns the kind of every board op asked so far, in order: a frame
    /// at the head by its `op`, one at a position by its frame's, marked
    /// `@`.
    pub(super) fn ops(&self) -> Vec<String> {
        let asked = self.asked.lock().unwrap();
        asked
            .iter()
            .filter_map(|(path, body)| match path.as_str() {
                "/op" => Some(body["op"].as_str().unwrap_or("?").to_string()),
                "/op-at" => Some(format!("{}@", body["frame"]["op"].as_str().unwrap_or("?"))),
                _ => None,
            })
            .collect()
    }

    /// Returns every board op asked so far, each frame as it was sent.
    pub(super) fn frames(&self) -> Vec<Value> {
        self.asked.lock().unwrap().iter().filter(|(path, _)| path == "/op" || path == "/op-at").map(|(_, body)| body.clone()).collect()
    }
}

/// Returns whether the request for `path` with `body` is the one that `awaited` names: a
/// board op by its name, or a path by the parts of it between its `*`s.
fn arrives(awaited: &str, path: &str, body: &Value) -> bool {
    if awaited.starts_with('/') {
        awaited.split('*').all(|part| path.contains(part))
    } else {
        body["op"] == awaited
    }
}

/// Checks that a bare session's write is refused before any dial.
///
/// The keyless session reads alone, "no `bare` write ever committed by this
/// client" (foundations §3.3 state 3): under a bare session every write kind
/// of the wire is refused `write_in_bare_session` naming its op, in the `op`
/// form and the `/op-at` form alike, and its `resolve(send)` naming its act,
/// while a listener at its board records no write frame; its read is
/// dialed, and `resolve`'s `drop`, which commits nothing to the board, is
/// answered as the line's absence; a signed session's write at the same
/// board is dialed — a write the hold never holds, dialed whatever the
/// board's `/health` verdict, which this listener leaves unanswered
/// (skep #863) — (the mutant that refuses in the guest form alone sends the
/// bare session's write unattested, for the board to commit as `bare`; the
/// one that fences the `op` form alone sends its `/op-at` form).
#[test]
fn a_bare_sessions_write_is_refused_before_any_dial() {
    let dir = TempDir::new().unwrap();
    let (origin, frames) = recording_listener();
    let (shell, _) = open_shell(&origin, &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let board = shell.board_references().remove(0);
    let register = |token: &str, facts: Facts| -> String {
        let open = Open { token: Token::parse(&token.repeat(16)).unwrap(), facts, opened_at: 0 };
        shell.sessions.register(&shell.boards[0], open, &mut shell.feed(&board)).reference.clone()
    };
    let bare = register("9f", Facts { principal: 1, account: Some("1.0.1".into()), kind: SessionKind::Bare });
    let fingerprint = skep_identity::Fingerprint::parse_hex(&"5a".repeat(32)).unwrap();
    let signed = register("8e", Facts { principal: 2, account: Some("1.0.2".into()), kind: SessionKind::Signed { fingerprint, set_account: "1.0.2".into() } });
    for op in WRITE_KINDS {
        for frame in [json!({"op": op}), json!({"at": 5, "frame": {"op": op}})] {
            let refused = shell.call("op", &json!({"session": bare, "frame": frame})).unwrap_err();
            let v = refused.to_value();
            assert_eq!((refused.name(), v["kind"].as_str(), v["op"].as_str()), ("write_in_bare_session", Some("shell"), Some(op)), "{frame}: {v}");
        }
    }
    let refused = shell.call("resolve", &json!({"session": bare, "held": 1, "act": "send"})).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["act"].as_str()), (Some("write_in_bare_session"), Some("send")), "{refused}");
    assert_eq!(shell.call("resolve", &json!({"session": bare, "held": 1, "act": "drop"})).unwrap_err().name(), "no_such_held", "a drop commits nothing to the board, and stands");
    let read = json!({"op": "doc_metadata", "docs": ["1.0.1.0.1"]});
    assert_eq!(shell.call("op", &json!({"session": bare, "frame": read})).unwrap_err().name(), "unreachable", "a read is dialed");
    let set = json!({"op": "set_arrangement", "doc": "1.0.2.0.1", "changes": [], "as_of": 0});
    let unanswered = shell.call("op", &json!({"session": signed, "frame": set})).unwrap_err();
    assert_eq!(unanswered.name(), "unreachable", "the signed session's write is dialed, its answer lost: {unanswered}");
    let recorded = frames.lock().unwrap().clone();
    let writes: Vec<&Value> = recorded.iter().filter(|f| f["op"].as_str().is_some_and(|op| WRITE_KINDS.contains(&op))).collect();
    assert_eq!(writes, [&set], "the signed session's write alone reached the board: {recorded:?}");
    assert!(recorded.contains(&read), "the bare session's read reached it: {recorded:?}");
}

/// Checks that no page opens a whole account to everyone (PUB-2853).
///
/// A link typed as a grant whose `from` is an account's prefix and whose `to`
/// is empty would open every draft of the account, and each later one as it is
/// written. It is refused `whole_account_to_everyone` naming the account and
/// the op, with nothing dialed: under `op` and in its `/op-at` form, at each
/// of the three writes that deposit a link, and however its empty end is
/// spelled. A grant of the account to one account and the withdrawal of a
/// grant are each dialed (the mutant that reads the type and not the two ends
/// refuses both). Of a grant of one draft it is asked first whether that holds the
/// new words of its account's changes: where the board does not say, it is refused
/// `change_not_known`, and the link is not sent (CHANGE-SETS-1363).
#[test]
fn no_page_opens_a_whole_account_to_everyone() {
    let dir = TempDir::new().unwrap();
    let (origin, frames) = recording_listener();
    let (shell, _) = open_shell(&origin, &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let board = shell.board_references().remove(0);
    let fingerprint = skep_identity::Fingerprint::parse_hex(&"5a".repeat(32)).unwrap();
    let facts = Facts { principal: 2, account: Some("1.0.2".into()), kind: SessionKind::Signed { fingerprint, set_account: "1.0.2".into() } };
    let open = Open { token: Token::parse(&"8e".repeat(16)).unwrap(), facts, opened_at: 0 };
    let session = shell.sessions.register(&shell.boards[0], open, &mut shell.feed(&board)).reference.clone();
    shell.call("places", &json!({"guest": true, "board": board})).unwrap();
    let grants = "1.1.0.1.0.1.0.3.90";
    let grant = |from: &str, to: Value| json!({"op": "make_link", "home": "1.0.2.0.1", "from": {"addrs": [from]}, "to": to, "ty": {"addrs": [grants]}});
    let nobody = json!({"addrs": []});
    let emitted = json!({"op": "emit", "home": "1.0.2.0.1", "from": {"addrs": ["1.0.2"]}, "to": nobody, "ty": {"addrs": [grants]}});
    let edited = json!({"op": "edit_link", "original": "1.0.2.0.1.0.2.1", "d_s": "1.0.2.0.1", "d_a": "1.0.2.0.1", "successor": {"from": {"addrs": ["1.0.2"]}, "to": nobody, "ty": {"addrs": [grants]}}});
    let whole = [grant("1.0.2", nobody.clone()), grant("1.0.2", json!({"spans": []})), grant("1.0.2", json!([])), grant("1.0.2.3", nobody.clone()), emitted, edited];
    let standing = frames.lock().unwrap().len();
    for frame in &whole {
        for sent in [frame.clone(), json!({"at": 5, "frame": frame})] {
            let refused = shell.call("op", &json!({"session": session, "frame": sent})).unwrap_err();
            let v = refused.to_value();
            assert_eq!((refused.name(), v["kind"].as_str(), v["op"].as_str()), ("whole_account_to_everyone", Some("shell"), frame["op"].as_str()), "{sent}: {v}");
            assert!(v["account"].as_str().is_some_and(|account| account.starts_with("1.0.2")), "{v}");
        }
    }
    let dialed = frames.lock().unwrap()[standing..].to_vec();
    assert!(dialed.is_empty(), "nothing of a grant refused is dialed: {dialed:?}");
    for frame in [grant("1.0.2", json!({"addrs": ["1.0.1"]})), grant("1.0.2.0.1.0.2.7", nobody.clone())] {
        let standing = frames.lock().unwrap().len();
        let unanswered = shell.call("op", &json!({"session": session, "frame": frame})).unwrap_err();
        assert_eq!(unanswered.name(), "unreachable", "{frame}: dialed, and the board answers nothing: {unanswered}");
        assert!(frames.lock().unwrap().len() > standing, "{frame}: reached the board");
    }
    let standing = frames.lock().unwrap().len();
    let unknown = shell.call("op", &json!({"session": session, "frame": grant("1.0.2.0.64", nobody.clone())})).unwrap_err();
    assert_eq!((unknown.name(), unknown.to_value()["doc"].as_str()), ("change_not_known", Some("1.0.2.0.64")), "{unknown}");
    let dialed = frames.lock().unwrap()[standing..].to_vec();
    assert!(!dialed.is_empty() && dialed.iter().all(|frame| !format!("{frame:?}").contains("make_link")), "asked about, and not sent: {dialed:?}");
}

/// Checks that a burst's `id` of the dial ids' prefix is refused undialed.
///
/// It is refused at the `op` row, before any dial (skep #971). The hold
/// resends a held line under an `id` of its own, `shell:` and hex,
/// so a session's burst whose `id` begins `shell:` is refused
/// `malformed_args` naming `frame.id`, nothing held and no write frame
/// reaching a listener at the board (the mutant that admits the prefix lets
/// the page's burst and a resend share an `id`, the board's retry memo
/// answering one with the other's acknowledgment).
#[test]
fn a_bursts_id_of_the_dial_ids_prefix_is_refused_before_any_dial() {
    let dir = TempDir::new().unwrap();
    let (origin, frames) = recording_listener();
    let (shell, _) = open_shell(&origin, &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let board = shell.board_references().remove(0);
    let fingerprint = skep_identity::Fingerprint::parse_hex(&"5a".repeat(32)).unwrap();
    let facts = Facts { principal: 2, account: Some("1.0.2".into()), kind: SessionKind::Signed { fingerprint, set_account: "1.0.2".into() } };
    let open = Open { token: Token::parse(&"8e".repeat(16)).unwrap(), facts, opened_at: 0 };
    let session = shell.sessions.register(&shell.boards[0], open, &mut shell.feed(&board)).reference.clone();
    let bursts = [
        json!({"op": "insert", "doc": "1.0.2.0.1", "at": {"subspace": "1", "ordinal": "1"}, "values": ["a"], "as_of": 0, "id": "shell:0a"}),
        json!({"op": "delete", "doc": "1.0.2.0.1", "p": {"subspace": "1", "ordinal": "1"}, "width": "1", "as_of": 0, "id": "shell:"}),
    ];
    for frame in bursts {
        let refused = shell.call("op", &json!({"session": session, "frame": frame})).unwrap_err().to_value();
        assert_eq!((refused["name"].as_str(), refused["what"].as_str()), (Some("malformed_args"), Some("frame.id")), "{frame}: {refused}");
    }
    assert!(shell.call("held", &json!({"session": session})).unwrap().as_array().unwrap().is_empty(), "nothing held");
    let recorded = frames.lock().unwrap().clone();
    assert!(recorded.iter().all(|f| !f["op"].as_str().is_some_and(|op| WRITE_KINDS.contains(&op))), "no write frame reached the board: {recorded:?}");
}

/// Checks the order of the shell's one write door's four questions.
///
/// No daemon stands behind the shell (`Shell::write_door`; the held store's
/// shape (vi) item 4).
///
/// Shell A's session opens at a board that answers nothing: its head unread,
/// A takes the board's pending store. Shell B over the same data directory
/// finds the pending lock A's and stands another shell's. Then, each pair in
/// the door's order: a BARE session of B's meeting another window is refused
/// `write_in_bare_session`, a frame's, the restore's and the four text
/// calls' that write alike; B's signed session, with B's own node stopped,
/// meeting another window is refused `another_window`, never `stopped`, the
/// text calls' before any read of the draft reaches the listener (SP-31: the
/// mutant that leaves an edit to its frames' door reads the draft first,
/// and is refused naming the burst); `text.diff`, which writes nothing, is
/// refused by neither, its first read reaching the listener from the bare
/// session and from the second window alike (the mutant that asks the write
/// door of it refuses a read as a write); A's node stopped, a burst of A's
/// held `stopped` on a draft, the restore over that draft is refused
/// `stopped` naming `set_arrangement`, never `held_lines`, and the mark,
/// whose first write is a mint no hold holds, `stopped` naming
/// `create_new_document`, and nothing of either reaches
/// the listener; A's node running — the line standing still, the board
/// taking no write — the same restore is refused `held_lines` naming the
/// draft and the one line, no read of the draft reaching the listener, and
/// a further burst on the draft is held, not refused — `unreachable`, the
/// listener leaving every `/health` unanswered, so the board silent
/// (skep #863) — (the mutants that ask the questions in another order answer
/// a stopped second window `stopped`, or a stopped node's standing line
/// `held_lines`; the one that gates the bursts refuses the person's next
/// key).
#[test]
fn the_write_door_asks_its_four_questions_in_one_order() {
    let dir = TempDir::new().unwrap();
    let (origin, frames) = recording_listener();
    let store = dir.path().join("store");
    let KeyId(fingerprint) = FileStore::open(&store).generate(None).unwrap();
    let signed_facts = || Facts { principal: 2, account: Some("1.0.2".into()), kind: SessionKind::Signed { fingerprint, set_account: "1.0.2".into() } };
    let bare_facts = || Facts { principal: 1, account: Some("1.0.1".into()), kind: SessionKind::Bare };
    let open_at = || {
        let (talk, _) = talk();
        let mut opts = ShellOptions::new(vec![Origin::parse(&origin).unwrap()], store.clone(), SessionMode::Bare { principal: 1 }, talk);
        opts.own_node = Some(Origin::parse(&origin).unwrap());
        Shell::open(opts)
    };
    // A session registered and opened at the hold, as the `session` row
    // opens one: the board's locks tried from one read of its head.
    let session_at = |shell: &Shell, token: &str, facts: Facts| -> String {
        let board = shell.board_references().remove(0);
        let open = Open { token: Token::parse(&token.repeat(16)).unwrap(), facts, opened_at: 0 };
        let entry = shell.sessions.register(&shell.boards[0], open, &mut shell.feed(&board));
        shell.holds.open_session(&entry);
        entry.reference.clone()
    };
    let draft = "1.0.2.0.66";
    let delete = |p: &str| json!({"op": "delete", "doc": draft, "p": {"subspace": "1", "ordinal": p}, "width": "1", "as_of": 0});
    let restore = |session: &str| json!({"session": session, "draft": draft, "at": 3, "as_of": 5});
    let a = open_at();
    let a_board = a.board_references().remove(0);
    let a_session = session_at(&a, "8e", signed_facts());
    assert!(!a.holds.another_window(&a_board), "premise: A's open takes the pending store");
    let b = open_at();
    let b_board = b.board_references().remove(0);
    let b_signed = session_at(&b, "7d", signed_facts());
    let b_bare = session_at(&b, "9f", bare_facts());
    assert!(b.holds.another_window(&b_board), "premise: B finds the pending lock A's");
    // (1) before (2): the bare session meeting another window.
    let refused = b.call("op", &json!({"session": b_bare, "frame": delete("1")})).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["op"].as_str()), (Some("write_in_bare_session"), Some("delete")), "{refused}");
    let refused = b.call("history.restore", &restore(&b_bare)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("write_in_bare_session"), Some("history.restore")), "{refused}");
    let edit = |session: &str| json!({"session": session, "doc": draft, "old": "a", "new": "b"});
    let refused = b.call("text.replace", &edit(&b_bare)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("write_in_bare_session"), Some("text.replace")), "{refused}");
    let edits = |session: &str| json!({"session": session, "doc": draft, "edits": [{"old": "a", "new": "b"}]});
    let refused = b.call("text.edit", &edits(&b_bare)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("write_in_bare_session"), Some("text.edit")), "{refused}");
    let lines = |session: &str| json!({"session": session, "doc": draft, "first": 2, "before": 1});
    let refused = b.call("text.move", &lines(&b_bare)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("write_in_bare_session"), Some("text.move")), "{refused}");
    let marked = |session: &str| json!({"session": session, "doc": draft});
    let refused = b.call("text.mark", &marked(&b_bare)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("write_in_bare_session"), Some("text.mark")), "{refused}");
    // (2) before (3): another window meeting a stopped node.
    b.set_node_state(NodeState::Stopped);
    let refused = b.call("history.restore", &restore(&b_signed)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("another_window"), Some("history.restore")), "{refused}");
    let refused = b.call("op", &json!({"session": b_signed, "frame": delete("1")})).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["op"].as_str()), (Some("another_window"), Some("delete")), "{refused}");
    let before_the_edit = frames.lock().unwrap().len();
    let refused = b.call("text.replace", &edit(&b_signed)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("another_window"), Some("text.replace")), "{refused}");
    let refused = b.call("text.edit", &edits(&b_signed)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("another_window"), Some("text.edit")), "{refused}");
    let refused = b.call("text.move", &lines(&b_signed)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("another_window"), Some("text.move")), "{refused}");
    let refused = b.call("text.mark", &marked(&b_signed)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["call"].as_str()), (Some("another_window"), Some("text.mark")), "{refused}");
    // The feed thread reads the board's head on its own clock, so a frame
    // counts here where it names the draft, as every read of it does.
    let read: Vec<Value> = frames.lock().unwrap()[before_the_edit..].iter().filter(|frame| frame.to_string().contains(draft)).cloned().collect();
    assert!(read.is_empty(), "each edit's door answers before any read of the draft: {read:?}");
    // The diff writes nothing and asks no write door: from the bare session
    // and from the second window its first read is dialed, and the listener,
    // which answers nothing, is the one refusal it meets.
    let since = "1.0.2.0.67";
    for session in [&b_bare, &b_signed] {
        let before_the_diff = frames.lock().unwrap().len();
        let refused = b.call("text.diff", &json!({"session": session, "doc": draft, "since": since})).unwrap_err().to_value();
        assert_eq!(refused["name"].as_str(), Some("unreachable"), "{refused}");
        let read: Vec<Value> = frames.lock().unwrap()[before_the_diff..].iter().filter(|frame| frame["op"] == "image" && frame["d"] == since).cloned().collect();
        assert_eq!(read.len(), 1, "the diff's first read, the image of `since`, reached the board");
    }
    b.set_node_state(NodeState::Running);
    // (3) before (4): a stopped node meeting a standing line.
    a.set_node_state(NodeState::Stopped);
    let held = a.call("op", &json!({"session": a_session, "frame": delete("1")})).unwrap();
    assert_eq!((held["resp"].as_str(), held["cause"].as_str()), (Some("held"), Some("stopped")), "premise: a line stands held on the draft: {held}");
    let own = frames.lock().unwrap().len();
    let refused = a.call("history.restore", &restore(&a_session)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["op"].as_str()), (Some("stopped"), Some("set_arrangement")), "{refused}");
    let refused = a.call("text.mark", &marked(&a_session)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["op"].as_str()), (Some("stopped"), Some("create_new_document")), "the mark's first write is a mint, which no hold holds: {refused}");
    let under_the_stop = frames.lock().unwrap()[own..].to_vec();
    assert!(under_the_stop.is_empty(), "nothing read or sent under the stop: {under_the_stop:?}");
    // (4): the node running, the line standing — the board takes no write —
    // the restore meets the gate, and nothing of the draft is read.
    a.set_node_state(NodeState::Running);
    let refused = a.call("history.restore", &restore(&a_session)).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["kind"].as_str(), refused["doc"].as_str(), refused["held"].as_u64()), (Some("held_lines"), Some("shell"), Some(draft), Some(1)), "{refused}");
    let read_of_the_draft: Vec<Value> = frames.lock().unwrap()[own..].iter().filter(|f| f["op"] == "doc_metadata" || f["op"] == "set_arrangement").cloned().collect();
    assert!(read_of_the_draft.is_empty(), "the gate answers before any read of the draft: {read_of_the_draft:?}");
    // The listener answers no `/health`: the board's verdict is its silence.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !a.holds.silent(&a_board) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    let held = a.call("op", &json!({"session": a_session, "frame": delete("2")})).unwrap();
    assert_eq!((held["resp"].as_str(), held["cause"].as_str()), (Some("held"), Some("unreachable")), "a burst on the draft is held, never refused: {held}");
    a.shutdown();
    b.shutdown();
}

/// Checks that the guest form refuses every write kind without a dial.
///
/// `WRITE_KINDS` is the wire's twenty write kinds (`docs/wire.md`
/// §Operations; `skep-core`'s `parse_op`), each refused `write_in_guest_form`
/// naming its op while a listener at the named origin counts no connection —
/// the target the form names read first, so a write at a board this shell
/// never issued is `unknown_board` — and a guest read there is dialed, so
/// the listener sees what a dial would be (the mutants that dial first and
/// refuse after, or refuse the write before its target is read).
#[test]
fn the_guest_form_refuses_every_write_kind_of_the_wire_without_a_dial() {
    let mut listed = WRITE_KINDS.to_vec();
    listed.sort_unstable();
    let mut wire = [
        "create_new_document",
        "delegate",
        "register_node",
        "fork",
        "insert",
        "delete",
        "copy",
        "reinstate",
        "rearrange",
        "set_arrangement",
        "edit",
        "version",
        "stage",
        "create_well_known_document",
        "publish",
        "make_link",
        "emit",
        "nullify",
        "assert_sup",
        "edit_link",
    ];
    wire.sort_unstable();
    assert_eq!(listed, wire, "the guest form's write kinds are the wire's");
    let dir = TempDir::new().unwrap();
    let shell = boardless(&dir);
    let (origin, dials) = counting_listener();
    for op in WRITE_KINDS {
        let refused = shell.call("op", &json!({"guest": true, "origin": origin, "frame": {"op": op}})).unwrap_err();
        let v = refused.to_value();
        assert_eq!((refused.name(), v["op"].as_str()), ("write_in_guest_form", Some(op)), "{v}");
    }
    let unknown = shell.call("op", &json!({"guest": true, "board": "b-nowhere", "frame": {"op": "insert"}})).unwrap_err();
    assert_eq!(unknown.name(), "unknown_board", "the target is read before the frame: {unknown}");
    assert_eq!(dials.load(Ordering::SeqCst), 0, "no write in the guest form is dialed");
    let read = shell.call("op", &json!({"guest": true, "origin": origin, "frame": {"op": "doc_metadata", "docs": ["1.0.1.0.1"]}}));
    assert_eq!(read.unwrap_err().name(), "unreachable", "the listener answers nothing");
    let deadline = Instant::now() + Duration::from_secs(5);
    while dials.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(dials.load(Ordering::SeqCst) >= 1, "the listener counts a guest read's dial");
}

/// Checks that the stop abandons a walk waiting on the page.
///
/// `keygen` with no label waits on its device-name box, a public moment; the
/// shell's stop cancels it, and the walk answers `abandoned` (the mutant
/// whose stop cancels no pending moment leaves the walk — and the
/// transport's connection thread with it — waiting for an answer no page
/// will give; the deadline cancels it by hand, so the mutant fails rather
/// than hangs).
#[test]
fn the_stop_abandons_a_walk_waiting_on_the_page() {
    let dir = TempDir::new().unwrap();
    let shell = boardless(&dir);
    let rx = shell.subscribe();
    let (moment, finished, answer) = thread::scope(|s| {
        let walk = s.spawn(|| shell.call("keygen", &json!({})));
        let moment = rx.recv_timeout(Duration::from_secs(5)).ok();
        shell.shutdown();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !walk.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let finished = walk.is_finished();
        if let Some(id) = moment.as_ref().and_then(|m| m.data["id"].as_str()) {
            let _ = shell.cancel(id);
        }
        (moment, finished, walk.join().unwrap())
    });
    assert_eq!(moment.map(|m| m.data["kind"].clone()), Some(json!("label")), "the walk waited on its device-name box");
    assert!(finished, "the stop left the walk waiting on the page");
    assert_eq!(answer.unwrap_err().name(), "abandoned");
}

/// Checks that a walk begun after the stop asks the page nothing.
///
/// The stop closes the moment table, so `keygen` with no label — its
/// device-name box a public moment — is abandoned at once, no `moment` event
/// sent (the mutant whose stop drains the table and leaves it open enters
/// the box and waits on a page that will never answer; the deadline cancels
/// it by hand, so the mutant fails rather than hangs).
#[test]
fn a_walk_begun_after_the_stop_asks_the_page_nothing() {
    let dir = TempDir::new().unwrap();
    let shell = boardless(&dir);
    let rx = shell.subscribe();
    shell.shutdown();
    let (finished, moments, answer) = thread::scope(|s| {
        let walk = s.spawn(|| shell.call("keygen", &json!({})));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !walk.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let finished = walk.is_finished();
        let moments: Vec<Event> = rx.try_iter().filter(|e| e.name == EventName::Moment).collect();
        for id in moments.iter().filter_map(|m| m.data["id"].as_str()) {
            let _ = shell.cancel(id);
        }
        (finished, moments, walk.join().unwrap())
    });
    assert!(finished, "a walk begun after the stop waited on the page");
    assert!(moments.is_empty(), "a moment after the stop crossed to the page: {moments:?}");
    assert_eq!(answer.unwrap_err().name(), "abandoned");
}

/// Checks that a `select` matching two keys, or none, is refused by its name.
///
/// Two keys under one label answer `ambiguous`, naming each match by its
/// fingerprint and label; a label of no key answers `not_found`, naming it
/// (the mutants that read either as the store's own fault,
/// `store_unreadable`, or list every key for a select that names none).
#[test]
fn a_select_of_two_keys_or_none_is_refused_by_its_name() {
    let dir = TempDir::new().unwrap();
    let shell = boardless(&dir);
    let fingerprints: Vec<Value> = (0..2).map(|_| shell.call("keygen", &json!({"label": "phone"})).unwrap()["fingerprint"].clone()).collect();
    let refused = shell.call("fingerprint", &json!({"select": "phone"})).unwrap_err().to_value();
    let matches = refused["matches"].as_array().cloned().unwrap_or_default();
    assert_eq!((refused["name"].as_str(), matches.len()), (Some("ambiguous"), 2), "{refused}");
    assert!(matches.iter().all(|m| m["label"] == "phone" && fingerprints.contains(&m["fingerprint"])), "each match named by its key: {refused}");
    let refused = shell.call("fingerprint", &json!({"select": "a-label-of-no-key"})).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["select"].as_str()), (Some("not_found"), Some("a-label-of-no-key")), "{refused}");
}

/// Checks that a label refused at the box is `empty_label` naming its cause.
///
/// It is `empty_label` over AUTH-1.24's whole domain, naming its `cause`: an
/// empty label, one holding a line break and one a byte past the bound, each
/// refused with no key written — and a label at the bound exactly taken (the
/// mutants that name a line break or a long label another refusal, drop the
/// `cause`, or write a key for a label the box refuses).
#[test]
fn a_label_refused_at_the_box_is_empty_label_naming_its_cause() {
    let dir = TempDir::new().unwrap();
    let shell = boardless(&dir);
    for (label, cause) in [(String::new(), "a name is required"), ("a\nb".to_string(), "line break"), ("x".repeat(129), "129 bytes")] {
        let refused = shell.call("keygen", &json!({"label": label})).unwrap_err().to_value();
        assert_eq!(refused["name"], "empty_label", "{label:?}: {refused}");
        assert!(refused["cause"].as_str().is_some_and(|c| c.contains(cause)), "{label:?}: the refusal names its cause: {refused}");
    }
    assert!(shell.call("fingerprint", &json!({})).unwrap().as_array().unwrap().is_empty(), "no key is written for a label the box refuses");
    assert!(shell.call("keygen", &json!({"label": "x".repeat(128)})).is_ok(), "a label at the bound exactly is taken");
}

/// Checks that a face about a file crosses as its words, its path on `Talk`.
///
/// The key store's faces and a walk's that name a file or a directory —
/// `recover` over a store with no device key (`halt`), `fingerprint` over a
/// `keys/` file that is no key (`store_unreadable`), `keygen` into a
/// `keys/` directory that takes no file (`store_unwritable`) — keep their
/// names and cross as their three words, nothing of the store in the value,
/// and each call says the path on `Talk` under its name (§4b.3; SP-15: the
/// mutant that renders a face's path, or the library's that puts it back in
/// the words, hands the page the store's location; the one that drops the
/// line leaves the file the act names said nowhere).
#[test]
fn a_face_about_a_file_crosses_as_its_words_and_its_path_is_said_on_talk() {
    let dir = TempDir::new().unwrap();
    let store = dir.path().join("store");
    let (shell, lines) = open_shell(&nowhere(), &store, SessionMode::Bare { principal: 1 });
    let board = shell.board_references().remove(0);
    let store_text = store.display().to_string();
    let crossed = |call: &str, args: Value, name: &str, path: &Path| {
        let refused = shell.call(call, &args).unwrap_err();
        let v = refused.to_value();
        assert_eq!((refused.name(), v["kind"].as_str()), (name, Some("halt")), "{call}: {v}");
        assert!(!v.to_string().contains(&store_text), "{call}: the store's location crossed: {v}");
        let said = lines.lock().unwrap().iter().any(|l| l.starts_with(&format!("{call}: {name}: ")) && l.contains(&format!("\n  path: {}", path.display())));
        assert!(said, "{call}: the path said on Talk: {:?}", lines.lock().unwrap());
    };
    crossed("recover", json!({"board": board}), "halt", &store);
    let keys = store.join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let stray = keys.join("stray.key");
    std::fs::write(&stray, b"not a key file").unwrap();
    crossed("fingerprint", json!({}), "store_unreadable", &stray);
    std::fs::remove_file(&stray).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o500)).unwrap();
        crossed("keygen", json!({"label": "k"}), "store_unwritable", &keys);
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    shell.shutdown();
}

/// Checks that the signed mode's check before serving names a keyless store.
///
/// It is `no_key` under the signed mode, the board's mode read for the face
/// alone — a board nothing answers at taken as unclaimed — and, under the
/// bare mode, `Ok` with no key, its sessions signing nothing (the mutant
/// that answers a keyless signed check `Ok` serves a signed page that can
/// sign nothing).
#[test]
fn the_signed_modes_check_names_a_keyless_store() {
    let dir = TempDir::new().unwrap();
    let (signed, _) = open_shell(&nowhere(), &dir.path().join("signed"), SessionMode::Signed { principal: 1 });
    assert_eq!(signed.check_signed_key().unwrap_err().name(), "no_key");
    let (bare, _) = open_shell(&nowhere(), &dir.path().join("bare"), SessionMode::Bare { principal: 1 });
    assert!(bare.check_signed_key().unwrap().is_empty(), "the bare mode's sessions sign nothing");
}

/// Checks that a search or a listing after the stop answers `feed_stopped`.
///
/// It answers at once: the board's feed thread is joined, its handle's send
/// meets no receiver, and the call is refused — never a panic at the send,
/// never a wait. The mutant that unwraps the send panics the transport's
/// connection thread.
#[test]
fn a_search_or_a_listing_after_the_stop_answers_feed_stopped() {
    let dir = TempDir::new().unwrap();
    let (shell, _) = open_shell(&nowhere(), &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let board = shell.board_references().remove(0);
    shell.shutdown();
    let started = Instant::now();
    let refused = shell.call("search", &json!({"guest": true, "board": board, "query": "x"})).unwrap_err();
    assert_eq!(refused.name(), "feed_stopped", "{refused}");
    let refused = shell.call("places", &json!({"guest": true, "board": board})).unwrap_err();
    assert_eq!(refused.name(), "feed_stopped", "{refused}");
    assert!(started.elapsed() < Duration::from_secs(1), "answered at once, not after {:?}", started.elapsed());
}

/// Checks that every day is dated as the calendar counts it.
///
/// It runs `civil_date` over every day from 1970-01-01 through 2400-12-31,
/// at its first second and at its last, against a day-by-day count with the
/// Gregorian leap rule spelled out — the date an anchor box's default label
/// carries, which AUTH-5.42 makes permanent (the mutants in the algorithm's
/// constants, its month fold or its year carry misdate some day of the four
/// centuries).
#[test]
fn every_day_is_dated_as_the_calendar_counts_it() {
    let leap = |year: u64| (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let mut day = 0u64;
    for year in 1970..=2400u64 {
        for month in 1..=12u64 {
            let days = match month {
                2 if leap(year) => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            for date in 1..=days {
                let counted = format!("{year:04}-{month:02}-{date:02}");
                assert_eq!(civil_date(day * 86_400), counted, "the first second of day {day}");
                assert_eq!(civil_date(day * 86_400 + 86_399), counted, "the last second of day {day}");
                day += 1;
            }
        }
    }
}
