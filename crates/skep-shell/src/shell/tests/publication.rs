//! The publication family (`client.md` §4b.1's four rows, §4b.2's event),
//! and the read of a draft's standing beside it.
//!
//! The suite checks the rules the shell alone keeps, with no daemon behind
//! it — a `publish` frame through `op` refused as a call before any dial,
//! the unholdable writes — the mint among them — refused under a stopped
//! node and under halted writes and `unreachable` not of the set, the merge
//! rows refused under the same holds before any read, `count` and `confirm`
//! with no panel `no_panel`, `cancel` idempotent, a bare session refused at
//! `open`, and the row's own members read before the session, a `base`
//! among them read by nothing — and, against the real daemon, the family
//! end to end: the panel over a draft with a notes link and a read-with set,
//! the count as a row flips, the confirm acknowledged with its two events
//! and the feed row naming the member and the homes, its drafts copy the
//! session that confirmed it, the second open inert,
//! the fold — a note left off at version 1 unchanged since it at the next
//! open, P3 not standing over its compact row, a note made since news —
//! the document's own links on the words a shot re-inserts, one standing P3
//! alone and an edition claim counted never,
//! the stopped node refusing the confirm before it composes, a held line of
//! the rendering draft or of a draft `also` names refusing it `held_lines`
//! until the line clears, the mint form with its claim, and
//! `claim_refused` crossing as answered with the board unmoved; the family's
//! other drafts re-minted as the document's own; and the draft's base, the
//! board's record read on any device (B3-S10) — a draft staged through
//! `stage` publishing from the base the board recorded, a draft minted by
//! `fork` alone refused `base_unrecorded` with its reason, a draft behind
//! the head told `behind` and landing its daughter from a second shell, a
//! draft the board records no base for refused `base_unrecorded`, and a
//! publication that only removes words leaving the next landing after the
//! version it made; and the base's standing (D4 (a)+(b′), (d)) — the
//! family left behind off the shell's own list, a first draft told
//! `superseded_first` once version 1 stands and landing beside it as its
//! daughter, a sibling's shot landing while a panel stands re-stated at the
//! confirm, nothing sent, and version 1 landing while a first draft's panel
//! stands re-stated `superseded_first`, the daughter landing next; and THE
//! MOVED BASE (D4 (b′); skep #934) — a base another publication of the draft
//! moved re-stated `base` at an unmoved standing and the next confirm
//! sending against it, a base moved by its extent alone re-stated, a panel
//! of the whole draft re-taking the draft, a held selection the draft has
//! wholly left refused `selection_not_arranged`, nothing sent; and the
//! standing read alone (skep #864) — a draft's base, standing, head and
//! family told with no panel composed or disturbed, its head moved and
//! re-stated, its read at a second window; and the shell's own lists, of the
//! person's account exactly — a sub-account's draft on the base never in
//! the family left behind, and a sub-account's home, the claim's agent
//! space's among them, no `read_with` key and no destination; and the re-open
//! in the form a panel holds (skep #979) — an open in another form refused
//! `other_panel`, nothing read and every panel as it stood, each member a
//! re-open passes compared and one left out the panel's own, and the same
//! open after a `restated` confirm re-opening the panel. Every draft a
//! cell publishes into a document is staged through `stage`, the one frame
//! that copies its source and records its base.

use skep_client::address::{account_of, doc_1_of, document_of, first_child};
use skep_client::board::{frames, Health, Opened, SessionBody};
use skep_client::store::{FileStore, KeyId, KeyStore};

use super::*;
use crate::sessions::{Facts, Open};

/// Returns a signed session's facts: a key that signs nothing here.
pub(super) fn signed_facts(principal: u64) -> Facts {
    let fingerprint = skep_identity::Fingerprint::parse_hex(&"5a".repeat(32)).unwrap();
    Facts { principal, account: Some(format!("1.0.{principal}")), kind: SessionKind::Signed { fingerprint, set_account: format!("1.0.{principal}") } }
}

/// Registers a session of `facts` at the shell's first board: its reference.
pub(super) fn register(shell: &Shell, token: &str, facts: Facts) -> String {
    let board = shell.board_references().remove(0);
    let open = Open { token: Token::parse(&token.repeat(16)).unwrap(), facts, opened_at: 0 };
    shell.sessions.register(&shell.boards[0], open, &mut shell.feed(&board)).reference.clone()
}

/// Returns a made-up token of a service's, put together as the test runs.
pub(super) fn a_token() -> String {
    ["gh", "p_", &"a1B2c3D4e5F6".repeat(3)].concat()
}

/// Returns what the check for secrets says of a text that holds one.
pub(super) fn stopped() -> skep_client::leak_gate::Stopped {
    use skep_client::leak_gate::{look, Matter, OwnSecrets};
    look(Matter::of_text("a page", a_token().as_bytes(), &OwnSecrets::none())).expect_err("a secret in it")
}

/// Checks that a `publish` frame through `op` is refused as a call (§4b.1).
///
/// Under a signed session the frame is refused `publish_is_a_call` naming
/// its op, after the bare check — a bare session's is `write_in_bare_session`
/// first — and before any dial: a listener at the board records no frame
/// (the mutant that dials the page's publish sends a request the page
/// composed, which S-35 (a) forbids; the one that checks the publish ahead
/// of the bare check tells a keyless session a publication is a call).
#[test]
fn a_publish_frame_through_op_is_refused_as_a_call_before_any_dial() {
    let dir = TempDir::new().unwrap();
    let (origin, frames) = super::door::recording_listener();
    let (shell, _) = open_shell(&origin, &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let signed = register(&shell, "8e", signed_facts(2));
    let bare = register(&shell, "9f", Facts { principal: 1, account: Some("1.0.1".into()), kind: SessionKind::Bare });
    let publish = json!({"op": "publish", "doc": "1.0.2.0.1", "draft": "1.0.2.0.64", "ispans": []});
    let refused = shell.call("op", &json!({"session": signed, "frame": publish})).unwrap_err();
    let v = refused.to_value();
    assert_eq!((refused.name(), v["kind"].as_str(), v["op"].as_str()), ("publish_is_a_call", Some("shell"), Some("publish")), "{v}");
    let at_form = shell.call("op", &json!({"session": signed, "frame": {"at": 5, "frame": publish}})).unwrap_err();
    assert_eq!(at_form.name(), "publish_is_a_call", "the /op-at form too: {at_form}");
    assert_eq!(shell.call("op", &json!({"session": bare, "frame": publish})).unwrap_err().name(), "write_in_bare_session", "the bare check first");
    // A read under the signed session is dialed, so the listener sees what a
    // dial would be, and no publish among the frames it recorded.
    let read = json!({"op": "doc_metadata", "docs": ["1.0.2.0.1"]});
    assert_eq!(shell.call("op", &json!({"session": signed, "frame": read})).unwrap_err().name(), "unreachable");
    let recorded = frames.lock().unwrap().clone();
    assert!(recorded.iter().all(|f| f["op"] != "publish") && recorded.contains(&read), "no publish reached the board: {recorded:?}");
}

/// Checks that the unholdable writes are refused under a standing hold at
/// the shell's one write door, the mint among them (skep #868).
///
/// With the own node stopped, each of `create_new_document`, `fork`,
/// `version`, `stage`, `set_arrangement`, `make_link`, `nullify` and
/// `edit_link` through `op` is refused `stopped` naming its op and dialed
/// never (`publish` is refused as a call ahead of it); with the writes
/// halted — the feed's last `/health` read noted `writes.halted` true — the
/// same writes are refused `halted`, the mint among them, dialed never; a
/// write outside the set — an `emit` — is dialed as it dials under either
/// hold; and with the node running and the writes going, the same writes
/// at a board that does not answer meet the dial's own `unreachable`, never
/// a hold's cause (§3c.4: "`unreachable` not of this set"). The listener
/// keeps the shell's own frames too — the feed thread's `H.1` read at its
/// consumer's open, at the thread's start and at the session's widen — so
/// each count is measured from the frames standing once a call the feed
/// thread answers behind the widen has returned (skep #752). A count, never
/// a filter by op: a mutant that dials one of the set under the stop puts
/// the attest's `H.1` read on the listener, never the write's own op; the
/// mutant that leaves the mint out of the set dials it under the stop and
/// answers `unreachable`, a network fault's face for a stopped notebook.
#[test]
fn the_unholdable_writes_are_refused_under_a_stopped_node_and_unreachable_is_not_of_the_set() {
    let dir = TempDir::new().unwrap();
    let (origin, frames) = super::door::recording_listener();
    let (talk, _) = talk();
    let mut opts = ShellOptions::new(vec![Origin::parse(&origin).unwrap()], dir.path().join("store"), SessionMode::Bare { principal: 1 }, talk);
    opts.own_node = Some(Origin::parse(&origin).unwrap());
    let shell = Shell::open(opts);
    let board = shell.board_references().remove(0);
    let session = register(&shell, "8e", signed_facts(2));
    // The shell's own reads land first: the widen the register sent and this
    // listing are two commands on the feed thread's one channel, in that
    // order, so the listing's answer — pure local where no index opened —
    // means the widen's `H.1` read is done and recorded. The frames standing
    // then are the shell's own, the count the stop is measured from.
    shell.call("places", &json!({"guest": true, "board": board})).unwrap();
    let own = frames.lock().unwrap().len();
    let writes = [
        json!({"op": "create_new_document", "account": "1.0.2"}),
        json!({"op": "fork", "published": true}),
        json!({"op": "version", "d_src": "1.0.2.0.1"}),
        json!({"op": "stage", "from": "1.0.2.0.1"}),
        json!({"op": "set_arrangement", "doc": "1.0.2.0.1", "changes": [{"at": {"subspace": "1", "ordinal": "1"}, "width": "1", "ispans": [{"origin": "1.0.2.0.1", "i_start": "1.0.2.0.1.0.1.1", "width": "1"}]}], "as_of": 1}),
        json!({"op": "make_link", "home": "1.0.2.0.1", "from": {"addrs": ["1.0.2.0.1"]}, "to": {"addrs": []}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}}),
        json!({"op": "nullify", "home": "1.0.2.0.1", "target": "1.0.2.0.1.0.2.1"}),
        json!({"op": "edit_link", "original": "1.0.2.0.1.0.2.1", "d_s": "1.0.2.0.1", "d_a": "1.0.2.0.1", "successor": {"from": {"addrs": []}, "to": {"addrs": []}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}}}),
    ];
    let outside = json!({"op": "emit", "home": "1.0.2.0.1", "from": {"addrs": ["1.0.2.0.1"]}, "to": {"addrs": []}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}});
    let halted = |halted: bool| Health { body: json!({"writes": {"halted": halted}}), raw: Vec::new() };
    for (cause, stand) in [("stopped", NodeState::Stopped), ("halted", NodeState::Running)] {
        shell.set_node_state(stand);
        if cause == "halted" {
            shell.holds.note_health(&board, &halted(true));
        }
        let standing = frames.lock().unwrap().len();
        for frame in &writes {
            let refused = shell.call("op", &json!({"session": session, "frame": frame})).unwrap_err();
            let v = refused.to_value();
            assert_eq!((refused.name(), v["kind"].as_str(), v["op"].as_str()), (cause, Some("shell"), frame["op"].as_str()), "{cause}: {v}");
        }
        let under_the_hold = frames.lock().unwrap()[standing..].to_vec();
        assert!(under_the_hold.is_empty(), "{cause}: nothing of the set is dialed under the hold: {under_the_hold:?}");
        assert_eq!(shell.call("op", &json!({"session": session, "frame": outside})).unwrap_err().name(), "unreachable", "{cause}: a write outside the set dials as it dials");
    }
    shell.holds.note_health(&board, &halted(false));
    for frame in &writes {
        let refused = shell.call("op", &json!({"session": session, "frame": frame})).unwrap_err();
        assert_eq!(refused.name(), "unreachable", "{}: the dial fails as it fails, no hold's cause: {refused}", frame["op"]);
    }
    // Under the running node each write dials — a signed session's first
    // reads the board's `H.1` for its attest, which is what the listener
    // records of a write it never answers.
    let dialed = frames.lock().unwrap()[own..].to_vec();
    assert!(dialed.len() >= 10, "the two emits and the eight writes under the running node reached the listener: {dialed:?}");
}

/// Checks that the merge rows are refused under a standing hold before any
/// read, with no daemon behind the shell (skep #850).
///
/// `merge.compose` and `merge.withdraw` — the two rows that stand with no
/// composition — under the own node stopped are refused `stopped` naming the
/// op their first write dials: `stage` for a composition naming no `into`,
/// which may stage a fresh draft, `set_arrangement` for one naming it and
/// for the withdrawal; with the writes halted — the feed's last `/health`
/// read noted `writes.halted` true — `halted` naming the same; and nothing
/// reaches the board: the listener keeps no frame past the shell's own,
/// measured as the cell above measures them. The node running and the
/// writes going, the same calls read first and meet the board's silence,
/// `unreachable`, the composition's `in_claims` read and the withdrawal's
/// `doc_metadata` on the listener (the mutant that asks no hold at a merge
/// row reads under the stop and answers `unreachable`, the board's verdict
/// in the hold's place; the one that asks it under the wrong op misnames
/// the write). `merge.land` and `merge.undo` with nothing composed answer
/// `no_merge` before the door, pinned beside the rows' members; their door
/// is pinned against the daemon
/// (`merge::the_merge_rows_are_refused_under_a_stopped_node_and_a_poisoned_path_with_nothing_dialed`).
#[test]
fn the_merge_rows_are_refused_under_a_standing_hold_before_any_read() {
    let dir = TempDir::new().unwrap();
    let (origin, frames) = super::door::recording_listener();
    let (talk, _) = talk();
    let store = dir.path().join("store");
    let mut opts = ShellOptions::new(vec![Origin::parse(&origin).unwrap()], store.clone(), SessionMode::Bare { principal: 1 }, talk);
    opts.own_node = Some(Origin::parse(&origin).unwrap());
    let shell = Shell::open(opts);
    let board = shell.board_references().remove(0);
    // A key in the store, so the hand is admitted and the running case reads.
    let KeyId(fingerprint) = FileStore::open(&store).generate(None).unwrap();
    let session = register(&shell, "8e", Facts { principal: 2, account: Some("1.0.2".into()), kind: SessionKind::Signed { fingerprint, set_account: "1.0.2".into() } });
    shell.call("places", &json!({"guest": true, "board": board})).unwrap();
    let own = frames.lock().unwrap().len();
    let rows = [
        ("merge.compose", json!({"session": session, "doc": "1.0.2.0.1", "alternative": "1.0.2.0.1.1.1"}), "stage"),
        ("merge.compose", json!({"session": session, "doc": "1.0.2.0.1", "alternative": "1.0.2.0.1.1.1", "into": "1.0.2.0.66"}), "set_arrangement"),
        ("merge.withdraw", json!({"session": session, "draft": "1.0.2.0.66"}), "set_arrangement"),
    ];
    let halted = |halted: bool| Health { body: json!({"writes": {"halted": halted}}), raw: Vec::new() };
    for (cause, stand) in [("stopped", NodeState::Stopped), ("halted", NodeState::Running)] {
        shell.set_node_state(stand);
        if cause == "halted" {
            shell.holds.note_health(&board, &halted(true));
        }
        let standing = frames.lock().unwrap().len();
        for (call, args, op) in &rows {
            let refused = shell.call(call, args).unwrap_err();
            let v = refused.to_value();
            assert_eq!((refused.name(), v["kind"].as_str(), v["op"].as_str()), (cause, Some("shell"), Some(*op)), "{cause}: {call} {args}: {v}");
        }
        let under_the_hold = frames.lock().unwrap()[standing..].to_vec();
        assert!(under_the_hold.is_empty(), "{cause}: nothing read or sent under the hold: {under_the_hold:?}");
    }
    shell.holds.note_health(&board, &halted(false));
    for (call, args, _) in &rows {
        let refused = shell.call(call, args).unwrap_err();
        assert_eq!(refused.name(), "unreachable", "{call}: the hold lifted, the reads dial: {refused}");
    }
    let dialed = frames.lock().unwrap()[own..].to_vec();
    assert!(dialed.iter().any(|f| f["op"] == "in_claims") && dialed.iter().any(|f| f["op"] == "doc_metadata"), "the composition's and the withdrawal's reads reached the board: {dialed:?}");
}

/// Checks that a confirm over a held line of the rendering draft, or of a
/// draft `also` names, is refused `held_lines` and goes out once the line
/// clears, against the daemon (§3c.4, THE HELD-LINES GATE; skep #849).
///
/// D publishes E.1; A, staged from D, opens its panel naming D among
/// `also`. A burst on A at a far ordinal is refused `out_of_bounds` and
/// held, a refused ispan awaiting the person's act: `publication.confirm` is
/// refused `held_lines` naming A and the one line, the board's position
/// unmoved and the panel's `refused` event naming the arm; the burst dropped,
/// a refused ispan on D — the draft `also` names, whose words the shot
/// re-mints — refuses the confirm `held_lines` naming D; that burst dropped,
/// the confirm goes out, E.2 acknowledged (the mutant that gates the
/// rendering draft alone sends the shot over D's held line, re-windowing D
/// under words the board never kept; the one that counts the lines of every
/// document names a count the draft does not hold).
#[test]
fn a_confirm_over_a_held_line_of_the_rendering_draft_or_of_a_draft_also_names_is_refused_held_lines_until_it_clears() {
    let (g, edition, d) = staged_ground("the quick brown fox");
    g.call("publication.open", json!({"session": g.session, "draft": d, "doc": edition, "readable_drafts": [d], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let first = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(first["member"].as_str(), Some(format!("{edition}.1").as_str()), "{first}");
    g.op(json!({"op": "insert", "doc": d, "at": {"subspace": "1", "ordinal": "20"}, "values": [" again"], "as_of": g.position()}));
    let staged = g.op(skep_client::board::frames::stage(&d, None));
    let a = staged["addr"].as_str().expect("an ack_addr").to_string();
    g.op(json!({"op": "insert", "doc": a, "at": {"subspace": "1", "ordinal": "26"}, "values": [" more"], "as_of": staged["at"]}));
    g.call("publication.open", json!({"session": g.session, "draft": a, "doc": edition, "also": [d], "readable_drafts": [a, d], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let states_before = g.states().len();
    // A refused ispan on a draft: a burst past its head, `out_of_bounds`.
    let refused_burst = |doc: &str| -> u64 {
        let held = g.op(json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": "900000"}, "values": ["r"], "as_of": g.position()}));
        assert!(held["resp"] == "held" && held["cause"].as_str().is_some_and(|c| c.starts_with("out_of_bounds")), "premise: a refused ispan stands on {doc}: {held}");
        held["held"].as_u64().unwrap()
    };
    let drop = |k: u64| g.call("resolve", json!({"session": g.session, "held": k, "act": "drop"})).unwrap_or_else(|r| panic!("{r}"));
    for (which, doc) in [("the rendering draft", &a), ("the draft `also` names", &d)] {
        let k = refused_burst(doc);
        let before = g.position();
        let refused = g.call("publication.confirm", json!({"session": g.session})).unwrap_err();
        let v = refused.to_value();
        assert_eq!((refused.name(), v["kind"].as_str(), v["doc"].as_str(), v["held"].as_u64()), ("held_lines", Some("shell"), Some(doc.as_str()), Some(1)), "{which}: {v}");
        assert_eq!(g.position(), before, "{which}: nothing sent");
        drop(k);
        assert!(g.call("held", json!({"session": g.session})).unwrap().as_array().unwrap().is_empty(), "{which}: the ispan dropped");
    }
    let refused_events: Vec<Value> = g.seen.lock().unwrap().iter().filter(|e| e.name == EventName::Publication && e.data["state"] == "refused").map(|e| e.data.clone()).collect();
    assert_eq!(refused_events.len(), 2, "each refusal said once on the panel: {refused_events:?}");
    assert!(refused_events.iter().all(|e| e["arm"] == "held_lines" && e["draft"] == a), "the event names the arm and the panel's draft: {refused_events:?}");
    assert_eq!(g.states().len(), states_before + 2, "no other publication event between: {:?}", g.states());
    // The lines gone, the shot goes out.
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("the lines gone, the confirm goes out: {r}"));
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str()), (Some("acknowledged"), Some(format!("{edition}.2").as_str())), "{acked}");
}

/// Checks the family's answers where no panel stands, and the row's members.
///
/// `count` and `confirm` with no panel under the session's board and
/// principal answer `no_panel`; `cancel` answers `{}` twice and says no
/// `publication` event; `open` reads its own members before the session —
/// `draft` missing, neither `doc` nor `mint`, both — each `malformed_args`
/// naming the member, and a bare session is refused `write_in_bare_session`
/// naming the call, since a publication is a write and the keyless session
/// reads alone. `standing` and `price`, which write nothing, read their
/// members first likewise and refuse the keyless session by their own names.
#[test]
fn no_panel_cancel_is_idempotent_and_the_rows_read_their_members_first() {
    let dir = TempDir::new().unwrap();
    let (shell, _) = open_shell(&super::door::nowhere(), &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let rx = shell.subscribe();
    let signed = register(&shell, "8e", signed_facts(2));
    let bare = register(&shell, "9f", Facts { principal: 1, account: Some("1.0.1".into()), kind: SessionKind::Bare });
    for call in ["publication.count", "publication.confirm"] {
        let refused = shell.call(call, &json!({"session": signed})).unwrap_err();
        let v = refused.to_value();
        assert_eq!((refused.name(), v["session"].as_str()), ("no_panel", Some(signed.as_str())), "{call}: {v}");
    }
    assert_eq!(shell.call("publication.cancel", &json!({"session": signed})).unwrap(), json!({}));
    assert_eq!(shell.call("publication.cancel", &json!({"session": signed})).unwrap(), json!({}), "idempotent");
    assert!(rx.try_iter().all(|e| e.name != EventName::Publication), "no panel dropped, nothing said");
    let what = |args: Value| {
        let refused = shell.call("publication.open", &args).unwrap_err();
        let v = refused.to_value();
        assert_eq!(refused.name(), "malformed_args", "{args}: {v}");
        v["what"].as_str().unwrap().to_string()
    };
    assert_eq!(what(json!({"session": signed, "doc": "1.0.2.0.1"})), "draft");
    assert_eq!(what(json!({"session": signed, "draft": "1.0.2.0.64"})), "doc or mint");
    assert_eq!(what(json!({"session": signed, "draft": "1.0.2.0.64", "doc": "1.0.2.0.1", "mint": "1.0.2"})), "mint");
    assert_eq!(what(json!({"session": "s-gone", "draft": "1.0.2.0.64", "doc": "1.0.2.0.1", "claim": "yes"})), "claim", "the members before the session");
    assert_eq!(what(json!({"session": signed, "draft": "1.0.2.0.64", "doc": "1.0.2.0.1", "selection": [{"origin": "1.0.2.0.64", "i_start": 1, "width": 0}]})), "selection", "an ispan of no width");
    let stale = shell.call("publication.open", &json!({"session": "s-gone", "draft": "1.0.2.0.64", "doc": "1.0.2.0.1"})).unwrap_err();
    assert_eq!(stale.name(), "session_ended");
    let keyless = shell.call("publication.open", &json!({"session": bare, "draft": "1.0.1.0.64", "doc": "1.0.1.0.1"})).unwrap_err();
    assert_eq!((keyless.name(), keyless.to_value()["call"].as_str()), ("write_in_bare_session", Some("publication.open")), "{keyless}");
    // The standing read's own members, before the session, and its bare
    // session refused by name before any dial — the page keys the keyless
    // line to that name (skep #864).
    let what = |args: Value| {
        let refused = shell.call("publication.standing", &args).unwrap_err();
        let v = refused.to_value();
        assert_eq!(refused.name(), "malformed_args", "{args}: {v}");
        v["what"].as_str().unwrap().to_string()
    };
    assert_eq!(what(json!({"session": signed, "doc": "1.0.2.0.1"})), "draft");
    assert_eq!(what(json!({"session": signed, "draft": "1.0.2.0.64"})), "doc", "doc is required: a draft's base does not say which chain it joins");
    assert_eq!(what(json!({"session": "s-gone", "draft": "1.0.2.0.64", "doc": "1.0.2.0.1", "also": ["1.0.2.0.64"]})), "also", "the draft named among also, before the session");
    assert_eq!(what(json!({"session": signed, "draft": "1.0.2.0.64", "doc": "1.0.2.0.1", "also": ["1.0.2.0.65", "1.0.2.0.65"]})), "also", "a repeat");
    let stale = shell.call("publication.standing", &json!({"session": "s-gone", "draft": "1.0.2.0.64", "doc": "1.0.2.0.1"})).unwrap_err();
    assert_eq!(stale.name(), "session_ended");
    let keyless = shell.call("publication.standing", &json!({"session": bare, "draft": "1.0.1.0.64", "doc": "1.0.1.0.1"})).unwrap_err();
    assert_eq!((keyless.name(), keyless.to_value()["call"].as_str()), ("write_in_bare_session", Some("publication.standing")), "{keyless}");
    assert!(rx.try_iter().all(|e| e.name != EventName::Publication), "a refused standing read says nothing");
    // The price's own members before the session, in both its forms, and
    // its bare session refused by name: the read's door, as the standing's.
    let what = |args: Value| {
        let refused = shell.call("publication.price", &args).unwrap_err();
        let v = refused.to_value();
        assert_eq!(refused.name(), "malformed_args", "{args}: {v}");
        v["what"].as_str().unwrap().to_string()
    };
    assert_eq!(what(json!({"session": signed, "doc": "1.0.2.0.1"})), "draft");
    assert_eq!(what(json!({"session": signed, "draft": "1.0.2.0.64"})), "doc or mint");
    assert_eq!(what(json!({"session": "s-gone", "draft": "1.0.2.0.64", "doc": "1.0.2.0.1", "answers": {"0.0": 7}})), "answers", "the count's members before the session");
    assert_eq!(what(json!({"session": "s-gone", "draft": "1.0.2.0.64", "doc": "1.0.2.0.1", "switches": {"destinations": 7}})), "switches.destinations");
    for form in [json!({"draft": "1.0.2.0.64", "doc": "1.0.2.0.1"}), json!({"ispans": [], "doc": "1.0.2.0.1"})] {
        let with = |session: &str| {
            let mut args = form.clone();
            args["session"] = Value::from(session);
            shell.call("publication.price", &args).unwrap_err()
        };
        assert_eq!(with("s-gone").name(), "session_ended", "{form}");
        let keyless = with(&bare);
        assert_eq!((keyless.name(), keyless.to_value()["call"].as_str()), ("write_in_bare_session", Some("publication.price")), "{form}: {keyless}");
    }
    assert!(rx.try_iter().all(|e| e.name != EventName::Publication), "a refused price says nothing");
}

/// The signed shell over a claimed board, its own node the board: the
/// shell, the events seen, the board's and a signed session's references.
///
/// The merge family's suite (`tests/merge.rs`) stands on the same ground.
pub(super) struct Ground {
    /// The position of the newest report of a merge's gaps that each session was told.
    reported: Mutex<std::collections::BTreeMap<String, u64>>,
    pub(super) shell: Shell,
    pub(super) seen: Arc<Mutex<Vec<Event>>>,
    pub(super) board: String,
    pub(super) session: String,
    /// The newest statement of a publication that each session was told
    /// ([`Ground::call`]).
    said: Mutex<std::collections::BTreeMap<String, String>>,
}

pub(super) fn ground(dir: &TempDir, sd: &Skepd) -> Ground {
    ground_under(dir, sd, ArmConfig::default())
}

/// Returns the [`ground`] over a daemon of its own and a published edition.
pub(super) fn published_ground() -> (OverDaemon<Ground>, String) {
    let g = over_daemon(ground);
    let edition = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    (g, edition)
}

/// Returns the [`published_ground`] and a draft staged from its edition.
///
/// The draft holds `text` at its head (`Ground::staged`).
pub(super) fn staged_ground(text: &str) -> (OverDaemon<Ground>, String, String) {
    let (g, edition) = published_ground();
    let draft = g.staged(&edition, text);
    (g, edition, draft)
}

/// [`ground`] with its shell opened under `arm`: `ArmConfig::Refuse` for a
/// shell with no person present, as an agent's client opens it.
pub(super) fn ground_under(dir: &TempDir, sd: &Skepd, arm: ArmConfig) -> Ground {
    let store = dir.path().join("store");
    claim_board(&format!("http://127.0.0.1:{}", sd.port()), &store);
    open_ground(sd, &store, arm, 1)
}

/// A SECOND DEVICE's ground over the board `ground` claimed: a fresh signed
/// shell over a data directory of its own, holding the claim's key and its
/// binding and no index, held store or panel of the first's.
///
/// One shell per data directory (§3c.3): a second shell over the first's
/// own directory reads alone at a board whose held store the first holds.
pub(super) fn second_device(dir: &TempDir, sd: &Skepd) -> Ground {
    open_ground(sd, &copied_store(dir, "second-device"), ArmConfig::default(), 1)
}

/// THE AGENT's ground over the board `claimant` claimed: a signed shell
/// with no person present (`ArmConfig::Refuse`), as `skep-mcp` opens it,
/// acting as the claim's agent space (`1.0.1.1`) over a data directory of
/// its own.
///
/// The agent space holds no key of its own: its session opens by reference
/// with the claimant's key, which the claim bound for the space's principal
/// beside the claimant's own, and its home, the space's doc 1 and so the
/// kind its merge records take, stands since the claim minted it.
pub(super) fn agent_seat(dir: &TempDir, sd: &Skepd, claimant: &Ground) -> Ground {
    let space = first_child("1.0.1");
    let owner = claimant.op(json!({"op": "effective_owner", "addr": space}));
    assert_eq!(owner["prefix"].as_str(), Some(space.as_str()), "the agent space is a seat of its own: {owner}");
    let principal = owner["principal"].as_u64().expect("the agent space's principal");
    let seat = open_ground(sd, &copied_store(dir, "agent-seat"), ArmConfig::Refuse, principal);
    let home = sole(&seat.op(frames::doc_metadata(&[&doc_1_of(&space)])));
    assert_eq!(home["owner"].as_str(), Some(space.as_str()), "the agent space's home stands: {home}");
    seat
}

/// Returns a data directory named `name` beside the claimed store, holding
/// the claim's key and its bindings and nothing else of the store's.
fn copied_store(dir: &TempDir, name: &str) -> PathBuf {
    let (store, copy) = (dir.path().join("store"), dir.path().join(name));
    std::fs::create_dir_all(copy.join("keys")).unwrap();
    for key in std::fs::read_dir(store.join("keys")).unwrap() {
        let key = key.unwrap().path();
        std::fs::copy(&key, copy.join("keys").join(key.file_name().unwrap())).unwrap();
    }
    std::fs::copy(store.join("bindings"), copy.join("bindings")).unwrap();
    copy
}

/// Returns an answer that a statement goes by without its two names, each held to
/// be there: for a test that holds all the rest of it.
fn but_its_names(answer: &Value) -> Value {
    let mut rest = answer.clone();
    for name in ["statement", "draft"] {
        assert!(rest.as_object_mut().and_then(|members| members.remove(name)).is_some_and(|name| name.is_string()), "`{name}`: {answer}");
    }
    rest
}

/// Returns `shell`'s log beside the feed thread's `/health` reads.
///
/// A signed session's probe reads `/health` on a clock of its own (skep
/// #865), so a window that holds its dials to account leaves those out.
fn but_health(shell: &Shell) -> Vec<Value> {
    shell.log().entries().into_iter().filter(|e| e["path"] != "/health").collect()
}

/// Returns the method, the route and the status of the last dial `shell`
/// made beside the feed thread's `/health` reads.
fn last_dial(shell: &Shell) -> (String, String, Option<u64>) {
    let log = but_health(shell);
    let dial = log.iter().rev().find(|e| e["kind"] == "dial").unwrap_or_else(|| panic!("a dial in the log"));
    (dial["method"].as_str().unwrap_or_default().to_string(), dial["path"].as_str().unwrap_or_default().to_string(), dial["status"].as_u64())
}

/// Returns how many board ops `shell` has dialed, at `/op` and `/op-at`.
///
/// The feed thread's own reads, `/health` and `/changes`, are no op, so a
/// call that reads nothing of the board leaves the count where it stood
/// whatever that thread does meanwhile.
fn op_dials(shell: &Shell) -> usize {
    shell.log().entries().iter().filter(|e| e["kind"] == "dial" && (e["path"] == "/op" || e["path"] == "/op-at")).count()
}

/// A claimed board behind a relay that keeps every frame asked of it, and
/// the signed ground of a shell that dials the board through the relay.
///
/// The daemon is started over `dir`'s `board`, configured with the relay's
/// origin beside its own, and the board is claimed and the session signed
/// at the relay's origin, so every dial of the ground's shell is one the
/// relay keeps.
pub(super) fn relayed_ground(dir: &TempDir) -> (Skepd, Ground, super::door::Relay) {
    let mut relay = super::door::Relay::bind();
    let configured = |port: u16| {
        let mut opts = AuthOptions::default();
        opts.local_trust = true;
        opts.configured = relay.origins(port);
        opts
    };
    lay_claimed(dir.path());
    let sd = embed(dir.path().join("board"), 0, configured, MediaOptions::default(), DEFAULT_WORKERS).expect("the daemon starts");
    sd.wait_for_the_index(Duration::from_secs(60)).unwrap_or_else(|e| panic!("{e}"));
    relay.to(sd.port());
    let store = dir.path().join("store");
    claim_board(&relay.origin, &store);
    let ground = open_ground_at(&relay.origin, &store, ArmConfig::default(), 1);
    (sd, ground, relay)
}

/// A fresh signed shell over the board `ground` claimed, over the data
/// directory `store`, its own node the board, opened under `arm` as
/// `principal`.
fn open_ground(sd: &Skepd, store: &Path, arm: ArmConfig, principal: u64) -> Ground {
    open_ground_at(&format!("http://127.0.0.1:{}", sd.port()), store, arm, principal)
}

/// [`open_ground`] over the board dialed at `origin`.
fn open_ground_at(origin: &str, store: &Path, arm: ArmConfig, principal: u64) -> Ground {
    let (talk, _) = talk();
    let mut opts = ShellOptions::new(vec![Origin::parse(origin).unwrap()], store.to_path_buf(), SessionMode::Signed { principal }, talk);
    opts.own_node = Some(Origin::parse(origin).unwrap());
    opts.arm = arm;
    let shell = Shell::open(opts);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let _answerer = answer_moments(shell.subscribe(), Arc::clone(&shell.pending), Arc::clone(&seen));
    let board = shell.call("boards", &json!({})).unwrap()[0]["board"].as_str().unwrap().to_string();
    let session = shell.call("session", &json!({"board": board})).unwrap()["session"].as_str().unwrap().to_string();
    Ground { reported: Mutex::default(), shell, seen, board, session, said: Mutex::default() }
}

impl Ground {
    pub(super) fn op(&self, frame: Value) -> Value {
        self.shell.call("op", &json!({"session": self.session, "frame": frame})).unwrap_or_else(|r| panic!("{frame}: {r}"))
    }

    pub(super) fn addr(&self, frame: Value) -> String {
        self.op(frame)["addr"].as_str().expect("an ack_addr").to_string()
    }

    /// A draft of the claimant's holding `text`, minted and never staged:
    /// the board records no base for it.
    pub(super) fn draft(&self, text: &str) -> String {
        let minted = self.op(json!({"op": "create_new_document", "account": "1.0.1"}));
        let d = minted["addr"].as_str().expect("an ack_addr").to_string();
        self.op(json!({"op": "insert", "doc": d, "at": {"subspace": "1", "ordinal": "1"}, "values": [text], "as_of": minted["at"]}));
        d
    }

    /// A draft of the claimant's staged from `from` — a version, or the bare
    /// document while its chain is empty — by the one `stage` frame, which
    /// copies `from`'s words by identity and records the draft's base
    /// (B3-S10), `text` written at its head.
    pub(super) fn staged(&self, from: &str, text: &str) -> String {
        let staged = self.op(skep_client::board::frames::stage(from, None));
        let d = staged["addr"].as_str().expect("an ack_addr").to_string();
        self.op(json!({"op": "insert", "doc": d, "at": {"subspace": "1", "ordinal": "1"}, "values": [text], "as_of": staged["at"]}));
        d
    }

    /// Makes the call. A yes is to what its session was last told, as a page's is:
    /// a `publication.confirm` whose arguments hold no `statement` is given the
    /// newest that a call of this ground was answered with, where its publication
    /// still stands. One that is to name none, or another, says so.
    pub(super) fn call_once(&self, name: &str, mut args: Value) -> Result<Value, Refusal> {
        let session = args["session"].as_str().unwrap_or_default().to_string();
        if name == "publication.confirm" && args.get("statement").is_none() {
            if let Some(statement) = self.said.lock().unwrap().get(&session) {
                args["statement"] = json!(statement);
            }
        }
        let answer = self.shell.call(name, &args)?;
        let mut said = self.said.lock().unwrap();
        if name == "publication.cancel" || answer["outcome"] == "acknowledged" || (name == "merge.land" && answer["outcome"] == "landed") {
            said.remove(&session);
        } else if let Some(statement) = answer["statement"].as_str().filter(|_| answer["arm"] != "other_statement") {
            said.insert(session, statement.to_string());
        }
        Ok(answer)
    }

    /// The `publication` events seen so far, their states in order.
    pub(super) fn states(&self) -> Vec<String> {
        self.seen.lock().unwrap().iter().filter(|e| e.name == EventName::Publication).map(|e| e.data["state"].as_str().unwrap_or("?").to_string()).collect()
    }

    /// The `publication` events' states once `n` of them are seen: the
    /// events are copied on the answerer's thread, so a check of the ones a
    /// call said waits for them to arrive.
    pub(super) fn states_once(&self, n: usize) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let states = self.states();
            if states.len() >= n {
                return states;
            }
            assert!(Instant::now() < deadline, "{n} publication events never arrived: {states:?}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    pub(super) fn position(&self) -> u64 {
        self.shell.call("health", &json!({"board": self.board})).unwrap()["health"]["log_position"].as_u64().unwrap()
    }

    /// Waits until the shell's search index has read all that the board holds
    /// now, the published part and the session's own.
    ///
    /// The index reads the board on a thread of its own after each write. A
    /// test that counts what a call asks of the board waits here first: with
    /// nothing written after it, every request from then on is a call's.
    pub(super) fn index_caught_up(&self) {
        let head = self.position();
        for face in [Value::Null, json!(self.session)] {
            wait_for(&self.seen, |e| e.name == EventName::Index && e.data["session"] == face && e.data["state"]["arm"] == "complete" && e.data["state"]["as_of"].as_u64().is_some_and(|as_of| as_of >= head));
        }
    }

    /// The text a document reads over its first `width` positions, read
    /// under the session — a draft of the person's own among them.
    pub(super) fn text(&self, doc: &str, width: u64) -> String {
        let read = self.op(skep_client::board::frames::retrieve_v(doc, 1, width));
        read["items"].as_array().into_iter().flatten().map(|i| i["content"].as_str().unwrap_or("")).collect()
    }

    /// Waits for the document index to list each of `docs` among the
    /// session's places: the shell's own list, which an open reads for the
    /// family it leaves behind.
    pub(super) fn listed(&self, docs: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let places = self.call("places", json!({"session": self.session})).unwrap_or_else(|r| panic!("{r}"));
            let listed: Vec<&str> = places["docs"].as_array().into_iter().flatten().filter_map(|place| place["doc"].as_str()).collect();
            if docs.iter().all(|d| listed.contains(d)) {
                return;
            }
            assert!(Instant::now() < deadline, "the index never listed {docs:?}: {places}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Makes the call as [`Ground::call_once`] does. A merger who is asked about a gap
    /// takes it as it reads: a landing or a confirm that is stopped for one, and that
    /// names no `resolutions`, is made again with that answer at each gap that the refusal
    /// tells. A test of the gaps themselves names `resolutions`, if only `{}`. Answers that
    /// name no report are given the newest one.
    pub(super) fn call(&self, name: &str, args: Value) -> Result<Value, Refusal> {
        let answers = matches!(name, "merge.land" | "publication.confirm" | "merge.compose");
        let asked = answers && args.get("resolutions").is_none();
        let mut args = args;
        let session = args["session"].as_str().unwrap_or_default().to_string();
        if answers && !asked && args.get("as_of").is_none() && args["resolutions"].as_object().is_some_and(|answers| !answers.is_empty()) {
            args["as_of"] = json!(self.reported.lock().unwrap().get(&session));
        }
        let answer = self.call_once(name, args.clone())?;
        let report = if answer["arm"].is_string() { &answer } else { &answer["unsettled"] };
        if let Some(as_of) = report["as_of"].as_u64().filter(|_| report["gaps"].is_array()) {
            self.reported.lock().unwrap().insert(session, as_of);
        } else if let Some(as_of) = answer["as_of"].as_u64().filter(|_| name == "merge.compose") {
            self.reported.lock().unwrap().insert(session, as_of);
        }
        if !asked || answer["arm"] != "unsettled_gaps" {
            return Ok(answer);
        }
        let as_it_reads = |gap: &Value| {
            let choices = gap["choices"].as_array().unwrap();
            let kept = choices.iter().find(|choice| choice["answer"] == "as_it_reads").or_else(|| choices.iter().find(|choice| choice["reads"] == gap["now"]));
            kept.unwrap()["answer"].clone()
        };
        args["resolutions"] = answer["gaps"].as_array().unwrap().iter().map(|gap| (gap["gap"].as_str().unwrap().to_string(), as_it_reads(gap))).collect::<serde_json::Map<_, _>>().into();
        args["as_of"] = answer["as_of"].clone();
        self.call_once(name, args)
    }
}

/// Returns what writes a frame straight at the daemon on `port` under a bare
/// session of the claimant's, at the draft's newest position: another hand, for a
/// relay to act by while a call is under way.
pub(super) fn another_hand(port: u16) -> impl Fn(&Value) + Send + 'static {
    let board = Board::new(Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap(), skep_client::PlainHttp::new());
    let Opened::Token(token) = board.session_open(SessionBody::Bare { principal: 1 }).unwrap() else { panic!("a bare session") };
    move |frame| {
        let mut frame = frame.clone();
        frame["as_of"] = json!(board.health().unwrap().log_position());
        let Answer::Document(v) = board.op(Some(&token), &frame).unwrap() else { panic!("the session stands") };
        assert!(v["resp"].as_str().is_some_and(|r| r.starts_with("ack")), "{frame}: {v}");
    }
}

/// Another account: a sub-account of the claimant's, its home minted.
///
/// Each of the two reads the other's drafts, the subtree running both ways
/// (wire.md §The read predicate; PUB-1.32), and owns none of them; its bare
/// session writes into no published document.
pub(super) struct Other {
    pub(super) account: String,
    pub(super) token: Token,
}

/// Returns a bare session of `principal`'s at the ground's permissive board.
pub(super) fn bare(g: &Ground, principal: u64) -> Token {
    let entry = g.shell.sessions.get(&g.session).unwrap();
    match entry.board.session_open(SessionBody::Bare { principal }).unwrap() {
        Opened::Token(token) => token,
        other => panic!("a bare session as principal {principal}: {other:?}"),
    }
}

/// Returns the answer to `frame` sent under `token`, acknowledged.
pub(super) fn written(g: &Ground, token: &Token, frame: &Value) -> Value {
    let entry = g.shell.sessions.get(&g.session).unwrap();
    let Answer::Document(v) = entry.board.op(Some(token), frame).unwrap() else { panic!("the session stands") };
    assert!(v["resp"].as_str().is_some_and(|r| r.starts_with("ack")), "{frame}: {v}");
    v
}

/// Returns another account, delegated under the claimant's.
///
/// Its prefix is the next under `1.0.1`, delegated to a free principal from
/// the claimant's bare session, and its home, born published, is minted
/// from its own.
pub(super) fn other_account(g: &Ground) -> Other {
    let entry = g.shell.sessions.get(&g.session).unwrap();
    let account = entry.board.next_account_prefix("1.0.1").unwrap().expect("a prefix under the claimant's");
    let mut principal = 2;
    while entry.board.principal_prefix(principal).unwrap().is_some() {
        principal += 1;
    }
    written(g, &bare(g, 1), &frames::delegate(&account, principal, None));
    let token = bare(g, principal);
    written(g, &token, &frames::create_home(&account, None));
    Other { account, token }
}

/// Checks the family end to end against the daemon.
///
/// A draft with text staged from the memberless edition through `stage`, a
/// citation of the person's in a notes draft on those words, a published
/// set the edition is read with: `publication.open` answers the panel — the
/// notes row OFF with its one link, the counts at the default, `windows`
/// empty, `read_with` naming the set, the price under its caps, every
/// member declared; `publication.count` with the row ON
/// counts ⟨l⟩ one up, its one dial the board asked its price;
/// `publication.confirm` is acknowledged —
/// the member `E.1`, `via: answer`, `claim: false` — with the event's `sent`
/// then `acknowledged`, the panel gone, and the feed's publish row naming
/// the member, the draft and the notes, its drafts copy and its `changes`
/// entry naming the session that confirmed it as `by` and no `burst`
/// (skep #1000); a second `open` finds no window and
/// its `confirm` is `inert: unchanged`; `cancel` says `cancelled` once and
/// answers `{}` twice; a `publish` frame through `op` is `publish_is_a_call`;
/// the node stopped, `confirm` and a `make_link` are refused `stopped`
/// before anything is composed or dialed; the mint form with `claim` mints
/// the edition, its first member and `claim: true`; a second claim into that
/// edition is `claim_refused` naming it, the board's position unmoved —
/// crossing as answered, nothing re-sent.
#[test]
fn the_family_publishes_a_drafts_links_and_answers_as_data() {
    let (g, edition, draft) = staged_ground("the quick brown fox");
    let notes = g.draft("notes here");
    let set = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let citation = "1.1.0.1.0.1.0.3.13";
    // The notes' citation on the draft's words 5..9 ("quick"), the set read
    // with the edition.
    let link = g.addr(json!({"op": "make_link", "home": notes, "from": [{"source": draft, "span": {"start": "1.5", "width": "0.5"}}], "to": {"addrs": []}, "ty": {"addrs": [citation]}}));
    g.addr(json!({"op": "make_link", "home": set, "from": {"addrs": [edition]}, "to": {"addrs": [set]}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.71"]}}));
    let inputs = json!({"session": g.session, "draft": draft, "doc": edition, "notes": [notes], "readable_drafts": [draft, notes], "published": [edition, set]});
    let panel = g.call("publication.open", inputs.clone()).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    for row in panel["rows"].as_array().unwrap() {
        crate::shapes::assert_declared("PublicationRow", row);
    }
    crate::shapes::assert_declared("Formatting", &panel["formatting"]);
    crate::shapes::assert_declared("Count", &panel["count"]);
    crate::shapes::assert_declared("Price", &panel["price"]);
    let rows = panel["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "the notes row alone — the draft's own set holds no link: {panel}");
    assert_eq!((rows[0]["home"].as_str(), rows[0]["kind"].as_str(), rows[0]["label"].as_str()), (Some(notes.as_str()), Some("notes"), Some("notes here")));
    assert_eq!(rows[0]["links"], json!([link]));
    assert_eq!(rows[0]["types"][0]["ty"], citation);
    assert_eq!((rows[0]["unchanged"].clone(), rows[0]["fold"].clone()), (json!([]), json!({"unchanged": 0, "changed": 1})), "the base is the bare document: nothing folds");
    assert_eq!((rows[0]["changed_types"].clone(), rows[0]["unchanged_types"].clone()), (rows[0]["types"].clone(), json!([])), "every link changed: the changed fold is the whole, the unchanged one empty: {panel}");
    assert_eq!(panel["p3_stands"], true, "a whole private row: {panel}");
    assert_eq!(panel["count"], json!({"l": 0, "n": 0, "r": 0, "e": 0, "claim": false, "read_with": [], "supersede": []}), "the counts at the default: every private row OFF, and no merge marker to claim from");
    assert_eq!(panel["windows"], json!([]), "no ispan windows an unpublished origin of the person's");
    assert_eq!(panel["read_with"], json!({set.clone(): true}), "the set the edition is read with");
    assert_eq!(panel["price"]["over"], json!([]), "under every cap: {}", panel["price"]);
    assert!(panel["price"]["bytes"].as_u64().unwrap() > 0 && panel.get("hold").is_none(), "{panel}");
    assert_eq!((panel["price"]["values"].as_u64(), panel["price"]["units"].as_u64()), (Some(19), Some(1)), "the draft's nineteen typed bytes: nineteen positions the shell counts, ONE unit the board counts: {}", panel["price"]);
    // The count with the notes ON: ⟨l⟩ up by one, and one op dialed — the
    // board asked what it prices the request at.
    g.index_caught_up();
    let (entries, ops) = (but_health(&g.shell).len(), op_dials(&g.shell));
    let counted = g.call("publication.count", json!({"session": g.session, "switches": {"on": [notes]}})).unwrap();
    assert_eq!(counted["count"], json!({"l": 1, "n": 0, "r": 0, "e": 0, "claim": false, "read_with": [], "supersede": []}), "{counted}");
    assert_eq!((counted["rows"][0]["fold"].clone(), counted["p3_stands"].clone()), (json!({"unchanged": 0, "changed": 1}), json!(true)), "the fold and P3's standing re-keyed by the count: {counted}");
    crate::shapes::assert_declared("Price", &counted["price"]);
    assert!(counted["price"]["bytes"].as_u64().unwrap() > panel["price"]["bytes"].as_u64().unwrap(), "the price moves with the switches: {counted}");
    assert_eq!(counted["price"]["units"], panel["price"]["units"], "and the units stand: the switches move no word of the draft's: {counted}");
    assert_eq!((but_health(&g.shell).len(), op_dials(&g.shell)), (entries + 2, ops + 1), "the count dials once, for the board's price: its own call logged beside the one read");
    assert_eq!(last_dial(&g.shell), ("POST".to_string(), "/op".to_string(), Some(200)), "the one dial a read the board answered");
    let bad_home = g.call("publication.count", json!({"session": g.session, "switches": {"on": [edition]}})).unwrap_err();
    assert_eq!((bad_home.name(), bad_home.to_value()["what"].as_str()), ("malformed_args", Some("switches.on")), "a home no private row holds");
    let bad_answer = g.call("publication.count", json!({"session": g.session, "answers": {"0": "drop"}})).unwrap_err();
    assert_eq!((bad_answer.name(), bad_answer.to_value()["what"].as_str()), ("malformed_args", Some("answers")), "a key no window part holds");
    // The confirm: acknowledged, the events, the feed row.
    let before = g.position();
    let acked = g.call("publication.confirm", json!({"session": g.session, "switches": {"on": [notes]}})).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("Acknowledged", &acked);
    let member = format!("{edition}.1");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str(), acked["via"].as_str(), acked["claim"].as_bool(), acked["edition"].is_null()), (Some("acknowledged"), Some(member.as_str()), Some("answer"), Some(false), true), "{acked}");
    let at = acked["at"].as_u64().unwrap();
    assert!(at > before);
    assert_eq!(g.states_once(2), ["sent", "acknowledged"], "the event at the send and at the outcome");
    let events: Vec<Event> = g.seen.lock().unwrap().iter().filter(|e| e.name == EventName::Publication).cloned().collect();
    assert_events_declared(&events);
    assert_eq!((events[1].data["member"].as_str(), events[1].data["at"].as_u64(), events[1].data["draft"].as_str()), (Some(member.as_str()), Some(at), Some(draft.as_str())), "{:?}", events[1]);
    let entry = g.shell.sessions.get(&g.session).unwrap();
    let rows = changes_under(&entry.board, &entry.token, &edition, at - 1);
    let row = rows.iter().find(|r| r["at"] == at && r["op"] == "publish").unwrap_or_else(|| panic!("the publish row at {at}: {rows:?}"));
    let docs: Vec<&str> = row["docs"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(docs[0] == member && docs.contains(&draft.as_str()) && docs.contains(&notes.as_str()), "the row names the member, the draft and the notes: {docs:?}");
    // The shot's drafts row names the session that confirmed it, no burst
    // beside it (skep #1000): on its `feed` event and its `changes` entry.
    let fed = wait_for(&g.seen, |e| e.name == EventName::Feed && e.data["update"]["class"] == "drafts" && e.data["update"]["at"] == at);
    assert_eq!((fed.data["update"]["by"].as_str(), fed.data["update"].get("burst")), (Some(g.session.as_str()), None), "{:?}", fed.data);
    let caught = g.call("changes", json!({"session": g.session, "since": at - 1, "class": "drafts"})).unwrap();
    let shot = caught["entries"].as_array().unwrap().iter().find(|e| e["at"] == at).unwrap_or_else(|| panic!("the shot's drafts entry: {caught}"));
    assert_eq!((shot["by"].as_str(), shot.get("burst")), (Some(g.session.as_str()), None), "{shot}");
    let read = g.call("op", json!({"guest": true, "board": g.board, "frame": skep_client::board::frames::retrieve_v(&member, 1, 19)})).unwrap();
    assert_eq!(read["items"][0]["content"], "the quick brown fox");
    // The panel is gone with the acknowledgment; a second open finds the
    // draft re-windowed onto the member, no window, nothing to publish.
    assert_eq!(g.call("publication.count", json!({"session": g.session})).unwrap_err().name(), "no_panel", "the ceremony ended with the acknowledgment");
    let again = g.call("publication.open", inputs.clone()).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((again["windows"].clone(), again.get("hold")), (json!([]), None), "{again}");
    let inert = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationRefused", &inert);
    assert_eq!(inert, json!({"outcome": "refused", "arm": "inert", "inert": "unchanged", "member": member, "doc": edition}), "the version that holds it all is named");
    assert_eq!(g.states_once(3).last().map(String::as_str), Some("refused"));
    // The cancel, twice.
    assert_eq!(g.call("publication.cancel", json!({"session": g.session})).unwrap(), json!({}));
    assert_eq!(g.states_once(4).last().map(String::as_str), Some("cancelled"));
    let said = g.states().len();
    assert_eq!(g.call("publication.cancel", json!({"session": g.session})).unwrap(), json!({}));
    assert_eq!(g.states().len(), said, "the second cancel says nothing");
    assert_eq!(g.call("publication.confirm", json!({"session": g.session})).unwrap_err().name(), "no_panel");
    // A publish frame through op.
    let through_op = g.call("op", json!({"session": g.session, "frame": {"op": "publish", "doc": edition, "draft": draft, "ispans": []}})).unwrap_err();
    assert_eq!(through_op.name(), "publish_is_a_call", "{through_op}");
    // The node stopped: the confirm refused before it composes, a make_link
    // before any dial.
    let fresh = g.staged(&member, "more words");
    g.call("publication.open", json!({"session": g.session, "draft": fresh, "doc": edition, "readable_drafts": [fresh], "published": [edition, set]})).unwrap_or_else(|r| panic!("{r}"));
    g.shell.set_node_state(NodeState::Stopped);
    let dials = g.shell.log().entries().iter().filter(|e| e["kind"] == "dial").count();
    let stopped = g.call("publication.confirm", json!({"session": g.session})).unwrap_err();
    assert_eq!((stopped.name(), stopped.to_value()["op"].as_str()), ("stopped", Some("publish")), "{stopped}");
    let link_stopped = g.call("op", json!({"session": g.session, "frame": {"op": "make_link", "home": notes, "from": {"addrs": [notes]}, "to": {"addrs": []}, "ty": {"addrs": [citation]}}})).unwrap_err();
    assert_eq!((link_stopped.name(), link_stopped.to_value()["op"].as_str()), ("stopped", Some("make_link")), "{link_stopped}");
    assert_eq!(g.shell.log().entries().iter().filter(|e| e["kind"] == "dial").count(), dials, "nothing dialed under the stop");
    assert_eq!(g.states_once(5).last().map(String::as_str), Some("refused"), "the event names the refusal's arm");
    g.shell.set_node_state(NodeState::Running);
    g.call("publication.cancel", json!({"session": g.session})).unwrap();
    // The mint form: the edition minted with its first member and the claim.
    let free = g.draft("a free-standing draft");
    let minted_panel = g.call("publication.open", json!({"session": g.session, "draft": free, "mint": "1.0.1", "claim": true, "readable_drafts": [free], "published": [edition, set]})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(minted_panel["count"]["claim"], true);
    let minted = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let new_edition = minted["edition"].as_str().expect("the edition minted").to_string();
    assert_eq!((minted["outcome"].as_str(), minted["member"].as_str(), minted["claim"].as_bool()), (Some("acknowledged"), Some(format!("{new_edition}.1").as_str()), Some(true)), "{minted}");
    // A second claim into that edition: refused by the board, crossing as
    // answered, nothing re-sent, the board unmoved.
    let another = g.staged(&format!("{new_edition}.1"), "another draft");
    g.call("publication.open", json!({"session": g.session, "draft": another, "doc": new_edition, "claim": true, "readable_drafts": [another], "published": [edition, set, new_edition]})).unwrap_or_else(|r| panic!("{r}"));
    let before = g.position();
    let refused = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(refused, json!({"outcome": "refused", "arm": "claim_refused", "edition": new_edition}), "{refused}");
    assert_eq!(g.position(), before, "a refusal commits nothing, and nothing is re-sent");
    let states = g.states_once(10);
    assert!(states.ends_with(&["sent".to_string(), "refused".to_string()]), "{states:?}");
}

/// Checks that the open and the count answer THE FOLD (E4 1.8) and whether
/// P3 stands (E4 1.4) against the board.
///
/// A note on the draft's words, made before version 1 and left off at it:
/// at the next open its row's one link is unchanged since the base — read
/// through the draft's record onto the words version 1 arranges — so
/// `unchanged` names it, `fold` counts one and none, and with nothing else
/// to decide P3 does not stand; the count answers the same, nothing dialed
/// — the panel holds no request to price, the draft unchanged.
/// A note made since joins the row changed, of a type of its own, and P3
/// stands: the row's two folds by type (E4 1.3) answer each side alone, at
/// the open and at the count.
#[test]
fn the_open_and_the_count_answer_the_fold_and_whether_p3_stands() {
    let (g, edition, draft) = staged_ground("the quick brown fox");
    let notes = g.draft("notes here");
    let citation = "1.1.0.1.0.1.0.3.13";
    let link = g.addr(json!({"op": "make_link", "home": notes, "from": [{"source": draft, "span": {"start": "1.5", "width": "0.5"}}], "to": {"addrs": []}, "ty": {"addrs": [citation]}}));
    let inputs = json!({"session": g.session, "draft": draft, "doc": edition, "notes": [notes], "readable_drafts": [draft, notes], "published": [edition]});
    g.call("publication.open", inputs.clone()).unwrap_or_else(|r| panic!("{r}"));
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(acked["outcome"].as_str(), Some("acknowledged"), "version 1, the notes left off: {acked}");
    let panel = g.call("publication.open", inputs.clone()).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    let rows = panel["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{panel}");
    crate::shapes::assert_declared("PublicationRow", &rows[0]);
    crate::shapes::assert_declared("RowFold", &rows[0]["fold"]);
    assert_eq!((rows[0]["links"].clone(), rows[0]["unchanged"].clone(), rows[0]["fold"].clone()), (json!([link]), json!([link]), json!({"unchanged": 1, "changed": 0})), "the note stayed private when version 1 was published: {panel}");
    let citations = json!([{"ty": citation, "n": 1, "far": []}]);
    crate::shapes::assert_declared("TypeFold", &rows[0]["unchanged_types"][0]);
    assert_eq!((rows[0]["changed_types"].clone(), rows[0]["unchanged_types"].clone()), (json!([]), citations.clone()), "a compact row: no changed link to fold: {panel}");
    assert_eq!(panel["p3_stands"], false, "a compact row alone: nothing to decide");
    let entries = but_health(&g.shell).len();
    let counted = g.call("publication.count", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((counted["rows"][0]["fold"].clone(), counted["p3_stands"].clone()), (json!({"unchanged": 1, "changed": 0}), json!(false)), "{counted}");
    assert_eq!((counted["rows"][0]["changed_types"].clone(), counted["rows"][0]["unchanged_types"].clone()), (json!([]), citations.clone()), "{counted}");
    assert_eq!(but_health(&g.shell).len(), entries + 1, "a panel with no request to price dials nothing: its own call logged alone");
    g.call("publication.cancel", json!({"session": g.session})).unwrap();
    // A note made since version 1, on the words it holds, of its own type.
    let mark = "1.1.0.1.0.1.0.3.23.4";
    let since = g.addr(json!({"op": "make_link", "home": notes, "from": [{"source": draft, "span": {"start": "1.1", "width": "0.3"}}], "to": {"addrs": []}, "ty": {"addrs": [mark]}}));
    let panel = g.call("publication.open", inputs).unwrap_or_else(|r| panic!("{r}"));
    let row = &panel["rows"][0];
    let links: Vec<&str> = row["links"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(links.contains(&link.as_str()) && links.contains(&since.as_str()), "{panel}");
    assert_eq!((row["unchanged"].clone(), row["fold"].clone()), (json!([link]), json!({"unchanged": 1, "changed": 1})), "the new note is news: {panel}");
    let marks = json!([{"ty": mark, "n": 1, "far": []}]);
    assert_eq!((row["changed_types"].clone(), row["unchanged_types"].clone()), (marks.clone(), citations.clone()), "a row folded by change: each side's types alone: {panel}");
    assert_eq!(row["types"].as_array().unwrap().len(), 2, "the whole row's fold keeps both: {panel}");
    assert_eq!(panel["p3_stands"], true, "a row folded by change");
    let counted = g.call("publication.count", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((counted["rows"][0]["changed_types"].clone(), counted["rows"][0]["unchanged_types"].clone()), (marks, citations), "the count answers the two folds as the open does: {counted}");
}

/// Checks that the open and the count answer the document's own links.
///
/// The link-sets design §5.2; E4 1.4. Version 1 published, a word typed in
/// the draft and a link on it homed in that member: the link is no row's, so
/// the open answers no row, one in `edition_links` and P3 standing on it
/// alone, and the count answers the same, its one dial the board asked its
/// price. With the board gone the count answers the read's own refusal,
/// `unreachable`, and no price in its place.
#[test]
fn the_open_and_the_count_answer_the_documents_own_links() {
    let dir = TempDir::new().unwrap();
    let sd = spawn(&dir.path().join("board"), true);
    let g = ground(&dir, &sd);
    let edition = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let draft = g.staged(&edition, "the quick brown fox");
    let inputs = json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]});
    let first = g.call("publication.open", inputs.clone()).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((first["edition_links"].clone(), first["p3_stands"].clone()), (json!(0), json!(false)), "no link of the document's on the first version's words: {first}");
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(acked["outcome"].as_str(), Some("acknowledged"), "version 1: {acked}");
    let member = format!("{edition}.1");
    g.op(json!({"op": "insert", "doc": draft, "at": {"subspace": "1", "ordinal": "20"}, "values": [" jumps"], "as_of": g.position()}));
    g.addr(json!({"op": "make_link", "home": member, "from": [{"source": draft, "span": {"start": "1.20", "width": "0.6"}}], "to": {"addrs": []}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}}));
    let panel = g.call("publication.open", inputs).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    assert_eq!((panel["rows"].clone(), panel["edition_links"].clone(), panel["p3_stands"].clone()), (json!([]), json!(1), json!(true)), "its own line alone: {panel}");
    g.index_caught_up();
    let (entries, ops) = (but_health(&g.shell).len(), op_dials(&g.shell));
    let counted = g.call("publication.count", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((counted["edition_links"].clone(), counted["p3_stands"].clone()), (json!(1), json!(true)), "{counted}");
    assert_eq!((but_health(&g.shell).len(), op_dials(&g.shell)), (entries + 2, ops + 1), "the count reads the board once, for its price, and nothing else");
    // The board gone: the count cannot ask its price and answers the read's
    // own refusal, no price guessed in its place.
    sd.shutdown();
    let unasked = g.call("publication.count", json!({"session": g.session})).unwrap_err();
    assert_eq!(unasked.name(), "unreachable", "{unasked}");
    assert!(unasked.to_value().get("price").is_none(), "no price beside the refusal: {unasked}");
    g.shell.shutdown();
}

/// Checks that a claimed draft's next version counts no own link.
///
/// The edition claim is homed in the edition with its `to` the draft whole,
/// so the region read over the words the next version re-inserts answers
/// it: read, it is no link on those words, the count is zero and P3 does
/// not stand.
#[test]
fn a_claimed_drafts_next_version_counts_no_own_link() {
    let g = over_daemon(ground);
    let free = g.draft("a free-standing draft");
    let minting =
        g.call("publication.open", json!({"session": g.session, "draft": free, "mint": "1.0.1", "claim": true, "readable_drafts": [free], "published": []})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(minting["edition_links"], 0, "no document stands yet: {minting}");
    let minted = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let edition = minted["edition"].as_str().unwrap_or_else(|| panic!("the edition minted: {minted}")).to_string();
    g.op(json!({"op": "insert", "doc": free, "at": {"subspace": "1", "ordinal": "22"}, "values": [" more"], "as_of": g.position()}));
    let region = g.op(skep_client::board::frames::find_links_v(&free, &[(22, 5)]));
    let homed_in_edition = region["addrs"].as_array().unwrap().iter().filter_map(Value::as_str).filter(|a| a.starts_with(&format!("{edition}.0.2."))).count();
    assert_eq!(homed_in_edition, 1, "the premise: the region read answers the edition claim through its whole-work end: {region}");
    let panel = g.call("publication.open", json!({"session": g.session, "draft": free, "doc": edition, "readable_drafts": [free], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((panel["edition_links"].clone(), panel["p3_stands"].clone()), (json!(0), json!(false)), "the claim is no link on the new words: {panel}");
}

/// Checks the family's members are read in their form before the session
/// (the Nelson way, `client.md` §4b.1 item 60): `also` a list of addresses,
/// a repeat or the `draft` among them `malformed_args` naming `also`; in its
/// form it passes to the session, which is gone. A `base` is no member of
/// the row (the shell reads the draft's base itself, B3-S10): in any form,
/// at either form of the row, it is read by nothing and the call goes on to
/// the session.
#[test]
fn the_familys_members_are_read_in_their_form_before_the_session() {
    let dir = TempDir::new().unwrap();
    let (shell, _) = open_shell(&super::door::nowhere(), &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let what = |args: Value| {
        let refused = shell.call("publication.open", &args).unwrap_err();
        let v = refused.to_value();
        assert_eq!(refused.name(), "malformed_args", "{args}: {v}");
        v["what"].as_str().unwrap().to_string()
    };
    let base_args = json!({"session": "s-gone", "draft": "1.0.2.0.64", "doc": "1.0.2.0.1"});
    let with = |member: &str, value: Value| {
        let mut args = base_args.clone();
        args[member] = value;
        args
    };
    assert_eq!(what(with("also", json!("1.0.2.0.65"))), "also", "no list");
    assert_eq!(what(with("also", json!(["1.0.2.0.65", 7]))), "also", "no address");
    assert_eq!(what(with("also", json!(["1.0.2.0.65", "1.0.2.0.65"]))), "also", "a repeat");
    assert_eq!(what(with("also", json!(["1.0.2.0.64"]))), "also", "the draft itself");
    let in_form = with("also", json!(["1.0.2.0.65", "1.0.2.0.66"]));
    assert_eq!(shell.call("publication.open", &in_form).unwrap_err().name(), "session_ended", "{in_form}: in its form, the member passes to the session");
    for unread in [with("base", json!(7)), with("base", json!("1.0.2.0.71.1")), json!({"session": "s-gone", "draft": "1.0.2.0.64", "mint": "1.0.2", "base": "1.0.2.0.1.1"})] {
        assert_eq!(shell.call("publication.open", &unread).unwrap_err().name(), "session_ended", "{unread}: a `base` is read by nothing");
    }
}

/// Checks the family end to end against the daemon, and a draft's base read
/// on another device (the Nelson way, B3-S10; `client.md` §4b.1 items 60
/// and 61).
///
/// D, staged from the memberless edition through `stage`, publishes E.1 and
/// is re-windowed onto it, the board moving its base to E.1; D goes on with
/// six words of its own; A, an alternative staged from D — the board
/// recording D's base, E.1, as A's — holds D's whole arrangement by identity
/// and five words of its own. A's `publication.open` naming D among `also`
/// answers no window for D's words and `inherited` counting D's one passage,
/// `standing: at_head` and D in `left_behind` — the family it leaves behind
/// (skep #744) — every member declared; its `confirm` is acknowledged E.2 —
/// the member reads A's whole text as E's own words — with one record homed
/// in D for its six words and one in A for its five, each `to` the member's
/// fresh identity, the feed row's `docs` `[E.2, A, D]`, and D RE-WINDOWED in
/// the same write at its own place, which the library read off D's image
/// (skep #739): its six words the member's identity, no private copy left.
/// Then a SECOND
/// DEVICE's shell — a fresh shell over the same board and store, holding no
/// index and no panel of the first's — opens D, a draft BEHIND the head, the
/// page sending `base: E.2`, which nothing reads: the shell reads D's base
/// off the board's record, E.1 — A's publication moved A's base, never D's,
/// re-windowed or not — tells it `standing: behind`, and the `confirm` lands
/// the DAUGHTER E.1.1 under it, holding the words D now windows by
/// reference, never a trunk member that drops A's words. A draft the board
/// records no base for is refused `base_unrecorded` naming it, the edition
/// and the reason, `no_record`, at the document form, and opens at the mint
/// form, which has no chain and no standing.
#[test]
fn the_family_publishes_another_drafts_words_as_the_documents_own_and_a_draft_behind_the_head_lands_a_daughter_on_any_device() {
    use skep_client::board::frames::{find_links_four, read_link, retrieve_v, unit_span, Slot, T_CORRESPONDENCE};
    let (g, edition) = published_ground();
    // D, staged from the bare document, publishes E.1.
    let d = g.staged(&edition, "the quick brown fox");
    g.call("publication.open", json!({"session": g.session, "draft": d, "doc": edition, "readable_drafts": [d], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let first = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let e1 = format!("{edition}.1");
    assert_eq!(first["member"].as_str(), Some(e1.as_str()), "{first}");
    // D goes on; A, staged from D, holds D's whole arrangement by identity,
    // the board recording the base D stood on as A's, and adds its own.
    g.op(json!({"op": "insert", "doc": d, "at": {"subspace": "1", "ordinal": "20"}, "values": [" again"], "as_of": g.position()}));
    let staged = g.op(skep_client::board::frames::stage(&d, None));
    let a_draft = staged["addr"].as_str().expect("an ack_addr").to_string();
    g.op(json!({"op": "insert", "doc": a_draft, "at": {"subspace": "1", "ordinal": "26"}, "values": [" more"], "as_of": staged["at"]}));
    // A's panel naming D among `also`.
    let panel = g
        .call("publication.open", json!({"session": g.session, "draft": a_draft, "doc": edition, "also": [d], "readable_drafts": [a_draft, d], "published": [edition]}))
        .unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    assert_eq!(panel["windows"], json!([]), "D's words are re-minted, not windowed: {panel}");
    assert_eq!(panel["inherited"], json!([{"draft": d, "passages": 1}]), "{panel}");
    assert_eq!((&panel["standing"], &panel["left_behind"]), (&json!("at_head"), &json!([d])), "A's base E.1 heads the chain, and D stands behind A's version: {panel}");
    crate::shapes::assert_declared("Inherited", &panel["inherited"][0]);
    assert_eq!(panel["price"]["over"], json!([]), "{}", panel["price"]);
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let e2 = format!("{edition}.2");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str(), acked["via"].as_str()), (Some("acknowledged"), Some(e2.as_str()), Some("answer")), "{acked}");
    let at = acked["at"].as_u64().unwrap();
    let read = g.call("op", json!({"guest": true, "board": g.board, "frame": retrieve_v(&e2, 1, 30)})).unwrap();
    assert_eq!(read["items"][0]["content"], "the quick brown fox again more", "A's whole text, as E's own words");
    // The records, one in each draft.
    let unit = |addr: &str| unit_span(addr).as_array().cloned().unwrap_or_default();
    let records = |home: &str| -> Vec<Value> {
        let hits = g.op(find_links_four(Slot::Spans(&unit(home)), Slot::Any, Slot::Any, Slot::Spans(&unit(T_CORRESPONDENCE))));
        hits["addrs"].as_array().unwrap().iter().map(|a| sole(&g.op(read_link(&[a.as_str().unwrap()])))["link"]["slots"].clone()).collect()
    };
    let in_d = records(&d);
    assert_eq!(in_d.len(), 2, "D's record from E.1, and the one A's shot homed in D: {in_d:?}");
    assert!(in_d.iter().any(|slots| slots[0][0]["start"] == format!("{d}.0.1.20") && slots[0][0]["width"] == "0.0.0.0.0.0.0.6" && slots[1][0]["start"] == format!("{edition}.0.1.20")), "D's six words `to` the member's fresh identity: {in_d:?}");
    let in_a = records(&a_draft);
    assert_eq!(in_a.len(), 1, "{in_a:?}");
    assert!(in_a[0][0][0]["start"] == format!("{a_draft}.0.1.1") && in_a[0][0][0]["width"] == "0.0.0.0.0.0.0.5" && in_a[0][1][0]["start"] == format!("{edition}.0.1.26"), "A's five words `to` the member's fresh identity: {in_a:?}");
    let entry = g.shell.sessions.get(&g.session).unwrap();
    let rows = changes_under(&entry.board, &entry.token, &edition, at - 1);
    let row = rows.iter().find(|r| r["at"] == at && r["op"] == "publish").unwrap_or_else(|| panic!("the publish row at {at}: {rows:?}"));
    assert_eq!(row["docs"], json!([e2, a_draft, d]), "the member, the rendering draft, then the draft `also` named: {row}");
    // D, named `also`, re-windowed in the same write at its own place: its
    // six words the member's identity.
    let d_image = g.op(skep_client::board::frames::image(&d, 20, 6));
    let d_ispans: Vec<(String, String)> = d_image["ispans"].as_array().expect("ispans").iter().map(|r| (r["i_start"].as_str().unwrap().to_string(), r["width"].as_str().unwrap().to_string())).collect();
    assert_eq!(d_ispans, vec![(format!("{edition}.0.1.20"), "6".to_string())], "D re-windowed onto E.2's words, no private copy left: {d_image}");
    // A SECOND DEVICE: a fresh shell over the same board, on a data
    // directory of its own holding the same key (`second_device`), D behind
    // the head, the page's `base` read by nothing — the daughter landing.
    g.shell.shutdown();
    let g = second_device(&g.dir, &g.sd);
    let behind = g.call("publication.open", json!({"session": g.session, "draft": d, "doc": edition, "base": e2, "readable_drafts": [d], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((behind["windows"].clone(), behind["inherited"].clone()), (json!([]), json!([])), "{behind}");
    assert_eq!((&behind["standing"], &behind["left_behind"]), (&json!("behind"), &json!([])), "told, never refused; a daughter leaves no draft behind: {behind}");
    let daughter = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(
        (daughter["outcome"].as_str(), daughter["member"].as_str(), daughter["via"].as_str()),
        (Some("acknowledged"), Some(format!("{edition}.1.1").as_str()), Some("answer")),
        "the daughter under D's own base, the board's record: {daughter}"
    );
    let read = g.call("op", json!({"guest": true, "board": g.board, "frame": retrieve_v(&format!("{edition}.1.1"), 1, 25)})).unwrap();
    assert_eq!(read["items"][0]["content"], "the quick brown fox again");
    // A draft the board records no base for: refused by name at the
    // document form, never given the head; the mint form opens.
    let free = g.draft("unrecorded words");
    let unrecorded = g.call("publication.open", json!({"session": g.session, "draft": free, "doc": edition, "readable_drafts": [free], "published": [edition]})).unwrap_err();
    let v = unrecorded.to_value();
    assert_eq!(
        (unrecorded.name(), v["kind"].as_str(), v["draft"].as_str(), v["doc"].as_str(), v["reason"].as_str()),
        ("base_unrecorded", Some("shell"), Some(free.as_str()), Some(edition.as_str()), Some("no_record")),
        "{v}"
    );
    let minted = g
        .call("publication.open", json!({"session": g.session, "draft": free, "mint": "1.0.1", "readable_drafts": [free], "published": [edition]}))
        .unwrap_or_else(|r| panic!("the mint form has no chain: {r}"));
    crate::shapes::assert_declared("PublicationPanel", &minted);
    assert_eq!((minted.get("standing"), &minted["left_behind"]), (None, &json!([])), "no chain, no standing: {minted}");
    assert_eq!(g.call("publication.cancel", json!({"session": g.session})).unwrap(), json!({}));
}

/// Checks a family confirm over a draft `also` names that moved since the
/// panel, against the daemon (skep #739).
///
/// A's panel names D among `also`; D's six own words are swapped about
/// after the panel's reads (a raw `rearrange` under the session). A's
/// `confirm` re-reads D's image — an ispan D no longer arranges whole takes
/// no place in D's list, and the list, all `null`, is not sent — re-states
/// nothing (A's placements stand; D's move is none of the rendering
/// draft's) and is acknowledged E.2: A re-windowed whole, D LEFT AS IT
/// STANDS — its words its own, swapped, with the record A's shot homed in
/// it — to be healed at its own next publication. The board's
/// `kept_place_moved` naming D meets a move between this re-read and the
/// commit, a window no test holds open: its answer's shape is
/// `the_refusals_that_name_a_draft_carry_it`'s.
#[test]
fn a_family_confirm_over_an_also_draft_moved_since_the_panel_sends_no_place_for_it_and_leaves_it_as_it_stands() {
    use skep_client::board::frames::image;
    let (g, edition, d) = staged_ground("the quick brown fox");
    g.call("publication.open", json!({"session": g.session, "draft": d, "doc": edition, "readable_drafts": [d], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    g.op(json!({"op": "insert", "doc": d, "at": {"subspace": "1", "ordinal": "20"}, "values": [" again"], "as_of": g.position()}));
    let staged = g.op(skep_client::board::frames::stage(&d, None));
    let a_draft = staged["addr"].as_str().expect("an ack_addr").to_string();
    g.op(json!({"op": "insert", "doc": a_draft, "at": {"subspace": "1", "ordinal": "26"}, "values": [" more"], "as_of": staged["at"]}));
    g.call("publication.open", json!({"session": g.session, "draft": a_draft, "doc": edition, "also": [d], "readable_drafts": [a_draft, d], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    // D's six own words swapped about after the panel: the first three and
    // the last three.
    g.op(json!({"op": "rearrange", "doc": d, "cuts": [{"subspace": "1", "ordinal": "20"}, {"subspace": "1", "ordinal": "23"}, {"subspace": "1", "ordinal": "26"}], "as_of": g.position()}));
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let e2 = format!("{edition}.2");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str(), acked["via"].as_str()), (Some("acknowledged"), Some(e2.as_str()), Some("answer")), "the move absorbed at the re-read, nothing re-stated: {acked}");
    let ispans_of = |frame: Value| -> Vec<(String, String)> { g.op(frame)["ispans"].as_array().expect("ispans").iter().map(|r| (r["i_start"].as_str().unwrap().to_string(), r["width"].as_str().unwrap().to_string())).collect() };
    assert_eq!(ispans_of(image(&a_draft, 1, 30)), vec![(format!("{edition}.0.1.1"), "30".to_string())], "A re-windowed whole onto E.2, D's ispan among its own");
    assert_eq!(ispans_of(image(&d, 20, 6)), vec![(format!("{d}.0.1.23"), "3".to_string()), (format!("{d}.0.1.20"), "3".to_string())], "D left as it stands: its own words, swapped, healed at its own next publication");
    let entry = g.shell.sessions.get(&g.session).unwrap();
    let at = acked["at"].as_u64().unwrap();
    let rows = changes_under(&entry.board, &entry.token, &edition, at - 1);
    let row = rows.iter().find(|r| r["at"] == at && r["op"] == "publish").unwrap_or_else(|| panic!("the publish row at {at}: {rows:?}"));
    assert_eq!(row["docs"], json!([e2, a_draft, d]), "D named for the record homed in it: {row}");
}

/// Checks the answers at a window's parts against the daemon (B3-S11 P2
/// (i)).
///
/// `D`, staged from the memberless edition, windows `O`, a draft of the
/// person's, and a note in the notes lies on `O`'s words; `O` is then
/// published at the mint form, so a record names those words as the new
/// edition's. The open answers the window as one part the record names,
/// admitting the counterpart and `drop`, the note counting toward nothing
/// while the part awaits its answer; `keep_private` there is refused
/// `malformed_args` naming `answers`; `count`, the call per answer, re-keys
/// the panel with one dial, its price read — the counterpart puts the note
/// in the notes' row and counts it, leaving the words out takes it back;
/// and the confirm with the counterpart is acknowledged, the note's entry
/// on the edition's words.
#[test]
fn a_windows_parts_take_their_own_answers_and_each_answer_re_keys_the_panel() {
    let (g, edition, draft) = staged_ground("the quick brown fox");
    let origin = g.draft("quote");
    let notes = g.draft("notes here");
    let citation = "1.1.0.1.0.1.0.3.13";
    g.op(json!({"op": "copy", "doc": draft, "at": {"subspace": "1", "ordinal": "20"}, "specs": [{"source": origin, "span": {"start": "1.1", "width": "0.5"}}], "as_of": g.position()}));
    let note = g.addr(json!({"op": "make_link", "home": notes, "from": [{"source": origin, "span": {"start": "1.2", "width": "0.2"}}], "to": {"addrs": []}, "ty": {"addrs": [citation]}}));
    // O published at the mint form: its words a new edition's, its record
    // in O, the draft still windowing O's own.
    g.call("publication.open", json!({"session": g.session, "draft": origin, "mint": "1.0.1", "readable_drafts": [origin], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let minted = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let published = minted["edition"].as_str().unwrap_or_else(|| panic!("an edition minted: {minted}")).to_string();
    let inputs = json!({"session": g.session, "draft": draft, "doc": edition, "notes": [notes], "readable_drafts": [draft, notes, origin], "published": [edition, published]});
    let panel = g.call("publication.open", inputs).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    let windows = panel["windows"].as_array().unwrap();
    assert_eq!(windows.len(), 1, "{panel}");
    crate::shapes::assert_declared("Window", &windows[0]);
    let part = &windows[0]["parts"][0];
    crate::shapes::assert_declared("Part", part);
    assert_eq!((windows[0]["ispan"].as_u64(), windows[0]["parts"].as_array().map(Vec::len), part["admits"].clone()), (Some(1), Some(1), json!(["counterpart", "drop"])), "one part the record names: {panel}");
    assert_eq!(part["to"]["chain"], format!("{published}.0.1"), "its counterpart the edition's words");
    assert!(panel["rows"].as_array().unwrap().iter().all(|row| row["home"] != notes), "the note counts toward nothing while the part awaits its answer: {panel}");
    let refused = g.call("publication.count", json!({"session": g.session, "answers": {"1.0": "keep_private"}})).unwrap_err();
    assert_eq!((refused.name(), refused.to_value()["what"].as_str()), ("malformed_args", Some("answers")), "no placeholder over published words");
    let dials = but_health(&g.shell).iter().filter(|e| e["kind"] == "dial").count();
    let taken = g.call("publication.count", json!({"session": g.session, "switches": {"on": [notes]}, "answers": {"1.0": "counterpart"}})).unwrap_or_else(|r| panic!("{r}"));
    let notes_row = taken["rows"].as_array().unwrap().iter().find(|row| row["home"] == notes).unwrap_or_else(|| panic!("the notes' row: {taken}")).clone();
    assert_eq!((notes_row["links"].clone(), taken["count"]["l"].as_u64()), (json!([note]), Some(1)), "the counterpart offers the note: {taken}");
    crate::shapes::assert_declared("Formatting", &taken["formatting"]);
    crate::shapes::assert_declared("PartCounts", &taken["parts"][0]);
    assert_eq!(taken["parts"], json!([{"ispan": 1, "part": 0, "marks": 0, "links": 1, "kept_marks": 0}]), "what the counterpart brings: the note, offered next");
    let left = g.call("publication.count", json!({"session": g.session, "answers": {"1.0": "drop"}})).unwrap_or_else(|r| panic!("{r}"));
    assert!(left["rows"].as_array().unwrap().iter().all(|row| row["home"] != notes) && left["count"]["l"] == 0, "the words left out take the note's row with them: {left}");
    let stale = g.call("publication.count", json!({"session": g.session, "switches": {"on": [notes]}, "answers": {"1.0": "drop"}})).unwrap_err();
    assert_eq!((stale.name(), stale.to_value()["what"].as_str()), ("malformed_args", Some("switches.on")), "a switch names a row the panel holds as answered");
    assert_eq!(but_health(&g.shell).iter().filter(|e| e["kind"] == "dial").count(), dials + 2, "each answer re-keys with one dial, the board asked its price; a count refused for its arguments dials nothing");
    let acked = g.call("publication.confirm", json!({"session": g.session, "switches": {"on": [notes]}, "answers": {"1.0": "counterpart"}})).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("Acknowledged", &acked);
    assert_eq!(acked["member"], format!("{edition}.1"), "{acked}");
}

/// Checks the lineage re-statement's face, as `confirm` composes it and as
/// the declaration spells it (B3-S11 P4): `restated` with `left_out`
/// naming the entry the board refused by its lineage, its original and the
/// cause, and `race` where a change since the request's reads explains it —
/// never the own-bug class — and a window part named since the panel among
/// the re-statement's `parts`.
#[test]
fn the_lineage_re_statement_names_the_entry_its_original_and_cause() {
    use skep_client::publication::{LineageCause, PartKey, RaceKey, Restatement};
    let original = skep_client::address::parse_address("1.0.1.0.68.0.2.1").expect("an address");
    let record = skep_client::address::parse_address("1.0.1.0.69.0.2.1").expect("an address");
    let race = RaceKey { at: 999, key: Some("bare".into()), signed: false };
    let restatement = Restatement { parts: vec![(PartKey { ispan: 2, part: 0 }, Some(record))], ..Restatement::default() };
    let answer = super::super::publication::restated_json(&restatement, Some(&race), Some((3, &original, LineageCause::Superseded)));
    crate::shapes::assert_declared("Restated", &answer);
    assert_eq!(answer["left_out"], json!([{"entry": 3, "original": "1.0.1.0.68.0.2.1", "cause": "superseded"}]));
    assert_eq!(answer["parts"], json!([{"ispan": 2, "part": 0, "record": "1.0.1.0.69.0.2.1"}]));
    assert_eq!((answer["outcome"].as_str(), answer["race"]["at"].as_u64()), (Some("restated"), Some(999)));
    let quiet = super::super::publication::restated_json(&Restatement::default(), None, Some((0, &original, LineageCause::Retracted)));
    crate::shapes::assert_declared("Restated", &quiet);
    assert!(quiet.get("race").is_none() && quiet.get("parts").is_none() && quiet["left_out"][0]["cause"] == "retracted", "no race behind it, no part moved: {quiet}");
}

/// Checks that a tree's record is published by no hand (TREE-RECORD-1372).
///
/// A private tree stands beside its staging draft: an empty document that
/// designates itself and holds the title link leading from the draft's first
/// words. The panel over the draft is refused `tree_record` naming the draft
/// and the tree, at its opening; and a panel opened before the title link
/// stood is refused so at its confirm, nothing published (the mutant that
/// answers another refusal's name misnames both).
#[test]
fn a_trees_record_is_refused_by_name_at_the_open_and_at_the_confirm() {
    let g = over_daemon(ground);
    let draft = g.draft("a tree and its label");
    let open = |draft: &str| g.call("publication.open", json!({"session": g.session, "draft": draft, "mint": "1.0.1", "readable_drafts": [draft], "published": []}));
    open(&draft).unwrap_or_else(|r| panic!("no title link leads from it yet: {r}"));
    let tree = g.addr(json!({"op": "create_new_document", "account": "1.0.1"}));
    let mut links = vec![frames::make_link(&tree, &["1.0.1.0.1"], &[&tree], frames::T_TREE_DESIGNATION, None)];
    links.push(frames::make_link_ends(&tree, frames::spans_end(&[frames::end_span(&format!("{draft}.0.1.12"), 9)]), frames::addrs_end(&[&tree]), frames::T_TITLE, None));
    for link in links {
        let made = g.op(link);
        assert!(made["addr"].is_string(), "{made}");
    }
    let before = g.position();
    for refused in [g.call("publication.confirm", json!({"session": g.session})), open(&draft)] {
        let v = refused.expect_err("a tree's record").to_value();
        assert_eq!((v["name"].as_str(), v["kind"].as_str(), v["draft"].as_str(), v["tree"].as_str()), (Some("tree_record"), Some("shell"), Some(draft.as_str()), Some(tree.as_str())), "{v}");
    }
    assert_eq!(g.position(), before, "nothing was published");
}

/// Checks that no file of a published project is published by itself
/// (CHANGE-SETS-1218), at the door that the editor and an agent's tools ask.
///
/// A published document has a draft staged from it. While no project holds it the
/// panel opens; once a published tree of the account names it by a path link and
/// has a state that holds that link, the standing panel's confirm and a new open are
/// refused `project_file`, naming the document, the project and what comes first,
/// and nothing is published.
#[test]
fn a_projects_file_is_refused_by_name_at_the_open_and_at_the_confirm() {
    let (g, edition, draft) = staged_ground("words of a file");
    let open = || g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]}));
    open().unwrap_or_else(|r| panic!("no project holds it yet: {r}"));
    let tree = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let words = || frames::spans_end(&[frames::end_span(&format!("{draft}.0.1.1"), 1)]);
    let path = g.addr(frames::make_link_ends(&tree, words(), frames::addrs_end(&[&edition]), frames::T_PATH, None));
    g.addr(frames::make_link_ends(&tree, words(), frames::addrs_end(&[&path]), frames::T_SNAPSHOT, None));
    let before = g.position();
    for refused in [g.call("publication.confirm", json!({"session": g.session})), open()] {
        let v = refused.expect_err("a project's file").to_value();
        assert_eq!((v["name"].as_str(), v["kind"].as_str(), v["doc"].as_str(), v["project"].as_str(), v["follows"].is_null()), (Some("project_file"), Some("shell"), Some(edition.as_str()), Some(tree.as_str()), true), "{v}");
        assert!(v["why"].as_str().is_some_and(|why| why.contains("a change of the project")), "{v}");
    }
    assert_eq!(g.position(), before, "nothing was published");
}

/// Checks that nothing of a change that is not handed in is published by hand
/// (CHANGE-SETS-1363), at the door that the editor and an agent's tools ask.
///
/// A panel stands over a page that quotes a passage of another draft. Once a link marks
/// that draft as the one that the account stages the new words of its changes in, the
/// standing panel's confirm and a new opening are refused `of_a_change`, naming the draft
/// and where the passage stands, before any answer to it is asked. The draft itself is
/// refused so as a page of its own, and as the next version of one too, for which the
/// board records no base: its maker is told the reason that stands, and not to stage it
/// anew. Nothing is published, and with the passage taken out the page goes out.
#[test]
fn nothing_of_a_change_is_published_at_the_open_or_at_the_confirm() {
    let (g, edition, staged) = staged_ground("words of a page");
    let words = g.draft("the hidden words");
    let page = g.draft("It says: ");
    let quotes = |frame: Value| assert!(g.op(frame.clone())["resp"] == "ack", "{frame}");
    let at = g.op(frames::doc_metadata(&[&page]))["as_of"].clone();
    quotes(json!({"op": "copy", "doc": page, "at": {"subspace": "1", "ordinal": "10"}, "specs": [{"source": words, "span": {"start": "1.5", "width": "0.6"}}], "as_of": at}));
    let open = |draft: &str, how: &str, of: &str| g.call("publication.open", json!({"session": g.session, "draft": draft, how: of, "readable_drafts": [draft], "published": [edition]}));
    open(&page, "mint", "1.0.1").unwrap_or_else(|r| panic!("nothing marks the draft yet: {r}"));
    let base = open(&words, "doc", &edition).expect_err("no base");
    assert_eq!(base.name(), "base_unrecorded", "of a draft that is no change's: {base}");
    let tree = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    g.addr(frames::make_link(&words, &[&words], &[&tree], frames::T_STAGES_FOR, None));
    let before = g.position();
    for refused in [g.call("publication.confirm", json!({"session": g.session, "answers": {"1.0": "keep_private"}})), open(&page, "mint", "1.0.1")] {
        let v = refused.expect_err("a passage of a change").to_value();
        assert_eq!((v["name"].as_str(), v["kind"].as_str(), v["is"].as_str(), v["doc"].as_str(), v["draft"].as_str()), (Some("of_a_change"), Some("shell"), Some("staging"), Some(words.as_str()), Some(page.as_str())), "{v}");
        assert_eq!(v["passages"], json!([{"ordinal": 10, "width": 6}]), "{v}");
        assert!(v["why"].as_str().is_some_and(|why| why.contains("“hidden”") && why.contains(&format!("Take the passage out of {page}"))), "{v}");
    }
    for (how, of) in [("mint", "1.0.1"), ("doc", edition.as_str())] {
        let v = open(&words, how, of).expect_err("the draft of the new words").to_value();
        assert_eq!((v["name"].as_str(), v["is"].as_str(), v["draft"].is_null(), v["passages"].as_array().map(Vec::len)), (Some("of_a_change"), Some("staging"), true, Some(0)), "{how}: {v}");
    }
    assert_eq!(g.position(), before, "nothing was written");
    open(&staged, "doc", &edition).unwrap_or_else(|r| panic!("a draft of no change's: {r}"));
    let at = g.op(frames::doc_metadata(&[&page]))["as_of"].clone();
    quotes(json!({"op": "delete", "doc": page, "p": {"subspace": "1", "ordinal": "10"}, "width": "6", "as_of": at}));
    open(&page, "mint", "1.0.1").unwrap_or_else(|r| panic!("with the passage taken out: {r}"));
}

/// Checks that the draft of the new words of an account's changes is shared by no link
/// that shares it by itself (CHANGE-SETS-1363).
///
/// The link is refused `of_a_change` in each form that the board takes for a share of the
/// draft, with one account and with every one, and nothing is written. A share of another
/// draft of the account's goes through, and so does the withdrawal of a share that stood
/// before the draft was marked.
#[test]
fn no_link_shares_the_draft_of_the_new_words_by_itself() {
    let g = over_daemon(ground);
    let (words, other) = (g.draft("the hidden words"), g.draft("a plain draft"));
    let share = |from: Value, to: Value, ty: Value| g.call("op", json!({"session": g.session, "frame": {"op": "make_link", "home": "1.0.1.0.1", "from": from, "to": to, "ty": ty}}));
    let grants = || json!({"addrs": [frames::T_GRANT]});
    let stood = share(json!({"addrs": [words]}), json!({"addrs": []}), grants()).unwrap_or_else(|r| panic!("nothing marks it yet: {r}"));
    let tree = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    g.addr(frames::make_link(&words, &[&words], &[&tree], frames::T_STAGES_FOR, None));
    let before = g.position();
    let nobody = [json!({"addrs": []}), json!({"spans": []}), json!([]), json!([{"source": words, "span": {"start": "1.9000", "width": "0.1"}}])];
    for to in nobody.into_iter().chain([json!({"addrs": ["1.0.1.1.1"]})]) {
        for from in [json!({"addrs": [words]}), json!({"addrs": [words, words]})] {
            let v = share(from.clone(), to.clone(), grants()).expect_err("the draft of the new words").to_value();
            assert_eq!((v["name"].as_str(), v["op"].as_str(), v["doc"].as_str(), v["drafts"].as_array().map(Vec::len)), (Some("of_a_change"), Some("make_link"), Some(words.as_str()), Some(0)), "{from}, {to}: {v}");
        }
    }
    let spans = json!({"spans": [{"start": frames::T_GRANT, "width": "1"}]});
    assert_eq!(share(json!({"addrs": [words]}), json!({"addrs": []}), spans).expect_err("the type as a span").name(), "of_a_change");
    assert_eq!(g.position(), before, "nothing was written");
    share(json!({"addrs": [other]}), json!({"addrs": []}), grants()).unwrap_or_else(|r| panic!("another draft: {r}"));
    share(json!({"addrs": [stood["addr"]]}), json!({"addrs": []}), grants()).unwrap_or_else(|r| panic!("taken back: {r}"));
}

/// Checks that no act by hand adds to a page on which a change was handed in, nor shows a
/// private document of a change before that (CHANGE-SETS-1362, CHANGE-SETS-1011).
///
/// The board's own `version` of such a page is refused, with nothing written, and so is a
/// publication into it; of another page of the account's it goes through. A link homed in a
/// published document that names the draft of the new words, or the change's document, by
/// its address, by an address in it, or by a place in a page that quotes it, is refused in
/// each op that writes one; homed in private it is let by, and a share of another draft is
/// no such link.
#[test]
fn no_act_by_hand_adds_to_a_change_that_was_handed_in_or_shows_one_before() {
    let g = over_daemon(ground);
    // A title that went out, as the seal of a change publishes it: from the draft that is
    // marked as the one of the new words later.
    let sealed_words = g.draft("a title");
    g.call("publication.open", json!({"session": g.session, "draft": sealed_words, "mint": "1.0.1", "readable_drafts": [sealed_words], "published": []})).unwrap_or_else(|r| panic!("{r}"));
    let edition = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let edition = document_of(edition["member"].as_str().unwrap_or_else(|| panic!("the version: {edition}"))).unwrap();
    let (words, page) = (g.draft("a title and more"), g.draft("It says: "));
    let tree = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let begins = |words: &str| {
        let change = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": false}));
        let head = format!(r#"{{"type":"works-on","schema":1,"state":"{tree}.0.2.1","title":{{"address":"{words}.0.1.1","width":7}}}}"#);
        let at = g.op(frames::doc_metadata(&[&change]))["as_of"].as_u64().unwrap();
        g.op(frames::insert_plain_atom(&change, 1, &head, at, None));
        g.addr(frames::make_link(words, &[words], &[&tree], frames::T_STAGES_FOR, None));
        g.addr(frames::make_link(words, &[&change], &[&tree], frames::T_WORKS_ON, None));
        change
    };
    let (change, handed_in) = (begins(&words), begins(&sealed_words));
    let at = g.op(frames::doc_metadata(&[&page]))["as_of"].clone();
    g.op(json!({"op": "copy", "doc": page, "at": {"subspace": "1", "ordinal": "10"}, "specs": [{"source": words, "span": {"start": "1.1", "width": "0.7"}}], "as_of": at}));
    let sends = |frame: Value| g.call("op", json!({"session": g.session, "frame": frame}));
    let link = |home: &str, to: Value| json!({"op": "make_link", "home": home, "from": {"addrs": [tree]}, "to": to, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}});
    let place = |source: &str| json!([{"source": source, "span": {"start": "1.10", "width": "0.7"}}]);

    let before = g.position();
    let refused = |frame: Value, is: &str, doc: &str| {
        let v = sends(frame.clone()).expect_err("of a change").to_value();
        assert_eq!((v["name"].as_str(), v["is"].as_str(), v["doc"].as_str(), v["op"].as_str()), (Some("of_a_change"), Some(is), Some(doc), frame["op"].as_str()), "{frame}: {v}");
        v["why"].as_str().unwrap().to_string()
    };
    for (doc, is) in [(&words, "staging"), (&change, "change")] {
        for to in [json!({"addrs": [doc]}), json!({"addrs": [format!("{doc}.0.1.1")]}), json!({"spans": [{"start": format!("{doc}.0.1.1"), "width": "1"}]}), json!([{"source": doc, "span": {"start": "1.1", "width": "0.1"}}])] {
            let why = refused(link("1.0.1.0.1", to), is, doc);
            assert!(why.starts_with("No link was written: ") && why.contains("skep seal"), "{why}");
        }
    }
    refused(link("1.0.1.0.1", place(&page)), "staging", &words);
    let mut emits = link("1.0.1.0.1", json!({"addrs": [change]}));
    emits["op"] = json!("emit");
    refused(emits, "change", &change);
    assert_eq!(g.position(), before, "nothing was written");
    sends(link(&page, json!({"addrs": [change]}))).unwrap_or_else(|r| panic!("homed in private: {r}"));
    let other = g.draft("a plain draft");
    sends(link("1.0.1.0.1", json!({"addrs": [other]}))).unwrap_or_else(|r| panic!("a draft of no change: {r}"));
    sends(link("1.0.1.0.1", place(&other))).unwrap_or_else(|r| panic!("a place in it: {r}"));

    let before = g.position();
    let why = refused(json!({"op": "version", "d_src": edition}), "edition", &edition);
    assert!(why.starts_with("No version was made by this") && why.contains(&format!("`skep seal -m <summary> --change {handed_in}`")), "{why}");
    let into = g.call("publication.open", json!({"session": g.session, "draft": other, "doc": edition, "readable_drafts": [other], "published": [edition]})).expect_err("into the page").to_value();
    assert_eq!((into["name"].as_str(), into["is"].as_str(), into["doc"].as_str()), (Some("of_a_change"), Some("edition"), Some(edition.as_str())), "{into}");
    // Whoever writes on its words is not sent to a publication that is refused there.
    let at = g.op(frames::doc_metadata(&[&edition]))["as_of"].clone();
    let edits = json!({"op": "edit", "doc": edition, "changes": [{"at": {"subspace": "1", "ordinal": "1"}, "width": "1", "values": []}], "as_of": at});
    let v = sends(edits).expect_err("published words").to_value();
    assert!(v["never_lands"]["instead"].as_str().is_some_and(|instead| instead.contains("the page on which a change of one was handed in") && instead.contains("`skep seal`")), "{v}");
    assert_eq!(g.position(), before, "nothing was written");
    sends(link("1.0.1.0.1", json!({"addrs": [handed_in]}))).unwrap_or_else(|r| panic!("it is known by now: {r}"));
    refused(link("1.0.1.0.1", json!({"addrs": [sealed_words]})), "staging", &sealed_words);
}

/// Checks the refused answers that name a draft, as `confirm` composes
/// them and as the declaration spells them (skep #739): `kept_place_moved
/// {index, draft, race}` — `draft` the draft that no longer honours the
/// place, the rendering draft or one `also` names, `race` the key read
/// under it — and the own fault `stray_place {index, draft}`. The board
/// gives the first to a move between `confirm`'s re-read and its commit, a
/// window no test holds open, so the composition is pinned here.
#[test]
fn the_refusals_that_name_a_draft_carry_it() {
    use skep_client::publication::{OwnFault, RaceKey, Refusal as PubRefusal};
    let d = skep_client::address::parse_address("1.0.1.0.67").expect("an address");
    let race = RaceKey { at: 999, key: Some("bare".into()), signed: false };
    let (arm, members) = super::super::publication::refusal_arm(&PubRefusal::KeptPlaceMoved { index: 1, draft: d.clone(), race: Some(race) });
    let answer = super::super::publication::refused_json(arm, members);
    crate::shapes::assert_declared("PublicationRefused", &answer);
    crate::shapes::assert_declared("RaceKey", &answer["race"]);
    assert_eq!(answer, json!({"outcome": "refused", "arm": "kept_place_moved", "index": 1, "draft": "1.0.1.0.67", "race": {"at": 999, "key": "bare", "signed": false}}));
    let (arm, members) = super::super::publication::refusal_arm(&PubRefusal::OwnFault(OwnFault::StrayPlace { index: 2, draft: d }));
    let answer = super::super::publication::refused_json(arm, members);
    crate::shapes::assert_declared("PublicationRefused", &answer);
    assert_eq!(answer, json!({"outcome": "refused", "arm": "own_fault", "fault": {"kind": "stray_place", "index": 2, "draft": "1.0.1.0.67"}}));
}

/// Returns the refusal after `refusal`, in the library's own order.
///
/// Each carries every member it can. The first answers `None`, and `None`
/// answers the last. The match has no `_`, so a refusal the library adds stops
/// the build here until it has its place, and with that its line in the
/// declaration.
fn next_refusal(refusal: Option<&skep_client::publication::Refusal>) -> Option<skep_client::publication::Refusal> {
    use skep_client::publication::{LineageCause, OwnFault, RaceKey, Refusal as R, SupersedeCause};
    let address = |text: &str| skep_client::address::parse_address(text).expect("an address");
    let race = || Some(RaceKey { at: 9, key: None, signed: true });
    Some(match refusal {
        None => R::Twin { member: address("1.0.1.0.64.1"), missing: None },
        Some(R::Twin { .. }) => R::KeptPlaceMoved { index: 1, draft: address("1.0.1.0.67"), race: race() },
        Some(R::KeptPlaceMoved { .. }) => R::UnownedDraft { draft: address("1.0.1.0.67") },
        Some(R::UnownedDraft { .. }) => R::NotOwner { addr: Some(address("1.0.1.0.64")) },
        Some(R::NotOwner { .. }) => R::ClaimRefused { edition: Some(address("1.0.1.0.64")) },
        Some(R::ClaimRefused { .. }) => R::SupersedeRefused { index: 0, cause: SupersedeCause::HeadMoved { head: Some(address("1.0.1.0.64.3")) } },
        Some(R::SupersedeRefused { .. }) => R::LeakGate(stopped()),
        Some(R::LeakGate(_)) => R::WindowWithheld { origin: Some(address("1.0.1.0.69")) },
        Some(R::WindowWithheld { .. }) => R::NeedsSignedSession,
        Some(R::NeedsSignedSession) => R::NoSuchDocument,
        Some(R::NoSuchDocument) => R::OlderBoard { detail: Some("unknown field `also`".into()) },
        Some(R::OlderBoard { .. }) => R::HeadUnreadable,
        Some(R::HeadUnreadable) => R::SessionEnded,
        Some(R::SessionEnded) => R::BudgetRace { detail: Some("priced over the budget".into()) },
        Some(R::BudgetRace { .. }) => R::MayAlreadyStand,
        Some(R::MayAlreadyStand) => R::BaseSuperseded { first: address("1.0.1.0.64.1") },
        Some(R::BaseSuperseded { .. }) => R::ListTooLong { doc: address("1.0.1.0.67"), detail: Some("262145 of 262144".into()) },
        Some(R::ListTooLong { .. }) => R::Lineage { index: 3, original: address("1.0.1.0.68.0.2.1"), cause: LineageCause::Superseded, race: race() },
        Some(R::Lineage { .. }) => R::OwnFault(OwnFault::Shot { code: "base_not_in_chain".into() }),
        Some(R::OwnFault(_)) => R::Other(skep_client::Halt::Dial(skep_client::DialError::Response("no answer the wire gives".into()))),
        Some(R::Other(_)) => return None,
    })
}

/// Checks that a refused publication's declaration names every arm.
///
/// Each arm stands there with the members it carries, spelled as the
/// declaration spells one: its name, then its members in braces.
///
/// The arms and their members are read off the composition itself, so an
/// arm the declaration leaves out, or a member of one, is told here.
#[test]
fn the_declaration_of_a_refused_publication_names_every_arm_and_its_members() {
    let card = crate::shapes::shape("PublicationRefused").expect("the declared shape").doc;
    let (mut arms, mut last) = (std::collections::BTreeSet::new(), None);
    while let Some(refusal) = next_refusal(last.as_ref()) {
        let (arm, members) = super::super::publication::refusal_arm(&refusal);
        crate::shapes::assert_declared("PublicationRefused", &super::super::publication::refused_json(arm, members.clone()));
        let spelled = |text: &str| -> Option<std::collections::BTreeSet<String>> {
            let listed = text.split_once(&format!("`{arm} {{"))?.1.split_once('}')?.0;
            Some(listed.split(", ").map(str::to_string).collect())
        };
        let carried: std::collections::BTreeSet<String> = members.as_object().expect("an arm's members").keys().cloned().collect();
        if carried.is_empty() {
            assert!(card.contains(&format!("`{arm}`")) || spelled(card).is_some(), "the declaration names the arm `{arm}`: {card}");
        } else {
            let declared = spelled(card).unwrap_or_else(|| panic!("the declaration names the arm `{arm}` with its members: {card}"));
            assert_eq!(declared, carried, "the members the declaration gives `{arm}`");
        }
        assert!(arms.insert(arm), "`{arm}` is one refusal's arm");
        last = Some(refusal);
    }
    assert_eq!(arms.len(), 20, "every refusal of the library's: {arms:?}");
}

/// Checks that a confirm the check for secrets stops publishes nothing and is
/// never said to be sent.
///
/// The draft's third line holds a token. The confirm answers the refusal as
/// data, each match by its kind, its line and its position and no word of it;
/// the board stands where it stood, and the one event is `refused`. A second
/// confirm answers the same, the panel standing. With the token taken out the
/// same draft lands.
#[test]
fn a_confirm_over_a_secret_publishes_nothing_and_never_says_sent() {
    let token = a_token();
    let before = "the quick\nbrown fox\nkey = ";
    let (g, edition, draft) = staged_ground(&format!("{before}{token}, and more"));
    g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let position = g.position();
    let refused = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(
        refused,
        json!({
            "outcome": "refused",
            "arm": "leak_gate",
            "matches": [{"kind": "a token of GitHub's", "draft": draft, "line": 3, "position": before.len() + 1}],
            "not_judged": [],
            "not_looked_into": [],
            "let_pass": [],
            "lines": {"account": "1.0.1", "document": "1.0.1.0.1", "not_read": null},
            "published": false,
            "list": skep_client::leak_gate::LIST,
            "version": env!("CARGO_PKG_VERSION"),
            "acts": [
                "make the secret useless where it was issued: revoke it there, or change it",
                "take the secret out of what is to be published; what is taken out still stands in the draft's past, so do this after it is useless",
                format!("or let that exact value pass, where it is no secret or is one no more: the owner of account 1.0.1 does, by `skep allow {draft}`, and anyone else asks them to"),
            ],
        })
    );
    crate::shapes::assert_declared("PublicationRefused", &refused);
    assert_eq!(g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}")), refused, "the panel stands, and is judged again");
    assert_eq!(g.position(), position, "nothing written at the board");
    assert_eq!(g.states_once(2), ["refused", "refused"], "never sent");
    let said: Vec<Value> = g.seen.lock().unwrap().iter().map(|e| e.data.clone()).collect();
    assert!(!json!(said).to_string().contains(&token), "no event holds a word of it");
    // The token out, from the position the refusal named.
    g.op(json!({"op": "delete", "doc": draft, "p": {"subspace": "1", "ordinal": (before.len() + 1).to_string()}, "width": token.len().to_string(), "as_of": g.position()}));
    let confirm = || g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"))["outcome"].clone();
    assert_eq!(confirm(), "restated", "the draft as it stands now, said first");
    assert_eq!(confirm(), "acknowledged", "and then published");
}

/// Lets the first value that the check finds in `draft` pass, as its owner does
/// at the command: answers the line, by its address.
pub(super) fn let_pass(port: u16, store: &std::path::Path, draft: &str) -> String {
    use skep_client::allow::values::in_document;
    use skep_client::ceremony::allow_line::{write, Place, Written};
    use skep_client::ceremony::handshake::{handshake, Site};
    use skep_client::leak_gate::OwnSecrets;
    use skep_client::store::KeySelector;
    let board = skep_client::board::Board::new(skep_client::Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap(), skep_client::dial::PlainHttp::new());
    let store = FileStore::open(store);
    let key = std::fs::read_dir(store.root().join("keys")).unwrap().next().expect("the claimant's key").unwrap().path();
    let signer = store.signer(&KeySelector::Path(&key)).expect("its hand");
    let session = handshake(&board, skep_client::board::Scope::Content, &*signer, 1, Site::Session).expect("a session");
    let place = Place::of(&board, "1.0.1").expect("the owner's own");
    let lines = place.lines(&board, session.token()).expect("the lines");
    let found = in_document(&board, session.token(), &skep_client::address::parse_address(draft).expect("an address"), &OwnSecrets::none(), &lines).expect("read");
    let Written::Line { line, .. } = write(&board, &session, &*signer, &place, &found.values[0], None).unwrap_or_else(|e| panic!("{e}")) else { panic!("a line stood already") };
    session.close().expect("closed");
    line.to_string()
}

/// A VALUE LET PASS IS SAID BEFORE IT GOES OUT AND IN THE ANSWER (PUB-2951). The
/// first confirm that meets it sends nothing and answers `restated` with the
/// value's kind, its place and its line; the next sends, and its acknowledgment
/// says the same, and that nothing was found is not said. A value that another
/// draft holds is told anew. Where nothing is let pass one confirm is enough,
/// and it says that nothing was found.
#[test]
fn a_value_let_pass_is_said_ahead_of_the_send_and_in_its_answer() {
    let token = a_token();
    let (g, edition, draft) = staged_ground(&format!("a line\nkey = {token}\n"));
    let line = let_pass(g.sd.port(), &g.dir.path().join("store"), &draft);
    let open = |draft: &str| g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let confirm = || g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    open(&draft);
    let position = g.position();
    let restated = confirm();
    crate::shapes::assert_declared("Restated", &restated);
    let said = json!([{"kind": "a token of GitHub's", "draft": draft, "line": 2, "position": 14, "by": line}]);
    assert_eq!((&restated["outcome"], &restated["let_pass"], &restated["not_looked_into"], g.position()), (&json!("restated"), &said, &json!([]), position), "said, and nothing sent: {restated}");
    let acked = confirm();
    crate::shapes::assert_declared("Acknowledged", &acked);
    assert_eq!((&acked["outcome"], &acked["let_pass"], &acked["not_looked_into"], &acked["none_found"]), (&json!("acknowledged"), &said, &json!([]), &Value::Null), "{acked}");
    let another = g.staged(&format!("{edition}.1"), &format!("again {token} "));
    open(&another);
    let restated = confirm();
    assert_eq!((&restated["outcome"], &restated["let_pass"][0]["draft"]), (&json!("restated"), &json!(another)), "{restated}");
    let acked = confirm();
    assert_eq!((&acked["outcome"], acked["let_pass"].as_array().map(Vec::len)), (&json!("acknowledged"), Some(1)), "{acked}");
    let plain = g.staged(&format!("{edition}.2"), "plain words ");
    open(&plain);
    let acked = confirm();
    assert_eq!((&acked["outcome"], &acked["let_pass"]), (&json!("acknowledged"), &json!([])), "{acked}");
    assert!(acked["none_found"].as_str().is_some_and(|said| said.starts_with("none of the kinds of secret")), "{acked}");
    let events: Vec<Value> = g.seen.lock().unwrap().iter().map(|e| e.data.clone()).collect();
    assert!(!json!([restated, events]).to_string().contains(&token[4..20]), "and no part of it is said");
}

/// Checks that a key file of the store that cannot be read stops a confirm,
/// and neither the panel nor its count and its price.
///
/// The file stands beside the key the session is signed by. The confirm names
/// it by its name alone, with the way on, and no path of the store; with the
/// file moved out the same confirm lands.
#[test]
fn a_key_file_that_cannot_be_read_stops_a_confirm_and_no_panel() {
    let (g, edition, draft) = staged_ground("the quick brown fox");
    let stray = g.dir.path().join("store/keys/old.key");
    std::fs::write(&stray, "{\"type\":").expect("a key file cut short");
    g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let counted = g.call("publication.count", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(counted["price"]["over"], json!([]), "counted and priced: {counted}");
    let position = g.position();
    let refused = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let not_judged = &refused["not_judged"][0];
    assert_eq!((&refused["arm"], &refused["matches"], &not_judged["draft"]), (&json!("leak_gate"), &json!([]), &Value::Null), "{refused}");
    let what = not_judged["what"].as_str().expect("what was not judged");
    assert!(what.starts_with("`old.key` in this machine's key store: it holds no key that skep can read"), "{what}");
    assert!(refused["acts"][0].as_str().is_some_and(|act| act.contains("aside, not deleted")), "{refused}");
    assert!(!refused.to_string().contains(&*g.dir.path().to_string_lossy()), "no path of the store: {refused}");
    assert_eq!((g.position(), g.states_once(1)), (position, vec!["refused".to_string()]), "nothing sent");
    std::fs::remove_file(&stray).expect("moved out");
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(acked["outcome"], "acknowledged", "{acked}");
}

/// Checks that a publication that only removes published words leaves the
/// draft's next publication landing after the version it made (B3-S10).
///
/// D is staged from E.1 through `stage` — E.1's words copied by identity,
/// the board recording E.1 as its base — and takes a passage out: its shot
/// re-mints nothing and re-windows nothing, so the commit writes nothing in
/// D, and it lands E.2, the row naming D beside the member all the same.
/// D takes a second passage out, and its shot lands E.3, after the version
/// the first made — the board having moved D's base to it at that shot —
/// never the daughter E.1.1 its first base alone would place it under.
#[test]
fn a_publication_that_only_removes_words_leaves_the_next_landing_after_the_version_it_made() {
    let (g, edition, first) = staged_ground("the quick brown fox");
    g.call("publication.open", json!({"session": g.session, "draft": first, "doc": edition, "readable_drafts": [first], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let e1 = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"))["member"].as_str().expect("E.1").to_string();
    // D, staged from E.1: its words by identity, its base E.1.
    let d = g.addr(skep_client::board::frames::stage(&e1, None));
    let open = json!({"session": g.session, "draft": d, "doc": edition, "readable_drafts": [d], "published": [edition]});
    let mut landed = Vec::new();
    for text in ["the brown fox", "the fox"] {
        // A passage out — "quick ", then "brown " — at the fifth position.
        g.op(json!({"op": "delete", "doc": d, "p": {"subspace": "1", "ordinal": "5"}, "width": "6", "as_of": g.position()}));
        g.call("publication.open", open.clone()).unwrap_or_else(|r| panic!("{r}"));
        let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
        let member = acked["member"].as_str().unwrap_or_else(|| panic!("{acked}")).to_string();
        let read = g.call("op", json!({"guest": true, "board": g.board, "frame": skep_client::board::frames::retrieve_v(&member, 1, text.len() as u64)})).unwrap();
        assert_eq!(read["items"][0]["content"], text, "{member}");
        let at = acked["at"].as_u64().unwrap();
        let entry = g.shell.sessions.get(&g.session).unwrap();
        let rows = changes_under(&entry.board, &entry.token, &edition, at - 1);
        let row = rows.iter().find(|r| r["at"] == at && r["op"] == "publish").unwrap_or_else(|| panic!("the publish row at {at}, naming D: {rows:?}"));
        assert_eq!(row["docs"], json!([member, d]), "the commit wrote nothing in D, and the row names it: {row}");
        landed.push(member);
    }
    assert_eq!(landed, [format!("{edition}.2"), format!("{edition}.3")], "after the version the first shot made, never the daughter E.1.1");
}

/// Checks that a draft staged through `stage` publishes from the base the
/// board recorded, no record of the client's written, and that a draft
/// minted by `fork` alone is refused `base_unrecorded` (B3-S10).
///
/// D, staged from the memberless edition, publishes E.1, then words of its
/// own as E.2 — the board moving its base at each shot. S, staged from E.1
/// by the one `stage` frame, holds E.1's nineteen positions by identity and
/// no link of its own, and its `doc_metadata` answers E.1 as its `base` and
/// its `source` and nineteen as `base_copied`; its panel opens told
/// `standing: behind`, and its confirm lands the DAUGHTER E.1.1 under that
/// base, behind the head E.2, never after it. F, minted by `fork` and
/// written, is refused `base_unrecorded` naming it, the edition and the
/// reason, `no_record`, never handed the head.
#[test]
fn a_staged_draft_publishes_from_the_base_the_board_recorded_and_a_fork_alone_is_unrecorded() {
    use skep_client::board::frames::{doc_metadata, find_links_four, retrieve_v, stage, unit_span, Slot};
    let (g, edition) = published_ground();
    let open = |draft: &str| g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]}));
    let confirm = || g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    // D, staged from the bare document, publishes E.1, then E.2.
    let d = g.staged(&edition, "the quick brown fox");
    open(&d).unwrap_or_else(|r| panic!("{r}"));
    let e1 = format!("{edition}.1");
    assert_eq!(confirm()["member"].as_str(), Some(e1.as_str()));
    g.op(json!({"op": "insert", "doc": d, "at": {"subspace": "1", "ordinal": "20"}, "values": [" jumps"], "as_of": g.position()}));
    open(&d).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(confirm()["member"].as_str(), Some(format!("{edition}.2").as_str()), "after E.1, where the board moved D's base");
    // S, staged from E.1: the board's record, and no link of S's own.
    let staged = g.op(stage(&e1, None));
    let s = staged["addr"].as_str().expect("an ack_addr").to_string();
    let meta = sole(&g.op(doc_metadata(&[&s])));
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str(), meta["source"].as_str()), (Some(e1.as_str()), Some("19"), Some(e1.as_str())), "{meta}");
    let home = unit_span(&s).as_array().cloned().unwrap_or_default();
    assert_eq!(g.op(find_links_four(Slot::Spans(&home), Slot::Any, Slot::Any, Slot::Any))["addrs"], json!([]), "no record written in the draft");
    g.op(json!({"op": "insert", "doc": s, "at": {"subspace": "1", "ordinal": "20"}, "values": [" today"], "as_of": staged["at"]}));
    let panel = open(&s).unwrap_or_else(|r| panic!("the board records S's base: {r}"));
    assert_eq!(panel["standing"], "behind", "E.2 stands past S's base, told before the act: {panel}");
    let daughter = confirm();
    let e11 = format!("{edition}.1.1");
    assert_eq!((daughter["outcome"].as_str(), daughter["member"].as_str()), (Some("acknowledged"), Some(e11.as_str())), "the daughter under the recorded base, behind the head: {daughter}");
    let read = g.call("op", json!({"guest": true, "board": g.board, "frame": retrieve_v(&e11, 1, 25)})).unwrap();
    assert_eq!(read["items"][0]["content"], "the quick brown fox today");
    // F, minted by `fork` alone: the board records no base for it.
    let forked = g.op(json!({"op": "fork"}));
    let f = forked["addr"].as_str().expect("an ack_addr").to_string();
    g.op(json!({"op": "insert", "doc": f, "at": {"subspace": "1", "ordinal": "1"}, "values": ["forked words"], "as_of": forked["at"]}));
    let unrecorded = open(&f).unwrap_err();
    let v = unrecorded.to_value();
    assert_eq!((unrecorded.name(), v["draft"].as_str(), v["doc"].as_str(), v["reason"].as_str()), ("base_unrecorded", Some(f.as_str()), Some(edition.as_str()), Some("no_record")), "{v}");
}

/// Checks a first draft's standing and the family it leaves behind (D4 (a);
/// skep #744), and that a draft begun before version 1 publishes beside it
/// (D4 (d); skep #746).
///
/// B, C and D are staged from the memberless edition, the bare document
/// their base. B's panel opens `standing: first` — the page passing its own
/// `readable_drafts` — and names C and D, staged from the same bare
/// document, in `left_behind`: the shell reads its own list for the family
/// wherever the publication becomes the head. D publishes E.1; then B's
/// held panel re-opened as it stands, and C opened afresh, each answer
/// `standing: superseded_first` — told, never refused; a daughter leaves no
/// draft behind, the held panel keeping the family its first open read.
/// C's confirm lands E.1.1, version 1's daughter, holding C's words, and
/// B's, re-opened, lands E.1.2 beside it; the edition still reads version
/// 1, and no trunk member E.2 is minted.
#[test]
fn a_first_drafts_standing_is_typed_and_once_version_one_stands_it_publishes_beside_it() {
    use skep_client::board::frames::retrieve_v;
    let (g, edition) = published_ground();
    let open = |draft: &str| g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]}));
    let confirm = || g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let read = |doc: &str, width: u64| g.call("op", json!({"guest": true, "board": g.board, "frame": retrieve_v(doc, 1, width)})).unwrap()["items"][0]["content"].clone();
    let b = g.staged(&edition, "an early start");
    let c = g.staged(&edition, "another early start");
    let d = g.staged(&edition, "the quick brown fox");
    g.listed(&[b.as_str(), c.as_str(), d.as_str()]);
    let panel = open(&b).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    assert_eq!((&panel["standing"], &panel["left_behind"]), (&json!("first"), &json!([c, d])), "the bare document's chain is empty, and its other drafts stand behind the first version: {panel}");
    open(&d).unwrap_or_else(|r| panic!("{r}"));
    let e1 = format!("{edition}.1");
    let acked = confirm();
    assert_eq!(acked["member"].as_str(), Some(e1.as_str()), "{acked}");
    // B's held panel, re-opened as it stands: the standing typed again.
    let held = g.call("publication.open", json!({"session": g.session, "draft": b, "doc": edition})).unwrap_or_else(|r| panic!("told, never refused: {r}"));
    crate::shapes::assert_declared("PublicationPanel", &held);
    assert_eq!((&held["standing"], &held["left_behind"]), (&json!("superseded_first"), &json!([c, d])), "begun before version 1, told so; the family as its first open read it: {held}");
    assert!(held["hold"]["since"].is_u64(), "re-opened from behind D's panel: {held}");
    // C opened afresh: told the same, and a daughter leaves no draft behind.
    let fresh = open(&c).unwrap_or_else(|r| panic!("told, never refused: {r}"));
    assert_eq!((&fresh["standing"], &fresh["left_behind"]), (&json!("superseded_first"), &json!([])), "{fresh}");
    let daughter = confirm();
    let e11 = format!("{e1}.1");
    assert_eq!((daughter["outcome"].as_str(), daughter["member"].as_str(), daughter["via"].as_str()), (Some("acknowledged"), Some(e11.as_str()), Some("answer")), "beside version 1, as its daughter: {daughter}");
    assert_eq!(read(&e11, 19), "another early start");
    // B again, its held panel re-opened: the next daughter of version 1.
    let again = g.call("publication.open", json!({"session": g.session, "draft": b, "doc": edition})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(again["standing"], "superseded_first", "{again}");
    let second = confirm();
    let e12 = format!("{e1}.2");
    assert_eq!((second["outcome"].as_str(), second["member"].as_str()), (Some("acknowledged"), Some(e12.as_str())), "the second such draft lands beside version 1 too: {second}");
    assert_eq!(read(&e12, 14), "an early start");
    assert_eq!(read(&edition, 19), "the quick brown fox", "the edition still reads version 1: a daughter moves no head");
    assert_eq!(g.call("publication.count", json!({"session": g.session})).unwrap_err().name(), "no_panel", "the panels went with their acknowledgments");
}

/// Checks that version 1 landing between a first draft's open and its
/// confirm is re-stated as `superseded_first`, nothing sent (D4 (b′), (d)),
/// and that the daughter lands at the next confirm.
///
/// B and D are staged from the memberless edition. B's panel opens
/// `standing: first`; while it stands a SECOND DEVICE's shell — a fresh
/// shell over the same board and key, on its own data directory
/// (`second_device`) — publishes D as E.1. B's confirm
/// reads the base again and answers `restated` with `standing:
/// superseded_first` and every other difference empty, its event
/// `restated`, nothing sent — the board's position unmoved; B's next
/// confirm lands E.1.1, version 1's daughter, holding B's words:
/// `superseded_first` is told, never refused.
#[test]
fn version_one_landing_between_a_first_drafts_open_and_its_confirm_is_restated_and_the_daughter_lands_next() {
    let (g, edition) = published_ground();
    let open = |g: &Ground, draft: &str| g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let b = g.staged(&edition, "an early start");
    let d = g.staged(&edition, "the quick brown fox");
    assert_eq!(open(&g, &b)["standing"], "first", "the bare document's chain is empty");
    // The second device publishes D as version 1 while B's panel stands here.
    let second = second_device(&g.dir, &g.sd);
    open(&second, &d);
    let e1 = format!("{edition}.1");
    let sibling = second.call("publication.confirm", json!({"session": second.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(sibling["member"].as_str(), Some(e1.as_str()), "{sibling}");
    second.shell.shutdown();
    let before = g.position();
    let restated = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("re-stated, never refused: {r}"));
    crate::shapes::assert_declared("Restated", &restated);
    assert_eq!(but_its_names(&restated), json!({"outcome": "restated", "left": [], "superseded": [], "came": [], "removals_undone": [], "removals_came": [], "selection": [], "standing": "superseded_first"}), "the standing moved alone");
    assert_eq!(g.position(), before, "nothing sent");
    assert_eq!(g.states_once(1), ["restated"], "{:?}", g.states());
    let daughter = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let e11 = format!("{e1}.1");
    assert_eq!((daughter["outcome"].as_str(), daughter["member"].as_str()), (Some("acknowledged"), Some(e11.as_str())), "superseded_first is told, never refused — the daughter lands: {daughter}");
    assert_eq!(g.states_once(3), ["restated", "sent", "acknowledged"], "{:?}", g.states());
    let read = g.call("op", json!({"guest": true, "board": g.board, "frame": skep_client::board::frames::retrieve_v(&e11, 1, 14)})).unwrap();
    assert_eq!(read["items"][0]["content"], "an early start");
}

/// Checks that a sibling's shot landing while a panel stands is re-stated at
/// the confirm, nothing sent (D4 (b′)), and that a draft behind publishes.
///
/// D publishes E.1; S and T are staged from it. S's panel opens `standing:
/// at_head`; while it stands a SECOND DEVICE's shell — a fresh shell over
/// the same board and key, on its own data directory (`second_device`) —
/// publishes T as E.2. S's confirm reads the base
/// again and answers `restated` with `standing: behind` and every other
/// difference empty, its event `restated`, nothing sent — the board's
/// position unmoved; S's next confirm lands the daughter E.1.1: `behind` is
/// told, never refused.
#[test]
fn a_siblings_shot_between_the_open_and_the_confirm_is_restated_and_nothing_lands() {
    let (g, edition) = published_ground();
    let open = |g: &Ground, draft: &str| g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let d = g.staged(&edition, "the quick brown fox");
    open(&g, &d);
    let e1 = format!("{edition}.1");
    assert_eq!(g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"))["member"].as_str(), Some(e1.as_str()));
    let s = g.staged(&e1, "one sibling ");
    let t = g.staged(&e1, "another sibling ");
    assert_eq!(open(&g, &s)["standing"], "at_head", "S's base E.1 heads the chain");
    // The second device publishes T while S's panel stands here.
    let second = second_device(&g.dir, &g.sd);
    open(&second, &t);
    let sibling = second.call("publication.confirm", json!({"session": second.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(sibling["member"].as_str(), Some(format!("{edition}.2").as_str()), "{sibling}");
    second.shell.shutdown();
    let before = g.position();
    let restated = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("Restated", &restated);
    assert_eq!(but_its_names(&restated), json!({"outcome": "restated", "left": [], "superseded": [], "came": [], "removals_undone": [], "removals_came": [], "selection": [], "standing": "behind", "head": format!("{edition}.2")}), "the standing moved alone, the head it stands behind named");
    assert_eq!(g.position(), before, "nothing sent");
    assert_eq!(g.states_once(3), ["sent", "acknowledged", "restated"], "{:?}", g.states());
    let daughter = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((daughter["outcome"].as_str(), daughter["member"].as_str()), (Some("acknowledged"), Some(format!("{e1}.1").as_str())), "behind is told, never refused: {daughter}");
}

/// Checks that a draft's standing is read alone, names the head, and holds
/// nothing (skep #864).
///
/// D publishes E.1 and S and T are staged on it. `publication.standing` of S
/// answers its base E.1, `at_head` with no `head`, and the family left
/// behind — `also`'s first, then D off the shell's own list. With a panel
/// standing on T, a standing read of S leaves it standing: nothing said, and
/// T's re-open reads no `hold`, so no panel was composed in its place. A
/// second device publishes T as E.2: S answers `behind` naming E.2, its
/// panel too; publishing U as E.3 while S's panel stands, S answers `behind`
/// naming E.3, and S's confirm re-states `behind` with that `head` and
/// every other difference empty, nothing sent — the head moved under a
/// standing that did not change; the next confirm lands the daughter, and
/// S's base, moved to it, answers `behind` still, naming E.3. A draft never
/// staged answers `base_unrecorded` with `no_record`, a `doc` of another
/// chain with `other_chain`; and a second window over the store, which
/// writes nothing, reads it where `publication.open` is refused
/// `another_window` (the mutant that asks the write door refuses it; the one
/// that stands a panel disturbs T's; the one that drops `head` tells a
/// corner no version; the one that skips the head's re-statement while the
/// standing's name holds sends over a newer head unsaid).
#[test]
fn the_standing_is_read_alone_and_names_the_head() {
    let (g, edition) = published_ground();
    let standing = |draft: &str, also: &[&str]| g.call("publication.standing", json!({"session": g.session, "draft": draft, "doc": edition, "also": also})).unwrap_or_else(|r| panic!("{draft}: {r}"));
    let open = |g: &Ground, draft: &str| g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{draft}: {r}"));
    let confirm = |g: &Ground| g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let publish = |g: &Ground, draft: &str| {
        open(g, draft);
        confirm(g)
    };
    let d = g.staged(&edition, "the quick brown fox");
    let e1 = format!("{edition}.1");
    assert_eq!(publish(&g, &d)["member"].as_str(), Some(e1.as_str()));
    let s = g.staged(&e1, "one sibling ");
    let t = g.staged(&e1, "another sibling ");
    g.listed(&[d.as_str(), s.as_str(), t.as_str()]);
    let at_head = standing(&s, &[t.as_str()]);
    crate::shapes::assert_declared("PublicationStanding", &at_head);
    assert_eq!(at_head, json!({"base": e1, "standing": "at_head", "left_behind": [t, d]}), "the base the board records, the head its own, `also` first and the drafts on E.1 after it");
    // A panel standing on T: the standing read of S composes nothing,
    // disturbs nothing and says nothing.
    open(&g, &t);
    let said = g.states().len();
    let beside = standing(&s, &[]);
    assert_eq!(beside["standing"], "at_head", "{beside}");
    assert_eq!(g.states().len(), said, "no publication event: {:?}", g.states());
    g.call("publication.count", json!({"session": g.session})).unwrap_or_else(|r| panic!("T's panel still stands: {r}"));
    let again = open(&g, &t);
    assert!(again.get("hold").is_none(), "nothing put in front of T's panel: {again}");
    g.call("publication.cancel", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    // T lands E.2 from a second device: S is behind, E.2 named.
    let second = second_device(&g.dir, &g.sd);
    let e2 = format!("{edition}.2");
    assert_eq!(publish(&second, &t)["member"].as_str(), Some(e2.as_str()));
    let behind = standing(&s, &[]);
    crate::shapes::assert_declared("PublicationStanding", &behind);
    assert_eq!(behind, json!({"base": e1, "standing": "behind", "head": e2, "left_behind": []}), "the newest version named, and a daughter leaves no draft behind");
    let panel = open(&g, &s);
    crate::shapes::assert_declared("PublicationPanel", &panel);
    assert_eq!((panel["standing"].as_str(), panel["head"].as_str()), (Some("behind"), Some(e2.as_str())), "the panel names the head beside its standing: {panel}");
    // U lands E.3 while S's panel stands: the standing name unchanged, the
    // head moved under it.
    let u = second.staged(&e2, "a third hand ");
    let e3 = format!("{edition}.3");
    assert_eq!(publish(&second, &u)["member"].as_str(), Some(e3.as_str()));
    second.shell.shutdown();
    let further = standing(&s, &[]);
    assert_eq!((further["standing"].as_str(), further["head"].as_str()), (Some("behind"), Some(e3.as_str())), "{further}");
    let before = g.position();
    let restated = confirm(&g);
    crate::shapes::assert_declared("Restated", &restated);
    assert_eq!(but_its_names(&restated), json!({"outcome": "restated", "left": [], "superseded": [], "came": [], "removals_undone": [], "removals_came": [], "selection": [], "standing": "behind", "head": e3}), "the head moved alone, re-stated");
    assert_eq!(g.position(), before, "nothing sent");
    let daughter = confirm(&g);
    let e11 = format!("{e1}.1");
    assert_eq!((daughter["outcome"].as_str(), daughter["member"].as_str()), (Some("acknowledged"), Some(e11.as_str())), "the daughter lands at the next confirm: {daughter}");
    assert_eq!(standing(&s, &[]), json!({"base": e11, "standing": "behind", "head": e3, "left_behind": []}), "the board moved S's base to the daughter, never the head");
    // The refusals of a base.
    let f = g.draft("a draft never staged");
    let never = g.call("publication.standing", json!({"session": g.session, "draft": f, "doc": edition})).unwrap_err();
    let v = never.to_value();
    assert_eq!((never.name(), v["draft"].as_str(), v["doc"].as_str(), v["reason"].as_str()), ("base_unrecorded", Some(f.as_str()), Some(edition.as_str()), Some("no_record")), "{v}");
    let other = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let elsewhere = g.call("publication.standing", json!({"session": g.session, "draft": s, "doc": other})).unwrap_err();
    assert_eq!((elsewhere.name(), elsewhere.to_value()["reason"].as_str()), ("base_unrecorded", Some("other_chain")), "{elsewhere}");
    // A second window over the store reads alone: the standing is a read.
    let (window, _) = open_shell(&format!("http://127.0.0.1:{}", g.sd.port()), &g.dir.path().join("store"), SessionMode::Signed { principal: 1 });
    let board = window.board_references().remove(0);
    let opened = window.call("session", &json!({"board": board})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(opened["another_window"], true, "premise: another shell holds the store: {opened}");
    let there = window.call("publication.standing", &json!({"session": opened["session"], "draft": s, "doc": edition})).unwrap_or_else(|r| panic!("a read at a second window: {r}"));
    assert_eq!((there["standing"].as_str(), there["head"].as_str()), (Some("behind"), Some(e3.as_str())), "{there}");
    let refused = window.call("publication.open", &json!({"session": opened["session"], "draft": s, "doc": edition})).unwrap_err();
    assert_eq!(refused.name(), "another_window", "the panel's open meets the door, the read does not: {refused}");
}

/// Checks that the family left behind holds the person's own drafts alone,
/// never a sub-account's on the same base.
///
/// D publishes E.1 and the person stages S and T on it; a sub-account of
/// theirs (`other_account`) stages a draft of its own from E.1 under its own
/// session, which the person's index lists: the person reads it by subtree
/// (PUB-1.32) and owns none of it (wire.md §Identity's ownership).
/// `publication.standing` of S answers the family D and T, never the
/// sub-account's draft, and `publication.open` of S passing neither list
/// answers the same family off the shell's own list (the mutant that keeps
/// that list by the account's prefix leaves the sub-account's draft behind
/// at both, as does the one that tests the account exactly for the
/// published documents alone).
#[test]
fn a_sub_accounts_draft_on_the_base_is_never_in_the_family_left_behind() {
    let (g, edition, d) = staged_ground("the quick brown fox");
    g.call("publication.open", json!({"session": g.session, "draft": d, "doc": edition, "readable_drafts": [d], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let e1 = format!("{edition}.1");
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(acked["member"].as_str(), Some(e1.as_str()), "{acked}");
    let s = g.staged(&e1, "one sibling ");
    let t = g.staged(&e1, "another sibling ");
    let other = other_account(&g);
    let theirs = written(&g, &other.token, &frames::stage(&e1, None))["addr"].as_str().unwrap().to_string();
    assert_eq!(account_of(&theirs).as_deref(), Some(other.account.as_str()), "premise: the draft lies in the sub-account: {theirs}");
    g.listed(&[d.as_str(), s.as_str(), t.as_str(), theirs.as_str()]);
    let standing = g.call("publication.standing", json!({"session": g.session, "draft": s, "doc": edition})).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationStanding", &standing);
    assert_eq!(standing, json!({"base": e1, "standing": "at_head", "left_behind": [d, t]}), "the person's own drafts on E.1, never the sub-account's");
    let panel = g.call("publication.open", json!({"session": g.session, "draft": s, "doc": edition})).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    assert_eq!((&panel["standing"], &panel["left_behind"]), (&json!("at_head"), &json!([d, t])), "the same family off the shell's own list: {panel}");
}

/// Checks that the shell's own list of published documents holds the
/// person's account alone: a sub-account's home is no `read_with` key and no
/// destination.
///
/// The claim's agent space and a sub-account (`other_account`) each hold a
/// home, born published, which the person's index lists beside the person's
/// own published set. `publication.open` of D — a citation of the person's
/// in a notes draft on D's words, no `published` passed — answers
/// `read_with` keyed by the person's set, by neither home and by no
/// document outside the person's account; `publication.count` with the
/// notes row ON is refused `malformed_args` naming `switches.destinations`
/// where the row's destination is either home, and with the person's set
/// counts its read-with (the mutant that keeps the shell's own list by the
/// account's prefix keys both homes and admits them, as does the one that
/// tests the account exactly for the drafts alone).
#[test]
fn a_sub_accounts_published_home_is_no_read_with_key_and_no_destination() {
    let (g, edition, draft) = staged_ground("the quick brown fox");
    let notes = g.draft("notes here");
    let set = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    g.addr(json!({"op": "make_link", "home": notes, "from": [{"source": draft, "span": {"start": "1.5", "width": "0.5"}}], "to": {"addrs": []}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}}));
    let other = other_account(&g);
    let (theirs, agents) = (doc_1_of(&other.account), doc_1_of(&first_child("1.0.1")));
    g.listed(&[set.as_str(), theirs.as_str(), agents.as_str()]);
    let panel = g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "notes": [notes]})).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    let keys: Vec<&str> = panel["read_with"].as_object().unwrap().keys().map(String::as_str).collect();
    assert!(keys.contains(&set.as_str()) && !keys.contains(&theirs.as_str()) && !keys.contains(&agents.as_str()), "the person's set, neither home: {keys:?}");
    assert!(keys.iter().all(|k| account_of(k).as_deref() == Some("1.0.1")), "every key of the person's account exactly: {keys:?}");
    let count = |destination: &str| g.call("publication.count", json!({"session": g.session, "switches": {"on": [notes], "destinations": {notes.clone(): {"set": destination}}}}));
    for home in [theirs.as_str(), agents.as_str()] {
        let refused = count(home).unwrap_err();
        assert_eq!((refused.name(), refused.to_value()["what"].as_str()), ("malformed_args", Some("switches.destinations")), "{home}: {refused}");
    }
    let counted = count(&set).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(counted["count"]["read_with"], json!([set]), "the person's set, a destination the board admits: {counted}");
}

/// Checks that a base moved since the panel at an unmoved standing is
/// re-stated, nothing sent, and that the next confirm sends against it
/// (D4 (b′); skep #934).
///
/// S, staged from E.1 — the head — holds twelve words of its own. Its panel
/// holds the last six by a selection the page passes and opens `at_head`;
/// while it stands a SECOND DEVICE's shell publishes the first six as E.2,
/// which moves S's recorded base to E.2: the head moved and the standing
/// `at_head` both times. S's confirm reads the base again and answers
/// `restated` with `base` E.2, the words the part leaves behind and every other
/// difference empty, its event `restated`, nothing sent — the board's position
/// unmoved; the next confirm
/// lands E.3 holding the held words, the request naming the member the
/// panel tested against (the mutant that reads the standing alone sends
/// against E.1 and lands the daughter E.1.1, the issue's own report; the one
/// that sets `base` without re-keying the panel re-states at every confirm
/// and never lands).
#[test]
fn a_moved_base_at_an_unmoved_standing_is_restated_and_the_next_confirm_sends_against_it() {
    let (g, edition, d) = staged_ground("the quick brown fox");
    g.call("publication.open", json!({"session": g.session, "draft": d, "doc": edition, "readable_drafts": [d], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let e1 = format!("{edition}.1");
    assert_eq!(g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"))["member"].as_str(), Some(e1.as_str()));
    let s = g.staged(&e1, "abcdefghijkl");
    let open = |g: &Ground, first_word: u64| g.call("publication.open", json!({"session": g.session, "draft": s, "doc": edition, "selection": [{"origin": s, "i_start": first_word, "width": 6}], "readable_drafts": [s], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(open(&g, 7)["standing"], "at_head", "S's base E.1 heads the chain");
    // The second device publishes S's first six words while this panel stands.
    let second = second_device(&g.dir, &g.sd);
    open(&second, 1);
    let e2 = format!("{edition}.2");
    let sibling = second.call("publication.confirm", json!({"session": second.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(sibling["member"].as_str(), Some(e2.as_str()), "{sibling}");
    second.shell.shutdown();
    let before = g.position();
    let confirm = || g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let restated = confirm();
    crate::shapes::assert_declared("Restated", &restated);
    assert_eq!(but_its_names(&restated), json!({"outcome": "restated", "left": [], "superseded": [], "came": [], "removals_undone": [], "removals_came": [], "selection": [], "base": e2, "not_chosen": [{"ordinal": 1, "width": 6, "origin": edition}, {"ordinal": 13, "width": 19, "origin": edition}]}), "the base moved alone, at_head both times, and a part was chosen");
    assert_eq!(g.position(), before, "nothing sent");
    assert_eq!(g.states_once(3), ["sent", "acknowledged", "restated"], "{:?}", g.states());
    // Confirmed again: sent against the base the re-read named.
    let acked = confirm();
    let e3 = format!("{edition}.3");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str()), (Some("acknowledged"), Some(e3.as_str())), "the next member after the moved base, never E.1's daughter: {acked}");
    assert_eq!(g.text(&e3, 6), "ghijkl", "the held words are what the member holds");
}

/// Checks that a base differing from the panel's by its extent alone is
/// re-stated, nothing sent, and that the extent re-read is what the next
/// confirm sends (skep #934's catch-all: a base that differs in any way).
///
/// S, staged from E.1 — E.1's nineteen positions by identity — and written
/// on, opens its panel with base E.1 at extent nineteen. A `set_arrangement`
/// of S's own ispans, naming E.1 as THE BASE TO RECORD at a smaller extent,
/// moves the record's extent alone; the member and the standing stay. The
/// confirm is `restated`, naming `base` E.1, nothing sent; the next confirm's
/// `publish` row carries extent five (the mutant that compares the member
/// alone reads the extent of E.1 as no difference, and the request goes out
/// at nineteen).
#[test]
fn a_base_moved_by_its_extent_alone_is_re_stated() {
    use skep_client::board::frames::{image, placed, set_arrangement, shot_ispan};
    let (g, edition, d) = staged_ground("the quick brown fox");
    g.call("publication.open", json!({"session": g.session, "draft": d, "doc": edition, "readable_drafts": [d], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let e1 = format!("{edition}.1");
    assert_eq!(g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"))["member"].as_str(), Some(e1.as_str()));
    let s = g.staged(&e1, "abcd");
    let panel = g.call("publication.open", json!({"session": g.session, "draft": s, "doc": edition, "readable_drafts": [s], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(panel["standing"], "at_head", "{panel}");
    let answer = g.op(image(&s, 1, 23));
    let ispans: Vec<Value> = answer["ispans"].as_array().expect("the draft's image").iter().map(|r| {
        let i_start = r["i_start"].as_str().expect("an I-address");
        shot_ispan(&skep_client::address::document_of(i_start).expect("a document"), i_start, r["width"].as_str().expect("a width").parse().expect("a natural"))
    }).collect();
    // The draft's whole image set again, in one change over the positions it
    // holds, beside the base.
    let held: u64 = ispans.iter().map(|ispan| ispan["width"].as_str().and_then(|width| width.parse::<u64>().ok()).expect("a width")).sum();
    g.op(set_arrangement(&s, &[placed(1, held, &ispans)], g.position(), None, Some((e1.as_str(), 5)), None, None));
    let before = g.position();
    let restated = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("Restated", &restated);
    assert_eq!(but_its_names(&restated), json!({"outcome": "restated", "left": [], "superseded": [], "came": [], "removals_undone": [], "removals_came": [], "selection": [], "base": e1}), "the extent moved alone: the same member, the record's new count");
    assert_eq!(g.position(), before, "nothing sent");
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let e2 = format!("{edition}.2");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str()), (Some("acknowledged"), Some(e2.as_str())), "{acked}");
    let at = acked["at"].as_u64().unwrap();
    let entry = g.shell.sessions.get(&g.session).unwrap();
    let rows = changes_under(&entry.board, &entry.token, &edition, at - 1);
    let row = rows.iter().find(|r| r["at"] == at && r["op"] == "publish").unwrap_or_else(|| panic!("the publish row at {at}: {rows:?}"));
    assert_eq!(row["base_extent"].as_str(), Some("5"), "the extent the re-read named: {row}");
}

/// The whole-draft read follows the image's pages: a draft cut into 5,001
/// ispans by one call is read whole, every ispan the board holds in its order,
/// none joined to its neighbour (the mutant that takes the first page for
/// the image answers `shape`, the panel's selection never a first page of
/// the draft).
#[test]
fn the_whole_draft_read_follows_the_images_pages() {
    let g = over_daemon(ground);
    let d = g.draft(&"a".repeat(2_501));
    let cuts: Vec<Value> = (2..=2_501).map(|at| frames::minted(at, 0, "b")).collect();
    g.op(frames::edit(&d, &cuts, g.position(), None));
    let session = g.shell.sessions.get(&g.session).expect("the session");
    let draft = skep_client::address::parse_address(&d).expect("an address");
    let ispans = g.shell.whole_draft(&session, &draft).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(ispans.len(), 5_001, "every ispan of the draft");
    // The original bytes one position apiece, a minted byte between each two.
    let expected: Vec<(u64, u64)> = (1..=5_001u64).map(|position| (if position % 2 == 1 { position.div_ceil(2) } else { 2_501 + position / 2 }, 1)).collect();
    assert_eq!(ispans.iter().map(|ispan| (ispan.i_start, ispan.width)).collect::<Vec<_>>(), expected);
    assert!(ispans.iter().all(|ispan| ispan.origin == draft));
}

/// Checks that a panel of the whole draft re-takes the draft on a moved base
/// (skep #934; P4's "publish all of this draft", PUB-3.108's "what the draft
/// now arranges"), at a first version and at a later one.
///
/// D, staged from the memberless edition, opens its whole-draft panel here;
/// a SECOND DEVICE publishes the whole draft as E.1, moving D's base. The
/// confirm is `restated` naming `base` E.1 and `standing: at_head`,
/// `selection` empty though the held ispans' words went to the board by
/// identity; the panel holds the draft as it now stands, so the next confirm
/// is `inert: unchanged`, nothing sent — never the empty version the held
/// ispans would compose over a base with words. D writes on; a fresh
/// panel here, the second device publishing the whole draft again as E.2,
/// and the confirm is `restated` naming `base` E.2 alone, the standing
/// `at_head` both times, then `inert: unchanged`, nothing sent: at a later
/// version too the panel follows the draft the board rewrote. Published in
/// part, the panel re-takes what the draft now holds, the ispans' indices the
/// new list's, and the next confirm publishes the whole draft against the
/// new base (the mutant that leaves the whole panel's held ispans in place
/// publishes an empty version; the one that keeps the misaligned `selection`
/// difference says ispans moved that the panel re-took).
#[test]
fn a_whole_draft_panel_re_takes_the_draft_when_its_base_moves() {
    let (g, edition, d) = staged_ground("the quick brown fox");
    let open = |g: &Ground, draft: &str| g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let confirm = |g: &Ground| g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let restated = |base: &str, standing: Option<&str>| {
        let mut v = json!({"outcome": "restated", "left": [], "superseded": [], "came": [], "removals_undone": [], "removals_came": [], "selection": [], "base": base});
        if let Some(standing) = standing {
            v["standing"] = json!(standing);
        }
        v
    };
    let unchanged = |refused: Value| assert_eq!((refused["outcome"].as_str(), refused["arm"].as_str(), refused["inert"].as_str()), (Some("refused"), Some("inert"), Some("unchanged")), "{refused}");
    assert_eq!(open(&g, &d)["standing"], "first", "the panel of the whole draft, the bare document's chain empty");
    let second = second_device(&g.dir, &g.sd);
    open(&second, &d);
    let e1 = format!("{edition}.1");
    assert_eq!(confirm(&second)["member"].as_str(), Some(e1.as_str()), "the whole draft published from the second device");
    let before = g.position();
    let first = confirm(&g);
    crate::shapes::assert_declared("Restated", &first);
    assert_eq!(but_its_names(&first), restated(&e1, Some("at_head")), "the base moved, the standing typed against it");
    assert_eq!(g.position(), before, "nothing sent");
    unchanged(confirm(&g));
    assert_eq!(g.position(), before, "nothing sent");
    // A later version: D writes on, this device opens afresh, the second
    // device publishes what D now holds.
    g.call("publication.cancel", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    g.op(json!({"op": "insert", "doc": d, "at": {"subspace": "1", "ordinal": "20"}, "values": [" jumps"], "as_of": g.position()}));
    assert_eq!(open(&g, &d)["standing"], "at_head", "D's base is E.1, the head");
    open(&second, &d);
    let e2 = format!("{edition}.2");
    assert_eq!(confirm(&second)["member"].as_str(), Some(e2.as_str()), "the second device publishes D's whole draft again");
    let before = g.position();
    let later = confirm(&g);
    assert_eq!(but_its_names(&later), restated(&e2, None), "the standing at_head both times, the base moved alone");
    assert_eq!(g.position(), before, "nothing sent");
    unchanged(confirm(&g));
    assert_eq!(g.position(), before, "nothing sent");
    // Published in part: S holds twelve words of its own and E.2's words —
    // two ispans, the second at position thirteen. The second device publishes
    // S's first six as E.3, and S's whole-draft panel here re-takes what S
    // now holds, three ispans: the second at position seven, so no held ispan
    // is compared with a new one at its index (the empty `selection`), and
    // the next confirm publishes the whole draft against E.3, as E.4.
    g.call("publication.cancel", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let s = g.staged(&e2, "abcdefghijkl");
    assert_eq!(open(&g, &s)["standing"], "at_head", "S's base E.2 heads the chain");
    second.call("publication.open", json!({"session": second.session, "draft": s, "doc": edition, "selection": [{"origin": s, "i_start": 1, "width": 6}], "readable_drafts": [s], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let e3 = format!("{edition}.3");
    assert_eq!(confirm(&second)["member"].as_str(), Some(e3.as_str()), "the first six of S published from the second device");
    second.shell.shutdown();
    let before = g.position();
    let part = confirm(&g);
    assert_eq!(but_its_names(&part), restated(&e3, None), "at_head both times; the re-take's ispans read as no placement difference");
    assert_eq!(g.position(), before, "nothing sent");
    let acked = confirm(&g);
    let e4 = format!("{edition}.4");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str()), (Some("acknowledged"), Some(e4.as_str())), "the whole of S as it now stands, against E.3: {acked}");
    assert_eq!(g.text(&e4, 12), "abcdefghijkl", "the words a whole-draft command publishes, the published six among them");
}

/// Checks that a held selection the draft has wholly left is re-stated and
/// then refused, nothing sent (PUB-3.108; skep #934): no empty version lands
/// on a moved base.
///
/// A selection the page passes holds D's fresh words at a later version; a
/// SECOND DEVICE publishes the whole draft as E.2, re-windowing them at
/// their kept place, so the held ispan stands absent. The confirm is
/// `restated` naming `base` E.2 with the ispan placed `absent` and the words that
/// were not chosen, nothing sent;
/// the next confirm is refused `selection_not_arranged`, nothing sent. A
/// panel of the whole draft over a draft EMPTIED while its base moved keeps
/// the held ispans, each re-stated absent, and is refused the same at the next
/// confirm (the mutant that lets the selection through publishes an empty
/// head; the one that takes the emptied draft whole publishes an empty
/// member too).
#[test]
fn a_held_selection_the_draft_has_wholly_left_is_re_stated_and_then_refused() {
    let (g, edition, d) = staged_ground("the quick brown fox");
    let open = |g: &Ground, draft: &str, selection: Option<Value>| {
        let mut args = json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]});
        if let Some(selection) = selection {
            args["selection"] = selection;
        }
        g.call("publication.open", args).unwrap_or_else(|r| panic!("{r}"))
    };
    let confirm = |g: &Ground| g.call("publication.confirm", json!({"session": g.session}));
    open(&g, &d, None);
    let e1 = format!("{edition}.1");
    assert_eq!(confirm(&g).unwrap_or_else(|r| panic!("{r}"))["member"].as_str(), Some(e1.as_str()));
    g.op(json!({"op": "insert", "doc": d, "at": {"subspace": "1", "ordinal": "20"}, "values": [" jumps"], "as_of": g.position()}));
    // D's fresh words are the draft's own ispan past E.1's nineteen: the open's
    // strict read is the premise that it stands whole there.
    open(&g, &d, Some(json!([{"origin": d, "i_start": 20, "width": 6}])));
    let second = second_device(&g.dir, &g.sd);
    open(&second, &d, None);
    let e2 = format!("{edition}.2");
    assert_eq!(confirm(&second).unwrap_or_else(|r| panic!("{r}"))["member"].as_str(), Some(e2.as_str()), "the second device publishes the whole draft, the held ispan re-windowed");
    let before = g.position();
    let restated = confirm(&g).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("Restated", &restated);
    assert_eq!(but_its_names(&restated), json!({"outcome": "restated", "left": [], "superseded": [], "came": [], "removals_undone": [], "removals_came": [], "selection": [{"ispan": 0, "placement": "absent"}], "base": e2, "not_chosen": [{"ordinal": 1, "width": 25, "origin": edition}]}), "the held ispan gone, its base moved, the standing at_head both times, and a part was chosen");
    assert_eq!(g.position(), before, "nothing sent");
    let refused = confirm(&g).unwrap_err();
    assert_eq!((refused.name(), refused.to_value()["index"].as_u64()), ("selection_not_arranged", Some(0)), "{refused}");
    assert_eq!(g.position(), before, "nothing sent: no empty version");
    // The whole panel over a draft emptied while its base moves: the second
    // device publishes D whole again, then deletes every word.
    g.call("publication.cancel", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    g.op(json!({"op": "insert", "doc": d, "at": {"subspace": "1", "ordinal": "26"}, "values": ["!"], "as_of": g.position()}));
    open(&g, &d, None);
    open(&second, &d, None);
    let e3 = format!("{edition}.3");
    assert_eq!(confirm(&second).unwrap_or_else(|r| panic!("{r}"))["member"].as_str(), Some(e3.as_str()));
    second.op(json!({"op": "delete", "doc": d, "p": {"subspace": "1", "ordinal": "1"}, "width": "26", "as_of": second.position()}));
    second.shell.shutdown();
    let before = g.position();
    let held = confirm(&g).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((held["outcome"].as_str(), held["base"].as_str()), (Some("restated"), Some(e3.as_str())), "{held}");
    let placed = held["selection"].as_array().expect("the held ispans, re-stated");
    assert!(!placed.is_empty() && placed.iter().all(|p| p["placement"] == "absent"), "the emptied draft keeps the held ispans, each absent: {held}");
    assert_eq!(g.position(), before, "nothing sent");
    let refused = confirm(&g).unwrap_err();
    assert_eq!(refused.name(), "selection_not_arranged", "{refused}");
    assert_eq!(g.position(), before, "nothing sent: no empty version");
}

/// Checks the open's read of the draft's merge marker and the claim it
/// composes from it (the merge bridge lane; `client.md` §4b.1's merge row,
/// `land`): the request carries `supersede` ONLY for the marker's published
/// daughters and ONLY where the marker's head is the trunk's head as read
/// at the open, by a direct probe, never off the standing.
///
/// D publishes E.1 and E.2; S, staged from E.1 and behind, publishes the
/// daughter E.1.1 with its own words; L, a level draft staged from E.2,
/// takes the merge of E.2 with E.1.1 (`merge.compose`), its marker naming
/// E.1.1 under head E.2. L's `publication.open` answers `count.supersede
/// [E.1.1]` and its panel, count and acknowledgment are declared; the
/// `confirm` is acknowledged E.3 with `supersede [E.1.1]`, what rode, and
/// `in_claims` at E.1.1 answers one active claim homed in E whose `new` is
/// E.3 — the daughter marked superseded in the member's commit. Then a
/// marked draft BEHIND the head: L2 takes the merge of E.3 with E.2.1 (a
/// daughter S2 publishes under E.2), a SECOND DEVICE's shell publishes E.4
/// meanwhile, and L2's open — the marker's head E.3 no longer the trunk's
/// — carries no claim, `count.supersede []`, its standing `behind`; its
/// confirm lands a daughter E.3.1 with no claim. An unmarked draft's open
/// carries none, and its acknowledgment says none rode: the body today's
/// (the mutants that claim off the standing alone send a claim at a marked
/// draft the trunk moved past, which the board refuses whole; the one that
/// composes the claim from `sides` unfiltered claims a private draft).
#[test]
fn the_open_on_a_marked_draft_carries_the_claim_only_where_the_markers_head_is_the_trunks() {
    let (g, edition) = published_ground();
    let open = |g: &Ground, draft: &str| g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let confirm = |g: &Ground| g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    // D publishes E.1, then E.2; S, behind at E.1, publishes the daughter
    // E.1.1 with its own words.
    let d = g.staged(&edition, "the fox");
    open(&g, &d);
    let e1 = format!("{edition}.1");
    assert_eq!(confirm(&g)["member"].as_str(), Some(e1.as_str()));
    let s = g.addr(skep_client::board::frames::stage(&e1, None));
    g.op(json!({"op": "insert", "doc": s, "at": {"subspace": "1", "ordinal": "8"}, "values": [" today"], "as_of": g.position()}));
    g.op(json!({"op": "insert", "doc": d, "at": {"subspace": "1", "ordinal": "8"}, "values": [" jumps"], "as_of": g.position()}));
    open(&g, &d);
    let e2 = format!("{edition}.2");
    assert_eq!(confirm(&g)["member"].as_str(), Some(e2.as_str()));
    open(&g, &s);
    let e11 = format!("{e1}.1");
    assert_eq!(confirm(&g)["member"].as_str(), Some(e11.as_str()), "the daughter under E.1");
    // L, level with the head, takes the merge of E.2 with E.1.1.
    let l = g.addr(skep_client::board::frames::stage(&e2, None));
    let landed = g.call("merge.compose", json!({"session": g.session, "doc": edition, "alternative": e11, "into": l})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((landed["outcome"].as_str(), landed["into"].as_str()), (Some("landed"), Some(l.as_str())), "{landed}");
    let marker = sole(&g.op(skep_client::board::frames::doc_metadata(&[&l])))["merge"].clone();
    assert_eq!((marker["sides"].clone(), marker["head"].as_str()), (json!([e11]), Some(e2.as_str())), "the marker the open reads: {marker}");
    // The open on the marked draft at the head: the claim rides.
    let panel = open(&g, &l);
    crate::shapes::assert_declared("PublicationPanel", &panel);
    crate::shapes::assert_declared("Count", &panel["count"]);
    assert_eq!((panel["count"]["supersede"].clone(), panel["standing"].as_str()), (json!([e11]), Some("at_head")), "the marker's published daughter, the marker's head the trunk's: {panel}");
    let counted = g.call("publication.count", json!({"session": g.session})).unwrap();
    assert_eq!(counted["count"]["supersede"], json!([e11]), "the count carries the claim as data: {counted}");
    let acked = confirm(&g);
    crate::shapes::assert_declared("Acknowledged", &acked);
    let e3 = format!("{edition}.3");
    assert_eq!((acked["member"].as_str(), acked["supersede"].clone()), (Some(e3.as_str()), json!([e11])), "the claim rode: {acked}");
    let text = g.text(&e3, 19);
    assert!(text.starts_with("the fox") && text.contains(" jumps") && text.contains(" today") && text.len() == 19, "{text:?}");
    let claims = g.call("op", json!({"guest": true, "board": g.board, "frame": skep_client::board::frames::in_claims(&e11)})).unwrap();
    let rows = claims["claims"].as_array().cloned().unwrap_or_default();
    assert_eq!(rows.len(), 1, "one claim at the daughter: {claims}");
    assert_eq!((rows[0]["new"].as_str(), rows[0]["home"].as_str(), rows[0]["active"].as_bool().unwrap_or(true)), (Some(e3.as_str()), Some(edition.as_str()), true), "homed in the trunk, naming the member: {claims}");
    // A marked draft BEHIND the head carries none: L2's merge of E.3 with
    // E.2.1, then a second device moves the head to E.4.
    let s2 = g.addr(skep_client::board::frames::stage(&e2, None));
    g.op(json!({"op": "insert", "doc": s2, "at": {"subspace": "1", "ordinal": "14"}, "values": [" high"], "as_of": g.position()}));
    open(&g, &s2);
    let e21 = format!("{e2}.1");
    assert_eq!(confirm(&g)["member"].as_str(), Some(e21.as_str()), "the daughter under E.2");
    let l2 = g.addr(skep_client::board::frames::stage(&e3, None));
    let landed = g.call("merge.compose", json!({"session": g.session, "doc": edition, "alternative": e21, "into": l2})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(landed["outcome"].as_str(), Some("landed"), "{landed}");
    let second = second_device(&g.dir, &g.sd);
    let t = second.addr(skep_client::board::frames::stage(&e3, None));
    second.op(json!({"op": "insert", "doc": t, "at": {"subspace": "1", "ordinal": "20"}, "values": ["!"], "as_of": second.position()}));
    open(&second, &t);
    let e4 = format!("{edition}.4");
    assert_eq!(confirm(&second)["member"].as_str(), Some(e4.as_str()), "the head moved to E.4");
    second.shell.shutdown();
    let behind = open(&g, &l2);
    assert_eq!((behind["count"]["supersede"].clone(), behind["standing"].as_str()), (json!([]), Some("behind")), "a marked draft behind the head claims nothing: {behind}");
    let daughter = confirm(&g);
    assert_eq!((daughter["member"].as_str(), daughter["supersede"].clone()), (Some(format!("{e3}.1").as_str()), json!([])), "the daughter lands with no claim: {daughter}");
    // An unmarked draft: no claim, and the acknowledgment says none rode.
    let plain = g.addr(skep_client::board::frames::stage(&e4, None));
    g.op(json!({"op": "insert", "doc": plain, "at": {"subspace": "1", "ordinal": "21"}, "values": ["?"], "as_of": g.position()}));
    let unmarked = open(&g, &plain);
    assert_eq!(unmarked["count"]["supersede"], json!([]), "{unmarked}");
    let acked = confirm(&g);
    assert_eq!((acked["member"].as_str(), acked["supersede"].clone()), (Some(format!("{edition}.5").as_str()), json!([])), "{acked}");
}

/// Checks that a draft placing one ispan twice publishes whole (skep #753).
///
/// A draft staged from the memberless edition reads `abcd`; its four words
/// are copied after themselves — `abcdabcd`, one ispan of the draft's own
/// identity at two places. `publication.open` and `confirm`: the shot
/// composed off the draft's image names the ispan at both places, the confirm
/// is acknowledged, and the member reads `abcdabcd` (the mutant that images
/// the doubled ispan once composes a shot of the first place alone, and the
/// member reads `abcd`).
#[test]
fn a_draft_placing_an_ispan_of_its_own_words_twice_publishes_whole() {
    use skep_client::board::frames::retrieve_v;
    let (g, edition, draft) = staged_ground("abcd");
    let text = |read: &Value| -> String { read["items"].as_array().unwrap().iter().map(|i| i["content"].as_str().unwrap_or("")).collect() };
    g.op(json!({"op": "copy", "doc": draft, "at": {"subspace": "1", "ordinal": "5"}, "specs": [{"source": draft, "span": {"start": "1.1", "width": "0.4"}}], "as_of": g.position()}));
    assert_eq!(text(&g.op(retrieve_v(&draft, 1, 9))), "abcdabcd");
    g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("the shot over the doubled ispan is composed and acknowledged: {r}"));
    let e1 = format!("{edition}.1");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str()), (Some("acknowledged"), Some(e1.as_str())), "{acked}");
    let member = g.call("op", json!({"guest": true, "board": g.board, "frame": retrieve_v(&e1, 1, 9)})).unwrap();
    assert_eq!(text(&member), "abcdabcd", "the member holds the ispan at both places: {member}");
}

/// Checks that a held ispan arranged at a second place since the panel is
/// re-stated, and then lands at both (PUB-3.108; the link-sets design §5.7).
///
/// A draft of the memberless edition reads `abcd`, one ispan the panel holds;
/// the ispan is copied after itself while the panel stands. The confirm
/// answers `restated`, the ispan's `places` under its declared shape and the
/// second of them as `added`, nothing sent; the next confirm is acknowledged and
/// the member reads `abcdabcd`.
#[test]
fn an_ispan_arranged_at_a_second_place_since_the_panel_is_re_stated_and_lands_at_both() {
    use skep_client::board::frames::retrieve_v;
    let (g, edition, draft) = staged_ground("abcd");
    g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    g.op(json!({"op": "copy", "doc": draft, "at": {"subspace": "1", "ordinal": "5"}, "specs": [{"source": draft, "span": {"start": "1.1", "width": "0.4"}}], "as_of": g.position()}));
    assert_eq!(g.text(&draft, 9), "abcdabcd", "the premise: the ispan twice since the panel");
    let before = g.position();
    let restated = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("re-stated, never refused: {r}"));
    crate::shapes::assert_declared("Restated", &restated);
    assert_eq!(but_its_names(&restated), json!({"outcome": "restated", "left": [], "superseded": [], "came": [], "removals_undone": [], "removals_came": [], "selection": [{"ispan": 0, "placement": {"places": [1, 5]}}], "added": [{"ordinal": 5, "width": 4, "origin": draft}]}), "the ispan re-stated at both places, the second told as added");
    assert_eq!(g.position(), before, "nothing sent");
    assert_eq!(g.states_once(1), ["restated"], "{:?}", g.states());
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let e1 = format!("{edition}.1");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str()), (Some("acknowledged"), Some(e1.as_str())), "{acked}");
    let member = g.call("op", json!({"guest": true, "board": g.board, "frame": retrieve_v(&e1, 1, 9)})).unwrap();
    assert_eq!(member["items"].as_array().unwrap().iter().map(|i| i["content"].as_str().unwrap_or("")).collect::<String>(), "abcdabcd", "the version holds what the draft shows: {member}");
    assert_eq!(g.states_once(3), ["restated", "sent", "acknowledged"], "{:?}", g.states());
}

/// Checks that a held panel's re-open keeps a second place the re-statement
/// showed (PUB-3.108; the link-sets design §5.7).
///
/// A panel over `abcd` and a window onto `O` is re-stated with `abcd` at a
/// second place, then held behind `O`'s own publication. `O`'s part is
/// named since, so the re-open runs the open's reads again: the ispan stays
/// at both places, and the confirm lands them, the window by its
/// counterpart.
#[test]
fn a_held_panels_re_open_keeps_a_second_place_the_re_statement_showed() {
    use skep_client::board::frames::retrieve_v;
    let (g, edition, draft) = staged_ground("abcd");
    let origin = g.draft("quote");
    g.op(json!({"op": "copy", "doc": draft, "at": {"subspace": "1", "ordinal": "5"}, "specs": [{"source": origin, "span": {"start": "1.1", "width": "0.5"}}], "as_of": g.position()}));
    let open_draft = json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft, origin], "published": [edition]});
    let panel = g.call("publication.open", open_draft.clone()).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(panel["windows"][0]["ispan"], 1, "the premise: the window is the second held ispan: {panel}");
    g.op(json!({"op": "copy", "doc": draft, "at": {"subspace": "1", "ordinal": "10"}, "specs": [{"source": draft, "span": {"start": "1.1", "width": "0.4"}}], "as_of": g.position()}));
    let restated = g.call("publication.confirm", json!({"session": g.session, "answers": {"1.0": "keep_private"}})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(restated["selection"], json!([{"ispan": 0, "placement": {"places": [1, 10]}}]), "{restated}");
    // O published at the mint form, the draft's panel held behind its panel.
    g.call("publication.open", json!({"session": g.session, "draft": origin, "mint": "1.0.1", "readable_drafts": [origin], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let minted = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert!(minted["edition"].is_string(), "an edition minted: {minted}");
    let held = g.call("publication.open", open_draft).unwrap_or_else(|r| panic!("{r}"));
    assert!(held["hold"]["since"].is_u64(), "re-opened from behind O's panel: {held}");
    assert_eq!(held["windows"][0]["parts"][0]["admits"], json!(["counterpart", "drop"]), "the part named since: {held}");
    let acked = g.call("publication.confirm", json!({"session": g.session, "answers": {"1.0": "counterpart"}})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(acked["outcome"].as_str(), Some("acknowledged"), "{acked}");
    let e1 = format!("{edition}.1");
    let member = g.call("op", json!({"guest": true, "board": g.board, "frame": retrieve_v(&e1, 1, 14)})).unwrap();
    assert_eq!(member["items"].as_array().unwrap().iter().map(|i| i["content"].as_str().unwrap_or("")).collect::<String>(), "abcdquoteabcd", "the ispan at both places, the window by its counterpart: {member}");
}

/// Checks that an open in another form than a held panel's is refused.
///
/// Every panel stands as it stood, and a differing selection still ends the
/// hold (skep #979; item 1 (a)). A, staged from the memberless edition E, holds
/// a mint-form panel behind B's. An open of A at the document form is refused
/// exactly `other_panel` naming A and the account the panel mints under,
/// nothing read and no event said; B's panel still stands, `publication.cancel`
/// saying `cancelled` of B, and A's panel re-opens in its own form, its hold's
/// `since` beside it and no standing. An open of A at the document form with a
/// selection of its own then ends that panel: the draft opened afresh,
/// `standing: first` and no hold (the mutants that compare no form, that stand
/// or drop the panel at the refusal, and that compare ahead of the selection).
#[test]
fn an_open_in_another_form_than_a_held_panels_is_refused_and_every_panel_stands_as_it_stood() {
    let (g, edition, a) = staged_ground("abcd");
    let b = g.draft("elsewhere");
    let mint = |draft: &str| json!({"session": g.session, "draft": draft, "mint": "1.0.1", "readable_drafts": [draft], "published": [edition]});
    g.call("publication.open", mint(&a)).unwrap_or_else(|r| panic!("{r}"));
    g.call("publication.open", mint(&b)).unwrap_or_else(|r| panic!("{r}"));
    g.index_caught_up();
    let (dials, said) = (op_dials(&g.shell), g.states().len());
    let refused = g.call("publication.open", json!({"session": g.session, "draft": a, "doc": edition})).unwrap_err().to_value();
    crate::shapes::assert_declared("OtherPanelRefusal", &refused);
    assert_eq!(refused, json!({"kind": "shell", "name": "other_panel", "draft": a, "mint": "1.0.1"}), "{refused}");
    assert_eq!((op_dials(&g.shell), g.states().len()), (dials, said), "nothing read and no event said");
    g.call("publication.cancel", json!({"session": g.session})).unwrap();
    let cancelled = wait_for(&g.seen, |e| e.name == EventName::Publication && e.data["state"] == "cancelled");
    assert_eq!(cancelled.data["draft"].as_str(), Some(b.as_str()), "B's panel stood and was cancelled: {:?}", cancelled.data);
    let held = g.call("publication.open", json!({"session": g.session, "draft": a, "mint": "1.0.1"})).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &held);
    assert!(held["hold"]["since"].is_u64() && held.get("standing").is_none(), "A's panel held as it stood, in its own form: {held}");
    let selection = json!([{"origin": a, "i_start": 1, "width": 3}]);
    let fresh = g
        .call("publication.open", json!({"session": g.session, "draft": a, "doc": edition, "selection": selection, "readable_drafts": [a], "published": [edition]}))
        .unwrap_or_else(|r| panic!("a differing selection ends the hold: {r}"));
    assert_eq!((fresh["standing"].as_str(), fresh.get("hold")), (Some("first"), None), "opened afresh at the document form: {fresh}");
}

/// Checks that each member a re-open passes is compared with the panel's.
///
/// A member left out is the panel's own (skep #979). A, staged from the
/// memberless edition E, holds a document-form panel carrying the claim behind
/// B's. An open of A passing one member in another form — another document, the
/// mint form, `claim` off, an `also`, a `notes`, a `readable_drafts` or a
/// `published` naming another document — is refused exactly `other_panel`
/// naming A and E, nothing read. One passing every member as the panel holds
/// it, `readable_drafts` empty, the draft joining it as at a fresh open,
/// re-opens the panel with its hold's `since`; and, the panel held behind B
/// again, one passing the draft and E alone re-opens it with the claim it holds
/// (the mutants that drop any one member's comparison, that compare after the
/// reads, that read a member left out as its default, and that compare
/// `readable_drafts` without the draft).
#[test]
fn every_member_a_re_open_passes_is_the_panels_and_one_left_out_is_its_own() {
    let (g, edition) = published_ground();
    let other = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let a = g.staged(&edition, "abcd");
    let b = g.draft("elsewhere");
    let x = g.draft("another");
    let open_a = |members: Value| {
        let mut args = json!({"session": g.session, "draft": a});
        args.as_object_mut().unwrap().extend(members.as_object().unwrap().clone());
        g.call("publication.open", args)
    };
    let open_b = json!({"session": g.session, "draft": b, "mint": "1.0.1", "readable_drafts": [b], "published": [edition]});
    open_a(json!({"doc": edition, "claim": true, "readable_drafts": [a], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    g.call("publication.open", open_b.clone()).unwrap_or_else(|r| panic!("{r}"));
    for members in [
        json!({"doc": other}),
        json!({"mint": "1.0.1"}),
        json!({"doc": edition, "claim": false}),
        json!({"doc": edition, "also": [x]}),
        json!({"doc": edition, "notes": [x]}),
        json!({"doc": edition, "readable_drafts": [a, x]}),
        json!({"doc": edition, "published": [edition, other]}),
    ] {
        g.index_caught_up();
        let dials = op_dials(&g.shell);
        let refused = open_a(members.clone()).map_err(|r| r.to_value());
        assert_eq!(refused, Err(json!({"kind": "shell", "name": "other_panel", "draft": a, "doc": edition})), "{members}");
        assert_eq!(op_dials(&g.shell), dials, "{members}: refused before any read");
    }
    let same = open_a(json!({"doc": edition, "claim": true, "also": [], "notes": [], "readable_drafts": [], "published": [edition]})).unwrap_or_else(|r| panic!("every member the panel's: {r}"));
    assert!(same["hold"]["since"].is_u64(), "re-opened from behind B's panel: {same}");
    g.call("publication.open", open_b).unwrap_or_else(|r| panic!("{r}"));
    let left_out = open_a(json!({"doc": edition})).unwrap_or_else(|r| panic!("the members left out the panel's own: {r}"));
    assert_eq!((left_out["hold"]["since"].is_u64(), left_out["count"]["claim"].as_bool()), (true, Some(true)), "re-opened with the claim it holds: {left_out}");
}

/// Checks that the same open after a `restated` confirm re-opens the panel.
///
/// It is the way on the re-statement names, and the next confirm lands
/// (skep #979; PUB-3.108). A panel over `abcd` passes `readable_drafts`
/// empty, the draft joining it as at every fresh open, and the ispan is copied
/// after itself while it stands: the confirm answers `restated`.
/// `publication.open` with the very same members re-opens the panel, never
/// refused, and the next confirm is acknowledged, the member reading
/// `abcdabcd` (the mutant that compares `readable_drafts` without the draft
/// joining it refuses the re-open).
#[test]
fn the_same_open_after_a_restated_confirm_re_opens_the_panel_and_lands() {
    let (g, edition, draft) = staged_ground("abcd");
    let inputs = json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [], "published": [edition]});
    g.call("publication.open", inputs.clone()).unwrap_or_else(|r| panic!("{r}"));
    g.op(json!({"op": "copy", "doc": draft, "at": {"subspace": "1", "ordinal": "5"}, "specs": [{"source": draft, "span": {"start": "1.1", "width": "0.4"}}], "as_of": g.position()}));
    let restated = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(restated["outcome"], "restated", "the premise: the ispan at a second place since the panel: {restated}");
    g.call("publication.open", inputs).unwrap_or_else(|r| panic!("the way on the re-statement names: {r}"));
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let e1 = format!("{edition}.1");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str()), (Some("acknowledged"), Some(e1.as_str())), "{acked}");
    let member = g.call("op", json!({"guest": true, "board": g.board, "frame": skep_client::board::frames::retrieve_v(&e1, 1, 9)})).unwrap();
    assert_eq!(member["items"].as_array().unwrap().iter().map(|i| i["content"].as_str().unwrap_or("")).collect::<String>(), "abcdabcd", "{member}");
}

/// Checks that a panel is gone with its session before its death is said.
///
/// A session's end takes it out of the table and then says `session-died`,
/// and the bus's watcher drops its panels after every subscriber has heard: a
/// call under the next session can fall between. Here the table alone lets
/// the session go, two panels under it, one standing and one held. Under the
/// next session `count` and `confirm` are refused `no_panel` naming it, with
/// nothing sent, `ended` is said once for each panel, and an open on the held
/// panel's draft is a fresh one; the death then said drops nothing of the new
/// panel's and says `ended` for none again, and the confirm lands (the mutant
/// that leaves a dead session's panels to the watcher publishes at the first
/// confirm what the dead session opened).
#[test]
fn a_panel_is_gone_with_its_session_before_its_death_is_said() {
    let (g, edition, held) = staged_ground("abc");
    let standing = g.staged(&edition, "xyz");
    let open = |session: &str, draft: &str| {
        g.call("publication.open", json!({"session": session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"))
    };
    open(&g.session, &held);
    open(&g.session, &standing);
    g.shell.sessions.close(&g.session).expect("the session stood");
    let next = g.call("session", json!({"board": g.board})).unwrap()["session"].as_str().unwrap().to_string();
    let before = g.position();
    for call in ["publication.confirm", "publication.count"] {
        let refused = g.call(call, json!({"session": next})).map_or_else(|r| r.to_value(), |answered| panic!("{call} acted on the dead session's panel: {answered}"));
        assert_eq!((refused["name"].as_str(), refused["session"].as_str()), (Some("no_panel"), Some(next.as_str())), "{call}: {refused}");
    }
    assert_eq!(g.position(), before, "nothing sent");
    assert_eq!(g.states_once(2), ["ended", "ended"], "each panel of the dead session, once");
    let opened = open(&next, &held);
    assert!(opened["hold"].is_null(), "a fresh panel, none held: {opened}");
    g.shell.bus.emit(EventName::SessionDied, json!({"session": g.session, "reason": crate::sessions::closed()}));
    let acked = g.call("publication.confirm", json!({"session": next})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str()), (Some("acknowledged"), Some(format!("{edition}.1").as_str())), "{acked}");
    assert_eq!(g.states_once(4), ["ended", "ended", "sent", "acknowledged"], "the death said, no panel ends twice");
}

/// THE PRIVATE RIDER through the shell (the link-sets design §5.7 (vi′);
/// skep #894): after a first version, the draft holds a strong mark of its
/// own over the member's words, its public copy in `E.1` with the accept
/// claim in the draft, and the held removal of the copy. `publication.open`
/// answers the removal under its declared shape with `original` the draft's
/// mark and `rest` empty — every word covered — and the price counts the
/// rider in its place, the sixth of the lists; `publication.confirm` lands
/// the version, after which the copy and the original are both retracted,
/// the original's retraction homed in the draft, and the feed row names the
/// draft.
#[test]
fn a_held_removals_original_is_answered_under_its_shape_and_ended_by_the_confirm() {
    use skep_client::board::frames::{find_links_ftt, T_HELD_REMOVAL};
    use skep_client::board::T_RETRACTION;
    use skep_client::publication::price::{Term, LISTS};
    let (g, edition, draft) = staged_ground("the quick brown fox");
    let inputs = json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]});
    g.call("publication.open", inputs.clone()).unwrap_or_else(|r| panic!("{r}"));
    let first = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let member = format!("{edition}.1");
    assert_eq!(first["member"].as_str(), Some(member.as_str()), "{first}");
    // The strong mark in the draft over "quick", its copy in E.1 over the
    // same words, the accept claim in the draft, the held removal.
    let strong = "1.1.0.1.0.1.0.3.23.2";
    let original = g.addr(json!({"op": "make_link", "home": draft, "from": {"addrs": []}, "to": [{"source": draft, "span": {"start": "1.5", "width": "0.5"}}], "ty": {"addrs": [strong]}}));
    let copy = g.addr(json!({"op": "make_link", "home": member, "from": {"addrs": []}, "to": [{"source": member, "span": {"start": "1.5", "width": "0.5"}}], "ty": {"addrs": [strong]}}));
    g.addr(json!({"op": "assert_sup", "home": draft, "old": original, "new": copy}));
    g.addr(json!({"op": "make_link", "home": draft, "from": {"addrs": []}, "to": {"addrs": [copy]}, "ty": {"addrs": [T_HELD_REMOVAL]}}));
    let panel = g.call("publication.open", inputs).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("Formatting", &panel["formatting"]);
    let removals = panel["formatting"]["removals"].as_array().unwrap();
    assert_eq!(removals.len(), 1, "{panel}");
    crate::shapes::assert_declared("Removal", &removals[0]);
    assert_eq!((removals[0]["mark"].as_str(), removals[0]["original"].as_str(), removals[0]["rest"].as_array().map(Vec::len)), (Some(copy.as_str()), Some(original.as_str()), Some(0)), "{}", removals[0]);
    let rider = LISTS.iter().position(|(term, _)| *term == Term::Originals).expect("the rider is a list");
    assert_eq!((rider, panel["price"]["lists"].as_array().map(Vec::len)), (5, Some(LISTS.len())), "{}", panel["price"]);
    assert_eq!(panel["price"]["lists"][rider], json!(1), "{}", panel["price"]);
    assert_eq!(panel["count"]["r"], json!(1), "{}", panel["count"]);
    let before = g.position();
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(acked["member"].as_str(), Some(format!("{edition}.2").as_str()), "{acked}");
    let at = acked["at"].as_u64().unwrap();
    assert!(at > before);
    let retractions = |link: &str| g.call("op", json!({"session": g.session, "frame": find_links_ftt(T_RETRACTION, link)})).unwrap()["addrs"].as_array().map(Vec::len);
    assert_eq!((retractions(&copy), retractions(&original)), (Some(1), Some(1)), "the copy and its original both retracted");
    let ended = g.call("op", json!({"session": g.session, "frame": find_links_ftt(T_RETRACTION, &original)})).unwrap();
    assert!(ended["addrs"][0].as_str().unwrap().starts_with(&format!("{draft}.0.2.")), "the original's retraction homed in the draft: {ended}");
    let entry = g.shell.sessions.get(&g.session).unwrap();
    let rows = changes_under(&entry.board, &entry.token, &edition, at - 1);
    let row = rows.iter().find(|r| r["at"] == at && r["op"] == "publish").unwrap_or_else(|| panic!("the publish row at {at}: {rows:?}"));
    let docs: Vec<&str> = row["docs"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(docs.contains(&draft.as_str()) && docs.contains(&member.as_str()), "the row names the draft, the original's home, and E.1, the copy's: {docs:?}");
}

/// How many content positions `doc` arranges, read under the session.
fn content_extent(g: &Ground, doc: &str) -> u64 {
    let set = g.op(frames::span_set(doc));
    set["set"].as_array().into_iter().flatten().find(|span| span["start"] == "1.1").and_then(|span| span["width"].as_str()?.rsplit('.').next()?.parse().ok()).unwrap_or(0)
}

/// A draft of the claimant's holding `ispans` ispans of its own words, no two
/// I-adjacent: twice as many bytes typed as one ispan, then every second kept
/// by one write.
fn fragmented_own(g: &Ground, draft: &str, ispans: u64) {
    let extent = content_extent(g, draft);
    let typed = g.op(json!({"op": "insert", "doc": draft, "at": {"subspace": "1", "ordinal": (extent + 1).to_string()}, "values": ["w".repeat(2 * ispans as usize)], "as_of": g.position()}));
    let first = typed["addr"].as_str().expect("the first byte's address");
    let (chain, start) = first.rsplit_once('.').unwrap();
    let start: u64 = start.parse().unwrap();
    let kept: Vec<Value> = (0..ispans).map(|k| frames::shot_ispan(draft, &format!("{chain}.{}", start + 2 * k), 1)).collect();
    let set = g.op(frames::set_arrangement(draft, &[frames::placed(extent + 1, 2 * ispans, &kept)], g.position(), None, None, None, None));
    assert_eq!(set["resp"], "ack", "{set}");
}

/// Puts `ispans` ispans at the head of `draft`, a position each: `own` typed
/// words of the draft's, each after as many windows onto `x`'s words —
/// every second address of a published document's — the last word the
/// last ispan. Two writes: the words typed, then every second kept among the
/// windows. Answers the first word's address; word `k` stands at position
/// `(k + 1) × (⌊(ispans − own) ÷ own⌋ + 1)`, the last at `ispans`.
fn interleaved(g: &Ground, x: &str, draft: &str, own: u64, ispans: u64) -> String {
    let typed = g.op(json!({"op": "insert", "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["!".repeat(2 * own as usize)], "as_of": g.position()}));
    let first = typed["addr"].as_str().expect("the first byte's address").to_string();
    let (chain, start) = first.rsplit_once('.').unwrap();
    let start: u64 = start.parse().unwrap();
    let between = (ispans - own) / own;
    let mut placed: Vec<Value> = Vec::with_capacity(ispans as usize);
    let mut window = 0u64;
    for word in 0..own {
        let before = if word + 1 == own { ispans - own - window } else { between };
        placed.extend((window..window + before).map(|k| frames::shot_ispan(x, &format!("{x}.0.1.{}", 1 + 2 * k), 1)));
        window += before;
        placed.push(frames::shot_ispan(draft, &format!("{chain}.{}", start + 2 * word), 1));
    }
    let set = g.op(frames::set_arrangement(draft, &[frames::placed(1, 2 * own, &placed)], g.position(), None, None, None, None));
    assert_eq!(set["resp"], "ack", "{set}");
    first
}

/// The ispans one region read resolves.
const REGION_BUDGET: u64 = 1 << 12;

/// The ispans of the longest drafts here: four region reads' worth, and more
/// spans than a frame lists. The most a frame places, four times as many, is
/// the daemon's own suite's (`publication_reads`): a build with no optimisation
/// takes longer over one than the client waits, on a machine with other work.
const LONG: u64 = 1 << 14;

/// Opens the panel `args` asks for, counts it and cancels it: a panel and a
/// price, the count's the open's.
fn opened(g: &Ground, case: &str, args: Value) -> Value {
    let panel = g.call("publication.open", args).unwrap_or_else(|r| panic!("{case}: {r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    crate::shapes::assert_declared("Price", &panel["price"]);
    let counted = g.call("publication.count", json!({"session": g.session})).unwrap_or_else(|r| panic!("{case}: {r}"));
    assert_eq!(counted["price"], panel["price"], "{case}: the count's price is the open's, nothing switched");
    g.call("publication.cancel", json!({"session": g.session})).unwrap_or_else(|r| panic!("{case}: {r}"));
    panel
}

/// A panel's ispans, units and reads, and what its price is over.
fn priced_at(panel: &Value) -> (Option<u64>, Option<u64>, Option<u64>, Value) {
    (panel["price"]["lists"][0].as_u64(), panel["price"]["units"].as_u64(), panel["price"]["reads"].as_u64(), panel["price"]["over"].clone())
}

/// A published document of as many words as [`LONG`] windows onto every second
/// one of them take.
fn windowed(g: &Ground) -> String {
    let x = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    g.op(json!({"op": "insert", "doc": x, "at": {"subspace": "1", "ordinal": "1"}, "values": ["x".repeat(2 * LONG as usize)], "deposit": skep_client::board::T_ENROLL, "as_of": g.position()}));
    x
}

/// Fills `draft` with [`LONG`] ispans, `own` typed words among windows onto `x`.
fn long(g: &Ground, x: &str, draft: &str, own: u64) {
    interleaved(g, x, draft, own, LONG);
    assert_eq!(content_extent(g, draft), LONG, "the premise: a position an ispan");
}

/// THE OPEN PAST THE ISPAN BUDGET, against the daemon. A draft past the 4,096
/// ispans one region read resolves is opened and counted as any draft is: a
/// panel and a price, no refusal. A new module's first publication, 4,097
/// ispans of its own words at the mint form, and a draft of as many staged
/// from an edition, at the document form, each priced inside every budget,
/// thirty reads and two sevenths an ispan: the place found by a descent, its
/// piece, and its fence stab. `publication.count` answers each panel its
/// price again, here and in the two cells below.
#[test]
fn the_open_and_the_count_answer_a_panel_and_a_price_for_a_draft_past_the_ispan_budget() {
    let g = over_daemon(ground);
    let budget = REGION_BUDGET;
    // A NEW MODULE: 4,097 ispans of its own words, its first publication.
    let module = g.addr(json!({"op": "create_new_document", "account": "1.0.1"}));
    fragmented_own(&g, &module, budget + 1);
    let panel = opened(&g, "mint, 4,097 own ispans", json!({"session": g.session, "draft": module, "mint": "1.0.1", "claim": true, "readable_drafts": [module], "published": []}));
    // A place an ispan, each opening where the one before it ends: the commit
    // that refuses finds each by a descent of the draft's four levels.
    let ispan_for_ispan = 30 * (budget + 1) + (2 * (budget + 1)).div_ceil(7);
    assert_eq!(priced_at(&panel), (Some(budget + 1), Some(budget + 1), Some(ispan_for_ispan), json!([])), "a descent, a piece and a fence stab, an ispan: {}", panel["price"]);
    // THE DOCUMENT FORM: as many, in a draft staged from an edition.
    let edition = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let staged = g.addr(frames::stage(&edition, None));
    fragmented_own(&g, &staged, budget + 1);
    let panel = opened(&g, "document, 4,097 own ispans", json!({"session": g.session, "draft": staged, "doc": edition, "readable_drafts": [staged], "published": [edition]}));
    assert_eq!((priced_at(&panel), panel["edition_links"].as_u64()), ((Some(budget + 1), Some(budget + 1), Some(ispan_for_ispan), json!([])), Some(0)), "{}", panel["price"]);
}

/// A draft of 16,384 ispans — a typed word among 16,383 windows onto a
/// published document — at both forms, and a selection of 4,097 of its
/// ispans: each priced, the one word re-windowed at its place, 115 steps and
/// its fence stab, and a lookup for each window placed by reference.
#[test]
fn a_typed_word_among_thousands_of_windows_is_priced_at_its_place_by_the_open_and_the_count() {
    let g = over_daemon(ground);
    let x = windowed(&g);
    let free = g.addr(json!({"op": "create_new_document", "account": "1.0.1"}));
    long(&g, &x, &free, 1);
    let panel = opened(&g, "mint, 16,384 ispans", json!({"session": g.session, "draft": free, "mint": "1.0.1", "claim": true, "readable_drafts": [free], "published": [x]}));
    // One place in a tree of four levels, its fence stab, and a lookup a
    // window.
    let word = 115 + 1;
    assert_eq!(priced_at(&panel), (Some(LONG), Some(1), Some(word + LONG - 1), json!([])), "the one word re-windowed at its place: {}", panel["price"]);
    let second = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let staged = g.addr(frames::stage(&second, None));
    long(&g, &x, &staged, 1);
    let panel = opened(&g, "document, 16,384 ispans", json!({"session": g.session, "draft": staged, "doc": second, "readable_drafts": [staged], "published": [second, x]}));
    assert_eq!(priced_at(&panel), (Some(LONG), Some(1), Some(word + LONG - 1), json!([])), "{}", panel["price"]);
    // A SELECTION of 4,097 of its ispans, the typed word the last.
    let budget = REGION_BUDGET;
    let selection: Vec<Value> = (LONG - budget - 1..LONG - 1).map(|k| json!({"origin": x, "i_start": 1 + 2 * k, "width": 1})).chain([json!({"origin": staged, "i_start": 1, "width": 1})]).collect();
    assert_eq!(selection.len() as u64, budget + 1);
    let panel = opened(&g, "document, 4,097 ispans selected of 16,384", json!({"session": g.session, "draft": staged, "doc": second, "selection": selection, "readable_drafts": [staged], "published": [second, x]}));
    assert_eq!(priced_at(&panel), (Some(budget + 1), Some(1), Some(word + budget), json!([])), "{}", panel["price"]);
}

/// MANY TYPED WORDS in a draft of 16,384 ispans, each a place apart from the
/// others among the windows: priced at the places, 93 steps a word in a tree
/// of four levels and its fence stab, and a lookup a window. Three hundred are
/// far inside the reads' budget; 7,431 are the most it holds, by the price's
/// own arithmetic. A draft of one more is past it, and the price says so —
/// `over` names `reads` and by how much — where the open answered a refusal.
#[test]
fn many_typed_words_among_windows_are_priced_at_their_places_and_past_the_reads_budget_say_so() {
    let g = over_daemon(ground);
    let x = windowed(&g);
    let reads_budget = 708_608u64;
    let words = |own: u64| 93 * own + own.div_ceil(7) + 21 + own + (LONG - own);
    assert_eq!((reads_budget - words(7_431), words(7_432) - reads_budget), (58, 35), "the premise: the counts against the budget");
    for (own, over) in [(300u64, json!([])), (7_432, json!([{"term": "reads", "by": 35}]))] {
        let many = g.addr(json!({"op": "create_new_document", "account": "1.0.1"}));
        long(&g, &x, &many, own);
        let panel = opened(&g, "mint, typed words in 16,384 ispans", json!({"session": g.session, "draft": many, "mint": "1.0.1", "claim": true, "readable_drafts": [many], "published": [x]}));
        assert_eq!(priced_at(&panel), (Some(LONG), Some(own), Some(words(own)), over), "{own} words: priced at their places: {}", panel["price"]);
    }
}

/// THE PANEL's OWN READ PAST THE ISPAN BUDGET, against the daemon: the
/// document's own links on the words a shot re-inserts, read over those
/// words' places. A draft staged from an edition whose first version
/// stands takes 4,100 ispans of its own words, one after another: their
/// places are ONE span of the draft resolving more ispans than one region
/// read answers. And a draft of 16,384 ispans holds 5,000 typed words each
/// between windows: their places are more spans than one frame carries.
/// Each open answers its panel, `edition_links` the three links the
/// version holds on those words — one on the first word, one on the last,
/// and one with an end in each of two parts, counted once. A read of the
/// first draft's places cut by their spans alone is the board's refusal,
/// the one span resolving more ispans than a region read answers.
#[test]
fn the_open_counts_the_documents_own_links_on_re_inserted_words_past_the_ispan_budget() {
    let g = over_daemon(ground);
    let citation = "1.1.0.1.0.1.0.3.13";
    // An edition, its first version published from the draft staged off it.
    let versioned = || -> (String, String, String) {
        let edition = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
        let draft = g.staged(&edition, "the quick brown fox");
        g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
        let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
        assert_eq!(acked["outcome"].as_str(), Some("acknowledged"), "version 1: {acked}");
        let member = format!("{edition}.1");
        (edition, draft, member)
    };
    // A link of the member's own on the draft's words at `from`, and at
    // `to` where it has a second end.
    let link = |member: &str, draft: &str, from: u64, to: Option<u64>| {
        let end = |at: u64| json!([{"source": draft, "span": {"start": format!("1.{at}"), "width": "0.1"}}]);
        g.addr(json!({"op": "make_link", "home": member, "from": end(from), "to": to.map_or_else(|| json!({"addrs": []}), end), "ty": {"addrs": [citation]}}));
    };
    let budget = REGION_BUDGET;

    // ONE SPAN PAST THE ISPANS: 4,100 ispans of the draft's own words after the
    // first version's nineteen, at positions 20 to 4,119.
    let (edition, draft, member) = versioned();
    fragmented_own(&g, &draft, budget + 4);
    assert_eq!(content_extent(&g, &draft), 19 + budget + 4);
    link(&member, &draft, 20, None);
    link(&member, &draft, 19 + budget + 4, None);
    link(&member, &draft, 25, Some(19 + budget + 2));
    let refused = g.call("op", json!({"session": g.session, "frame": frames::find_links_v(&draft, &[(20, budget + 4)])})).unwrap_err().to_value();
    assert_eq!((refused["name"].as_str(), refused["op"].as_str()), (Some("image_too_large"), Some("find_links_v")), "the premise: the words' one span is past one region read: {refused}");
    let panel = g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((panel["edition_links"].as_u64(), panel["p3_stands"].as_bool(), panel["price"]["units"].as_u64()), (Some(3), Some(true), Some(budget + 4)), "the member's three links on the re-inserted words: {}", panel["price"]);
    g.call("publication.cancel", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));

    // MORE SPANS THAN A FRAME: 5,000 typed words, each after two windows, in a
    // draft of 16,384 ispans.
    let longest = LONG;
    let own = 5_000u64;
    let x = windowed(&g);
    let (edition, draft, member) = versioned();
    interleaved(&g, &x, &draft, own, longest);
    let at = |word: u64| if word + 1 == own { longest } else { (word + 1) * ((longest - own) / own + 1) };
    link(&member, &draft, at(0), None);
    link(&member, &draft, at(own - 1), None);
    link(&member, &draft, at(10), Some(at(own - 10)));
    let places: Vec<(u64, u64)> = (0..own).map(|word| (at(word), 1)).collect();
    let refused = g.call("op", json!({"session": g.session, "frame": frames::find_links_v(&draft, &places)})).unwrap_err().to_value();
    assert_eq!(refused["name"].as_str(), Some("malformed"), "the premise: the words' places are more spans than one frame carries: {refused}");
    let panel = g.call("publication.open", json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition, x]})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((panel["edition_links"].as_u64(), panel["p3_stands"].as_bool(), panel["price"]["units"].as_u64()), (Some(3), Some(true), Some(own)), "the member's three links on the scattered words: {}", panel["price"]);
    // Five thousand places apart in a tree of four levels, 93 steps a
    // word, their fence stabs and a lookup a window: inside the reads'
    // budget.
    let reads = 93 * own + own.div_ceil(7) + 21 + own + (longest - own);
    assert_eq!((panel["price"]["reads"].as_u64(), &panel["price"]["over"]), (Some(reads), &json!([])), "and the price, inside the reads' budget at the words' places: {}", panel["price"]);
    assert!(reads < 708_608, "the premise: 5,000 words inside the budget");
}

/// Returns what a raw `publish_cost` answer prices its request at, as the
/// price spells it: the units, the in-lock reads, the entries' reads among
/// them and the staged bytes, and its five budgets.
fn priced_raw(cost: &Value) -> (Value, Value) {
    let n = |member: &str| cost[member].as_u64().unwrap_or_else(|| panic!("`{member}` of a publish_cost answer: {cost}"));
    let entry_reads = n("homes") * n("entries");
    (
        json!({"units": n("units"), "reads": entry_reads + n("rewindow") + n("fence") + n("by_reference"), "entry_reads": entry_reads, "bytes": n("staged_bytes")}),
        json!({"read_budget": n("read_budget"), "entry_budget": n("entry_budget"), "byte_budget": n("byte_budget"), "unit_budget": n("unit_budget"), "position_budget": n("position_budget")}),
    )
}

/// Returns the figures of `priced`'s price the board answers, and its
/// budgets, as [`priced_raw`] spells a raw answer's.
fn priced_figures(priced: &Value) -> (Value, Value) {
    let price = &priced["price"];
    (
        json!({"units": price["units"], "reads": price["reads"], "entry_reads": price["entry_reads"], "bytes": price["bytes"]}),
        json!({"read_budget": priced["read_budget"], "entry_budget": priced["entry_budget"], "byte_budget": priced["byte_budget"], "unit_budget": priced["unit_budget"], "position_budget": priced["position_budget"]}),
    )
}

/// THE PRICE WITH NO PANEL, against the daemon, at a thousand ispans, at
/// 4,097 and at 16,384. For the members an open takes, `publication.price`
/// answers the price the open's panel answers, the figures and the five
/// budgets a `publish_cost` sent raw answers for the request the open
/// composes — the one frame of that kind the call sends is that request's —
/// and it stands no panel: a `count` after it finds none. It asks the board
/// fewer frames than the open, the count and the cancel an agent priced a
/// part by, the price asked once where they asked it twice, and it sends no
/// write (the mutants that stand the panel, answer a figure of the shell's
/// own, or leave a budget out answer otherwise).
#[test]
fn a_price_with_no_panel_is_the_boards_price_of_the_request_an_open_composes() {
    priced_as_an_open_composes(|g| {
        let budget = REGION_BUDGET;
        // A thousand ispans of a new module's own words, at the mint form.
        let module = g.addr(json!({"op": "create_new_document", "account": "1.0.1"}));
        fragmented_own(g, &module, 1_000);
        // 4,097 of a draft's own, staged from an edition: the document form.
        let edition = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
        let staged = g.addr(frames::stage(&edition, None));
        fragmented_own(g, &staged, budget + 1);
        vec![
            (1_000, json!({"session": g.session, "draft": module, "mint": "1.0.1", "claim": true, "readable_drafts": [module], "published": []})),
            (budget + 1, json!({"session": g.session, "draft": staged, "doc": edition, "readable_drafts": [staged], "published": [edition]})),
        ]
    });
}

/// The same of a draft of 16,384 ispans, a typed word among windows onto a
/// published document's words.
#[test]
fn a_price_with_no_panel_of_a_long_draft_is_the_boards_price_of_the_request_an_open_composes() {
    priced_as_an_open_composes(|g| {
        let x = windowed(g);
        let draft = g.addr(json!({"op": "create_new_document", "account": "1.0.1"}));
        long(g, &x, &draft, 1);
        vec![(LONG, json!({"session": g.session, "draft": draft, "mint": "1.0.1", "claim": true, "readable_drafts": [draft], "published": [x]}))]
    });
}

fn priced_as_an_open_composes(cases: impl FnOnce(&Ground) -> Vec<(u64, Value)>) {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    let cases = cases(&g);
    let writes = ["publish", "set_arrangement", "insert", "delete", "copy", "rearrange", "make_link", "create_new_document", "create_new_version"];
    for (ispans, args) in cases {
        // An agent's price by a panel: open, count, cancel.
        g.index_caught_up();
        let from = relay.ops().len();
        let panel = g.call("publication.open", args.clone()).unwrap_or_else(|r| panic!("{ispans}: {r}"));
        g.call("publication.count", json!({"session": g.session})).unwrap_or_else(|r| panic!("{ispans}: {r}"));
        g.call("publication.cancel", json!({"session": g.session})).unwrap_or_else(|r| panic!("{ispans}: {r}"));
        let by_a_panel = relay.ops().split_off(from);
        let composed = relay.frames().split_off(from).into_iter().rfind(|frame| frame["op"] == "publish_cost").unwrap_or_else(|| panic!("{ispans}: the open's price asked: {by_a_panel:?}"));
        assert_eq!(panel["price"]["lists"][0].as_u64(), Some(ispans), "the premise: {}", panel["price"]);
        // The price with no panel: one call.
        let from = relay.ops().len();
        let priced = g.call("publication.price", args).unwrap_or_else(|r| panic!("{ispans}: {r}"));
        let alone = relay.ops().split_off(from);
        let asked: Vec<Value> = relay.frames().split_off(from).into_iter().filter(|frame| frame["op"] == "publish_cost").collect();
        crate::shapes::assert_declared("PublicationPriced", &priced);
        assert_eq!(priced["price"], panel["price"], "{ispans}: the open's price");
        assert_eq!(asked, std::slice::from_ref(&composed), "{ispans}: one price asked of the board, of the request the open composes");
        let raw = g.op(composed);
        assert_eq!(priced_figures(&priced), priced_raw(&raw), "{ispans}: the board's figures and its budgets, as a raw `publish_cost` answers them: {raw}");
        let count = |ops: &[String], kind: &str| ops.iter().filter(|op| *op == kind).count();
        assert_eq!((count(&by_a_panel, "publish_cost"), count(&alone, "publish_cost")), (2, 1), "{ispans}: the price asked once, where the open and the count each asked it");
        assert!(alone.len() < by_a_panel.len() && alone.iter().all(|op| !writes.contains(&op.as_str())), "{ispans}: fewer frames than the panel's three calls, and no write: {alone:?} against {by_a_panel:?}");
        // No panel stands.
        let none = g.call("publication.count", json!({"session": g.session})).unwrap_err();
        assert_eq!(none.name(), "no_panel", "{ispans}: the price stood no panel: {none}");
    }
    g.shell.shutdown();
    sd.shutdown();
}

/// THE PRICE WITH NO PANEL, keyed as the count keys a panel, and every panel
/// left as it stood, against the daemon. Over a draft with a window part and
/// a note on its words: with `switches` and `answers` the price is the one
/// `publication.count` answers the standing panel under them, and with none
/// the open's. The standing panel is not read and not touched: its next
/// `count` answers as it did, a price of its own draft over another
/// selection — which an open takes to end the panel — among the calls
/// between; and a panel held behind another's answers its re-open as held,
/// its answers kept (the mutant that composes through the open's own path
/// drops the panel a differing selection names).
#[test]
fn a_price_with_no_panel_keys_as_the_count_does_and_leaves_every_panel_as_it_stood() {
    let (g, edition, draft) = staged_ground("the quick brown fox");
    let origin = g.draft("quote");
    let notes = g.draft("notes here");
    let citation = "1.1.0.1.0.1.0.3.13";
    g.op(json!({"op": "copy", "doc": draft, "at": {"subspace": "1", "ordinal": "20"}, "specs": [{"source": origin, "span": {"start": "1.1", "width": "0.5"}}], "as_of": g.position()}));
    g.addr(json!({"op": "make_link", "home": notes, "from": [{"source": origin, "span": {"start": "1.2", "width": "0.2"}}], "to": {"addrs": []}, "ty": {"addrs": [citation]}}));
    g.call("publication.open", json!({"session": g.session, "draft": origin, "mint": "1.0.1", "readable_drafts": [origin], "published": [edition]})).unwrap_or_else(|r| panic!("{r}"));
    let minted = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let published = minted["edition"].as_str().unwrap_or_else(|| panic!("an edition minted: {minted}")).to_string();
    let inputs = json!({"session": g.session, "draft": draft, "doc": edition, "notes": [notes], "readable_drafts": [draft, notes, origin], "published": [edition, published]});
    let with = |members: Value| {
        let mut args = inputs.clone();
        for (member, value) in members.as_object().unwrap() {
            args[member] = value.clone();
        }
        args
    };
    let keyed = json!({"switches": {"on": [notes]}, "answers": {"1.0": "counterpart"}});
    let price = |args: Value| g.call("publication.price", args).unwrap_or_else(|r| panic!("{r}"));

    // No panel stands: the price is composed afresh, and stands none.
    let unkeyed = price(inputs.clone());
    let under = price(with(keyed.clone()));
    assert_eq!(g.call("publication.count", json!({"session": g.session})).unwrap_err().name(), "no_panel", "two prices stood no panel");
    assert_ne!(unkeyed["price"], under["price"], "the premise: the switch and the answer move the price: {under}");
    let refused = g.call("publication.price", with(json!({"answers": {"1.0": "keep_private"}}))).unwrap_err();
    assert_eq!((refused.name(), refused.to_value()["what"].as_str()), ("malformed_args", Some("answers")), "an answer the part does not admit, as the count refuses it");

    // The panel opened and counted: the prices are its own.
    let panel = g.call("publication.open", inputs.clone()).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(unkeyed["price"], panel["price"], "with no switch and no answer, the open's price");
    let count = || {
        let mut args = keyed.clone();
        args["session"] = json!(g.session);
        g.call("publication.count", args).unwrap_or_else(|r| panic!("{r}"))
    };
    let count = || but_its_names(&count());
    let counted = count();
    assert_eq!(under["price"], counted["price"], "under the switches and the answers, the count's price");
    assert_eq!((under["price"]["lists"][2].as_u64(), counted["count"]["l"].as_u64()), (Some(1), Some(1)), "the premise: the note's link priced and counted: {counted}");

    // The standing panel as it stood, whatever is priced beside it.
    assert_eq!(price(inputs.clone())["price"], unkeyed["price"], "the price reads no panel: the standing one's switches are not its own");
    let part = json!([{"origin": draft, "i_start": 1, "width": 3}]);
    price(with(json!({"selection": part})));
    price(json!({"session": g.session, "draft": notes, "mint": "1.0.1", "readable_drafts": [notes], "published": []}));
    assert_eq!(count(), counted, "the standing panel answers its next count as before");

    // Held behind another draft's panel: as it stood there too.
    let other = g.draft("another module");
    g.call("publication.open", json!({"session": g.session, "draft": other, "mint": "1.0.1", "readable_drafts": [other], "published": []})).unwrap_or_else(|r| panic!("{r}"));
    let unkeyed_count = || but_its_names(&g.call("publication.count", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}")));
    let standing = unkeyed_count();
    price(with(json!({"selection": part})));
    price(with(keyed.clone()));
    assert_eq!(unkeyed_count(), standing, "the panel standing before the held one answers as before");
    let reopened = g.call("publication.open", inputs.clone()).unwrap_or_else(|r| panic!("{r}"));
    assert!(reopened["hold"]["since"].is_u64(), "the held panel re-opened as held, never composed afresh: {reopened}");
    assert!(reopened["rows"].as_array().unwrap().iter().any(|row| row["home"] == notes), "its answers kept, the counterpart still offering the note's row: {}", reopened["rows"]);
    assert_eq!(count(), counted, "and its next count as before");
}

/// THE PRICE OF A PUBLICATION GIVEN AS ITS OWN FRAME, against the daemon. A
/// new edition's frame — the mint form with its account, ispans of a
/// published document's words, a link of the member's own and a set it is
/// read with — no draft standing: `publication.price` sends the one frame,
/// a `publish_cost` of those members, and answers the figures and the five
/// budgets the same frame sent raw answers, the lists counted off the
/// frame. The head is where it stood and no document was minted. A frame
/// the board refuses is the call's refusal; one past a cap a frame must be
/// inside to parse is priced with nothing asked, the term named and the
/// budgets none (the mutant that mints a draft to price the frame moves the
/// head).
#[test]
fn a_publication_given_as_its_own_frame_is_priced_by_one_read_and_mints_nothing() {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    let x = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    g.op(json!({"op": "insert", "doc": x, "at": {"subspace": "1", "ordinal": "1"}, "values": ["words of a published document"], "deposit": skep_client::board::T_ENROLL, "as_of": g.position()}));
    let set = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let frame = json!({
        "mint": true, "account": "1.0.1",
        "ispans": [frames::shot_ispan(&x, &format!("{x}.0.1.1"), 5), frames::shot_ispan(&x, &format!("{x}.0.1.9"), 3)],
        "links": [frames::link_entry("member", json!({"member": [{"ordinal": "2", "width": "3"}]}), frames::addrs_end(&[&x]), frames::addrs_end(&["1.1.0.1.0.1.0.3.13"]), None)],
        "read_with": [set],
    });
    let with_session = |frame: &Value| {
        let mut args = frame.clone();
        args["session"] = json!(g.session);
        args
    };
    // The list of places is the index's too.
    g.index_caught_up();
    let (head, listed) = (g.position(), g.call("places", json!({"session": g.session})).unwrap()["docs"].as_array().map(Vec::len));
    let from = relay.ops().len();
    let priced = g.call("publication.price", with_session(&frame)).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(relay.ops().split_off(from), ["publish_cost"], "one read, and nothing else asked of the board");
    let sent = relay.frames().pop().expect("the frame");
    assert_eq!(sent, frames::publish_cost(frame.clone()), "the members as they were given, under the price's own op");
    crate::shapes::assert_declared("PublicationPriced", &priced);
    let raw = g.op(frames::publish_cost(frame.clone()));
    assert_eq!(raw["resp"], "publish_cost", "the premise: {raw}");
    assert_eq!(priced_figures(&priced), priced_raw(&raw), "the figures and the budgets the frame sent raw answers: {raw}");
    assert_eq!((&priced["price"]["lists"], priced["price"]["body"].as_u64(), &priced["price"]["over"]), (&json!([2, 0, 1, 0, 1, 0, 0, 0, 0, 0]), Some(sent.to_string().len() as u64), &json!([])), "the lists and the bytes read off the frame: {priced}");
    assert_eq!((g.position(), g.call("places", json!({"session": g.session})).unwrap()["docs"].as_array().map(Vec::len)), (head, listed), "the head unmoved, nothing minted");
    assert_eq!(g.call("publication.count", json!({"session": g.session})).unwrap_err().name(), "no_panel", "and no panel stood");

    // The document form under `require_head`: the flag is handed on as given,
    // beside the base the board judges it by, and the price is the one the
    // same frame has without it but for the flag's own bytes.
    let based = json!({"doc": x, "base": x, "base_extent": "0", "ispans": [frames::shot_ispan(&x, &format!("{x}.0.1.1"), 5)]});
    let mut asked = based.clone();
    asked["require_head"] = json!(true);
    let priced = g.call("publication.price", with_session(&asked)).unwrap_or_else(|r| panic!("{r}"));
    let sent = relay.frames().pop().expect("the frame");
    assert_eq!((&sent["require_head"], &sent), (&json!(true), &frames::publish_cost(asked.clone())), "the flag handed on with the members as given");
    let mut without = g.call("publication.price", with_session(&based)).unwrap_or_else(|r| panic!("{r}"));
    without["price"]["body"] = priced["price"]["body"].clone();
    assert_eq!(priced, without, "no figure of the board's moves with the flag");

    // A frame the board refuses: a member no publication carries.
    let mut unknown = frame.clone();
    unknown["selection"] = json!([]);
    let refused = g.call("publication.price", with_session(&unknown)).unwrap_err();
    assert!(refused.name() == "malformed" && refused.to_string().contains("unknown field 'selection'"), "the board's own refusal of the frame: {refused}");
    // A frame past the cap on what one frame places: nothing asked.
    let mut wide = frame.clone();
    wide["ispans"] = Value::Array((0..=1u64 << 16).map(|k| frames::shot_ispan(&x, &format!("{x}.0.1.{}", 1 + 2 * k), 1)).collect());
    let from = relay.ops().len();
    let over = g.call("publication.price", with_session(&wide)).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPriced", &over);
    assert_eq!((relay.ops().len(), &over["price"]["over"], &over["read_budget"], &over["entry_budget"]), (from, &json!([{"term": "ispans", "by": 1}]), &Value::Null, &Value::Null), "priced with no read: {over}");
    assert_eq!(g.position(), head, "the head where it stood");
    g.shell.shutdown();
    sd.shutdown();
}

/// Checks a new module's frame is priced as the draft its publication mints.
///
/// Against the daemon. A new module is published through a draft: the draft
/// is minted, then its publication mints the edition. Its frame — the mint
/// form with its account and ispans of words already on the board, no draft
/// standing — is priced before that draft exists, and the price answers the
/// bytes, and
/// every figure but `body`, that the publication is priced at once the
/// draft is minted and named: by the same frame naming it, and by the
/// draft's own form where a panel composes that frame. So the board prices
/// the draft the account's chain hands out next, and the edition after it.
/// `body` is the one figure the two forms count apart: a frame's is the
/// frame's own bytes as written, the read's request body, where a draft's is
/// the signed body composed of it. A frame that names its draft is priced
/// with no address predicted. Each price is said before any is judged
/// (`D-MEASURE`).
#[test]
fn a_new_modules_frame_is_priced_as_the_draft_its_publication_mints() {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    let x = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    g.op(json!({"op": "insert", "doc": x, "at": {"subspace": "1", "ordinal": "1"}, "values": ["words of a published document"], "deposit": skep_client::board::T_ENROLL, "as_of": g.position()}));
    let set = g.addr(json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let with = |frame: &Value, members: Value| {
        let mut args = frame.clone();
        for (member, value) in members.as_object().unwrap() {
            args[member] = value.clone();
        }
        args
    };
    let price = |args: Value| g.call("publication.price", args).unwrap_or_else(|r| panic!("{r}"));
    // What the board answers of a price, `body` apart.
    let figures = |priced: &Value| {
        let p = &priced["price"];
        json!({"lists": p["lists"], "values": p["values"], "units": p["units"], "reads": p["reads"], "entry_reads": p["entry_reads"], "bytes": p["bytes"], "over": p["over"], "budgets": priced_figures(priced).1})
    };
    // The modules: one ispan; several; and several with a link of the
    // member's own and a set it is read with, which no panel composes.
    let one = vec![frames::shot_ispan(&x, &format!("{x}.0.1.1"), 5)];
    let several = vec![frames::shot_ispan(&x, &format!("{x}.0.1.1"), 5), frames::shot_ispan(&x, &format!("{x}.0.1.9"), 3), frames::shot_ispan(&x, &format!("{x}.0.1.20"), 4)];
    let linked = json!({
        "mint": true, "account": "1.0.1", "ispans": several,
        "links": [frames::link_entry("member", json!({"member": [{"ordinal": "2", "width": "3"}]}), frames::addrs_end(&[&x]), frames::addrs_end(&["1.1.0.1.0.1.0.3.13"]), None)],
        "read_with": [set],
    });
    let modules = [
        ("one ispan", json!({"mint": true, "account": "1.0.1", "ispans": one}), true),
        ("several ispans", json!({"mint": true, "account": "1.0.1", "ispans": several}), true),
        ("several ispans, a link and a read-with", linked, false),
    ];
    let mut judged = Vec::new();
    for (module, frame, composable) in modules {
        // The frame, priced before its draft exists: one read, nothing minted.
        let head = g.position();
        let from = relay.ops().len();
        let framed = price(with(&frame, json!({"session": g.session})));
        let asked: Vec<Value> = relay.frames().split_off(from).into_iter().filter(|sent| sent["op"] == "publish_cost").collect();
        assert_eq!(asked.len(), 1, "{module}: the frame is priced by one read: {asked:?}");
        assert_eq!(g.position(), head, "{module}: the frame's price minted nothing");
        let sent = asked.into_iter().next().expect("the frame");
        // The draft the module's publication mints, holding the frame's
        // words by identity.
        let draft = g.addr(json!({"op": "create_new_document", "account": "1.0.1"}));
        let mut at = 1u64;
        for ispan in frame["ispans"].as_array().unwrap() {
            let (first, width): (u64, u64) = (ispan["i_start"].as_str().unwrap().rsplit('.').next().unwrap().parse().unwrap(), ispan["width"].as_str().unwrap().parse().unwrap());
            g.op(json!({"op": "copy", "doc": draft, "at": {"subspace": "1", "ordinal": at.to_string()}, "specs": [{"source": x, "span": {"start": format!("1.{first}"), "width": format!("0.{width}")}}], "as_of": g.position()}));
            at += width;
        }
        // The same frame naming its draft, and the draft's own form.
        let named = price(with(&frame, json!({"session": g.session, "draft": draft})));
        eprintln!("D-MEASURE price of a new module of {module}, its frame before the draft: {}", framed["price"]);
        eprintln!("D-MEASURE price of a new module of {module}, its frame naming the draft: {}", named["price"]);
        let mut by_the_draft = None;
        if composable {
            let from = relay.ops().len();
            let drafted = price(json!({"session": g.session, "draft": draft, "mint": "1.0.1", "readable_drafts": [draft], "published": []}));
            let composed = relay.frames().split_off(from).into_iter().rfind(|sent| sent["op"] == "publish_cost").expect("the draft's price asked");
            eprintln!("D-MEASURE price of a new module of {module}, its draft's own form: {}", drafted["price"]);
            by_the_draft = Some((drafted, composed));
        }
        judged.push((module, frame, sent, framed, named, draft, by_the_draft));
    }
    for (module, frame, sent, framed, named, draft, by_the_draft) in judged {
        assert_eq!(figures(&framed), figures(&named), "{module}: the frame's price before its draft exists is its price once the draft is minted and named");
        assert_eq!(framed["price"]["body"].as_u64(), Some(sent.to_string().len() as u64), "{module}: a frame's `body` is the frame's own bytes as written, the read's request body");
        if let Some((drafted, composed)) = by_the_draft {
            assert_eq!(composed, frames::publish_cost(with(&frame, json!({"draft": draft}))), "{module}: the premise: the draft's form composes the frame with its draft named");
            assert_eq!(figures(&framed), figures(&drafted), "{module}: and it is the price of the draft's own form");
            assert_ne!(framed["price"]["body"], drafted["price"]["body"], "{module}: `body` alone counts another thing in each form: {} and {}", framed["price"], drafted["price"]);
        }
    }
    g.shell.shutdown();
    sd.shutdown();
}

/// Checks a publication decides "already retracted" as the board does.
///
/// Through the shell, against the daemon. After a first version, two marks
/// of the member's own stand with their held removals in the draft. One is active,
/// and a look-alike stands aimed at it — a link typed by the registry
/// document, an ancestor of the retraction type, homed in the published
/// member — which the four-set search over the retraction type answers. The
/// other was retracted and its retraction retracted since, so that search
/// answers nothing for it while its tombstone stands. The panel lists the
/// first removal and leaves the second off its job list as spent, by each
/// mark's own state; the confirm sends one `retract` entry, the frame signed over the
/// body the board composes, and lands at the first send with the active
/// mark's retraction. Decided by the search, the panel would show the first
/// spent and send the second's entry, which the board's plan skips: a body
/// it does not compose, refused `attestation_invalid:signature`.
#[test]
fn a_publication_takes_a_mark_off_past_a_look_alike_and_spends_one_whose_retraction_was_retracted() {
    use skep_client::board::frames::{find_links_ftt, read_link, T_HELD_REMOVAL};
    use skep_client::board::T_RETRACTION;
    let (g, edition, draft) = staged_ground("the quick brown fox");
    let inputs = json!({"session": g.session, "draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]});
    g.call("publication.open", inputs.clone()).unwrap_or_else(|r| panic!("{r}"));
    let first = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    let member = format!("{edition}.1");
    assert_eq!(first["member"].as_str(), Some(member.as_str()), "{first}");
    let strong = "1.1.0.1.0.1.0.3.23.2";
    let mark = |at: u64| g.addr(json!({"op": "make_link", "home": member, "from": {"addrs": []}, "to": [{"source": member, "span": {"start": format!("1.{at}"), "width": "0.5"}}], "ty": {"addrs": [strong]}}));
    let (kept, undone) = (mark(5), mark(11));
    for held in [&kept, &undone] {
        g.addr(json!({"op": "make_link", "home": draft, "from": {"addrs": []}, "to": {"addrs": [held]}, "ty": {"addrs": [T_HELD_REMOVAL]}}));
    }
    // The look-alike, aimed at the active mark from a published home.
    g.addr(json!({"op": "make_link", "home": member, "from": {"addrs": []}, "to": {"addrs": [kept]}, "ty": {"addrs": ["1.1.0.1.0.1"]}}));
    // The other mark retracted, and its retraction retracted.
    let record = g.addr(json!({"op": "nullify", "home": member, "target": undone}));
    g.addr(json!({"op": "nullify", "home": member, "target": record}));
    let searched = |link: &str| g.call("op", json!({"session": g.session, "frame": find_links_ftt(T_RETRACTION, link)})).unwrap()["addrs"].as_array().map(Vec::len);
    let state = |link: &str| g.call("op", json!({"session": g.session, "frame": read_link(&[link])})).unwrap()["links"][0]["retracted_at"].as_u64();
    assert_eq!((searched(&kept), searched(&undone)), (Some(1), Some(0)), "the premise: the search answers the look-alike, and no retraction of the mark whose retraction was retracted");
    assert!(state(&kept).is_none() && state(&undone).is_some(), "the premise: the board's own state of each mark");

    let panel = g.call("publication.open", inputs).unwrap_or_else(|r| panic!("{r}"));
    // The job list holds the removals not spent: the active mark's alone.
    let listed: Vec<(Option<&str>, Option<bool>)> = panel["formatting"]["removals"].as_array().unwrap().iter().map(|r| (r["mark"].as_str(), r["spent"].as_bool())).collect();
    assert_eq!(listed, [(Some(kept.as_str()), Some(false))], "each removal by its mark's state, the spent one off the list: {}", panel["formatting"]);
    assert_eq!(panel["count"]["r"], json!(1), "one mark to take off: {}", panel["count"]);
    let before = g.position();
    let acked = g.call("publication.confirm", json!({"session": g.session})).unwrap_or_else(|r| panic!("the frame is signed over the body the board composes: {r}"));
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str()), (Some("acknowledged"), Some(format!("{edition}.2").as_str())), "{acked}");
    let at = acked["at"].as_u64().unwrap();
    assert!(at > before);
    assert_eq!(state(&kept), Some(at), "the publication landed with the mark's retraction, at its own position");
    assert!(state(&undone).is_some_and(|retracted| retracted < before), "and the other mark's tombstone stands where it stood");
}
