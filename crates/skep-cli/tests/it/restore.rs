//! THE SIXTEENTH COMMAND through the binary (`skep restore`; B3-S7): THE USAGE
//! FORMS refused before any socket opens, exit 2 — no draft, no `--at`, an
//! `--at` or an `--as-of` that is no position, the two the wrong way round, a
//! draft that is no address or is given twice, another command's flag — while
//! the whole form reaches the dead board, the draft first or behind `--draft`; THE WHOLE WALK
//! on the real daemon — a draft typed in two bursts put back to the state after
//! the first, the talk saying what the draft held and the way back, the report
//! one JSON document with nothing else on stdout, the draft's image the state's
//! ispan; then `--at` at the head refused `not_past`, exit 1, nothing on
//! stdout, nothing written. THE STATE ITS CALLER READ: `--as-of` lets a restore
//! land while the draft stands as it did there and refuses it after any edit,
//! the line to look and the line to go on each typed as printed; a position that
//! the board has not reached is refused; the way back, typed as printed, puts
//! the draft back, and after one more edit writes nothing; and without the flag
//! the restore says what it went by. And NO LOOK IS WRITTEN IN: each kind of draft of an
//! import that stopped, of one given up and of a whole one is refused.

use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};
use skep_client::tree::home::trees;
use skep_client::tree::read::Reader;

use crate::common::{s, scrub, skep, Passing, Run};
use crate::editing::text;
use crate::import::{committed, op_of, Stand};
use crate::merge::{report, Rig};

/// A port nothing listens at: a run that reaches it is exit 4, so a usage
/// refusal judged ahead of it is seen to open no socket.
const DEAD: &str = "http://127.0.0.1:1";

/// `skep restore --board … --dir …` with `extra`; `--principal` omitted,
/// the store's one binding standing in for it.
fn restore(rig: &Rig, extra: &[&str]) -> Run {
    let mut args = vec!["restore", "--board", &rig.origin, "--dir", s(&rig.store)];
    args.extend_from_slice(extra);
    skep(&args, &[], None)
}

/// THE USAGE FORMS are judged whole before any socket opens (§2.3's exit 2):
/// each refusal names what is wrong with the help beneath it, stdout empty,
/// against a dead port; the whole form reaches the dead board.
#[test]
fn the_usage_forms_are_refused_before_any_socket() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let draft = "1.0.1.0.66";
    let refused = |extra: &[&str], words: &str| {
        let mut args = vec!["restore", "--board", DEAD, "--dir", s(&store)];
        args.extend_from_slice(extra);
        let r = skep(&args, &[], None);
        assert_eq!(r.code, 2, "{extra:?}: {r:?}");
        assert!(r.err.contains(words), "{extra:?}: {}", r.err);
        assert!(r.err.contains("\n\nPut a draft back as it was.\n\n") && r.err.ends_with("`skep help restore` gives its options and all else.\n"), "the opening beneath the refusal: {}", r.err);
        assert!(r.out.is_empty(), "{extra:?}: {}", r.out);
    };
    refused(&["--at", "3"], "<draft> is required");
    refused(&[draft], "--at <n> is required");
    refused(&["not-an-address", "--at", "3"], "<draft>: 'not-an-address' is not an address");
    refused(&["--draft", draft, "--at", "3"], "`--draft` is not a flag of `restore`: the draft is typed as the first argument");
    refused(&[draft, "1.0.1.0.67", "--at", "3"], "`restore` takes one <draft>");
    refused(&[draft, "--at", "3", "--as-of", "x"], "--as-of: 'x' is not a position");
    refused(&[draft, "--at", "9", "--as-of", "3"], "--at 9 is not before --as-of 3: --at names the earlier position");
    refused(&[draft, "--at", "3", "--as-of", "3"], "--at 3 is not before --as-of 3");
    refused(&[draft, "--at", "x"], "--at: 'x' is not a position");
    refused(&[draft, "--at", "-1"], "--at: '-1' is not a position");
    refused(&[draft, "--at", "3", "--kind", "1.0.1.0.65"], "`--kind` is not a flag of `restore`");
    refused(&[draft, "--at", "3", "--at", "4"], "`--at` is given at most once at `restore`");
    for whole in [&[draft, "--at", "3"][..], &["--at", "3", "--as-of", "4", draft]] {
        let r = skep(&[&["restore", "--board", DEAD, "--dir", s(&store), "--principal", "1"], whole].concat(), &[], None);
        assert_eq!(r.code, 4, "the whole form reaches the dead board: {r:?}");
    }
    assert!(!store.exists(), "nothing written");
}

/// THE WHOLE WALK: a draft typed in two bursts — "the cat", " sat" — put
/// back to the first by `--at` its position; the talk before and after the
/// write; the report; the image; then `--at` at the head refused `not_past`.
#[test]
fn the_whole_walk_puts_a_draft_back_and_prints_one_report() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let position = || rig.board.health().unwrap().log_position();
    let d = rig.draft();
    let d_s = d.to_string();
    let typed_insert = |ordinal: u64, text: &str| -> u64 {
        let as_of = position();
        let ack = Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": d_s, "at": {"subspace": "1", "ordinal": ordinal.to_string()}, "values": [text], "as_of": as_of})));
        ack["at"].as_u64().expect("the insert's position")
    };
    let p1 = typed_insert(1, "the cat");
    typed_insert(8, " sat");
    assert_eq!(rig.image(&token, &d, 11), vec![(format!("{d}.0.1.1"), "11".into())], "the premise: two bursts at one caret, one ispan");
    let as_of = position();
    let r = restore(&rig, &[&d_s, "--at", &p1.to_string(), "--as-of", &as_of.to_string()]);
    let mut v = report(&r);
    let landed_at = v["position"].as_u64().expect("the write's position");
    let back = v.as_object_mut().unwrap().remove("restore").expect("the line back");
    assert!(landed_at > as_of, "{v}");
    assert_eq!(
        v,
        json!({"act": "restore", "draft": d_s, "at": p1, "as_of": as_of, "position": landed_at, "ispans": [{"origin": d_s, "i_start": format!("{d}.0.1.1"), "width": "7"}], "extent": 7, "covered": 0, "marker": null}),
        "the report"
    );
    assert_eq!(rig.image(&token, &d, 7), vec![(format!("{d}.0.1.1"), "7".into())], "the draft holds the first burst");
    assert!(r.err.contains(&format!("restoring {d} to how it stood at position {p1}, at {}", rig.origin)), "the entry line: {}", r.err);
    assert!(r.err.contains(&format!("at position {p1} {d} held 7 positions in 1 ispan")), "the statement before the write: {}", r.err);
    assert!(!r.err.contains("carries a merge"), "no marker, nothing said of one: {}", r.err);
    assert!(r.err.contains(&format!("restored {d} at position {landed_at}: it holds what it held at position {p1}; to put it back as it stood before this restore, run `{}`", back.as_str().unwrap())), "the way back: {}", r.err);
    assert!(back.as_str().unwrap().starts_with(&format!("skep restore {d} --at {as_of} --as-of {landed_at} --board {} --dir ", rig.origin)), "{back}");
    // AT THE HEAD: no past state lies there.
    let head = position();
    let r = restore(&rig, &[&d_s, "--at", &head.to_string()]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    assert!(r.err.contains(&format!("refused: not_past:position {head} is not before the state {d} stands at (position {head})")), "{}", r.err);
    assert_eq!(position(), head, "nothing written");
    session.close().expect("close");
}

/// Types `line`, one that skep printed, in a shell that knows nothing of the run
/// that printed it, in another folder.
fn typed(line: &str, folder: &Path) -> Run {
    let bin = Path::new(env!("CARGO_BIN_EXE_skep")).parent().unwrap();
    let mut shell = Command::new("sh");
    scrub(&mut shell).args(["-c", line]).current_dir(folder).env("PATH", format!("{}:/usr/bin:/bin", s(bin)));
    let out = shell.output().unwrap();
    Run { code: out.status.code().unwrap(), out: String::from_utf8(out.stdout).unwrap(), err: String::from_utf8(out.stderr).unwrap() }
}

/// The lines that `said` gives between backticks and that open with `opens`.
fn lines_of(said: &str, opens: &str) -> Vec<String> {
    said.split('`').filter(|part| part.starts_with(opens)).map(str::to_string).collect()
}

/// A restore writes only where the draft still stands as its caller read it, and
/// each line that it prints does what is said of it when it is typed as it
/// stands (SOURCE-CLIENT-1225): the later edit is another program's, sent to the
/// board with no `skep` in between, and then the command's.
#[test]
fn a_restore_takes_back_only_what_its_caller_saw() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let elsewhere = tempfile::tempdir().unwrap();
    let session = rig.session();
    let page = rig.document(&session);
    let version = rig.shot(&session, &page, None, &[crate::merge::Staged::Fresh { text: "one\n" }]);
    session.close().unwrap();
    let head = || rig.board.health().unwrap().log_position();
    let by_hand = |doc: &str, words: &str| {
        let frame = json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": [words], "as_of": head()});
        Rig::acked(rig.board.op(Some(&rig.bare), &frame))["at"].as_u64().unwrap()
    };
    let by_command = |doc: &str, words: &str| {
        let run = skep(&["edit-text", doc, "--old", "one\n", "--new", words, "--board", &rig.origin, "--dir", s(&rig.store)], &[], None);
        assert_eq!(run.code, 0, "{run:?}");
        head()
    };
    let n = |position: u64| position.to_string();
    // One draft that was made from a version, and one that was made from nothing.
    for (doc, base) in [(rig.stage(&version).to_string(), true), (rig.draft_with("one\n").to_string(), false)] {
        let reads = || text(&rig.board, &rig.bare, &doc);
        let first = head();
        let mut seen = by_hand(&doc, "two ");
        for later in [&(|| by_hand(&doc, "three ")) as &dyn Fn() -> u64, &|| by_command(&doc, "one and a half\n")] {
            assert_eq!(reads(), "two one\n");
            // An edit of another document is no change of this draft.
            by_hand(&rig.draft().to_string(), "elsewhere");
            let landed = restore(&rig, &[&doc, "--at", &n(first), "--as-of", &n(seen)]);
            assert_eq!((landed.code, reads()), (0, "one\n".to_string()), "{landed:?}");
            // The way back, as it stands.
            let back = lines_of(&landed.err, "skep restore ");
            let answer: Value = serde_json::from_str(&landed.out).unwrap();
            assert_eq!((back.len(), answer["restore"].as_str()), (1, Some(back[0].as_str())), "{landed:?}");
            let run = typed(&back[0], elsewhere.path());
            assert_eq!((run.code, reads()), (0, "two one\n".to_string()), "{run:?}");
            // That is a restore as well, and its caller saw what it left.
            seen = report(&run)["position"].as_u64().unwrap();

            let changed = later();
            let (stands, at) = (reads(), head());
            for line in [back[0].clone(), format!("skep restore {doc} --at {first} --as-of {seen} --board {} --dir {}", rig.origin, s(&rig.store))] {
                let run = typed(&line, elsewhere.path());
                assert!(run.code == 1 && run.out.is_empty(), "{run:?}");
                assert!(run.err.contains("arrangement_moved") && run.err.contains(&format!("at position {changed}. Nothing was written")), "{}", run.err);
                assert_eq!((reads(), head()), (stands.clone(), at), "{line}");
            }
            // How to look, and then how to go on, are lines too.
            let run = restore(&rig, &[&doc, "--at", &n(first), "--as-of", &n(seen)]);
            let [look] = &lines_of(&run.err, "skep diff ")[..] else { panic!("{run:?}") };
            assert_eq!(look.contains("--since <address>"), !base, "{look}");
            let shown = typed(&look.replace("<address>", &version.to_string()), elsewhere.path());
            // The version and a draft made from nothing share no word to show lines by.
            assert!(shown.code == 0 && (!base || shown.out.contains(stands.trim_end())), "{shown:?}");
            let [on] = &lines_of(&run.err, "skep restore ")[..] else { panic!("{run:?}") };
            by_hand(&doc, "four ");
            let late = typed(on, elsewhere.path());
            assert_eq!((late.code, reads()), (1, format!("four {stands}")), "changed again since: {late:?}");
            let [on] = &lines_of(&late.err, "skep restore ")[..] else { panic!("{late:?}") };
            let run = typed(on, elsewhere.path());
            assert_eq!((run.code, reads()), (0, "one\n".to_string()), "{run:?}");
            // For the next turn, the draft as this one found it.
            let run = restore(&rig, &[&doc, "--at", &n(seen), "--as-of", &n(head())]);
            seen = report(&run)["position"].as_u64().unwrap();
        }
    }
}

/// Nobody read a draft at a position that the board has not reached, though the
/// board itself would take the write.
#[test]
fn a_position_that_the_board_has_not_reached_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let doc = rig.draft_with("one").to_string();
    let head = || rig.board.health().unwrap().log_position();
    let first = head();
    Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["two "], "as_of": first})));
    let stands = head();
    for ahead in [stands + 1, u64::MAX] {
        let run = restore(&rig, &[&doc, "--at", &first.to_string(), "--as-of", &ahead.to_string()]);
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains("beyond_head") && run.err.contains(&format!("it stands at {stands}")), "{run:?}");
        assert_eq!((head(), text(&rig.board, &rig.bare, &doc)), (stands, "two one".to_string()));
    }
    let run = restore(&rig, &[&doc, "--at", &first.to_string(), "--as-of", &stands.to_string()]);
    assert_eq!((run.code, text(&rig.board, &rig.bare, &doc)), (0, "one".to_string()), "{run:?}");
}

/// Without `--as-of` a restore takes back nothing that was written since `--at`: whoever
/// typed it may not have seen that. It ends 3, says how to look, and gives the line filled
/// in, which does what it says when it is typed as it stands, and nothing where the draft
/// has changed again. Where nothing was written since there is nothing to have missed
/// (CLIENT-2642).
#[test]
fn a_restore_that_is_given_no_state_writes_nothing_unseen_and_gives_the_line() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let doc = rig.draft_with("one").to_string();
    let head = || rig.board.health().unwrap().log_position();
    let first = head();
    for words in ["two ", "three "] {
        Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": [words], "as_of": head()})));
    }
    let stands = head();
    let reads = || text(&rig.board, &rig.bare, &doc);
    // Written elsewhere: no change of this draft.
    rig.draft_with("elsewhere");
    let run = restore(&rig, &[&doc, "--at", &first.to_string()]);
    assert_eq!((run.code, run.out.as_str(), reads()), (3, "", "three two one".to_string()), "{run:?}");
    assert!(run.err.contains(&format!("nothing was written: {doc} was written in since position {first}, last at position {stands}")), "{}", run.err);
    assert_eq!(lines_of(&run.err, "skep diff ").len(), 1, "how to look: {}", run.err);
    let line = |run: &Run| run.err.lines().map(str::trim).find(|line| line.starts_with("skep restore ")).unwrap_or_else(|| panic!("{run:?}")).to_string();
    let given = line(&run);
    assert!(given.contains(&format!("--at {first} --as-of {stands} ")), "{given}");
    // Written in once more behind the look: the line writes nothing.
    Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["four "], "as_of": head()})));
    let late = typed(&given, dir.path());
    assert_eq!((late.code, reads()), (1, "four three two one".to_string()), "{late:?}");
    let run = typed(&line(&restore(&rig, &[&doc, "--at", &first.to_string()])), dir.path());
    assert_eq!((run.code, reads()), (0, "one".to_string()), "{run:?}");
    // Nothing was written since: nothing is taken back that nobody saw.
    let since = head();
    rig.draft_with("elsewhere");
    let run = restore(&rig, &[&doc, "--at", &since.to_string()]);
    assert_eq!((run.code, reads()), (0, "one".to_string()), "{run:?}");
}

/// NO RESTORE WRITES IN A LOOK (TREE-RECORD-1749): not in its tree, the draft
/// of its record, a file's draft, nor one that a stop left filled and with no
/// name; while its import is stopped, once it is given up, and once it stands
/// whole.
#[test]
fn a_restore_writes_in_no_look() {
    let stand = Stand::new();
    let folder = stand.folder("look", &[("a.txt", b"one\n"), ("b.txt", b"two\n")]);
    // The tree and its designation, the record's draft with its list, its
    // statement and its title, the files' words; the first file's draft, words
    // and name; and the second one's draft and words.
    let stops_after = |most: usize| {
        let mut writes = 0;
        stand.under(move |_, body| {
            writes += usize::from(["create_new_document", "insert", "make_link", "reinstate"].contains(&op_of(body).as_str()));
            if writes > most { Passing::Answered(503, r#"{"error":"write_busy"}"#.to_string()) } else { Passing::On }
        });
    };
    let position = || stand.asked(|board, _| board.health().unwrap().log_position());
    let refused = |draft: &str, look: &str, what: &str| {
        let before = position();
        let run = skep(&["restore", "--board", &stand.at, "--dir", s(&stand.store), draft, "--at", "1"], &[], None);
        assert!(run.code == 3 && run.out.is_empty(), "{draft}: {run:?}");
        assert!(run.err.contains(what) && run.err.contains(look) && run.err.contains("a look is for reading, and no act writes in it"), "{draft}: {}", run.err);
        assert_eq!(position(), before, "nothing is written in {draft}");
    };
    for (most, kinds) in [
        (12, &["is a private look at", "holds the words of a private look", "is a file of a private look", "left of a file"][..]),
        (usize::MAX, &["is a private look at", "holds the words of a private look", "is a file of a private look", "is a file of a private look"]),
    ] {
        stops_after(most);
        let run = stand.import(&[s(&folder), "--private", "--name", &format!("after {most}")]);
        assert_eq!(run.code, if most == usize::MAX { 0 } else { 3 }, "{run:?}");
        stand.under(|_, _| Passing::On);
        let listed = stand.asked(|board, token| trees(&Reader::new(board, Some(token)), "1.0.1").unwrap()).pop().expect("the look");
        let tree = listed.tree.address;
        // Each document of an import is the account's next.
        let (account, first) = tree.rsplit_once('.').unwrap();
        let first: u64 = first.parse().unwrap();
        let documents: Vec<String> = (first..first + 4).map(|n| format!("{account}.{n}")).collect();
        assert_eq!(listed.record.as_deref(), Some(documents[1].as_str()));
        for (document, what) in documents.iter().zip(kinds) {
            refused(document, &tree, what);
        }
        if most != usize::MAX {
            let run = stand.import(&["--abandon", "--tree", &tree]);
            assert_eq!(run.code, 0, "{run:?}");
            for (document, what) in documents.iter().zip(kinds) {
                refused(document, &tree, what);
            }
        }
    }
}

/// Nor in the draft that an import gathered a published project in, of a folder and of a
/// commit: it is named as that and as no look, once the project stands whole and where its
/// import stopped.
#[test]
fn a_restore_writes_in_no_draft_that_a_project_was_gathered_in() {
    let stand = Stand::new();
    for (stops, of_a_commit) in [(false, false), (true, false), (false, true), (true, true)] {
        let folder = stand.folder(&format!("made-{stops}-{of_a_commit}"), &[("a.txt", b"one\n"), ("b.txt", b"two\n")]);
        let mut wanted = vec![s(&folder), "--published"];
        if of_a_commit {
            committed(&folder);
            wanted.extend(["--git", "HEAD"]);
        }
        let plan = stand.import(&wanted);
        let yes = plan.err.split("--yes=").nth(1).map(|rest| rest.chars().take_while(char::is_ascii_hexdigit).collect::<String>()).unwrap_or_else(|| panic!("a digest: {plan:?}"));
        if stops {
            stand.under(|_, body| if op_of(body) == "publish" { Passing::Answered(503, r#"{"error":"write_busy"}"#.to_string()) } else { Passing::On });
        }
        let yes = format!("--yes={yes}");
        wanted.extend([yes.as_str(), "--json"]);
        let run = stand.import(&wanted);
        assert_eq!(run.code, if stops { 3 } else { 0 }, "{run:?}");
        stand.under(|_, _| Passing::On);
        let answer: serde_json::Value = serde_json::from_str(&run.out).unwrap();
        let draft = answer["public"]["draft"].as_str().unwrap_or_else(|| panic!("the draft: {answer}")).to_string();
        let position = || stand.asked(|board, _| board.health().unwrap().log_position());
        let before = position();
        let run = skep(&["restore", "--board", &stand.at, "--dir", s(&stand.store), &draft, "--at", "1"], &[], None);
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains(&format!("{draft} is the private draft that an import gathered a published project in")) && !run.err.contains("look"), "{run:?}");
        assert_eq!(position(), before, "nothing is written in {draft}");
    }
}
