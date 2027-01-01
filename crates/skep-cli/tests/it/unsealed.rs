//! WHAT BELONGS TO A CHANGE THAT IS NOT HANDED IN goes out by no line of `skep`
//! (CHANGE-SETS-1363): THE DRAFT OF ITS NEW WORDS is shared with nobody by itself, which
//! is said ahead of every statement and question, with lines that work; A SHARE THAT
//! STOOD BEFORE is listed and taken back; A MERGE that would publish a passage of it, or
//! the draft itself, is told so ahead of the gaps that it would be asked to settle, and
//! goes out with the passage left out; and WHERE THE BOARD DOES NOT SAY, nothing goes.

use std::fs;

use serde_json::{json, Value};
use skep_client::address::parse_address;
use skep_client::board::{frames, Answer};
use skep_client::change::read;
use skep_client::publication::Fault;
use skep_client::tree::read::Reader;
use skep_client::unsealed::{no_link_to, LinkEnds};

use crate::change::{asked, begun, publishes, stranger_on};
use crate::common::{s, skep, skep_agreed, skep_in, Passing, Run};
use crate::import::{op_of, Stand};
use crate::merge::{report, Rig, Staged};
use crate::publish::at_a_terminal;

/// A board with a published project, and a hidden change of it with one file edited.
struct Made {
    rig: Rig,
    dir: tempfile::TempDir,
    project: String,
    change: String,
    /// The draft of the new words, and the file's own.
    words: String,
    draft: String,
}

impl Made {
    fn new() -> Made {
        let dir = tempfile::tempdir().unwrap();
        let rig = Rig::new(dir.path());
        let folder = dir.path().join("project");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("a.txt"), "one red door\n").unwrap();
        let project = publishes(&rig.origin, &rig.store, &[s(&folder)]);
        let run = |args: &[&str]| skep(&[args, &["--tree", &project, "--board", &rig.origin, "--dir", s(&rig.store)]].concat(), &[], None);
        let change = begun(&run(&["change", "new", "--hidden", "-m", "a hole in the door"]));
        assert_eq!(run(&["edit-text", "a.txt", "--change", &change, "--old", "red", "--new", "vermilion"]).code, 0);
        let (words, draft) = {
            let kept = read(&Reader::new(&rig.board, Some(&rig.bare)), &change).unwrap();
            (kept.document().title.document().unwrap(), kept.document().files[0].draft.clone())
        };
        Made { rig, dir, project, change, words, draft }
    }

    /// A line that waits for a yes is given the one to its own statement.
    fn run(&self, args: &[&str]) -> Run {
        skep_agreed(&[args, &["--board", &self.rig.origin, "--dir", s(&self.rig.store)]].concat())
    }

    fn head(&self) -> u64 {
        self.rig.board.health().unwrap().log_position()
    }
}

/// Types a line that an answer gave, and says yes to what it says where it is a share.
fn typed(line: &str) -> Run {
    assert!(!line.contains("--yes"), "no line that is handed on holds a yes: {line}");
    let words: Vec<&str> = line.split_whitespace().skip(1).chain(["--yes"]).collect();
    skep_agreed(&words)
}

/// The draft of the new words is shared with one account as little as with every one: it
/// is said why, ahead of the statement, and nothing is written. The line given for the
/// file's own draft works as it is typed, and its reader sees that draft and none of the
/// words. A share of the whole account goes as before.
#[test]
fn the_draft_of_the_new_words_is_shared_by_no_line_and_the_line_given_works() {
    let made = Made::new();
    let reader = stranger_on(&made.rig.board);
    for to in [&["--to", "1.0.2"][..], &["--privash"]] {
        let before = made.head();
        let refused = made.run(&[&["share", "--doc", &made.words], to, &["--yes"]].concat());
        assert_eq!((refused.code, refused.out.as_str()), (3, ""), "{refused:?}");
        let said = &refused.err;
        assert!(said.contains("Nothing was shared by this") && said.contains("a hidden one may be among them") && said.contains("but not the new words"), "{said}");
        for unsaid in ["public record", "revoking", "vermilion", "a hole in the door"] {
            assert!(!said.contains(unsaid), "{unsaid}: {said}");
        }
        let line = said.lines().find_map(|line| line.split_once(&format!("in the change {}: ", made.change))).unwrap_or_else(|| panic!("{said}"));
        assert!(line.0.contains("a.txt (the file "), "{said}");
        assert!(line.1.contains(to[0]), "{said}");
        assert_eq!(made.head(), before, "nothing was written");
        if to[0] == "--to" {
            let shared = typed(line.1);
            assert_eq!(shared.code, 0, "{shared:?}");
            let seen = asked(&made.rig.board, Some(&reader), &frames::retrieve_v(&made.draft, 1, 9)).to_string();
            assert!(seen.contains("withheld") && seen.contains(&made.words) && !seen.contains("vermilion"), "{seen}");
            let words = made.rig.board.op(Some(&reader), &frames::retrieve_v(&made.words, 1, 3)).unwrap();
            assert!(matches!(&words, Answer::Document(words) if words["code"] == "withheld"), "{words:?}");
            assert_eq!(made.run(&["share", "--revoke", serde_json::from_str::<Value>(&shared.out).unwrap()["at"].as_str().unwrap(), "--yes"]).code, 0);
        }
    }
}

/// A share of the draft that stood before is listed, and is taken back as any is; made
/// again it is refused.
#[test]
fn a_share_of_it_that_stood_before_is_listed_and_taken_back() {
    let made = Made::new();
    stranger_on(&made.rig.board);
    let given = frames::make_link("1.0.1.0.1", &[&made.words], &["1.0.2"], frames::T_GRANT, None);
    let grant = made.rig.signed_link(given, &made.words, "1.0.2");
    let list: Value = serde_json::from_str(&made.run(&["share", "--list"]).out).unwrap();
    assert!(list["issued"].as_array().unwrap().iter().any(|one| one["at"] == json!(grant) && one["state"] == "live"), "{list}");
    let back = made.run(&["share", "--revoke", &grant, "--yes"]);
    assert_eq!(back.code, 0, "{back:?}");
    let again = made.run(&["share", "--doc", &made.words, "--to", "1.0.2", "--yes"]);
    assert!(again.code == 3 && again.err.contains("Nothing was shared by this"), "{again:?}");
}

/// At a terminal the refusal comes before any question, and where a request of the look
/// is lost nothing is shared and it is said not to be known.
#[test]
fn a_share_of_it_asks_nothing_and_goes_nowhere_where_the_board_does_not_say() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", b"one\n")]);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let run = |args: &[&str]| skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    let change = begun(&run(&["change", "new", "--hidden", "-m", "x", "--tree", &project]));
    let words = stand.asked(|board, token| read(&Reader::new(board, Some(token)), &change).unwrap().document().title.document().unwrap());
    let head = || stand.asked(|board, _| board.health().unwrap().log_position());
    let before = head();
    let (code, out, seen) = at_a_terminal(&stand, &["share", "--doc", &words, "--privash"], "");
    assert!(code == 3 && out.is_empty() && seen.contains("None of these changes has edited a file yet") && !seen.contains("CONFIRM"), "{seen}");
    for cut_off in ["find_links_ftt", "read_link"] {
        let is_the_looks = move |body: &[u8]| {
            let frame: Value = serde_json::from_slice(body).unwrap_or_default();
            op_of(body) == cut_off && (cut_off == "read_link" || frame["q"]["ty"][0]["start"] == frames::T_STAGES_FOR)
        };
        stand.under(move |_, body| if is_the_looks(body) { Passing::Lost } else { Passing::On });
        let refused = run(&["share", "--doc", &words, "--privash"]);
        stand.under(|_, _| Passing::On);
        assert!(refused.code != 0 && refused.out.is_empty() && refused.err.contains("is not known") && refused.err.contains("nothing was shared by this"), "{cut_off}: {refused:?}");
        assert_eq!(head(), before, "{cut_off}");
    }
}

/// No merge goes into a draft of a change (CHANGE-SETS-1432 waits to be built), whether the
/// line names the draft or an earlier landing of the same merge stands in it: it is told
/// ahead of everything, and the change stands as it stood, the maker's own edit in it. Into
/// another private draft it goes as before.
#[test]
fn no_merge_goes_into_a_draft_of_a_change() {
    let made = Made::new();
    let rig = &made.rig;
    let kept = || read(&Reader::new(&rig.board, Some(&rig.bare)), &made.change).unwrap();
    let file = kept().document().files[0].file.clone();
    let acked = |frame: &Value| Rig::acked(rig.board.op(Some(&rig.bare), frame));
    let staged = |text: &str| {
        let draft = asked(&rig.board, Some(&rig.bare), &frames::stage(&format!("{file}.1"), None))["addr"].as_str().unwrap().to_string();
        if !text.is_empty() {
            acked(&frames::insert_text(&draft, 1, text, made.head(), None));
        }
        draft
    };
    let side = staged("by hand\n");
    let holds = |draft: &str| asked(&rig.board, Some(&rig.bare), &frames::retrieve_v(draft, 1, 40))["items"].to_string();
    let (stood, before) = (holds(&made.draft), made.head());
    let kind = rig.draft().to_string();
    let merge = |more: &[&str]| made.run(&[&["merge", "--doc", &file, "--draft", &side, "--kind", &kind], more].concat());
    let before = before.max(made.head());
    for draft in [&made.draft, &made.words] {
        let refused = merge(&["--into", draft]);
        assert!(refused.code == 3 && refused.out.is_empty() && refused.err.contains(&format!("Nothing was merged and nothing was written: {draft} belongs to a change.")) && refused.err.contains("A merge into a change is not built yet"), "{refused:?}");
    }
    assert_eq!((made.head(), holds(&made.draft)), (before, stood.clone()));
    assert!(stood.contains("vermilion"), "the maker's own edit: {stood}");
    let other = staged("");
    let landed = merge(&["--into", &other]);
    assert_eq!(landed.code, 0, "{landed:?}");
    assert!(holds(&other).contains("by hand"));
}

/// A merge that would publish is told of a passage of the change's words before it is
/// asked for a gap that is open, whatever is answered for the passage; and of a draft
/// that belongs to the change before it is composed. With the passage left out it goes
/// out, and shows no reader from where the passage came.
#[test]
fn a_merge_is_told_of_a_passage_of_a_change_before_it_is_asked_for_a_gap() {
    let made = Made::new();
    let rig = &made.rig;
    let session = rig.session();
    let kind = rig.draft().to_string();
    let page = rig.document(&session);
    let list = "a\nb\nc\n";
    let base = rig.shot(&session, &page, None, &[Staged::Fresh { text: list }]);
    rig.shot(&session, &page, Some((&base, 6)), &[Staged::Own { from: 1, text: "a\n" }, Staged::Fresh { text: "red\n" }, Staged::Own { from: 5, text: "c\n" }]);
    session.close().unwrap();
    let as_of = || rig.board.health().unwrap().log_position();
    let quotes = |draft: &str, at: u64| {
        let frame = json!({"op": "copy", "doc": draft, "at": {"subspace": "1", "ordinal": at.to_string()}, "specs": [{"source": made.words, "span": {"start": "1.1", "width": "0.6"}}], "as_of": as_of()});
        Rig::acked(rig.board.op(Some(&rig.bare), &frame));
    };
    // One side changes the line that the head changed, and one adds behind the last,
    // a line of its own and then the passage.
    let (gap, plain) = (rig.stage(&base).to_string(), rig.stage(&base).to_string());
    Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "delete", "doc": gap, "p": {"subspace": "1", "ordinal": "3"}, "width": "2", "as_of": as_of()})));
    quotes(&gap, 3);
    Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": plain, "at": {"subspace": "1", "ordinal": "7"}, "values": ["d\n"], "as_of": as_of()})));
    quotes(&plain, 9);
    let merge = |draft: &str, more: &[&str]| made.run(&[&["merge", "--doc", &page.to_string(), "--draft", draft, "--kind", &kind, "--publish"], more].concat());
    let before = as_of();
    let keeps = ["--keep-private", made.words.as_str()];
    for (draft, answer) in [(&gap, &[][..]), (&gap, &keeps[..]), (&plain, &[]), (&plain, &keeps)] {
        let refused = merge(draft, answer);
        assert_eq!((refused.code, refused.out.as_str()), (3, ""), "{refused:?}");
        let said = &refused.err;
        assert!(said.contains("Nothing was published by this") && said.contains(&made.words) && said.contains(&format!("`--leave-out {}`", made.words)), "{said}");
        assert!(!said.contains("gap 1") && !said.contains("needs your answer") && !said.contains("publish those words"), "{said}");
        assert_eq!(as_of(), before, "nothing was written");
    }
    for draft in [&made.words, &made.draft, &made.change] {
        let refused = merge(draft, &[]);
        assert!(refused.code == 3 && refused.err.contains(&format!("{draft} belongs to a change. It is ")), "{refused:?}");
    }
    let out = report(&merge(&plain, &["--leave-out", &made.words]));
    let member = out["landed"]["member"].as_str().unwrap_or_else(|| panic!("{out}"));
    let seen = asked(&rig.board, None, &frames::retrieve_v(member, 1, 8)).to_string();
    assert!(seen.contains("red") && !seen.contains(&made.words), "{seen}");
    assert!(made.dir.path().exists() && !made.project.is_empty());
}

/// A new file that a change brings in goes out by no line, from its own draft, from a page
/// that quotes it or by a copy, whoever typed its words and where; and an import that was
/// stopped leaves nothing that does (SOURCE-CLIENT-1844). A link by hand to either draft is
/// written by nobody; and a share of the file's own draft shows none of its words.
#[test]
fn a_new_file_goes_out_by_no_line() {
    let made = Made::new();
    let rig = &made.rig;
    let loose = made.dir.path().join("loose");
    fs::create_dir_all(&loose).unwrap();
    fs::write(loose.join("new.txt"), "a cerulean secret of the change\n").unwrap();
    let run = skep_in(&loose, &["import", "new.txt", "--change", &made.change, "--board", &rig.origin, "--dir", s(&rig.store)], &[], None);
    assert_eq!(run.code, 0, "{run:?}");
    let document = || read(&Reader::new(&rig.board, Some(&rig.bare)), &made.change).unwrap().document().clone();
    let imported = document().added[0].draft.clone();
    let as_of = || rig.board.health().unwrap().log_position();
    let acked = |frame: &Value| Rig::acked(rig.board.op(Some(&rig.bare), frame));
    // One whose words were typed in the draft itself, as by another tool, and that the change
    // names all the same.
    let typed = asked(&rig.board, Some(&rig.bare), &frames::create_document("1.0.1", false, None))["addr"].as_str().unwrap().to_string();
    acked(&frames::insert_text(&typed, 1, "a cerulean secret of the change\n", as_of(), None));
    let mut next = document();
    next.added.push(skep_client::change::document::Added { path: "typed.txt".to_string(), draft: typed.clone(), position: as_of(), imported: Vec::new() });
    acked(&frames::edit(&made.change, &[frames::minted_atoms(1, document().values().len() as u64, &next.values())], as_of(), None));
    assert_eq!(document(), next);
    // And one that no change names, as a stopped import leaves it.
    let left = asked(&rig.board, Some(&rig.bare), &frames::create_document("1.0.1", false, None))["addr"].as_str().unwrap().to_string();
    acked(&json!({"op": "copy", "doc": left, "at": {"subspace": "1", "ordinal": "1"}, "specs": [{"source": imported, "span": {"start": "1.1", "width": "0.20"}}], "as_of": as_of()}));

    let session = rig.session();
    let kind = rig.draft().to_string();
    let page = rig.document(&session);
    let base = rig.shot(&session, &page, None, &[Staged::Fresh { text: "a\nb\nc\n" }]);
    session.close().unwrap();
    let merge = |draft: &str| made.run(&["merge", "--doc", &page.to_string(), "--draft", draft, "--kind", &kind, "--publish"]);
    for (draft, names) in [(&imported, true), (&typed, true), (&left, false)] {
        let refused = merge(draft);
        assert!(refused.code == 3 && refused.out.is_empty(), "{draft}: {refused:?}");
        if names {
            assert!(refused.err.contains("Nothing was published by this") && refused.err.contains(&format!("{draft} belongs to a change. It is ")) && refused.err.contains(&made.change), "{draft}: {refused:?}");
        }
    }
    for source in [&imported, &typed, &left] {
        let side = rig.stage(&base).to_string();
        acked(&json!({"op": "copy", "doc": side, "at": {"subspace": "1", "ordinal": "7"}, "specs": [{"source": source, "span": {"start": "1.1", "width": "0.20"}}], "as_of": as_of()}));
        let refused = merge(&side);
        assert!(refused.code == 3 && refused.out.is_empty() && refused.err.contains("Nothing was published by this") && refused.err.contains("belongs to a change"), "{source}: {refused:?}");
    }
    let copy = asked(&rig.board, Some(&rig.bare), &frames::stage(&typed, None))["addr"].as_str().unwrap().to_string();
    let refused = merge(&copy);
    assert!(refused.code == 3 && refused.err.contains("a copy of"), "{refused:?}");

    // A share of the file's draft by itself shows its reader none of the words.
    let reader = stranger_on(&rig.board);
    let shared = made.run(&["share", "--doc", &imported, "--to", "1.0.2", "--yes"]);
    assert_eq!(shared.code, 0, "{shared:?}");
    let seen = rig.board.op(Some(&reader), &frames::retrieve_v(&imported, 1, 32)).unwrap();
    assert!(!format!("{seen:?}").contains("cerulean"), "{seen:?}");
    let refused = made.run(&["share", "--doc", &made.words, "--to", "1.0.2", "--yes"]);
    assert!(refused.code == 3 && refused.err.contains("new.txt (the file "), "{refused:?}");

    // No public link leads to any of them.
    let ends = |draft: &str| LinkEnds { homes: vec![parse_address("1.0.1.0.1").unwrap()], documents: vec![parse_address(draft).unwrap()], places: Vec::new() };
    for draft in [&imported, &typed, &left] {
        assert!(matches!(no_link_to(&rig.board, &rig.bare, "1.0.1", &ends(draft)), Err(Fault::OfAChange(_))), "{draft}");
    }
}

/// A new file that the change has let go, by `skep rm`, is named by nothing, and goes out by
/// no line all the same: not its draft, which was edited in the change too, not a page that
/// quotes it, not the draft of the new words, and no public link leads to it. So with what the
/// change had edited in a file that it takes out.
#[test]
fn what_was_taken_out_of_a_change_goes_out_by_no_line() {
    let made = Made::new();
    let rig = &made.rig;
    let loose = made.dir.path().join("loose");
    fs::create_dir_all(&loose).unwrap();
    fs::write(loose.join("new.txt"), "a cerulean secret of the change\n").unwrap();
    let on = |args: &[&str]| skep_in(&loose, &[args, &["--change", &made.change, "--board", &rig.origin, "--dir", s(&rig.store)]].concat(), &[], None);
    for args in [&["import", "new.txt"][..], &["edit-text", "new.txt", "--tree", &made.project, "--old", "secret", "--new", "viridian secret"]] {
        let run = on(args);
        assert_eq!(run.code, 0, "{run:?}");
    }
    let document = || read(&Reader::new(&rig.board, Some(&rig.bare)), &made.change).unwrap().document().clone();
    let imported = document().added[0].draft.clone();
    let run = on(&["rm", "new.txt", "a.txt", "--tree", &made.project]);
    assert_eq!(run.code, 0, "{run:?}");
    assert!(document().added.is_empty() && !format!("{:?}", document()).contains(&imported));

    let as_of = || rig.board.health().unwrap().log_position();
    let acked = |frame: &Value| Rig::acked(rig.board.op(Some(&rig.bare), frame));
    let session = rig.session();
    let kind = rig.draft().to_string();
    let page = rig.document(&session);
    let base = rig.shot(&session, &page, None, &[Staged::Fresh { text: "a\nb\nc\n" }]);
    session.close().unwrap();
    let merge = |draft: &str| made.run(&["merge", "--doc", &page.to_string(), "--draft", draft, "--kind", &kind, "--publish"]);
    let before = as_of();
    for draft in [&imported, &made.draft] {
        let refused = merge(draft);
        assert!(refused.code == 3 && refused.out.is_empty(), "{draft}: {refused:?}");
    }
    let refused = merge(&made.draft);
    assert!(refused.err.contains("It goes out by no line, and by no seal") && refused.err.contains("before it took that file out"), "{refused:?}");
    assert_eq!(as_of(), before, "nothing was written");
    for source in [&imported, &made.draft] {
        let side = rig.stage(&base).to_string();
        acked(&json!({"op": "copy", "doc": side, "at": {"subspace": "1", "ordinal": "7"}, "specs": [{"source": source, "span": {"start": "1.1", "width": "0.20"}}], "as_of": as_of()}));
        let refused = merge(&side);
        assert!(refused.code == 3 && refused.out.is_empty() && refused.err.contains("Nothing was published by this") && refused.err.contains("belongs to a change"), "{source}: {refused:?}");
    }
    let reader = stranger_on(&rig.board);
    let refused = made.run(&["share", "--doc", &made.words, "--to", "1.0.2", "--yes"]);
    assert!(refused.code == 3 && refused.err.contains("Nothing was shared by this"), "{refused:?}");
    assert_eq!(made.run(&["share", "--doc", &imported, "--to", "1.0.2", "--yes"]).code, 0);
    let seen = rig.board.op(Some(&reader), &frames::retrieve_v(&imported, 1, 42)).unwrap();
    assert!(!format!("{seen:?}").contains("cerulean") && !format!("{seen:?}").contains("viridian"), "{seen:?}");
    for draft in [&imported, &made.draft] {
        let ends = LinkEnds { homes: vec![parse_address("1.0.1.0.1").unwrap()], documents: vec![parse_address(draft).unwrap()], places: Vec::new() };
        assert!(matches!(no_link_to(&rig.board, &rig.bare, "1.0.1", &ends), Err(Fault::OfAChange(_))), "{draft}");
    }
    // What is typed into the draft of the file that is out is told to be in no change.
    let run = skep(&["edit-text", &made.draft, "--old", "door", "--new", "gate", "--board", &rig.origin, "--dir", s(&rig.store)], &[], None);
    assert!(run.code == 0 && run.err.contains("It is NO part of the change now") && !run.err.contains("NOT whole"), "{run:?}");
}
