//! A CHANGE HANDED IN by `skep seal` (SOURCE-CLIENT-1144): WHAT GOES OUT read back by
//! somebody with no account, each file byte for byte, however often it was handed in; NO
//! YES, and one to another statement, by which nobody finds anything new; AN EDIT BETWEEN
//! the statement and the yes, and one while the seal goes out; EACH WRITE STOPPED, its
//! answer lost, and a board that has halted, with the same line typed again; A NEWER SEAL
//! by another program; WHAT WAS PUT BACK, and another summary alone; THE PROOF by its
//! bytes; and WHAT ELSE a line can do with a change that was handed in, `skep change mend`
//! among it.

use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::json;
use skep_client::board::frames::{self, T_FOR_TREE};
use skep_client::board::{Board, Token};
use skep_client::change::foreseen::{foresee, Asked};
use skep_client::change::sealed::{self, Sealed};
use skep_client::change::sealing::{document_of_links, hand_in_altered, Alter, By, Step, Why};
use skep_client::change::{read, Kept};
use skep_client::leak_gate::OwnSecrets;
use skep_client::store::{Binding, FileStore};
use skep_client::tree::read::Reader;

use crate::change::{asked, begun, later_state, new};
use crate::common::{origin, s, skep, Passing, Run};
use crate::import::{a_token, document_of, op_of, Stand};
use crate::publish::at_a_terminal;
use crate::sealing::{Made, A, B};

const SAYS: &str = "It stuck in winter.";

impl Made {
    fn seals(&self, change: &str, summary: &str, more: &[&str]) -> Run {
        self.on(change, &[&["seal", "-m", summary], more].concat())
    }

    /// The digest of what a seal of `change` would make public.
    #[track_caller]
    fn digest_of(&self, change: &str, summary: &str) -> String {
        let told = document_of(&self.seals(change, summary, &["--dry-run", "--json"]));
        told["digest"].as_str().unwrap_or_else(|| panic!("no digest: {told}")).to_string()
    }

    pub fn yes(&self, change: &str, summary: &str) -> Run {
        self.seals(change, summary, &[&format!("--yes={}", self.digest_of(change, summary))])
    }

    fn kept(&self, change: &str) -> Kept {
        self.stand.asked(|board, token| read(&Reader::new(board, Some(token)), change).unwrap())
    }

    /// Each private document of the change, with what it holds.
    fn private(&self, change: &str) -> Vec<(String, String)> {
        let kept = self.kept(change);
        let drafts: Vec<String> = kept.document().files.iter().map(|file| file.draft.clone()).collect();
        self.stand.asked(|board, token| drafts.iter().map(|draft| (draft.clone(), asked(board, Some(token), &frames::retrieve_v(draft, 1, 4000))["items"].to_string())).collect())
    }

    /// Each file of the change as an export of it writes it, with whether it may be run.
    fn exported(&self) -> BTreeMap<String, Vec<u8>> {
        assert_eq!(self.here(&["export"]).code, 0);
        ["a.txt", "src/b.txt", "src/c.txt"].into_iter().map(|path| (path.to_string(), fs::read(self.folder.join(path)).unwrap())).collect()
    }
}

/// The seal that a run names on stdout.
#[track_caller]
pub fn sealed_at(run: &Run) -> String {
    assert!(run.code == 0 && run.out.lines().count() == 1, "{run:?}");
    run.out.trim_end().strip_prefix("sealed ").unwrap_or_else(|| panic!("{run:?}")).to_string()
}

/// Everything public on the board as somebody with no account reads it: each version of
/// each document with what it holds, and each link.
fn public(stand: &Stand) -> BTreeMap<String, String> {
    stand.asked(|board, _| {
        let documents: Vec<String> = (1..90).map(|n| format!("1.0.1.0.{n}")).collect();
        let answer = asked(board, None, &frames::doc_metadata(&documents));
        let mut seen = BTreeMap::new();
        for entry in answer["docs"].as_array().unwrap().iter().filter(|entry| entry["published"] == true) {
            let document = entry["doc"].as_str().unwrap();
            let last = entry["head"].as_str().and_then(|head| head.rsplit('.').next()?.parse::<u64>().ok()).unwrap_or(0);
            seen.insert(document.to_string(), String::new());
            for n in 1..=last {
                let version = format!("{document}.{n}");
                seen.insert(version.clone(), asked(board, None, &frames::retrieve_v(&version, 1, 100_000))["items"].to_string());
            }
            let links: Vec<String> = (1..60).map(|k| format!("{document}.0.2.{k}")).collect();
            let found = asked(board, None, &frames::read_link(&links));
            for (link, entry) in links.iter().zip(found["links"].as_array().unwrap()) {
                if entry["link"].is_object() {
                    seen.insert(link.clone(), entry["link"].to_string());
                }
            }
        }
        seen
    })
}

/// A second program of the same account, which reaches the board past the door: it can run
/// while the door is asked.
pub fn second_program(stand: &Stand) -> impl Fn(&[&str]) -> Run + Send + 'static {
    let files = FileStore::open(&stand.store);
    let fingerprint = files.all_bindings().unwrap().iter().find_map(|binding| if let Binding::Enrollment { principal: 1, fingerprint, .. } = binding { Some(*fingerprint) } else { None }).expect("the claim bound its key");
    let (key, straight, store) = (files.key_path(&fingerprint), origin(stand._daemon.port()), stand.store.clone());
    move |args| skep(&[args, &["--board", &straight, "--dir", s(&store), "--key", s(&key), "--principal", "1"]].concat(), &[], None)
}

/// What is public by now and was not before.
fn news(stand: &Stand, before: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    public(stand).into_iter().filter(|(at, what)| before.get(at) != Some(what)).collect()
}

/// The newest seal of the one change of `project`, read by somebody with no account from
/// the project's address alone, and each file that it gives.
#[track_caller]
pub fn as_a_guest(stand: &Stand, project: &str) -> (Sealed, Vec<sealed::Laid>) {
    stand.asked(|board, _| {
        let mut reader = Reader::new(board, None);
        let editions = sealed::of_the_project(&reader, project).unwrap();
        let [edition] = &editions[..] else { panic!("one change: {editions:?}") };
        let version = sealed::newest(&reader, edition).unwrap().expect("a version");
        let sealed = sealed::read(&reader, &version).unwrap().unwrap();
        let files = sealed::files(&mut reader, &sealed).unwrap().unwrap();
        (sealed, files)
    })
}

/// Lines come and go and move, words are typed twice, a file loses its last line end and
/// one is emptied: whoever has no account finds the change by one link from the project,
/// reads what it was for, and puts each file together byte for byte, after the first seal
/// and after the third. No private draft is named, none is another by it, and a fourth line
/// writes nothing.
#[test]
fn a_change_is_handed_in_and_anybody_puts_it_together_from_the_project() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    let before = public(stand);
    made.edit("a.txt", "one red door\ntwo grey walls\n", "two grey walls\none red door\n");
    made.edit("a.txt", "four black cats\n", "");
    made.edit("a.txt", "five white clouds\n", "five naïve ☂ clouds");
    made.edit("src/b.txt", "beta\n", "beta\nand more\nand more\n");
    made.edit("src/c.txt", "first\nsecond\nthird\n", "");
    for round in 1..=3 {
        if round > 1 {
            made.edit("src/b.txt", "gamma\n", &format!("gamma\nround {round}\n"));
        }
        let (drafts, exported) = (made.private(change), made.exported());
        let run = made.yes(change, SAYS);
        let seal = sealed_at(&run);
        assert!(seal.ends_with(&format!(".{round}")), "{seal}");
        assert_eq!(made.private(change), drafts, "the drafts stand as they stood");
        let (sealed, files) = as_a_guest(stand, &made.project);
        assert_eq!((sealed.version.as_str(), sealed.title.as_slice(), sealed.summary.as_slice(), sealed.says.maker.as_str()), (seal.as_str(), &b"Mend the door"[..], SAYS.as_bytes(), "1.0.1"));
        assert_eq!(files.len(), 3);
        for file in &files {
            assert_eq!((String::from_utf8_lossy(&file.bytes), file.executable), (String::from_utf8_lossy(&exported[&file.path]), false), "{}", file.path);
        }
        let new = news(stand, &before);
        assert_eq!(new.values().filter(|link| link.contains(T_FOR_TREE)).count(), 1, "one link leads to it");
        let kept = made.kept(change);
        let own = [change.clone(), kept.document().title.document().unwrap()];
        for private in own.iter().chain(kept.document().files.iter().map(|file| &file.draft)) {
            assert!(!new.values().any(|what| what.contains(&format!("\"{private}\"")) || what.contains(&format!("{private}.0.1."))), "{private} is named in public");
        }
        // The page reads as one: what it was for stands ahead of every line of a file.
        let page = &new[&seal];
        let at = |words: &str| page.find(words).unwrap_or_else(|| panic!("`{words}`: {page}"));
        assert!(at("Mend the door") < at(SAYS) && at(SAYS) < at("and more"), "{page}");
        assert!(run.err.contains(&format!("`skep change show {seal} ")) && run.err.contains("did not look whether anything of it is signed") && run.err.contains("skep itself ran nothing over it"), "{}", run.err);
        assert_eq!(kept.document().edition.as_deref(), Some(sealed.edition.as_str()));
        assert_eq!(run.err.contains("can no longer land"), round > 1, "{}", run.err);
    }
    let stood = crate::change::head(stand);
    let again = made.seals(change, SAYS, &[]);
    assert!(again.code == 0 && again.out.starts_with("stands ") && again.out.trim_end().ends_with(".3") && again.err.contains("no file was edited since, and the summary is the same"), "{again:?}");
    assert_eq!(crate::change::head(stand), stood, "nothing is written");
    // It is a change still: it is compared, written out and edited.
    assert_eq!(made.on(change, &["diff"]).code, 0);
    made.edit("a.txt", "red", "blue");
    assert_eq!(made.here(&["export"]).code, 0);
}

/// With no yes, a no, no answer, a digest of another statement, and one to a statement that
/// an edit has made another: nobody finds anything that was not there, no empty page among
/// it; and what the yes is to is given with each.
#[test]
fn nothing_is_public_without_a_yes_to_that_very_statement() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "blue");
    let before = public(stand);
    let digest = made.digest_of(change, SAYS);
    let nothing = |run: &Run, words: &str| {
        assert!(run.code == 3 && run.err.contains(words) && run.err.contains("Nothing was written."), "`{words}`: {run:?}");
        assert_eq!(news(stand, &before), BTreeMap::new(), "{words}");
    };
    let owed = made.seals(change, SAYS, &[]);
    nothing(&owed, &format!("`--yes={digest}`, on the same line"));
    assert!(owed.out.contains("  title:    Mend the door\n") && owed.out.contains("You have none yet, so one is made first"), "{}", owed.out);
    nothing(&made.seals(change, SAYS, &[&format!("--yes={}", "0".repeat(64))]), &format!("The yes to exactly that is `--yes={digest}`"));
    nothing(&made.seals(change, "Another.", &[&format!("--yes={digest}")]), "is that of another statement");
    made.edit("a.txt", "grey", "pink");
    nothing(&made.seals(change, SAYS, &[&format!("--yes={digest}")]), "is that of another statement");
    let restated = document_of(&made.seals(change, SAYS, &["--json", &format!("--yes={digest}")]));
    assert_eq!((&restated["outcome"], &restated["ending"]), (&json!("restated"), &json!("refused")), "{restated}");
    for keys in ["no\n", "\u{4}"] {
        let (code, out, seen) = at_a_terminal(stand, &["seal", "-m", SAYS, "--change", change], keys);
        assert!(code == 3 && out.is_empty() && seen.contains("Type `seal` to hand the change in, for good"), "{seen}");
        assert_eq!(news(stand, &before), BTreeMap::new());
    }
}

/// A person types the word behind the statement, and what speaks against it stands last. An
/// edit by a second program before the word makes it another statement: nothing goes out,
/// and it is said and asked anew.
#[test]
fn a_person_says_yes_to_what_stands_and_is_asked_anew_where_that_changed() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.clone());
    made.edit("a.txt", "red", "blue");
    let before = public(stand);
    // The second program edits behind the first statement, ahead of the look that follows
    // the word.
    let second = second_program(stand);
    let (looks, other) = (AtomicUsize::new(0), change.clone());
    stand.under(move |_, body| {
        if op_of(body) == "publish_cost" && looks.fetch_add(1, Ordering::SeqCst) == 0 {
            let edit = second(&["edit-text", "a.txt", "--change", &other, "--old", "grey", "--new", "pink"]);
            assert_eq!(edit.code, 0, "{edit:?}");
        }
        Passing::On
    });
    let line = ["seal", "-m", SAYS, "--change", &change];
    let (code, out, seen) = at_a_terminal(stand, &line, "seal\nno\n");
    stand.under(|_, _| Passing::On);
    // The edit met the first reading or the second: each way nothing went out by the word
    // that was given to the other.
    assert!(code == 3 && out.is_empty() && (seen.contains("something of it has changed, so nothing was handed in. As it is now:") || seen.contains("was edited while it was read")), "{seen}");
    assert_eq!(news(stand, &before), BTreeMap::new());
    let (code, out, seen) = at_a_terminal(stand, &line, "seal\n");
    assert!(code == 0 && out.starts_with("sealed "), "{seen}");
    let (statement, _) = seen.split_once("Type `seal`").unwrap();
    assert!(statement.rfind("What speaks against a seal now:").unwrap() > statement.find("The digest of this statement").unwrap(), "{statement}");
    let (_, files) = as_a_guest(stand, &made.project);
    assert_eq!(String::from_utf8_lossy(&files[0].bytes), A.replace("red", "blue").replace("grey", "pink"));
}

/// A line that is written while the seal goes out is in no seal and stops nothing: the
/// answer names it, and the seal is what was shown. A later state of the project that comes
/// between stops nothing either, and the answer says that the change cannot land.
#[test]
fn what_is_written_while_a_seal_goes_out_is_in_no_seal_and_is_named() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.clone());
    made.edit("a.txt", "red", "blue");
    let digest = made.digest_of(&change, SAYS);
    let (store, second, project) = (stand.store.clone(), second_program(stand), made.project.clone());
    let (board, token) = stand.past_the_door();
    let (done, other) = (AtomicBool::new(false), change.clone());
    stand.under(move |_, body| {
        if op_of(body) == "publish" && !done.swap(true, Ordering::SeqCst) {
            for (path, old, new) in [("a.txt", "three green trees", "three GREEN trees"), ("src/b.txt", "beta", "BETA")] {
                let edit = second(&["edit-text", path, "--change", &other, "--old", old, "--new", new]);
                assert_eq!(edit.code, 0, "{edit:?}");
            }
            later_state(&store, &board, &token, &project, None);
        }
        Passing::On
    });
    let run = made.seals(&change, SAYS, &["--json", &format!("--yes={digest}")]);
    stand.under(|_, _| Passing::On);
    assert_eq!(run.code, 0, "{run:?}");
    let told = document_of(&run);
    assert_eq!(told["in_no_seal"], json!([{"path": "a.txt", "lines": [3], "gone": 1, "whole": true}, {"path": "src/b.txt", "lines": [2], "gone": 1, "whole": true}]), "{told}");
    assert_eq!(told["can_land_over_the_current_state"], json!(false));
    assert!(run.err.contains("in no seal, and private: a.txt (line 3; 1 taken out or written over), src/b.txt") && run.err.contains("sealed as it is, cannot land"), "{}", run.err);
    let (sealed, files) = as_a_guest(stand, &made.project);
    assert_eq!((files.len(), String::from_utf8_lossy(&files[0].bytes).into_owned()), (1, A.replace("red", "blue")));
    assert!(!format!("{sealed:?}").contains("GREEN"));
    assert!(made.on(&change, &["diff"]).out.contains("GREEN"));
}

/// How a write is met by the door.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Met {
    /// It never comes to the board.
    Lost,
    /// The board does it, and no answer comes, however often it is asked.
    AnswerLost,
    /// The board has halted, and does not do it.
    Halted,
    /// The board has halted, and does it all the same.
    HaltedAfter,
    /// The board refuses it.
    Refused,
}

/// The writes of a seal, as the board is sent them.
const WRITES: [&str; 6] = ["insert", "create_new_document", "make_link", "publish", "edit", "set_arrangement"];

/// Has the door meet the write number `n`, and every one behind it, as `met` says.
pub fn meets(stand: &Stand, n: usize, met: Met) -> Arc<AtomicUsize> {
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    stand.under(move |_, body| {
        let op = op_of(body);
        if !WRITES.contains(&op.as_str()) || count.fetch_add(1, Ordering::SeqCst) < n {
            return Passing::On;
        }
        let poisoned = json!({"resp": "rejected", "op": op, "code": "poisoned", "disposition": "halt"}).to_string();
        match met {
            Met::Lost => Passing::Lost,
            Met::AnswerLost => Passing::AnswerLost,
            Met::Halted => Passing::Answered(200, poisoned),
            Met::Refused => Passing::Answered(200, json!({"resp": "rejected", "op": op, "code": "not_owner", "disposition": "permanent"}).to_string()),
            Met::HaltedAfter => Passing::AnsweredAfter(200, poisoned),
        }
    });
    seen
}

/// Stops a seal at its write number `n`, holds the answer to what somebody with no account
/// reads then, and types the same line again: one seal, one link, and no word twice.
fn stopped_at(n: usize, met: Met, further: bool, edited: bool) {
    let what = format!("write {n}, {met:?}, further {further}, edited {edited}");
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "blue");
    if further {
        assert_eq!(made.yes(change, "First.").code, 0, "{what}");
        made.edit("src/b.txt", "beta", "quincunx");
    }
    let seals = |seen: &BTreeMap<String, String>| seen.values().filter(|words| words.contains(SAYS)).count();
    let digest = format!("--yes={}", made.digest_of(change, SAYS));
    let before = public(stand);
    let seen = meets(stand, n, met);
    let first = made.seals(change, SAYS, &["--json", &digest]);
    stand.under(|_, _| Passing::On);
    if seen.load(Ordering::SeqCst) <= n {
        assert_eq!(first.code, 0, "{what}: there is no such write: {first:?}");
        return;
    }
    let new = news(stand, &before);
    // A lost answer of the last write leaves the seal known, and its document unwritten.
    let said = document_of(&first);
    if first.code == 0 {
        assert_eq!((said["outcome"].as_str(), seals(&new)), (Some("sealed"), 1), "{what}: {said}");
    } else {
        assert_eq!((first.code, said["outcome"].as_str()), (3, Some("unknown")), "{what}: {first:?}");
        // The statement ahead of the act says what becomes of a yes to another one.
        let ending = first.err.rsplit_once("\nskep: ").unwrap_or_else(|| panic!("{what}: {}", first.err)).1;
        assert!(!ending.contains("refused") && !first.err.contains("the board refused") && !first.err.contains("othing was written"), "{what}: {}", first.err);
        assert_eq!(seals(&new), 0, "{what}: {new:?}");
        for document in new.keys().filter(|at| at.split('.').count() == 5) {
            assert!(first.err.contains(document.as_str()) || first.err.contains("An empty public page of yours"), "{what}: {document} is public, and not told: {}", first.err);
        }
    }
    let stood = seals(&new) == 1;
    if edited {
        made.edit("a.txt", "grey", "pink");
    }
    let again = made.seals(change, SAYS, &[&digest]);
    if stood {
        assert!(again.code == 0 && again.out.starts_with("stands ") && again.err.contains("by this very yes already") && again.err.contains("no second yes is asked for"), "{what}: {again:?}");
        assert_eq!(again.err.contains("in no seal, and private: a.txt (line 2"), edited, "{what}: {}", again.err);
    } else if edited {
        assert!(again.code == 3 && again.err.contains("is that of another statement"), "{what}: {again:?}");
        assert_eq!(seals(&news(stand, &before)), 0, "{what}");
        assert_eq!(made.yes(change, SAYS).code, 0, "{what}");
    } else {
        assert_eq!(again.code, 0, "{what}: {again:?}");
    }
    let new = news(stand, &BTreeMap::new());
    assert_eq!((seals(&new), new.values().filter(|link| link.contains(T_FOR_TREE)).count()), (1, 1), "{what}");
    let editions = new.iter().filter(|(at, words)| at.split('.').count() == 6 && words.contains("\\\"type\\\":\\\"seal\\\"")).count();
    assert_eq!(editions, if further { 2 } else { 1 }, "{what}");
    let (sealed, _) = as_a_guest(stand, &made.project);
    assert_eq!(made.kept(change).document().edition.as_deref(), Some(sealed.edition.as_str()), "{what}");
    let links = stand.asked(|board, _| document_of_links(&Reader::new(board, None), "1.0.1", &made.project).unwrap());
    assert!(links.is_some(), "{what}");
}

/// Runs the stops side by side, as many as the machine's tests may take.
fn at_each(stops: Vec<(usize, Met, bool, bool)>) {
    for some in stops.chunks(4) {
        std::thread::scope(|scope| {
            for (n, met, further, edited) in some.iter().copied() {
                scope.spawn(move || stopped_at(n, met, further, edited));
            }
        });
    }
}

/// A first seal has five writes: what it types, its document of links and the link to it,
/// the publication, and the name of the edition.
#[test]
fn a_first_seal_that_is_cut_off_at_any_write_is_whole_or_not_there() {
    at_each((0..5).map(|n| (n, Met::Lost, false, false)).chain([(6, Met::Lost, false, false)]).collect());
}

#[test]
fn a_first_seal_whose_answers_are_lost_is_found_by_the_same_line() {
    at_each((0..5).map(|n| (n, Met::AnswerLost, false, false)).collect());
}

/// A board that has halted refuses nothing: it is not known what it did.
#[test]
fn a_board_that_has_halted_is_never_told_as_a_refusal() {
    at_each((0..5).map(|n| (n, Met::Halted, false, false)).chain((0..5).map(|n| (n, Met::HaltedAfter, false, false))).collect());
}

#[test]
fn a_further_seal_that_is_cut_off_leaves_the_last_or_is_whole() {
    at_each([Met::Lost, Met::AnswerLost, Met::Halted, Met::HaltedAfter].into_iter().flat_map(|met| (0..2).map(move |n| (n, met, true, false))).collect());
}

/// An edit after the stop: where the seal stands it is in none, and else the old yes fits
/// no more.
#[test]
fn an_edit_after_a_stop_is_in_no_seal_or_makes_the_old_yes_void() {
    at_each(vec![(0, Met::Lost, false, true), (3, Met::Lost, false, true), (3, Met::AnswerLost, false, true), (4, Met::Lost, false, true), (1, Met::Lost, true, true), (1, Met::HaltedAfter, true, true)]);
}

/// Of two programs that seal at one moment one goes on, at a first seal and at a further
/// one: the other publishes nothing under its yes, and is told of the newer seal.
#[test]
fn of_two_programs_at_one_moment_one_goes_on_and_the_other_is_told_of_it() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.clone());
    made.edit("a.txt", "red", "blue");
    for round in 1..=2 {
        let digest = made.digest_of(&change, SAYS);
        let (second, other) = (second_program(stand), change.clone());
        let done = AtomicBool::new(false);
        stand.under(move |_, body| {
            if op_of(body) == "publish" && !done.swap(true, Ordering::SeqCst) {
                let line = |more: &[&str]| second(&[&["seal", "-m", "By the other.", "--change", &other], more].concat());
                let digest = document_of(&line(&["--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
                let sealed = line(&[&format!("--yes={digest}")]);
                assert_eq!(sealed.code, 0, "{sealed:?}");
            }
            Passing::On
        });
        let run = made.seals(&change, SAYS, &[&format!("--yes={digest}")]);
        stand.under(|_, _| Passing::On);
        let (sealed, _) = as_a_guest(stand, &made.project);
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains(&format!("another program handed it in meanwhile, by the seal {}", sealed.version)), "{round}: {run:?}");
        assert_eq!((sealed.summary.as_slice(), sealed.version.ends_with(&format!(".{round}"))), (&b"By the other."[..], true));
        made.edit("a.txt", "grey", "pink");
        made.edit("a.txt", "pink", "grey");
    }
    // The line whose seal a newer one has replaced is told so.
    let digest = made.digest_of(&change, SAYS);
    let own = sealed_at(&made.seals(&change, SAYS, &[&format!("--yes={digest}")]));
    assert_eq!(made.yes(&change, "And another.").code, 0);
    let replaced = made.seals(&change, SAYS, &[&format!("--yes={digest}")]);
    assert!(replaced.code == 0 && replaced.out == format!("stands {own}\n") && replaced.err.contains("A newer seal has taken its place since"), "{replaced:?}");
}

/// Two changes that are begun and handed in side by side, the first of the account's: each
/// has a page of its own, with no word of the other, and both are found from the project.
#[test]
fn two_changes_are_handed_in_apart_and_both_are_found() {
    let made = Made::new();
    let stand = &made.stand;
    let other = begun(&new(stand, &["--hidden", "-m", "Paint the wall", "--tree", &made.project]));
    made.edit("a.txt", "red", "vermilion");
    assert_eq!(made.on(&other, &["edit-text", "src/b.txt", "--old", "beta", "--new", "quincunx"]).code, 0);
    let digests = [made.digest_of(&made.change, SAYS), made.digest_of(&other, "Another.")];
    let runs = std::thread::scope(|scope| {
        let first = scope.spawn(|| made.seals(&made.change, SAYS, &[&format!("--yes={}", digests[0])]));
        let second = scope.spawn(|| made.seals(&other, "Another.", &[&format!("--yes={}", digests[1])]));
        [first.join().unwrap(), second.join().unwrap()]
    });
    let seals = runs.each_ref().map(sealed_at);
    let seen = public(stand);
    assert!(seen[&seals[0]].contains("vermilion") && !seen[&seals[0]].contains("quincunx") && !seen[&seals[0]].contains("Paint"), "{}", seen[&seals[0]]);
    assert!(seen[&seals[1]].contains("quincunx") && !seen[&seals[1]].contains("vermilion") && !seen[&seals[1]].contains("Mend"), "{}", seen[&seals[1]]);
    let editions = stand.asked(|board, _| sealed::of_the_project(&Reader::new(board, None), &made.project).unwrap());
    assert_eq!(editions.len(), 2, "{editions:?}");
    // A stranger's link leads nobody to a change.
    let mut links = seen.keys().filter(|at| at.contains(".0.2.")).count();
    links -= editions.len();
    assert!(links > 0);
}

/// Another summary alone is a new seal, which says that nothing was edited. A file that was
/// put back is in the next one no more, and nobody who reads that sees anything of it;
/// where all is put back a seal is refused, and the last one is said to stand.
#[test]
fn what_was_put_back_is_in_no_newer_seal_and_the_last_one_stands() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "vermilion");
    made.edit("src/b.txt", "beta", "quincunx");
    let first = sealed_at(&made.yes(change, SAYS));
    let told = made.seals(change, "Better said.", &["--dry-run"]);
    assert!(told.out.contains(&format!("No file was edited since the last seal of this change, {first}. New is what is said of it: the summary.")) && told.out.contains(&format!("  - This seal ends the last one, {first}: once this one stands, that one can no longer land")), "{}", told.out);
    let second = sealed_at(&made.yes(change, "Better said."));
    made.edit("src/b.txt", "quincunx", "beta");
    let told = made.seals(change, "Better said.", &["--dry-run"]);
    assert!(told.out.contains("In the last seal and in this one no more, since the change has it as the state beneath has it by now: src/b.txt."), "{}", told.out);
    let third = sealed_at(&made.yes(change, "Better said."));
    let seen = public(stand);
    assert!(seen[&second].contains("quincunx") && !seen[&third].contains("quincunx") && !seen[&third].contains("src/b.txt") && seen[&third].contains("vermilion"), "{}", seen[&third]);
    // The summary that stands is no new one.
    assert_eq!(as_a_guest(stand, &made.project).0.summary, b"Better said.");
    made.edit("a.txt", "vermilion", "red");
    let refused = made.seals(change, SAYS, &[]);
    assert!(refused.code == 3 && refused.err.contains("there is nothing in it") && refused.err.contains(&format!("Its last seal, {third}, stands all the same: it is public, says what it said, and can still be judged and landed.")), "{refused:?}");
    assert_eq!(public(stand), seen);
}

/// A file that was written into the folder as it was edited, and then put back in the
/// change, is named among what the folder has otherwise; the line that is given brings the
/// folder level, after an export that was stopped too.
#[test]
fn a_file_put_back_after_an_export_is_named_and_the_line_brings_the_folder_level() {
    let made = Made::new();
    made.edit("a.txt", "red", "blue");
    made.edit("src/b.txt", "beta", "BETA");
    assert_eq!(made.here(&["export"]).code, 0);
    made.edit("src/b.txt", "BETA", "beta");
    let told = document_of(&made.here(&["seal", "--dry-run", "-m", SAYS, "--json"]));
    assert_eq!((&told["folder"]["behind_the_change"], &told["as_beneath"]), (&json!(["src/b.txt"]), &json!(["src/b.txt"])), "{told}");
    // An export that is cut off on its way there.
    made.stand.under(|_, body| if op_of(body) == "retrieve_v" { Passing::Lost } else { Passing::On });
    let _ = made.here(&["export"]);
    made.stand.under(|_, _| Passing::On);
    let told = made.here(&["seal", "--dry-run", "-m", SAYS]);
    let level = crate::change::lines_of(&told.out).into_iter().find(|line| line.starts_with("skep export")).unwrap_or_else(|| panic!("{told:?}"));
    assert_eq!(crate::import::typed(&level, &made.folder, &[]).code, 0, "{level}");
    assert_eq!(fs::read_to_string(made.folder.join("src/b.txt")).unwrap(), B);
    let told = document_of(&made.here(&["seal", "--dry-run", "-m", SAYS, "--json"]));
    assert_eq!(told["folder"]["behind_the_change"], json!([]), "{told}");
}

/// A made-up key in a word, across two edits, in the title, in the summary, and by an edit
/// that came between the statement and the yes: named by its place, spelled nowhere, and
/// nobody finds anything new.
#[test]
fn a_secret_goes_out_by_no_way() {
    let made = Made::new();
    let stand = &made.stand;
    let token = a_token();
    let before = public(stand);
    let titled = begun(&new(stand, &["--hidden", "-m", &format!("Mend {token}"), "--tree", &made.project]));
    assert_eq!(made.on(&titled, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]).code, 0);
    let clean = begun(&new(stand, &["--hidden", "-m", "Mend", "--tree", &made.project]));
    assert_eq!(made.on(&clean, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]).code, 0);
    let digest = made.digest_of(&clean, SAYS);
    let refused = |run: Run, place: &str| {
        let said = format!("{}{}", run.out, run.err);
        assert!(run.code == 3 && run.out.contains(&format!("  {place}: a token of GitHub's")), "{place}: {run:?}");
        assert!(!said.contains(&token) && !said.contains(&token[6..20]), "{place}: {said}");
        assert_eq!(news(stand, &before), BTreeMap::new(), "{place}");
    };
    refused(made.seals(&titled, SAYS, &[]), "the title");
    refused(made.seals(&clean, &format!("It stuck.\n{token}"), &[]), "the summary, line 2");
    let (one, other) = token.split_at(20);
    assert_eq!(made.on(&clean, &["edit-text", "a.txt", "--old", "three green trees", "--new", &format!("three {one}|")]).code, 0);
    assert_eq!(made.on(&clean, &["edit-text", "a.txt", "--old", "|", "--new", other]).code, 0);
    refused(made.seals(&clean, SAYS, &[&format!("--yes={digest}")]), "a.txt, line 3");
}

/// What its owner lets pass goes out by a seal; and where they take that back between the
/// statement and the yes, or as the seal is on its way, nobody finds anything new.
#[test]
fn what_an_owner_lets_pass_no_more_goes_out_by_no_seal() {
    for on_its_way in [false, true] {
        let made = Made::new();
        let (stand, change, token) = (&made.stand, made.change.clone(), a_token());
        made.edit("a.txt", "red", &token);
        let kept = made.kept(&change);
        if !on_its_way {
            // The line that the statement gives shows the words of the file around the value.
            let draft = &kept.document().files[0].draft;
            let told = made.seals(&change, SAYS, &["--dry-run"]);
            assert!(told.out.contains(&format!("skep allow {draft}")) && !told.out.contains(&token), "{told:?}");
            let (code, _, seen) = at_a_terminal(stand, &["allow", draft], "no\n");
            assert!(code == 3 && seen.contains("there | one ███ this value ███ door") && !seen.contains(&token), "{seen}");
        }
        let staging = kept.document().title.document().unwrap();
        let (code, out, seen) = at_a_terminal(stand, &["allow", &staging], "allow\n");
        assert_eq!(code, 0, "{seen}");
        let line = serde_json::from_str::<serde_json::Value>(&out).unwrap()["line"].as_str().unwrap().to_string();
        let digest = made.digest_of(&change, SAYS);
        let (second, before, done) = (second_program(stand), public(stand), AtomicBool::new(false));
        let undoes = move || {
            let undone = second(&["allow", "--undo", &line]);
            assert_eq!(undone.code, 0, "{undone:?}");
        };
        if on_its_way {
            stand.under(move |_, body| {
                if op_of(body) == "insert" && !done.swap(true, Ordering::SeqCst) {
                    undoes();
                }
                Passing::On
            });
        } else {
            undoes();
        }
        // The taking back is itself public.
        let refused = made.seals(&change, SAYS, &[&format!("--yes={digest}")]);
        stand.under(|_, _| Passing::On);
        let said = format!("{}{}", refused.out, refused.err);
        assert!(refused.code == 3 && !refused.out.starts_with("sealed") && said.contains("a token of GitHub's") && !said.contains(&token), "{on_its_way}: {refused:?}");
        let news = news(stand, &before);
        assert!(news.keys().all(|at| at.contains(".0.2.")) && !format!("{news:?}").contains(T_FOR_TREE), "{on_its_way}: {news:?}");
        assert_eq!(stand.asked(|board, _| sealed::of_the_project(&Reader::new(board, None), &made.project).unwrap()), Vec::<String>::new());
    }
}

/// What the seal is to say is laid over the state beneath ahead of every write, and held to
/// the change as it was read: one byte that is another, or whether a file may be run, and
/// nothing goes out, no document of links and no private word; the file is named.
#[test]
fn a_seal_that_does_not_give_the_change_back_is_not_sent() {
    let made = Made::new();
    let stand = &made.stand;
    made.edit("a.txt", "red", "blue");
    let stood = crate::change::head(stand);
    with_the_key(stand, |by, reader| {
        let kept = read(reader, &made.change).unwrap();
        let found = reader.at_address(&kept.document().state).unwrap();
        let current = found.acted.snapshot.clone();
        let asked = Asked { board: by.board, token: by.token, account: by.account, kept: &kept, found: &found, current: &current, summary: SAYS, own: &OwnSecrets::none(), commit: None, words: &Ok(None) };
        let foreseen = foresee(&asked, reader).unwrap();
        for alter in [Alter::AByte, Alter::Executable] {
            let stopped = hand_in_altered(by, reader, &kept, &foreseen, alter).unwrap_err();
            assert_eq!((stopped.why, stopped.step, stopped.links), (Why::Differs("a.txt".to_string()), Step::Before, None), "{alter:?}");
        }
    });
    assert_eq!(crate::change::head(stand), stood, "nothing is written");
}

/// An edit that a stop left half made after a seal is in none: the same line of the seal
/// names it, a further seal is refused by it, and each leads to `skep change mend`, whose
/// own lines settle it. The change is then handed in again on the page that it had.
#[test]
fn an_edit_half_made_after_a_seal_is_mended_and_goes_out_by_a_further_one() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "blue");
    let digest = format!("--yes={}", made.digest_of(change, SAYS));
    let first = sealed_at(&made.seals(change, SAYS, &[&digest]));
    crate::changing::cut(stand, 3, false);
    assert_eq!(made.on(change, &["edit-text", "a.txt", "--old", "grey", "--new", "pink"]).code, 3);
    stand.under(|_, _| Passing::On);

    let opens = "skep change mend";
    let line = |run: &Run, holds: &str| {
        let lines = crate::change::lines_of(&run.err);
        lines.into_iter().find(|line| line.starts_with(opens) && line.contains(holds)).unwrap_or_else(|| panic!("`{holds}`: {run:?}"))
    };
    let types = |line: &str| {
        let run = crate::import::typed(line, stand.dir.path(), &[]);
        assert_eq!(run.code, 0, "{line}: {run:?}");
        run
    };
    let again = made.seals(change, SAYS, &[&digest]);
    assert!(again.code == 0 && again.out == format!("stands {first}\n") && again.err.contains("in no seal, and private: a.txt (line 2") && again.err.contains("The change is not whole now"), "{again:?}");
    let refused = made.seals(change, SAYS, &[]);
    assert!(refused.code == 3 && refused.err.contains("a seal takes no change that is not whole"), "{refused:?}");
    assert!(types(&line(&again, "")).out.contains("NOT whole"));
    let kept = types(&line(&types(&line(&refused, "")), " --keep a.txt "));
    assert!(kept.err.contains(&format!("`skep seal --change {change}")), "{kept:?}");

    let second = sealed_at(&made.yes(change, SAYS));
    assert_eq!(second.strip_suffix(".2"), first.strip_suffix(".1"));
    let (_, files) = as_a_guest(stand, &made.project);
    assert_eq!(String::from_utf8_lossy(&files[0].bytes), A.replace("red", "blue").replace("grey", "pink"));
}

/// A draft with a merge in it, as an older build could leave one in a change, is in no
/// seal, also where the change counts it. The lines that the refusal gives take the merge
/// out, at once or after more was written there, and `skep change mend` settles the rest.
#[test]
fn a_merge_in_a_change_comes_out_by_the_lines_that_a_seal_gives() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "blue");
    made.edit("src/b.txt", "beta", "BETA");
    let own = made.kept(change).document().files[0].clone();
    let now = |board: &Board| board.health().unwrap().log_position();
    let new = |frame: &dyn Fn(&Board) -> serde_json::Value| stand.asked(|board, token| asked(board, Some(token), &frame(board)));
    let address = |answer: serde_json::Value| answer["addr"].as_str().unwrap().to_string();
    let staged = || address(new(&|_| frames::stage(&format!("{}.1", own.file), None)));
    let kind = address(new(&|_| frames::create_document("1.0.1", false, None)));
    let run = |line: &[&str]| skep(&[line, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    for written_since in [false, true] {
        let (side, into) = (staged(), staged());
        new(&|board| frames::insert_text(&side, 1, "by hand\n", now(board), None));
        let stood = stand.asked(|board, _| now(board));
        assert_eq!(run(&["merge", "--doc", &own.file, "--draft", &side, "--into", &into, "--kind", &kind]).code, 0);
        if written_since {
            new(&|board| frames::insert_text(&into, 1, "more\n", now(board), None));
        }
        // The change has that draft for its file, and counts all that stands there.
        stand.asked(|board, token| {
            let kept = read(&Reader::new(board, Some(token)), change).unwrap();
            let entry = skep_client::change::document::File { draft: into.clone(), position: now(board), ..own.clone() };
            kept.enter(board, token, &[entry]).unwrap();
        });
        let refused = made.seals(change, SAYS, &[]);
        assert!(refused.code == 3 && refused.err.contains("a merge was put into it"), "{refused:?}");
        let given = |act: &str| {
            let opens = format!("skep merge {act} ");
            let line = refused.err.split('`').find(|line| line.starts_with(&opens)).unwrap_or_else(|| panic!("{refused:?}")).replace("<kind>", &kind);
            let out = run(&line.split(' ').skip(1).collect::<Vec<_>>());
            assert_eq!(out.code, 0, "{line}: {out:?}");
        };
        if written_since {
            let seen = made.stand.asked(|board, _| board.health().unwrap().log_position());
            assert_eq!(run(&["restore", &into, "--at", &stood.to_string(), "--as-of", &seen.to_string()]).code, 0);
            given("--withdraw");
        } else {
            given("--undo");
        }
        let half = made.seals(change, SAYS, &[]);
        assert!(half.code == 3 && half.err.contains("NOT whole") && half.err.contains("`skep change mend "), "{half:?}");
        let shown = made.on(change, &["change", "mend"]);
        let keep = crate::change::lines_of(&shown.err).into_iter().find(|line| line.contains(" --keep ")).unwrap_or_else(|| panic!("{shown:?}"));
        assert_eq!(crate::import::typed(&keep, stand.dir.path(), &[]).code, 0, "{keep}");
        assert_eq!(made.seals(change, SAYS, &["--dry-run"]).code, 0);
    }
}

/// Runs `act` under the key that claimed the board of `stand`.
fn with_the_key(stand: &Stand, act: impl FnOnce(&By<'_>, &mut Reader<'_>)) {
    let (board, token): (Board, Token) = stand.past_the_door();
    let files = FileStore::open(&stand.store);
    let fingerprint = files.all_bindings().unwrap().iter().find_map(|binding| if let skep_client::store::Binding::Enrollment { principal: 1, fingerprint, .. } = binding { Some(*fingerprint) } else { None }).expect("the claim bound its key");
    let signer = files.load(&files.key_path(&fingerprint)).unwrap().signer();
    act(&By { board: &board, token: &token, account: "1.0.1", signer: &signer }, &mut Reader::new(&board, Some(&token)));
}
