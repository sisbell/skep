//! A CHANGE THAT A STOP LEFT HALF MADE, through the binary (`skep change mend`;
//! CODE-ORGANIZATION-1127, SOURCE-CLIENT-1588, SOURCE-CLIENT-1723, SOURCE-CLIENT-1807,
//! SOURCE-CLIENT-1808): A WHOLE CHANGE, told to be, with the board as it was; AN EDIT CUT
//! OFF at each of its writes, shown, and settled each way by the printed lines alone, with
//! the edits of three files read after it and the change written out; A WORD THAT HOLDS
//! for what its giver saw, and for one file; A BOARD THAT KEEPS LITTLE of its past; and
//! WHAT EACH COMMAND SAYS of such a change, after a stop and after a draft was put back.

use std::fs;

use serde_json::{json, Value};
use skep_client::board::{frames, Board, Token};
use skep_client::change::mend::{settle, How};
use skep_client::tree::read::Reader;

use crate::change::{asked, head, lines_of};
use crate::changing::{cut, Made, A};
use crate::common::{s, skep, skep_in, Passing, Run};
use crate::editing::text;
use crate::import::{document_of, op_of, typed};

const B: &str = "alpha\nbeta\nand more\ngamma\n";
const C: &str = "first\nthird\n";

/// The three files that the change edits, as it has them.
fn three(made: &Made, change: &str) -> [String; 3] {
    ["a.txt", "src/b.txt", "src/c.txt"].map(|path| made.reads(change, path))
}

/// A change with a whole edit in each of its files, or in all but a.txt.
fn with_edits(made: &Made, a_too: bool) -> String {
    let change = made.another();
    for (path, old, new) in [("src/b.txt", "beta\n", "beta\nand more\n"), ("src/c.txt", "second\n", ""), ("a.txt", "red", "blue")] {
        if a_too || path != "a.txt" {
            assert_eq!(made.edit(&change, path, old, new).code, 0);
        }
    }
    change
}

/// The one line of `run` that opens with `opens` and holds `holds`.
#[track_caller]
fn line(run: &Run, opens: &str, holds: &str) -> String {
    let mut lines: Vec<String> = lines_of(&run.err).into_iter().filter(|line| line.starts_with(opens) && line.contains(holds)).collect();
    lines.dedup();
    assert_eq!(lines.len(), 1, "`{opens}`, `{holds}`: {run:?}");
    lines.remove(0)
}

/// Types a line that was printed, from a folder of no project.
#[track_caller]
fn types(made: &Made, line: &str) -> Run {
    let run = typed(line, made.stand.dir.path(), &[]);
    assert_eq!(run.code, 0, "{line}: {run:?}");
    run
}

/// Stops an edit of a.txt that is in its draft and that the change does not count.
fn stops(made: &Made, change: &str, old: &str, new: &str) {
    stops_in(made, change, "a.txt", old, new);
}

fn stops_in(made: &Made, change: &str, path: &str, old: &str, new: &str) {
    cut(&made.stand, if new.is_empty() { 2 } else { 3 }, false);
    let run = made.edit(change, path, old, new);
    made.stand.under(|_, _| Passing::On);
    assert!(run.code == 3 && !made.is_whole(change), "{run:?}");
}

/// Writes `words` at the head of `draft` by another program.
fn by_another(made: &Made, draft: &str, words: &str) -> u64 {
    made.stand.asked(|board, token| inserted(board, token, draft, words))
}

pub fn inserted(board: &Board, token: &Token, draft: &str, words: &str) -> u64 {
    let frame = json!({"op": "insert", "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": [words], "as_of": board.health().unwrap().log_position()});
    asked(board, Some(token), &frame)["at"].as_u64().expect("written")
}

/// A whole change is told to be whole, in its folder and outside, and the board stands
/// where it did.
#[test]
fn a_whole_change_is_told_to_be_and_nothing_is_written() {
    let made = Made::new();
    let change = with_edits(&made, true);
    let before = head(&made.stand);
    let run = made.on(&change, &["change", "mend"]);
    assert!(run.code == 0 && run.out.contains("whole: the change counts all that stands in the 3 files that it edits") && !run.out.contains("NOT") && !run.err.contains("--keep"), "{run:?}");
    let document = document_of(&made.on(&change, &["change", "mend", "--json"]));
    assert_eq!((&document["outcome"], &document["whole"], &document["files"], &document["ending"]), (&json!("whole"), &json!(true), &json!([]), &json!("done")), "{document}");
    // A word on what is counted already is none.
    let kept = made.on(&change, &["change", "mend", "--keep", "a.txt", "--as-of", &before.to_string()]);
    assert!(kept.code == 0 && kept.out.contains("nothing to settle"), "{kept:?}");
    assert_eq!(head(&made.stand), before);
    // By the record of the folder that is in the change.
    let here = |args: &[&str]| skep_in(&made.folder, &[args, &["--dir", s(&made.stand.store)]].concat(), &[], None);
    assert_eq!(here(&["change", "mend"]).code, 2, "the folder is in none yet");
    assert_eq!(here(&["export", "--change", &change]).code, 0);
    assert!(here(&["change", "mend"]).out.starts_with(&format!("change {change} of the project {}", made.project)));
}

/// Cuts an edit off at each of its `count` writes, and settles what is in doubt then in
/// each of the two ways, by the printed lines alone. No edit of another file is lost, and
/// the change is written out with the edit or without it.
fn settled_each_way(old: &str, new: &str, count: usize) {
    let made = Made::new();
    let was = if count == 5 { A.to_string() } else { A.replace("red", "blue") };
    let after = was.replacen(old, new, 1);
    let mut in_doubt = 0;
    for at in 1..=count {
        for lost_answer in [false, true] {
            for keeps in [true, false] {
                let what = format!("{new:?}, write {at} of {count}, {lost_answer}, keeps {keeps}");
                let change = with_edits(&made, count != 5);
                cut(&made.stand, at, lost_answer);
                made.edit(&change, "a.txt", old, new);
                made.stand.under(|_, _| Passing::On);
                let (is_whole, stood) = (made.is_whole(&change), head(&made.stand));
                let shown = made.on(&change, &["change", "mend"]);
                assert_eq!((shown.code, head(&made.stand)), (0, stood), "{what}: {shown:?}");
                assert_eq!(shown.out.contains("NOT whole: 1 of the 3 files that it edits is in doubt"), !is_whole, "{what}: {shown:?}");
                if is_whole {
                    assert!(!shown.err.contains("--keep"), "{what}: {shown:?}");
                    continue;
                }
                in_doubt += 1;
                assert_eq!(three(&made, &change), [after.clone(), B.to_string(), C.to_string()], "{what}");
                for words in ["a.txt was last written at position ", ", on 20", " UTC. A run may still be at work there"] {
                    assert!(shown.err.contains(words), "{what}, `{words}`: {shown:?}");
                }
                let row = |sign: char, text: &str| shown.out.lines().any(|row| row.starts_with(sign) && row.ends_with(text));
                let (gone, come) = (was.lines().find(|line| !after.lines().any(|other| other == *line)), after.lines().find(|line| !was.lines().any(|other| other == *line)));
                assert!(gone.is_none_or(|text| row('-', text)) && come.is_none_or(|text| row('+', text)) && !shown.out.contains("blue door\n+"), "{what}: {shown:?}");
                assert!(!shown.out.contains("src/b.txt") && !shown.err.contains("src/b.txt"), "{what}: {shown:?}");

                let (keep, restore) = (line(&shown, "skep change mend", " --keep a.txt --as-of "), line(&shown, "skep restore", " --at "));
                if keeps {
                    let kept = types(&made, &keep);
                    assert!(kept.out.starts_with(&format!("kept a.txt in the change {change}")) && kept.err.contains("is whole"), "{what}: {kept:?}");
                } else {
                    types(&made, &restore);
                    assert!(!made.is_whole(&change), "{what}");
                    let again = made.on(&change, &["change", "mend"]);
                    assert!(again.err.contains("The draft of a.txt stands as the change had it at position ") && !again.err.contains("skep restore"), "{what}: {again:?}");
                    types(&made, &line(&again, "skep change mend", " --keep a.txt --as-of "));
                }
                let now = if keeps { &after } else { &was };
                assert!(made.is_whole(&change), "{what}");
                assert_eq!(three(&made, &change), [now.clone(), B.to_string(), C.to_string()], "{what}");
                if lost_answer {
                    continue;
                }
                let out = made.stand.dir.path().join(format!("out {at} {keeps}"));
                assert_eq!(made.stand.export(&[&made.project, s(&out)]).code, 0);
                let written = skep_in(&out, &["export", "--change", &change, "--dir", s(&made.stand.store)], &[], None);
                assert_eq!((written.code, fs::read_to_string(out.join("a.txt")).unwrap(), fs::read_to_string(out.join("src/b.txt")).unwrap(), fs::read_to_string(out.join("src/c.txt")).unwrap()), (0, now.clone(), B.to_string(), C.to_string()), "{what}: {written:?}");
            }
        }
    }
    assert_eq!(in_doubt, 4, "stopped behind the write into the draft, and at its lost answer");
}

/// A word that is replaced.
#[test]
fn a_replaced_word_that_was_stopped_is_settled_each_way() {
    settled_each_way("grey", "(grey)", 3);
}

/// A line that is taken out, for which no word is typed.
#[test]
fn a_line_taken_out_that_was_stopped_is_settled_each_way() {
    settled_each_way("four black cats\n", "", 2);
}

/// The first edit of a file.
#[test]
fn a_first_edit_that_was_stopped_is_settled_each_way() {
    settled_each_way("grey", "pink", 5);
}

/// A file of which no word is left is shown whole, as it was and as it is.
#[test]
fn a_stopped_edit_that_leaves_no_word_is_shown_whole() {
    let made = Made::new();
    assert_eq!(made.edit(&made.change, "a.txt", "red", "blue").code, 0);
    stops(&made, &made.change, &A.replace("red", "blue"), "all of it anew\n");
    let shown = made.on(&made.change, &["change", "mend"]);
    assert!(shown.code == 0 && shown.out.contains("-1\tone blue door\n") && shown.out.contains("+1\tall of it anew\n"), "{shown:?}");
}

/// A word holds for what its giver saw: where another program has written since, `--keep`
/// and the restore write nothing, and `--keep` shows the file again, with a line that
/// holds. The answer of it says how the word is taken back, and that does it.
#[test]
fn a_word_holds_for_what_its_giver_saw() {
    let made = Made::new();
    let change = with_edits(&made, true);
    stops(&made, &change, "grey", "pink");
    let shown = made.on(&change, &["change", "mend"]);
    let (keep, restore) = (line(&shown, "skep change mend", " --keep "), line(&shown, "skep restore", " --at "));
    // What is written elsewhere is no change of this file.
    by_another(&made, &made.draft(&change, "src/b.txt"), "zero\n");
    let at = by_another(&made, &made.draft(&change, "a.txt"), "nought\n");
    let stood = (head(&made.stand), three(&made, &change));
    let refused = typed(&restore, made.stand.dir.path(), &[]);
    assert!(refused.code == 1 && refused.err.contains("arrangement_moved"), "{refused:?}");
    let refused = typed(&keep, made.stand.dir.path(), &[]);
    assert!(refused.code == 3 && refused.err.contains(&format!(", at position {at}, so `--keep` settles nothing")) && refused.out.contains("+1\tnought\n") && refused.out.contains("pink") && !refused.out.contains("src/b.txt"), "{refused:?}");
    let document = document_of(&typed(&format!("{keep} --json"), made.stand.dir.path(), &[]));
    assert_eq!((&document["outcome"], &document["ending"], &document["files"][0]["changed_at"]), (&json!("changed_since"), &json!("refused"), &json!(at)), "{document}");
    assert_eq!((head(&made.stand), three(&made, &change)), stood, "nothing is written");

    // One file is settled, and the other stays in doubt.
    let kept = types(&made, &line(&refused, "skep change mend", " --keep a.txt "));
    assert!(kept.err.contains("NOT whole") && kept.err.contains("in src/b.txt (written at position ") && !kept.err.contains("a.txt (written"), "{kept:?}");
    assert_eq!(three(&made, &change), stood.1, "no word of a file is written");
    let shown = made.on(&change, &["change", "mend"]);
    assert!(shown.out.contains("1 of the 3 files that it edits is in doubt") && !shown.out.contains("nought"), "{shown:?}");
    types(&made, &line(&kept, "skep restore", " --at "));
    let both = made.on(&change, &["change", "mend"]);
    assert!(both.out.contains("2 of the 3 files that it edits are in doubt") && both.out.contains("nought") && both.out.contains("zero"), "{both:?}");
    let document = document_of(&made.on(&change, &["change", "mend", "--json"]));
    let paths: Vec<&Value> = document["files"].as_array().unwrap().iter().map(|file| &file["path"]).collect();
    assert_eq!((paths, &document["files"][0]["why"], &document["outcome"]), (vec![&json!("a.txt"), &json!("src/b.txt")], &json!("written"), &json!("in_doubt")), "{document}");
    // By the document's address too, which `--json` gives.
    let own = document["files"][1]["document"].as_str().unwrap();
    let run = made.on(&change, &["change", "mend", "--keep", own, "--as-of", &document["files"][1]["as_of"].to_string()]);
    assert!(run.code == 0 && run.out.starts_with("kept src/b.txt "), "{run:?}");
}

/// The answer to a request for a state older than `floor`, of a board that keeps none.
pub fn dropped_before(floor: u64, line: &str, body: &[u8]) -> Option<Passing> {
    let is_older = || serde_json::from_slice::<Value>(body).is_ok_and(|asked| asked["at"].as_u64().is_some_and(|at| at < floor));
    (line.starts_with("POST /op-at ") && is_older()).then(|| Passing::Answered(410, format!(r#"{{"error":"history_reclaimed","floor":{floor}}}"#)))
}

/// Lets the board answer for no state older than `floor`.
fn keeps_from(made: &Made, floor: u64) {
    made.stand.under(move |line, body| dropped_before(floor, line, body).unwrap_or(Passing::On));
}

/// A file is made again by a draft first. Where the board refuses what comes behind it,
/// that draft stands, and it is not said that nothing was written.
#[test]
fn a_file_that_is_not_made_again_is_told_with_the_draft_that_stands() {
    let made = Made::new();
    let change = with_edits(&made, true);
    stops(&made, &change, "grey", "pink");
    let stood = head(&made.stand);
    made.stand.under(move |line, body| match op_of(body).as_str() {
        "edit" => Passing::Answered(200, json!({"resp": "rejected", "op": "edit", "code": "not_owner", "disposition": "permanent"}).to_string()),
        _ => dropped_before(stood, line, body).unwrap_or(Passing::On),
    });
    let run = made.on(&change, &["change", "mend", "--anew", "a.txt", "--as-of", &stood.to_string()]);
    assert!(run.code == 3 && run.err.contains("the board refused the write (not_owner") && run.err.contains("standing: a private draft, "), "{run:?}");
    assert!(head(&made.stand) > stood && !run.err.contains("othing was written"), "{run:?}");
}

/// The draft by which a file is to be made again stands at every ending behind it. Each
/// one names it by its address, once, and says nowhere that nothing was written.
#[test]
fn a_draft_that_settles_nothing_is_named_at_every_ending() {
    let made = Made::new();
    let file = made.file("a.txt").document;
    for (what, code, words) in [
        ("moving", 3, "other runs wrote in the change first, as often as it was tried"),
        ("changed", 3, "a.txt has changed since position "),
        ("counted", 0, "written by this run"),
        ("closed", 3, "the board ended the session meanwhile"),
        ("lost", 3, "whether a.txt is settled is not known"),
        ("busy", 3, "nothing was settled: the board is busy"),
    ] {
        for as_json in [false, true] {
            let change = with_edits(&made, true);
            stops(&made, &change, "grey", "pink");
            let stood = head(&made.stand);
            let ((board, token), draft, file, theirs) = (made.stand.past_the_door(), made.draft(&change, "a.txt"), file.clone(), change.clone());
            let mut met = 0;
            made.stand.under(move |line, body| {
                let is_entry = op_of(body) == "edit";
                met += usize::from(is_entry);
                match what {
                    "busy" if met > 0 && !is_entry && line.starts_with("POST /op ") => return Passing::Answered(503, r#"{"error":"busy"}"#.to_string()),
                    _ if !is_entry => return dropped_before(stood, line, body).unwrap_or(Passing::On),
                    "closed" => return Passing::SessionEnded,
                    "lost" => return Passing::Lost,
                    "changed" if met == 1 => {
                        inserted(&board, &token, &draft, "nought\n");
                    }
                    // Another run keeps the file first, and the board itself says that.
                    "counted" => {
                        settle(&board, &token, &Reader::new(&board, Some(&token)), &theirs, &file, stood, How::Keep).expect("kept");
                        return Passing::On;
                    }
                    _ => {}
                }
                Passing::Answered(200, json!({"resp": "rejected", "op": "edit", "code": "arrangement_moved", "disposition": "permanent"}).to_string())
            });
            let as_of = stood.to_string();
            let args = ["change", "mend", "--anew", "a.txt", "--as-of", &as_of, "--json"];
            let run = made.on(&change, &args[..if as_json { 7 } else { 6 }]);
            made.stand.under(|_, _| Passing::On);
            assert!(run.code == code && run.err.contains(words), "{what}: {run:?}");
            let names_it = |said: &str| (said.matches("standing: a private draft, 1.").count(), said.contains("othing was written"));
            assert_eq!(names_it(&run.err), (1, false), "{what}: {run:?}");
            if as_json {
                assert_eq!(names_it(&document_of(&run)["said"].to_string()), (1, false), "{what}: {run:?}");
            }
        }
    }
}

/// Where the board no longer keeps the older text it says so, and gives the two ways that
/// are left, with what each loses; each of them makes the change whole. The edits that are
/// lost to the change stand in the draft that is named.
#[test]
fn where_the_past_is_gone_the_ways_that_are_left_are_said() {
    let made = Made::new();
    for anew in [false, true] {
        let change = with_edits(&made, true);
        stops(&made, &change, "grey", "pink");
        let now = A.replace("red", "blue").replace("grey", "pink");
        let (stood, draft) = (head(&made.stand), made.draft(&change, "a.txt"));
        // While its older text is kept a file is not made again.
        let early = made.on(&change, &["change", "mend", "--anew", "a.txt", "--as-of", &stood.to_string()]);
        assert!(early.code == 3 && early.err.contains("The board still keeps a.txt as the change had it") && early.err.contains("skep restore") && head(&made.stand) == stood, "{early:?}");
        keeps_from(&made, stood);
        let shown = made.on(&change, &["change", "mend"]);
        for words in ["The board no longer keeps a.txt as it stood at position ", "that half counts as meant", "The change loses every edit of this file"] {
            assert!(shown.err.contains(words), "`{words}`: {shown:?}");
        }
        assert!(shown.code == 0 && shown.out.contains("+1\tone blue door\n") && shown.out.contains("+2\ttwo pink walls\n") && !shown.err.contains("skep restore"), "all that the change did in it: {shown:?}");
        for run in [made.on(&change, &["diff"]), made.edit(&change, "src/b.txt", "gamma", "gamma")] {
            assert!(run.err.contains("the board no longer keeps how the draft stood before, so no line typed again finishes it, in a.txt (") && run.err.contains("`skep change mend ") && !run.err.contains("The line that wrote it"), "{run:?}");
        }
        assert_eq!(head(&made.stand), stood);
        let run = types(&made, &line(&shown, "skep change mend", if anew { " --anew a.txt " } else { " --keep a.txt " }));
        made.stand.under(|_, _| Passing::On);
        assert!(made.is_whole(&change), "{run:?}");
        assert_eq!(three(&made, &change), [if anew { A.to_string() } else { now.clone() }, B.to_string(), C.to_string()], "{run:?}");
        if anew {
            assert!(run.err.contains(&format!("They still stand in the private draft {draft}")), "{run:?}");
            assert_eq!(made.stand.asked(|board, token| text(board, token, &draft)), now);
            assert_eq!(made.edit(&change, "a.txt", "grey", "green").code, 0, "it is edited on");
        }
    }
}

/// A position that is dropped is no loss while the draft was not written in between it and
/// the oldest that is kept.
#[test]
fn a_text_that_a_later_state_still_holds_is_kept() {
    let made = Made::new();
    let change = with_edits(&made, true);
    let between = by_another(&made, &made.draft(&change, "src/b.txt"), "zero\n");
    stops(&made, &change, "grey", "pink");
    keeps_from(&made, between);
    let shown = made.on(&change, &["change", "mend"]);
    let restore = line(&shown, "skep restore", &format!(" --at {between} "));
    types(&made, &restore);
    assert_eq!(made.reads(&change, "a.txt"), A.replace("red", "blue"));
    let again = made.on(&change, &["change", "mend"]);
    types(&made, &line(&again, "skep change mend", " --keep a.txt "));
}

/// What each command says of a change that is not whole: after a stop the line that was
/// stopped first and then `skep change mend`, and after a draft was put back that alone,
/// to how the change had it or to an earlier state.
#[test]
fn each_command_names_what_gets_on() {
    let made = Made::new();
    let store = s(&made.stand.store).to_string();
    let here = |args: &[&str]| skep_in(&made.folder, &[args, &["--dir", &store]].concat(), &[], None);
    let change = with_edits(&made, false);
    let draft_of = |path: &str| made.draft(&change, path);
    assert_eq!(made.edit(&change, "a.txt", "red", "blue").code, 0);
    let whole = head(&made.stand);
    assert_eq!(here(&["export", "--change", &change]).code, 0);
    assert_eq!(made.edit(&change, "a.txt", "five white clouds\n", "five white clouds\nsix\n").code, 0);
    let says = |what: &str, is_stopped: bool| {
        let stood = head(&made.stand);
        for (run, code) in [
            (here(&["diff"]), 0),
            (here(&["read-lines", "src/b.txt"]), 0),
            (here(&["edit-text", "src/b.txt", "--old", "gamma", "--new", "gamma"]), 0),
            (here(&["export"]), 3),
            (here(&["seal", "--dry-run", "-m", "x"]), 3),
        ] {
            let (own, mend) = (run.err.find("typed again, finishes it"), run.err.find("`skep change mend --change "));
            assert!(run.code == code && mend.is_some() && own.is_some() == is_stopped && own.is_none_or(|own| Some(own) < mend), "{what}: {run:?}");
            let line = lines_of(&run.err).into_iter().find(|line| line.starts_with("skep change mend")).unwrap();
            assert!(typed(&line, made.stand.dir.path(), &[]).out.contains("NOT whole"), "{what}: {line}");
        }
        assert_eq!(head(&made.stand), stood, "{what}");
    };
    stops(&made, &change, "grey", "pink");
    says("a stop", true);
    let shown = made.on(&change, &["change", "mend"]);
    types(&made, &line(&shown, "skep restore", " --at "));
    says("a restore", false);
    // An edit behind it is in the draft, and no line typed again has it counted.
    let behind = made.edit(&change, "a.txt", "black", "white");
    assert!(behind.code == 3 && behind.err.contains("which no line typed again finishes") && !behind.err.contains("Type that line again first"), "{behind:?}");
    let shown = made.on(&change, &["change", "mend"]);
    types(&made, &line(&shown, "skep change mend", " --keep a.txt "));
    assert!(made.is_whole(&change) && made.reads(&change, "a.txt").contains("four white cats"));

    // To a state before the one that the change has, by the draft's address: a word comes
    // back, and a line goes that an edit had added.
    let put = skep(&["restore", &draft_of("a.txt"), "--at", &whole.to_string(), "--as-of", &head(&made.stand).to_string(), "--board", &made.stand.at, "--dir", &store], &[], None);
    let report: Value = serde_json::from_str(&put.out).unwrap();
    assert!(put.code == 0 && put.err.contains(&format!("is the draft of a.txt in the change {change}, which is NOT whole now")), "{put:?}");
    assert_eq!((&report["in_change"]["change"], &report["in_change"]["whole"]), (&json!(change), &json!(false)), "{report}");
    says("a restore to an earlier state", false);
    let shown = types(&made, report["in_change"]["mend"].as_str().unwrap());
    assert!(shown.err.contains("The draft of a.txt was put back since") && shown.out.contains("-6\tsix\n"), "{shown:?}");
    types(&made, &line(&shown, "skep change mend", " --keep a.txt "));

    // An edit by the draft's address.
    let edited = skep(&["edit-text", &draft_of("src/c.txt"), "--old", "first", "--new", "foremost", "--board", &made.stand.at, "--dir", &store], &[], None);
    assert!(edited.code == 0 && edited.err.contains(&format!("is the draft of src/c.txt in the change {change}, which is NOT whole now")), "{edited:?}");
    types(&made, &line(&types(&made, &line(&edited, "skep change mend", "")), "skep change mend", " --keep src/c.txt "));
    assert!(made.is_whole(&change));
    // A draft of no change says nothing of one.
    let page = made.stand.asked(|board, token| asked(board, Some(token), &frames::stage(made.file("logo.png").version.as_deref().unwrap(), None))["addr"].as_str().unwrap().to_string());
    let at = head(&made.stand);
    by_another(&made, &page, "x");
    let own = skep(&["restore", &page, "--at", &at.to_string(), "--as-of", &head(&made.stand).to_string(), "--board", &made.stand.at, "--dir", &store], &[], None);
    assert!(own.code == 0 && !own.err.contains("NOT whole") && !own.out.contains("in_change"), "{own:?}");
}

/// A line that says too little or too much reads nothing, and a word on what cannot be
/// settled writes nothing.
#[test]
fn a_word_that_cannot_be_taken_writes_nothing() {
    let made = Made::new();
    let change = with_edits(&made, true);
    stops(&made, &change, "grey", "pink");
    let stood = head(&made.stand);
    let ahead = (stood + 1).to_string();
    let now = stood.to_string();
    for (args, code, words) in [
        (&["--keep", "a.txt"][..], 2, "`--as-of <position>` is required beside `--keep`"),
        (&["--as-of", "9"], 2, "belongs to `skep change mend --keep <path>`"),
        (&["--keep", "a.txt", "--anew", "a.txt", "--as-of", "9"], 2, "`--keep` and `--anew` belong to two forms"),
        (&["--keep", "a.txt", "--as-of", "soon"], 2, "'soon' is no position of the board"),
        (&["-m", "x"], 2, "`-m` belongs to `skep change new`"),
        (&["--hidden"], 2, "`--hidden` belongs to `skep change new`"),
        (&["--at", "9"], 2, "`change mend` is told by `--as-of`"),
        (&["--keep", "a.txt", "--as-of", &ahead], 3, "the board has not come to position"),
        (&["--keep", "gone.txt", "--as-of", &now], 3, "has nothing at gone.txt"),
        (&["--keep", "logo.png", "--as-of", &now], 3, "does not edit logo.png"),
        (&["--keep", "1.0.1.0.9999", "--as-of", &now], 3, "does not edit 1.0.1.0.9999"),
        (&["--keep", "src", "--as-of", &now], 3, "src is a folder"),
    ] {
        let run = made.on(&change, &[&["change", "mend"], args].concat());
        assert!(run.code == code && run.out.is_empty() && run.err.contains(words), "`{words}`: {run:?}");
    }
    let new = made.on(&change, &["change", "new", "--hidden", "-m", "x"]);
    assert!(new.code == 2 && new.err.contains("`--change` names a change that stands already"), "{new:?}");
    // The board's word that the write is not known is not taken for one that it is made.
    let keep = line(&made.on(&change, &["change", "mend"]), "skep change mend", " --keep ");
    cut(&made.stand, 1, false);
    let lost = typed(&keep, made.stand.dir.path(), &[]);
    made.stand.under(|_, _| Passing::On);
    assert!(lost.code == 3 && !lost.out.contains("kept") && head(&made.stand) == stood && !made.is_whole(&change), "{lost:?}");
    let mut met = 0;
    made.stand.under(move |_, body| {
        let is_one = crate::import::op_of(body) == "edit";
        met += usize::from(is_one);
        if is_one && met <= 2 { Passing::AnswerLost } else { Passing::On }
    });
    let kept = typed(&keep, made.stand.dir.path(), &[]);
    made.stand.under(|_, _| Passing::On);
    assert!(kept.code == 0 && kept.out.starts_with("kept a.txt") && made.is_whole(&change), "{kept:?}");
}

/// A board that is busy with its past keeps no other command from its answer, which says
/// that the change is not whole as ever; and nothing is shown or settled by `change mend`.
#[test]
fn a_past_that_is_not_read_stops_mend_alone() {
    let made = Made::new();
    let change = with_edits(&made, true);
    stops(&made, &change, "grey", "pink");
    let keep = line(&made.on(&change, &["change", "mend"]), "skep change mend", " --keep ");
    let stood = head(&made.stand);
    made.stand.under(|line, _| if line.starts_with("POST /op-at ") { Passing::Answered(503, r#"{"error":"history_busy"}"#.to_string()) } else { Passing::On });
    for args in [&["diff"][..], &["read-lines", "a.txt"], &["edit-text", "src/b.txt", "--old", "gamma", "--new", "gamma"]] {
        let run = made.on(&change, args);
        assert!(run.code == 0 && run.err.contains("NOT whole") && run.err.contains("The line that wrote it, typed again, finishes it"), "{run:?}");
    }
    for run in [made.on(&change, &["change", "mend"]), typed(&keep, made.stand.dir.path(), &[])] {
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains("nothing was settled: the board is busy"), "{run:?}");
    }
    made.stand.under(|_, _| Passing::On);
    assert_eq!(head(&made.stand), stood);
}
