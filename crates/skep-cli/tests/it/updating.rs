//! A CHANGE MOVED TO A LATER STATE of its project, through the binary (`skep change
//! update`; CODE-ORGANIZATION-1138, CODE-ORGANIZATION-1139, CHANGE-SETS-1057,
//! CHANGE-SETS-1062, CHANGE-SETS-1426 to CHANGE-SETS-1430, SOURCE-CLIENT-1601): WHAT MET
//! NOTHING, written out over the newer state and handed in there, held to what somebody
//! with no account puts together; WHERE BOTH SIDES MET, shown first and whole, and what
//! each command then says and refuses; EACH SUCH PLACE SHOWN AGAIN by `skep change mend` as
//! the move showed it, and settled by the maker's word, which is told what it drops and is
//! taken back by one line (CHANGE-SETS-1429, CHANGE-SETS-1430); THE WAY BACK, by the printed line alone, at once,
//! after an edit that the change counts and after one that it does not; A MOVE CUT OFF at
//! each of its writes, a lost answer and a board that has halted among it; and AN EDIT BY A
//! SECOND PROGRAM at each of them, which is never lost unsaid.

use std::collections::BTreeSet;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use skep_client::board::frames;
use skep_client::change::mend::{settle, How};
use skep_client::change::{read, Kept};
use skep_client::tree::names::{Entry, File};
use skep_client::tree::read::Reader;

use crate::change::{asked, begun, head, later_state, lines_of, new, publishes};
use crate::common::{s, Passing, Run};
use crate::handing_in::{as_a_guest, second_program};
use crate::import::{document_of, op_of, typed, Stand};
use crate::mending::inserted;
use crate::merge::{addr, Rig, Staged};
use crate::sealing::{Made, A, B};

/// What a file's next version is put together from: lines of the last one, by their numbers
/// from 1, or new words, once in a version.
pub enum Of<'a> {
    Lines(usize, usize),
    New(&'a str),
}
use Of::{Lines, New};

/// A project whose three files stand at its root, where a state names each by itself, with a
/// folder in a change of it.
pub fn made() -> Made {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", A.as_bytes()), ("b.txt", B.as_bytes()), ("c.txt", b"first\nsecond\nthird\n")]);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let change = begun(&new(&stand, &["--hidden", "-m", "Mend the door", "--tree", &project]));
    let made = Made { stand, folder, project, change };
    assert_eq!(made.here(&["export", "--change", &made.change]).code, 0);
    made
}

impl Made {
    pub fn current(&self, path: &str) -> File {
        self.stand.asked(|board, token| {
            let found = Reader::new(board, Some(token)).current(&self.project).unwrap();
            let Some(Entry::File(file)) = found.state.names().at(path) else { panic!("{path}") };
            file.clone()
        })
    }

    /// Gives the file at `path` a next version whose kept lines keep their addresses, and the
    /// project the state that has it: that state.
    pub fn lands(&self, path: &str, text: &str, parts: &[Of<'_>]) -> String {
        let (rig, file) = (Rig::over(&self.stand), self.current(path));
        let old = file.version.unwrap();
        let image = asked(&rig.board, Some(&rig.bare), &frames::image(&old, 1, text.len() as u64));
        let mut places = Vec::new();
        for span in image["ispans"].as_array().unwrap() {
            let (origin, first) = span["i_start"].as_str().unwrap().rsplit_once(".0.1.").unwrap();
            let (first, width): (u64, u64) = (first.parse().unwrap(), span["width"].as_str().unwrap().parse().unwrap());
            places.extend((first..first + width).map(|n| (origin.to_string(), n)));
        }
        let mut starts = vec![0];
        starts.extend(text.split_inclusive('\n').scan(0, |at, line| {
            *at += line.len();
            Some(*at)
        }));
        let origins: Vec<_> = places.iter().map(|(origin, _)| addr(origin)).collect();
        let mut staged = Vec::new();
        for part in parts {
            match part {
                New(text) => staged.push(Staged::Fresh { text }),
                Lines(from, to) => {
                    let (mut at, end) = (starts[from - 1], starts[*to]);
                    while at < end {
                        let run = (at..end).take_while(|k| places[*k] == (places[at].0.clone(), places[at].1 + (*k - at) as u64)).count();
                        // The document's own words are signed by their values.
                        staged.push(if places[at].0 == file.document { Staged::Own { from: places[at].1, text: &text[at..at + run] } } else { Staged::Window { origin: &origins[at], from: places[at].1, width: run as u64 } });
                        at += run;
                    }
                }
            }
        }
        let session = rig.session();
        let next = rig.shot(&session, &addr(&file.document), Some((&addr(&old), text.len() as u64)), &staged).to_string();
        let (_, state) = later_state(&self.stand.store, &rig.board, session.token(), &self.project, Some((&old, &next)));
        session.close().unwrap();
        state
    }

    pub fn change_as_kept(&self, change: &str) -> Kept {
        self.stand.asked(|board, token| read(&Reader::new(board, Some(token)), change).unwrap())
    }

    /// Each file of the change with what its draft holds, and where each word of it stands.
    fn as_it_is(&self, change: &str) -> Vec<(String, String, String, String)> {
        let kept = self.change_as_kept(change);
        self.stand.asked(|board, token| {
            let of = |frame: Value, member: &str| asked(board, Some(token), &frame)[member].to_string();
            kept.document().files.iter().map(|file| (file.file.clone(), file.draft.clone(), of(frames::retrieve_v(&file.draft, 1, 4000), "items"), of(frames::image(&file.draft, 1, 4000), "ispans"))).collect()
        })
    }

    /// The file at `path` as the change has it.
    #[track_caller]
    pub fn reads(&self, change: &str, path: &str) -> String {
        let document = document_of(&self.on(change, &["read-lines", path, "--json"]));
        document["lines"].as_array().unwrap_or_else(|| panic!("{document}")).iter().map(|line| line["text"].as_str().unwrap()).collect()
    }

    fn edit_of(&self, change: &str, path: &str, old: &str, new: &str) -> Run {
        self.on(change, &["edit-text", path, "--old", old, "--new", new])
    }

    pub fn update(&self, change: &str) -> Run {
        self.on(change, &["change", "update"])
    }

    /// Runs a printed line from a folder that is none of the project's.
    pub fn types(&self, line: &str) -> Run {
        typed(line, self.stand.dir.path(), &[])
    }
}

/// The first printed line of `run` that opens with `opens`.
#[track_caller]
pub fn line(run: &Run, opens: &str) -> String {
    let all = [lines_of(&run.out), lines_of(&run.err)].concat();
    all.into_iter().find(|line| line.starts_with(opens)).unwrap_or_else(|| panic!("no `{opens}` in {run:?}"))
}

fn again_in_words(made: &Made) -> Run {
    made.here(&["change", "update"])
}

const NEXT_A: &str = "one red door\ntwo grey walls\nthree green trees\nfour black cats\nfive WHITE clouds\n";

/// A move that met nothing: the change is over the newer state, the folder comes to it by
/// the printed line, and the seal hands in those very bytes, over that state, on the page of
/// the first. It is said that nothing went into the project, and what becomes of the older
/// seal. The way back leaves everything as it was, address for address.
#[test]
fn a_moved_change_is_written_out_and_handed_in_over_the_newer_state() {
    let made = made();
    let change = made.change.clone();
    made.edit("a.txt", "red", "blue");
    made.edit("b.txt", "beta", "BETA");
    assert_eq!(made.here(&["export"]).code, 0);
    let digest = |says: &str| document_of(&made.on(&change, &["seal", "-m", says, "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    let first = made.on(&change, &["seal", "-m", "First.", &format!("--yes={}", digest("First."))]);
    let seal = first.out.trim().strip_prefix("sealed ").expect("a seal").to_string();
    let (was, before) = (made.as_it_is(&change), made.change_as_kept(&change));
    let state = made.lands("a.txt", A, &[Lines(1, 4), New("five WHITE clouds\n")]);

    // Each answer about the change names the line that moves it, and an export the file.
    let moves = format!("skep change update --change {change}");
    for args in [&["diff"][..], &["read-lines", "a.txt"], &["change", "mend"], &["seal", "-m", "x", "--dry-run"], &["export"]] {
        let run = made.here(args);
        assert!(run.code == 0 && (run.out.clone() + &run.err).contains(&moves), "{args:?}: {run:?}");
    }
    assert!(made.here(&["export"]).err.contains("Of the files that the change edits these are another there: a.txt."));

    let run = made.here(&["change", "update"]);
    assert!(run.code == 0 && run.out.starts_with(&format!("change {change} of the project {}: moved from the state {} to {state}, with every edit. Nothing went into the project.\n", made.project, before.document().state)), "{run:?}");
    for words in [format!("The last seal of the change, {seal}, stays as it was, over the older state {}", before.document().state), "can land only by a new seal, with a new yes".to_string(), format!("This folder was not touched. It still shows the change over the older state {}", before.document().state), "did not look whether lines were moved to another file".to_string(), "only while nothing was edited in the change since the move, and only as long as the board keeps the older state".to_string()] {
        assert!(run.err.contains(&words), "`{words}`: {}", run.err);
    }
    assert!(!run.err.contains("seal -m x"));
    let now = NEXT_A.replace("red", "blue");
    assert_eq!((made.reads(&change, "a.txt"), made.reads(&change, "b.txt")), (now.clone(), B.replace("beta", "BETA")));
    let of = |all: &[(String, String, String, String)], k: usize| all[k].clone();
    assert_eq!(of(&made.as_it_is(&change), 1), of(&was, 1), "the file that nobody else touched");

    // There is nothing more to move, and all that follows is said again, the way back too.
    let again = made.here(&["change", "update", "--json"]);
    let told = document_of(&again);
    assert!(again.code == 0 && told["outcome"] == "there" && told["older_seal"]["seal"] == json!(seal) && told["went_into_the_project"] == false, "{told}");
    // The state is given by another position of the board's, and the move by its own.
    let back = line(&again_in_words(&made), "skep restore");
    assert_eq!(told["back"], json!(back));
    assert_eq!(back.split_once("--as-of").unwrap().1, line(&run, "skep restore").split_once("--as-of").unwrap().1);
    let restored = made.types(&back);
    assert!(restored.code == 0 && restored.err.contains("It is whole."), "{restored:?}");
    assert_eq!((made.as_it_is(&change), made.change_as_kept(&change).document()), (was, before.document()));
    assert_eq!(made.here(&["export"]).code, 0);

    // Moved again, written out and handed in.
    assert_eq!(made.update(&change).code, 0);
    let run = typed(&line(&made.here(&["change", "update"]), "skep export"), &made.folder, &[]);
    assert_eq!(run.code, 0, "{run:?}");
    assert_eq!((fs::read_to_string(made.folder.join("a.txt")).unwrap(), fs::read_to_string(made.folder.join("b.txt")).unwrap()), (now.clone(), B.replace("beta", "BETA")));
    assert_eq!(made.on(&change, &["seal", "-m", "Second.", &format!("--yes={}", digest("Second."))]).code, 0);
    let (sealed, files) = as_a_guest(&made.stand, &made.project);
    assert_eq!((sealed.says.state.as_str(), sealed.edition.as_str(), sealed.version.ends_with(".2")), (state.as_str(), seal.rsplit_once('.').unwrap().0, true));
    let laid = |path: &str| files.iter().find(|file| file.path == path).map(|file| file.bytes.clone());
    assert_eq!((laid("a.txt"), laid("b.txt")), (Some(now.into_bytes()), Some(B.replace("beta", "BETA").into_bytes())));

    // Whoever judges it is shown that seal over the newer state: the change's own edits, as
    // its maker compares them, and none of the project's.
    let nobody = made.stand.dir.path().join("nobody");
    let shown = document_of(&crate::common::skep(&["change", "show", &sealed.version, "--board", &made.stand.at, "--dir", s(&nobody), "--json"], &[], None));
    assert!(shown["state"] == json!(state) && shown["current_state"] == json!(state) && shown["causes"].as_array().unwrap().iter().all(|cause| cause["is"] != "another_state"), "{shown}");
    let compared = document_of(&made.on(&change, &["diff", "a.txt", "--json"]));
    let of_a = shown["files"].as_array().unwrap().iter().find(|file| file["path"] == "a.txt").expect("the file");
    assert!(of_a["rows"].as_array().is_some_and(|rows| !rows.is_empty()) && of_a["rows"] == compared["files"][0]["rows"] && !of_a["rows"].as_array().unwrap().iter().any(|row| row.as_str().unwrap().starts_with('+') && row.as_str().unwrap().contains("five")), "{of_a} {compared}");
    assert_eq!((&of_a["counted"]["in"], &of_a["counted"]["out"], &of_a["brought_in"]), (&json!(1), &json!(1), &json!([])));
}

/// Words that were typed by the draft's own address go along too, and are handed in from
/// the draft that a move replaced.
#[test]
fn words_that_stand_in_an_older_draft_are_handed_in_after_a_move() {
    let made = made();
    let change = made.change.clone();
    made.edit("a.txt", "red", "blue");
    let draft = made.as_it_is(&change)[0].1.clone();
    let run = made.stand.dir.path().to_path_buf();
    let by_address = crate::common::skep_in(&run, &["edit-text", &draft, "--old", "grey", "--new", "GREY", "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], None);
    assert_eq!(by_address.code, 0, "{by_address:?}");
    assert_eq!(made.types(&line(&made.on(&change, &["change", "mend"]), "skep change mend")).code, 0);
    for next in [NEXT_A.to_string(), NEXT_A.replace("WHITE", "PINK")] {
        let last = next.lines().last().unwrap().to_string() + "\n";
        made.lands("a.txt", if next == NEXT_A { A } else { NEXT_A }, &[Lines(1, 4), New(&last)]);
        assert_eq!(made.update(&change).code, 0);
        assert_eq!(made.reads(&change, "a.txt"), next.replace("red", "blue").replace("grey", "GREY"));
    }
    let digest = document_of(&made.on(&change, &["seal", "-m", "x", "--dry-run", "--json"]))["digest"].as_str().expect("a digest").to_string();
    assert_eq!(made.on(&change, &["seal", "-m", "x", &format!("--yes={digest}")]).code, 0);
    let (_, files) = as_a_guest(&made.stand, &made.project);
    assert_eq!(String::from_utf8(files[0].bytes.clone()).unwrap(), NEXT_A.replace("WHITE", "PINK").replace("red", "blue").replace("grey", "GREY"));
}

/// Where both sides met, why comes first, then the place with all three texts and whose
/// each is, and then the rest; it ends 3. The document says the same. From then on each
/// answer says what is missing, where, and that no mark stands there; nothing writes the
/// change out, moves it or hands it in; and the way back is said ahead of an edit, which
/// closes it.
#[test]
fn what_a_move_left_out_is_shown_and_keeps_the_change_from_being_whole() {
    let made = made();
    let (stand, change) = (&made.stand, made.change.clone());
    made.edit("a.txt", "red", "blue");
    made.edit("a.txt", "white", "whiter\u{1b}[2J");
    made.edit("b.txt", "beta", "BETA");
    assert_eq!(made.here(&["export"]).code, 0);
    let (was, before) = (made.as_it_is(&change), made.change_as_kept(&change));
    let state = made.lands("a.txt", A, &[Lines(1, 4), New("five WHITE clouds\n")]);
    // Shown to its maker, it says what has to come ahead of a seal.
    let shown = made.here(&["change", "show"]);
    assert!(shown.code == 0 && shown.out.contains(&format!("The project has another state by now, {state}, and a change that is handed in over this one cannot land.")) && shown.out.contains(&format!("`skep change update --change {change}")) && shown.out.contains(&format!("`skep seal --change {change} -m <summary>")), "{shown:?}");
    let run = made.here(&["change", "update"]);
    assert_eq!(run.code, 3, "{run:?}");
    let older = &was[0].1;
    let mut at = 0;
    for words in [
        "left out of it at 1 place, so the change is NOT whole.\nWhy: ".to_string(),
        "place 1 of 1: a.txt, from line 5 on".to_string(),
        format!("before, in the state {}:\n          5\tfive white clouds\n", before.document().state),
        "the change's side: this change, \"Mend the door\", made by the account 1.0.1:\n    +     5\tfive whiter<U+001B>[2J clouds\n".to_string(),
        "the project's side, which the file has now, by ".to_string(),
        format!("made by the account 1.0.1, on {}", "20"),
        format!("which gave the state {state}:\n    =     5\tfive WHITE clouds\n"),
        "the lines around, in the project's file:\n".to_string(),
        "four black cats\n     …\n    below: the file ends here\n".to_string(),
        "all files of the change:\n  a.txt: 1 edit went along over the project's newer version, 1 left out\n  b.txt: as it was".to_string(),
    ] {
        at += run.out[at..].find(&words).unwrap_or_else(|| panic!("`{words}` behind {at} in {}", run.out));
    }
    assert!(!run.out.contains('\u{1b}') && run.err.contains("An edit of any file in the change closes that way.") && run.err.contains("It still shows the change over the older state") && run.err.contains("with each edit that was left out"), "{run:?}");
    assert!(run.err.contains(&format!("What comes next is `skep change mend --change {change}")) && run.err.contains("gives the line that settles it"), "{}", run.err);
    let back = line(&run, "skep restore");
    assert_eq!(made.reads(&change, "a.txt"), NEXT_A.replace("red", "blue"));

    // Each command says so, and three of them refuse with nothing written.
    let folder = crate::common::tree(&made.folder);
    let position = head(stand);
    for (args, code) in [(&["diff"][..], 0), (&["diff", "b.txt"], 0), (&["read-lines", "a.txt"], 0), (&["change", "mend"], 0), (&["export"], 3), (&["change", "update"], 3), (&["seal", "-m", "x", "--dry-run"], 3), (&["edit-text", "a.txt", "--old", "nowhere", "--new", "y"], 3)] {
        for run in [made.here(args), made.on(&change, args)] {
            // An export is typed in a folder of the project alone.
            if args == ["export"] && !run.err.contains("NOT whole") {
                assert!(run.code != 0, "{run:?}");
                continue;
            }
            let said = &run.err;
            assert_eq!(run.code, code, "{args:?}: {run:?}");
            assert!(said.contains(&format!("The change {change} is NOT whole: as it was moved to the state {state}, edits were left out of it at 1 place, in a.txt (1 place).")) && said.contains("no mark stands in it") && said.contains(&format!("{older} holds a.txt")), "{args:?}: {said}");
            // Typed in the folder, a line has the person of its record too.
            assert!(said.contains(back.split(" --board").next().unwrap()) && said.contains("Until each place is settled the change is neither written out, moved nor sealed.") && (args == ["change", "mend"] || said.contains(&format!("`skep change mend --change {change}"))) && !said.contains("typed again, finishes it") && !run.out.contains(" is whole"), "{args:?}: {run:?}");
            assert!(!said.contains("It is whole") && !said.contains(&format!("{change} is whole")), "{args:?}: {said}");
        }
    }
    let shown = made.here(&["change", "show"]);
    for words in [&format!("The change {change} is NOT whole: as it was moved to the state {state}"), "no mark stands in it", "It cannot be handed in while it is not whole.", back.split(" --board").next().unwrap()] {
        assert!(shown.code == 0 && shown.out.contains(words), "`{words}`: {shown:?}");
    }
    assert!(!shown.out.contains("`skep seal --change"), "{shown:?}");
    assert_eq!((head(stand), crate::common::tree(&made.folder)), (position, folder));
    let told = document_of(&made.here(&["read-lines", "a.txt", "--json"]));
    assert!(told["whole"] == false && told["left_out"]["places"][0]["path"] == "a.txt" && told["left_out"]["places"][0]["older_draft"] == json!(older) && told["left_out"]["back"] == json!(back), "{told}");
    let mended = made.here(&["change", "mend"]);
    assert!(mended.out.contains("NOT whole: a move left edits out of it at 1 place in 1 file") && mended.err.contains("It still shows the change over the older state"), "{mended:?}");
    // Another begun beside it names it as one that is not whole.
    assert!(new(stand, &["--hidden", "-m", "other", "--tree", &made.project]).err.contains("NOT whole: a move left something out of it"));
    // The older draft is read by the line that is given, in a session of its own.
    let held = made.types(&line(&run, "skep read-lines"));
    assert!(held.code == 0 && held.out.contains("five whiter"), "{held:?}");

    // Once the project has moved on, the way back is named first and then a new move.
    let third = made.lands("b.txt", B, &[Lines(1, 2), New("GAMMA\n")]);
    let refused = made.on(&change, &["change", "update"]);
    let (first, then) = (refused.err.find(back.split(" --board").next().unwrap()).expect("the way back"), refused.err.find(&format!("skep change update --change {change}")).expect("a new move"));
    assert!(refused.code == 3 && first < then && refused.err.contains(&third), "{refused:?}");
    let restored = made.types(&back);
    assert!(restored.code == 0 && restored.err.contains("It is whole."), "{restored:?}");
    assert_eq!((made.as_it_is(&change), made.change_as_kept(&change).document()), (was, before.document()));

    // With `--json` one document holds all of it; and an edit closes the way back, leaves
    // the place as it stood and is in the change.
    let told = document_of(&made.on(&change, &["change", "update", "--json"]));
    let text = |member: &str| told["places"][0][member].as_array().unwrap().iter().map(|row| row["text"].as_str().unwrap()).collect::<String>();
    assert_eq!((told["outcome"].as_str(), told["ending"].as_str(), told["to"].as_str()), (Some("stopped"), Some("stopped"), Some(third.as_str())));
    assert_eq!((text("before"), text("change"), text("project")), ("five white clouds\n".to_string(), "five whiter\u{1b}[2J clouds\n".to_string(), "five WHITE clouds\n".to_string()));
    let back = told["back"].as_str().unwrap().to_string();
    let places = made.change_as_kept(&change).document().places.clone();
    let edit = made.on(&change, &["edit-text", "c.txt", "--old", "second", "--new", "2nd"]);
    assert!(edit.code == 0 && edit.err.contains("NOT whole") && edit.err.contains("the line that takes the move back is closed") && !edit.err.contains("skep restore"), "{edit:?}");
    let refused = made.types(&back);
    assert!(refused.code == 3 && refused.err.contains("was edited since") && refused.err.contains("nothing was written"), "{refused:?}");
    assert_eq!((made.change_as_kept(&change).document().places.clone(), made.reads(&change, "c.txt")), (places.clone(), "first\n2nd\nthird\n".to_string()));

    // Another file in doubt is settled by its word, and the place stays.
    let draft = made.change_as_kept(&change).document().files.last().unwrap().draft.clone();
    assert_eq!(made.types(&format!("skep edit-text {draft} --old third --new 3rd --board {} --dir {}", stand.at, s(&stand.store))).code, 0);
    let both = made.on(&change, &["change", "mend"]);
    let kept = made.types(&line(&both, "skep change mend"));
    assert!(kept.code == 0 && kept.err.contains("NOT whole") && !kept.err.contains(&format!("{change} is whole")), "{kept:?}");
    assert_eq!(made.change_as_kept(&change).document().places, places);
}

/// A change that was moved with an edit left out at the first line of a.txt and at its last:
/// with what the move answered, plainly and as a document.
pub fn with_two_places() -> (Made, String, Value) {
    let made = made();
    let change = made.change.clone();
    made.edit("a.txt", "red", "blue");
    made.edit("a.txt", "white", "whiter");
    made.edit("b.txt", "beta", "BETA");
    assert_eq!(made.here(&["export"]).code, 0);
    made.lands("a.txt", A, &[New("one RED door\n"), Lines(2, 5)]);
    made.lands("a.txt", &A.replace("red", "RED"), &[Lines(1, 4), New("five WHITE clouds\n")]);
    let run = made.here(&["change", "update"]);
    assert_eq!(run.code, 3, "{run:?}");
    assert_eq!(made.types(&line(&run, "skep restore")).code, 0);
    let told = document_of(&made.on(&change, &["change", "update", "--json"]));
    assert_eq!(told["places"].as_array().map(Vec::len), Some(2), "{told}");
    (made, run.out, told)
}

/// The places of an answer, each as it is printed, up to what became of it.
fn places_of(out: &str) -> Vec<String> {
    let all = out.split("\nall files of the change:\n").next().unwrap();
    all.split("\nplace ").skip(1).map(|place| place.split("  since the move: ").next().unwrap().to_string()).collect()
}

/// What `mended` has of each place, by the members that the move gave it.
fn as_told(mended: &Value, told: &Value) -> Vec<Value> {
    let members = told["places"][0].as_object().unwrap();
    mended["places"].as_array().unwrap().iter().map(|place| members.keys().map(|name| (name.clone(), place[name].clone())).collect::<serde_json::Map<_, _>>().into()).collect()
}

/// Each place is shown again as the move showed it, in a new session, once the older draft
/// was written over, and where the board keeps nothing of what that held. An edit is made
/// again at one of the two, and the word on the file says which it drops; the change is then
/// written out and can be handed in. One line takes the word back, and both are shown again.
#[test]
fn what_a_move_left_out_is_shown_again_and_settled_by_one_word() {
    let (made, moved, told) = with_two_places();
    let (stand, change) = (&made.stand, made.change.clone());
    let mended = |args: &[&str]| made.on(&change, &[&["change", "mend"], args].concat());
    let (position, was) = (head(stand), made.change_as_kept(&change));
    let shown = mended(&[]);
    assert_eq!((shown.code, places_of(&shown.out)), (0, places_of(&moved)), "{shown:?}");
    assert_eq!(shown.out.matches("since the move: nothing was edited here").count(), 2, "{shown:?}");
    let document = document_of(&mended(&["--json"]));
    assert_eq!((json!(as_told(&document, &told)), &document["change_side"], &document["outcome"]), (told["places"].clone(), &told["change_side"], &json!("left_out")), "{document}");
    let here = made.here(&["change", "mend"]);
    assert!(here.err.contains(&format!("It still shows the change over the older state {}, with each edit that was left out", told["from"].as_str().unwrap())) && here.err.contains("brings it to the newer one, once the change is whole"), "{here:?}");
    assert_eq!(head(stand), position);

    // The older draft is written over.
    let older = told["places"][0]["older_draft"].as_str().unwrap().to_string();
    stand.asked(|board, token| {
        let count: u64 = asked(board, Some(token), &frames::doc_metadata(&[&older]))["docs"][0]["own_count"].as_str().unwrap().parse().unwrap();
        asked(board, Some(token), &frames::edit(&older, &[frames::minted(1, count, "gone")], board.health().unwrap().log_position(), None))
    });
    assert_eq!(places_of(&mended(&[]).out), places_of(&moved));
    let floor = head(stand);
    stand.under(move |line, body| {
        let is_older = || serde_json::from_slice::<Value>(body).is_ok_and(|asked| asked["at"].as_u64().is_some_and(|at| at < floor));
        if line.starts_with("POST /op-at ") && is_older() { Passing::Answered(410, format!(r#"{{"error":"history_reclaimed","floor":{floor}}}"#)) } else { Passing::On }
    });
    let (document, plain) = (document_of(&mended(&["--json"])), mended(&[]));
    stand.under(|_, _| Passing::On);
    let mut without = told["places"].clone();
    for place in without.as_array_mut().unwrap() {
        place["change"].as_array_mut().unwrap().iter_mut().for_each(|row| row["number"] = Value::Null);
    }
    assert_eq!(json!(as_told(&document, &told)), without);
    assert!(plain.out.contains("    +      \tone blue door\n") && plain.out.contains("they have no number here") && plain.err.contains("The move cannot be taken back"), "{plain:?}");

    // One is made again.
    assert_eq!(made.edit_of(&change, "a.txt", "one RED door", "one BLUE door").code, 0);
    let shown = mended(&[]);
    assert!(shown.out.contains("since the move: edited here. The file has here now, in the change:\n          1\tone BLUE door\n") && shown.out.matches("nothing was edited here").count() == 1 && shown.err.contains("nothing was edited at 1 of them, so that line DROPS") && !shown.err.contains("the file has the project's lines"), "{shown:?}");
    let keep = line(&shown, "skep change mend --change");
    assert!(keep.contains(" --keep a.txt --as-of "), "{keep}");
    let before = made.change_as_kept(&change);
    let kept = made.types(&keep);
    assert!(kept.code == 0 && kept.out.starts_with(&format!("kept a.txt in the change {change}, at position ")) && kept.out.contains("At 1 of these 2 the file was NOT edited since, so what was left out there is DROPPED."), "{kept:?}");
    let (first, second) = kept.out.split_once("\nplace 2 of 2: a.txt, from line 5 on\n").expect("both are named");
    assert!(first.contains("place 1 of 2: a.txt, from line 1 on\n  edited here since the move") && first.contains("one BLUE door") && !first.contains("  DROPPED"), "{first}");
    assert!(second.starts_with("  DROPPED: the file was not edited here since the move") && second.contains("five whiter clouds") && second.contains("five WHITE clouds"), "{second}");
    assert!(kept.err.contains(&format!("The change {change} is whole.")) && made.change_as_kept(&change).document().places.is_empty(), "{kept:?}");
    assert_eq!(made.here(&["export"]).code, 0);
    let now = "one BLUE door\ntwo grey walls\nthree green trees\nfour black cats\nfive WHITE clouds\n";
    assert_eq!((fs::read_to_string(made.folder.join("a.txt")).unwrap().as_str(), made.on(&change, &["seal", "-m", "x", "--dry-run"]).code), (now, 0));

    // The word is taken back, as it is printed.
    let back = made.types(&line(&kept, "skep restore"));
    assert_eq!((back.code, made.change_as_kept(&change).document()), (0, before.document()), "{back:?}");
    assert_eq!(made.change_as_kept(&change).document().places, was.document().places);
    let shown = mended(&[]);
    assert!(shown.out.contains("place 1 of 2") && shown.out.contains("place 2 of 2") && shown.out.contains("one BLUE door"), "{shown:?}");
    let told = document_of(&made.types(&format!("{} --json", line(&shown, "skep change mend --change"))));
    assert_eq!((&told["outcome"], &told["dropped"], &told["whole"], &told["places"][0]["since"], &told["places"][1]["is_dropped"]), (&json!("kept"), &json!(1), &json!(true), &json!("edited"), &json!(true)), "{told}");
}

/// Of two files each is settled by its own word, given by the file's document too, and the
/// other's place stays named. A place where the project only took lines out is told so. A
/// change that was handed in names its page as before, and is handed in again.
#[test]
fn each_file_that_a_move_left_something_out_of_is_settled_by_itself() {
    let made = made();
    let change = made.change.clone();
    made.edit("a.txt", "white", "whiter");
    made.edit("c.txt", "second", "2nd");
    let digest = |says: &str| document_of(&made.on(&change, &["seal", "-m", says, "--dry-run", "--json"]))["digest"].as_str().expect("a digest").to_string();
    assert_eq!(made.on(&change, &["seal", "-m", "First.", &format!("--yes={}", digest("First."))]).code, 0);
    let edition = made.change_as_kept(&change).document().edition.clone();
    made.lands("a.txt", A, &[Lines(1, 4)]);
    made.lands("c.txt", "first\nsecond\nthird\n", &[Lines(1, 1), New("SECOND\n"), Lines(3, 3)]);
    assert_eq!(made.update(&change).code, 3);
    let shown = document_of(&made.on(&change, &["change", "mend", "--json"]));
    let to_settle = shown["places_to_settle"].as_array().unwrap();
    assert_eq!((&to_settle[0]["path"], &to_settle[1]["path"], &shown["places"][0]["now"], &shown["places"][0]["since"]), (&json!("a.txt"), &json!("c.txt"), &json!([]), &json!("not_edited")), "{shown}");
    let document = to_settle[0]["document"].as_str().unwrap();
    let kept = made.types(&to_settle[0]["keep"].as_str().unwrap().replace("--keep a.txt", &format!("--keep {document}")));
    assert!(kept.code == 0 && kept.out.contains("The file was NOT edited at that place since, so what was left out there is DROPPED.") && kept.out.contains("nothing: the lines around stand side by side") && !kept.out.contains("c.txt"), "{kept:?}");
    assert!(kept.err.contains("edits were left out of it at 1 place, in c.txt (1 place)") && !kept.err.contains(&format!("{change} is whole")), "{kept:?}");
    let now = made.change_as_kept(&change);
    assert_eq!((now.document().places.len(), &now.document().edition), (1, &edition));
    assert_eq!(made.on(&change, &["seal", "-m", "x", "--dry-run"]).code, 3);
    assert_eq!(made.edit_of(&change, "c.txt", "SECOND", "2ND").code, 0);
    let kept = made.types(&line(&made.on(&change, &["change", "mend"]), "skep change mend --change"));
    assert!(kept.code == 0 && kept.err.contains(&format!("The change {change} is whole.")) && !kept.out.contains("DROPPED"), "{kept:?}");
    let now = made.change_as_kept(&change);
    assert!(now.document().edition == edition && now.document().values()[0].contains(r#""schema":2"#), "{:?}", now.document().values());
    assert_eq!(made.on(&change, &["seal", "-m", "Second.", &format!("--yes={}", digest("Second."))]).code, 0);
    let now = (A.replace("five white clouds\n", ""), "first\n2ND\nthird\n".to_string());
    assert_eq!((made.reads(&change, "a.txt"), made.reads(&change, "c.txt")), now);
    // Whoever judges it gets the file as it was settled, and nothing of what was dropped.
    let (folder, sealed) = (made.stand.dir.path().join("to-judge"), as_a_guest(&made.stand, &made.project).0.version);
    let run = made.stand.export(&["--seal", &sealed, s(&folder)]);
    assert_eq!((run.code, fs::read_to_string(folder.join("a.txt")).unwrap(), fs::read_to_string(folder.join("c.txt")).unwrap()), (0, now.0, now.1), "{run:?}");
}

/// Where the project has moved once more and nothing was edited since the move, the line that
/// takes the move back stands ahead of the places, also after a word that was taken back;
/// and typed, it leads on to the newest state. After an edit it is given no more.
#[test]
fn where_the_project_has_moved_again_the_way_back_comes_first() {
    let (made, _, told) = with_two_places();
    let change = made.change.clone();
    let third = made.lands("b.txt", B, &[Lines(1, 2), New("GAMMA\n")]);
    let mended = || made.on(&change, &["change", "mend"]);
    for again in [false, true] {
        let shown = mended();
        let (first, place) = (shown.out.find("\nfirst: The project has come to another state once more").expect("it stands first"), shown.out.find("\nplace 1 of 2").expect("the places"));
        let (back, moves) = (shown.out.find("skep restore").unwrap(), shown.out.find("skep change update").unwrap());
        assert!(first < back && back < moves && moves < place && shown.out.contains(&third) && !shown.err.contains(&format!("skep restore {change} ")), "{again}: {shown:?}");
        if !again {
            let kept = made.types(&line(&shown, "skep change mend --change"));
            assert!(kept.out.contains("The file was NOT edited at any of them since, so what was left out there is DROPPED."), "{kept:?}");
            assert!(kept.err.contains(&format!("The project has another state by now, {third}. `skep change update --change {change}")), "{kept:?}");
            assert_eq!(made.types(&line(&kept, "skep restore")).code, 0);
        } else {
            assert_eq!(made.edit_of(&change, "b.txt", "alpha", "ALPHA").code, 0);
            let edited = mended();
            assert!(!edited.out.contains("first: ") && !edited.err.contains("skep restore") && edited.err.contains("moves the change there once it is whole"), "{edited:?}");
        }
    }
    let (made, ..) = with_two_places();
    let change = made.change.clone();
    let third = made.lands("b.txt", B, &[Lines(1, 2), New("GAMMA\n")]);
    let shown = made.on(&change, &["change", "mend"]);
    let restored = made.types(&line(&shown, "skep restore"));
    assert!(restored.code == 0 && made.change_as_kept(&change).document().state != told["to"], "{restored:?}");
    assert_eq!((made.update(&change).code, made.change_as_kept(&change).document().state.as_str()), (3, third.as_str()));
}

/// The word holds for what its giver saw: where the file was written in since, counted by
/// the change or not, nothing is settled and the places are shown again. And a word whose
/// write is lost, or whose answer is, says no more than is known.
#[test]
fn a_word_on_a_place_holds_for_what_its_giver_saw() {
    let (made, _, _) = with_two_places();
    let (stand, change) = (&made.stand, made.change.clone());
    let places = || made.change_as_kept(&change).document().places.len();
    let shown = || made.on(&change, &["change", "mend"]);
    let draft = made.as_it_is(&change)[0].1.clone();
    for is_counted in [true, false] {
        let keep = line(&shown(), "skep change mend --change");
        let edited = if is_counted { made.edit_of(&change, "a.txt", "grey", "gray") } else { made.types(&format!("skep edit-text {draft} --old gray --new grey --board {} --dir {}", stand.at, s(&stand.store))) };
        assert_eq!(edited.code, 0, "{edited:?}");
        let position = head(stand);
        let refused = made.types(&keep);
        assert!(refused.code == 3 && refused.err.contains("so `--keep` settles nothing") && refused.out.contains("place 2 of 2"), "{is_counted}: {refused:?}");
        assert_eq!((head(stand), places()), (position, 2));
    }
    // The file is in doubt now, and one word settles both.
    let both = shown();
    assert!(both.out.contains("1 of the 2 files that it edits is in doubt, and a move left edits out of it at 2 places in 1 file"), "{both:?}");
    let keep = line(&both, "skep change mend --change");
    for (met, code, left) in [(Met::Lost, 3, 2), (Met::Halted, 3, 2), (Met::AnswerLost, 0, 0)] {
        meets(&made, 0, met);
        let run = made.types(&keep);
        stand.under(|_, _| Passing::On);
        assert_eq!((run.code, places()), (code, left), "{met:?}: {run:?}");
        assert!(!run.err.contains("the board refused") && (code == 0 || run.err.contains("whether a.txt is settled is not known")), "{met:?}: {run:?}");
    }
    assert!(shown().out.contains(" whole: the change counts all"), "{:?}", shown());
    let again = made.types(&keep);
    assert!(again.code == 0 && again.out.contains("nothing to settle"), "{again:?}");
}

/// A change that was handed in, and then moved with something left out: whoever is shown the
/// seal is told by what its maker moves it, and that says nothing of the move, which is
/// private, and gets the same files, those that were handed in; its maker is told what is
/// missing, by its address and by the yes typed again, and gets no line for a further seal.
#[test]
fn a_seal_that_a_move_left_behind_is_shown_and_its_maker_told_what_is_missing() {
    let made = made();
    let (stand, change) = (&made.stand, made.change.clone());
    made.edit("a.txt", "white", "whiter");
    let digest = document_of(&made.on(&change, &["seal", "-m", "First.", "--dry-run", "--json"]))["digest"].as_str().expect("a digest").to_string();
    let hands_in = || made.on(&change, &["seal", "-m", "First.", &format!("--yes={digest}")]);
    let seal = hands_in().out.trim().strip_prefix("sealed ").expect("a seal").to_string();
    made.lands("a.txt", A, &[Lines(1, 4), New("five WHITE clouds\n")]);
    let nobody = stand.dir.path().join("nobody");
    let by = |store: &std::path::Path, address: &str| crate::common::skep(&["change", "show", address, "--board", &stand.at, "--dir", s(store)], &[], None);
    let before = by(&nobody, &seal);
    assert!(before.code == 0 && before.out.contains("so its maker has to move it to the newer one, by `skep change update`, and hand it in again.") && !before.out.contains(&change), "{before:?}");
    let written_out = |store: &std::path::Path, name: &str| {
        let folder = stand.dir.path().join(name);
        let run = crate::common::skep(&["export", "--seal", &seal, s(&folder), "--board", &stand.at, "--dir", s(store)], &[], None);
        assert_eq!((run.code, fs::read_to_string(folder.join("a.txt")).unwrap(), fs::read_to_string(folder.join("b.txt")).unwrap()), (0, A.replace("white", "whiter"), B.to_string()), "{run:?}");
        assert!(run.err.contains("and nothing of that one is in this folder.") && !run.err.contains("NOT whole"), "{run:?}");
        (run.out.replace(name, "folder"), run.err.replace(name, "folder"))
    };
    let judged = written_out(&nobody, "look-1");
    assert_eq!(made.update(&change).code, 3);
    assert_eq!(written_out(&nobody, "look-2"), judged);
    written_out(&stand.store, "look-3");
    let after = by(&nobody, &seal);
    let ahead = |run: &Run| run.out.split_once('\n').unwrap().1.to_string();
    assert_eq!((after.code, ahead(&after)), (0, ahead(&before)));

    let own = by(&stand.store, &change);
    assert!(own.code == 3 && own.err.contains(&format!("Its newest is {seal}: `skep change show {seal} ")) && own.err.contains(&format!("The change {change} is NOT whole: ")) && own.err.contains("skep restore"), "{own:?}");
    let stands = hands_in();
    assert!(stands.code == 0 && stands.out == format!("stands {seal}\n") && stands.err.contains(&format!("`skep change show {seal} ")) && stands.err.contains("NOT whole") && !stands.err.contains("To hand in what is edited later"), "{stands:?}");
}

/// The way back writes nothing where the change was edited since: by an edit that it
/// counts, by one that was stopped ahead of its last write, and by one in the new draft's
/// own address. And an edit in the draft that is no part of the change says so.
#[test]
fn the_way_back_takes_no_edit_with_it() {
    let made = made();
    let stand = &made.stand;
    let flags = ["--board", &stand.at, "--dir", s(&stand.store)];
    let state = made.lands("c.txt", "first\nsecond\nthird\n", &[Lines(1, 2), New("THIRD\n")]);
    for how in ["counted", "stopped", "by its address"] {
        let change = begun(&new(stand, &["--hidden", "-m", how, "--tree", &made.project]));
        assert_eq!(made.on(&change, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]).code, 0);
        let old = made.as_it_is(&change)[0].1.clone();
        let version = made.current("a.txt").version.unwrap();
        let text = made.stand.asked(|board, token| Reader::new(board, Some(token)).text_at(&version, 9999).unwrap());
        let skep_client::tree::read::FileRead::Whole(text) = text.came.read else { panic!("{version}") };
        let text = String::from_utf8(text).unwrap();
        let later = made.lands("a.txt", &text, &[Lines(1, 4), New(&format!("five {how} clouds\n"))]);
        assert_ne!(later, state);
        let run = made.update(&change);
        assert_eq!(run.code, 0, "{run:?}");
        let (back, draft) = (line(&run, "skep restore"), made.as_it_is(&change)[0].1.clone());
        assert_ne!(draft, old);
        let by_address = |draft: &str| crate::common::skep(&[&["edit-text", draft, "--old", "cats", "--new", "dogs"][..], &flags].concat(), &[], None);
        match how {
            "counted" => assert_eq!(made.on(&change, &["edit-text", "a.txt", "--old", "cats", "--new", "dogs"]).code, 0),
            "stopped" => {
                crate::changing::cut(stand, 3, false);
                assert_ne!(made.on(&change, &["edit-text", "a.txt", "--old", "cats", "--new", "dogs"]).code, 0);
                stand.under(|_, _| Passing::On);
            }
            _ => assert_eq!(by_address(&draft).code, 0),
        }
        let (position, was) = (head(stand), made.as_it_is(&change));
        let refused = made.types(&back);
        assert!(refused.code == 3 && refused.err.contains("was edited since it was put over the state") && refused.err.contains("nothing was written, and the change stands as it is"), "{how}: {refused:?}");
        assert_eq!((head(stand), made.as_it_is(&change)), (position, was), "{how}");
        for line in lines_of(&refused.err) {
            assert_eq!(made.types(&line).code, 0, "{how}: {line}");
        }
        // The draft that the move replaced.
        let told = by_address(&old);
        assert!(told.code == 0 && told.err.contains("It is NO part of the change now") && told.err.contains(&format!("in {draft}")), "{told:?}");
    }
}

const WRITES: [&str; 4] = ["stage", "edit", "insert", "set_arrangement"];

/// What the door does with the write that a move is stopped at, and with each behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Met {
    Lost,
    AnswerLost,
    Halted,
    HaltedAfter,
}

pub fn meets(made: &Made, n: usize, met: Met) {
    let count = AtomicUsize::new(0);
    made.stand.under(move |_, body| {
        let op = op_of(body);
        if !WRITES.contains(&op.as_str()) || count.fetch_add(1, Ordering::SeqCst) < n {
            return Passing::On;
        }
        let poisoned = json!({"resp": "rejected", "op": op, "code": "poisoned", "disposition": "halt"}).to_string();
        match met {
            Met::Lost => Passing::Lost,
            Met::AnswerLost => Passing::AnswerLost,
            Met::Halted => Passing::Answered(200, poisoned),
            Met::HaltedAfter => Passing::AnsweredAfter(200, poisoned),
        }
    });
}

/// A change with an edit in each of two files that the project has altered, one of which
/// meets it where `meeting`, and one in a file that it has not: with its newest state.
fn behind(meeting: bool) -> (Made, String) {
    let made = made();
    made.edit("a.txt", "red", "blue");
    made.edit("b.txt", "alpha", "ALPHA");
    made.edit("c.txt", "second", "2nd");
    made.lands("a.txt", A, &[Lines(1, 4), New("five WHITE clouds\n")]);
    let state = if meeting { made.lands("b.txt", B, &[New("aleph\n"), Lines(2, 3)]) } else { made.lands("b.txt", B, &[Lines(1, 2), New("GAMMA\n")]) };
    (made, state)
}

/// A move that is stopped at any of its writes leaves the change as it was or moved whole,
/// and says no more than is known; the same line ends with one move.
fn stopped_at(met: Met, meeting: bool) {
    // Two drafts made and filled, and the document.
    side_by_side((0..5).collect(), |n| {
        let what = format!("{met:?}, write {n}, meeting {meeting}");
        let (made, state) = behind(meeting);
        let change = made.change.clone();
        let (was, before) = (made.as_it_is(&change), made.change_as_kept(&change));
        meets(&made, n, met);
        let run = made.update(&change);
        made.stand.under(|_, _| Passing::On);
        let now = made.change_as_kept(&change);
        let is_moved = now.document().state == state;
        if !is_moved {
            assert_eq!((now.document(), made.as_it_is(&change)), (before.document(), was.clone()), "{what}");
        }
        assert!(!run.err.contains("the board refused"), "{what}: {run:?}");
        assert_eq!(is_moved, n == 4 && matches!(met, Met::AnswerLost | Met::HaltedAfter), "{what}");
        assert_eq!((run.out.is_empty(), run.code), (!is_moved, if !is_moved || meeting { 3 } else { 0 }), "{what}: {run:?}");
        if is_moved {
            // The change itself was read, and says it.
            assert!(run.out.contains(&format!("to {state}")), "{what}: {run:?}");
        } else if n == 4 {
            assert!(run.err.contains(&format!("whether the change {change} is moved to the state {state} is not known")) && !run.err.contains("othing was written"), "{what}: {}", run.err);
        } else {
            assert!(run.err.contains(&format!("The change {change} stands where it was, over the state {}", before.document().state)), "{what}: {}", run.err);
        }
        // The same line, where the last one has not said all; else the way back of that.
        let again = if is_moved && meeting { run } else { made.update(&change) };
        assert_eq!(again.code, if meeting { 3 } else { 0 }, "{what}: {again:?}");
        let now = made.change_as_kept(&change);
        assert_eq!((now.document().state.as_str(), now.document().places.len()), (state.as_str(), usize::from(meeting)), "{what}");
        assert_eq!((made.reads(&change, "a.txt"), made.reads(&change, "b.txt"), made.reads(&change, "c.txt")), (NEXT_A.replace("red", "blue"), if meeting { "aleph\nbeta\ngamma\n" } else { "ALPHA\nbeta\nGAMMA\n" }.to_string(), "first\n2nd\nthird\n".to_string()), "{what}");
        // Whatever was told, the line that takes all of it back is given now.
        let restored = made.types(&line(&again, "skep restore"));
        assert_eq!((restored.code, made.as_it_is(&change)), (0, was), "{what}: {restored:?}");
    });
}

/// A move makes its new drafts ahead of the write that moves the change. At each ending
/// that leaves the change where it was, or that does not know, each draft that stands is
/// named by its address, once, and nowhere is it said that nothing was written; and where
/// nothing was, that is said.
#[test]
fn the_drafts_of_a_move_that_was_not_made_are_named() {
    let all = [
        ("refused at once", 1, 0, "the board refused a write (not_owner"),
        ("refused", 3, 1, "the board refused a write (not_owner"),
        ("not filled", 3, 1, "no answer came to a write ahead of the one that moves the change"),
        ("moving", 3, 2, "as often as it was tried"),
        ("closed", 3, 2, "the board ended the session meanwhile"),
        ("lost", 3, 2, "is not known: no answer says it"),
        ("busy", 3, 2, "the change was not moved: the board is busy"),
        ("not whole", 3, 2, "a change is moved only while it is whole"),
        ("stopped by", 3, 2, "since this build cannot move all of it"),
    ];
    side_by_side(all.into_iter().flat_map(|one| [(one, false), (one, true)]).collect(), |((what, code, drafts, words), as_json)| {
        let (made, state) = behind(false);
        let (change, file) = (made.change.clone(), made.current("a.txt").document);
        let (was, (board, token)) = (made.as_it_is(&change), made.stand.past_the_door());
        let (theirs, older) = (change.clone(), was.iter().find(|one| one.0 == file).expect("a.txt").1.clone());
        let (mut filled, mut entered) = (0, 0);
        made.stand.under(move |line, body| {
            let op = op_of(body);
            let rejected = |code: &str| Passing::Answered(200, json!({"resp": "rejected", "op": op, "code": code, "disposition": "permanent"}).to_string());
            filled += usize::from(op == "set_arrangement");
            entered += usize::from(op == "edit");
            match (what, op.as_str()) {
                ("refused at once", "stage") | ("refused", "set_arrangement") => rejected("not_owner"),
                ("not filled", "set_arrangement") => Passing::Lost,
                ("closed", "edit") => Passing::SessionEnded,
                ("lost", "edit") => Passing::Lost,
                // The look at the older drafts behind the last of the new ones.
                ("busy", op) if filled == 2 && op != "set_arrangement" && line.starts_with("POST /op ") => Passing::Answered(503, r#"{"error":"busy"}"#.to_string()),
                ("moving", "edit") => rejected("arrangement_moved"),
                ("not whole" | "stopped by", "edit") => {
                    if entered == 1 {
                        let at = inserted(&board, &token, &older, if what == "not whole" { "nought\n" } else { "\0\n" });
                        if what == "stopped by" {
                            settle(&board, &token, &Reader::new(&board, Some(&token)), &theirs, &file, at, How::Keep).expect("kept");
                        }
                    }
                    rejected("arrangement_moved")
                }
                _ => Passing::On,
            }
        });
        let run = made.on(&change, &["change", "update", "--json"][..if as_json { 3 } else { 2 }]);
        made.stand.under(|_, _| Passing::On);
        let what = format!("{what}, {as_json}: {run:?}");
        assert!(run.code == code && run.err.contains(words), "{what}");
        assert_ne!(made.change_as_kept(&change).document().state, state, "{what}");
        let told = if as_json { document_of(&run)["said"].as_array().expect("said").iter().map(|line| format!("{}\n", line.as_str().unwrap())).collect() } else { run.err.clone() };
        for said in [&run.err, &told] {
            let named: Vec<&str> = said.split("standing: a private draft, ").skip(1).map(|rest| rest.split(',').next().unwrap()).collect();
            assert_eq!((named.len(), named.iter().collect::<BTreeSet<_>>().len()), (drafts, drafts), "{what}");
            assert_eq!(said.contains("othing was written"), drafts == 0, "{what}");
            for draft in named {
                assert!(was.iter().all(|one| one.1 != draft), "{what}: {draft} is the change's own");
                let flags = ["--board", &made.stand.at, "--dir", s(&made.stand.store)];
                assert_eq!(crate::common::skep(&[&["read-lines", draft][..], &flags].concat(), &[], None).code, 0, "{what}: {draft}");
            }
        }
    });
}

/// A run names as many of its writes as [`Sent::lines`](skep_client::sent::Sent::lines) has
/// room for, and a move makes two for each file. Of a change of more files each new draft
/// is named all the same.
#[test]
fn each_draft_of_a_large_move_that_was_not_made_is_named() {
    let text = |n: usize| format!("one {n}\ntwo red\nthree\nfour\nfive\n");
    let (stand, paths) = (Stand::new(), (0..14).map(|n| format!("f{n:02}.txt")).collect::<Vec<_>>());
    let texts: Vec<String> = (0..14).map(text).collect();
    let files: Vec<(&str, &[u8])> = paths.iter().zip(&texts).map(|(path, text)| (path.as_str(), text.as_bytes())).collect();
    let folder = stand.folder("project", &files);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let change = begun(&new(&stand, &["--hidden", "-m", "x", "--tree", &project]));
    let made = Made { stand, folder, project, change };
    for (path, text) in paths.iter().zip(&texts) {
        made.edit(path, "red", "blue");
        made.lands(path, text, &[Lines(1, 4), New("FIVE\n")]);
    }
    let staged = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&staged);
    made.stand.under(move |_, body| match op_of(body).as_str() {
        "edit" => Passing::Answered(200, json!({"resp": "rejected", "op": "edit", "code": "arrangement_moved", "disposition": "permanent"}).to_string()),
        op => {
            count.fetch_add(usize::from(op == "stage"), Ordering::SeqCst);
            Passing::On
        }
    });
    let run = made.update(&made.change);
    made.stand.under(|_, _| Passing::On);
    let singly = run.err.split("standing: a private draft, ").skip(1).map(|rest| rest.split(',').next().unwrap());
    let rest = run.err.lines().find_map(|line| line.trim().strip_prefix("private drafts among those that are counted: ")).unwrap_or_else(|| panic!("{run:?}"));
    let named: Vec<&str> = singly.chain(rest.split(", ")).collect();
    assert_eq!((run.code, named.len(), named.iter().collect::<BTreeSet<_>>().len()), (3, staged.load(Ordering::SeqCst), 14), "{run:?}");
}

/// Runs `one` for each of `all`, a few at one time.
pub fn side_by_side<T: Send>(all: Vec<T>, one: impl Fn(T) + Sync) {
    let all = Mutex::new(all.into_iter());
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| loop {
                let Some(next) = all.lock().unwrap().next() else { break };
                one(next);
            });
        }
    });
}

#[test]
fn a_move_that_is_cut_off_at_any_write_is_made_or_not_there() {
    stopped_at(Met::Lost, false);
}

#[test]
fn a_move_whose_answers_are_lost_is_found_by_the_same_line() {
    stopped_at(Met::AnswerLost, false);
}

#[test]
fn a_move_that_left_something_out_and_was_cut_off_names_the_place_once() {
    stopped_at(Met::AnswerLost, true);
}

#[test]
fn a_board_that_halts_under_a_move_has_refused_nothing() {
    stopped_at(Met::Halted, false);
}

#[test]
fn a_board_that_halts_behind_a_move_leaves_it_known_to_the_next_line() {
    stopped_at(Met::HaltedAfter, true);
}

/// Runs `theirs` by a second program at the write number `n` of what goes through the door,
/// ahead of it, or behind it and ahead of the request that follows: what came of it.
pub fn meanwhile(made: &Made, n: usize, ahead: bool, theirs: Vec<String>) -> Arc<Mutex<Option<Run>>> {
    let second = second_program(&made.stand);
    let (count, came): (_, Arc<Mutex<Option<Run>>>) = (AtomicUsize::new(0), Arc::default());
    let kept = Arc::clone(&came);
    made.stand.under(move |_, body| {
        let is_write = WRITES.contains(&op_of(body).as_str());
        let met = count.fetch_add(usize::from(is_write), Ordering::SeqCst);
        let mut run = kept.lock().unwrap();
        if run.is_none() && if ahead { is_write && met == n } else { met == n + 1 } {
            *run = Some(second(&theirs.iter().map(String::as_str).collect::<Vec<_>>()));
        }
        Passing::On
    });
    came
}

/// At each write of a move a second program edits a file that is being moved, one that
/// stays, or moves the change itself. All of an edit is in the change over the newer state,
/// and both programs say so; and of two moves one is made.
fn beside(what_it_does: &'static str) {
    side_by_side((0..5).flat_map(|n| [(n, true), (n, false)]).collect(), |(n, ahead)| {
        let what = format!("{what_it_does}, write {n}, ahead {ahead}");
        let (made, state) = behind(false);
        let change = made.change.clone();
        let (line, path, word) = match what_it_does {
            "the same file" => (&["edit-text", "a.txt", "--old", "grey", "--new", "gray"][..], "a.txt", "gray"),
            "a file that stays" => (&["edit-text", "c.txt", "--old", "first", "--new", "1st"][..], "c.txt", "1st"),
            _ => (&["change", "update"][..], "a.txt", "blue"),
        };
        let theirs = meanwhile(&made, n, ahead, line.iter().chain(&["--change", &change]).map(ToString::to_string).collect());
        let own = made.update(&change);
        made.stand.under(|_, _| Passing::On);
        let theirs = theirs.lock().unwrap().take().unwrap_or_else(|| panic!("{what}: it never came to that"));
        assert_eq!((own.code, theirs.code, made.change_as_kept(&change).document().state.as_str()), (0, 0, state.as_str()), "{what}: {own:?} {theirs:?}");
        assert!(made.reads(&change, path).contains(word), "{what}");
        if what_it_does == "the change itself" {
            let there = [&own, &theirs].iter().filter(|run| run.out.contains("nothing to move")).count();
            assert_eq!(there, 1, "{what}: of two moves one is made");
        }
        // Nothing of the maker's earlier edits is gone, nor of the project's.
        let now = ["a.txt", "b.txt", "c.txt"].map(|path| made.reads(&change, path));
        assert!(now[0].contains("blue") && now[0].contains("WHITE") && now[1] == "ALPHA\nbeta\nGAMMA\n" && now[2].contains("2nd"), "{what}: {now:?}");
    });
}

/// An edit by the older draft's own address, which the change does not count: ahead of the
/// last look it keeps the change from being moved, and behind that the move names it.
#[test]
fn an_edit_in_an_older_draft_while_it_is_replaced_is_named() {
    side_by_side((0..5).collect(), |n| {
        let (made, state) = behind(false);
        let change = made.change.clone();
        let older = made.as_it_is(&change)[0].1.clone();
        let theirs = meanwhile(&made, n, true, ["edit-text", &older, "--old", "grey", "--new", "gray"].map(str::to_string).to_vec());
        let own = made.update(&change);
        made.stand.under(|_, _| Passing::On);
        let theirs = theirs.lock().unwrap().take().expect("it ran");
        assert_eq!((own.code, theirs.code), (3, 0), "{n}: {own:?} {theirs:?}");
        let is_moved = made.change_as_kept(&change).document().state == state;
        assert_eq!(is_moved, n == 4, "{n}");
        if is_moved {
            assert!(own.err.contains(&format!("what it put there is in {older} and NOT in the change")) && !made.reads(&change, "a.txt").contains("gray"), "{n}: {own:?}");
        } else {
            assert!(own.err.contains("a change is moved only while it is whole") && made.reads(&change, "a.txt").contains("gray"), "{n}: {own:?}");
        }
    });
}

/// The change is moved by a second program at each write of an edit: the edit is in the
/// change over the newer state, or its own answer says that it is not and which draft holds
/// it. The same line then puts it in.
#[test]
fn an_edit_that_the_change_is_moved_away_from_says_so() {
    for (path, old, new, writes) in [("a.txt", "grey", "gray", 3), ("a.txt", "two grey walls\n", "", 2)] {
        side_by_side((0..writes).flat_map(|n| [(n, true), (n, false)]).collect(), |(n, ahead)| {
            let what = format!("{path}, write {n}, ahead {ahead}");
            let (made, state) = behind(false);
            let change = made.change.clone();
            let theirs = meanwhile(&made, n, ahead, ["change", "update", "--change", &change].map(str::to_string).to_vec());
            let own = made.edit_of(&change, path, old, new);
            made.stand.under(|_, _| Passing::On);
            let Some(theirs) = theirs.lock().unwrap().take() else { return assert!(!ahead && n + 1 == writes, "{what}") };
            let is_in = || !made.reads(&change, path).contains(old.trim_end());
            let is_moved = made.change_as_kept(&change).document().state == state;
            assert_eq!(theirs.code == 0, is_moved, "{what}: {theirs:?}");
            if own.code != 0 {
                assert!(own.code == 3 && is_moved && !is_in() && own.err.contains("which is no part of the change"), "{what}: {own:?} {theirs:?}");
                assert_eq!(made.edit_of(&change, path, old, new).code, 0, "{what}");
            }
            assert!(is_in(), "{what}: lost, and nobody says so: {own:?} {theirs:?}");
        });
    }
}

#[test]
fn an_edit_of_a_file_that_is_being_moved_is_never_lost_unsaid() {
    beside("the same file");
}

#[test]
fn an_edit_of_a_file_that_stays_where_it_is_goes_along() {
    beside("a file that stays");
}

#[test]
fn of_two_moves_at_one_moment_one_is_made() {
    beside("the change itself");
}

/// What is asked of a change by a word that is no act is told all that can be done with one;
/// a flag of another act is refused at this one, and a word that an act does not take at
/// each, before a board is asked.
#[test]
fn what_can_be_done_with_a_change_is_named() {
    for (args, code) in [(&["change", "list"][..], 3), (&["change", "rebase"], 2), (&["change"], 2)] {
        let run = crate::common::skep(args, &[], None);
        assert_eq!(run.code, code, "{run:?}");
        for act in ["skep edit-text <path>", "skep diff", "skep read-lines <path>", "skep export", "skep change mend", "skep change update", "skep seal -m <summary>", "skep change show <seal>", "can be left out in a folder of the change"] {
            assert!(run.err.contains(act), "`{act}`: {}", run.err);
        }
    }
    for act in ["new", "mend", "update"] {
        let run = crate::common::skep(&["change", act, "1.0.1.0.64"], &[], None);
        assert!(run.code == 2 && run.err.contains(&format!("`skep change {act}` takes nothing behind it but its flags: `1.0.1.0.64` is one too many")), "{run:?}");
    }
    // Each is refused as the line is read, over the opening of its own verb's help alone,
    // and no board is asked; and so where options stand between the two words.
    for (line, whose, opens) in [
        (&["change", "new", "--keep", "a"][..], "`skep change mend`", "Begin a change of a project"),
        (&["change", "show", "1.0.1.0.70.1", "--hidden"], "`skep change new`", "Show a change that was handed in"),
        (&["change", "mend", "--for", "1.0.1.0.9"], "`skep change new`", "Show what keeps a change from being whole"),
        (&["change", "--board", "http://127.0.0.1:1", "update", "--message=x"], "`skep change new`", "Move a change to its project's newest state"),
    ] {
        let run = crate::common::skep(line, &[], None);
        assert!(run.code == 2 && run.out.is_empty() && run.err.contains(&format!("belongs to {whose}")) && run.err.contains(opens), "{run:?}");
        assert_eq!(run.err.matches("gives its options and all else").count(), 1, "{run:?}");
    }
    for flag in ["--hidden", "-m=x", "--keep=a", "--as-of=3"] {
        let flag: Vec<&str> = flag.split('=').collect();
        let run = crate::common::skep(&[&["change", "update"], &flag[..]].concat(), &[], None);
        assert!(run.code == 2 && run.err.contains(flag[0]), "{run:?}");
    }
}
