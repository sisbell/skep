//! A CHANGE MOVED PAST FILES THAT OTHERS BROUGHT IN AND TOOK OUT, and past the landing of its
//! own seal, through the binary (`skep change update`, `skep change mend`;
//! CODE-ORGANIZATION-1139, CODE-ORGANIZATION-1397, CHANGE-SETS-1057, CHANGE-SETS-1062,
//! CHANGE-SETS-1427, CHANGE-SETS-1430): WHAT STOPS NOTHING is counted; EACH FILE THAT WAS
//! LEFT OUT WHOLE is named with both sides and its lines, shown again in a later session, and
//! holds the change up until its maker's word; EACH PRINTED LINE does what the answer says of
//! it, the way back after every move among them; and WHAT HAS LANDED is no more the change's.

use std::fs;

use serde_json::{json, Value};
use skep_client::change::document::Document;
use skep_client::meta;
use skep_client::publication::StoredIspan;
use skep_client::tree::names::Entry;
use skep_client::tree::read::Reader;

use crate::change::{head, later_state_of, lines_of, signed};
use crate::common::{s, skep, Passing, Run};
use crate::import::{document_of, typed, Stand};
use crate::merge::{Rig, Staged};
use crate::sealing::{Made, A, B};
use crate::updating::{line, made, meanwhile, meets, side_by_side, Met, Of::{Lines, New}};

#[track_caller]
fn says(run: &Run, code: i32, words: &[&str]) {
    assert_eq!(run.code, code, "{run:?}");
    let all = format!("{}\n{}", run.out, run.err);
    for words in words {
        assert!(all.contains(words), "`{words}`: {run:?}");
    }
    // No answer names an act that this build does not have.
    for lacks in ["skep mv", "change drop", "--moves", "skep revert"] {
        assert!(!all.contains(lacks), "`{lacks}`: {run:?}");
    }
}

/// The printed line that has `words` in it.
#[track_caller]
fn line_with(run: &Run, words: &str) -> String {
    let all = [lines_of(&run.out), lines_of(&run.err)].concat();
    all.into_iter().find(|line| line.contains(words)).unwrap_or_else(|| panic!("no `{words}` in {run:?}"))
}

fn document(made: &Made) -> Document {
    made.change_as_kept(&made.change).document().clone()
}

/// The versions and the path links of files that somebody else publishes, each by its path.
fn published(made: &Made, files: &[(&str, &str)]) -> Vec<String> {
    let rig = Rig::over(&made.stand);
    let session = rig.session();
    let mut names = Vec::new();
    for (path, text) in files {
        let (file, words) = (rig.document(&session), rig.document(&session));
        names.push(rig.shot(&session, &file, None, &[Staged::Fresh { text }]).to_string());
        rig.shot(&session, &words, None, &[Staged::Fresh { text: path }]);
        let form = meta::path(&made.project, &[StoredIspan { chain: format!("{words}.0.1"), first: 1, width: path.len() as u64 }], &file.to_string(), None).unwrap();
        let answer = signed(&made.stand.store, &rig.board, session.token(), form.frame, &made.project, &form.body);
        names.push(skep_client::board::acked_addr(&answer).unwrap().to_string());
    }
    session.close().unwrap();
    names
}

/// Gives the project a state without the files `out` and with those of `come`: the state.
fn goes_on(made: &Made, out: &[&str], come: &[(&str, &str)]) -> String {
    let names = published(made, come);
    made.stand.asked(|board, token| {
        // A state can name its paths by a piece: here each by itself.
        let found = Reader::new(board, Some(token)).current(&made.project).unwrap();
        let stays = found.state.names().iter().filter(|entry| !out.contains(&entry.path())).flat_map(|entry| match entry {
            Entry::File(file) => [file.version.clone().unwrap(), file.link.clone()],
            Entry::Symlink(_) => panic!("no symlink"),
        });
        let all: Vec<String> = stays.chain(names).collect();
        later_state_of(&made.stand.store, board, token, &made.project, |_| all).1
    })
}

/// Two files that others brought in and two that they took out are no hindrance, and are
/// counted; an edit, a new file and a removal go along; the folder comes to all of it; and
/// the way back does what it says.
#[test]
fn files_that_others_brought_in_and_took_out_are_counted() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", A.as_bytes()), ("b.txt", B.as_bytes()), ("c.txt", b"c\n"), ("d.txt", b"d\n"), ("e.txt", b"e\n")]);
    let project = crate::change::publishes(&stand.at, &stand.store, &[s(&folder)]);
    let change = crate::change::begun(&crate::change::new(&stand, &["--hidden", "-m", "Mend the door", "--tree", &project]));
    let made = Made { stand, folder, project, change };
    says(&made.here(&["export", "--change", &made.change]), 0, &[]);
    made.edit("a.txt", "red", "blue");
    fs::write(made.folder.join("mine.txt"), "mine\n").unwrap();
    says(&made.here(&["import", "mine.txt"]), 0, &[]);
    says(&made.here(&["rm", "b.txt"]), 0, &[]);
    let before = document(&made);
    let state = goes_on(&made, &["c.txt", "d.txt"], &[("new-1.txt", "1\n"), ("new-2.txt", "2\n")]);
    let run = made.here(&["change", "update"]);
    says(&run, 0, &[&format!("to {state}, with every edit. Nothing went into the project."), "mine.txt: brought in by the change, as before", "b.txt: taken out by the change, as before", "Others brought in 2 files (new-1.txt, new-2.txt) and took out 2 files (c.txt, d.txt) since. The change does nothing with any of them, so they were no hindrance."]);
    let after = document(&made);
    assert_eq!((&after.files, &after.added, &after.removed, after.state.as_str()), (&before.files, &before.added, &before.removed, state.as_str()));
    says(&typed(&line(&run, "skep export"), &made.folder, &[]), 0, &[]);
    let there = |path: &str| made.folder.join(path).exists();
    assert_eq!(["a.txt", "b.txt", "c.txt", "d.txt", "e.txt", "mine.txt", "new-1.txt", "new-2.txt"].map(there), [true, false, false, false, true, true, true, true]);
    says(&made.types(&line(&run, "skep restore")), 0, &["It is whole."]);
    assert_eq!(document(&made), before);
    let told = document_of(&made.on(&made.change, &["change", "update", "--json"]));
    assert_eq!((&told["outcome"], &told["others"]), (&json!("moved"), &json!({"brought_in": ["new-1.txt", "new-2.txt"], "took_out": ["c.txt", "d.txt"]})), "{told}");
}

/// An edit in a file that is gone: the move ends 3, names the file with its lines, by whom it
/// was taken out and the line that drops it. Each later command says so and three refuse; the
/// next session shows the very same; the line drops it, says so, and is itself taken back.
/// Once the project has moved on the way back stands first.
#[test]
fn an_edit_in_a_file_that_is_gone_is_shown_until_its_maker_drops_it() {
    let made = made();
    let change = made.change.clone();
    made.edit("b.txt", "beta", "BETA");
    made.edit("a.txt", "red", "blue");
    says(&made.here(&["export"]), 0, &[]);
    let (before, file) = (document(&made), made.current("b.txt"));
    let draft = before.files.iter().find(|own| own.file == file.document).unwrap().draft.clone();
    let state = goes_on(&made, &["b.txt"], &[]);
    let stood_before = head(&made.stand);
    says(&made.here(&["diff"]), 0, &["moves the change to the newest state.", "That state no longer has b.txt"]);
    let run = made.here(&["change", "update"]);
    says(&run, 3, &["but 1 file was left out of it whole, so the change is NOT whole.\nWhy: ", "file 1 of 1, left out whole: b.txt", "the project has it no more", &format!("gave the state {state}"), "what the change edited, 1 of 1:\n", "\tbeta\n", "\tBETA\n", "They can be made again only in a file that is there, and this build cannot put this one back", "a.txt: as it was", "b.txt: left out whole, above", "and nothing of the change is lost", "with each edit that was left out"]);
    let (back, drops) = (line(&run, "skep restore"), line_with(&run, "--keep"));
    assert!(drops.contains(&format!("--keep {} --as-of", file.document)), "{drops}");

    let stood = head(&made.stand);
    for (args, code) in [(&["diff"][..], 0), (&["read-lines", "a.txt"], 0), (&["change", "mend"], 0), (&["change", "show"], 0), (&["export"], 3), (&["change", "update"], 3), (&["seal", "-m", "x", "--dry-run"], 3)] {
        says(&made.here(args), code, &["NOT whole", "the edits of b.txt, which the project has no more", &draft, "neither written out, moved nor sealed"]);
    }
    says(&made.here(&["read-lines", "b.txt"]), 3, &[]);
    assert_eq!(head(&made.stand), stood);
    let shown = |run: &Run| { let at = run.out.find("\nfile 1 of 1").unwrap(); run.out[at..].split("  To drop").next().unwrap().to_string() };
    let mended = made.on(&change, &["change", "mend"]);
    assert_eq!(shown(&mended), shown(&run));
    says(&mended, 0, &["NOT whole: a move left 1 file out of it whole", "still shows"]);
    says(&made.types(&line(&run, "skep read-lines")), 0, &["BETA"]);

    // The way back, as printed; and the same move once more, which another state follows.
    says(&made.types(&back), 0, &["It is whole."]);
    assert_eq!(document(&made), before);
    says(&made.here(&["change", "update"]), 3, &[]);
    goes_on(&made, &[], &[("later.txt", "l\n")]);
    let first = made.on(&change, &["change", "mend"]);
    says(&first, 0, &["first: The project has come to another state once more"]);
    says(&made.types(&line(&first, "skep restore")), 0, &["It is whole."]);
    assert_eq!(document(&made), before);

    // An edit elsewhere closes that way, and the drop goes by what is shown behind it.
    let run = made.here(&["change", "update"]);
    says(&run, 3, &["Others brought in 1 file (later.txt) since"]);
    made.edit("a.txt", "grey", "GREY");
    let mended = made.on(&change, &["change", "mend"]);
    let left = document(&made).left;
    let dropped = made.types(&line_with(&mended, "--keep"));
    says(&dropped, 0, &["DROPPED: the edits that the change had in b.txt, which the project has no more", &draft, &format!("The change {change} is whole.")]);
    assert!(document(&made).left.is_empty());
    says(&made.types(&line_with(&dropped, "skep restore")), 0, &["NOT whole"]);
    assert_eq!(document(&made).left, left);
    // A position ahead of the move showed none of it. The first line holds still, for the very
    // same was shown there; and by the path it is the same.
    let at = drops.split("--as-of ").nth(1).unwrap().split(' ').next().unwrap().to_string();
    says(&made.on(&change, &["change", "mend", "--keep", "b.txt", "--as-of", &stood_before.to_string()]), 3, &["has changed since position"]);
    says(&made.on(&change, &["change", "mend", "--keep", "b.txt", "--as-of", &at]), 0, &["DROPPED"]);
    says(&made.here(&["export"]), 0, &[]);
    assert!(!made.folder.join("b.txt").exists() && fs::read_to_string(made.folder.join("a.txt")).unwrap().contains("blue"));
    says(&made.here(&["change", "update"]), 0, &["nothing to move"]);
}

/// The same path brought in by both is shown with both files, and settled either way: the
/// project's stays, or the change's goes to another path. The very same words are let go.
#[test]
fn a_path_that_both_sides_brought_in_is_shown_with_both_files() {
    let made = made();
    let change = made.change.clone();
    for (path, text) in [("both.txt", "mine\nand more\n"), ("alike.txt", "the same\n"), ("conf", "c\n")] {
        fs::write(made.folder.join(path), text).unwrap();
    }
    says(&made.here(&["import", "both.txt", "alike.txt", "conf"]), 0, &[]);
    let before = document(&made);
    goes_on(&made, &[], &[("both.txt", "theirs\n"), ("alike.txt", "the same\n"), ("conf/base.toml", "b\n")]);
    let run = made.here(&["change", "update"]);
    says(&run, 3, &["but 2 files were left out of it whole", "left out whole: both.txt", "Both sides brought a file in here, and the two are not the same", "the whole file, as the change brings it in:\n", "\tmine\n", "\tand more\n", "the whole file, as the project has it:\n", "\ttheirs\n", "left out whole: conf", "the project has a folder here by now, with conf/base.toml", "alike.txt: let go: another brought the very same file in"]);
    assert_eq!(document(&made).left.len(), 2);
    assert_eq!(made.reads(&change, "both.txt"), "theirs\n");
    says(&made.types(&line(&run, "skep restore")), 0, &["It is whole."]);
    assert_eq!(document(&made), before);

    let run = made.on(&change, &["change", "update"]);
    let told = document_of(&made.on(&change, &["change", "mend", "--json"]));
    let files = told["left_whole"].as_array().unwrap();
    assert_eq!((&told["outcome"], files.len(), &files[0]["left_out"], &files[0]["project"][0]["text"], &files[1]["project_has"]["is"]), (&json!("left_out"), 2, &json!("added"), &json!("theirs\n"), &json!("folder")), "{told}");
    for file in files {
        let drop = file["lines_to_settle"]["drop"].as_str().unwrap();
        assert!(run.code == 3 && drop.contains(file["draft"].as_str().unwrap()));
        says(&made.types(drop), 0, &["DROPPED: the file that the change brought in", "The change has there what the project has"]);
    }
    // And under another name it comes in.
    fs::write(made.folder.join("mine.txt"), "mine\nand more\n").unwrap();
    says(&made.here(&["import", "mine.txt"]), 0, &[]);
    assert_eq!((document(&made).added.len(), document(&made).has_left_out(), made.reads(&change, "both.txt").as_str(), made.reads(&change, "mine.txt").as_str()), (1, false, "theirs\n", "mine\nand more\n"));

    // The folder comes to all of it, and the person's own files are moved aside and not
    // written over.
    says(&made.here(&["export"]), 0, &["Set aside: both.txt, which somebody wrote", "Set aside: conf, which somebody wrote"]);
    let here = |path: &str| fs::read_to_string(made.folder.join(path)).unwrap();
    assert_eq!(["both.txt", "alike.txt", "conf/base.toml", ".skep-folder/aside/2/both.txt", ".skep-folder/aside/1/conf"].map(here), ["theirs\n", "the same\n", "b\n", "mine\nand more\n", "c\n"]);
}

/// A file that the change takes out and that another edited since is told with that edit, and
/// stays until its maker says so: by another `rm`, or by the word that leaves it there.
#[test]
fn a_file_that_was_edited_since_it_was_taken_out_stays_until_its_makers_word() {
    let made = made();
    let change = made.change.clone();
    says(&made.here(&["rm", "a.txt", "c.txt"]), 0, &[]);
    let before = document(&made);
    made.lands("a.txt", A, &[Lines(1, 4), New("five WHITE clouds\n")]);
    made.lands("c.txt", "first\nsecond\nthird\n", &[Lines(1, 2), New("3rd\n")]);
    let run = made.here(&["change", "update"]);
    says(&run, 3, &["left out whole: a.txt", "The change takes this file out, and it was edited since", "what was edited in the project since, 1 of 1:\n", "\tfive white clouds\n", "\tfive WHITE clouds\n"]);
    assert!(made.reads(&change, "a.txt").contains("WHITE") && document(&made).removed.is_empty());
    says(&made.types(&line(&run, "skep restore")), 0, &["It is whole."]);
    assert_eq!(document(&made), before);

    says(&made.here(&["change", "update"]), 3, &[]);
    let mended = made.here(&["change", "mend"]);
    says(&typed(&line_with(&mended, "skep rm a.txt"), &made.folder, &[]), 0, &["A move of the change had left this removal of a.txt out", "the file goes as the project has it now, with that edit"]);
    says(&typed(&line_with(&made.here(&["change", "mend"]), "--keep"), &made.folder, &[]), 0, &["DROPPED: the removal of c.txt. The file stays in the project"]);
    let now = document(&made);
    assert_eq!((now.removed.iter().map(|removed| removed.path.as_str()).collect::<Vec<_>>(), now.has_left_out(), made.reads(&change, "c.txt").as_str()), (vec!["a.txt"], false, "first\nsecond\n3rd\n"));
    says(&made.here(&["export"]), 0, &[]);
    assert!(!made.folder.join("a.txt").exists() && made.folder.join("c.txt").exists());
}

/// A change whose own seal has landed is moved past it: what the seal had is the project's,
/// the one edit since is all that is the change's, and it is handed in by itself. Where
/// nothing was edited since, the change does nothing, and that is said.
#[test]
fn a_change_whose_seal_has_landed_keeps_what_was_edited_since_alone() {
    let made = made();
    let change = made.change.clone();
    let seals = |says: &str| {
        let digest = document_of(&made.on(&change, &["seal", "-m", says, "--dry-run", "--json"]))["digest"].as_str().expect("a digest").to_string();
        let run = made.on(&change, &["seal", "-m", says, &format!("--yes={digest}")]);
        run.out.trim().strip_prefix("sealed ").unwrap_or_else(|| panic!("{run:?}")).to_string()
    };
    made.edit("a.txt", "red", "blue");
    let seal = seals("First.");
    let landed = crate::landed::lands(&made.stand, &made.project, &seal);
    made.edit("a.txt", "white", "whiter");
    let before = document(&made);
    let run = made.here(&["change", "update"]);
    says(&run, 0, &["with every edit that had not landed", "a.txt: 1 edit that was made went along since the seal that has landed", &format!("The seal {seal} of this change has landed: it made the state {landed}"), &format!("The last seal of the change, {seal}, has landed, so it is done with.")]);
    let compared = document_of(&made.on(&change, &["diff", "a.txt", "--json"]));
    let rows = compared["files"][0]["rows"].as_array().unwrap();
    let signs = |sign: char| rows.iter().filter(|row| row.as_str().unwrap().starts_with(sign)).count();
    assert!((signs('+'), signs('-')) == (1, 1) && rows.iter().any(|row| row.as_str().unwrap().contains("whiter")), "{compared}");
    says(&made.types(&line(&run, "skep restore")), 0, &["It is whole."]);
    assert_eq!(document(&made), before);
    says(&made.here(&["change", "update"]), 0, &[]);

    let second = seals("Second.");
    let nobody = made.stand.dir.path().join("nobody");
    let shown = document_of(&skep(&["change", "show", &second, "--board", &made.stand.at, "--dir", s(&nobody), "--json"], &[], None));
    assert_eq!((&shown["state"], shown["files"].as_array().map(Vec::len), &shown["files"][0]["counted"]["in"]), (&json!(landed), Some(1), &json!(1)), "{shown}");
    crate::landed::lands(&made.stand, &made.project, &second);
    let run = made.here(&["change", "update", "--json"]);
    let told: Value = document_of(&run);
    assert_eq!((run.code, &told["files"][0]["let_go"], &told["landed"]["seal"]), (0, &json!(true), &json!(second)), "{told}");
    assert!(run.out.contains("The change does nothing now that the project does not have") && document(&made).files.is_empty(), "{told}");
    says(&made.here(&["export"]), 0, &[]);
    assert!(fs::read_to_string(made.folder.join("a.txt")).unwrap().contains("whiter"));
}

/// A change with an edit in a file that is gone by now and a file at a path that the project
/// has by now, with its newest state: a move of it is one write.
fn behind() -> (Made, String) {
    let made = made();
    made.edit("b.txt", "beta", "BETA");
    fs::write(made.folder.join("both.txt"), "mine\n").unwrap();
    says(&made.here(&["import", "both.txt"]), 0, &[]);
    let state = goes_on(&made, &["b.txt"], &[("both.txt", "theirs\n")]);
    (made, state)
}

/// Where the write that moves the change is cut off, its answer is lost or the board halts at
/// it, the change is where it was, or moved with each file named once; no more is said than is
/// known, and the same line ends with one move, which its way back takes back.
#[test]
fn a_move_that_leaves_files_out_and_is_cut_off_is_made_once_or_not_there() {
    side_by_side(vec![Met::Lost, Met::AnswerLost, Met::Halted, Met::HaltedAfter], |met| {
        let (made, state) = behind();
        let before = document(&made);
        meets(&made, 0, met);
        let run = made.update(&made.change);
        made.stand.under(|_, _| Passing::On);
        let is_moved = document(&made).state == state;
        assert_eq!((run.code, is_moved, run.out.is_empty()), (3, matches!(met, Met::AnswerLost | Met::HaltedAfter), !is_moved), "{met:?}: {run:?}");
        if is_moved {
            says(&run, 3, &["2 files were left out of it whole"]);
        } else {
            assert_eq!(document(&made), before, "{met:?}");
            says(&run, 3, &["is not known: no answer says it", "nothing of it is lost"]);
        }
        let again = if is_moved { run } else { made.update(&made.change) };
        assert_eq!((again.code, document(&made).left.len()), (3, 2), "{met:?}: {again:?}");
        says(&made.types(&line(&again, "skep restore")), 0, &["It is whole."]);
        assert_eq!(document(&made), before, "{met:?}");
    });
}

/// A second program edits the file that is gone, or the new one, at the write that moves the
/// change: ahead of it the move begins again with that edit in what it leaves out, and behind
/// it the program is told that its edit is not in the change.
#[test]
fn an_edit_of_a_file_while_it_is_left_out_is_never_lost_unsaid() {
    let all = [("b.txt", "alpha", "ALPHA"), ("both.txt", "mine", "MINE")];
    side_by_side(all.into_iter().flat_map(|edit| [(edit, true), (edit, false)]).collect(), |((path, old, new), ahead)| {
        let what = format!("{path}, ahead {ahead}");
        let (made, state) = behind();
        let theirs = meanwhile(&made, 0, ahead, ["edit-text", path, "--old", old, "--new", new, "--change", &made.change].map(str::to_string).to_vec());
        let own = made.update(&made.change);
        made.stand.under(|_, _| Passing::On);
        let theirs = theirs.lock().unwrap().take().unwrap_or_else(|| panic!("{what}: it never came to that"));
        assert_eq!((own.code, document(&made).state.as_str(), document(&made).left.len()), (3, state.as_str(), 2), "{what}: {own:?}");
        let shown = made.on(&made.change, &["change", "mend"]);
        let is_in = shown.out.contains(new);
        assert_eq!(is_in, theirs.code == 0, "{what}: {theirs:?} {shown:?}");
        // Refused, with nothing written or with the draft that holds what was.
        assert!(is_in || (theirs.code == 3 && (theirs.err.contains("Nothing was written") || theirs.err.contains("no part of the change"))), "{what}: {theirs:?}");
        assert_eq!(is_in, ahead, "{what}");
    });
}

/// All of it at once, with names that a shell would take apart, a file that is no text and
/// one that is no UTF-8: a place and whole files in one move, over the landing of the
/// change's own seal. Each printed line does what it says, and nothing of a file is printed
/// that a terminal would go by.
#[test]
fn edits_and_whole_files_are_left_out_together_and_settled_line_by_line() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a b.txt", A.as_bytes()), ("it's.txt", B.as_bytes()), ("raw.bin", b"\0\x01\0"), ("gone $x.txt", b"one\ntw\xe9\n")]);
    let project = crate::change::publishes(&stand.at, &stand.store, &[s(&folder)]);
    let change = crate::change::begun(&crate::change::new(&stand, &["--hidden", "-m", "Mend", "--tree", &project]));
    let made = Made { stand, folder, project, change };
    let change = made.change.clone();
    says(&made.here(&["export", "--change", &change]), 0, &[]);
    made.edit("it's.txt", "beta", "BETA");
    let digest = document_of(&made.on(&change, &["seal", "-m", "x", "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    let sealed = made.on(&change, &["seal", "-m", "x", &format!("--yes={digest}")]);
    let seal = sealed.out.trim().strip_prefix("sealed ").unwrap();
    crate::landed::lands(&made.stand, &made.project, seal);
    made.edit("it's.txt", "gamma", "GAMMA\u{1b}[2J");
    made.edit("a b.txt", "white", "whiter");
    made.edit("gone $x.txt", "one", "1");
    fs::write(made.folder.join("new & own.txt"), "mine\n").unwrap();
    says(&made.here(&["import", "new & own.txt"]), 0, &[]);
    says(&made.here(&["rm", "raw.bin"]), 0, &[]);
    let before = document(&made);
    made.lands("a b.txt", A, &[Lines(1, 4), New("five WHITE clouds\n")]);
    goes_on(&made, &["gone $x.txt", "it's.txt"], &[("new & own.txt", "\0no text\0")]);
    let run = made.here(&["change", "update"]);
    says(&run, 3, &["but 1 edit was left out of it at 1 place, and 3 files whole, so the change is NOT whole.", "raw.bin: taken out by the change, as before", "not all of it is shown here: as the project has it, it is no text", "GAMMA<U+001B>[2J", "has landed: it made the state"]);
    assert!(!run.out.contains('\u{1b}') && !run.err.contains('\u{1b}'), "{run:?}");
    // What landed of the file that is gone is none of the change's: the edit since alone is.
    assert!(run.out.contains("what the change edited, 1 of 1:") && !run.out.contains("-     2\tbeta"), "{}", run.out);
    says(&made.types(&line(&run, "skep restore")), 0, &["It is whole."]);
    assert_eq!(document(&made), before);
    says(&made.here(&["change", "update"]), 3, &[]);
    for left in [3, 2, 1] {
        assert_eq!(document(&made).left.len(), left);
        let mended = made.here(&["change", "mend"]);
        let all = [lines_of(&mended.out), lines_of(&mended.err)].concat();
        let drop = all.iter().find(|line| line.contains("--keep 1.")).unwrap_or_else(|| panic!("{mended:?}"));
        says(&typed(drop, &made.folder, &[]), 0, &["DROPPED"]);
    }
    let mended = made.here(&["change", "mend"]);
    says(&typed(&line_with(&mended, "--keep"), &made.folder, &[]), 0, &["DROPPED", "is whole."]);
    let now = document(&made);
    assert_eq!((now.files.len(), now.added.len(), now.removed.len(), now.has_left_out()), (1, 0, 1, false));
    says(&made.here(&["export"]), 0, &[]);
}
