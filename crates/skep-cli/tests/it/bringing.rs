//! A CHANGE THAT BRINGS A FILE IN AND TAKES ONE OUT, through the binary
//! (CODE-ORGANIZATION-1123, SOURCE-CLIENT-1845): EACH COMMAND THAT READS A CHANGE takes both
//! in or stops by name; A FILE THAT WAS BROUGHT IN, edited, in doubt and settled as any
//! other; ONE THAT WAS TAKEN OUT, of which no line is edited or read; WHAT NO SEAL TAKES,
//! with nothing public by it; WHAT DOES NOT GO WITH THE PROJECT; and A PERSON'S OWN FILE in
//! the folder. The two entries are written here and by no command, so that a change can hold
//! what none puts there: words that no import typed, and paths that do not go with the
//! project.

use std::fs;

use serde_json::Value;
use skep_client::board::frames;
use skep_client::change::document::{Added, Document, Removed};
use skep_client::change::read;
use skep_client::publication::StoredIspan;
use skep_client::tree::read::Reader;

use crate::change::{asked, head, later_state};
use crate::changing::Made;
use crate::common::{s, skep, skep_in, Run};
use crate::import::document_of;
use crate::mending::inserted;

pub const NEW: &str = "a first line\na second line\n";

/// Writes the document of `change` anew, as `alters` leaves it.
pub fn sets(made: &Made, change: &str, alters: impl FnOnce(&mut Document)) {
    made.stand.asked(|board, token| {
        let kept = read(&Reader::new(board, Some(token)), change).unwrap();
        let (stood, mut document) = (kept.document().values().len() as u64, kept.document().clone());
        alters(&mut document);
        asked(board, Some(token), &frames::edit(change, &[frames::minted_atoms(1, stood, &document.values())], board.health().unwrap().log_position(), None));
        assert_eq!(read(&Reader::new(board, Some(token)), change).unwrap().document(), &document);
    });
}

/// Brings a file in at `path`: the draft that holds it. An import typed the first line.
pub fn brings(made: &Made, change: &str, path: &str, text: &str) -> String {
    let (draft, position) = made.stand.asked(|board, token| {
        let draft = asked(board, Some(token), &frames::create_document("1.0.1", false, None))["addr"].as_str().expect("an address").to_string();
        if !text.is_empty() {
            inserted(board, token, &draft, text);
        }
        (draft, board.health().unwrap().log_position())
    });
    sets(made, change, |document| {
        let imported = vec![StoredIspan { width: 1, ..document.title.clone() }];
        document.added.push(Added { path: path.to_string(), draft: draft.clone(), position, imported });
    });
    draft
}

pub fn takes_out(made: &Made, change: &str, path: &str) {
    let file = made.file(path).document;
    sets(made, change, |document| {
        let draft = document.files.iter().find(|own| own.file == file).map(|own| own.draft.clone());
        document.files.retain(|own| own.file != file);
        document.removed.push(Removed { file, path: path.to_string(), draft });
    });
}

/// A change that edits a.txt, brings new/note.txt in and takes src/c.txt out, in which
/// something was edited before; with the draft of the one, and the folder in the change.
fn one_of_each() -> (Made, String) {
    let made = Made::new();
    let change = made.change.clone();
    assert_eq!(made.edit(&change, "a.txt", "red", "blue").code, 0);
    assert_eq!(made.edit(&change, "src/c.txt", "second", "2nd").code, 0);
    takes_out(&made, &change, "src/c.txt");
    let draft = brings(&made, &change, "new/note.txt", NEW);
    (made, draft)
}

pub fn here(made: &Made, args: &[&str]) -> Run {
    skep_in(&made.folder, &[args, &["--dir", s(&made.stand.store)]].concat(), &[], None)
}

#[track_caller]
fn says(run: &Run, code: i32, words: &[&str]) {
    assert_eq!(run.code, code, "{run:?}");
    let all = format!("{}\n{}", run.out, run.err);
    for words in words {
        assert!(all.contains(words), "`{words}`: {run:?}");
    }
}

/// Each command over a change that holds one of each. None passes either over, and the ones
/// that cannot take them in leave the board as it was.
#[test]
fn every_command_takes_both_in_or_stops_by_name() {
    let (made, draft) = one_of_each();
    let change = made.change.clone();
    let version = made.file("src/c.txt").version.unwrap();
    says(&here(&made, &["export", "--change", &change]), 0, &["The change brings in new/note.txt and takes out src/c.txt"]);
    assert_eq!((fs::read_to_string(made.folder.join("new/note.txt")).unwrap().as_str(), made.folder.join("src/c.txt").exists()), (NEW, false));
    let stood = head(&made.stand);

    // The list is the project's, with a row for each of the two beneath it.
    let list = here(&made, &["list-tree"]);
    says(&list, 0, &["4 paths", "file     src/c.txt\n", "removed  src/c.txt\n", "added    new/note.txt\n", "brings in new/note.txt and takes out src/c.txt"]);
    let document = document_of(&here(&made, &["list-tree", "--json"]));
    assert_eq!((&document["count"], &document["change"], &document["brings_in"][0]["path"], &document["takes_out"][0]["path"]), (&Value::from(4), &Value::from(change.as_str()), &Value::from("new/note.txt"), &Value::from("src/c.txt")));

    assert_eq!(made.reads(&change, "new/note.txt"), NEW);
    says(&made.on(&change, &["read-lines", "new/note.txt"]), 0, &["which brings it in: the project has no such file", &format!("draft {draft}")]);
    says(&made.on(&change, &["read-lines", "src/c.txt"]), 3, &["takes src/c.txt out of the project", &format!("`skep read-lines {version}")]);
    says(&made.on(&change, &["edit-text", "src/c.txt", "--old", "first", "--new", "1st"]), 3, &["takes src/c.txt out of the project", "Nothing was written."]);

    let whole = made.on(&change, &["diff"]);
    says(&whole, 0, &["it edits 1 file, brings in 1 file and takes out 1 file", "+1\tone blue door\n", "new/note.txt in the change", "brought in, and the project has no such file", "@@ -0,0 +1,2 @@\n+1\ta first line\n+2\ta second line\n", "src/c.txt: taken out by the change", "@@ -1,3 +0,0 @@\n-1\tfirst\n-2\tsecond\n-3\tthird\n"]);
    let document = document_of(&made.on(&change, &["diff", "--json"]));
    let what: Vec<(&str, &str)> = document["files"].as_array().unwrap().iter().map(|file| (file["path"].as_str().unwrap(), file["what"].as_str().unwrap_or("edited"))).collect();
    assert_eq!(what, [("a.txt", "edited"), ("src/c.txt", "taken_out"), ("new/note.txt", "brought_in")]);
    assert_eq!((&document["edits"], &document["files"][2]["lines"]["added"], document["files"][2]["imported"].as_array().map(Vec::len)), (&Value::from(1), &Value::from("2"), Some(1)));
    for (path, has, lacks) in [("new/note.txt", "+2\ta second line", "src/c.txt: taken"), ("src/c.txt", "-3\tthird", "new/note.txt in"), ("a.txt", "+1\tone blue door", "+2\ta second line")] {
        let one = made.on(&change, &["diff", path]);
        says(&one, 0, &[has]);
        assert!(!one.out.contains(lacks), "{path}: {one:?}");
    }

    let show = here(&made, &["change", "show"]);
    says(&show, 0, &["It edits 1 file, brings in 1 file and takes out 1 file", "+2\ta second line", "-3\tthird", "+1\tone blue door", "`skep seal` hands it in with that, and this build of skep cannot show, judge or land such a change yet"]);
    says(&here(&made, &["change", "mend"]), 0, &["whole: the change counts all that stands in the 2 files that it edits or brings in", "The change brings in new/note.txt and takes out src/c.txt."]);
    says(&here(&made, &["change", "update"]), 0, &["nothing to move", "brings in new/note.txt and takes out src/c.txt"]);

    for (args, code) in [(&["seal", "-m", "It stuck.", "--dry-run"][..], 0), (&["seal", "-m", "It stuck."], 3), (&["seal", "-m", "It stuck.", &format!("--yes={}", "0a".repeat(32))], 3)] {
        says(&here(&made, args), code, &["new/note.txt: NEW", "src/c.txt: GONE", "since it brings in new/note.txt, and it takes out src/c.txt", "Nothing was written."]);
    }
    let judged = skep(&["judge", &change, "--accept", "-m", "Good.", &format!("--read={}", "0a".repeat(32)), "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], None);
    says(&judged, 3, &[&format!("no seal stands at {change}"), "Nothing was written."]);
    assert_eq!(head(&made.stand), stood, "none of them wrote a thing");
    assert!(made.stand.asked(|board, token| read(&Reader::new(board, Some(token)), &change).unwrap().document().edition.is_none()));

    // The project comes to a later state, and the change goes along with both.
    made.stand.asked(|board, token| later_state(&made.stand.store, board, token, &made.project, None));
    let stood = head(&made.stand);
    says(&made.on(&change, &["diff"]), 0, &["moves the change to the newest state."]);
    says(&here(&made, &["export"]), 0, &["moves the change there."]);
    assert_eq!(head(&made.stand), stood);
    let before = made.stand.asked(|board, token| read(&Reader::new(board, Some(token)), &change).unwrap().document().clone());
    says(&here(&made, &["change", "update"]), 0, &["with every edit", "new/note.txt: brought in by the change, as before", "src/c.txt: taken out by the change, as before", "hands it in once you have said yes", "This build of skep cannot show, judge or land it then, since it brings in new/note.txt and takes out src/c.txt"]);
    let after = made.stand.asked(|board, token| read(&Reader::new(board, Some(token)), &change).unwrap().document().clone());
    assert_eq!((&after.added, &after.removed, &after.files), (&before.added, &before.removed, &before.files));
    assert_ne!(after.state, before.state);
    says(&here(&made, &["export"]), 0, &["The change brings in new/note.txt and takes out src/c.txt"]);
}

/// A file that the change brings in is edited by exact words, and an edit that somebody else
/// left in its draft is in doubt, shown and settled, by its path; nothing makes it again. The
/// other entries stand as they stood.
#[test]
fn a_file_that_was_brought_in_is_edited_and_settled_as_any_other() {
    let (made, draft) = one_of_each();
    let change = made.change.clone();
    let entries = || made.stand.asked(|board, token| read(&Reader::new(board, Some(token)), &change).unwrap().document().clone());
    let before = entries();
    says(&made.edit(&change, "new/note.txt", "second", "last"), 0, &["new/note.txt in the change", "+2\ta last line"]);
    assert_eq!(made.reads(&change, "new/note.txt"), "a first line\na last line\n");
    let after = entries();
    assert_eq!((&after.files, &after.removed, &after.added[0].imported, &after.added[0].draft), (&before.files, &before.removed, &before.added[0].imported, &draft));
    assert!(after.added[0].position > before.added[0].position && made.is_whole(&change));
    says(&made.edit(&change, "new/note.txt", "nowhere", "x"), 3, &["new/note.txt"]);

    let at = made.stand.asked(|board, token| inserted(board, token, &draft, "by another\n"));
    assert!(!made.is_whole(&change));
    says(&made.on(&change, &["seal", "-m", "x"]), 3, &["new/note.txt"]);
    let shown = made.on(&change, &["change", "mend"]);
    says(&shown, 0, &["NOT whole: 1 of the 2 files that it edits or brings in is in doubt", "+1\tby another", "--keep new/note.txt"]);
    says(&made.on(&change, &["change", "mend", "--anew", "new/note.txt", "--as-of", &at.to_string()]), 3, &["has no text to make the file again from", "Nothing was written."]);
    says(&made.on(&change, &["change", "mend", "--keep", "src/c.txt", "--as-of", &at.to_string()]), 3, &["takes src/c.txt out of the project"]);
    says(&made.on(&change, &["change", "mend", "--keep", "new/note.txt", "--as-of", &at.to_string()]), 0, &["kept new/note.txt", "is whole", "hands it in, once you have said yes", "cannot show, judge or land such a change yet"]);
    assert!(made.is_whole(&change));
    assert_eq!(made.reads(&change, "new/note.txt"), "by another\na first line\na last line\n");
}

/// A file can go and another come at its path; an empty one and one that is no text are
/// told as what they are; and a path that does not go with the project stops every command.
#[test]
fn what_stands_at_a_path_is_asked_of_the_project_beneath() {
    let (made, _) = one_of_each();
    let change = made.another();
    takes_out(&made, &change, "a.txt");
    brings(&made, &change, "a.txt", "no door\n");
    brings(&made, &change, "empty", "");
    takes_out(&made, &change, "logo.png");
    assert_eq!(made.reads(&change, "a.txt"), "no door\n");
    says(&made.on(&change, &["read-lines", "a.txt"]), 0, &["another, which the change takes out"]);
    says(&made.on(&change, &["diff"]), 0, &["it edits no file, brings in 2 files and takes out 2 files", "-1\tone red door", "+1\tno door", "empty in the change", "it is empty", "logo.png: taken out by the change", "It is no text"]);
    says(&made.on(&change, &["diff", "a.txt"]), 0, &["-5\tfive white clouds", "+1\tno door"]);

    let strange = made.another();
    brings(&made, &strange, "src", "x\n");
    let stood = head(&made.stand);
    for args in [&["diff"][..], &["read-lines", "a.txt"], &["edit-text", "a.txt", "--old", "red", "--new", "blue"], &["change", "mend"], &["seal", "-m", "x"], &["change", "update"]] {
        says(&made.on(&strange, args), 3, &["does not go with the state", "src: the change brings a file in there, and the state beneath it has a folder at that path"]);
    }
    assert_eq!(head(&made.stand), stood);
}

/// A seal that stands from before says what came into the change since, and is no seal of it.
#[test]
fn a_seal_from_before_tells_what_came_since() {
    let made = Made::new();
    let change = made.change.clone();
    assert_eq!(made.edit(&change, "a.txt", "red", "blue").code, 0);
    let line = ["seal", "-m", "It stuck."];
    let digest = document_of(&made.on(&change, &["seal", "-m", "It stuck.", "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    let yes = format!("--yes={digest}");
    assert_eq!(made.on(&change, &[&line[..], &[&yes]].concat()).code, 0);
    takes_out(&made, &change, "src/c.txt");
    brings(&made, &change, "new.txt", NEW);
    let again = made.on(&change, &[&line[..], &[&yes]].concat());
    says(&again, 0, &["stands", "new.txt (brought in as a new file; lines 1, 2)", "src/c.txt (taken out of the project by the change)", "It goes out by a further seal alone."]);
    says(&made.on(&change, &["seal", "-m", "Once more."]), 3, &["new.txt: NEW", "src/c.txt: GONE", "This seal ends the last one"]);
}

/// A file made by hand at the path of an entry of each kind outlives each export: one that
/// the change brings in and lets go again, and one at a path that it takes out.
#[test]
fn a_file_made_by_hand_is_taken_by_no_export() {
    let made = Made::new();
    let change = made.change.clone();
    fs::write(made.folder.join("mine.txt"), NEW).unwrap();
    brings(&made, &change, "mine.txt", NEW);
    takes_out(&made, &change, "src/c.txt");
    // One that holds other words than the change's is set aside whole.
    fs::write(made.folder.join("other.txt"), "my own\n").unwrap();
    brings(&made, &change, "other.txt", "another's\n");
    let run = here(&made, &["export", "--change", &change]);
    says(&run, 0, &["Removed: 1 path", "Set aside: other.txt"]);
    let aside = run.out.lines().find(|row| row.starts_with("set aside  other.txt")).and_then(|row| row.split_whitespace().last()).expect("a row");
    assert_eq!((fs::read_to_string(made.folder.join(aside)).unwrap().as_str(), fs::read_to_string(made.folder.join("other.txt")).unwrap().as_str()), ("my own\n", "another's\n"));
    fs::write(made.folder.join("src/c.txt"), "by hand\n").unwrap();
    says(&here(&made, &["export"]), 0, &[]);
    sets(&made, &change, |document| document.added.clear());
    let run = here(&made, &["export"]);
    assert!(!made.folder.join("other.txt").exists() && made.folder.join(aside).exists(), "what an export put there goes, and the copy stays: {run:?}");
    says(&run, 0, &["mine.txt stays as it stands", "It is your own again", "Removed: 1 path"]);
    // The copy is put back by hand, and is taken by no export either.
    fs::rename(made.folder.join(aside), made.folder.join("other.txt")).unwrap();
    says(&here(&made, &["export"]), 0, &[]);
    assert_eq!((fs::read_to_string(made.folder.join("mine.txt")).unwrap().as_str(), fs::read_to_string(made.folder.join("src/c.txt")).unwrap().as_str()), (NEW, "by hand\n"));
    assert_eq!(fs::read_to_string(made.folder.join("other.txt")).unwrap(), "my own\n");
}
