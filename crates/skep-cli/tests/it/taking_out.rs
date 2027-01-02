//! FILES TAKEN OUT IN A CHANGE, through the binary (`skep rm <path> ...`;
//! SOURCE-CLIENT-1137, SOURCE-CLIENT-1507, SOURCE-CLIENT-1523, SOURCE-CLIENT-1524,
//! SOURCE-CLIENT-1850 to SOURCE-CLIENT-1863): THE WRITE, one for all of a line, with the
//! project and the folder as they were; A FILE OF THE CHANGE ITSELF, let go without a trace;
//! THE WAYS BACK, each typed as it is printed, and the end of each; WHAT STOPS A LINE, with
//! the board as it was; A STOP AND A LOST ANSWER at the write; ANOTHER RUN at the same path;
//! WHAT AN EXPORT DOES with each file of the folder; and THE LINKS that are left.

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::sync::Barrier;

use serde_json::Value;
use skep_client::board::frames;
use skep_client::change::document::{Added, Document};
use skep_client::change::paths::laid;
use skep_client::change::read;
use skep_client::change::take_out::{put, weigh, Goes, Why};
use skep_client::tree::read::Reader;

use crate::bringing::{here, sets, takes_out};
use crate::change::{asked, head, later_state, lines_of, publishes};
use crate::changing::{Made, A};
use crate::common::{s, skep, skep_in, Passing, Run};
use crate::import::{document_of, op_of, typed};
use crate::mending::inserted;

#[track_caller]
fn says(run: &Run, code: i32, words: &[&str]) {
    assert_eq!(run.code, code, "{run:?}");
    let all = format!("{}\n{}", run.out, run.err);
    for words in words {
        assert!(all.contains(words), "`{words}`: {run:?}");
    }
    // No answer names an act that this build does not have.
    for lacks in ["skep mv", "--moves", "--replace", "--discard", "change use", "change give-up", "skep revert"] {
        assert!(!all.contains(lacks), "`{lacks}`: {run:?}");
    }
}

fn document(made: &Made) -> Document {
    made.stand.asked(|board, token| read(&Reader::new(board, Some(token)), &made.change).unwrap().document().clone())
}

/// A project, and its folder in the change.
fn in_the_folder() -> Made {
    let made = Made::new();
    says(&here(&made, &["export", "--change", &made.change]), 0, &[]);
    made
}

fn files_of(at: &Path) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
    crate::common::tree(at).into_iter().filter(|(path, _)| !path.to_string_lossy().contains(".skep-folder")).collect()
}

/// The first line that `run` gives and that opens with `verb`.
#[track_caller]
fn line(run: &Run, verb: &str) -> String {
    lines_of(&run.err).into_iter().find(|line| line.starts_with(&format!("skep {verb} "))).unwrap_or_else(|| panic!("no `{verb}`: {run:?}"))
}

fn is_a_write(body: &[u8]) -> bool {
    ["insert", "create_new_document", "set_arrangement", "edit"].contains(&op_of(body).as_str())
}

/// One line takes two of the project's files out, one of them edited and one no text, and
/// lets go of one that the change had brought in: by one write. The project has all it had,
/// no file of the folder is touched, and each is told as what it is. The same line again is
/// refused for the one that left no trace, and without it writes nothing and says the same.
#[test]
fn files_go_by_one_write_and_the_project_and_the_folder_stand() {
    let made = in_the_folder();
    let change = made.change.clone();
    fs::write(made.folder.join("new.txt"), "a quincunx\n").unwrap();
    says(&here(&made, &["import", "new.txt"]), 0, &["Later `skep rm new.txt"]);
    says(&here(&made, &["edit-text", "src/c.txt", "--old", "second", "--new", "2nd"]), 0, &[]);
    says(&here(&made, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]), 0, &[]);
    let (before, was, list) = (document(&made), files_of(&made.folder), made.stand.asked(|board, token| Reader::new(board, Some(token)).current(&made.project).unwrap().acted.snapshot));
    let (edits, draft) = (made.draft(&change, "src/c.txt"), before.added[0].draft.clone());
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counts = writes.clone();
    made.stand.under(move |_, body| {
        counts.fetch_add(usize::from(is_a_write(body)), std::sync::atomic::Ordering::SeqCst);
        Passing::On
    });
    let run = here(&made, &["rm", "src/c.txt", "logo.png", "new.txt", "./src/../src/c.txt"]);
    assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 1);
    says(&run, 0, &[
        "done: 3 files taken out, in the change ",
        "removed  src/c.txt  document ",
        "let go   new.txt  draft ",
        "has them still, for everybody, until the change lands",
        "No file of this folder was touched: src/c.txt, logo.png stands here as it was",
        &format!("Those edits are out of it too, and stand in the private draft {edits}"),
        &format!("Its text stays in the private draft {draft}"),
        "is your own again: no export takes it out",
        "what was published of a file stays readable for good",
        "The change takes out src/c.txt, logo.png. `skep seal` hands it in with that, and this build of skep cannot show, judge or land such a change yet",
        "To take all of this back: `skep restore ",
    ]);
    assert!(!run.err.contains("NOT whole"), "{run:?}");
    let after = document(&made);
    assert_eq!(after.removed.iter().map(|removed| (removed.path.as_str(), removed.draft.as_deref())).collect::<Vec<_>>(), [("src/c.txt", Some(edits.as_str())), ("logo.png", None)]);
    assert!(after.added.is_empty() && after.files.len() == 1 && after.files[0].file == made.file("a.txt").document && made.is_whole(&change));
    assert_eq!((files_of(&made.folder), made.stand.asked(|board, token| Reader::new(board, Some(token)).current(&made.project).unwrap().acted.snapshot)), (was, list));

    says(&here(&made, &["list-tree"]), 0, &["removed  src/c.txt\n", "removed  logo.png\n"]);
    let diff = here(&made, &["diff"]);
    says(&diff, 0, &["it edits 1 file, takes out 2 files", "src/c.txt: taken out by the change", "-2\tsecond"]);
    assert!(!diff.out.contains("new.txt") && !diff.out.contains("quincunx"), "{diff:?}");

    let stood = head(&made.stand);
    says(&here(&made, &["rm", "src/c.txt", "new.txt"]), 3, &["- new.txt: neither the project nor the change", "it is yours alone", "a `skep rm` of it went in before, that one did it", "takes out already, and goes on doing so: src/c.txt"]);
    let again = here(&made, &["rm", "src/c.txt", "logo.png"]);
    says(&again, 0, &["unchanged: nothing is left to take out", "held     src/c.txt", &edits, "To take all of this back: `skep restore "]);
    assert_eq!(line(&again, "restore"), line(&run, "restore"), "the lost answer's line is given again");
    assert_eq!(head(&made.stand), stood);
    let told = document_of(&here(&made, &["rm", "src/c.txt", "--json"]));
    assert_eq!((&told["outcome"], &told["files"][0]["is"], &told["files"][0]["edited_in"], &told["public"], &told["next"]), (&Value::from("unchanged"), &Value::from("held"), &Value::from(edits.as_str()), &Value::from(false), &Value::Null));
}

/// The first way back, as it is printed: each file is there again with its edits, the one that
/// the change had brought in too. Once anything else was written in the change it is refused,
/// with no line that would drop that, whether the later position stands on it or not.
#[test]
fn the_first_way_back_brings_the_edits_until_something_else_is_written() {
    let made = in_the_folder();
    fs::write(made.folder.join("new.txt"), "a quincunx\n").unwrap();
    says(&here(&made, &["import", "new.txt"]), 0, &[]);
    says(&here(&made, &["edit-text", "src/c.txt", "--old", "second", "--new", "2nd"]), 0, &[]);
    says(&here(&made, &["edit-text", "new.txt", "--old", "a ", "--new", "one "]), 0, &[]);
    let before = document(&made);
    let back = line(&here(&made, &["rm", "src/c.txt", "new.txt", "src/b.txt"]), "restore");
    let run = typed(&back, &made.folder, &[]);
    says(&run, 0, &["is the document of a change of the project", "`skep diff --change "]);
    assert_eq!(document(&made), before);
    assert!(made.is_whole(&made.change) && made.reads(&made.change, "src/c.txt") == "first\n2nd\nthird\n" && made.reads(&made.change, "new.txt") == "one quincunx\n");

    let run = here(&made, &["rm", "src/c.txt"]);
    let back = line(&run, "restore");
    says(&here(&made, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]), 0, &[]);
    let stood = head(&made.stand);
    let open = back.split(" --as-of ").next().unwrap().to_string();
    let words = back.split_once(" --as-of ").unwrap().1.split_once(' ').unwrap().1;
    for line in [back.clone(), format!("{open} {words}")] {
        let refused = typed(&line, &made.folder, &[]);
        assert!(refused.code != 0 && refused.out.is_empty(), "{refused:?}");
        for words in ["something else was done in the change since", "no line is given for that", "comes back by `skep import <path>`"] {
            assert!(refused.err.contains(words), "`{words}`: {refused:?}");
        }
        assert!(!refused.err.contains("skep restore ") || !refused.err.contains("--as-of"), "{refused:?}");
    }
    assert_eq!(head(&made.stand), stood);
    // And the same `rm` again gives that line no more.
    let again = here(&made, &["rm", "src/c.txt"]);
    says(&again, 0, &["something else was written in the change since", "Later: `skep import src/c.txt"]);
    assert!(!again.err.contains("skep restore"), "{again:?}");
}

/// The second way back, as it is printed, also after another edit: the same document is at
/// its path, without the change's edits, and nothing is typed anew; so of a picture, of a file
/// that may be run and of one longer than any change takes in. Where the folder's file is
/// another, nothing is brought in, and it is said how it can be.
#[test]
fn the_second_way_back_puts_the_same_document_at_its_path() {
    let long = "0123456789abcde\n".repeat((1 << 16) + 1);
    let stand = crate::import::Stand::new();
    let folder = stand.folder("project", &[("a.txt", A.as_bytes()), ("logo.png", b"\x89PNG\0\0"), ("run.sh", b"#!/bin/sh\n"), ("long.txt", long.as_bytes())]);
    fs::set_permissions(folder.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let change = crate::change::begun(&crate::change::new(&stand, &["--hidden", "-m", "x", "--tree", &project]));
    let made = Made { stand, folder, project, change };
    says(&here(&made, &["export", "--change", &made.change]), 0, &[]);
    says(&here(&made, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]), 0, &[]);
    // So that the folder has the file as the project does.
    let file = made.file("a.txt");
    let run = here(&made, &["rm", "a.txt", "logo.png", "run.sh", "long.txt"]);
    let back = line(&run, "import");
    assert_eq!(back, format!("skep import a.txt logo.png run.sh long.txt --change {}{}", made.change, back.split_once(&made.change).unwrap().1));
    let edits = document(&made).removed[0].draft.clone().unwrap();
    fs::write(made.folder.join("note.txt"), "x\n").unwrap();
    says(&here(&made, &["import", "note.txt"]), 0, &[]);
    let plan = typed(&format!("{back} --dry-run"), &made.folder, &[]);
    says(&plan, 0, &["planned: 4 files that it took out before would come into the change", "back   a.txt"]);
    let mut writes = 0;
    made.stand.under(move |_, body| {
        writes += usize::from(is_a_write(body));
        assert!(writes < 2, "one write, of the document alone");
        Passing::On
    });
    let run = typed(&back, &made.folder, &[]);
    made.stand.under(|_, _| Passing::On);
    says(&run, 0, &["done: 4 files that it took out before came into the change", &format!("does not come back by this line: it stands in the private draft {edits}"), "the same document is at its path again", "`skep rm a.txt logo.png run.sh long.txt"]);
    let after = document(&made);
    assert!(after.removed.is_empty() && after.files.is_empty() && after.added.len() == 1, "{after:?}");
    assert_eq!((made.reads(&made.change, "a.txt").as_str(), made.file("a.txt")), (A, file));
    says(&here(&made, &["import", "a.txt"]), 0, &["unchanged", "held   a.txt"]);

    // With other words, or another mode, it is not that file.
    says(&here(&made, &["rm", "a.txt", "run.sh"]), 0, &[]);
    fs::write(made.folder.join("a.txt"), "mine\n").unwrap();
    fs::set_permissions(made.folder.join("run.sh"), fs::Permissions::from_mode(0o644)).unwrap();
    let stood = head(&made.stand);
    for path in ["a.txt", "run.sh"] {
        let run = here(&made, &["import", path]);
        says(&run, 3, &["is not that file as the project has it", "brings no other in at its path", "`skep restore ", "`skep read-lines ", "Nothing was sent"]);
    }
    let again = here(&made, &["rm", "a.txt"]);
    says(&again, 0, &["what stands at a.txt is not as the project has it there", "once a folder of the project has it there just as the project does"]);
    assert!(!again.err.contains("`skep import a.txt"), "{again:?}");
    assert_eq!(head(&made.stand), stood);
    fs::remove_file(made.folder.join("a.txt")).unwrap();
    says(&here(&made, &["rm", "a.txt"]), 0, &["This folder has no file at a.txt"]);
}

/// A file that the change had brought in and that was let go comes in again by the line that
/// is printed, as the folder has it. One let go at a path where the change takes the
/// project's own out leaves that removal as it stands.
#[test]
fn a_file_that_was_let_go_comes_in_again_and_a_removal_beneath_it_stays() {
    let made = in_the_folder();
    fs::write(made.folder.join("new.txt"), "a quincunx\n").unwrap();
    says(&here(&made, &["import", "new.txt"]), 0, &[]);
    says(&here(&made, &["edit-text", "new.txt", "--old", "a ", "--new", "one "]), 0, &[]);
    let run = here(&made, &["rm", "new.txt"]);
    says(&run, 0, &["let go   new.txt", "Nothing is left in the change.", "without what was edited in skep"]);
    says(&here(&made, &["export"]), 0, &["new.txt stays as it stands", "It is your own again"]);
    says(&typed(&line(&run, "import"), &made.folder, &[]), 0, &["done: 1 new file"]);
    assert_eq!(made.reads(&made.change, "new.txt"), "a quincunx\n");

    takes_out(&made, &made.change, "a.txt");
    crate::bringing::brings(&made, &made.change, "a.txt", "another\n");
    let run = here(&made, &["rm", "a.txt"]);
    says(&run, 0, &["let go   a.txt", "goes on taking out the file that the project has at a.txt", "For later no line brings that a.txt back in"]);
    let after = document(&made);
    assert!(after.removed.len() == 1 && after.added.iter().all(|added| added.path == "new.txt"), "{after:?}");
    says(&here(&made, &["rm", "a.txt"]), 0, &["unchanged", "held     a.txt"]);
}

/// A file goes and a folder comes in its place; the line that took the file out finds that
/// done, and says that the folder is none of it.
#[test]
fn a_folder_in_the_place_of_a_file_that_went_is_told_apart_from_it() {
    let made = in_the_folder();
    says(&here(&made, &["rm", "a.txt"]), 0, &["done: 1 file taken out"]);
    fs::remove_file(made.folder.join("a.txt")).unwrap();
    fs::create_dir(made.folder.join("a.txt")).unwrap();
    fs::write(made.folder.join("a.txt/in.txt"), "x\n").unwrap();
    says(&here(&made, &["import", "a.txt/in.txt"]), 0, &["done: 1 new file"]);
    let again = here(&made, &["rm", "a.txt"]);
    says(&again, 0, &["unchanged", "In the place of a.txt the change has a folder by now", "not taken out by this line"]);
    assert!(!again.err.contains("Later: "), "{again:?}");
    says(&here(&made, &["rm", "a.txt/in.txt"]), 0, &["let go   a.txt/in.txt"]);
}

/// Everything that stops a line, each told by its path, with nothing of the line taken out.
#[test]
fn what_is_not_there_stops_the_whole_line() {
    let stand = crate::import::Stand::new();
    let folder = stand.folder("project", &[("a.txt", b"one\n"), ("src/b.txt", b"two\n"), ("src/c.txt", b"three\n")]);
    symlink("a.txt", folder.join("link")).unwrap();
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let change = crate::change::begun(&crate::change::new(&stand, &["--hidden", "-m", "x", "--tree", &project]));
    let made = Made { stand, folder, project, change };
    let stood = head(&made.stand);
    let none = here(&made, &["rm", "a.txt"]);
    says(&none, 3, &["no change is open in this folder", &format!("{}  x", made.change), "skep rm a.txt --change <change>", "skep change new --hidden"]);
    says(&skep(&["rm", "a.txt", "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], None), 3, &["no change is named", "Nothing was written."]);
    let on = |args: &[&str]| here(&made, &[args, &["--change", &made.change]].concat());
    fs::write(made.folder.join("only.txt"), "mine\n").unwrap();
    for (path, words) in [
        ("nowhere.txt", &["neither the project nor the change"][..]),
        ("only.txt", &["it is yours alone"]),
        ("A.TXT", &["Another path comes near: a.txt"]),
        ("src", &["it is a folder, with 2 paths beneath it", "name the files"]),
        ("src/", &["it is a folder"]),
        (".", &["it is a folder"]),
        ("link", &["it is a symlink, to a.txt"]),
        ("src/b.txt/", &["is typed with no `/` at its end"]),
    ] {
        let run = on(&["rm", "a.txt", path]);
        says(&run, 3, &[words, &["nothing was taken out:", "Nothing was written. What else the line names is taken out once it names none of these."]].concat());
        assert!(run.out.is_empty(), "{run:?}");
    }
    let told = document_of(&on(&["rm", "nowhere.txt", "src", "a.txt", "--json"]));
    assert_eq!((&told["outcome"], told["stopped_by"].as_array().map(Vec::len), &told["stopped_by"][1]["is"]), (&Value::from("refused"), Some(2), &Value::from("folder")));
    for (args, words) in [(&["rm"][..], "<path> is required"), (&["rm", "1.0.1.0.64"], "reads as an address"), (&["rm", "-r", "src"], "unknown argument"), (&["rm", "/a.txt"], "opens with `/`")] {
        let run = on(args);
        assert!(run.code == 2 && run.err.contains(words), "{args:?}: {run:?}");
    }
    says(&on(&["rm", "../a.txt"]), 3, &["leads out of"]);
    assert!(!document(&made).has_paths() && head(&made.stand) == stood);

    // A path that only a later state has is told as one, with the line that moves the change.
    made.stand.asked(|board, token| later_state(&made.stand.store, board, token, &made.project, None));
    says(&on(&["rm", "a.txt"]), 0, &["has a later state by now"]);
}

/// Ends the run ahead of its write, and behind it with the answer lost once and for good: the
/// files are out, or none is; the same line ends right; and an answer lost once is no loss.
#[test]
fn a_stop_at_the_write_leaves_all_or_nothing() {
    let made = Made::new();
    for (lost_answer, for_good) in [(false, true), (true, false), (true, true)] {
        let change = made.another();
        says(&made.edit(&change, "a.txt", "red", "blue"), 0, &[]);
        let mut met = 0;
        made.stand.under(move |_, body| {
            met += usize::from(is_a_write(body));
            match met {
                0 => Passing::On,
                1 if lost_answer && is_a_write(body) => Passing::AnswerLost,
                _ if for_good => Passing::Lost,
                _ => Passing::On,
            }
        });
        let run = made.on(&change, &["rm", "a.txt", "src/b.txt"]);
        made.stand.under(|_, _| Passing::On);
        let is_out = || made.stand.asked(|board, token| read(&Reader::new(board, Some(token)), &change).unwrap().document().removed.len());
        assert_eq!(is_out(), if lost_answer { 2 } else { 0 }, "{run:?}");
        if for_good {
            assert!([3, 4].contains(&run.code) && run.out.is_empty(), "{run:?}");
            if lost_answer {
                assert!(run.err.contains("is not known") && !run.err.contains("Nothing was written"), "{run:?}");
            }
        } else {
            says(&run, 0, &["done: 2 files taken out"]);
        }
        let again = made.on(&change, &["rm", "a.txt", "src/b.txt"]);
        says(&again, 0, &[if lost_answer { "unchanged" } else { "done: 2 files" }]);
        assert!(is_out() == 2 && made.is_whole(&change), "{again:?}");
        says(&typed(&line(&again, "restore"), made.stand.dir.path(), &[]), 0, &[]);
        assert_eq!(made.reads(&change, "a.txt"), A.replace("red", "blue"));
    }
}

/// Two runs at one moment: of one path both end well, and it is out once; an edit of it
/// beside its removal leaves the change whole, whichever came first.
#[test]
fn two_runs_at_one_moment_take_a_path_out_once() {
    let made = Made::new();
    for other in [&["rm", "a.txt"][..], &["rm", "src/b.txt"], &["edit-text", "a.txt", "--old", "red", "--new", "blue"]] {
        let change = made.another();
        let barrier = Barrier::new(2);
        let run = |args: &[&str]| {
            barrier.wait();
            made.on(&change, args)
        };
        let (one, two) = std::thread::scope(|scope| {
            let (one, two) = (scope.spawn(|| run(&["rm", "a.txt"])), scope.spawn(|| run(other)));
            (one.join().unwrap(), two.join().unwrap())
        });
        assert_eq!(one.code, 0, "{one:?} {two:?}");
        assert!(two.code == 0 || other[0] == "edit-text", "{one:?} {two:?}");
        let document = made.stand.asked(|board, token| read(&Reader::new(board, Some(token)), &change).unwrap().document().clone());
        assert_eq!(document.removed.len(), if other[1] == "src/b.txt" { 2 } else { 1 }, "{document:?}");
        assert!(made.is_whole(&change) && document.files.is_empty(), "{document:?}");
    }
}

/// A file that the change had brought in and that another run brings in anew ahead of the
/// write is not the one that was asked for, and stays.
#[test]
fn a_path_that_another_run_took_meanwhile_is_left_to_it() {
    let made = Made::new();
    let old = crate::bringing::brings(&made, &made.change, "new.txt", "old\n");
    let new = crate::bringing::brings(&made, &made.change, "spare.txt", "new\n");
    let both = document(&made);
    let only = |draft: &str, path: &str| both.added.iter().filter(|added| added.draft == draft).cloned().map(|added| Added { path: path.to_string(), ..added }).collect::<Vec<_>>();
    sets(&made, &made.change, |document| document.added = only(&old, "new.txt"));
    let (found, asked_for) = made.stand.asked(|board, token| {
        let mut reader = Reader::new(board, Some(token));
        let kept = read(&reader, &made.change).unwrap();
        let found = reader.at_address(&kept.document().state).unwrap();
        let goes = weigh(&kept, &found, &laid(kept.document(), &found).unwrap(), None, "new.txt");
        assert!(matches!(&goes, Goes::LetGo { added, .. } if added.draft == old), "{goes:?}");
        (found, vec![("new.txt".to_string(), goes)])
    });
    sets(&made, &made.change, |document| document.added = only(&new, "new.txt"));
    let stood = head(&made.stand);
    let went = made.stand.asked(|board, token| put(board, token, &Reader::new(board, Some(token)), &made.change, &found, &asked_for));
    assert_eq!(went, Err(Why::Overtaken("new.txt".to_string())));
    assert_eq!((head(&made.stand), document(&made).added[0].draft.as_str()), (stood, new.as_str()));
    // Let go by the other run, it is out, and nothing is left to write.
    sets(&made, &made.change, |document| document.added.clear());
    let went = made.stand.asked(|board, token| put(board, token, &Reader::new(board, Some(token)), &made.change, &found, &asked_for)).unwrap();
    assert_eq!((went.gone, went.back), (vec!["new.txt".to_string()], None));
}

/// What an export does with each file of the folder: one that stands as skep wrote it goes;
/// one that somebody edited is kept and named; the person's own stays, here, and where
/// another folder's export had written it that one goes.
#[test]
fn an_export_takes_out_what_skep_wrote_and_nothing_else() {
    let made = in_the_folder();
    fs::write(made.folder.join("mine.txt"), "my own\n").unwrap();
    says(&here(&made, &["import", "mine.txt"]), 0, &[]);
    let other = made.stand.dir.path().join("other");
    says(&skep(&["export", &made.project, s(&other), "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], None), 0, &[]);
    let there = |args: &[&str]| skep_in(&other, &[args, &["--dir", s(&made.stand.store)]].concat(), &[], None);
    says(&there(&["export", "--change", &made.change]), 0, &[]);
    assert!(other.join("mine.txt").exists());
    fs::write(made.folder.join("src/b.txt"), "edited by hand\n").unwrap();
    let run = here(&made, &["rm", "src/b.txt", "src/c.txt", "mine.txt"]);
    says(&run, 0, &["No file of this folder was touched: src/c.txt stands here as it was", "what stands at src/b.txt is not as the project has it there", "it moves it aside, and names where it then is"]);
    // Made by hand where skep's own was.
    fs::write(made.folder.join("src/c.txt"), "by hand\n").unwrap();
    let run = here(&made, &["export"]);
    says(&run, 0, &["takes out src/b.txt, src/c.txt", "Set aside: src/b.txt", "Set aside: src/c.txt", "mine.txt stays as it stands"]);
    for (path, words) in [("src/b.txt", "edited by hand\n"), ("src/c.txt", "by hand\n")] {
        let aside = run.out.lines().find(|row| row.starts_with(&format!("set aside  {path}"))).and_then(|row| row.split_whitespace().last()).expect("a row");
        assert_eq!((fs::read_to_string(made.folder.join(aside)).unwrap().as_str(), made.folder.join(path).exists()), (words, false));
    }
    assert_eq!(fs::read_to_string(made.folder.join("mine.txt")).unwrap(), "my own\n");
    says(&there(&["export"]), 0, &["Removed: 3 paths"]);
    assert!(!other.join("mine.txt").exists() && !other.join("src").exists());
    // Put there by hand once it is out, it is nobody's but the person's.
    fs::create_dir_all(made.folder.join("src")).unwrap();
    fs::write(made.folder.join("src/c.txt"), "first\nsecond\nthird\n").unwrap();
    says(&here(&made, &["export"]), 0, &[]);
    assert!(made.folder.join("src/c.txt").exists());
    says(&here(&made, &["import", "src/c.txt"]), 0, &["back   src/c.txt"]);
    says(&here(&made, &["export"]), 0, &[]);
    assert_eq!(fs::read_to_string(made.folder.join("src/c.txt")).unwrap(), "first\nsecond\nthird\n");
}

/// A seal that stands is told of ahead of the write; where nothing is left in the change it is
/// said that none can follow it.
#[test]
fn a_seal_from_before_is_told_of_ahead_of_the_write() {
    let made = in_the_folder();
    says(&here(&made, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]), 0, &[]);
    let digest = document_of(&here(&made, &["seal", "-m", "x", "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    says(&here(&made, &["seal", "-m", "x", &format!("--yes={digest}")]), 0, &[]);
    let run = here(&made, &["rm", "a.txt"]);
    says(&run, 0, &["The change was handed in before", "That seal does not hold what this line does", "the change has to be handed in again"]);
    assert!(run.err.find("That seal does not hold").unwrap() < run.err.find("This was done as the account").unwrap(), "{run:?}");
    says(&typed(&line(&run, "restore"), &made.folder, &[]), 0, &[]);
    sets(&made, &made.change, |document| document.files.clear());
    crate::bringing::brings(&made, &made.change, "new.txt", "x\n");
    says(&here(&made, &["rm", "new.txt"]), 0, &["This leaves nothing in the change, so no new seal can be made of it", "Nothing is left in the change."]);
}

/// Each link on a file that goes is named, and none of those by which skep itself keeps the
/// project.
#[test]
fn the_links_that_are_left_are_named() {
    let made = Made::new();
    let quiet = made.on(&made.change, &["rm", "src/b.txt"]);
    says(&quiet, 0, &[]);
    assert!(!quiet.err.contains(" left, where no path"), "{quiet:?}");
    let version = made.file("a.txt").version.unwrap();
    let link = made.stand.asked(|board, token| {
        let note = asked(board, Some(token), &frames::create_document("1.0.1", false, None))["addr"].as_str().unwrap().to_string();
        inserted(board, token, &note, "who painted it?\n");
        asked(board, Some(token), &frames::make_link(&note, &[&format!("{note}.0.1.1")], &[&version], frames::T_COMMENT, None))["addr"].as_str().unwrap().to_string()
    });
    let run = made.on(&made.change, &["rm", "a.txt"]);
    says(&run, 0, &[&format!("On a.txt 1 link is left, where no path of the project leads once the change lands: {link}.")]);
    assert_eq!(document_of(&made.on(&made.change, &["rm", "a.txt", "--json"]))["links_left"], serde_json::json!([link]));
}
