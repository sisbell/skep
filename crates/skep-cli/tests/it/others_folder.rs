//! A LINE TYPED IN THE FOLDER OF ANOTHER BOARD, one that stood at the same address before
//! this one was made (TREE-RECORD-1584, TREE-RECORD-1774), through the binary: EACH COMMAND
//! that goes by the folder's record is refused, where the change that the record names has the
//! address of another change here, with one read of the board and nothing written; A LINE THAT
//! NAMES ITS PROJECT AND ITS CHANGE itself answers as from any other folder; A BOARD THAT
//! DOES NOT TELL ITS CHAIN is not taken for the folder's; and IN THE FOLDER OF THIS BOARD a
//! line costs one request more at most.

use std::fs;
use std::sync::{Arc, Mutex};

use serde_json::json;
use skep_client::board::HEAD_MEMBER_1;
use skep_client::tree::record::own;

use crate::bringing::here;
use crate::change::{begun, head, new, publishes};
use crate::changing::Made;
use crate::common::{s, skep_in, tree, Passing, Run};
use crate::import::{document_of, Stand};

/// A project with a change that edits a.txt and a folder in that change, whose record then
/// names another board at the same address; with what the board is asked for from then on.
fn made_again() -> (Made, Arc<Mutex<Vec<String>>>) {
    let made = Made::new();
    assert_eq!(made.edit(&made.change, "a.txt", "red", "blue").code, 0);
    assert_eq!(here(&made, &["export", "--change", &made.change]).code, 0);
    fs::write(made.folder.join("new.txt"), "a new file\n").unwrap();
    of_another_board(&made);
    let asked = counted(&made);
    (made, asked)
}

fn of_another_board(made: &Made) {
    let config = made.folder.join(".skep-folder/config");
    let text = fs::read_to_string(&config).unwrap();
    let chain = own(&made.folder).unwrap().unwrap().chain;
    fs::write(&config, text.replace(&chain, &"cd".repeat(32))).unwrap();
}

/// Each request from here on, by its body.
fn counted(made: &Made) -> Arc<Mutex<Vec<String>>> {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&asked);
    made.stand.under(move |line, body| {
        kept.lock().unwrap().push(format!("{line} {}", String::from_utf8_lossy(body)));
        Passing::On
    });
    asked
}

fn taken(asked: &Mutex<Vec<String>>) -> Vec<String> {
    std::mem::take(&mut *asked.lock().unwrap())
}

/// What `run` lacks of the refusal of another board's folder.
fn lacks(made: &Made, run: &Run) -> Vec<String> {
    let at = &made.stand.at;
    let words = [
        "is the working folder of ",
        " on another board, ",
        "made at the same address before this one was",
        "its files are left alone",
        "Export into a new folder",
        &format!("`skep export <project> <a new folder> --board {at} "),
        &format!("`skep export --change <change> --board {at} "),
    ];
    let missing = words.into_iter().filter(|words| !run.err.contains(words)).map(str::to_string);
    (run.code != 3).then(|| format!("it ends {}", run.code)).into_iter().chain(missing).collect()
}

#[track_caller]
fn is_refused(made: &Made, run: &Run) {
    assert_eq!(lacks(made, run), Vec::<String>::new(), "{run:?}");
}

/// Each command that goes by the record. Where the line is on an address alone, that address
/// was had in this folder, so it is taken for one of the board's that is gone.
#[test]
fn no_command_goes_by_the_record_of_another_boards_folder() {
    let (made, asked) = made_again();
    let (draft, file) = (made.draft(&made.change, "a.txt"), made.file("a.txt"));
    let (stood, files) = (head(&made.stand), tree(&made.folder));
    taken(&asked);
    let (change, version) = (made.change.as_str(), file.version.as_deref().unwrap());
    let (seal, read) = (format!("{change}.1"), format!("--read={}", "ab".repeat(32)));
    let lines: Vec<Vec<&str>> = vec![
        vec!["edit-text", "a.txt", "--old", "grey", "--new", "green"],
        vec!["diff"],
        vec!["diff", "a.txt"],
        vec!["seal", "-m", "x"],
        vec!["seal", "-m", "x", "--dry-run"],
        vec!["change", "mend"],
        vec!["change", "update"],
        vec!["change", "show"],
        vec!["change", "new", "--hidden", "-m", "x"],
        vec!["rm", "a.txt"],
        vec!["import", "new.txt"],
        vec!["list-tree"],
        vec!["read-lines", "a.txt"],
        vec!["search-text", "red"],
        vec!["to-git", "--branch", "landed"],
        vec!["restore", &draft, "--at", "1"],
        vec!["edit-text", &draft, "--old", "grey", "--new", "green"],
        vec!["diff", &draft],
        vec!["read-lines", version],
        vec!["change", "show", &seal],
        vec!["judge", &seal, "--accept", "-m", "x", &read],
        vec!["land", &seal],
        vec!["share", "--doc", &draft, "--to", "1.0.1.1"],
        vec!["merge", "--doc", &draft, "--alternative", &draft, "--kind", version, "--publish"],
        vec!["export"],
        vec!["export", "--change", change],
    ];
    // Each is told of by itself.
    let mut faults = Vec::new();
    for line in &lines {
        let lacks = lacks(&made, &here(&made, line));
        let asked = taken(&asked);
        if !lacks.is_empty() || asked.len() != 1 || !asked[0].contains(HEAD_MEMBER_1) {
            faults.push(format!("{line:?}: {lacks:?}, by {} requests", asked.len()));
        }
    }
    assert!(faults.is_empty(), "each is refused by one read, of whose board this is:\n{}", faults.join("\n"));
    assert_eq!(head(&made.stand), stood, "nothing was written on the board");
    assert!(tree(&made.folder) == files, "and nothing in the folder");

    // A program is told so too; and the person that the record names is none here.
    let told = document_of(&here(&made, &["diff", "--json"]));
    assert_eq!((&told["outcome"], &told["is"]), (&json!("refused"), &json!("another_boards_folder")), "{told}");
    let run = here(&made, &["diff"]);
    assert!(!run.err.contains("--principal"), "{}", run.err);
}

/// A line that names its project and its change answers as from any other folder, whoever the
/// record names; one on an address does where it names the board too; and one that brings in
/// a file of the folder is refused whatever it names.
#[test]
fn a_line_that_names_what_it_is_on_needs_nothing_of_the_folder() {
    let (made, _) = made_again();
    let config = made.folder.join(".skep-folder/config");
    let text = fs::read_to_string(&config).unwrap();
    assert!(text.contains("\"principal\":1"), "{text}");
    fs::write(&config, text.replace("\"principal\":1", "\"principal\":9")).unwrap();
    let files = tree(&made.folder);
    let named = ["--change", made.change.as_str(), "--tree", made.project.as_str()];
    for line in [vec!["diff"], vec!["read-lines", "a.txt"], vec!["search-text", "door"], vec!["change", "mend"], vec!["seal", "-m", "x", "--dry-run"]] {
        let (run, outside) = (here(&made, &[&line[..], &named].concat()), made.on(&made.change, &line));
        assert!(run.code == outside.code && run.out == outside.out && !run.out.is_empty(), "{line:?}: {run:?}\n{outside:?}");
        assert!(run.err.contains("made at the same address before this one was") && run.err.contains("read as outside of that folder"), "{line:?}: {}", run.err);
    }
    let run = here(&made, &[&["edit-text", "a.txt", "--old", "grey", "--new", "green"][..], &named].concat());
    assert_eq!(run.code, 0, "{run:?}");
    assert!(made.reads(&made.change, "a.txt").contains("two green walls"));
    assert_eq!(here(&made, &["list-tree", &made.project]).code, 0);

    let draft = made.draft(&made.change, "a.txt");
    let by_the_board = here(&made, &["diff", &draft, "--board", &made.stand.at]);
    assert_eq!(by_the_board.code, 0, "{by_the_board:?}");
    let (at, as_of) = (head(&made.stand).to_string(), (head(&made.stand) + 1).to_string());
    let past = here(&made, &["restore", &draft, "--at", &at, "--as-of", &as_of, "--board", &made.stand.at]);
    assert!(past.err.contains("This line names the board, and goes by the line"), "{past:?}");

    // The list is what one types there to find the projects of the new board.
    let listed = here(&made, &["trees"]);
    assert!(listed.code == 0 && listed.out.contains(&made.project) && listed.err.contains("on another board"), "{listed:?}");

    let stood = head(&made.stand);
    is_refused(&made, &here(&made, &["import", "new.txt", "--change", &made.change]));
    is_refused(&made, &skep_in(made.stand.dir.path(), &["import", s(&made.folder.join("new.txt")), "--change", &made.change, "--dir", s(&made.stand.store)], &[], None));
    assert_eq!(head(&made.stand), stood);
    assert!(tree(&made.folder) == files, "no file of the folder is another");
}

/// A second board, with a project and a change of its own at the very addresses of the first
/// one's: the folder that the first wrote says nothing there, and brings nothing in by an
/// import of the folder either, whichever kind it names. In a folder that the second wrote
/// each line works.
#[test]
fn a_board_that_was_made_anew_is_not_written_in_from_an_old_folder() {
    let before = Stand::of_its_own();
    let after = before.another();
    let begins = |stand: &Stand, text: &[u8]| {
        let folder = stand.folder("project", &[("a.txt", text)]);
        let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
        let change = begun(&new(stand, &["--hidden", "-m", "x", "--tree", &project]));
        assert_eq!(skep_in(&folder, &["export", "--change", &change, "--dir", s(&stand.store)], &[], None).code, 0);
        (folder, project, change)
    };
    let (old, project, change) = begins(&before, b"what the old board held\n");
    let (fresh, same, other) = begins(&after, b"what somebody else wrote\n");
    assert_eq!((&project, &change), (&same, &other), "the premise: the same addresses on both");
    // The second stands at the address of the first from here on.
    let config = old.join(".skep-folder/config");
    fs::write(&config, fs::read_to_string(&config).unwrap().replace(&before.at, &after.at)).unwrap();
    let (stood, files) = (head(&after), tree(&old));
    let typed = |at: &std::path::Path, line: &[&str]| skep_in(at, &[line, &["--dir", s(&after.store)]].concat(), &[], None);
    for line in [&["edit-text", "a.txt", "--old", "what", "--new", "WHAT"][..], &["diff"], &["read-lines", "a.txt"], &["seal", "-m", "x", "--dry-run"]] {
        let run = typed(&old, line);
        assert!(run.code == 3 && run.err.contains("made at the same address before this one was") && !run.out.contains("somebody else"), "{line:?}: {run:?}");
    }
    for line in [&["import", "."][..], &["import", ".", "-n"], &["import", ".", "--published"], &["import", ".", "--private"], &["import", ".", "--continue"]] {
        let run = typed(&old, line);
        assert!(run.code == 3 && run.err.contains("on another board"), "{line:?}: {run:?}");
    }
    let given_up = typed(&old, &["import", ".", "--abandon"]);
    assert!(given_up.code != 0, "{given_up:?}");
    assert_eq!(head(&after), stood, "nothing was written on the board");
    assert!(tree(&old) == files, "and nothing in the folder");

    assert_eq!(typed(&fresh, &["edit-text", "a.txt", "--old", "what", "--new", "WHAT"]).code, 0);
    let read = typed(&fresh, &["read-lines", "a.txt"]);
    assert!(read.code == 0 && read.out.contains("WHAT somebody else wrote"), "{read:?}");
}

/// A board that gives no chain, one that fails on that read and one that does not answer it:
/// whether the folder is its own is not told, and nothing else is asked. A line that names
/// all it is on stops too.
#[test]
fn a_board_that_does_not_tell_its_chain_is_not_taken_for_the_folders() {
    let made = Made::new();
    assert_eq!(here(&made, &["export", "--change", &made.change]).code, 0);
    let named = ["diff", "--change", &made.change, "--tree", &made.project];
    let others = Arc::new(Mutex::new(0));
    type Gives = fn() -> Passing;
    let none: Gives = || Passing::Answered(200, r#"{"resp":"delivery","items":[]}"#.to_string());
    let fails: Gives = || Passing::Answered(500, r#"{"error":"broken"}"#.to_string());
    for (gives, code, why) in [(none, 3, "gives no chain"), (fails, 4, "the board failed on a request"), (|| Passing::Lost, 4, "no whole answer came")] {
        let count = Arc::clone(&others);
        made.stand.under(move |_, body| {
            if String::from_utf8_lossy(body).contains(HEAD_MEMBER_1) {
                return gives();
            }
            *count.lock().unwrap() += 1;
            Passing::On
        });
        for line in [&["edit-text", "a.txt", "--old", "red", "--new", "blue"][..], &["list-tree"], &["restore", "1.0.1.0.64", "--at", "1"], &["trees"], &named] {
            let run = here(&made, line);
            assert!(run.code == code && run.err.contains(why) && run.err.contains("could not be told"), "{line:?}: {run:?}");
        }
        let run = here(&made, &["export"]);
        // An export ends by its library's exits.
        assert!(run.code != 0 && run.err.contains("could not be told"), "{run:?}");
        assert_eq!(*others.lock().unwrap(), 0, "{why}");
    }
}

/// An edit in the folder of this board asks the board for no more than one thing beside what
/// the same line asks from outside.
#[test]
fn in_the_folder_of_this_board_a_line_costs_one_request_more_at_most() {
    let made = Made::new();
    assert_eq!(here(&made, &["export", "--change", &made.change]).code, 0);
    let asked = counted(&made);
    for line in [&["edit-text", "a.txt", "--old", "red", "--new", "blue"][..], &["diff"], &["seal", "-m", "x", "--dry-run"]] {
        // The first edit makes a draft, which the second finds.
        let _ = made.edit(&made.change, "a.txt", "grey", "green");
        taken(&asked);
        let within = here(&made, line);
        let within = (within.code, taken(&asked));
        println!("{line:?}: {} requests", within.1.len());
        let whose = within.1.iter().filter(|one| one.contains(HEAD_MEMBER_1)).count();
        assert!(within.0 == 0 && whose <= 1, "{line:?}: {whose} of {:?}", within.1);
    }
}
