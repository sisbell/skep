//! THE FOLDER THAT A PROJECT WAS MADE OF, ONCE CHANGES HAVE LANDED IN THE PROJECT: the line
//! that imported it still finds the project, with skep's record in the folder and without it
//! (TREE-RECORD-1837), and plans no second one, which would publish every word again for
//! good. What it says of the files is true of a project that moved on: one that only the
//! project changed is behind it and no edit, one that is as it landed is as the project has
//! it, and one that is neither is named (TREE-RECORD-1141, TREE-RECORD-1626, TREE-RECORD-1628).
//! An export after it brings what landed and loses no edit. Each landing is written by hand.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::change::{begun, head, new, publishes};
use crate::common::{s, skep, Run};
use crate::import::{committed, document_of, git, Stand};
use crate::landed::{hands_in, lands};

const FILES: [(&str, &[u8]); 3] = [("a.txt", b"red\ngreen\nblue\n"), ("b.txt", b"b\n"), ("src/c.txt", b"c\n")];

/// A project that was published of a folder under a name, and what it has come to.
struct Made {
    stand: Stand,
    folder: PathBuf,
    project: String,
    /// The text of `a.txt` in each state.
    texts: Vec<String>,
}

const NAMED: [&str; 3] = ["--published", "--name", "Mine"];

impl Made {
    fn new() -> Made {
        let stand = Stand::new();
        let folder = stand.folder("project", &FILES);
        let project = publishes(&stand.at, &stand.store, &[s(&folder), "--name", "Mine"]);
        Made { stand, folder, project, texts: vec!["red\ngreen\nblue\n".to_string()] }
    }

    /// Lands a change of `a.txt`, `from` of which becomes `to`: the new state.
    fn lands(&mut self, from: &str, to: &str) -> String {
        let change = begun(&new(&self.stand, &["--hidden", "-m", "A change", "--tree", &self.project]));
        let (seal, _) = hands_in(&self.stand, &change, "a.txt", from, to);
        self.texts.push(self.texts.last().unwrap().replace(from, to));
        lands(&self.stand, &self.project, &seal)
    }

    fn record(&self) -> PathBuf {
        self.folder.join(".skep-folder")
    }

    /// Puts skep's record in the folder aside, for [`Made::back`] to lay there again.
    fn without_its_record(&self) {
        let _ = fs::remove_dir_all(self.record());
    }

    /// Keeps what the folder's record is now, under `name`.
    fn kept(&self, name: &str) -> PathBuf {
        let kept = self.folder.with_file_name(name);
        let _ = fs::remove_dir_all(&kept);
        copies(&self.record(), &kept);
        kept
    }

    fn back(&self, kept: &Path) {
        self.without_its_record();
        copies(kept, &self.record());
    }

    fn puts(&self, text: &str) {
        fs::write(self.folder.join("a.txt"), text).unwrap();
    }

    fn has(&self, path: &str) -> String {
        fs::read_to_string(self.folder.join(path)).unwrap()
    }

    /// What the line comes to, as its words and as its document: one project stands, whatever
    /// it says, and nothing is written on the board.
    #[track_caller]
    fn line(&self, args: &[&str]) -> (Run, Value) {
        let (line, at, kept) = ([&[s(&self.folder)], args].concat(), head(&self.stand), self.record().exists().then(|| self.kept("met")));
        let read = document_of(&self.stand.import(&[&line[..], &["--json"]].concat()));
        // The second run meets what the first one met.
        self.without_its_record();
        kept.iter().for_each(|kept| self.back(kept));
        let run = self.stand.import(&line);
        assert_eq!(read["tree"], json!(self.project), "{args:?}: {run:?}");
        assert!(run.err.contains(&self.project) && !run.err.contains("would be published") && read.get("digest").is_none(), "{args:?}: {run:?}");
        assert_eq!(head(&self.stand), at, "{args:?}");
        assert_eq!(read["snapshot"]["address"], json!(self.newest()), "{args:?}");
        (run, read)
    }

    fn newest(&self) -> String {
        self.stand.asked(|board, _| skep_client::tree::read::Reader::new(board, None).current(&self.project).unwrap().acted.snapshot)
    }

    fn exports(&self) -> Run {
        self.stand.export(&[&self.project, s(&self.folder)])
    }
}

/// Copies a folder whole.
fn copies(from: &Path, to: &Path) {
    assert!(std::process::Command::new("cp").arg("-R").arg(from).arg(to).status().unwrap().success());
}

/// The lines that a person types over the folder: the one that made the project, the one
/// with no kind, and the plan of each.
fn lines() -> [Vec<&'static str>; 4] {
    [NAMED.to_vec(), [&NAMED[..], &["--dry-run"]].concat(), vec![], vec!["--dry-run"]]
}

const AS_IT_HAS_IT: &str = "Every file here is as the project has it.";

/// AFTER ONE LANDING AND AFTER TWO EACH LINE FINDS THE PROJECT, and says what is so of files
/// as they were imported, as they landed, and as somebody edited them, with the folder's
/// record there and gone. Then the export brings what landed to a file that nobody touched,
/// and keeps an edit.
#[test]
fn the_line_that_imported_a_folder_finds_its_project_behind_each_landing() {
    let mut made = Made::new();
    let imported = made.kept("imported");
    for (landing, (from, to)) in [("green", "yellow"), ("blue", "black")].into_iter().enumerate() {
        made.lands(from, to);
        let (first, newest) = (made.texts[0].clone(), made.texts.last().unwrap().clone());
        for args in lines() {
            for recorded in [true, false] {
                let what = format!("landing {landing}, {args:?}, its record there: {recorded}");
                let begins = || if recorded { made.back(&imported) } else { made.without_its_record() };

                // As they were imported: behind, and nobody's edit.
                made.puts(&first);
                begins();
                let (run, read) = made.line(&args);
                assert_eq!((run.code, &read["outcome"], &read["ending"]), (0, &json!("unchanged"), &json!("unchanged")), "{what}: {run:?}");
                assert_eq!((&read["differing_files"], &read["since"], &read["behind_files"]), (&json!([]), &Value::Null, &json!([{"path": "a.txt", "is": "newer"}])), "{what}");
                assert!(run.err.contains("Not edited here, and behind the project, which has a newer version by what has landed in it since: a.txt.") && run.err.contains(&format!("skep export {} ", made.project)), "{what}: {}", run.err);
                assert!(!run.err.contains(AS_IT_HAS_IT) && !run.err.contains("Edited here") && run.err.contains("Every other file here is as the project has it."), "{what}: {}", run.err);

                // As they landed: as the project has it.
                made.puts(&newest);
                begins();
                let (run, read) = made.line(&args);
                assert_eq!((run.code, &read["ending"], &read["differing_files"]), (0, &json!("unchanged"), &json!([])), "{what}: {run:?}");
                assert!(run.err.contains(AS_IT_HAS_IT) && read.get("behind_files").is_none(), "{what}: {}", run.err);

                // Edited: the one that landed and one that did not, each told as it is.
                made.puts("mine\n");
                fs::write(made.folder.join("b.txt"), "mine too\n").unwrap();
                begins();
                let (run, read) = made.line(&args);
                assert_eq!((run.code, &read["ending"], &read["differing_files"]), (3, &json!("refused"), &json!(["a.txt", "b.txt"])), "{what}: {run:?}");
                assert!(run.err.contains("Changed in the project by what has landed in it since, and here neither as skep knew them nor as the project has them now: a.txt (changed).") && run.err.contains("since the import read them: b.txt (changed). The project has them as they were."), "{what}: {}", run.err);
                assert!(read.get("behind_files").is_none(), "{what}");
                assert!(run.err.contains("What brings that into the project is a change made in skep that lands") && run.err.contains("This build lands changed words of text files that stand in the project, and nothing else") && !run.err.contains("does not have yet"), "{what}: {}", run.err);
                fs::write(made.folder.join("b.txt"), "b\n").unwrap();

                // No line wrote a file, and a plan wrote no record.
                assert_eq!((made.has("a.txt"), made.record().exists()), ("mine\n".to_string(), recorded || !args.contains(&"--dry-run")), "{what}");
            }
        }

        // The record that a lost one is written again as, and the export behind it.
        for args in [&NAMED[..], &[]] {
            for (stands, comes_to) in [(&first, 0), (&newest, 0), (&"mine\n".to_string(), 3)] {
                made.puts(stands);
                made.without_its_record();
                assert_eq!(made.stand.import(&[&[s(&made.folder)], args].concat()).code, comes_to);
                let (again, _) = made.line(args);
                assert_eq!(again.code, comes_to, "what the record says now is the same: {again:?}");
                let run = made.exports();
                assert_eq!((run.code, made.has("a.txt")), (0, newest.clone()), "landing {landing}, over {stands:?}: {run:?}");
                // An edit is set aside whole, and nothing else is.
                let kept = made.record().join("aside");
                assert_eq!((run.out.contains("set aside"), kept.exists() && is_kept(&kept, "mine\n")), (comes_to == 3, comes_to == 3), "{run:?}");
                let (run, _) = made.line(args);
                assert!(run.code == 0 && run.err.contains(AS_IT_HAS_IT), "{run:?}");
            }
        }
    }
    assert_eq!(made.stand.asked(|board, token| skep_client::tree::home::trees(&skep_client::tree::read::Reader::new(board, Some(token)), "1.0.1").unwrap().len()), 1);
}

/// Whether the file at `at`, or one beneath it, holds `text`.
fn is_kept(at: &Path, text: &str) -> bool {
    if at.is_dir() { fs::read_dir(at).unwrap().any(|kept| is_kept(&kept.unwrap().path(), text)) } else { fs::read_to_string(at).is_ok_and(|kept| kept == text) }
}

/// AN EXPORT BETWEEN TWO LANDINGS IS WHAT THE RECORD SAYS: the folder holds the state between,
/// and the line calls it behind, since skep wrote it. With the record gone nothing here says
/// so, and the file is named as one that is neither; the export behind that keeps it aside.
#[test]
fn a_state_between_two_landings_is_known_by_the_record_alone() {
    let mut made = Made::new();
    made.lands("green", "yellow");
    assert_eq!(made.exports().code, 0);
    // The first export into a folder says what puts a change into the project.
    let anew = made.stand.export(&[&made.project, s(&made.folder.with_file_name("anew"))]);
    assert!(anew.code == 0 && anew.err.contains("Once a judge has said yes to it, `skep land <seal> ") && !anew.err.contains("puts no change into the tree"), "{anew:?}");
    let between = made.has("a.txt");
    assert_eq!(between, made.texts[1]);
    made.lands("blue", "black");
    for args in lines() {
        let (run, read) = made.line(&args);
        assert_eq!((run.code, &read["differing_files"], &read["behind_files"]), (0, &json!([]), &json!([{"path": "a.txt", "is": "newer"}])), "{args:?}: {run:?}");
    }
    // What it was made of, put back by hand, is an edit then.
    made.puts(&made.texts[0]);
    let (run, read) = made.line(&NAMED);
    assert_eq!((run.code, &read["differing_files"]), (3, &json!(["a.txt"])), "{run:?}");

    made.puts(&between);
    made.without_its_record();
    let run = made.stand.import(&[&[s(&made.folder)], &NAMED[..]].concat());
    assert!(run.code == 3 && run.err.contains("neither as skep knew them nor as the project has them now: a.txt (changed)"), "{run:?}");
    assert_eq!((made.exports().code, made.has("a.txt")), (0, made.texts[2].clone()));
    assert!(is_kept(&made.record().join("aside"), &between));
}

/// AN OPTION THAT DIFFERS IS STILL ONE, by what the import was made with and by the label that
/// the project has now: the landing's own record gives neither. A look is refused as before,
/// and a file that is gone, or new, is named.
#[test]
fn the_options_and_the_label_are_the_imports_behind_a_landing() {
    let mut made = Made::new();
    made.lands("green", "yellow");
    for recorded in [true, false] {
        for (args, option) in [(&["--published", "--name", "Another"][..], "--name"), (&["--published", "--name", "Mine", "--exclude", "b.txt"][..], "--exclude")] {
            if !recorded {
                made.without_its_record();
            }
            let (run, read) = made.line(args);
            assert_eq!((run.code, &read["differing_options"], &read["behind_files"]), (3, &json!([option]), &json!([{"path": "a.txt", "is": "newer"}])), "{run:?}");
        }
        if !recorded {
            made.without_its_record();
        }
        let look = made.stand.import(&[s(&made.folder), "--private"]);
        assert!(look.code == 3 && look.err.contains(&made.project) && look.err.contains("so no look at it was made"), "{look:?}");
    }
    made.without_its_record();
    fs::remove_file(made.folder.join("a.txt")).unwrap();
    fs::write(made.folder.join("new.txt"), "new\n").unwrap();
    let (run, read) = made.line(&NAMED);
    assert_eq!((run.code, &read["differing_files"]), (3, &json!(["a.txt", "new.txt"])), "{run:?}");
    assert!(run.err.contains("a.txt (gone)") && run.err.contains("Here, and not in the project: new.txt."), "{}", run.err);
}

/// A COMMIT'S PROJECT IS FOUND BY THE COMMIT behind a landing too, and the line says that its
/// state is a later one.
#[test]
fn the_line_that_published_a_commit_finds_its_project_behind_a_landing() {
    let stand = Stand::new();
    let folder = stand.folder("project", &FILES);
    committed(&folder);
    git(&folder, &["checkout", "-q", "--detach"]);
    let project = publishes(&stand.at, &stand.store, &[s(&folder), "--git", "HEAD"]);
    let before = stand.import(&[s(&folder), "--git", "HEAD", "--published"]);
    assert!(before.code == 0 && !before.err.contains("has landed in it since"), "{before:?}");
    let change = begun(&new(&stand, &["--hidden", "-m", "A change", "--tree", &project]));
    let (seal, _) = hands_in(&stand, &change, "a.txt", "green", "yellow");
    let (state, at) = (lands(&stand, &project, &seal), head(&stand));
    for args in [&["--git", "HEAD", "--published"][..], &["--git", "HEAD", "--published", "--dry-run"]] {
        let run = stand.import(&[&[s(&folder)], args].concat());
        let read = document_of(&stand.import(&[&[s(&folder)], args, &["--json"]].concat()));
        assert_eq!((run.code, &read["tree"], &read["ending"], &read["snapshot"]["address"]), (0, &json!(project), &json!("unchanged"), &json!(state)), "{run:?}");
        assert!(run.err.contains("is published already, as your project") && run.err.contains("What has landed in it since came by no commit."), "{}", run.err);
    }
    let named = stand.import(&[s(&folder), "--git", "HEAD", "--published", "--name", "Another"]);
    assert!(named.code == 3 && named.err.contains("under other options than this line gives: `--name`"), "{named:?}");
    assert_eq!(head(&stand), at);

    // The list of projects tells the newest state, and nothing of a stop.
    let listed = skep(&["trees", "--json", "--board", &stand.at, "--dir", s(&stand.store)], &[], None);
    let rows = serde_json::from_str::<Value>(&listed.out).unwrap()["trees"].clone();
    assert_eq!((rows.as_array().unwrap().len(), &rows[0]["tree"], &rows[0]["snapshot"]["address"], &rows[0]["reached"], &rows[0]["ways"]), (1, &json!(project), &json!(state), &json!("finished"), &Value::Null));
}
