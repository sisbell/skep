//! NEW FILES BROUGHT INTO A CHANGE, through the binary (`skep import <file> ...`;
//! SOURCE-CLIENT-1126, SOURCE-CLIENT-1505 to SOURCE-CLIENT-1513, SOURCE-CLIENT-1534):
//! THE FILES, byte for byte, private, and files of the change like any other from then on;
//! WHAT STOPS A LINE, each told with the act that helps, with the board as it was; A SECRET,
//! told before anything is sent; A STOP AT EACH WRITE, and each answer lost, after which the
//! same line ends right; TWO RUNS AT ONE MOMENT; WHAT AN EXPORT DOES with the person's own
//! file; and WHAT A CHANGE WITH ONE IS REFUSED, by name.

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::sync::Barrier;

use serde_json::Value;
use skep_client::board::{frames, Answer};
use skep_client::change::document::Document;
use skep_client::change::read;
use skep_client::tree::read::Reader;
use skep_client::tree::record::{look, Standing};

use crate::bringing::{here, sets, takes_out};
use crate::change::{head, later_state, publishes};
use crate::changing::Made;
use crate::common::{s, skep, skep_in, Passing, Run};
use crate::import::{a_token, document_of, op_of};

const ONE: &str = "fn main() {\n    println!(\"caf\u{e9}\");\n}\n";

#[track_caller]
fn says(run: &Run, code: i32, words: &[&str]) {
    assert_eq!(run.code, code, "{run:?}");
    let all = format!("{}\n{}", run.out, run.err);
    for words in words {
        assert!(all.contains(words), "`{words}`: {run:?}");
    }
    // No answer names an act that this build does not have.
    for lacks in ["skep mv", "--replace", "--discard", "change use", "change give-up", "skep sync"] {
        assert!(!all.contains(lacks), "`{lacks}`: {run:?}");
    }
}

fn document(made: &Made, change: &str) -> Document {
    made.stand.asked(|board, token| read(&Reader::new(board, Some(token)), change).unwrap().document().clone())
}

/// A project, its folder in the change, and new files there.
fn in_the_folder(files: &[(&str, &[u8])]) -> Made {
    let made = Made::new();
    says(&here(&made, &["export", "--change", &made.change]), 0, &[]);
    for (path, bytes) in files {
        put(&made.folder, path, bytes);
    }
    made
}

fn put(folder: &Path, path: &str, bytes: &[u8]) {
    let at = folder.join(path);
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    fs::write(at, bytes).unwrap();
}

/// Two files, one in a new folder, and an empty one and one that is no UTF-8: each reads back
/// byte for byte, from the change and from a second folder that it is written into; nothing
/// else of the project or the folder is another; and a stranger finds no word. Each is then
/// listed, read, edited and compared as any file of the change.
#[test]
fn new_files_come_into_the_change_and_are_files_of_it_from_then_on() {
    let latin: &[u8] = b"caf\xe9\r\nno end";
    let made = in_the_folder(&[("new.rs", ONE.as_bytes()), ("deep/er/note.txt", b"a quincunx\nsecond\n"), ("empty", b""), ("latin.txt", latin)]);
    let change = made.change.clone();
    let was = crate::common::tree(&made.folder).into_iter().filter(|(path, _)| !path.to_string_lossy().contains(".skep-folder")).collect::<Vec<_>>();
    let (before, project) = (document(&made, &change), made.file("a.txt"));
    let run = here(&made, &["import", "new.rs", "deep/er/note.txt", "empty", "latin.txt", "./new.rs"]);
    says(&run, 0, &["done: 4 new files came into the change", "new    new.rs  ", "All of the change is private still", "this build of skep cannot show, judge or land such a change yet", "imported by your account", "What is typed into the files here from now on is not in the change", "To take it out of the change again: `skep restore "]);
    assert!(run.out.contains(&change) && !run.err.contains("NOT whole"), "{run:?}");
    let after = document(&made, &change);
    assert_eq!(after.added.iter().map(|added| added.path.as_str()).collect::<Vec<_>>(), ["new.rs", "deep/er/note.txt", "empty", "latin.txt"]);
    assert_eq!((&after.files, &after.removed, &after.state, &after.title), (&before.files, &before.removed, &before.state, &before.title));
    // Each word is told as imported, and stands in the draft that the change's title does.
    let staging = after.title.document();
    for (added, bytes) in after.added.iter().zip([ONE.len(), 18, 0, latin.len()]) {
        assert_eq!(added.imported.iter().map(|span| span.width).sum::<u64>(), bytes as u64, "{}", added.path);
        assert!(added.imported.iter().all(|span| span.document() == staging), "{added:?}");
    }
    assert!(made.is_whole(&change) && made.file("a.txt") == project);
    let now = crate::common::tree(&made.folder).into_iter().filter(|(path, _)| !path.to_string_lossy().contains(".skep-folder")).collect::<Vec<_>>();
    assert_eq!(now, was, "no file of the folder is touched");

    assert_eq!((made.reads(&change, "new.rs").as_str(), made.reads(&change, "deep/er/note.txt").as_str()), (ONE, "a quincunx\nsecond\n"));
    says(&here(&made, &["list-tree"]), 0, &["added    new.rs\n", "added    deep/er/note.txt\n"]);
    says(&here(&made, &["diff", "new.rs"]), 0, &["brought in, and the project has no such file", "+1\tfn main() {"]);
    says(&here(&made, &["edit-text", "deep/er/note.txt", "--old", "second", "--new", "2nd"]), 0, &["deep/er/note.txt in the change", "+2\t2nd"]);
    assert!(made.is_whole(&change));
    // A second folder, with no record of an import.
    let other = made.stand.dir.path().join("other");
    says(&skep(&["export", &made.project, s(&other), "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], None), 0, &[]);
    says(&skep_in(&other, &["export", "--change", &change, "--dir", s(&made.stand.store)], &[], None), 0, &["The change brings in"]);
    for (path, bytes) in [("new.rs", ONE.as_bytes()), ("deep/er/note.txt", b"a quincunx\n2nd\n"), ("empty", b""), ("latin.txt", latin)] {
        assert_eq!(fs::read(other.join(path)).unwrap(), bytes, "{path}");
    }
    // The folder that they came from gets the edit, and keeps the others as they stand.
    says(&here(&made, &["export"]), 0, &["Written: 1 path"]);
    assert_eq!(fs::read_to_string(made.folder.join("deep/er/note.txt")).unwrap(), "a quincunx\n2nd\n");
    says(&here(&made, &["export"]), 0, &["Nothing was to be written"]);

    // Nobody else finds any of it.
    made.stand.asked(|board, _| {
        for document in [&change, &after.added[0].draft, staging.as_ref().unwrap()] {
            let answer = format!("{:?}", board.op(None, &frames::retrieve_v(document, 1, 1)).unwrap());
            assert!(!answer.contains("works-on") && !answer.contains("content"), "{document}: {answer}");
        }
    });
}

/// The plan shows each file and sends nothing; typed again once they are in, the line writes
/// nothing, and says so; and what it says to take them out again does.
#[test]
fn a_plan_sends_nothing_and_the_same_line_again_writes_nothing() {
    let made = in_the_folder(&[("new.rs", ONE.as_bytes())]);
    let stood = head(&made.stand);
    says(&here(&made, &["import", "new.rs", "--dry-run"]), 0, &["planned: 1 new file would come into the change", "new    new.rs", "stays on the board for good", "nothing was sent or written"]);
    let plan = document_of(&here(&made, &["import", "new.rs", "-n", "--json"]));
    assert_eq!((&plan["outcome"], &plan["files"][0]["path"], &plan["files"][0]["form"]), (&Value::from("planned"), &Value::from("new.rs"), &Value::from("text")));
    assert_eq!(head(&made.stand), stood);
    let done = document_of(&here(&made, &["import", "new.rs", "--json"]));
    assert_eq!((&done["outcome"], &done["public"], &done["change"], &done["next"]), (&Value::from("done"), &Value::from(false), &Value::from(made.change.as_str()), &Value::Null));
    let (stood, before) = (head(&made.stand), document(&made, &made.change));
    says(&here(&made, &["import", "new.rs"]), 0, &["unchanged: nothing to bring into the change", "held   new.rs", "is in the change already with the same words"]);
    assert_eq!((head(&made.stand), document(&made, &made.change)), (stood, before));
    // The way back, as it is printed.
    let back = done["back"].as_str().unwrap();
    let words: Vec<&str> = back.split(' ').skip(1).collect();
    says(&skep(&words, &[], None), 0, &[]);
    assert!(document(&made, &made.change).added.is_empty());
    // And it comes in once more, by the same line.
    says(&here(&made, &["import", "new.rs"]), 0, &["done: 1 new file came"]);
    // Once something was written since, no line is given that would drop it.
    says(&here(&made, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]), 0, &[]);
    let refused = skep(&words, &[], None);
    assert!(refused.code != 0 && !refused.err.contains("takes back what was written since as well"), "{refused:?}");
    assert_eq!(document(&made, &made.change).added.len(), 1);
}

/// With no change open nothing is sent, and those that stand are named ahead of the line that
/// begins one; outside of any folder a file goes to the path that is typed.
#[test]
fn with_no_change_open_it_names_those_that_stand() {
    let made = Made::new();
    put(&made.folder, "new.rs", ONE.as_bytes());
    let stood = head(&made.stand);
    says(&here(&made, &["import", "new.rs"]), 3, &["no change is open in this folder", &format!("{}  x", made.change), "skep import new.rs --change <change>", "skep export --change <change>", "skep change new --hidden"]);
    assert_eq!(head(&made.stand), stood);
    let fresh = made.stand.folder("fresh", &[("a.txt", b"one\n")]);
    publishes(&made.stand.at, &made.stand.store, &[s(&fresh)]);
    put(&fresh, "b.txt", b"two\n");
    says(&skep_in(&fresh, &["import", "b.txt", "--dir", s(&made.stand.store)], &[], None), 3, &["You have none open on it. `skep change new --hidden -m <title>"]);
    // By `--change`, from a folder that is not in it: there the file stays at a later export.
    says(&here(&made, &["import", "new.rs", "--change", &made.change]), 0, &["done: 1 new file", "What comes next: this folder is not in the change"]);
    says(&here(&made, &["export"]), 0, &["new.rs stays as it stands"]);
    assert_eq!(fs::read_to_string(made.folder.join("new.rs")).unwrap(), ONE);
    // From no folder of a project at all.
    let loose = made.stand.dir.path().join("loose");
    put(&loose, "sub/c.txt", b"three\n");
    let from = |args: &[&str]| skep_in(&loose, &[args, &["--change", &made.change, "--board", &made.stand.at, "--dir", s(&made.stand.store)]].concat(), &[], None);
    says(&from(&["import", "sub/c.txt"]), 0, &["new    sub/c.txt"]);
    assert_eq!(made.reads(&made.change, "sub/c.txt"), "three\n");
    for out in [s(&loose.join("sub/c.txt")).to_string(), "../loose/sub/c.txt".to_string()] {
        says(&from(&["import", &out]), 3, &["names no place in a project", "Nothing was sent"]);
    }
    says(&from(&["import", "sub/c.txt", s(&made.folder.join("a.txt"))]), 3, &["stands in no folder of a project, and another file of the line in"]);
    says(&here(&made, &["import", "new.rs", s(&fresh.join("b.txt"))]), 3, &["two folders of projects"]);
    let usage = here(&made, &["import", "new.rs", "--private"]);
    assert!(usage.code == 2 && usage.err.contains("takes no kind"), "{usage:?}");
    let usage = here(&made, &["import", "new.rs", "--name", "x"]);
    assert!(usage.code == 2 && usage.err.contains("`--name` belongs to an import that makes a tree"), "{usage:?}");
}

/// Everything that stops a line, before anything is sent, with what gets on. What else the
/// line names does not come in by itself.
#[test]
fn what_cannot_come_in_is_told_before_anything_is_sent() {
    let made = in_the_folder(&[("good.txt", b"good\n"), ("logo2.png", b"\x89PNG\0\0"), ("run.sh", b"#!/bin/sh\n"), ("real/in.txt", b"x\n"), ("own.log", b"kept out\n")]);
    let folder = &made.folder;
    fs::set_permissions(folder.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    symlink("good.txt", folder.join("link.txt")).unwrap();
    symlink("real", folder.join("through")).unwrap();
    put(folder, ".gitignore", b"*.log\n");
    fs::write(folder.join("a.txt"), "mine\n").unwrap();
    fs::rename(folder.join("src/c.txt"), folder.join("src/renamed.txt")).unwrap();
    let (stood, before) = (head(&made.stand), document(&made, &made.change));
    for (path, words) in [
        ("logo2.png", &["is no text"][..]),
        ("run.sh", &["may be run", "chmod a-x run.sh"]),
        ("link.txt", &["is a symlink"]),
        ("through/in.txt", &["leads through a symlink"]),
        ("own.log", &["it is left out: .gitignore:1: *.log", "`!/own.log` in a `.skepignore`"]),
        ("a.txt", &["the project has it already", "with other words", "`skep edit-text a.txt --change"]),
        ("src/renamed.txt", &["holds the very bytes of src/c.txt", "cannot give a file of a project another name", "`skep export"]),
        ("real", &["is a folder", "name the files"]),
        ("nowhere.txt", &["nothing stands there"]),
        (".skep-folder/config", &["no project holds a file under such a name"]),
    ] {
        // `good.txt` comes in by no line that names one of these too.
        let run = here(&made, &["import", "good.txt", path]);
        says(&run, 3, &[words, &["Nothing was sent, and nothing was written."]].concat());
        assert!(run.out.is_empty() && run.err.contains(&format!("- {path}: ")), "{run:?}");
    }
    // All of them at once, each by its name.
    let run = here(&made, &["import", "logo2.png", "run.sh", "own.log", "a.txt"]);
    says(&run, 3, &["- logo2.png: ", "- run.sh: ", "- own.log: ", "- a.txt: "]);
    let document_says = document_of(&here(&made, &["import", "logo2.png", "a.txt", "--json"]));
    assert_eq!((&document_says["outcome"], document_says["stopped_by"].as_array().map(Vec::len), &document_says["next"]), (&Value::from("refused"), Some(2), &Value::Null));
    assert_eq!((head(&made.stand), document(&made, &made.change)), (stood, before));
    // One that stands with the same words is no stop.
    says(&here(&made, &["import", "src/b.txt"]), 0, &["unchanged", "held   src/b.txt"]);
    assert_eq!(head(&made.stand), stood);

    // What each names gets on.
    put(folder, ".skepignore", b"!/own.log\n");
    says(&here(&made, &["import", "own.log"]), 0, &["new    own.log"]);
    says(&here(&made, &["export"]), 0, &[]);
    assert!(folder.join("src/c.txt").exists());
    says(&here(&made, &["import", "src/renamed.txt"]), 0, &["holds the same bytes as src/c.txt"]);
    // A file of the change itself, edited here since.
    fs::write(folder.join("own.log"), "another\n").unwrap();
    says(&here(&made, &["import", "own.log"]), 3, &["the change", "brings it in already, with other words", "skep edit-text own.log"]);
}

/// In a folder that is in git by now a file that git does not track comes in, and one that a
/// list of git's own leaves out does not, with no way given that would not work.
#[test]
fn in_a_git_folder_gits_lists_count() {
    let made = in_the_folder(&[("new.txt", b"new\n"), ("secret.txt", b"mine\n"), ("seen.log", b"log\n")]);
    crate::import::git(&made.folder, &["init", "-q"]);
    put(&made.folder, ".git/info/exclude", b"secret*\n");
    put(&made.folder, ".gitignore", b"*.log\n");
    let run = here(&made, &["import", "new.txt", "secret.txt", "seen.log"]);
    says(&run, 3, &["- secret.txt: it is left out: .git/info/exclude:1: secret*", "- seen.log: it is left out: .gitignore:1: *.log", "`!/seen.log` in a `.skepignore`"]);
    assert!(!run.err.contains("!/secret.txt"), "{run:?}");
    says(&here(&made, &["import", "new.txt"]), 0, &["new    new.txt"]);
}

/// A path is asked of the state that the change is over, with the change laid over it.
#[test]
fn what_the_change_and_the_folder_say_of_a_path_counts() {
    let made = in_the_folder(&[("src/b.txt.d", b"x\n")]);
    let change = made.change.clone();
    // A path that the change takes out, and one beneath a file.
    takes_out(&made, &change, "src/c.txt");
    put(&made.folder, "src/c.txt", b"another file\n");
    says(&here(&made, &["import", "src/c.txt"]), 3, &["takes out the file that the project has there", "brings no other in at its path"]);
    fs::remove_file(made.folder.join("src/b.txt")).unwrap();
    put(&made.folder, "src/b.txt/under.txt", b"x\n");
    says(&here(&made, &["import", "src/b.txt/under.txt"]), 3, &["there is a file at src/b.txt, where a folder would have to be", "skep rm src/b.txt"]);
    fs::remove_file(made.folder.join("a.txt")).unwrap();
    fs::remove_dir_all(made.folder.join("src")).unwrap();
    put(&made.folder, "src", b"a file now\n");
    says(&here(&made, &["import", "src"]), 3, &["the project has a folder at that path"]);
    // A file brought in and let go is a new one again, though the folder's record has it.
    put(&made.folder, "mine.txt", b"mine\n");
    says(&here(&made, &["import", "mine.txt"]), 0, &["done", "this folder lacks a.txt"]);
    sets(&made, &change, |document| document.added.clear());
    says(&here(&made, &["import", "mine.txt"]), 0, &["done: 1 new file"]);
    // In another change it is that one's.
    let other = made.another();
    says(&here(&made, &["import", "mine.txt", "--change", &other]), 3, &[&format!("it is the file that another change brings in, {change}")]);
    // Names that some disk takes for one come in, and are told.
    put(&made.folder, "READ", b"1\n");
    says(&here(&made, &["import", "READ"]), 0, &[]);
    let loose = made.stand.dir.path().join("loose");
    put(&loose, "read", b"2\n");
    let run = skep_in(&loose, &["import", "read", "--change", &change, "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], None);
    says(&run, 0, &["read and READ are one name to some disks"]);
}

/// A path that the folder's record alone names is no new one: the project took its file out
/// since, or the folder is of a later state than the change, which is then to be moved.
#[test]
fn a_path_that_the_folders_record_alone_names_is_told_by_which_state_is_older() {
    let made = in_the_folder(&[("gone.txt", b"once here\n")]);
    let (list, config) = (made.folder.join(".skep-folder/files"), made.folder.join(".skep-folder/config"));
    let stood = fs::read_to_string(&list).unwrap();
    let entry = stood.lines().find(|line| line.contains(r#""path":"a.txt""#)).expect("an entry");
    fs::write(&list, format!("{stood}{}\n", entry.replace(r#""path":"a.txt""#, r#""path":"gone.txt""#))).unwrap();
    let before = head(&made.stand);
    says(&here(&made, &["import", "gone.txt"]), 3, &["the project has taken out the file that stood there when this one was written", "cannot put that back"]);
    let Standing::Record(record) = look(&made.folder).unwrap() else { panic!("a record") };
    let at = record.config.base.and_then(|base| base.position).expect("a position");
    let text = fs::read_to_string(&config).unwrap();
    let later = text.replace(&format!(r#""position":{at}"#), &format!(r#""position":{}"#, at + 100));
    assert_ne!(later, text);
    fs::write(&config, later).unwrap();
    says(&here(&made, &["import", "gone.txt"]), 3, &["it is a file of the project already", "in a later state than the one that the change", "skep change update"]);
    assert_eq!(head(&made.stand), before);
}

/// A seal that stands is told of, also where the run that made it was stopped before the
/// change named its page.
#[test]
fn a_seal_that_the_change_does_not_name_yet_is_told_of() {
    let made = in_the_folder(&[("new.rs", ONE.as_bytes())]);
    says(&here(&made, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]), 0, &[]);
    let digest = document_of(&here(&made, &["seal", "-m", "x", "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    let mut published = false;
    made.stand.under(move |_, body| {
        let is_it = op_of(body) == "publish";
        let lost = published && !is_it;
        published |= is_it;
        if lost { Passing::Lost } else { Passing::On }
    });
    let sealed = here(&made, &["seal", "-m", "x", &format!("--yes={digest}")]);
    made.stand.under(|_, _| Passing::On);
    assert!(sealed.out.starts_with("sealed ") && document(&made, &made.change).edition.is_none(), "{sealed:?}");
    says(&here(&made, &["import", "new.rs"]), 0, &["done: 1 new file", "The change was handed in before", "That seal does not hold what comes in now"]);
}

/// A secret stops the import before a byte of it is sent; the owner's line lets that value
/// by, and then the same line brings the file in.
#[test]
fn a_secret_in_it_is_told_before_it_is_sent() {
    // Made up, and of a form that the check knows.
    let key = a_token();
    let made = in_the_folder(&[("conf.txt", format!("# settings\ntoken = {key}\n").as_bytes()), ("good.txt", b"good\n")]);
    let stood = head(&made.stand);
    for more in [&[][..], &["--dry-run"]] {
        let run = here(&made, &[&["import", "good.txt", "conf.txt"][..], more].concat());
        says(&run, 3, &["Nothing was sent: the check for secrets found one in it", "conf.txt, line 2", "make the secret useless", "`skep allow conf.txt"]);
        assert!(!run.err.contains(&key) && !run.out.contains(&key), "{run:?}");
    }
    let told = document_of(&here(&made, &["import", "conf.txt", "--json"]));
    assert_eq!((&told["outcome"], &told["is"], told["matches"].as_array().map(Vec::len)), (&Value::from("refused"), &Value::from("secret"), Some(1)));
    assert_eq!(head(&made.stand), stood, "not a request wrote");
}

/// The writes of an import into a change.
fn is_a_write(body: &[u8]) -> bool {
    ["insert", "create_new_document", "set_arrangement", "edit"].contains(&op_of(body).as_str())
}

/// Ends the run at each of its writes, before the board has it and with its answer lost for
/// good: the change then has both files or neither, and is whole; the same line ends right,
/// with each file in the change once; and nothing that is left is public or named by it.
#[test]
fn a_run_stopped_at_any_write_is_finished_by_the_same_line() {
    let made = Made::new();
    put(&made.folder, "one.txt", b"first\n");
    put(&made.folder, "d/two.txt", b"second\n");
    // Three writes a file, and the one that names them.
    for at in 1..=7 {
        for lost_answer in [false, true] {
            let what = format!("write {at}, {lost_answer}");
            let change = made.another();
            let mut met = 0;
            made.stand.under(move |_, body| {
                met += usize::from(is_a_write(body));
                match met {
                    n if n < at => Passing::On,
                    n if n == at && lost_answer && is_a_write(body) => Passing::AnswerLost,
                    _ => Passing::Lost,
                }
            });
            let line = ["import", "one.txt", "d/two.txt", "--change", &change];
            let stopped = here(&made, &line);
            made.stand.under(|_, _| Passing::On);
            assert!([3, 4].contains(&stopped.code) && stopped.out.is_empty(), "{what}: {stopped:?}");
            let has = document(&made, &change).added.len();
            assert_eq!(has, if at == 7 && lost_answer { 2 } else { 0 }, "{what}");
            assert!(made.is_whole(&change), "{what}");
            if at > 1 || lost_answer {
                assert!(!stopped.err.contains("Nothing was sent") && !stopped.err.contains("Nothing was written"), "{what}: {stopped:?}");
            }
            let again = here(&made, &line);
            says(&again, 0, &[if has == 0 { "done: 2 new files" } else { "unchanged" }]);
            let after = document(&made, &change);
            assert_eq!(after.added.iter().map(|added| added.path.as_str()).collect::<Vec<_>>(), ["one.txt", "d/two.txt"], "{what}");
            assert!(made.is_whole(&change) && made.reads(&change, "one.txt") == "first\n" && made.reads(&change, "d/two.txt") == "second\n", "{what}");
            // The folder's record has them as the person's own, whichever run wrote it.
            let Standing::Record(record) = look(&made.folder).unwrap() else { panic!("a record") };
            let entry = record.files.unwrap().into_iter().find(|file| file.path == "one.txt").unwrap_or_else(|| panic!("{what}: an entry"));
            assert!(entry.somebodys && entry.change.as_deref() == Some(change.as_str()), "{what}: {entry:?}");
            // So that the next round finds new files.
            sets(&made, &change, |document| document.added.clear());
        }
    }
}

/// An answer that is lost once is asked for again, and each file comes in once.
#[test]
fn a_run_whose_answer_is_lost_once_ends_right() {
    let made = Made::new();
    put(&made.folder, "one.txt", b"first\n");
    for at in 1..=4 {
        let change = made.another();
        let mut met = 0;
        made.stand.under(move |_, body| {
            met += usize::from(is_a_write(body));
            if met == at && is_a_write(body) { Passing::AnswerLost } else { Passing::On }
        });
        let run = here(&made, &["import", "one.txt", "--change", &change]);
        made.stand.under(|_, _| Passing::On);
        says(&run, 0, &["done: 1 new file"]);
        assert!(document(&made, &change).added.len() == 1 && made.is_whole(&change) && made.reads(&change, "one.txt") == "first\n", "{at}: {run:?}");
        sets(&made, &change, |document| document.added.clear());
    }
}

/// Two runs at one moment bring one path in once: the other finds it held, or, with other
/// words, is told that it was taken. Of two paths none drops the other.
#[test]
fn two_runs_at_one_moment_bring_a_path_in_once() {
    let made = Made::new();
    let loose = |name: &str, path: &str, bytes: &[u8]| {
        let at = made.stand.dir.path().join(name);
        put(&at, path, bytes);
        at
    };
    for (path, other, bytes) in [("x.txt", "x.txt", &b"same\n"[..]), ("x.txt", "x.txt", b"other\n"), ("x.txt", "y.txt", b"other\n")] {
        let change = made.another();
        let (one, two) = (loose("one", path, b"same\n"), loose("two", other, bytes));
        let barrier = Barrier::new(2);
        let run = |at: &Path, path: &str| {
            barrier.wait();
            skep_in(at, &["import", path, "--change", &change, "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], None)
        };
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| run(&one, path));
            let second = scope.spawn(|| run(&two, other));
            (first.join().unwrap(), second.join().unwrap())
        });
        let added = document(&made, &change).added;
        if path != other {
            assert!(added.len() == 2 && first.code == 0 && second.code == 0, "{first:?} {second:?}");
        } else {
            assert_eq!(added.len(), 1, "{first:?} {second:?}");
            let codes = [first.code, second.code];
            assert!(if bytes == b"same\n" { codes == [0, 0] } else { codes == [0, 3] || codes == [3, 0] }, "{first:?} {second:?}");
        }
        assert!(made.is_whole(&change));
        fs::remove_dir_all(one).unwrap();
        fs::remove_dir_all(two).unwrap();
    }
}

/// A change that another run brings its first file into between the two reads of its document
/// is read as it then stands, and never told as one that this build does not know; one that
/// it does not know is told so all the same.
#[test]
fn a_change_that_is_written_while_it_is_read_is_read_again() {
    let made = in_the_folder(&[("new.rs", ONE.as_bytes())]);
    let change = made.change.clone();
    let asks = frames::doc_metadata(&[&change]);
    let before = made.stand.asked(|board, token| match board.op(Some(token), &asks).unwrap() {
        Answer::Document(answer) => answer.to_string(),
        Answer::Closed => panic!("the session stands"),
    });
    says(&here(&made, &["import", "new.rs"]), 0, &[]);
    let is_asked = move |body: &[u8]| serde_json::from_slice::<Value>(body).is_ok_and(|frame| frame == asks);
    let mut old = Some(before);
    made.stand.under(move |_, body| if is_asked(body) { old.take().map_or(Passing::On, |old| Passing::Answered(200, old)) } else { Passing::On });
    let run = here(&made, &["read-lines", "new.rs"]);
    made.stand.under(|_, _| Passing::On);
    says(&run, 0, &["fn main() {"]);
    assert!(!run.err.contains("does not know") && !run.err.contains("knows whole"), "{run:?}");
}

/// A change that brings a file in is moved to a later state, and what `seal` says of it ahead
/// of a yes names the file as new; and the sentence that no new file comes into one is gone.
#[test]
fn a_change_with_a_new_file_is_moved_and_waits_for_a_yes_as_any_other() {
    let made = in_the_folder(&[("new.rs", ONE.as_bytes())]);
    says(&here(&made, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]), 0, &[]);
    let seal = here(&made, &["seal", "-m", "x", "--dry-run"]);
    says(&seal, 0, &["New in this folder, and not in the change, so it would not go out: new.rs. What brings it in: `skep import new.rs --change "]);
    assert!(!format!("{seal:?}").contains("puts no new file"), "{seal:?}");
    says(&here(&made, &["import", "new.rs"]), 0, &[]);
    made.stand.asked(|board, token| later_state(&made.stand.store, board, token, &made.project, None));
    let stood = head(&made.stand);
    for (args, code) in [(&["seal", "-m", "x"][..], 3), (&["seal", "-m", "x", "--dry-run"], 0)] {
        says(&here(&made, args), code, &["new.rs: NEW", "since it brings in new.rs", "Nothing was written."]);
    }
    assert_eq!(head(&made.stand), stood);
    says(&here(&made, &["change", "update"]), 0, &["new.rs: brought in by the change, as before"]);
    assert_eq!(made.reads(&made.change, "new.rs"), ONE);
}

/// After a hand-in the next file is told to be in no seal; and a file is brought in whatever
/// other edits stand in the change.
#[test]
fn behind_a_seal_it_is_said_that_the_seal_has_it_not() {
    let made = in_the_folder(&[("new.rs", ONE.as_bytes())]);
    says(&here(&made, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]), 0, &[]);
    let digest = document_of(&here(&made, &["seal", "-m", "x", "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    says(&here(&made, &["seal", "-m", "x", &format!("--yes={digest}")]), 0, &[]);
    let run = here(&made, &["import", "new.rs"]);
    says(&run, 0, &["The change was handed in before", "That seal does not hold what comes in now"]);
    let (sealed, came) = (run.err.find("That seal does not hold").unwrap(), run.err.find("All of the change is private still"));
    assert!(came.is_none_or(|came| sealed < came), "said ahead of the write: {run:?}");
}

/// No export takes away or writes over a file that is the person's own: one that an import
/// took in, once the change has let it go; and one that was made by hand at a path that the
/// change brings in.
#[test]
fn no_export_takes_the_persons_own_file() {
    let made = in_the_folder(&[("mine.txt", b"my own\n")]);
    says(&here(&made, &["import", "mine.txt"]), 0, &[]);
    says(&here(&made, &["export"]), 0, &[]);
    sets(&made, &made.change, |document| document.added.clear());
    says(&here(&made, &["export"]), 0, &["mine.txt stays as it stands"]);
    assert_eq!(fs::read_to_string(made.folder.join("mine.txt")).unwrap(), "my own\n");
    // From a folder elsewhere, at a path where this one has a file of its own.
    let loose = made.stand.dir.path().join("loose");
    put(&loose, "theirs.txt", b"from elsewhere\n");
    says(&skep_in(&loose, &["import", "theirs.txt", "--change", &made.change, "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], None), 0, &[]);
    put(&made.folder, "theirs.txt", b"by hand\n");
    let run = here(&made, &["export"]);
    says(&run, 0, &["Set aside: theirs.txt"]);
    assert_eq!(fs::read_to_string(made.folder.join("theirs.txt")).unwrap(), "from elsewhere\n");
    let aside = run.out.lines().find(|row| row.starts_with("set aside  theirs.txt")).and_then(|row| row.split_whitespace().last()).expect("a row");
    assert_eq!(fs::read_to_string(made.folder.join(aside)).unwrap(), "by hand\n");
}

/// A text longer than one write types comes in whole, and one that no hand-in could take is
/// refused with its size.
#[test]
fn a_long_file_comes_in_whole_and_one_too_long_for_a_hand_in_does_not() {
    let long: String = (0..30_000).map(|n| format!("line {n} \u{20ac}\n")).collect();
    assert!(long.len() > 1 << 18);
    let made = in_the_folder(&[("long.txt", long.as_bytes()), ("longer.txt", "0123456789abcde\n".repeat((1 << 16) + 1).as_bytes())]);
    says(&here(&made, &["import", "long.txt"]), 0, &[]);
    let added = &document(&made, &made.change).added[0];
    assert_eq!((added.imported.len(), added.imported[0].width), (1, long.len() as u64), "one stretch, typed by two writes");
    let out = made.stand.dir.path().join("out");
    says(&skep(&["export", &made.project, s(&out), "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], None), 0, &[]);
    says(&skep_in(&out, &["export", "--change", &made.change, "--dir", s(&made.stand.store)], &[], None), 0, &[]);
    assert!(fs::read_to_string(out.join("long.txt")).unwrap() == long);
    let stood = head(&made.stand);
    says(&here(&made, &["import", "longer.txt"]), 3, &["it has 1048592 bytes", "takes more than 1048576 bytes"]);
    assert_eq!(head(&made.stand), stood);
}
