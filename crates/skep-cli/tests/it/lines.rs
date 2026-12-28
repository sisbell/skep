//! A FOLDER KNOWS ITS OWN BOARD AND PERSON, and EACH LINE THAT IS PRINTED CAN
//! BE TYPED (SOURCE-CLIENT-1004, SOURCE-CLIENT-1008, SOURCE-CLIENT-1745),
//! through the binary, over two boards that one key store has claimed: whose
//! board an import, its other forms and `skep trees` go to, by the line, the
//! record of the very folder that the line names, and a variable; and each next
//! command pasted into a shell that stands in another folder.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::json;

use crate::common::{s, skep_in, Passing, Run};
use crate::import::{committed, document_of, git, next_of, op_of, put, typed, Stand, NO_GIT_SETTINGS};

/// What a board was asked for.
type Asked = Arc<Mutex<Vec<String>>>;

/// Two boards, claimed under one key store; and what each was asked for since.
struct Two {
    a: Stand,
    b: Stand,
    of_a: Asked,
    of_b: Asked,
}

impl Two {
    fn new() -> Two {
        let a = Stand::new();
        let b = a.another();
        let (of_a, of_b) = (listening(&a), listening(&b));
        Two { a, b, of_a, of_b }
    }

    /// Runs the line from `at` under these variables and the one store.
    fn run(&self, at: &Path, args: &[&str], envs: &[(&str, &str)]) -> Run {
        let envs = [&NO_GIT_SETTINGS[..], &[("SKEP_KEYSTORE", s(&self.a.store))], envs].concat();
        skep_in(at, args, &envs, None)
    }

    /// Returns how many requests each board had since it was last asked for.
    fn asked(&self) -> (usize, usize) {
        (std::mem::take(&mut *self.of_a.lock().unwrap()).len(), std::mem::take(&mut *self.of_b.lock().unwrap()).len())
    }
}

fn listening(stand: &Stand) -> Asked {
    let asked = Asked::default();
    let kept = Arc::clone(&asked);
    stand.under(move |line, _| {
        kept.lock().unwrap().push(line.to_string());
        Passing::On
    });
    asked
}

fn has(run: &Run, word: &str, code: i32) {
    assert!(run.code == code && run.out.starts_with(word), "{word} {code}: {run:?}");
}

/// The names of what stands beside `folder`.
fn beside(folder: &Path) -> Vec<std::ffi::OsString> {
    fs::read_dir(folder.parent().unwrap()).unwrap().map(|entry| entry.unwrap().file_name()).collect()
}

/// The board of a look's folder holds for the lines that name that folder,
/// ahead of a variable; and for none that names another, typed in it or not.
#[test]
fn a_line_goes_to_the_board_of_the_folder_that_it_names() {
    let two = Two::new();
    let (here, b) = (two.a.dir.path(), [("SKEP_BOARD", two.b.at.as_str())]);
    let look = two.a.folder("look", &[("a.txt", b"one\n")]);
    let first = two.run(here, &["import", s(&look), "--private", "--board", &two.a.at], &[]);
    has(&first, "landed ", 0);
    // The line that checks the look from outside writes it beside the folder.
    let checks = first.err.lines().find_map(|line| line.strip_prefix("To check the look from outside: `")).and_then(|line| line.split_once('`')).expect("how the look is checked").0;
    let before: Vec<_> = beside(&look);
    has(&typed(checks, two.b.dir.path(), &[("SKEP_KEYSTORE", s(&two.a.store)), b[0]]), "done ", 0);
    let made: Vec<_> = beside(&look).into_iter().filter(|name| !before.contains(name)).collect();
    assert_eq!(made.len(), 1, "one new folder: {made:?}");
    assert_eq!(fs::read(here.join(&made[0]).join("a.txt")).unwrap(), b"one\n");
    two.asked();

    // The second look goes where the first one went, whatever a variable says;
    // so do a plan, a continue and a giving up of it, by its path and from
    // within.
    put(&look, "a.txt", b"two\n");
    for (at, args) in [
        (here, vec!["import", s(&look), "--private", "--dry-run"]),
        (here, vec!["import", s(&look), "--private"]),
        (here, vec!["import", s(&look), "--continue"]),
        (here, vec!["import", s(&look), "--abandon"]),
        (&look, vec!["import", ".", "--private"]),
        (&look, vec!["trees"]),
    ] {
        let run = two.run(at, &args, &b);
        assert!(run.err.contains("SKEP_BOARD names another board than this folder does."), "{args:?}: {run:?}");
        let (of_a, of_b) = two.asked();
        assert!(of_a > 0 && of_b == 0, "{args:?}: {of_a} and {of_b}: {run:?}");
    }

    // From the look's folder, a folder with no record goes to the variable's
    // board, and one that lies within the look's folder does too.
    let other = two.a.folder("other", &[("b.txt", b"b\n")]);
    let within = look.join("within");
    put(&within, "c.txt", b"c\n");
    for folder in [&other, &within] {
        // With no variable and no flag the line asks for a board.
        let run = two.run(&look, &["import", s(folder), "--private"], &[]);
        assert!(run.code == 2 && run.err.contains("--board (or SKEP_BOARD) is required"), "{run:?}");
        assert_eq!(two.asked(), (0, 0));
        for act in [&["--private", "--dry-run"][..], &["--private"], &["--continue"], &["--abandon"]] {
            let run = two.run(&look, &[&["import", s(folder)], act].concat(), &b);
            let (of_a, of_b) = two.asked();
            assert!(of_a == 0 && of_b > 0, "{act:?}: {of_a} and {of_b}: {run:?}");
        }
        let config = fs::read_to_string(folder.join(".skep-folder/config")).unwrap();
        assert!(config.contains(&two.b.at) && !config.contains(&two.a.at), "{config}");
    }
}

/// A folder can come from somebody else with skep's record in it: where that
/// record alone names a board, and this store has never signed in there,
/// nothing goes there until the line names it.
#[test]
fn a_board_that_a_folders_record_alone_names_is_sent_nothing() {
    let (theirs, mine) = (Stand::new(), Stand::new());
    let folder = theirs.folder("a-gift", &[("a.txt", b"one\n")]);
    has(&theirs.import(&[s(&folder), "--private"]), "landed ", 0);
    let (of_theirs, of_mine) = (listening(&theirs), listening(&mine));
    let store = ("SKEP_KEYSTORE", s(&mine.store));
    for envs in [vec![store], vec![store, ("SKEP_BOARD", mine.at.as_str())]] {
        for act in [&["--private"][..], &["--private", "--dry-run"], &["--private", "--json"], &["--continue"], &["--abandon"]] {
            let run = skep_in(mine.dir.path(), &[&["import", s(&folder)], act].concat(), &[&NO_GIT_SETTINGS[..], &envs].concat(), None);
            assert_eq!(run.code, 3, "{act:?}: {run:?}");
            assert!(run.err.contains(&format!("`--board {}`", theirs.at)) && run.err.contains(&format!("move {}/.skep-folder out of the folder", s(&folder))) && run.err.contains("Nothing was sent there."), "{act:?}: {}", run.err);
            assert_eq!((of_theirs.lock().unwrap().len(), of_mine.lock().unwrap().len()), (0, 0), "{act:?}");
        }
    }
    // Both ways past it work: the line that names the board reaches it, and is
    // then told of the key; and a copy with no record comes in on one's own.
    let run = skep_in(mine.dir.path(), &["import", s(&folder), "--private", "--board", &theirs.at], &[NO_GIT_SETTINGS[0], NO_GIT_SETTINGS[1], store], None);
    assert!(run.code == 3 && run.err.contains("without its `.skep-folder`, under their own account"), "{run:?}");
    fs::rename(folder.join(".skep-folder"), theirs.dir.path().join("moved")).unwrap();
    has(&mine.import(&[s(&folder), "--private"]), "landed ", 0);
}

/// Each line that an import of a commit hands on names the commit by its id, so
/// it means the same once the branch has moved, from any folder, for a folder
/// whose name has to be quoted.
#[test]
fn a_line_of_a_commit_holds_once_its_branch_has_moved() {
    let two = Two::new();
    let folder = two.a.folder("it's  \"mine\"; $HOME", &[("a.txt", b"one\n"), ("logo.png", b"\x89PNG\0\0")]);
    let first = committed(&folder);
    // It stops once the first file has its name.
    let mut links = 0;
    two.a.under(move |_, body| {
        links += usize::from(op_of(body) == "make_link");
        if links > 4 { Passing::Answered(503, r#"{"error":"write_busy"}"#.to_string()) } else { Passing::On }
    });
    let stopped = two.run(&folder, &["import", ".", "--git", "main", "--private", "--exclude", "*.log", "--board", &two.a.at], &[]);
    has(&stopped, "stopped", 3);
    two.a.under(|_, _| Passing::On);
    // The branch moves, and nothing stands beside the run but its line.
    put(&folder, "a.txt", b"another\n");
    git(&folder, &["commit", "-q", "-am", "another"]);
    let line = next_of(&stopped);
    assert!(line.contains("--continue") && line.contains(&first) && !line.contains("main"), "{line}");
    let elsewhere = two.b.dir.path();
    let envs = [("SKEP_KEYSTORE", s(&two.a.store)), ("SKEP_BOARD", two.b.at.as_str())];
    two.asked();
    let landed = typed(&line, elsewhere, &envs);
    has(&landed, "landed ", 0);
    assert_eq!(two.asked().1, 0, "the line names its board");
    // The line that repeats it finds the look, whole; and the document's is the
    // same.
    let repeats = landed.err.lines().last().and_then(|last| last.strip_prefix("To make this import again: `")).and_then(|last| last.split_once("`. ")).expect("the line that repeats it").0.to_string();
    assert!(repeats.contains(&first) && repeats.contains("--exclude '*.log'") && repeats.contains("--private"), "{repeats}");
    has(&typed(&repeats, elsewhere, &envs), "unchanged ", 0);
    let document = document_of(&typed(&format!("{repeats} --json"), elsewhere, &envs));
    assert_eq!((&document["ending"], &document["repeat"], &document["repeat_whole"]), (&json!("unchanged"), &json!(repeats), &json!(true)));
}

/// A line that is handed on where a variable named the board goes to that board
/// from the folder of a look on another one too, though a line typed there by
/// hand goes by the folder.
#[test]
fn a_line_handed_on_goes_to_its_own_board_from_another_looks_folder() {
    let two = Two::new();
    let (here, b) = (two.a.dir.path(), [("SKEP_KEYSTORE", s(&two.a.store)), ("SKEP_BOARD", two.b.at.as_str())]);
    let look = two.a.folder("look", &[("a.txt", b"one\n")]);
    has(&two.run(here, &["import", s(&look), "--private", "--board", &two.a.at], &[]), "landed ", 0);

    // On the other board by the variable: whole, with the line that checks it.
    let whole = two.a.folder("whole", &[("b.txt", b"b\n")]);
    let landed = two.run(here, &["import", s(&whole), "--private"], &b[1..]);
    has(&landed, "landed ", 0);
    let checks = landed.err.lines().find_map(|line| line.strip_prefix("To check the look from outside: `")).and_then(|line| line.split_once('`')).expect("how the look is checked").0.to_string();
    // And one whose first write has no answer, so that a list comes next.
    let lost = two.a.folder("lost", &[("c.txt", b"c\n")]);
    two.b.under(|_, body| if op_of(body) == "create_new_document" { Passing::AnswerLost } else { Passing::On });
    let unknown = two.run(here, &["import", s(&lost), "--private"], &b[1..]);
    has(&unknown, "unknown", 3);
    let of_b = listening(&two.b);
    two.asked();

    for line in [checks, next_of(&unknown)] {
        let run = typed(&line, &look, &b);
        assert_eq!(run.code, 0, "{line}: {run:?}");
        assert!(two.asked().0 == 0 && !std::mem::take(&mut *of_b.lock().unwrap()).is_empty(), "{line}: {run:?}");
    }
}

/// THE LINE THAT REPEATS AN IMPORT CAN BE TYPED for whatever the folder is
/// called: by a name with a line break, by one that a flag has, and, where the
/// disk keeps such, by one that is no text. So can the line that goes on with
/// one, and the one that checks the look.
#[test]
fn a_line_can_be_typed_for_whatever_a_folder_is_called() {
    use std::os::unix::ffi::OsStrExt;
    let stand = Stand::new();
    let elsewhere = stand.dir.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    for name in [&b"two\nlines"[..], b"--name", b"-n", b"it's \"$HOME\"", b"caf\xe9 \xff"] {
        let folder = fs::canonicalize(stand.dir.path()).unwrap().join(std::ffi::OsStr::from_bytes(name));
        // A disk like a Mac's keeps no name that is no text.
        if fs::create_dir(&folder).is_err() {
            assert!(std::str::from_utf8(name).is_err(), "{name:?}");
            continue;
        }
        fs::write(folder.join("a.txt"), b"one\n").unwrap();
        let mut links = 0;
        stand.under(move |_, body| {
            links += usize::from(op_of(body) == "make_link");
            if links > 2 { Passing::Answered(503, r#"{"error":"write_busy"}"#.to_string()) } else { Passing::On }
        });
        let stopped = skep_in(&folder, &["import", ".", "--private", "--board", &stand.at, "--dir", s(&stand.store)], &NO_GIT_SETTINGS, None);
        has(&stopped, "stopped", 3);
        stand.under(|_, _| Passing::On);
        let landed = in_a_bash(&next_of(&stopped), &elsewhere);
        has(&landed, "landed ", 0);
        let line = |opens: &str| landed.err.lines().find_map(|line| line.strip_prefix(opens)).and_then(|line| line.split_once("`")).unwrap_or_else(|| panic!("{opens}: {}", landed.err)).0.to_string();
        has(&in_a_bash(&line("To make this import again: `"), &elsewhere), "unchanged ", 0);
        has(&in_a_bash(&line("To check the look from outside: `"), &elsewhere), "done ", 0);
    }
}

/// Pastes a line into a `bash` that stands at `at`: the words that hold what no
/// text does are spelled as it and `zsh` read them.
fn in_a_bash(line: &str, at: &Path) -> Run {
    let line = line.replacen("skep ", &format!("{} ", crate::common::shell_word(env!("CARGO_BIN_EXE_skep"))), 1);
    let out = std::process::Command::new("bash").args(["-c", &line]).current_dir(at).env_remove("SKEP_BOARD").env_remove("SKEP_KEYSTORE").envs(NO_GIT_SETTINGS).output().unwrap();
    Run { code: out.status.code().unwrap_or(-1), out: String::from_utf8_lossy(&out.stdout).into_owned(), err: String::from_utf8_lossy(&out.stderr).into_owned() }
}
