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
use skep_client::store::{Binding, FileStore, KeyStore};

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
    let (theirs, mine) = (Stand::of_its_own(), Stand::new());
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

/// Each whole line that an answer gives to be typed, once: of an act that this build has,
/// and with what it acts on.
fn given(said: &str) -> Vec<String> {
    const NOT_BUILT: [&str; 4] = ["skep sync", "skep relabel", "skep mv", "--replace"];
    let mut lines: Vec<String> = said.split('`').skip(1).step_by(2).filter(|line| line.starts_with("skep ") && line.split(' ').count() > 2).map(str::to_string).collect();
    lines.retain(|line| !NOT_BUILT.iter().any(|act| line.contains(act)));
    lines.sort();
    lines.dedup();
    lines
}

/// Returns the one line of an answer that opens with `opens`.
fn the_line(run: &Run, opens: &str) -> String {
    let all = [&run.out[..], &run.err].concat();
    let lines: Vec<String> = given(&all).into_iter().filter(|line| line.starts_with(opens)).collect();
    let [one] = &lines[..] else { panic!("{opens}: {lines:#?} in {all}") };
    one.clone()
}

fn agreed(run: &Run) -> String {
    run.err.split("--yes=").nth(1).and_then(|rest| rest.get(..64)).unwrap_or_else(|| panic!("a digest: {run:?}")).to_string()
}

/// How many trees the owner has.
fn trees_of(stand: &Stand) -> usize {
    stand.asked(|board, token| skep_client::tree::home::trees(&skep_client::tree::read::Reader::new(board, Some(token)), "1.0.1").unwrap().len())
}

/// A FOLDER WHOSE `.skep-folder` WAS TAKEN OUT FINDS ITS PROJECT AGAIN by the line that its
/// answer gave, typed as it stands in another shell: with the board and the key store
/// named by flags or by variables that this shell has no more, and with a second account
/// in the store by then. It writes the record anew and makes no second project. In a
/// folder that was renamed since, and in a copy, the line that is given there makes
/// another, as is said of it. The first answer's own line, typed once the folder was
/// renamed, makes nothing as it stands, and with `--published` another project: that
/// answer says so of it, with the path at which it finds the first.
#[test]
fn a_line_for_a_folder_with_no_record_works_in_another_shell() {
    for by_variable in [false, true] {
        let stand = Stand::new();
        let folder = stand.folder("project", &[("a.txt", b"one\n"), ("d/b.txt", b"two\n"), ("own.log", b"kept out\n")]);
        let flags = ["--board", &stand.at, "--dir", s(&stand.store)];
        let variables = [NO_GIT_SETTINGS[0], NO_GIT_SETTINGS[1], ("SKEP_BOARD", stand.at.as_str()), ("SKEP_KEYSTORE", s(&stand.store))];
        let import = |args: &[&str]| if by_variable { skep_in(stand.dir.path(), args, &variables, None) } else { skep_in(stand.dir.path(), &[args, &flags].concat(), &NO_GIT_SETTINGS, None) };
        let line = ["import", s(&folder), "--published", "--exclude", "*.log"];
        let landed = import(&[&line[..], &[&format!("--yes={}", agreed(&import(&line)))]].concat());
        has(&landed, "landed ", 0);

        // A second account, by the same key: the store alone tells nobody any more whose
        // line one is.
        let files = FileStore::open(&stand.store);
        let first = files.all_bindings().unwrap().into_iter().find_map(|binding| match binding {
            Binding::Enrollment { origin, principal: 1, fingerprint, .. } => Some((origin, fingerprint)),
            _ => None,
        });
        let (origin, fingerprint) = first.expect("the claim's");
        files.bind(&Binding::Enrollment { origin, principal: 7, account: "1.0.1.7".to_string(), fingerprint }).unwrap();
        let behind = format!(" --board {} --dir {} --principal 1", stand.at, s(&stand.store));
        let again = the_line(&landed, "skep import . ");
        assert_eq!(again, format!("skep import .{behind}"));
        assert!(landed.err.contains(&format!("as long as the folder stands at this path, {},", s(&fs::canonicalize(&folder).unwrap()))), "{landed:?}");
        assert!(landed.err.contains("In a folder that was renamed or moved since") && landed.err.contains("with `--published` it makes another project"), "{landed:?}");
        fs::rename(folder.join(".skep-folder"), stand.dir.path().join("out")).unwrap();
        let found = typed(&again, &folder, &[]);
        has(&found, "unchanged ", 0);
        assert!(found.err.contains("This run wrote the record") && folder.join(".skep-folder/config").is_file(), "{found:?}");
        assert_eq!(trees_of(&stand), 1);

        // Of a copy without the record it is said that another project comes of it.
        let copy = stand.folder("copy", &[("a.txt", b"one\n"), ("own.log", b"kept out\n")]);
        let of_a_copy = the_line(&landed, "skep import <the copy> ").replace("<the copy>", s(&copy));
        assert!(of_a_copy.contains(" --published --exclude '*.log'") && of_a_copy.ends_with(&behind), "{of_a_copy}");
        let plan = typed(&of_a_copy, Path::new("/"), &[]);
        assert!(plan.code == 3 && !plan.out.contains("own.log\n") && plan.err.contains("--yes="), "{plan:?}");

        // Renamed, it is the project's by its record alone, and that is said beforehand.
        let renamed = folder.with_file_name("renamed");
        fs::rename(&folder, &renamed).unwrap();
        let there = import(&["import", s(&renamed), "--principal", "1"]);
        let another = the_line(&there, "skep import . ");
        assert!(there.err.contains(&format!("`{another}` makes another project of these files")) && another.contains(" --exclude '*.log'") && another.ends_with(&behind), "{another}: {there:?}");
        fs::remove_dir_all(renamed.join(".skep-folder")).unwrap();
        let nothing = typed(&again, &renamed, &[]);
        assert!(nothing.code == 3 && nothing.err.contains("no tree stands at this folder") && !renamed.join(".skep-folder").exists(), "{nothing:?}");
        let anew = typed(&format!("{again} --published"), &renamed, &[]);
        assert!(anew.code == 3 && anew.err.contains("--yes=") && !anew.err.contains("No second project was made"), "{anew:?}");
        // Nor is it said of the line that makes the import again, which the old path can
        // lead to the folder still, that it makes no second one there.
        let repeats = landed.err.split("To make this import again: `").nth(1).and_then(|rest| rest.split('`').next()).expect("the line that repeats it");
        assert!(landed.err.contains(&format!("`{repeats}`. It finds the project that stands, and makes no second one, as long as `.skep-folder` stands in the folder, or the folder is called as it was and stands at the same path.")), "{landed:?}");
        std::os::unix::fs::symlink(&renamed, &folder).unwrap();
        let by_a_link = typed(&format!("{repeats} --principal 1"), Path::new("/"), &variables);
        assert!(by_a_link.code == 3 && by_a_link.err.contains("--yes="), "{by_a_link:?}");
        assert_eq!(trees_of(&stand), 1);
        let plan = typed(&another, &renamed, &[]);
        let made = typed(&format!("{another} --yes={}", agreed(&plan)), &renamed, &[]);
        has(&made, "landed ", 0);
        assert_eq!(trees_of(&stand), 2);
    }
}

/// EACH LINE THAT IS GIVEN NAMES ITS BOARD, where a flag gave it, whatever answer it stands
/// in: a plan's, a landing's and a refusal's, of a folder, a commit and a look, an export's
/// and a giving up's. With no board named there is one word more to be filled in.
#[test]
fn each_line_that_is_given_names_its_board() {
    let stand = Stand::new();
    let project = stand.folder("project", &[("a.txt", b"one\n"), ("d/b.txt", b"two\n")]);
    let repository = stand.folder("repository", &[("a.txt", b"one\n")]);
    let first = committed(&repository);
    git(&repository, &["checkout", "-q", "-b", "other"]);
    put(&repository, "a.txt", b"two\n");
    git(&repository, &["commit", "-q", "-am", "another"]);
    let look = stand.folder("look", &[("a.txt", b"one\n")]);
    let mut runs = Vec::new();
    let mut lands = |line: &[&str]| {
        let plan = stand.import(line);
        let landed = stand.import(&[line, &[&format!("--yes={}", agreed(&plan))]].concat());
        has(&landed, "landed ", 0);
        let tree = landed.out.trim_start_matches("landed ").split(".0.2.").next().unwrap().to_string();
        runs.extend([plan, landed]);
        tree
    };
    let of_a_folder = lands(&[s(&project), "--published"]);
    let of_a_commit = lands(&[s(&repository), "--published", "--git", &first]);
    let of_a_checkout = lands(&[s(&repository), "--published"]);
    // Of one that stopped, with a word of it public.
    let stopped = stand.folder("stopped", &[("a.txt", b"one\n")]);
    committed(&stopped);
    let line = [s(&stopped), "--published", "--git", "HEAD"];
    let yes = format!("--yes={}", agreed(&stand.import(&line)));
    let mut published = 0;
    stand.under(move |_, body| {
        published += usize::from(op_of(body) == "publish");
        if published > 1 { Passing::Lost } else { Passing::On }
    });
    runs.push(stand.import(&[&line[..], &[&yes]].concat()));
    stand.under(|_, _| Passing::On);
    let listed = skep_in(stand.dir.path(), &["trees", "--board", &stand.at, "--dir", s(&stand.store)], &NO_GIT_SETTINGS, None);
    let half = listed.err.lines().find_map(|line| line.trim_start_matches("skep: ").split_once(" has no state")).expect("one stopped").0.trim().to_string();
    let written = stand.dir.path().join("written");
    let made = stand.import(&[s(&look), "--private"]);
    let private = made.out.trim_start_matches("landed ").split(".0.2.").next().unwrap().to_string();
    runs.extend([
        listed,
        made,
        stand.import(&[s(&stopped), "--published", "--git", "HEAD"]),
        stand.import(&["--abandon", "--tree", &half]),
        stand.import(&["--abandon", "--tree", &of_a_folder]),
        stand.import(&[s(&project), "--private"]),
        stand.import(&[s(&project)]),
        stand.import(&[s(&look)]),
        stand.import(&[s(&repository), "--published", "--git", &first, "--ref", "other"]),
        stand.export(&[&half, s(&written)]),
        stand.export(&[&of_a_checkout, s(&repository)]),
        stand.export(&[&private, s(&look)]),
        stand.export(&[&private, s(&written)]),
        stand.export(&[]),
    ]);
    assert_ne!(of_a_commit, of_a_checkout);
    let mut met = std::collections::BTreeSet::new();
    for run in &runs {
        for line in given(&[&run.out[..], &run.err].concat()) {
            assert!(line.contains(&format!(" --board {}", stand.at)), "{line}: {run:?}");
            met.insert(line);
        }
    }
    for act in ["skep import --abandon", "skep import .", "skep import <the copy>", "skep import <folder>", "skep import <a", "skep export <its", "skep export <the", "skep trees --board"] {
        assert!(met.iter().any(|met| met.starts_with(act)), "{act} is among them: {met:#?}");
    }

    // To somebody else the line that gives it up is its owner's, who has the board alone in
    // common with them.
    let nowhere = stand.folder("nowhere", &[]);
    let stranger = skep_in(&nowhere, &["export", &half, "there", "--board", &stand.at], &[NO_GIT_SETTINGS[0], NO_GIT_SETTINGS[1], ("HOME", s(&nowhere)), ("SKEP_PRINCIPAL", "")], None);
    assert!(stranger.code == 3 && stranger.err.contains("Either is typed by the owner of the tree"), "{stranger:?}");
    assert_eq!(given(&stranger.err), [format!("skep import --abandon --tree {half} --board {}", stand.at), format!("skep trees --board {}", stand.at)]);

    // A plan that asks no board says which word is lacking; the line of a plan lacks none.
    let plan = skep_in(stand.dir.path(), &["import", s(&stopped), "--published", "--dry-run"], &NO_GIT_SETTINGS, None);
    let lines = given(&[&plan.out[..], &plan.err].concat());
    assert!(lines.len() > 3 && lines.iter().all(|line| line.contains(" --board <the board's address>")), "{lines:#?}");
}

/// A CLAIM GIVES THE LINE THAT PUBLISHES, whole but for the folder: the board that was
/// claimed, and the key store where the claim's own line named one. It works in a shell
/// that knows of neither.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn the_line_that_a_claim_gives_publishes_a_folder() {
    use crate::common::{on_a_terminal_typing, shell_word, spawn};

    let dir = tempfile::tempdir().unwrap();
    let board = spawn(&dir.path().join("board"), false);
    let (store, at) = (dir.path().join("a store"), format!("http://127.0.0.1:{}", board.port()));
    let made = skep_in(dir.path(), &["keygen", "--dir", s(&store), "--label", "a device"], &[], None);
    assert_eq!(made.code, 0, "{made:?}");
    let [out, code, a, b] = ["out", "code", "a", "b"].map(|name| dir.path().join(name));
    let words = [env!("CARGO_BIN_EXE_skep"), "claim", "--board", &at, "--dir", s(&store), "--anchor-out", s(&a), "--anchor-out", s(&b), "--name", "a name"].map(shell_word);
    let seen = on_a_terminal_typing(&format!("{} > {}; echo $? > {}", words.join(" "), shell_word(s(&out)), shell_word(s(&code))), "\n\n", &code);
    assert_eq!(fs::read_to_string(&code).unwrap().trim(), "0", "{seen}");
    let line = given(&seen).into_iter().find(|line| line.starts_with("skep import <folder>")).expect("the line that publishes");
    put(&dir.path().join("project"), "a.txt", b"one\n");
    let line = line.replace("<folder>", s(&dir.path().join("project")));
    let shown = typed(&line, Path::new("/"), &[]);
    assert!(shown.code == 3 && shown.err.contains("--yes="), "it waits for a yes alone: {shown:?}");
    has(&typed(&format!("{line} --yes={}", agreed(&shown)), Path::new("/"), &[]), "landed 1.0.1.0.", 0);
}

/// WHAT STANDS ON A BOARD IS SAID ONLY WHERE ONE WAS ASKED: a line with no kind, in a folder
/// of which a project was made and whose record is out, says with no board that none was
/// asked, and gives the line that asks. A board that was asked and has no project of it is
/// said to have none.
#[test]
fn a_line_with_no_kind_and_no_board_says_nothing_of_what_stands() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", b"one\n")]);
    let line = [s(&folder), "--published"];
    has(&stand.import(&[&line[..], &[&format!("--yes={}", agreed(&stand.import(&line)))]].concat()), "landed ", 0);
    fs::remove_dir_all(folder.join(".skep-folder")).unwrap();
    let asked_nothing = skep_in(&folder, &["import", "."], &NO_GIT_SETTINGS, None);
    assert!(asked_nothing.code == 3 && asked_nothing.err.contains("was not asked, since no board was named") && !asked_nothing.err.contains("no tree stands"), "{asked_nothing:?}");
    let asks = the_line(&asked_nothing, "skep import /").replace("<the board's address>", &stand.at);
    has(&typed(&format!("{asks} --dir {}", s(&stand.store)), Path::new("/"), &[]), "unchanged ", 0);
    let fresh = stand.folder("fresh", &[("a.txt", b"one\n")]);
    let none = stand.import(&[s(&fresh)]);
    assert!(none.code == 3 && none.err.contains("no tree stands at this folder") && !none.err.contains("was not asked"), "{none:?}");
}

/// Pastes a line into a `bash` that stands at `at`: the words that hold what no
/// text does are spelled as it and `zsh` read them.
fn in_a_bash(line: &str, at: &Path) -> Run {
    let line = line.replacen("skep ", &format!("{} ", crate::common::shell_word(env!("CARGO_BIN_EXE_skep"))), 1);
    let out = std::process::Command::new("bash").args(["-c", &line]).current_dir(at).env_remove("SKEP_BOARD").env_remove("SKEP_KEYSTORE").envs(NO_GIT_SETTINGS).output().unwrap();
    Run { code: out.status.code().unwrap_or(-1), out: String::from_utf8_lossy(&out.stdout).into_owned(), err: String::from_utf8_lossy(&out.stderr).into_owned() }
}
