//! THE TWENTY-EIGHTH COMMAND through the binary (`skep export`;
//! SOURCE-CLIENT-1127): THE USAGE FORMS refused before anything is read, exit
//! 2; A COMMIT brought in privately and written out again, held to git's own
//! tree of it; A WORKING FOLDER, which names the tree, the board and the person
//! by itself, from any folder in it, whatever the variables say; EACH ENDING by
//! its word, its exit, its rows and the line that comes next, and the members
//! of its document; and the folder an export did not finish, which an import
//! refuses with the export that does.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use crate::common::{s, skep, skep_in, skep_stdout_closed, Run};
use crate::import::{committed, document_of, git, put, Stand, NO_GIT_SETTINGS};

/// A port nothing listens at.
const DEAD: &str = "http://127.0.0.1:1";

/// Runs `skep export` in the folder `at` with the store named, and no board.
fn in_folder(stand: &Stand, at: &Path, args: &[&str], envs: &[(&str, &str)]) -> Run {
    skep_in(at, &[&["export"], args, &["--dir", s(&stand.store)]].concat(), envs, None)
}

/// Brings a folder of these files in as a look, and returns its tree and its
/// state.
fn look(stand: &Stand, name: &str, files: &[(&str, &[u8])]) -> (String, String) {
    let folder = stand.folder(name, files);
    looked(stand, &[s(&folder), "--private"])
}

fn looked(stand: &Stand, args: &[&str]) -> (String, String) {
    let run = stand.import(&[args, &["--json"]].concat());
    let document = document_of(&run);
    assert_eq!(run.code, 0, "{run:?}");
    (document["tree"].as_str().unwrap().to_string(), document["snapshot"]["address"].as_str().unwrap().to_string())
}

/// The rows beneath the line that opens stdout, which is `opens`.
#[track_caller]
fn rows<'r>(run: &'r Run, opens: &str) -> Vec<&'r str> {
    let mut lines = run.lines();
    assert_eq!((run.code, lines.remove(0)), (0, opens), "{run:?}");
    lines
}

#[test]
fn a_line_that_does_not_say_what_it_must_reads_nothing() {
    let dir = tempfile::tempdir().unwrap();
    for (args, words) in [
        (&["export"][..], "--board (or SKEP_BOARD) is required"),
        (&["export", "out", "--board", DEAD], "'out' is no tree's address: `skep export <tree> [<folder>]`"),
        (&["export", "1.0.1", "--board", DEAD], "'1.0.1' is no tree's address"),
        (&["export", "1.0.1.0.7", "out", "more"], "`export` takes <tree> and <folder> and no more"),
        (&["export", "1.0.1.0.7", "--at", "HEAD", "--board", DEAD], "--at: 'HEAD' is neither a state's address nor a position of the board; `--commit` takes a git commit's id"),
        (&["export", "1.0.1.0.7", "--at", "9", "--commit", "abcd"], "`--at` and `--commit` belong to two forms of `export`: give one"),
        (&["export", "--git", "HEAD"], "`--commit <id>` names a state by the commit it came from"),
        (&["export", "1.0.1.0.7", "--label", "x", "--board", DEAD], "`--label` is not read by `export`"),
    ] {
        let run = skep_in(dir.path(), args, &[], None);
        assert!(run.code == 2 && run.err.contains(words) && run.out.is_empty(), "{args:?}: {run:?}");
    }
    let run = skep_in(dir.path(), &["export", "--board", DEAD], &[("SKEP_TREE", "mine")], None);
    assert!(run.code == 2 && run.err.contains("SKEP_TREE: 'mine' is no tree's address"), "{run:?}");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0, "nothing is written");
}

/// Git's own tree id of what stands in `folder`, less what skep keeps there,
/// built in an index and a store that are thrown away.
fn tree_of(repository: &Path, folder: &Path, scratch: &Path) -> String {
    let index = scratch.join("index");
    let _ = fs::remove_file(&index);
    let run = |args: &[&str]| {
        let mut git = Command::new("git");
        git.arg("-C").arg(folder).args(["-c", "core.autocrlf=false", "-c", "core.fileMode=true", "-c", "core.symlinks=true", "-c", "core.precomposeunicode=false", "-c", "core.ignorecase=false"]).args(args);
        git.envs(NO_GIT_SETTINGS).env("GIT_DIR", repository.join(".git")).env("GIT_WORK_TREE", folder).env("GIT_INDEX_FILE", &index);
        let out = git.output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    run(&["add", "-A", "-f", ".", ":(exclude).skep-folder"]);
    run(&["write-tree"])
}

/// A commit goes out as it came in: git gives what the export wrote the tree id
/// of the commit, a text, one that runs, a symlink, a file of nothing, one that
/// is no text and names that are not plain among it. It is found by its commit,
/// and by a shortened id.
#[test]
fn a_commit_goes_out_again_as_git_has_it() {
    let stand = Stand::new();
    let repository = stand.folder("repository", &[
        ("README.md", b"# one\n"),
        ("a b/\u{e9}t\u{e9}.txt", b"not ASCII\r\n"),
        ("deep/er/run.sh", b"#!/bin/sh\n"),
        ("empty", b""),
        ("logo.png", b"\x89PNG\0\0\xff"),
        (".gitattributes", b"*.txt text eol=lf\n"),
        ("latin1.c", b"caf\xe9\n"),
    ]);
    fs::set_permissions(repository.join("deep/er/run.sh"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("deep/er/run.sh", repository.join("latest")).unwrap();
    let commit = committed(&repository);
    let (tree, state) = looked(&stand, &[s(&repository), "--private", "--git", "HEAD"]);

    let out = stand.dir.path().join("out");
    let run = stand.export(&[&tree, s(&out), "--commit", &commit[..10]]);
    assert_eq!(rows(&run, &format!("done {state}")).len(), 8, "{run:?}");
    assert_eq!(tree_of(&repository, &out, stand.dir.path()), git(&repository, &["rev-parse", "HEAD^{tree}"]));
    assert!(run.err.contains("Not applied: .gitattributes.") && !run.err.contains(&git(&repository, &["rev-parse", "HEAD^{tree}"])), "no id of git's in its own answer: {}", run.err);
    // Git carries nothing that skep keeps there.
    git(&out, &["init", "-q"]);
    assert!(!git(&out, &["status", "--porcelain", "--untracked-files=all"]).contains(".skep-folder"));

    // One byte more, and git says so: the compare is no empty one.
    fs::write(out.join("README.md"), b"# one \n").unwrap();
    assert_ne!(tree_of(&repository, &out, stand.dir.path()), git(&repository, &["rev-parse", "HEAD^{tree}"]));
    let refused = stand.export(&[&tree, s(&out), "--commit", "main"]);
    assert!(refused.code == 3 && refused.err.contains("git rev-parse 'main^{commit}'"), "{refused:?}");
}

/// In a working folder the line needs no tree, no board and no principal: the
/// folder's record names all three, and a variable that says otherwise is told
/// and not gone by. A row's path is spelled from where the line was typed, and
/// the document's from the root.
#[test]
fn a_working_folder_names_its_own_settings_wherever_in_it_the_line_is_typed() {
    let stand = Stand::new();
    let (tree, state) = look(&stand, "project", &[("a.txt", b"one\n"), ("src/b.txt", b"two\n"), ("src/deep/c.txt", b"three\n")]);
    let within = stand.folder("within", &[]);
    let first = in_folder(&stand, &within, &[&tree, "--board", &stand.at], &[]);
    let out = within.join("project");
    assert_eq!(rows(&first, &format!("done {state}")), ["written    a.txt", "written    src/b.txt", "written    src/deep/c.txt"], "a new folder, called what the tree is");
    assert!(first.err.contains("The folder is output") && first.err.contains("a look, for reading") && first.err.contains(&format!("`skep import <folder> --published --board {} ", stand.at)), "{}", first.err);

    let src = out.join("src");
    fs::remove_file(out.join("a.txt")).unwrap();
    fs::write(src.join("b.txt"), b"mine\n").unwrap();
    let run = in_folder(&stand, &src, &[], &[("SKEP_BOARD", DEAD), ("SKEP_PRINCIPAL", "9"), ("SKEP_TREE", "1.0.1.0.99")]);
    assert_eq!(rows(&run, &format!("done {state}")), ["left       b.txt", "again      ../a.txt"]);
    for (variable, holds) in [("SKEP_BOARD", stand.at.as_str()), ("SKEP_PRINCIPAL", "1"), ("SKEP_TREE", &tree)] {
        assert!(run.err.lines().any(|line| line.starts_with(variable) && line.ends_with(&format!("The folder's holds: {holds}."))), "{variable}: {}", run.err);
    }
    let said: Vec<&str> = run.err.lines().skip(3).collect();
    assert!(said[0].starts_with("src/b.txt was edited here, and is left as it stands") && said[0].contains("To take it back, move the file out of this folder: the next `skep export`") && !said[0].contains("--discard"), "{said:?}");

    let run = in_folder(&stand, &src, &["--json"], &[]);
    let document = document_of(&run);
    assert_eq!((run.code, &document["outcome"], &document["left"][0]["path"]), (0, &"unchanged".into(), &"src/b.txt".into()), "{document}");

    // The folder keeps to its tree; and a board that is not the folder's
    // leaves it, which is said.
    let run = in_folder(&stand, &src, &["1.0.1.0.99"], &[]);
    assert!(run.code == 3 && run.out == "refused\n" && run.err.contains(&tree) && run.err.contains("1.0.1.0.99") && run.err.contains("into a new folder"), "{run:?}");
    let other = Stand::of_its_own();
    let run = in_folder(&other, &src, &["--board", &other.at], &[]);
    assert!(run.code == 3 && run.err.contains("so this line is run as outside of it") && run.err.contains("No tree is named"), "{run:?}");
    let run = in_folder(&other, &src, &["1.0.1.0.99", s(&out), "--board", &other.at], &[]);
    assert!(run.code == 3 && run.err.contains("on another board") && run.err.contains(&other.at) && run.err.contains(&stand.at), "{run:?}");
    // A board that the record names in a line of its own makes no line here.
    let config = out.join(".skep-folder/config");
    let text = fs::read_to_string(&config).unwrap().replace(&stand.at, "x\\n  next: y");
    fs::write(&config, text).unwrap();
    for (line, environment) in [(vec!["--board", &other.at], vec![]), (vec![], vec![("SKEP_BOARD", other.at.as_str())])] {
        let run = in_folder(&other, &src, &line, &environment);
        assert!(run.code != 0 && run.err.contains("x\\n  next: y") && !run.err.lines().any(|line| line.trim_start().starts_with("next: y")), "{run:?}");
    }
}

/// The members of the one document, at whatever ending.
const MEMBERS: [&str; 22] = [
    "again", "before", "emptied", "ending", "folder", "kept_files", "left", "left_out", "left_out_not_known", "next", "not_applied", "not_rendered", "outcome", "published", "refused_paths", "removed", "renamed", "respelled", "said", "snapshot", "tree", "written",
];

fn members(document: &Value) -> Vec<&str> {
    document.as_object().unwrap().keys().map(String::as_str).collect()
}

/// Each ending has its word, its exit, a document of the same members, and the
/// line that comes next where the same one finishes the act: a script that goes
/// on past the export builds no folder that is as it was.
#[test]
fn each_ending_has_its_word_its_exit_and_its_document() {
    let stand = Stand::new();
    let (tree, state) = look(&stand, "project", &[("a.txt", b"one\n")]);
    let out = stand.dir.path().join("out");
    let documented = |run: &Run, word: &str, code: i32| {
        let document = document_of(run);
        assert_eq!((run.code, &document["outcome"], &document["ending"]), (code, &word.into(), &word.into()), "{run:?}");
        assert_eq!(members(&document), MEMBERS);
        document
    };
    let done = documented(&stand.export(&[&tree, s(&out), "--json"]), "done", 0);
    assert_eq!((&done["tree"], &done["published"], &done["snapshot"]["address"], &done["before"], &done["next"]), (&tree.as_str().into(), &false.into(), &state.as_str().into(), &Value::Null, &Value::Null));
    assert_eq!((&done["written"], done["folder"].as_str().map(PathBuf::from)), (&serde_json::json!(["a.txt"]), Some(fs::canonicalize(&out).unwrap())));
    documented(&stand.export(&[&tree, s(&out), "--json"]), "unchanged", 0);

    let holds = stand.folder("holds", &[("own.txt", b"mine\n")]);
    let refused = documented(&stand.export(&[&tree, s(&holds), "--json"]), "refused", 3);
    assert_eq!(refused["next"], Value::Null, "the same line meets it again");
    let run = skep(&["export", &tree, s(&holds), "--board", &stand.at], &[("SKEP_KEYSTORE", s(&stand.dir.path().join("none")))], None);
    assert!(run.code == 3 && run.out == "refused\n", "{run:?}");
    let guest = skep(&["export", &tree, s(&stand.dir.path().join("guest")), "--board", &stand.at], &[("SKEP_KEYSTORE", s(&stand.dir.path().join("none")))], None);
    assert!(guest.code == 3 && guest.err.contains("is not a guest's to read"), "{guest:?}");
    assert!(!stand.dir.path().join("guest").exists() && !stand.dir.path().join("none").exists());

    let far = stand.dir.path().join("far");
    let run = skep(&["export", &tree, s(&far), "--board", DEAD, "--dir", s(&stand.store)], &[], None);
    assert_eq!((run.code, run.out.as_str(), far.exists()), (4, "stopped\n", false), "{run:?}");
    let next = format!("next: skep export {tree} {} --board {DEAD} --dir {}", s(&far), s(&stand.store));
    assert!(run.err.contains("No file of the folder was changed.") && run.err.contains("act: nothing was sent") && run.err.contains(&next), "{}", run.err);
    let stopped = documented(&skep(&["export", &tree, s(&far), "--board", DEAD, "--dir", s(&stand.store), "--principal", "1", "--json"], &[], None), "stopped", 4);
    assert_eq!((&stopped["next"]["same"], stopped["folder"].as_str()), (&true.into(), Some(s(&far))));

    // In a working folder of the tree the line names the other folder that was
    // asked for, or it would bring this one up to date.
    let run = in_folder(&stand, &out, &[&tree, "../beside it", "--board", DEAD], &[]);
    assert!(run.code == 4 && run.err.contains(&format!("next: skep export {tree} '{}' --board {DEAD}", s(&fs::canonicalize(stand.dir.path()).unwrap().join("out/../beside it")))), "{run:?}");
}

/// A folder's record that is not gone by ends the line as any other refusal
/// does, typed in the folder and given by its path alike: with its word, its
/// document and, for one in an older form, the way on.
#[test]
fn a_record_that_is_not_gone_by_is_refused_with_its_word_and_its_document() {
    let stand = Stand::new();
    let (tree, _) = look(&stand, "project", &[("a.txt", b"one\n")]);
    let out = stand.dir.path().join("out");
    stand.export(&[&tree, s(&out)]);
    put(&out, ".skep-folder/aside/1/a.txt", b"mine\n");
    let config = out.join(".skep-folder/config");
    let as_it_was: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    let mut older = as_it_was.clone();
    older.as_object_mut().unwrap().remove("going");
    let mut newer = as_it_was.clone();
    newer["version"] = 2.into();
    for (text, says) in [("{".to_string(), "does not read"), (older.to_string(), "Export the tree into a new folder instead"), (newer.to_string(), "written by a newer build")] {
        fs::write(&config, &text).unwrap();
        for (at, args) in [(out.as_path(), vec![]), (stand.dir.path(), vec![tree.as_str(), s(&out), "--board", &stand.at])] {
            let run = in_folder(&stand, at, &args, &[]);
            assert!(run.code == 3 && run.out.starts_with("refused\n") && run.err.contains(says), "{run:?}");
            let document = document_of(&in_folder(&stand, at, &[&args[..], &["--json"]].concat(), &[]));
            assert_eq!((members(&document), &document["outcome"], &document["next"]), (MEMBERS.to_vec(), &"refused".into(), &Value::Null));
            assert_eq!(document["folder"].as_str().map(|folder| fs::canonicalize(folder).unwrap()), Some(fs::canonicalize(&out).unwrap()));
            assert_eq!(document["kept_files"][0]["copy"], ".skep-folder/aside/1/a.txt", "a copy that stands there is told of");
        }
    }
    // So does a board on the line that does not say whether it is the folder's.
    fs::write(&config, as_it_was.to_string()).unwrap();
    let run = in_folder(&stand, &out, &["--board", DEAD, "--json"], &[]);
    assert_eq!((run.code, &document_of(&run)["outcome"]), (4, &"stopped".into()), "{run:?}");
}

/// Where stdout takes nothing the command ends by that, and has said all the
/// same what stands aside: nobody else would.
#[test]
fn a_copy_set_aside_is_said_where_nobody_reads_stdout() {
    let stand = Stand::new();
    let (tree, _) = look(&stand, "project", &[("a.txt", b"one\n")]);
    let out = stand.dir.path().join("out");
    stand.export(&[&tree, s(&out)]);
    put(&out, ".skep-folder/aside/1/a.txt", b"mine\n");
    for more in [&[][..], &["--json"]] {
        let run = skep_stdout_closed(&[&["export", &tree, s(&out), "--board", &stand.at, "--dir", s(&stand.store)], more].concat(), b"");
        assert!(run.code == 3 && run.err.contains("stands at .skep-folder/aside/1/a.txt") && run.err.contains("stdout refused this command's data"), "{run:?}");
    }
}

/// A principal that the folder's record alone names, whose key is not here, is
/// nobody the line named: the board is asked as a guest, and that is said.
#[test]
fn a_folder_that_an_account_wrote_is_asked_about_as_a_guest_where_its_key_is_not() {
    let stand = Stand::new();
    let (tree, _) = look(&stand, "project", &[("a.txt", b"one\n")]);
    let out = stand.dir.path().join("out");
    stand.export(&[&tree, s(&out)]);
    let none = stand.dir.path().join("none");
    let run = skep_in(&out, &["export"], &[("SKEP_KEYSTORE", s(&none))], None);
    // It is a look, so a guest is refused: by the board's word, and not for want
    // of a key.
    assert!(run.code == 3 && run.err.contains("names principal 1, whose key is not here, so the board is asked as a guest") && run.err.contains("is not a guest's to read"), "{run:?}");
    let run = skep_in(&out, &["export", "--principal", "1"], &[("SKEP_KEYSTORE", s(&none))], None);
    assert!(run.code == 3 && !run.err.contains("asked as a guest"), "one that the line names is held to: {run:?}");
    assert!(!none.exists());
}

/// Where nothing names a tree none is picked: the refusal lists the account's.
/// A variable names one for a line typed outside of any working folder.
#[test]
fn no_tree_is_picked_and_a_variable_may_name_one() {
    let stand = Stand::new();
    let (tree, state) = look(&stand, "project", &[("a.txt", b"one\n")]);
    let nowhere = stand.folder("nowhere", &[]);
    let run = in_folder(&stand, &nowhere, &["--board", &stand.at], &[]);
    assert!(run.code == 3 && run.out == "refused\n" && run.err.contains("No tree is named") && run.err.contains(&format!("{tree}  ")) && run.err.contains("project"), "{run:?}");
    assert_eq!(fs::read_dir(&nowhere).unwrap().count(), 0);
    let run = in_folder(&stand, &nowhere, &["--board", &stand.at], &[("SKEP_TREE", &tree)]);
    assert_eq!(rows(&run, &format!("done {state}")), ["written    a.txt"], "no tree of a folder's, so none is told apart: {run:?}");
}

/// A folder whose export has not ended is no import's to look at: the refusal
/// gives the line of the export that finishes it, and that line does.
#[test]
fn an_import_of_a_half_written_folder_names_the_export_that_finishes_it() {
    let stand = Stand::new();
    let (tree, state) = look(&stand, "project", &[("a.txt", b"one\n"), ("b.txt", b"two\n")]);
    let out = stand.dir.path().join("out");
    stand.export(&[&tree, s(&out)]);
    let out = fs::canonicalize(out).unwrap();
    // As a kill leaves it among its writes.
    let at = out.join(".skep-folder/config");
    let mut config: Value = serde_json::from_slice(&fs::read(&at).unwrap()).unwrap();
    config["going"] = config["base"].take();
    fs::write(&at, config.to_string()).unwrap();
    fs::remove_file(out.join("b.txt")).unwrap();

    for args in [&["--private"][..], &["--private", "--dry-run"], &[]] {
        let run = stand.import(&[&[s(&out)], args].concat());
        assert_eq!((run.code, run.out.as_str()), (3, "refused\n"), "{run:?}");
        assert!(run.err.contains(&format!("an export that was bringing it to {state} has not ended")), "{}", run.err);
        assert!(run.err.contains(&format!("next: skep export {tree} {} --at {state} --board {} --dir {}", s(&out), stand.at, s(&stand.store))), "{}", run.err);
    }
    let run = stand.export(&[&tree, s(&out), "--at", &state]);
    assert_eq!(rows(&run, &format!("done {state}")), ["again      b.txt"]);
    put(&out, "c.txt", b"three\n");
    let run = stand.import(&[s(&out), "--private"]);
    assert_eq!(run.code, 0, "{run:?}");
}
