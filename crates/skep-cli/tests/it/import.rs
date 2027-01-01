//! THE TWENTY-SIXTH COMMAND through the binary (`skep import`;
//! TREE-RECORD-1685, TREE-RECORD-1708, SOURCE-CLIENT-1126): THE USAGE FORMS
//! refused before a file or a board is read, exit 2; THE PLAN of a folder and
//! of a commit, its word and its rows on stdout and one sentence on stderr, or
//! the one document; WHAT A BOARD IS ASKED, each request by its route and its
//! `op`, none of which writes; what the plan says where there is no board, no
//! key, no claim, no upload taken and no answer; and THE ACT: each ending by
//! its word, its exit and the line that comes next, the members of its
//! document, the last line run again on another board, the tree's name, the
//! word that ends uploads, typed at a terminal, and the published import that
//! is refused.

use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use skep_client::board::frames::{self, T_PIECE};
use skep_client::board::{Answer, Board, Scope, Token};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::dial::PlainHttp;
use skep_client::media::upload::{self, deposits, Sender};
use skep_client::store::{Binding, FileStore};
use skep_client::tree::home::trees;
use skep_client::tree::names::Entry;
use skep_client::tree::read::Reader;
use skep_client::Origin;
use skepd::{embed, AuthOptions, MediaOptions, Skepd, DEFAULT_WORKERS};

use crate::ceremonies::{claim_board, claim_under_the_key};
use crate::common::{canned, on_a_terminal_typing, origin, s, shell_word, skep, spawn, spawn_behind_a_door, spawn_tapped, Passing, Run};

/// A port nothing listens at.
const DEAD: &str = "http://127.0.0.1:1";

/// The settings of git's a run is given: none of the machine's own.
pub const NO_GIT_SETTINGS: [(&str, &str); 2] = [("GIT_CONFIG_GLOBAL", "/dev/null"), ("GIT_CONFIG_NOSYSTEM", "1")];

/// `skep import` of `folder` as a dry run, with `extra`.
fn dry_run(folder: &Path, extra: &[&str]) -> Run {
    skep(&[&["import", s(folder), "--dry-run"], extra].concat(), &NO_GIT_SETTINGS, None)
}

/// What a run that did not end well says on stderr, a line each.
fn said_of(run: &Run) -> Vec<&str> {
    run.err.strip_prefix("skep: ").unwrap_or(&run.err).lines().map(|line| line.strip_prefix("  ").unwrap_or(line)).collect()
}

/// The rows of a plan that ended well, beneath the line its word opens, its
/// sentence on stderr; and what was not tried, with the yes of a published one.
fn rows(run: &Run) -> Vec<&str> {
    assert_eq!(run.code, 0, "{run:?}");
    assert!(run.err.starts_with("Nothing was written: this import would bring in "), "{}", run.err);
    assert!(run.err.lines().skip(1).all(|line| line.contains(" was not tried") || line.starts_with("No digest is given") || line.starts_with("The yes to this plan") || line.starts_with("The check for secrets") || line.starts_with("  ") || line.contains("goes on") || line.contains("agent") || line.starts_with("Judged")), "no more than that: {}", run.err);
    let mut lines = run.lines();
    assert_eq!(lines.remove(0), "done", "{}", run.out);
    lines
}

/// Asserts that a run printed `row`.
fn printed(run: &Run, row: &str) {
    let rows = rows(run);
    assert!(rows.contains(&row), "`{row}` is no row of:\n{}", run.out);
}

/// The document of a run given `--json`.
fn document(run: &Run) -> Value {
    assert_eq!(run.code, 0, "{run:?}");
    document_of(run)
}

/// The one document a run printed, however it ended.
pub fn document_of(run: &Run) -> Value {
    serde_json::from_str(&run.out).unwrap_or_else(|e| panic!("{e}: {}", run.out))
}

/// Writes `bytes` at `path` in `folder`, the folders above it made.
pub fn put(folder: &Path, path: &str, bytes: &[u8]) {
    let at = folder.join(path);
    fs::create_dir_all(at.parent().expect("a folder above")).unwrap();
    fs::write(at, bytes).unwrap();
}

/// A folder of two texts, a binary, and what its ignore file leaves out.
fn project(dir: &Path) -> PathBuf {
    let folder = dir.join("project");
    for (path, bytes) in [("a.txt", &b"write to ann@example.org\n"[..]), ("src/b.txt", b"two\n"), ("logo.png", b"\x89PNG\0\0"), (".gitignore", b"target/\n"), ("target/out", b"built\n")] {
        put(&folder, path, bytes);
    }
    folder
}

/// The rows of [`project`]'s files, and of what it leaves out.
const PROJECT: [&str; 5] = [
    "text      100644             8  .gitignore",
    "text      100644            25  a.txt",
    "upload    100644             6  logo.png",
    "text      100644             4  src/b.txt",
    "left out  ignore   target/  .gitignore:1: target/",
];

/// The same as a published plan shows them, which says beside each how many e-mail
/// addresses stand in it.
const PUBLISHED: [&str; 5] = [
    PROJECT[0],
    "text      100644            25  a.txt  (1 e-mail address)",
    "upload    100644             6  logo.png  (not searched for e-mail addresses)",
    PROJECT[3],
    PROJECT[4],
];

/// Runs the suite's own git over `folder`, under no setting of the machine's.
pub fn git(folder: &Path, args: &[&str]) -> String {
    let mut git = Command::new("git");
    git.arg("-C").arg(folder).args(args).envs(NO_GIT_SETTINGS);
    for name in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_CEILING_DIRECTORIES"] {
        git.env_remove(name);
    }
    let out = git.output().expect("git runs");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// Makes `folder` a repository, each setting of its own stated, and commits
/// what git takes of it.
pub fn committed(folder: &Path) -> String {
    git(folder, &["init", "-q", "-b", "main"]);
    for (name, value) in [
        ("core.ignorecase", "false"),
        ("core.precomposeunicode", "false"),
        ("core.fileMode", "true"),
        ("core.symlinks", "true"),
        ("core.excludesFile", "/dev/null"),
        ("maintenance.auto", "false"),
        ("user.name", "skep"),
        ("user.email", "skep@example.invalid"),
    ] {
        git(folder, &["config", name, value]);
    }
    git(folder, &["add", "-A"]);
    git(folder, &["commit", "-q", "-m", "a commit"]);
    git(folder, &["rev-parse", "HEAD"])
}

/// THE USAGE FORMS are judged before anything is read: each at a folder that
/// is not there and a board that nothing serves, and the whole form is the one
/// that gets as far as the folder.
#[test]
fn a_line_that_does_not_say_what_it_must_reads_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let nowhere = dir.path().join("nowhere");
    let run = |extra: &[&str]| skep(&[&["import", s(&nowhere), "--board", DEAD, "--dir", s(&dir.path().join("store"))], extra].concat(), &[], None);
    let refused = |extra: &[&str], words: &[&str]| {
        let r = run(extra);
        assert_eq!(r.code, 2, "{extra:?}: {r:?}");
        let said = r.err.split("\n\nMake a tree of a folder or commit.\n").next().unwrap();
        assert!(words.iter().all(|word| said.contains(word)), "{extra:?}: {said}");
        assert!(r.out.is_empty() && !said.contains("nowhere"), "{extra:?}: {r:?}");
    };
    refused(&["--dry-run", "--published", "--private"], &["`--published` and `--private` belong to two forms of `import`: give one"]);
    refused(&["--private", "--label", "mine"], &["`--label` is not read by `import`", "`--name <words>` names the tree"]);
    // What says that a folder is meant as it stands says nothing beside a commit, a look,
    // or an import that was begun already.
    refused(&["--allow-dirty"], &["`--allow-dirty` belongs to `import --published` and is refused without `--published`"]);
    for form in [&["--published", "--git", "HEAD"][..], &["--private"], &["--continue"], &["--abandon"]] {
        let other = form.last().copied().filter(|word| word.starts_with("--")).unwrap_or("--git");
        refused(&[form, &["--allow-dirty"]].concat(), &["`--allow-dirty`", "belong to two forms of `import`: give one", other]);
    }
    refused(&["--dry-run", "--published", "--at", "HEAD"], &["`--at` is not a flag of `import`: `--git <revision>` brings in a commit"]);
    for pattern in ["#a", "!", "a\nb"] {
        refused(&["--dry-run", "--published", "--exclude", pattern], &["--exclude: "]);
    }
    let r = skep(&["import", "--dry-run", "--published"], &[], None);
    assert!(r.code == 2 && r.err.contains("<folder> is required"), "{r:?}");
    for form in ["--private", "--continue", "--abandon"] {
        let r = skep(&["import", s(&nowhere), form], &[], None);
        assert!(r.code == 2 && r.err.contains("--board (or SKEP_BOARD) is required") && r.out.is_empty(), "an act needs a board: {r:?}");
    }
    for asked in ["--dry-run", "-n"] {
        let r = run(&[asked, "--published"]);
        assert!((r.code, r.out.as_str()) == (3, "refused\n") && r.err.contains("nowhere is no folder to import"), "the whole form reads the folder: {r:?}");
    }
    // An act asks the board first, and none answers.
    for form in ["--private", "--continue", "--abandon"] {
        let r = run(&[form]);
        assert!((r.code, r.out.as_str()) == (4, "stopped\n") && r.err.contains("Nothing was written.") && r.err.contains("act: nothing was sent"), "{form}: {r:?}");
    }
    assert!(!dir.path().join("store").exists(), "nothing is written");
}

#[test]
fn a_dry_run_with_no_board_prints_the_plan_and_what_it_could_not_ask() {
    let dir = tempfile::tempdir().unwrap();
    let folder = project(dir.path());
    let run = dry_run(&folder, &["--published", "--exclude", "*.tmp"]);
    let printed_rows = rows(&run);
    assert_eq!(printed_rows[..5], PUBLISHED);
    for line in [
        "Published: anyone who can reach this board can read it, with an account there or with none, and it can never be taken back. Whether it is a notebook, which this device alone may reach, is not known: no board was named (`--board`, or SKEP_BOARD).",
        "The record will say, to every reader and for good: that the files came from a folder, without where it stands; what the project is called, which is this folder's own name where `--name` gives no other; the patterns you left files out by, *.tmp, and a pattern can itself give a file's name; that files were left out by an ignore file, without their names or their number; and which build of skep wrote it.",
        "1 e-mail address stands in these files, and will be published as it stands. In: a.txt (1).",
        "Whether this board takes uploads is not known: no board was named (`--board`, or SKEP_BOARD). On one that takes none, an import that has such a file to send is refused.",
        "In how many parts its record goes out is not known: no board was named (`--board`, or SKEP_BOARD).",
        "That is no promise for the act: the files, and what is looked for, can change before it.",
        "Not looked into, since it is not text: logo.png. Its bytes were looked through as they stand, and nothing that is packed in it was.",
    ] {
        printed(&run, line);
    }
    assert!(run.err.contains("4 files, 43 bytes, as a published tree called project, and leave out 1 path."), "{}", run.err);

    // `-n` is `--dry-run`, and the document holds what the rows and the
    // sentence say.
    let json = skep(&["import", s(&folder), "-n", "--published", "--exclude", "*.tmp", "--json"], &[], None);
    let document = document_of(&json);
    assert_eq!((json.code, &document["ending"], &document["digest"]), (0, &json!("done"), &json!(null)));
    assert!(run.err.contains(document["sentence"].as_str().unwrap()), "{}", run.err);
    let said: Vec<&str> = document["said"].as_array().unwrap().iter().map(|line| line.as_str().unwrap()).collect();
    let of_the_screen: Vec<&str> = printed_rows[5..].iter().copied().chain(said_of(&run)).collect();
    assert_eq!(said, of_the_screen, "the plan's lines, and what is said beside it");
    assert_eq!(document["files"].as_array().unwrap().len(), 4);
    assert_eq!((&document["left_out_paths"][0]["path"], &document["left_out_paths"][0]["arm"]), (&"target".into(), &"ignore".into()));
    assert_eq!((&document["statement"]["act"], &document["statement"]["published"], &document["statement"]["left_out"]), (&"first_import".into(), &true.into(), &json!(["ignore"])));

    let private = dry_run(&folder, &["--private"]);
    assert!(rows(&private).iter().any(|row| row.starts_with("A private look, for reading and not for work: ")), "{}", private.out);
}

#[test]
fn a_revision_brings_in_its_commit_and_a_git_that_fails_stops_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let folder = project(dir.path());
    let commit = committed(&folder);
    put(&folder, "a.txt", b"edited\n");
    put(&folder, "new.txt", b"new\n");

    let of_commit = dry_run(&folder.join("src"), &["--published", "--git", "HEAD"]);
    let real = fs::canonicalize(&folder).unwrap();
    // The files stand first, and the lines of the choice together behind them.
    assert_eq!(rows(&of_commit)[..2], [PROJECT[0].to_string(), format!("{}  (1 e-mail address)", PROJECT[1])]);
    for line in [
        format!("Commit {commit}, under refs/heads/main, comes in as git stores it, with nothing of a working tree."),
        format!("It comes in whole, from the root of the repository at {}.", s(&real)),
        "It holds no `.skepignore`; its `.gitignore` files and git's other lists leave nothing out of a commit, which holds what git was told to keep.".to_string(),
    ] {
        printed(&of_commit, &line);
    }
    assert!(of_commit.err.contains("No digest is given") && !of_commit.err.contains("--yes="), "no board says which one it is: {}", of_commit.err);
    assert!(of_commit.err.contains("4 files, 43 bytes, as a published tree called project"), "{}", of_commit.err);

    let of_folder = dry_run(&folder, &["--published"]);
    let differs = format!("1 file differs from commit {commit}. Edited here, 1 of them: a.txt. Not in it at all, 1 file: new.txt.");
    assert!(of_folder.code == 3 && of_folder.out.starts_with("refused\n") && of_folder.lines().contains(&differs.as_str()) && of_folder.err.contains(&differs), "{of_folder:?}");
    printed(&dry_run(&folder, &["--published", "--allow-dirty"]), &differs);

    fs::write(folder.join(".git/config"), "[core\n").unwrap();
    for extra in [&["--published"][..], &["--published", "--git", "HEAD"]] {
        let run = dry_run(&folder, extra);
        assert_eq!((run.code, run.out.as_str()), (3, "refused\n"), "{run:?}");
        assert!(run.err.contains("git repository stands here, by ") && run.err.contains("bad config"), "{}", run.err);
    }
}

/// The `op`s a dry run may send: each a read.
const READS: [&str; 8] = ["doc_metadata", "principal_prefix", "key_set", "delegator", "takedown_status", "publish_cost", "window_ftt", "retrieve_v"];

#[test]
fn a_dry_run_sends_a_board_reads_alone_and_closes_its_session() {
    let dir = tempfile::tempdir().unwrap();
    let folder = project(dir.path());
    let (_daemon, tap) = spawn_tapped(&dir.path().join("board"));
    let store = dir.path().join("store");
    claim_board(&tap.origin, &store, &dir.path().join("anchors"));
    let board = Board::new(Origin::parse(&tap.origin).unwrap(), PlainHttp::new());
    let position = || board.health().unwrap().log_position();
    /// The requests a run made, each by its route, and a frame by its `op`.
    fn asked(requests: &[(String, String)]) -> Vec<String> {
        requests
            .iter()
            .map(|(line, body)| {
                let route = line.split(' ').take(2).collect::<Vec<&str>>().join(" ");
                let route = route.split('?').next().unwrap().to_string();
                if route != "POST /op" {
                    return route;
                }
                let frame: Value = serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"));
                format!("op {}", frame["op"].as_str().expect("an op"))
            })
            .collect()
    }

    let before = position();
    let sent = tap.requests().len();
    let run = dry_run(&folder, &["--published", "--board", &tap.origin, "--dir", s(&store)]);
    let with_a_key = asked(&tap.requests()[sent..]);
    assert_eq!(position(), before, "nothing landed");
    assert_eq!(with_a_key, WITH_A_KEY);
    for op in with_a_key.iter().filter_map(|request| request.strip_prefix("op ")) {
        assert!(READS.contains(&op), "`{op}` is a read");
    }
    printed(&run, "Its record has 83 positions, and goes out in 1 part. A position is one byte of text, or one whole file that was sent by the upload.");

    let sent = tap.requests().len();
    let run = dry_run(&folder, &["--published", "--board", &tap.origin, "--dir", s(&dir.path().join("empty"))]);
    let without = asked(&tap.requests()[sent..]);
    // The last names the board that the plan is for.
    assert_eq!(without, ["GET /health", "op publish_cost", "op retrieve_v"]);
    assert_eq!(position(), before, "nothing landed");
    printed(&run, "Its record has 83 positions, and goes out in 1 part. A position is one byte of text, or one whole file that was sent by the upload.");
    assert!(!dir.path().join("empty").exists(), "no store is made");
}

/// What a dry run asks of a board with a key of an account's in the store.
const WITH_A_KEY: [&str; 14] = [
    "GET /health",
    "GET /health",
    "op principal_prefix",
    "op key_set",
    "GET /challenge",
    "POST /session",
    "op doc_metadata",
    "op retrieve_v",
    "op window_ftt",
    "op window_ftt",
    "op key_set",
    "GET /blob/upload",
    "op publish_cost",
    "POST /session/close",
];

#[test]
fn the_uploads_are_held_to_the_accounts_own_figures() {
    let dir = tempfile::tempdir().unwrap();
    let folder = project(dir.path());
    put(&folder, "sent.png", b"\x89PNG\0sent");
    let daemon = spawn(&dir.path().join("board"), false);
    let (at, store) = (origin(daemon.port()), dir.path().join("store"));
    claim_board(&at, &store, &dir.path().join("anchors"));
    let board = Board::new(Origin::parse(&at).unwrap(), PlainHttp::new());
    let run = |extra: &[&str]| dry_run(&folder, &[&["--published", "--board", &at, "--dir", s(&store)], extra].concat());

    // One of the two is sent beforehand, and stands under its lease.
    let files = FileStore::open(&store);
    let Some(Binding::Enrollment { principal, account, fingerprint, .. }) = files.all_bindings().unwrap().into_iter().find(|binding| matches!(binding, Binding::Enrollment { principal: 1, .. })) else {
        panic!("the claim bound its key")
    };
    let signer = files.load(&files.key_path(&fingerprint)).unwrap().signer();
    let session = handshake(&board, Scope::Content, &signer, principal, Site::Session).unwrap();
    Sender::new(&board, session.token()).unwrap().send(&mut Cursor::new(b"\x89PNG\0sent"), 9).unwrap();
    let figures = deposits(&board, Some(session.token())).unwrap();
    session.close().unwrap();
    assert_eq!((figures.pending, figures.deposits.len()), (9, 1));

    let printed_run = run(&[]);
    let left = match figures.room() {
        Some(room) => format!("which has at least {} bytes left after them", room - 6),
        None => "which has no limit".to_string(),
    };
    printed(&printed_run, &format!("2 files, 15 bytes, go by upload. They are kept for as long as this board stands, and counted as long against {account}, {left}."));
    printed(&printed_run, "Of that, 9 bytes are on this board already, and would not be sent again.");
    let document = document_of(&run(&["--json"]));
    assert_eq!((&document["uploads"]["files"], &document["uploads"]["bytes"], &document["uploads"]["held"]), (&2.into(), &6.into(), &9.into()));
    assert_eq!((&document["account"], &document["not_asked"]), (&account.as_str().into(), &json!({"readers": "only a private import's plan says it"})));
}

/// The command's own refusals, the board never having refused anything.
#[test]
fn a_plan_past_a_bound_ends_3() {
    let dir = tempfile::tempdir().unwrap();
    let folder = project(dir.path());
    // The figures of an account that may use five bytes.
    let figures = r#"{"base":0,"pending":0,"per_account":5,"limits":null,"deposits":[],"uploads":[]}"#;
    let (_daemon, at) = spawn_behind_a_door(&dir.path().join("board"), |line, _| if line.starts_with("GET /blob/upload ") { Passing::Answered(200, figures.to_string()) } else { Passing::On });
    let store = dir.path().join("store");
    claim_board(&at, &store, &dir.path().join("anchors"));
    for said in ["--published", "--private"] {
        let run = dry_run(&folder, &[said, "--board", &at, "--dir", s(&store)]);
        assert_eq!((run.code, run.out.as_str()), (3, "refused\n"), "{run:?}");
        assert!(run.err.contains("the files that go by upload come to 6 bytes") && run.err.contains("past the 5 it may use"), "{}", run.err);
    }
}

/// A daemon that takes no uploads.
fn taking_none(dir: &Path) -> Skepd {
    let configured = |port: u16| {
        let mut opts = AuthOptions::default();
        opts.configured = vec![skepd::Origin::parse(&origin(port)).unwrap()];
        opts
    };
    let mut media = MediaOptions::default();
    media.uploads = false;
    crate::common::seeded::lay(dir);
    let daemon = embed(dir, 0, configured, media, DEFAULT_WORKERS).unwrap();
    daemon.wait_for_the_index(Duration::from_secs(60)).unwrap();
    daemon
}

/// A BOARD THAT TAKES NO UPLOADS stops an import that has a file to send, and
/// its dry run ends so too, its plan printed; the line that is next goes on
/// without the file, as it is typed.
#[test]
fn a_board_that_takes_no_uploads_stops_the_import_and_the_next_line_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let folder = project(dir.path());
    put(&folder, "named.bin", b"\0\0\0");
    let folder = fs::canonicalize(folder).unwrap();
    let daemon = taking_none(&dir.path().join("board"));
    let (at, store) = (origin(daemon.port()), dir.path().join("store"));
    claim_board(&at, &store, &dir.path().join("anchors"));
    let extra = ["--private", "--board", &at, "--dir", s(&store), "--per-byte", "named.bin"];
    for run in [dry_run(&folder, &extra), skep(&[&["import", s(&folder)], &extra[..]].concat(), &NO_GIT_SETTINGS, None)] {
        assert!(run.code == 3 && run.out.starts_with("refused\n"), "{run:?}");
        assert!(run.err.contains("Nothing was written: this board takes no uploads, and 1 of these files needs one: logo.png."), "{}", run.err);
    }
    assert!(dry_run(&folder, &extra).lines().contains(&"upload    100644             6  logo.png"), "the plan is printed all the same");
    let next = next_of(&skep(&[&["import", s(&folder)], &extra[..]].concat(), &NO_GIT_SETTINGS, None));
    assert_eq!(next, format!("skep import {} --private --per-byte named.bin --exclude /logo.png --board {at} --dir {}", s(&folder), s(&store)));
    let landed = typed(&next, dir.path(), &[]);
    assert!(landed.code == 0 && landed.out.starts_with("landed "), "{landed:?}");
}

/// The line that a run says comes next.
pub fn next_of(run: &Run) -> String {
    let at = run.err.lines().find_map(|line| line.trim().strip_prefix("next: ")).unwrap_or_else(|| panic!("no line comes next: {run:?}"));
    at.to_string()
}

/// Pastes `line` into a shell that stands in the folder `at`.
pub fn typed(line: &str, at: &Path, envs: &[(&str, &str)]) -> Run {
    let line = line.replacen("skep ", &format!("{} ", shell_word(env!("CARGO_BIN_EXE_skep"))), 1);
    let mut shell = Command::new("/bin/sh");
    shell.args(["-c", &line]).current_dir(at).env_remove("SKEP_BOARD").env_remove("SKEP_KEYSTORE").env_remove("SKEP_PRINCIPAL").envs(NO_GIT_SETTINGS).envs(envs.iter().copied());
    let out = shell.output().unwrap();
    Run { code: out.status.code().unwrap_or(-1), out: String::from_utf8(out.stdout).unwrap(), err: String::from_utf8(out.stderr).unwrap() }
}

#[test]
fn a_board_that_tells_less_leaves_the_plan_standing_and_is_said() {
    let dir = tempfile::tempdir().unwrap();
    let folder = project(dir.path());
    let store = dir.path().join("store");
    let run = |at: &str, word: &str, code: i32| {
        let run = dry_run(&folder, &["--published", "--board", at, "--dir", s(&store)]);
        assert_eq!((run.code, run.lines()[0], &run.lines()[1..6]), (code, word, &PUBLISHED[..]), "a board that tells nothing leaves out no file: {}", run.out);
        assert!(run.lines().iter().any(|row| row.starts_with(&format!("This writes to {at}. As which account is not known: "))), "the board is named by itself: {}", run.out);
        run
    };
    let unknown = |run: &Run, what: &str, why: &str| {
        assert!(run.lines().iter().any(|row| row.starts_with(what) && row.contains(why)), "`{what}…{why}` is not said in:\n{}", run.out);
    };
    let (uploads, editions, room) = ("Whether this board takes uploads is not known: ", "In how many parts its record goes out is not known: ", "Whether they fit what the account may use is not known: ");

    // No one has claimed it.
    let daemon = spawn(&dir.path().join("unclaimed"), false);
    let unclaimed = run(&origin(daemon.port()), "done", 0);
    unknown(&unclaimed, editions, "this board has not been claimed");
    unknown(&unclaimed, room, "this board has not been claimed");
    assert!(!unclaimed.out.contains(uploads), "it says that it takes them: {}", unclaimed.out);

    // It is claimed, and no key of the store's is an account's there.
    let daemon = spawn(&dir.path().join("claimed"), false);
    let at = origin(daemon.port());
    claim_board(&at, &dir.path().join("another"), &dir.path().join("anchors"));
    let no_key = run(&at, "done", 0);
    unknown(&no_key, "Whether unfinished uploads stand in this account is not known: ", "no session of an account's was opened");
    unknown(&no_key, room, "no session of an account's was opened (no principal for ");
    assert!(!no_key.out.contains(editions) && !no_key.out.contains(uploads), "{}", no_key.out);

    // Nothing answers, and what answers is no board: it is out of reach, as it
    // is for the act.
    for at in [DEAD.to_string(), canned(500, b"{}"), canned(200, b"[]")] {
        let silent = run(&at, "stopped", 4);
        assert_eq!(next_of(&silent), format!("skep import {} --published --dry-run --board {at} --dir {}", s(&fs::canonicalize(&folder).unwrap()), s(&store)));
        for what in [uploads, editions, room] {
            unknown(&silent, what, "the board gave no answer that reads (");
        }
    }
    // One that does not say whether it takes uploads is none that takes none.
    let quiet = run(&canned(200, br#"{"auth":{"claimant":null},"log_position":0}"#), "done", 0);
    unknown(&quiet, uploads, "the board does not say");
    unknown(&quiet, editions, "this board has not been claimed");
}

/// The starts of git a run makes, by the program that stands ahead of it on
/// the run's path and hands each start on.
#[test]
fn a_dry_run_starts_git_as_often_for_many_files_as_for_few() {
    let dir = tempfile::tempdir().unwrap();
    let git_at = std::env::split_paths(&std::env::var_os("PATH").expect("a path")).map(|at| at.join("git")).find(|at| at.is_file()).expect("git stands on the path");
    let (bin, log) = (dir.path().join("bin"), dir.path().join("starts"));
    put(&bin, "git", format!("#!/bin/sh\necho x >> '{}'\nexec '{}' \"$@\"\n", s(&log), s(&git_at)).as_bytes());
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
    let starts = |files: usize, extra: &[&str]| {
        let folder = dir.path().join(format!("of-{files}"));
        if !folder.exists() {
            for n in 0..files {
                put(&folder, &format!("folder-{}/file-{n}.txt", n % 7), format!("{n}\n").as_bytes());
            }
            put(&folder, "folder-0/.gitignore", b"*.o\n");
            committed(&folder);
            put(&folder, "new.txt", b"new\n");
        }
        let _ = fs::remove_file(&log);
        let path = format!("{}:{}", s(&bin), std::env::var("PATH").unwrap());
        let run = skep(&[&["import", s(&folder), "--dry-run", "--published"], extra].concat(), &[&NO_GIT_SETTINGS[..], &[("PATH", &path)]].concat(), None);
        // A folder is published by no line, and its plan is made all the same.
        assert_eq!(run.code, if extra.is_empty() { 3 } else { 0 }, "{run:?}");
        fs::read_to_string(&log).expect("git was started").lines().count()
    };
    for extra in [&[][..], &["--git", "HEAD"]] {
        let (few, many) = (starts(10, extra), starts(200, extra));
        println!("starts of git, {extra:?}: {few} for 10 files, {many} for 200");
        assert_eq!(few, many, "{extra:?}");
    }
}

/// NOTHING IS FETCHED into a partial clone. Under a git that cannot be told not
/// to, each form that asks git refuses, the giving up of a commit's import
/// among them; and no object comes in, by those or by the forms that ask none.
#[test]
fn an_older_git_is_asked_nothing_in_a_partial_clone() {
    let stand = Stand::new();
    let origin = stand.folder("origin", &[("a.txt", b"one\n"), ("d/b.txt", b"two\n")]);
    committed(&origin);
    git(&origin, &["config", "uploadpack.allowFilter", "true"]);
    put(&origin, "a.txt", b"another\n");
    git(&origin, &["commit", "-q", "-am", "another"]);
    // The first commit's own `a.txt` is what the clone lacks. Git's own upkeep, which it
    // starts behind a clone and does not wait for, would hold a lock among the objects.
    let clone = stand.dir.path().join("clone");
    git(stand.dir.path(), &["clone", "-q", "-c", "maintenance.auto=false", "--filter=blob:none", &format!("file://{}", s(&origin)), s(&clone)]);
    let objects = || {
        let mut found = Vec::new();
        let mut folders = vec![clone.join(".git/objects")];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() { folders.push(path) } else { found.push(path) }
            }
        }
        found.sort();
        found
    };
    let before = objects();

    // This machine's git, but for the version that it calls itself.
    let stands_in = stand.dir.path().join("bin");
    put(&stands_in, "git", b"#!/bin/sh\nfor word in \"$@\"; do case $word in version|--version) echo 'git version 2.44.9'; exit;; esac; done\nPATH=${PATH#*:}\nexec git \"$@\"\n");
    fs::set_permissions(stands_in.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", s(&stands_in), std::env::var("PATH").unwrap());
    let envs = [NO_GIT_SETTINGS[0], NO_GIT_SETTINGS[1], ("PATH", path.as_str())];
    for (args, asks_git) in [
        (&["--private", "--dry-run"][..], true),
        (&["--published", "--dry-run"], true),
        (&["--private"], true),
        (&["--continue"], false),
        (&["--abandon"], false),
        (&["--git", "HEAD~1", "--private", "--dry-run"], true),
        (&["--git", "HEAD~1", "--private"], true),
        (&["--git", "HEAD~1", "--continue"], true),
        (&["--git", "HEAD~1", "--abandon"], true),
    ] {
        let run = skep(&[&["import", s(&clone)], args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &envs, None);
        assert_eq!((run.code, run.err.contains("this repository is a partial clone, and git would fetch what it lacks")), (3, asks_git), "{args:?}: {run:?}");
        assert_eq!(objects(), before, "{args:?}");
    }
}

// ── THE ACT ───────────────────────────────────────────────────────────────

/// What a door is told to do with each request that comes to it.
type Judge = Box<dyn FnMut(&str, &[u8]) -> Passing + Send>;

/// A board that a key has claimed, behind a door, and the store of that key.
pub struct Stand {
    pub dir: tempfile::TempDir,
    pub _daemon: Skepd,
    pub at: String,
    pub store: PathBuf,
    judge: Arc<Mutex<Judge>>,
}

impl Stand {
    pub fn new() -> Stand {
        Stand::under_the_store(None, true)
    }

    /// A board that shares nothing with another's, its claim made here: two
    /// copies of one are the same board to whatever tells boards apart.
    pub fn of_its_own() -> Stand {
        Stand::under_the_store(None, false)
    }

    /// Another board, claimed under the key of this one's.
    pub fn another(&self) -> Stand {
        Stand::under_the_store(Some(&self.store), false)
    }

    fn under_the_store(store: Option<&Path>, laid: bool) -> Stand {
        let dir = tempfile::tempdir().unwrap();
        let judge: Arc<Mutex<Judge>> = Arc::new(Mutex::new(Box::new(|_, _| Passing::On)));
        if laid {
            crate::common::lay_claimed(dir.path());
        }
        let (_daemon, at) = spawn_behind_a_door(&dir.path().join("board"), {
            let judge = Arc::clone(&judge);
            move |line, body| judge.lock().unwrap()(line, body)
        });
        let anchors = dir.path().join("anchors");
        let store = match store {
            Some(store) => {
                claim_under_the_key(&at, store, &anchors);
                store.to_path_buf()
            }
            None => {
                let store = dir.path().join("store");
                claim_board(&at, &store, &anchors);
                store
            }
        };
        Stand { dir, _daemon, at, store, judge }
    }

    /// Has the door judge by `judge` from here on.
    pub fn under(&self, judge: impl FnMut(&str, &[u8]) -> Passing + Send + 'static) {
        *self.judge.lock().unwrap() = Box::new(judge);
    }

    /// Runs `skep import` with `args`, the board and the store named by flags.
    pub fn import(&self, args: &[&str]) -> Run {
        skep(&[&["import"], args, &["--board", &self.at, "--dir", s(&self.store)]].concat(), &NO_GIT_SETTINGS, None)
    }

    /// Runs `skep export` with `args`, the board and the store named by flags.
    pub fn export(&self, args: &[&str]) -> Run {
        skep(&[&["export"], args, &["--board", &self.at, "--dir", s(&self.store)]].concat(), &[], None)
    }

    /// A folder of the files given.
    pub fn folder(&self, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let folder = self.dir.path().join(name);
        fs::create_dir_all(&folder).unwrap();
        for (path, bytes) in files {
            put(&folder, path, bytes);
        }
        // The path as the line gives it back.
        fs::canonicalize(folder).unwrap()
    }

    /// The board, and a session under the key that claimed it, for `read`.
    pub fn asked<T>(&self, read: impl FnOnce(&Board, &Token) -> T) -> T {
        let board = Board::new(Origin::parse(&self.at).unwrap(), PlainHttp::new());
        let files = FileStore::open(&self.store);
        let bindings = files.all_bindings().unwrap();
        let Some((principal, fingerprint)) = bindings.iter().find_map(|binding| match binding {
            Binding::Enrollment { principal: 1, fingerprint, .. } => Some((1, fingerprint)),
            _ => None,
        }) else {
            panic!("the claim bound its key")
        };
        let signer = files.load(&files.key_path(fingerprint)).unwrap().signer();
        let session = handshake(&board, Scope::Content, &signer, principal, Site::Session).unwrap();
        let read = read(&board, session.token());
        session.close().unwrap();
        read
    }

    /// The origin at which the daemon itself is met, and no door.
    pub fn at_the_board(&self) -> String {
        crate::common::origin(self._daemon.port())
    }

    /// The board as it is reached past the door, and a session there that stays
    /// open: for a second program that writes while the door is asked.
    pub fn past_the_door(&self) -> (Board, Token) {
        let board = Board::new(Origin::parse(&crate::common::origin(self._daemon.port())).unwrap(), PlainHttp::new());
        let files = FileStore::open(&self.store);
        let fingerprint = files.all_bindings().unwrap().iter().find_map(|binding| if let Binding::Enrollment { principal: 1, fingerprint, .. } = binding { Some(*fingerprint) } else { None }).expect("the claim bound its key");
        let signer = files.load(&files.key_path(&fingerprint)).unwrap().signer();
        let token = handshake(&board, Scope::Content, &signer, 1, Site::Session).unwrap().into_token();
        (board, token)
    }

    /// Every path of the tree `tree`, with whether it may be run, its bytes,
    /// and the document that holds them; and the tree's label.
    pub fn holds(&self, tree: &str) -> (Vec<(String, bool, Vec<u8>)>, String) {
        self.asked(|board, token| {
            let mut reader = Reader::new(board, Some(token));
            let found = reader.current(tree).unwrap_or_else(|refusal| panic!("{tree}: {refusal}"));
            let files = found.state.names().iter().filter_map(|entry| match entry {
                Entry::File(file) => Some((file.path.clone(), file.executable.is_some(), reader.bytes(&found, &file.path, 1 << 20).unwrap().bytes)),
                Entry::Symlink(_) => None,
            });
            let files = files.collect();
            let label = reader.label(tree).unwrap().expect("a label");
            (files, String::from_utf8(label.text).unwrap())
        })
    }
}

/// The `op` of a request that carries one.
pub fn op_of(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body).ok().and_then(|frame| frame["op"].as_str().map(str::to_string)).unwrap_or_default()
}

/// Asserts how an import ended: the word that opens the one line of stdout,
/// the exit, and what is said beside it.
#[track_caller]
fn ended(run: &Run, word: &str, code: i32, words: &[&str]) {
    assert_eq!((run.code, run.out.split([' ', '\n']).next(), run.out.lines().count()), (code, Some(word), 1), "{run:?}");
    for said in words {
        assert!(run.err.contains(said), "`{said}` is not said: {}", run.err);
    }
}

/// EACH ENDING has its word, its exit and the line that comes next, over one
/// board: what stands is named by its address, and a stop after a write is no
/// board lost.
#[test]
fn each_ending_has_its_word_its_exit_and_its_next_line() {
    let stand = Stand::new();
    let of = |name: &str| stand.folder(name, &[("a.txt", b"one\n"), ("b.txt", b"two\n")]);
    let line = |folder: &Path, flags: &str| format!("skep import {} {flags} --board {} --dir {}", s(folder), stand.at, s(&stand.store));

    let folder = of("landed");
    let landed = stand.import(&[s(&folder), "--private"]);
    ended(&landed, "landed", 0, &["To make this import again: "]);
    let snapshot = landed.out.trim_end().strip_prefix("landed ").expect("its address").to_string();
    let again = stand.import(&[s(&folder), "--private"]);
    ended(&again, "unchanged", 0, &["Nothing has changed since your look ", "Nothing was written on the board."]);
    assert_eq!(again.out, format!("unchanged {snapshot}\n"));

    // One byte is another by the time the board has it.
    let folder = of("mismatched");
    let mut done = false;
    stand.under(move |_, body| {
        let words = b"one\\n";
        match body.windows(words.len()).position(|at| at == words).filter(|_| !done && op_of(body) == "insert") {
            Some(at) => {
                done = true;
                let mut other = body.to_vec();
                other[at + 2] = b'f';
                Passing::With(other)
            }
            None => Passing::On,
        }
    });
    let run = stand.import(&[s(&folder), "--private"]);
    ended(&run, "mismatched", 3, &["What the board holds is not what was read, at: a.txt", &format!("\n  next: {}\n", line(&folder, "--continue"))]);
    let run = stand.import(&[s(&folder), "--continue"]);
    ended(&run, "mismatched", 3, &["\n  next: skep import --abandon --tree 1.0.1.0."]);
    // The next line, as it is typed from another folder, does what is said of
    // it.
    let given_up = typed(&next_of(&run), stand.dir.path(), &[]);
    ended(&given_up, "done", 0, &["What this import brought in stays on this board for good, private: ", "The import is given up"]);

    // The board goes quiet once every write but the last is in, so what it
    // holds is not read back.
    let folder = of("stopped");
    let mut wrote = false;
    stand.under(move |line, body| {
        let writes = ["create_new_document", "insert", "make_link", "reinstate"].contains(&op_of(body).as_str());
        wrote |= String::from_utf8_lossy(body).contains(T_PIECE);
        if wrote && !writes && !line.starts_with("POST /session/close ") { Passing::Lost } else { Passing::On }
    });
    let run = stand.import(&[s(&folder), "--private"]);
    ended(&run, "stopped", 3, &[&format!("\n  next: {}\n", line(&folder, "--continue"))]);
    assert!(!run.err.contains("may have taken the request"), "the request that was lost is a read: {}", run.err);

    // Every answer to the first write is lost.
    let folder = of("unknown");
    stand.under(|_, body| if op_of(body) == "create_new_document" { Passing::AnswerLost } else { Passing::On });
    let run = stand.import(&[s(&folder), "--private"]);
    ended(&run, "unknown", 3, &[&format!("\n  next: skep trees --board {} --dir {}\n", stand.at, s(&stand.store))]);
    assert!(!run.err.contains("Nothing was written"), "{}", run.err);

    // And the board refuses before anything is written.
    stand.under(|line, _| if line.starts_with("POST /session ") { Passing::Answered(403, r#"{"error":"unknown_key"}"#.to_string()) } else { Passing::On });
    let run = stand.import(&[s(&folder), "--private"]);
    ended(&run, "refused", 1, &["Nothing was written."]);
}

/// A BOARD THAT IS GONE BEHIND A WRITE takes no connection any more. The run has sent
/// something all the same, and says nowhere that it did not: at a look, and at a project
/// of which words are public by then.
#[test]
fn a_board_that_is_gone_behind_a_write_was_sent_something() {
    for (kind, last) in [("--private", "create_new_document"), ("--published", "publish")] {
        let stand = Stand::new();
        let folder = stand.folder("gone", &[("a.txt", b"one\n")]);
        let yes = (kind == "--published").then(|| format!("--yes={}", crate::publish::digest_of(&stand.import(&[s(&folder), kind]))));
        stand.under(move |_, body| if op_of(body) == last { Passing::Last } else { Passing::On });
        let run = stand.import(&[s(&folder), kind].into_iter().chain(yes.as_deref()).collect::<Vec<&str>>());
        ended(&run, "stopped", 3, &["connect: ", "\n  act: part of this act was sent to the board before it was lost", "\n  next: "]);
        assert!(!run.err.contains("othing was sent"), "{kind}: {}", run.err);
    }
}

/// Returns the line a run ends by, that makes the import again, and what is
/// said beside it.
fn repeated(run: &Run) -> (String, String) {
    let last = run.err.lines().last().expect("a line");
    let said = last.strip_prefix("To make this import again: `").unwrap_or_else(|| panic!("the last line repeats the import: {}", run.err));
    let (line, beside) = said.split_once("`. ").expect("the build beside it");
    (line.to_string(), beside.to_string())
}

/// THE LAST LINE, run as it is printed on another board, makes the same tree:
/// the same paths, modes, bytes and statement, under the same name. No file is
/// made that keeps it, and what a variable gave the first run is no part of
/// it.
#[test]
fn the_last_line_run_again_on_another_board_makes_the_same_tree() {
    let one = Stand::new();
    let folder = one.folder("it's a project", &[("a.txt", b"one\n"), ("b.log", b"log\n"), ("keep.log", b"kept\n"), ("run.sh", b"#!/bin/sh\n"), ("raw \u{e9}.bin", b"x"), ("named.bin", b"\0\x01\xff"), ("logo.png", b"\x89PNG\0\0")]);
    fs::set_permissions(folder.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    let settings = |stand: &Stand| [NO_GIT_SETTINGS.map(|(name, value)| (name.to_string(), value.to_string())).to_vec(), vec![("SKEP_BOARD".into(), stand.at.clone()), ("SKEP_KEYSTORE".into(), s(&stand.store).to_string())]].concat();
    let args = ["import", s(&folder), "--private", "--exclude", "*.log", "--exclude", "!keep.log", "--per-byte", "named.bin", "--name", "Ann's  \"tree\" $HOME"];
    let envs = settings(&one);
    let envs: Vec<(&str, &str)> = envs.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    let first = skep(&args, &envs, None);
    ended(&first, "landed", 0, &[]);
    let (line, by) = repeated(&first);
    assert!(by.starts_with(&format!("Its record names the build skep-client {} (", env!("CARGO_PKG_VERSION"))) && !by.contains("and git"), "no git read the folder: {by}");
    assert!(by.ends_with("Nothing else outside this board keeps that line."), "{by}");
    assert!(!line.contains(&one.at) && !line.contains(s(&one.store)), "what a variable said stands in no line: {line}");
    let made: Vec<String> = fs::read_dir(one.dir.path()).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
    assert_eq!(made.len(), 4, "the board, its store, its anchors and the project alone: {made:?}");

    // A folder is one tree's, and this one is the first board's until its
    // record is moved out of it.
    let two = Stand::of_its_own();
    let again = |stand: &Stand| {
        let mut shell = Command::new("/bin/sh");
        shell.args(["-c", &line.replacen("skep", &shell_word(env!("CARGO_BIN_EXE_skep")), 1)]).envs(settings(stand));
        let out = shell.output().unwrap();
        Run { code: out.status.code().unwrap(), out: String::from_utf8(out.stdout).unwrap(), err: String::from_utf8(out.stderr).unwrap() }
    };
    let refused = again(&two);
    assert!((refused.code, refused.out.as_str()) == (3, "refused\n") && refused.err.contains(&format!("move {}/.skep-folder out of the folder", s(&folder))), "{refused:?}");
    fs::rename(folder.join(".skep-folder"), one.dir.path().join("moved")).unwrap();
    let second = again(&two);
    ended(&second, "landed", 0, &[]);
    assert_eq!(repeated(&second).0, line);

    let tree_of = |run: &Run| run.out.trim_end().strip_prefix("landed ").and_then(|link| link.split_once(".0.2.")).expect("a link of the tree's").0.to_string();
    let statement = |stand: &Stand, tree: &str| {
        stand.asked(|board, token| {
            let listed: Vec<_> = trees(&Reader::new(board, Some(token)), "1.0.1").unwrap().into_iter().filter(|listed| listed.tree.address == tree).collect();
            let record = listed[0].record.clone().expect("a record");
            match board.op(Some(token), &json!({"op": "retrieve_v", "specs": [{"doc": record, "span": frames::v_span(2, 1)}]})).unwrap() {
                Answer::Document(answer) => answer["items"].clone(),
                other => panic!("{other:?}"),
            }
        })
    };
    let (of_one, of_two) = (tree_of(&first), tree_of(&second));
    let (files, label) = one.holds(&of_one);
    assert_eq!(label, "Ann's  \"tree\" $HOME");
    assert_eq!(files.iter().map(|(path, runs, _)| (path.as_str(), *runs)).collect::<Vec<_>>(), [("a.txt", false), ("keep.log", false), ("logo.png", false), ("named.bin", false), ("raw \u{e9}.bin", false), ("run.sh", true)]);
    assert_eq!(two.holds(&of_two), (files, label));
    let said = statement(&one, &of_one);
    assert!(said.to_string().contains("named.bin"), "{said}");
    assert_eq!(statement(&two, &of_two), said);
}

/// THE NAME of a tree is the line's, in the plan, in the document and in the
/// tree's own title; and with none given, the folder's.
#[test]
fn a_tree_is_named_by_the_line_or_by_its_folder() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", b"one\n")]);
    let of = |args: &[&str]| document(&stand.import(&[&[s(&folder), "--private", "--json"], args].concat()));
    let plan = dry_run(&folder, &["--private", "--name", "A name"]);
    assert!(plan.err.contains("as a private tree called A name, "), "{}", plan.err);
    for (args, name) in [(&["--name", "A name"][..], "A name"), (&[], "project")] {
        let answer = of(args);
        let tree = answer["tree"].as_str().expect("a tree");
        assert_eq!((&answer["ending"], &answer["label"], stand.holds(tree).1.as_str()), (&json!("landed"), &json!(name), name));
    }
}

/// A FOLDER IN GIT THAT HOLDS WHAT ITS COMMIT DOES NOT is refused before any yes, with
/// each such file named, by the act and by its dry run (TREE-RECORD-1869). First comes the
/// line by `--git HEAD`, and then the one that takes the folder as it stands; where there
/// is no commit that one stands alone. Each works as it is printed, and `--allow-dirty` is
/// no yes.
#[test]
fn a_folder_that_holds_more_than_its_commit_is_published_by_a_line_that_says_so() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", b"one\n")]);
    git(&folder, &["init", "-q", "-b", "main"]);
    let at = s(&folder).to_string();
    let line = |run: &Run, flag: &str| run.err.split('`').find(|quoted| quoted.starts_with("skep import ") && quoted.contains(flag)).unwrap_or_else(|| panic!("a line with {flag}: {run:?}")).to_string();

    let unborn = stand.import(&[&at, "--published"]);
    assert!(unborn.code == 3 && unborn.out == "refused\n" && unborn.err.contains("this repository has no commit yet") && !unborn.err.contains("--git HEAD") && !unborn.err.contains("next: "), "{unborn:?}");
    let commit = committed(&folder);
    put(&folder, "a.txt", b"edited\n");
    put(&folder, "new.txt", b"new\n");
    for extra in [&[][..], &["--dry-run"]] {
        let run = stand.import(&[&[&at[..], "--published"], extra].concat());
        assert!(run.code == 3 && run.out.starts_with("refused\n") && !run.err.contains("next: "), "{run:?}");
        for says in [format!("this folder holds what commit {commit} does not"), "Edited here, 1 of them: a.txt. Not in it at all, 1 file: new.txt.".to_string()] {
            assert!(run.err.contains(&says), "{says}: {run:?}");
        }
        assert!(run.err.find("--git HEAD").unwrap() < run.err.find("--allow-dirty").unwrap(), "the commit comes first: {run:?}");
        // By the commit the edit stays out, and by the flag it comes in.
        for (flag, holds) in [("--git HEAD", "text      100644             4  a.txt"), ("--allow-dirty", "text      100644             7  a.txt")] {
            let shown = typed(&line(&run, flag), stand.dir.path(), &[]);
            assert!(shown.lines().contains(&holds) && !shown.err.contains("holds what commit"), "{flag}: {shown:?}");
            assert_eq!((shown.code, shown.err.contains("--yes=")), (if extra.is_empty() { 3 } else { 0 }, true), "{flag} is no yes: {shown:?}");
        }
    }
    assert!(!folder.join(".skep-folder").exists());
}

/// A token of a service's, put together as the test runs.
pub fn a_token() -> String {
    ["gh", "p_", &"a1B2c3".repeat(6)].concat()
}

/// A PUBLISHED DRY RUN ENDS AS THE ACT WOULD. Over a folder with a token in it,
/// and at a commit of the same files, it ends `refused` and 3, and prints its
/// whole plan all the same; the match is a line on stderr by its path and its
/// line, and at a commit by the commit too, and stands in the document, which
/// names the check that stopped the run and holds the plan's own lines. Whoever
/// keeps one of the two streams alone reads there that it was stopped, by which kind
/// and at what place; the refusal with what can be done stands whole once, on stderr.
/// No word of the token is on either stream. It is so with a board and with none.
/// Without the token the run ends 0.
#[test]
fn a_published_dry_run_over_a_secret_ends_three_and_prints_its_whole_plan() {
    let stand = Stand::new();
    let token = a_token();
    let folder = stand.folder("project", &[("a.txt", b"one\n"), ("src/key.txt", format!("one\nkey {token}\n").as_bytes())]);
    let commit = committed(&folder);
    let board = ["--board", &stand.at, "--dir", s(&stand.store)];
    let of_a_folder = "src/key.txt, line 2: a token of GitHub's".to_string();
    let of_a_commit = format!("src/key.txt, line 2, at commit {commit}: a token of GitHub's");
    for (extra, line) in [(vec![], &of_a_folder), (vec!["--git", "HEAD"], &of_a_commit)] {
        for at in [&[][..], &board] {
            let run = dry_run(&folder, &[&["--published"], &extra[..], at].concat());
            assert_eq!((run.code, run.lines()[0]), (3, "refused"), "{run:?}");
            for row in ["text      100644             4  a.txt", "STOPPED by the check for secrets: nothing of it went out. It found:"] {
                assert!(run.lines().contains(&row), "`{row}` is printed: {}", run.out);
            }
            assert!(run.lines().iter().any(|row| row.starts_with("Published")) && !run.err.contains("--yes="), "{run:?}");
            assert!(run.lines().contains(&format!("  {line}").as_str()), "{line}: {}", run.out);
            assert!(run.err.starts_with("skep: The check for secrets stops this import. Nothing was sent, written or published.\n") && run.err.lines().any(|said| said.trim() == line), "{line}: {}", run.err);
            for once in ["1. make the secret useless where it was issued", "An agent first reports this", "What can be done, the first ahead of the others:"] {
                assert_eq!((run.out.matches(once).count(), run.err.matches(once).count()), (0, 1), "`{once}`: {run:?}");
            }
            let document = document_of(&dry_run(&folder, &[&["--published", "--json"], &extra[..], at].concat()));
            let at_commit = if extra.is_empty() { json!(null) } else { json!(commit) };
            assert_eq!(document["matches"], json!([{"path": "src/key.txt", "line": 2, "commit": at_commit, "kind": "a token of GitHub's"}]));
            assert_eq!((&document["outcome"], &document["ending"], &document["stopped_by"]["check"]), (&json!("refused"), &json!("refused"), &json!("leak_gate")));
            assert!(["list", "version"].iter().all(|member| document["stopped_by"][member].is_string()), "{document}");
            let said: Vec<&str> = document["said"].as_array().expect("the plan's lines").iter().filter_map(Value::as_str).collect();
            assert!(said.iter().any(|line| line.starts_with("Published")) && said.contains(&format!("  {line}").as_str()), "{said:?}");
            assert!(![&run.out, &run.err, &document.to_string()].iter().any(|told| told.contains(&token)), "no word of it");
        }
    }
    // A private one is told the same and goes on, and one without it ends 0.
    let private = dry_run(&folder, &["--private"]);
    assert_eq!((private.code, private.lines()[0]), (0, "done"), "{private:?}");
    assert!(private.err.lines().any(|said| said.trim() == of_a_folder), "{}", private.err);
    put(&folder, "src/key.txt", b"one\n");
    committed(&folder);
    rows(&dry_run(&folder, &["--published", "--git", "HEAD"]));
}

/// NOBODY SENDS THEIR HOME FOLDER BY NAMING IT, nor a folder that their keys stand in
/// otherwise: the store of the home folder counts, and so does the one that a flag names
/// and the one that a variable does, each beside the others. The board is not asked for
/// anything.
#[test]
fn no_folder_that_a_named_or_an_own_store_stands_in_is_imported() {
    let stand = Stand::new();
    let home = stand.folder("home", &[("diary.txt", b"my words\n"), ("proj/a.txt", b"one\n")]);
    fs::create_dir_all(home.join(".skep/keys")).unwrap();
    fs::write(home.join(".skep/keys/ab.key"), b"no key of this board's\n").unwrap();
    let held = stand.folder("held", &[("a.txt", b"one\n")]);
    for part in ["keys", "bindings"] {
        fs::rename(stand.store.join(part), { fs::create_dir_all(held.join("deep/store")).unwrap(); held.join("deep/store").join(part) }).unwrap();
    }
    let store = held.join("deep/store");
    let asked = Arc::new(Mutex::new(0));
    let count = Arc::clone(&asked);
    stand.under(move |_, _| {
        *count.lock().unwrap() += 1;
        Passing::On
    });
    let run = |folder: &Path, dir: Option<&Path>, envs: &[(&str, &str)]| {
        let flags = dir.map_or(Vec::new(), |dir| vec!["--dir", s(dir)]);
        skep(&[&["import", s(folder), "--private", "--board", &stand.at], &flags[..]].concat(), &[&NO_GIT_SETTINGS[..], &[("HOME", s(&home))], envs].concat(), None)
    };
    let elsewhere = stand.dir.path().join("elsewhere");
    let by_variable = [("SKEP_KEYSTORE", s(&store))];
    for (what, refused) in [
        ("one's home", run(&home, None, &[])),
        ("one's home, by a store that a flag names", run(&home, Some(&store), &[])),
        ("one's home, by a store that a variable names", run(&home, None, &by_variable)),
        ("what holds the store that a flag names", run(&held, Some(&store), &[])),
        ("what holds the store that a variable names", run(&held, None, &by_variable)),
        ("what holds the variable's, where a flag names another", run(&held, Some(&elsewhere), &by_variable)),
    ] {
        assert!((refused.code, refused.out.as_str()) == (3, "refused\n") && refused.err.contains("Your keys stand in"), "{what}: {refused:?}");
        assert_eq!(*asked.lock().unwrap(), 0, "{what}");
    }
    let beneath = run(&home.join("proj"), Some(&store), &[]);
    assert!(beneath.code == 0 && beneath.out.starts_with("landed "), "{beneath:?}");
}

/// WHOEVER HAS PUBLISHED IS GIVEN THE LINE FOR A READER, at the end of the answer, and
/// it works as it is printed: typed by somebody with neither a key nor an account, in a
/// home of theirs with no variable set, it writes out the files that the commit holds.
/// A project whose name is none for a folder has the line name one.
#[test]
fn the_line_for_a_reader_works_in_an_empty_home() {
    let stand = Stand::new();
    for (name, into) in [(None, "project"), (Some("../a name"), "project")] {
        let folder = stand.folder(if name.is_some() { "other" } else { "project" }, &[("a.txt", b"one\n"), ("d/b.bin", b"\0\x01two")]);
        let commit = committed(&folder);
        let line = [&[s(&folder), "--published", "--git", &commit][..], &name.map_or(Vec::new(), |name| vec!["--name", name])].concat();
        let plan = stand.import(&line);
        let digest = plan.err.split("--yes=").nth(1).and_then(|rest| rest.get(..64)).unwrap_or_else(|| panic!("a digest: {plan:?}")).to_string();
        let landed = stand.import(&[&line[..], &[&format!("--yes={digest}")]].concat());
        assert_eq!((landed.code, landed.out.starts_with("landed ")), (0, true), "{landed:?}");
        let ends: Vec<&str> = landed.err.trim_end().lines().rev().take(3).collect();
        assert!(ends[2].starts_with("Your project: ") && ends[1].starts_with("It takes no key and no account, only the skep command. ") && ends[1].ends_with(&format!("It makes a folder called {into} where it is typed.")) && ends[0].starts_with("It works on no other device"), "{ends:#?}");
        let given = ends[1].split('`').nth(1).expect("a line").to_string();
        assert!(!given.contains(s(&stand.store)) && !given.contains(s(&folder)), "nothing of the publisher's machine: {given}");

        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("bin");
        fs::create_dir(&path).unwrap();
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_skep"), path.join("skep")).unwrap();
        let out = Command::new("sh").args(["-c", &given]).current_dir(home.path()).env_clear().env("HOME", home.path()).env("PATH", format!("{}:/usr/bin:/bin", s(&path))).output().unwrap();
        assert!(out.status.success(), "{given}: {out:?}");
        let made = home.path().join(into);
        assert_eq!((fs::read(made.join("a.txt")).unwrap(), fs::read(made.join("d/b.bin")).unwrap()), (b"one\n".to_vec(), b"\0\x01two".to_vec()), "{given}");
        assert!(!home.path().join(".skep").exists(), "no key store is made for it");
    }
}

/// NO TEXT SAYS THAT A CHECK FOR SECRETS IS STILL TO COME: the help of
/// `import` says that what comes in is looked through, and how it ends.
#[test]
fn the_help_of_an_import_says_that_what_comes_in_is_looked_through() {
    let help = skep(&["import", "--help"], &[], None).out.split_whitespace().collect::<Vec<&str>>().join(" ");
    assert!(help.contains("all of it is looked through for secrets, at the plan and again before the first public write, and a match publishes nothing."), "{help}");
    assert!(help.contains("Each secret found is told by its place and its kind: a private import goes on, and a --dry-run with --published ends 3 as the act would."), "{help}");
    for gone in ["until a check for secrets stands", "no check for secrets is made"] {
        assert!(!help.contains(gone), "{gone}");
    }
}

/// A LINE WITH NO KIND brings files into a tree that stands. A look refuses it
/// by its name, from a folder beneath its own too, and names the import that
/// shows the folder as it now is; elsewhere it is an act that does not stand
/// yet, and the refusal names both kinds.
#[test]
fn a_line_with_no_kind_is_refused_by_the_look_it_would_write_in() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", b"one\n"), ("src/b.txt", b"two\n")]);
    for extra in [&[][..], &["--dry-run"]] {
        let run = stand.import(&[&[s(&folder)], extra].concat());
        assert!((run.code, run.out.as_str()) == (3, "refused\n") && run.err.contains("`--private`") && run.err.contains("`--published`"), "{run:?}");
    }
    let landed = document(&stand.import(&[s(&folder), "--private", "--json"]));
    let tree = landed["tree"].as_str().expect("a tree");
    for at in [folder.clone(), folder.join("src")] {
        let run = stand.import(&[s(&at)]);
        ended(&run, "refused", 3, &[&format!("is the folder of {tree}, a private look"), &format!("\n  next: skep import {} --private --board {} --dir {} --principal 1\n", s(&folder), stand.at, s(&stand.store))]);
    }
}

/// THE WORD THAT ENDS UPLOADS, where eight of them take every place: off a
/// terminal it is not asked for and the day is told; at one another word ends
/// none, and the word itself ends them all and the same import goes on.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn a_person_at_a_terminal_ends_the_uploads_that_take_every_place() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", b"one\n"), ("logo.png", b"\x89PNG\0\0")]);
    stand.asked(|board, token| (0..8).for_each(|_| drop(upload::create(board, Some(token), 1000).unwrap())));
    let open = || stand.asked(|board, token| deposits(board, Some(token)).unwrap().uploads.len());

    let program = stand.import(&[s(&folder), "--private"]);
    ended(&program, "refused", 3, &["This account has no place left for another upload.", "From that day the same line can go on."]);
    assert_eq!((program.err.matches("0 bytes of 1000 bytes, lapses on ").count(), open()), (8, 8));

    for (typed, word, code, left) in [("no\nno\nno\n", "refused", 3, 8), ("end\n", "landed", 0, 0)] {
        let (out, done) = (stand.dir.path().join("out"), stand.dir.path().join("done"));
        let _ = fs::remove_file(&done);
        let words: Vec<String> = [env!("CARGO_BIN_EXE_skep"), "import", s(&folder), "--private", "--board", &stand.at, "--dir", s(&stand.store)].iter().map(|word| shell_word(word)).collect();
        let screen = on_a_terminal_typing(&format!("{} > {}; echo $? > {}", words.join(" "), shell_word(s(&out)), shell_word(s(&done))), typed, &done);
        assert_eq!(fs::read_to_string(&done).unwrap().trim(), code.to_string(), "{screen}");
        assert!(fs::read_to_string(&out).unwrap().starts_with(word) && screen.contains("Type `end` to end them. Nothing they had sent is kept."), "{screen}");
        assert_eq!(open(), left, "{screen}");
        assert_eq!(screen.contains("The uploads are ended, and the import goes on."), left == 0, "{screen}");
        // A count is said at a terminal alone.
        assert_eq!(screen.contains("1 of 1 files sent by the upload"), left == 0, "{screen}");
    }
    assert!(!program.err.contains("files sent by the upload"), "{}", program.err);
}

/// THE DOCUMENT of an act holds these members and no others, whichever way the
/// act ended, and those of a plan stand in it wherever a plan was made.
#[test]
fn the_document_of_an_act_holds_these_members_and_no_others() {
    const OF_A_PLAN: [&str; 25] = [
        "account", "addresses", "board", "bytes", "e_mail_addresses", "editions", "files", "label", "left_out_paths", "let_pass", "lines", "matches", "not_asked", "not_judged", "not_looked_into", "older_look", "positions", "readers", "said", "sentence", "statement", "trees", "unread_trees", "uploads", "git",
    ];
    const OF_AN_ACT: [&str; 22] = [
        "adopted", "by", "differing_files", "differing_options", "ending", "git_version", "kept_files", "landed", "next", "outcome", "record", "repeat", "repeat_whole", "said", "said_before", "sentence", "since", "snapshot", "stopped_by", "tree", "uploads",
        "trees",
    ];
    let members = |document: &Value| document.as_object().expect("an object").keys().cloned().collect::<std::collections::BTreeSet<String>>();
    let these = |of: &[&[&str]], but: &[&str]| of.concat().into_iter().filter(|name| !but.contains(name)).map(str::to_string).collect::<std::collections::BTreeSet<String>>();
    let read = |run: &Run| serde_json::from_str::<Value>(&run.out).unwrap_or_else(|e| panic!("{e}: {run:?}"));

    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", b"one\n"), ("logo.png", b"\x89PNG\0\0")]);
    let landed = stand.import(&[s(&folder), "--private", "--json"]);
    let answer = read(&landed);
    assert_eq!(members(&answer), these(&[&OF_A_PLAN, &OF_AN_ACT], &["git"]));
    assert_eq!((&answer["outcome"], &answer["ending"], &answer["next"], &answer["older_look"], &answer["trees"]), (&json!("done"), &json!("landed"), &json!(null), &json!(null), &json!([])));
    assert_eq!((&answer["matches"], &answer["not_judged"], &answer["not_looked_into"], &answer["stopped_by"]), (&json!([]), &json!([]), &json!(["logo.png"]), &json!(null)));
    assert_eq!(answer["repeat"], json!(repeated(&landed).0));
    assert_eq!(answer["board"]["origin"], json!(stand.at));
    assert_eq!((&answer["account"], &answer["readers"], &answer["editions"]), (&json!("1.0.1"), &json!([]), &json!(null)));
    let sent = answer["uploads"]["sent"].as_array().expect("what was sent");
    assert_eq!(sent.len(), 0, "each file sent is placed: {sent:?}");
    assert_eq!(members(&answer["uploads"]), these(&[&["bytes", "files", "held", "left", "open", "placed", "room", "sent", "to_send"]], &[]));
    assert_eq!(members(&answer["snapshot"]), these(&[&["address", "position"]], &[]));
    assert!(answer["snapshot"]["address"].as_str().unwrap().starts_with(answer["tree"].as_str().unwrap()));

    // The next run of a program follows a member and no sentence.
    let nowhere = stand.dir.path().join("nowhere");
    let refused = stand.import(&[s(&nowhere), "--private", "--json"]);
    let answer = read(&refused);
    assert_eq!((refused.code, members(&answer)), (3, these(&[&OF_AN_ACT], &[])));
    assert_eq!((&answer["outcome"], &answer["ending"], &answer["repeat"], &answer["tree"]), (&json!("refused"), &json!("refused"), &json!(null), &json!(null)));

    let other = stand.folder("other", &[("a.txt", b"one\n")]);
    stand.under(|_, body| if op_of(body) == "insert" { Passing::Lost } else { Passing::On });
    let stopped = read(&stand.import(&[s(&other), "--private", "--json"]));
    stand.under(|_, _| Passing::On);
    assert_eq!((&stopped["outcome"], &stopped["ending"]), (&json!("unknown"), &json!("unknown")));
    assert_eq!(members(&stopped["next"]), these(&[&["command", "same", "whole"]], &[]));
    let tree = stopped["tree"].as_str().expect("a tree");
    let given_up = read(&stand.import(&["--abandon", "--tree", tree, "--json"]));
    assert_eq!(members(&given_up), these(&[&OF_AN_ACT, &["stays"]], &[]));
    assert_eq!((given_up["trees"].as_array().map(Vec::len), &given_up["trees"][0]["tree"]), (Some(1), &json!(tree)));
    assert_eq!((&given_up["outcome"], &given_up["ending"], &given_up["tree"], &given_up["next"]), (&json!("done"), &json!("done"), &json!(tree), &json!(null)));

    // What the check for secrets found is told at an act that goes on, and at
    // one that finds nothing changed; it stopped neither.
    let told = stand.folder("told", &[("a.txt", format!("{}\n", a_token()).as_bytes())]);
    for ending in ["landed", "unchanged"] {
        let answer = read(&stand.import(&[s(&told), "--private", "--json"]));
        assert_eq!(members(&answer), these(&[&OF_A_PLAN, &OF_AN_ACT], &["git"]), "{ending}");
        assert_eq!((&answer["ending"], &answer["matches"][0]["path"], &answer["stopped_by"]), (&json!(ending), &json!("a.txt"), &json!(null)));
        assert_eq!(members(&answer["matches"][0]), these(&[&["commit", "kind", "line", "path"]], &[]));
    }

    // Of a repository, what git says of it; a file it does not have yet is no
    // file of the commit's.
    committed(&folder);
    put(&folder, "new.txt", b"new\n");
    let plan = document_of(&dry_run(&folder, &["--private", "--json", "--dir", s(&stand.store)]));
    assert_eq!(members(&plan["git"]), these(&[&["absent", "changed", "commit", "converted", "edited", "filtered", "folder", "hidden", "hidden_filtered", "in_place_of_a_submodule", "lacks", "new_files", "new_paths", "not_checked_out", "not_known", "ref", "root"]], &[]));
    assert_eq!((&plan["git"]["new_files"], &plan["git"]["new_paths"]), (&json!(1), &json!(["new.txt"])));
    assert_eq!(members(&plan), these(&[&OF_A_PLAN, &OF_AN_ACT], &[]));
}

/// WHAT THE SCREEN SAYS THE DOCUMENT HAS, whatever said it: a variable that is
/// not gone by, the plan ahead of the act, and that the session was not closed;
/// the document of an act that wrote says nowhere that nothing was. And the end
/// of the session is asked for as often as any other request where the board is
/// busy.
#[test]
fn the_document_of_an_act_has_every_line_of_the_screen() {
    let stand = Stand::new();
    let folder = stand.folder("made", &[("a.txt", b"one\n"), ("logo.png", b"\x89PNG\0\0")]);
    assert_eq!(stand.import(&[s(&folder), "--private"]).code, 0);
    let closings = Arc::new(Mutex::new(0));
    let each = |changed: &[u8], extra: &[&str]| {
        fs::write(folder.join("a.txt"), changed).unwrap();
        *closings.lock().unwrap() = 0;
        let counted = Arc::clone(&closings);
        stand.under(move |line, _| {
            if line.starts_with("POST /session/close ") {
                *counted.lock().unwrap() += 1;
                return Passing::Answered(503, r#"{"error":"write_busy"}"#.to_string());
            }
            Passing::On
        });
        let args = [&["import", s(&folder), "--private", "--dir", s(&stand.store)], extra].concat();
        let run = skep(&args, &[&NO_GIT_SETTINGS[..], &[("SKEP_BOARD", DEAD), ("SKEP_PRINCIPAL", "9")]].concat(), None);
        assert_eq!((run.code, *closings.lock().unwrap()), (0, 4), "{run:?}");
        run
    };
    // Two like looks, one on the screen and one in a document.
    let screen = each(b"two\n", &[]);
    let document = document_of(&each(b"six\n", &["--json"]));
    let lines = |member: &str| document[member].as_array().unwrap().iter().map(|line| line.as_str().unwrap().to_string()).collect::<Vec<String>>();
    let all = [lines("said_before"), lines("said")].concat();
    let digits = |text: &str| text.chars().filter(|c| !c.is_ascii_digit()).collect::<String>();
    let both = screen.err.lines().map(|line| (digits(line), all.iter().any(|said| digits(said) == digits(line)))).collect::<Vec<_>>();
    assert!(both.iter().all(|(_, there)| *there), "not in the document: {:?}", both.iter().filter(|(_, there)| !there).collect::<Vec<_>>());
    assert_eq!((all.len(), &document["sentence"]), (both.len(), &json!(lines("said")[0])));
    for told in ["SKEP_BOARD names another board", "SKEP_PRINCIPAL names another principal", "This import brings in 2 files", "The session was not closed"] {
        assert!(all.iter().any(|line| line.starts_with(told)), "{told}: {all:?}");
    }
    assert!(!document.to_string().contains("Nothing was written") && document["uploads"]["to_send"] == json!([]), "{document}");
    assert!(lines("said").last().unwrap().starts_with("To make this import again: "), "{all:?}");
}
