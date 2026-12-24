//! THE TWENTY-SIXTH COMMAND through the binary (`skep import`; TREE-1155,
//! TREE-1157): THE USAGE FORMS refused before a file or a board is read, exit
//! 2; THE PLAN of a folder and of a commit, its rows on stdout and one sentence
//! on stderr, or the one document; WHAT A BOARD IS ASKED, each request by its
//! route and its `op`, none of which writes; and what the plan says where
//! there is no board, no key, no claim, no upload taken and no answer.

use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::Value;
use skep_client::board::{Board, Scope};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::dial::PlainHttp;
use skep_client::media::upload::{deposits, Sender};
use skep_client::store::{Binding, FileStore};
use skep_client::Origin;
use skepd::{embed, AuthOptions, MediaOptions, Skepd, DEFAULT_WORKERS};

use crate::ceremonies::claim_board;
use crate::common::{canned, origin, s, skep, spawn, spawn_tapped, Run};

/// A port nothing listens at.
const DEAD: &str = "http://127.0.0.1:1";

/// The settings of git's a run is given: none of the machine's own.
const NO_GIT_SETTINGS: [(&str, &str); 2] = [("GIT_CONFIG_GLOBAL", "/dev/null"), ("GIT_CONFIG_NOSYSTEM", "1")];

/// `skep import` of `folder` as a dry run, with `extra`.
fn dry_run(folder: &Path, extra: &[&str]) -> Run {
    skep(&[&["import", s(folder), "--dry-run"], extra].concat(), &NO_GIT_SETTINGS, None)
}

/// The rows of a run that ended well, its sentence alone on stderr.
fn rows(run: &Run) -> Vec<&str> {
    assert_eq!(run.code, 0, "{run:?}");
    assert_eq!(run.err.lines().count(), 1, "one sentence: {}", run.err);
    assert!(run.err.contains("Nothing was written: this import would bring in "), "{}", run.err);
    run.lines()
}

/// Asserts that a run printed `row`.
fn printed(run: &Run, row: &str) {
    assert!(rows(run).contains(&row), "`{row}` is no row of:\n{}", run.out);
}

/// The document of a run given `--json`.
fn document(run: &Run) -> Value {
    assert_eq!(run.code, 0, "{run:?}");
    serde_json::from_str(&run.out).unwrap_or_else(|e| panic!("{e}: {}", run.out))
}

/// Writes `bytes` at `path` in `folder`, the folders above it made.
fn put(folder: &Path, path: &str, bytes: &[u8]) {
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

/// Runs the suite's own git over `folder`, under no setting of the machine's.
fn git(folder: &Path, args: &[&str]) -> String {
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
fn committed(folder: &Path) -> String {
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
        let said = r.err.split("\n\nusage: skep <command> [flags]\n").next().unwrap();
        assert!(words.iter().all(|word| said.contains(word)), "{extra:?}: {said}");
        assert!(r.out.is_empty() && !said.contains("nowhere"), "{extra:?}: {r:?}");
    };
    refused(&["--dry-run"], &["`--published`", "`--private`", "required"]);
    refused(&["--dry-run", "--published", "--private"], &["`--published` and `--private` belong to two forms of `import`: give one"]);
    refused(&["--published"], &["`--dry-run` is required"]);
    refused(&["--private"], &["`--dry-run` is required"]);
    refused(&["--dry-run", "--published", "--at", "HEAD"], &["`--at` is not a flag of `import`: `--git <revision>` brings in a commit"]);
    for pattern in ["#a", "!", "a\nb"] {
        refused(&["--dry-run", "--published", "--exclude", pattern], &["--exclude: "]);
    }
    let r = skep(&["import", "--dry-run", "--published"], &[], None);
    assert!(r.code == 2 && r.err.contains("<folder> is required"), "{r:?}");
    for asked in ["--dry-run", "-n"] {
        let r = run(&[asked, "--published"]);
        assert!(r.code == 1 && r.err.contains("nowhere is no folder to import"), "the whole form reads the folder: {r:?}");
    }
    assert!(!dir.path().join("store").exists(), "nothing is written");
}

#[test]
fn a_dry_run_with_no_board_prints_the_plan_and_what_it_could_not_ask() {
    let dir = tempfile::tempdir().unwrap();
    let folder = project(dir.path());
    let run = dry_run(&folder, &["--published", "--exclude", "*.tmp"]);
    let printed_rows = rows(&run);
    assert_eq!(printed_rows[..5], PROJECT);
    for line in [
        "Published: anyone can read it, and it can never be taken back.",
        "The record will say, to every reader and for good: the patterns you left files out by, *.tmp, and a pattern can itself give a file's name; this folder's name, project, and a fingerprint of its path; and that 1 path was left out, without its name.",
        "1 e-mail address stands in these files, and will be published as it stands. The files sent by upload were not searched.",
        "Whether this board takes uploads is not known: no board was named (`--board`, or SKEP_BOARD). On one that takes none, the files that go by upload are left out.",
        "How many editions its record takes is not known: no board was named (`--board`, or SKEP_BOARD).",
        "No check for secrets was made: look through the files above for a key or a password.",
    ] {
        printed(&run, line);
    }
    assert!(run.err.contains("4 files, 43 bytes, as a published tree called project, and leave out 1 path."), "{}", run.err);

    // `-n` is `--dry-run`, and the document holds what the rows and the
    // sentence say.
    let json = skep(&["import", s(&folder), "-n", "--published", "--exclude", "*.tmp", "--json"], &[], None);
    let document = document(&json);
    assert!(run.err.contains(document["sentence"].as_str().unwrap()), "{}", run.err);
    let said: Vec<&str> = document["said"].as_array().unwrap().iter().map(|line| line.as_str().unwrap()).collect();
    assert_eq!(said, printed_rows[5..]);
    assert_eq!(document["files"].as_array().unwrap().len(), 4);
    assert_eq!((&document["left_out_paths"][0]["path"], &document["left_out_paths"][0]["arm"]), (&"target".into(), &"ignore".into()));
    assert_eq!((&document["statement"]["act"], &document["statement"]["published"], &document["statement"]["left_out"]["ignore"]), (&"first_import".into(), &true.into(), &1.into()));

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
    assert_eq!(
        rows(&of_commit)[..4],
        [
            format!("Commit {commit}, under refs/heads/main, comes in as git stores it, with nothing of a working tree."),
            format!("It comes in whole, from the root of the repository at {}.", s(&real)),
            PROJECT[0].to_string(),
            PROJECT[1].to_string(),
        ]
    );
    assert!(of_commit.err.contains("4 files, 43 bytes, as a published tree called project"), "{}", of_commit.err);

    let of_folder = dry_run(&folder, &["--published"]);
    printed(&of_folder, &format!("1 file differs from commit {commit}. Not in it at all, 1 file: new.txt."));

    fs::write(folder.join(".git/config"), "[core\n").unwrap();
    for extra in [&["--published"][..], &["--published", "--git", "HEAD"]] {
        let run = dry_run(&folder, extra);
        assert_eq!((run.code, run.out.as_str()), (1, ""), "{run:?}");
        assert!(run.err.contains("a git repository stands here, by ") && run.err.contains("bad config"), "{}", run.err);
    }
}

/// The `op`s a dry run may send: each a read.
const READS: [&str; 5] = ["principal_prefix", "key_set", "delegator", "takedown_status", "publish_cost"];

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
    printed(&run, "Its record has 83 positions, in 1 edition.");

    let sent = tap.requests().len();
    let run = dry_run(&folder, &["--published", "--board", &tap.origin, "--dir", s(&dir.path().join("empty"))]);
    let without = asked(&tap.requests()[sent..]);
    assert_eq!(without, ["GET /health", "op publish_cost"]);
    assert_eq!(position(), before, "nothing landed");
    printed(&run, "Its record has 83 positions, in 1 edition.");
    assert!(!dir.path().join("empty").exists(), "no store is made");
}

/// What a dry run asks of a board with a key of an account's in the store.
const WITH_A_KEY: [&str; 9] = ["GET /health", "GET /health", "op principal_prefix", "op key_set", "GET /challenge", "POST /session", "GET /blob/upload", "POST /session/close", "op publish_cost"];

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
        Some(room) => format!("which has {} bytes left after them", room - 6),
        None => "which has no limit".to_string(),
    };
    printed(&printed_run, &format!("2 files, 15 bytes, go by upload. They are kept for as long as this board stands, and counted as long against {account}, {left}."));
    printed(&printed_run, "Of that, 9 bytes are on this board already, sent and not yet placed, and would not be sent again.");
    let document = document(&run(&["--json"]));
    assert_eq!((&document["uploads"]["files"], &document["uploads"]["bytes"], &document["uploads"]["held"]), (&2.into(), &6.into(), &9.into()));
    assert_eq!((&document["account"], &document["not_asked"]), (&account.as_str().into(), &serde_json::json!({})));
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
    let daemon = embed(dir, 0, configured, media, DEFAULT_WORKERS).unwrap();
    daemon.wait_for_the_index(Duration::from_secs(60)).unwrap();
    daemon
}

#[test]
fn a_board_that_takes_no_uploads_has_each_binary_left_out_and_named() {
    let dir = tempfile::tempdir().unwrap();
    let folder = project(dir.path());
    put(&folder, "named.bin", b"\0\0\0");
    let daemon = taking_none(&dir.path().join("board"));
    let (at, store) = (origin(daemon.port()), dir.path().join("store"));
    claim_board(&at, &store, &dir.path().join("anchors"));
    for said in ["--published", "--private"] {
        let extra = [said, "--board", &at, "--dir", s(&store), "--per-byte", "named.bin"];
        let run = dry_run(&folder, &extra);
        printed(&run, "left out  binary   logo.png  is a binary of 6 bytes, and this board takes no uploads");
        printed(&run, "text      100644             3  named.bin");
        let document = document(&dry_run(&folder, &[&extra[..], &["--json"]].concat()));
        assert_eq!((&document["statement"]["no_uploads"], &document["statement"]["left_out"]["binary"]), (&true.into(), &1.into()));
        assert_eq!(document["statement"]["per_file_cap"], 67_108_864);
    }
    let whole = document(&dry_run(&folder.join("src"), &["--published", "--board", &at, "--dir", s(&store), "--json"]));
    assert_eq!(whole["statement"]["no_uploads"], false, "a source with no binary lacks nothing");
}

#[test]
fn a_board_that_tells_less_leaves_the_plan_standing_and_is_said() {
    let dir = tempfile::tempdir().unwrap();
    let folder = project(dir.path());
    let store = dir.path().join("store");
    let run = |at: &str| {
        let run = dry_run(&folder, &["--published", "--board", at, "--dir", s(&store)]);
        assert_eq!(rows(&run)[..5], PROJECT, "a board that tells nothing leaves out no file: {}", run.out);
        run
    };
    let unknown = |run: &Run, what: &str, why: &str| {
        assert!(rows(run).iter().any(|row| row.starts_with(what) && row.contains(why)), "`{what}…{why}` is not said in:\n{}", run.out);
    };
    let (uploads, editions, room) = ("Whether this board takes uploads is not known: ", "How many editions its record takes is not known: ", "Whether they fit what the account may use is not known: ");

    // No one has claimed it.
    let daemon = spawn(&dir.path().join("unclaimed"), false);
    let unclaimed = run(&origin(daemon.port()));
    unknown(&unclaimed, editions, "this board has not been claimed");
    unknown(&unclaimed, room, "this board has not been claimed");
    assert!(!unclaimed.out.contains(uploads), "it says that it takes them: {}", unclaimed.out);

    // It is claimed, and no key of the store's is an account's there.
    let daemon = spawn(&dir.path().join("claimed"), false);
    let at = origin(daemon.port());
    claim_board(&at, &dir.path().join("another"), &dir.path().join("anchors"));
    let no_key = run(&at);
    unknown(&no_key, room, "no session of an account's was opened (no principal for ");
    assert!(!no_key.out.contains(editions) && !no_key.out.contains(uploads), "{}", no_key.out);

    // Nothing answers, and what answers is no board.
    for at in [DEAD.to_string(), canned(500, b"{}"), canned(200, b"[]")] {
        let silent = run(&at);
        for what in [uploads, editions, room] {
            unknown(&silent, what, "the board gave no answer that reads (");
        }
    }
    // One that does not say whether it takes uploads is none that takes none.
    let quiet = run(&canned(200, br#"{"auth":{"claimant":null},"log_position":0}"#));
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
        assert_eq!(run.code, 0, "{run:?}");
        fs::read_to_string(&log).expect("git was started").lines().count()
    };
    for extra in [&[][..], &["--git", "HEAD"]] {
        let (few, many) = (starts(10, extra), starts(200, extra));
        println!("starts of git, {extra:?}: {few} for 10 files, {many} for 200");
        assert_eq!(few, many, "{extra:?}");
    }
}
