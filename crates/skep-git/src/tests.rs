//! The crate's unit claims, over repositories the suite builds under the
//! system temp dir. Each is built through the index alone — its blobs
//! written by `hash-object`, its names by `update-index --index-info` — so
//! a name no file system would take can be committed. The parse of git's
//! answers is claimed over bytes as well, through the unit the child's
//! stdout is read by.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Cursor;
use std::time::Duration;

use tempfile::TempDir;

use super::*;

// ── THE SUITE's OWN GIT ─────────────────────────────────────────────────

/// Runs the suite's own `git -C <repo>`, fed `input`; returns its stdout.
///
/// The stdout comes back trimmed. No person's configuration reaches the
/// command, and none of [`CLEARED_VARIABLES`]; a replace ref it follows, as
/// any git does that is not told otherwise.
///
/// # Panics
///
/// Where git cannot be run, or fails.
fn fed(repo: &Path, args: &[&str], input: &[u8]) -> String {
    let mut git = Command::new("git");
    git.arg("-C")
        .arg(repo)
        .args(["-c", "user.name=skep", "-c", "user.email=skep@example.invalid"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for name in CLEARED_VARIABLES {
        git.env_remove(name);
    }
    let mut child = git.spawn().expect("git runs");
    child.stdin.take().expect("its stdin").write_all(input).expect("its input is written");
    let out = child.wait_with_output().expect("git ends");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Runs the suite's own git with no input.
fn git(repo: &Path, args: &[&str]) -> String {
    fed(repo, args, b"")
}

/// A repository of no commit under the system temp dir.
fn repository() -> TempDir {
    let tmp = tempfile::tempdir().expect("a temp dir");
    git(tmp.path(), &["init", "-q"]);
    tmp
}

/// Stores `bytes` as a blob and returns its id.
fn blob(repo: &Path, bytes: &[u8]) -> String {
    fed(repo, &["hash-object", "-w", "--stdin"], bytes)
}

/// Commits a tree of `entries`, each a mode, an id and a name; its id.
fn commit(repo: &Path, entries: &[(&str, &str, &[u8])]) -> String {
    let mut info = Vec::new();
    for (mode, id, name) in entries {
        info.extend_from_slice(format!("{mode} {id}\t").as_bytes());
        info.extend_from_slice(name);
        info.push(0);
    }
    git(repo, &["read-tree", "--empty"]);
    fed(repo, &["update-index", "-z", "--index-info"], &info);
    let tree = git(repo, &["write-tree"]);
    git(repo, &["commit-tree", &tree, "-m", "a tree"])
}

/// The answers to `asks`, each a success.
fn answers(repo: &Path, asks: &[&str]) -> Vec<Answer> {
    let objects = Repository::at(repo).objects(asks, u64::MAX).expect("git starts");
    objects.collect::<Result<_, _>>().expect("every ask is answered")
}

/// The answer that holds the blob `id`.
fn held(id: &str, bytes: &[u8]) -> Answer {
    Answer::Object(Object { id: id.to_string(), kind: Kind::Blob, bytes: bytes.to_vec() })
}

// ── A CHILD OF THIS BINARY ──────────────────────────────────────────────

/// The variable a child reads what its parent handed it from.
const CHILD: &str = "SKEP_GIT_TEST_CHILD";

/// The line a child prints once its claims have run and held.
const HELD: &str = "the child's claims held";

/// Returns the lines the parent handed this process, where it is a child.
fn given() -> Option<Vec<String>> {
    let given = std::env::var_os(CHILD)?.into_string().expect("the parent's lines are text");
    Some(given.lines().map(str::to_string).collect())
}

/// Runs the test `name` alone in a child of this binary under `exports`.
///
/// Variables are process-wide and the suite's other claims run beside this
/// one, so a claim about an exported variable is made in a process of its
/// own. The child prints a line this reads: one that ran no test is no pass.
///
/// # Panics
///
/// Where the child's claims did not all run and hold.
fn in_a_child(name: &str, given: &[&str], exports: &[(&str, OsString)]) {
    let out = Command::new(std::env::current_exe().expect("the test binary"))
        .args([&format!("tests::{name}"), "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, given.join("\n"))
        .envs(exports.iter().map(|(name, value)| (name, value)))
        .output()
        .expect("run the child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains(HELD),
        "the child's claims did not all run and hold:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ── THE START ───────────────────────────────────────────────────────────

/// Checks that the crate's git clears git's repository-local variables.
///
/// Every name `git rev-parse --local-env-vars` prints is cleared but the
/// two that carry configuration, which are kept, and `GIT_DIFF_OPTS` beside
/// them; the list read is git's own, so a git that grows it fails here until
/// [`CLEARED_VARIABLES`] names the new one. The start clears that constant
/// whole.
#[test]
fn every_git_the_crate_runs_starts_without_the_repository_local_variables() {
    let listed =
        Command::new("git").args(["rev-parse", "--local-env-vars"]).output().expect("git runs");
    assert!(listed.status.success(), "{}", String::from_utf8_lossy(&listed.stderr));
    let listed = String::from_utf8(listed.stdout).expect("the names are text");
    let cmd = Repository::at(".").git();
    let cleared: BTreeSet<&str> = cmd
        .get_envs()
        .filter(|(_, value)| value.is_none())
        .map(|(name, _)| name.to_str().expect("a variable's name is text"))
        .collect();
    assert!(listed.lines().count() > 2, "git lists its variables: {listed:?}");
    for name in listed.lines() {
        if ["GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"].contains(&name) {
            assert!(!cleared.contains(name), "{name} carries configuration, and is kept");
        } else {
            assert!(cleared.contains(name), "git lists {name} as repository-local: clear it");
        }
    }
    assert!(cleared.contains("GIT_DIFF_OPTS"), "it changes the hunks of a diff that pins them");
    assert_eq!(cleared, BTreeSet::from(CLEARED_VARIABLES), "the one list, cleared whole");
    let set: Vec<_> = cmd.get_envs().filter(|(_, value)| value.is_some()).collect();
    assert_eq!(set, [("GIT_NO_LAZY_FETCH".as_ref(), Some("1".as_ref()))], "the one set");
}

/// What the repository answers of two commits: their difference with no
/// context, the later one's files, and one object.
fn read_off(repository: &Repository, from: &str, to: &str) -> String {
    let diff = repository.run(["diff-tree", "-p", "--unified=0", from, to]).expect("the diff");
    let files = repository.listing_with_sizes(to).expect("the listing");
    let object = repository.objects([format!("{to}:lines.txt")], u64::MAX).expect("git starts");
    let object: Vec<_> = object.collect();
    format!("{}{files:?}\n{object:?}\n", String::from_utf8_lossy(&diff.stdout))
}

/// Checks that an exported variable changes no answer.
///
/// A decoy's `GIT_DIR`, its common directory, objects, work tree and index
/// are exported, as a hook exports its own repository's, and
/// `GIT_DIFF_OPTS` asks for five lines of context: the child reads what its
/// parent read without them.
#[test]
fn an_exported_variable_moves_no_answer() {
    if let Some(given) = given() {
        let [named, from, to, read] = &given[..] else { panic!("four lines: {given:?}") };
        let read = std::fs::read_to_string(read).expect("what the parent read");
        assert_eq!(read_off(&Repository::at(named), from, to), read);
        println!("{HELD}");
        return;
    }
    let (named, decoy) = (repository(), repository());
    let lines: Vec<String> = (1..=20).map(|n| format!("line {n}\n")).collect();
    let before = blob(named.path(), lines.concat().as_bytes());
    let after = blob(named.path(), lines.concat().replace("line 10\n", "line ten\n").as_bytes());
    let from = commit(named.path(), &[("100644", &before, b"lines.txt")]);
    let to = commit(named.path(), &[("100644", &after, b"lines.txt")]);
    let other = blob(decoy.path(), b"the decoy's own\n");
    let head = commit(decoy.path(), &[("100644", &other, b"lines.txt")]);
    git(decoy.path(), &["update-ref", "HEAD", &head]);

    let read = read_off(&Repository::at(named.path()), &from, &to);
    let hunk = read.split_once("@@ -10 +10 @@").expect("one hunk, of the one line changed").1;
    assert!(hunk.contains("\n-line 10\n+line ten\n["), "no line of context: {read}");
    let kept = named.path().join("read");
    std::fs::write(&kept, &read).expect("what was read is kept");

    let decoy_git = decoy.path().join(".git");
    let named = named.path().to_str().expect("a path of text");
    in_a_child(
        "an_exported_variable_moves_no_answer",
        &[named, &from, &to, kept.to_str().expect("a path of text")],
        &[
            ("GIT_DIR", decoy_git.clone().into()),
            ("GIT_COMMON_DIR", decoy_git.clone().into()),
            ("GIT_OBJECT_DIRECTORY", decoy_git.join("objects").into()),
            ("GIT_ALTERNATE_OBJECT_DIRECTORIES", decoy_git.join("objects").into()),
            ("GIT_WORK_TREE", decoy.path().into()),
            ("GIT_INDEX_FILE", decoy_git.join("index").into()),
            ("GIT_DIFF_OPTS", "--unified=5".into()),
        ],
    );
}

/// Checks that an exported variable of path patterns moves no answer.
///
/// Each of the four that say what a pattern on git's command line means is
/// exported alone, and the child asks whether the folder it names is
/// ignored: it reads what its parent read without them.
#[test]
fn a_variable_of_path_patterns_moves_no_answer() {
    let ignored = |folder: &str| {
        let answer = Repository::at(folder).run(["check-ignore", "-v", "."]).expect("git answers");
        String::from_utf8(answer.stdout).expect("the answer is text")
    };
    if let Some(given) = given() {
        let [folder, read] = &given[..] else { panic!("two lines: {given:?}") };
        assert_eq!(ignored(folder).trim_end(), read);
        println!("{HELD}");
        return;
    }
    let tmp = repository();
    let folder = tmp.path().join("made");
    std::fs::create_dir(&folder).expect("the folder");
    std::fs::write(tmp.path().join(".gitignore"), "/made/\n").expect("the ignore file");
    let folder = folder.to_str().expect("a path of text");
    let read = ignored(folder);
    assert!(read.starts_with(".gitignore:1:/made/\t"), "the line that ignores it: {read:?}");
    for name in
        ["GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"]
    {
        in_a_child(
            "a_variable_of_path_patterns_moves_no_answer",
            &[folder, read.trim_end()],
            &[(name, "1".into())],
        );
    }
}

/// Checks that git starts no file monitor that the repository's settings name.
///
/// The settings name a program that leaves a mark, and the suite's own git
/// shows first that each of the calls starts it (the mutant with no setting in
/// the start leaves the mark). Where the setting is `true` git would start a
/// monitor of its own, which goes on running and stands under `.git`.
#[test]
fn no_file_monitor_that_the_settings_name_is_started() {
    use std::os::unix::fs::PermissionsExt;
    let repo = repository();
    let one = blob(repo.path(), b"one\n");
    let at = commit(repo.path(), &[("100644", &one, b"a.txt")]);
    git(repo.path(), &["update-ref", "HEAD", &at]);
    let (program, mark) = (repo.path().join("monitor"), repo.path().join("mark"));
    let script = format!("#!/bin/sh\necho ran >> '{}'\n", mark.display());
    std::fs::write(&program, script).expect("it is written");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("it runs");
    git(repo.path(), &["config", "core.fsmonitor", program.to_str().expect("text")]);
    let calls = [
        &["ls-files", "-z"][..],
        &["ls-files", "-z", "--others", "--exclude-standard"],
        &["check-attr", "-z", "filter", "--", "a.txt"],
    ];
    for call in calls {
        git(repo.path(), call);
        assert!(mark.exists(), "the premise: a git started otherwise runs it at {call:?}");
        std::fs::remove_file(&mark).expect("the mark");
        Repository::at(repo.path()).run(call).expect("git answers");
        assert!(!mark.exists(), "{call:?} ran it");
    }
    git(repo.path(), &["config", "core.fsmonitor", "true"]);
    for call in calls {
        Repository::at(repo.path()).run(call).expect("git answers");
    }
    let names = std::fs::read_dir(repo.path().join(".git")).expect("its folder");
    let left: Vec<String> = names
        .map(|entry| entry.expect("an entry").file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains("fsmonitor"))
        .collect();
    assert_eq!(left, [""; 0], "git started one of its own");
}

/// Checks that an interrupt at the keyboard, which goes to every process of
/// the group in front, does not reach git: it is at work in a group of its own.
/// Once nobody reads it, it ends.
#[test]
fn an_interrupt_of_the_callers_group_does_not_reach_git() {
    let repo = repository();
    let mut git = Repository::at(repo.path()).git().args(["cat-file", "--batch"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("git starts");
    let group = Command::new("ps").args(["-o", "pgid=", "-p", &git.id().to_string()]).output().expect("ps runs");
    assert_eq!(String::from_utf8_lossy(&group.stdout).trim(), git.id().to_string());
    drop(git.stdin.take());
    assert!(git.wait().expect("it ends").success());
}

/// Checks that a read fetches no object a partial clone was made without.
///
/// The clone is made without its files' bytes, from a repository on the same
/// disk that would hand one over: git left to itself fetches it there.
#[test]
fn an_object_a_partial_clone_lacks_is_missing_and_is_not_fetched() {
    let source = repository();
    let id = blob(source.path(), b"the bytes left behind\n");
    let head = commit(source.path(), &[("100644", &id, b"a.md")]);
    git(source.path(), &["update-ref", "HEAD", &head]);
    git(source.path(), &["config", "uploadpack.allowFilter", "true"]);
    git(source.path(), &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    let into = tempfile::tempdir().expect("a temp dir");
    let from = format!("file://{}", source.path().to_str().expect("a path of text"));
    git(into.path(), &["clone", "-q", "--no-checkout", "--filter=blob:none", &from, "partial"]);
    let partial = into.path().join("partial");
    let missing = [Answer::Missing { ask: id.clone().into_bytes() }];
    assert_eq!(answers(&partial, &[&id]), missing);
    assert_eq!(answers(&partial, &[&id]), missing, "the first ask brought it in by no road");
    assert_eq!(
        git(&partial, &["cat-file", "blob", &id]),
        "the bytes left behind",
        "a git without the start's variable fetches it, so it was there to be fetched"
    );
    assert_eq!(answers(&partial, &[&id]), [held(&id, b"the bytes left behind\n")]);
}

#[test]
fn a_replace_ref_is_not_followed() {
    let tmp = repository();
    let repo = tmp.path();
    let (asked, other) = (blob(repo, b"the bytes asked for\n"), blob(repo, b"another's\n"));
    let commit_asked = commit(repo, &[("100644", &asked, b"asked.md")]);
    let commit_other = commit(repo, &[("100644", &other, b"other.md")]);
    git(repo, &["replace", &commit_asked, &commit_other]);
    git(repo, &["replace", &asked, &other]);
    assert_eq!(
        git(repo, &["ls-tree", "--name-only", &commit_asked]),
        "other.md",
        "a git not told otherwise follows the ref"
    );
    let listed = Repository::at(repo).listing(&commit_asked).expect("the listing");
    let names: Vec<&[u8]> = listed.iter().map(|entry| entry.path.as_slice()).collect();
    assert_eq!(
        (names, answers(repo, &[&asked])),
        (vec![&b"asked.md"[..]], vec![held(&asked, b"the bytes asked for\n")]),
        "the commit asked for is the one listed, and the blob asked for the one read"
    );
}

/// Checks that a setting a person gave by `git -c` reaches git.
///
/// Git hands it to what it runs in `GIT_CONFIG_PARAMETERS`; a counted pair,
/// as a container exports one, comes in `GIT_CONFIG_COUNT` and its kin.
#[test]
fn a_setting_given_by_git_c_still_reaches_git() {
    if let Some(given) = given() {
        let [named, value] = &given[..] else { panic!("two lines: {given:?}") };
        let read = Repository::at(named).run(["config", "--get", "skep.given"]);
        let read = read.expect("the setting is there").stdout;
        assert_eq!(String::from_utf8_lossy(&read).trim(), value);
        println!("{HELD}");
        return;
    }
    let tmp = repository();
    let named = tmp.path().to_str().expect("a path of text");
    let name = "a_setting_given_by_git_c_still_reaches_git";
    in_a_child(
        name,
        &[named, "by git -c"],
        &[("GIT_CONFIG_PARAMETERS", "'skep.given'='by git -c'".into())],
    );
    in_a_child(
        name,
        &[named, "by a counted pair"],
        &[
            ("GIT_CONFIG_COUNT", "1".into()),
            ("GIT_CONFIG_KEY_0", "skep.given".into()),
            ("GIT_CONFIG_VALUE_0", "by a counted pair".into()),
        ],
    );
}

#[test]
fn a_git_that_fails_is_named_with_its_command_and_its_own_words() {
    let empty = tempfile::tempdir().expect("a temp dir");
    let nowhere = Repository::at(empty.path());
    let start = format!("git --no-replace-objects -c core.fsmonitor= -C {} ", empty.path().display());
    let failed = |call: &str, answer: Result<(), Error>| match answer {
        Err(Error::Failed { command, said }) => {
            assert_eq!(command, format!("{start}{call}"));
            assert!(!said.trim().is_empty(), "git's own words");
            assert!(!said.starts_with("exit status"), "git's own words, not how it ended: {said}");
        }
        other => panic!("{call}: {other:?}"),
    };
    failed("rev-parse --git-dir", nowhere.run(["rev-parse", "--git-dir"]).map(drop));
    failed("ls-tree -r -z --full-tree HEAD", nowhere.listing("HEAD").map(drop));
    // The reader of objects says so at its first answer, and then no more:
    // the same where nothing was asked.
    let mut objects = nowhere.objects(["HEAD:a", "HEAD:b"], u64::MAX).expect("git starts");
    failed("cat-file --batch", objects.next().expect("a failure").map(drop));
    assert_eq!(objects.next(), None);
    let mut objects = nowhere.objects([""; 0], u64::MAX).expect("git starts");
    failed("cat-file --batch", objects.next().expect("a failure").map(drop));
    assert_eq!(objects.next(), None);

    let tmp = repository();
    match Repository::at(tmp.path()).listing("no-such-commit") {
        Err(Error::Failed { said, .. }) => assert!(said.contains("no-such-commit"), "{said}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_git_that_cannot_be_started_is_named() {
    if given().is_some() {
        let nowhere = Repository::at(".");
        match nowhere.run(["version"]) {
            Err(Error::NotRun { command, said }) => {
                assert_eq!(command, "git --no-replace-objects -c core.fsmonitor= -C . version");
                assert!(!said.is_empty(), "the system's error");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(nowhere.objects(["HEAD"], u64::MAX), Err(Error::NotRun { .. })));
        println!("{HELD}");
        return;
    }
    let empty = tempfile::tempdir().expect("a temp dir");
    in_a_child("a_git_that_cannot_be_started_is_named", &[""], &[("PATH", empty.path().into())]);
}

// ── THE READER OF A LISTING ─────────────────────────────────────────────

/// Checks that a name is listed as the bytes git holds.
///
/// Each of these but the first is one git quotes where it is not asked for
/// names ended by NUL, and the last is no UTF-8.
#[test]
fn a_name_is_listed_as_its_own_bytes_with_its_mode_its_id_and_its_size() {
    let tmp = repository();
    let repo = tmp.path();
    let names: [(&str, &[u8]); 7] = [
        ("100644", b"a plain name.md"),
        ("100755", b"a\ttab.md"),
        ("100644", b"a \"quoted\" name.md"),
        ("100644", b"back\\slash.md"),
        ("100644", b"a line\nbreak.md"),
        ("120000", "folder/\u{e9}.md".as_bytes()),
        ("100644", b"folder/\xff.md"),
    ];
    let ids: Vec<String> = (0..names.len()).map(|n| blob(repo, &vec![b'x'; n])).collect();
    let entries: Vec<(&str, &str, &[u8])> =
        names.iter().zip(&ids).map(|((mode, name), id)| (*mode, id.as_str(), *name)).collect();
    let head = commit(repo, &entries);

    let mut wanted: Vec<Entry> = entries
        .iter()
        .enumerate()
        .map(|(n, (mode, id, name))| Entry {
            mode: u32::from_str_radix(mode, 8).expect("a mode"),
            kind: Kind::Blob,
            id: id.to_string(),
            size: Some(n as u64),
            path: name.to_vec(),
        })
        .collect();
    wanted.sort_by(|a, b| a.path.cmp(&b.path));
    let repository = Repository::at(repo);
    assert_eq!(repository.listing_with_sizes(&head).expect("the listing"), wanted);
    for entry in &mut wanted {
        entry.size = None;
    }
    assert_eq!(repository.listing(&head).expect("the listing"), wanted, "no size unasked");
}

#[test]
fn from_a_folder_beneath_the_root_the_listing_is_the_whole_trees() {
    let tmp = repository();
    let repo = tmp.path();
    let id = blob(repo, b"prose\n");
    let head = commit(repo, &[("100644", &id, b"folder/in.md"), ("100644", &id, b"root.md")]);
    let folder = repo.join("folder");
    std::fs::create_dir(&folder).expect("the folder");
    let paths = |at: &Path, treeish: &str| -> Vec<String> {
        let listed = Repository::at(at).listing(treeish).expect("the listing");
        listed.into_iter().map(|e| String::from_utf8(e.path).expect("text")).collect()
    };
    assert_eq!(paths(repo, &head), ["folder/in.md", "root.md"]);
    assert_eq!(paths(&folder, &head), ["folder/in.md", "root.md"], "the same, by the same paths");
    // The folder itself is a tree a caller may name.
    assert_eq!(paths(&folder, &format!("{head}:./")), ["in.md"]);
}

#[test]
fn a_gitlink_has_no_size_and_a_size_git_cannot_read_is_refused() {
    let tmp = repository();
    let repo = tmp.path();
    let id = blob(repo, b"prose\n");
    let link = "1".repeat(40);
    let head = commit(repo, &[("100644", &id, b"a.md"), ("160000", &link, b"module")]);
    let repository = Repository::at(repo);
    let listed = repository.listing_with_sizes(&head).expect("the listing");
    assert_eq!((listed[0].kind, listed[0].size), (Kind::Blob, Some(6)));
    assert_eq!((listed[1].kind, listed[1].mode, listed[1].size), (Kind::Commit, 0o160000, None));
    assert_eq!(listed[1].id, link);

    // Without the object git answers a word for its size, and no failure.
    let (folder, file) = id.split_at(2);
    std::fs::remove_file(repo.join(".git/objects").join(folder).join(file)).expect("the object");
    match repository.listing_with_sizes(&head) {
        Err(Error::Unreadable { record }) => {
            assert!(record.contains(&id) && record.ends_with("\ta.md"), "{record}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(repository.listing(&head).expect("its names are all there").len(), 2);
    assert_eq!(answers(repo, &[&id]), [Answer::Missing { ask: id.clone().into_bytes() }]);
}

#[test]
fn a_record_of_another_form_is_refused_and_never_passed_over() {
    let id = "a".repeat(40);
    let whole = format!("100644 blob {id}       7\ta\tb.md");
    let read = entry(whole.as_bytes(), true).expect("a record of the form");
    assert_eq!((read.size, read.path.as_slice()), (Some(7), &b"a\tb.md"[..]), "the first tab");
    assert_eq!(entry(whole.as_bytes(), false), None, "a size where none was asked for");
    for record in [
        String::new(),
        format!("100644 blob {id}       7"),
        format!("100644 blob {id}       7\t"),
        format!("100644 blob {id}\ta.md"),
        format!("100644 blob {id}       -\ta.md"),
        format!("100644 blob {id}     BAD\ta.md"),
        format!("100644 blob {id}       7 8\ta.md"),
        format!("100649 blob {id}       7\ta.md"),
        format!("100644 blot {id}       7\ta.md"),
        "100644 blob name       7\ta.md".to_string(),
    ] {
        assert_eq!(entry(record.as_bytes(), true), None, "{record:?}");
    }

    assert_eq!(records(b"").expect("an empty listing"), [b""; 0]);
    assert_eq!(records(b"a\nb\0\xff\0").expect("two records"), [&b"a\nb"[..], b"\xff"]);
    match records(b"whole\0cut sh\xff") {
        Err(Error::Unreadable { record }) => assert_eq!(record, "cut sh\\xff"),
        other => panic!("a listing cut short: {other:?}"),
    }
}

// ── THE READER OF OBJECTS ───────────────────────────────────────────────

#[test]
fn an_object_is_read_by_its_stated_size_and_a_missing_one_is_named_among_them() {
    let tmp = repository();
    let repo = tmp.path();
    let absent = "0123456789".repeat(4);
    let header = format!("{absent} blob 5\nhello\n{absent} missing\n");
    let objects: [&[u8]; 7] = [
        b"",
        b"no line break at its end",
        b"\n\n\n",
        header.as_bytes(),
        b"a\0b\0\n\0",
        b"\xff\xfe",
        b"the last\n",
    ];
    let ids: Vec<String> = objects.iter().map(|bytes| blob(repo, bytes)).collect();
    let mut asks: Vec<&str> = Vec::new();
    let mut wanted = Vec::new();
    for (id, bytes) in ids.iter().zip(objects) {
        asks.extend([id.as_str(), &absent]);
        wanted.extend([held(id, bytes), Answer::Missing { ask: absent.clone().into_bytes() }]);
    }
    assert_eq!(answers(repo, &asks), wanted);

    // By a name, and of every kind.
    let head = commit(repo, &[("100644", &ids[1], b"folder/a name.md")]);
    let by_name = format!("{head}:folder/a name.md");
    assert_eq!(answers(repo, &[&by_name]), [held(&ids[1], objects[1])]);
    git(repo, &["tag", "-a", "-m", "a tag", "tagged", &head]);
    let kinds: Vec<Kind> = answers(repo, &["tagged", &head, &format!("{head}:folder"), &ids[0]])
        .into_iter()
        .map(|answer| match answer {
            Answer::Object(object) => object.kind,
            missing => panic!("{missing:?}"),
        })
        .collect();
    assert_eq!(kinds, [Kind::Tag, Kind::Commit, Kind::Tree, Kind::Blob]);
}

/// A source that counts what is drawn from it.
struct Counted<'a> {
    source: Cursor<Vec<u8>>,
    drawn: &'a std::cell::Cell<usize>,
}

impl Read for Counted<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let read = self.source.read(into)?;
        self.drawn.set(self.drawn.get() + read);
        Ok(read)
    }
}

#[test]
fn each_object_is_handed_on_before_the_next_is_drawn() {
    const SIZE: usize = 64 << 10;
    let objects: Vec<Vec<u8>> = (0..8).map(|n| vec![b'a' + n; SIZE]).collect();
    let mut stream = Vec::new();
    let mut ends = Vec::new();
    for (n, bytes) in objects.iter().enumerate() {
        stream.extend_from_slice(format!("{n:040} blob {SIZE}\n").as_bytes());
        stream.extend_from_slice(bytes);
        stream.push(b'\n');
        ends.push(stream.len());
    }
    let drawn = std::cell::Cell::new(0);
    let mut read = Answers::over(Counted { source: Cursor::new(stream), drawn: &drawn });
    for (n, (bytes, end)) in objects.iter().zip(ends).enumerate() {
        let id = format!("{n:040}");
        assert_eq!(read.next(id.as_bytes(), u64::MAX).expect("the object"), held(&id, bytes));
        assert!(
            (end..=end + BUFFER).contains(&drawn.get()),
            "object {n} ends at byte {end}, and {} are drawn: past it, the buffer's {BUFFER} alone",
            drawn.get()
        );
    }
}

#[test]
fn an_answer_of_another_form_or_cut_short_is_a_named_fault() {
    let id = "a".repeat(40);
    let read = |stream: &str| Answers::over(stream.as_bytes()).next(b"the ask", u64::MAX);
    for header in [
        String::new(),
        "another ask missing".to_string(),
        "the ask ambiguous".to_string(),
        format!("{id} submodule"),
        format!("{id} blob"),
        format!("{id} blob five"),
        format!("{id} blob 5 6"),
        format!("{id} blot 5"),
        "name blob 5".to_string(),
    ] {
        match read(&format!("{header}\nhello\n")) {
            Err(Fault::Header(named)) => assert_eq!(String::from_utf8_lossy(&named), header),
            other => panic!("{header:?}: {other:?}"),
        }
    }
    // A size that is not the object's, and a line with no end.
    assert!(matches!(read(&format!("{id} blob 4\nhello\n")), Err(Fault::Header(_))));
    match read(&"x".repeat(10 * HEADER_ROOM)) {
        Err(Fault::Header(line)) => assert_eq!(line.len(), "the ask".len() + HEADER_ROOM),
        other => panic!("{other:?}"),
    }
    for short in ["", "the as", "the ask missing"] {
        assert!(matches!(read(short), Err(Fault::Ended)), "{short:?}");
    }
    for short in ["", "hel", "hello"] {
        assert!(matches!(read(&format!("{id} blob 5\n{short}")), Err(Fault::Ended)), "{short:?}");
    }
    // A size no memory holds is a fault too, and no panic.
    assert!(matches!(read(&format!("{id} blob {}\nhello\n", usize::MAX)), Err(Fault::Io(_))));
}

#[test]
fn an_ask_that_holds_a_line_break_is_refused_and_the_last_answer() {
    let tmp = repository();
    let id = blob(tmp.path(), b"prose\n");
    let asks: [&[u8]; 3] = [id.as_bytes(), b"HEAD:a\nb\xff.md", id.as_bytes()];
    let mut objects = Repository::at(tmp.path()).objects(asks, u64::MAX).expect("git starts");
    assert_eq!(objects.next(), Some(Ok(held(&id, b"prose\n"))));
    assert_eq!(objects.next(), Some(Err(Error::LineBreak { ask: "HEAD:a\\nb\\xff.md".into() })));
    assert_eq!(objects.next(), None, "a failure is the last answer");
}

#[test]
fn an_object_past_the_callers_most_is_told_by_its_size_and_the_next_still_answers() {
    let tmp = repository();
    let repo = tmp.path();
    // The longer ones are past the buffer too, and hold what reads as an
    // answer: bytes left unread would be taken for the next header.
    let absent = "0123456789".repeat(4);
    let whole = format!("{absent} missing\n").repeat(400).into_bytes();
    let most = whole.len() as u64;
    let past = [&whole[..], b"\n"].concat();
    let (whole_id, past_id) = (blob(repo, &whole), blob(repo, &past));
    let small = blob(repo, b"prose\n");
    let asks = [&past_id, &small, &whole_id, &past_id, &absent, &small];
    let objects = Repository::at(repo).objects(asks, most).expect("git starts");
    let too_long =
        Answer::TooLong { id: past_id.clone(), kind: Kind::Blob, size: past.len() as u64 };
    assert_eq!(
        objects.collect::<Result<Vec<_>, _>>().expect("every ask is answered"),
        [
            too_long.clone(),
            held(&small, b"prose\n"),
            held(&whole_id, &whole),
            too_long,
            Answer::Missing { ask: absent.into_bytes() },
            held(&small, b"prose\n"),
        ]
    );
    // An object told by its size alone is read to its end all the same.
    let id = "a".repeat(40);
    for short in ["", "hel", "hello"] {
        let stream = format!("{id} blob 5\n{short}");
        let read = Answers::over(stream.as_bytes()).next(b"the ask", 4);
        assert!(matches!(read, Err(Fault::Ended)), "{short:?}: {read:?}");
    }
}

/// Checks that an ask git would read as another is never sent.
///
/// Git takes a carriage return off an ask's end, so it would answer this one
/// with the bytes of the file whose name lacks it, and the answer would not
/// show it. One inside a name git leaves where it is.
#[test]
fn an_ask_that_ends_in_a_carriage_return_is_refused_and_the_last_answer() {
    let tmp = repository();
    let repo = tmp.path();
    let (plain, inside) = (blob(repo, b"a's own bytes\n"), blob(repo, b"another's\n"));
    let head = commit(repo, &[("100644", &plain, b"a"), ("100644", &inside, b"a\rb")]);
    let asks = ["a", "a\rb", "a\r", "a"].map(|name| format!("{head}:{name}"));
    let mut objects = Repository::at(repo).objects(asks, u64::MAX).expect("git starts");
    assert_eq!(objects.next(), Some(Ok(held(&plain, b"a's own bytes\n"))));
    assert_eq!(objects.next(), Some(Ok(held(&inside, b"another's\n"))), "asked as it is");
    let refused = Error::CarriageReturn { ask: format!("{head}:a") };
    assert_eq!(objects.next(), Some(Err(refused)), "and never with another file's bytes");
    assert_eq!(objects.next(), None, "a failure is the last answer");
    // With its input closed git answers all it was sent, which is no more.
    drop(objects.child.stdin.take());
    let mut left = Vec::new();
    objects.answers.take().expect("the answers").source.read_to_end(&mut left).expect("the rest");
    assert_eq!(left, b"", "none of the refused ask was sent");
}

/// Checks that a caller that stops early leaves no git running.
///
/// Dropping the answers returns, with the git waited for and its stderr
/// read to the end: no process and no thread is left.
#[test]
fn a_caller_that_stops_early_leaves_nothing_running() {
    let tmp = repository();
    let id = blob(tmp.path(), &vec![b'x'; 1 << 20]);
    let mut objects = Repository::at(tmp.path()).objects(vec![&id; 3], u64::MAX).expect("git starts");
    let child = objects.child.id().to_string();
    let alive = || Command::new("kill").args(["-0", &child]).output().expect("kill runs").status;
    assert!(matches!(objects.next(), Some(Ok(Answer::Object(_)))));
    assert!(alive().success(), "git waits for the next ask");
    drop(objects);
    assert!(!alive().success(), "git is gone");
}

/// Checks that what git writes to stderr never stops the read.
///
/// Git traces each look into a pack to stderr here, far more than a pipe
/// holds: a stderr left unread would have git wait on it, and the read on
/// git, for good. A child that does not end in a minute is one that waits.
#[test]
fn what_git_says_on_stderr_never_stops_the_read() {
    if let Some(given) = given() {
        thread::spawn(|| {
            thread::sleep(Duration::from_secs(60));
            eprintln!("the read waits on a git that waits on its stderr");
            std::process::exit(1);
        });
        let [named, id] = &given[..] else { panic!("two lines: {given:?}") };
        let objects = Repository::at(named).objects(vec![id; 2_000], u64::MAX).expect("git starts");
        assert_eq!(objects.filter(|answer| *answer == Ok(held(id, b"prose\n"))).count(), 2_000);
        println!("{HELD}");
        return;
    }
    let tmp = repository();
    let id = blob(tmp.path(), b"prose\n");
    let head = commit(tmp.path(), &[("100644", &id, b"a.md")]);
    git(tmp.path(), &["update-ref", "HEAD", &head]);
    git(tmp.path(), &["repack", "-adq"]);
    in_a_child(
        "what_git_says_on_stderr_never_stops_the_read",
        &[tmp.path().to_str().expect("a path of text"), &id],
        &[("GIT_TRACE_PACK_ACCESS", "1".into())],
    );
}

#[test]
fn stderr_is_read_to_its_end_and_its_opening_kept() {
    let mut stderr = Cursor::new(vec![b'x'; 200 << 10]);
    assert_eq!(drained(&mut stderr).len() as u64, SAID_KEPT);
    assert_eq!(stderr.position(), 200 << 10, "nothing is left in the pipe");
}

// ── THE START THAT RUNS NO HOOK ─────────────────────────────────────────

/// Checks that no hook runs under [`Hookless`]: one that stands as a file, and
/// ones that settings name, whatever the name is. Under the other start each
/// kind that this git knows does run, so the test sees what it guards against.
#[test]
fn no_hook_runs_whether_a_file_or_a_setting_gives_it() {
    let tmp = repository();
    let repo = tmp.path();
    let commit = commit(repo, &[("100644", &blob(repo, b"a"), b"a")]);
    let ran = |name: &str| repo.join(name);
    std::fs::create_dir_all(repo.join(".git/hooks")).expect("the folder of hooks");
    let file = repo.join(".git/hooks/reference-transaction");
    std::fs::write(&file, format!("#!/bin/sh\necho ran >> '{}'\n", ran("by-file").display())).expect("the hook");
    #[cfg(unix)]
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o755)).expect("it may run");
    for (k, name) in ["plain", "a.b c", "with=sign", "Große"].iter().enumerate() {
        git(repo, &["config", &format!("hook.{name}.command"), &format!("echo ran >> '{}' #", ran(&format!("by-setting-{k}")).display())]);
        git(repo, &["config", &format!("hook.{name}.event"), "reference-transaction"]);
    }
    let hooks = Repository::at(repo).hookless().expect("the settings read");
    hooks.run(["update-ref", "refs/heads/quiet", &commit]).expect("the branch is made");
    let met = || -> Vec<String> { std::fs::read_dir(repo).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).filter(|name| name.starts_with("by-")).collect() };
    assert_eq!(met(), Vec::<String>::new(), "a hook ran");
    Repository::at(repo).run(["update-ref", "refs/heads/loud", &commit]).expect("the branch is made");
    let version = git(repo, &["version"]);
    let numbers: Vec<u32> = version.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse().ok()).take(2).collect();
    assert_eq!(met().len(), if numbers >= vec![2, 54] { 5 } else { 1 }, "{version}: {:?}", met());
    assert_eq!(git(repo, &["rev-parse", "refs/heads/quiet"]), commit);
}

/// Checks that what the environment says of a commit's author, its committer
/// and its dates reaches no git of [`Hookless`], and what its caller sets does.
#[test]
fn no_author_comes_from_the_environment() {
    const NAME: &str = "no_author_comes_from_the_environment";
    if given().is_some() {
        let tmp = repository();
        let hooks = Repository::at(tmp.path()).hookless().expect("the settings read");
        let set: Vec<_> = hooks.git().get_envs().filter(|(name, value)| IDENTITY_VARIABLES.iter().any(|own| name == own) && value.is_none()).map(|(name, _)| name.to_os_string()).collect();
        assert_eq!(set.len(), IDENTITY_VARIABLES.len());
        let mut git = hooks.git();
        git.args(["var", "GIT_AUTHOR_IDENT"]).env("GIT_AUTHOR_NAME", "Own").env("GIT_AUTHOR_EMAIL", "own@example.invalid");
        let said = super::fed(git, b"").expect("git answers").stdout;
        assert!(said.starts_with(b"Own <own@example.invalid> ") && !said.ends_with(b"86399 +0000\n"), "{}", shown(&said));
        println!("{HELD}");
        return;
    }
    in_a_child(NAME, &[], &[("GIT_AUTHOR_NAME", "Other".into()), ("GIT_AUTHOR_EMAIL", "other@example.invalid".into()), ("GIT_AUTHOR_DATE", "@86399 +0000".into())]);
}
