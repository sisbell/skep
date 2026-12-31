//! A GIT COMMIT PUBLISHED through the binary: the yes, by a program's digest and by a
//! person's word at a terminal; the two streams and the document; and each line that
//! is given to be typed, pasted into a shell.

use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use crate::common::{on_a_terminal_typing, s, shell_word, skep, Run};
use crate::import::{committed, git, next_of, typed, Stand, NO_GIT_SETTINGS};

/// The digest that a run gives, off a terminal and with no yes: the plan is on
/// stdout, whole.
#[track_caller]
pub fn digest_of(run: &Run) -> String {
    assert_eq!((run.code, run.out.lines().next()), (3, Some("refused")), "{run:?}");
    let (_, behind) = run.err.split_once("`--yes=").unwrap_or_else(|| panic!("no digest: {run:?}"));
    let digest: String = behind.chars().take_while(|c| *c != '`').collect();
    assert_eq!(digest.len(), 64, "{digest}");
    digest
}

/// The files of the project here.
const FILES: [(&str, &[u8]); 3] = [("a.txt", b"one\n"), ("docs/b.md", b"write to ann@example.org\n"), ("logo.png", b"\x89PNG\0\0")];

/// `skep <verb> <args>` at a pseudo-terminal over `stand`, `keys` typed at it: the
/// exit, stdout, and what the terminal showed.
pub fn at_a_terminal(stand: &Stand, args: &[&str], keys: &str) -> (i32, String, String) {
    let (out, code) = (stand.dir.path().join("stdout"), stand.dir.path().join("code"));
    let _ = (fs::remove_file(&out), fs::remove_file(&code));
    let words = [args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat().into_iter().map(shell_word).collect::<Vec<String>>().join(" ");
    let settings = NO_GIT_SETTINGS.map(|(name, value)| format!("{name}={value}")).join(" ");
    let command = format!("{settings} {} {words} > {}; echo $? > {}", shell_word(env!("CARGO_BIN_EXE_skep")), shell_word(s(&out)), shell_word(s(&code)));
    let seen = on_a_terminal_typing(&command, keys, &code);
    let exit = fs::read_to_string(&code).unwrap_or_else(|e| panic!("the run's exit code: {e}: {seen}"));
    (exit.trim().parse().unwrap(), fs::read_to_string(&out).unwrap_or_default(), seen)
}

fn head(stand: &Stand) -> u64 {
    stand.asked(|board, _| board.health().unwrap().log_position())
}

/// `skep export` of a tree by somebody with no key and no account.
fn as_a_guest(stand: &Stand, tree: &str, into: &Path) -> Run {
    skep(&["export", tree, s(into), "--board", &stand.at, "--dir", s(&stand.dir.path().join("no-store"))], &[], None)
}

/// The project's address, off the answer of a landing.
pub fn project_of(run: &Run) -> String {
    let said = run.err.lines().find(|line| line.starts_with("The project ")).unwrap_or_else(|| panic!("{run:?}"));
    said.split(", ").nth(1).expect("its address").to_string()
}

/// OFF A TERMINAL the line with no yes prints the whole plan with its digest and ends
/// 3, nothing written; the same line with that digest publishes, prints one line, and
/// says on stderr what stands and how one goes on; the document gives a program the
/// same. Every line given to be typed does what is said of it: the export for anyone,
/// and the one that makes the project again on another board.
#[test]
fn a_program_publishes_by_the_digest_and_each_line_it_is_given_can_be_typed() {
    let stand = Stand::new();
    let folder = stand.folder("project", &FILES);
    let commit = committed(&folder);
    let line = [s(&folder), "--published", "--git", "main"];
    let before = head(&stand);
    let asked = stand.import(&line);
    let digest = digest_of(&asked);
    assert!(asked.err.contains("Whoever gives it has read the plan.") && !asked.err.contains("next: "), "{}", asked.err);
    for row in ["text      100644             4  a.txt", "docs/b.md  (1 e-mail address)", "This project will follow refs/heads/main.", "1 e-mail address stands in these files, and will be published as it stands. In: docs/b.md (1)."] {
        assert_eq!(asked.out.matches(row).count(), 1, "`{row}` once: {}", asked.out);
    }
    let document: Value = serde_json::from_str(&stand.import(&[&line[..], &["--json"]].concat()).out).unwrap();
    assert_eq!((&document["ending"], &document["digest"], &document["next"], &document["follows"]), (&json!("refused"), &json!(digest), &Value::Null, &json!("refs/heads/main")), "{document}");
    let planned = stand.import(&[&line[..], &["--dry-run"]].concat());
    assert!(planned.code == 0 && planned.out.starts_with("done\n") && [&planned.out[..], &planned.err].concat().contains(&digest), "{planned:?}");
    assert_eq!(head(&stand), before, "none of them wrote");

    let wrong = stand.import(&[&line[..], &[&format!("--yes={}", "ab".repeat(32))]].concat());
    assert_eq!((wrong.code, wrong.out.lines().next(), head(&stand)), (3, Some("restated"), before), "{wrong:?}");
    let landed = stand.import(&[&line[..], &[&format!("--yes={digest}")]].concat());
    assert!(landed.code == 0 && landed.out.starts_with("landed ") && landed.out.lines().count() == 1, "{landed:?}");
    let tree = project_of(&landed);
    assert_eq!(fs::read_dir(&folder).unwrap().filter(|entry| entry.as_ref().unwrap().file_name() == ".skep-folder").count(), 0);

    let out = stand.dir.path().join("exported");
    let exported = as_a_guest(&stand, &tree, &out);
    assert_eq!(exported.code, 0, "{exported:?}");
    assert!(exported.err.contains("The tree is published, and follows a branch of a git repository") && exported.err.contains("which this build does not have yet"), "{}", exported.err);
    for (path, bytes) in FILES {
        assert!(fs::read(out.join(path)).unwrap() == bytes, "{path}");
    }

    // The line that makes it again, once the branch has moved, on an empty board.
    let repeats = landed.err.lines().find_map(|line| line.strip_prefix("To make this import again: `")).and_then(|line| line.split_once('`')).expect("the line").0.to_string();
    assert!(repeats.contains(&format!("--git {commit} ")) && repeats.contains("--ref refs/heads/main") && !repeats.contains("--yes"), "{repeats}");
    fs::write(folder.join("a.txt"), b"later\n").unwrap();
    git(&folder, &["commit", "-q", "-am", "later"]);
    let same = typed(&repeats, stand.dir.path(), &[]);
    assert!(same.code == 0 && same.out.starts_with("unchanged "), "{same:?}");
    let another = stand.another();
    let there = repeats.replace(&stand.at, &another.at);
    let asked = typed(&there, stand.dir.path(), &[]);
    let made = typed(&format!("{there} --yes={}", digest_of(&asked)), stand.dir.path(), &[]);
    assert!(made.code == 0 && made.out.starts_with("landed "), "{made:?}");
    let again = another.dir.path().join("exported");
    assert_eq!(as_a_guest(&another, &project_of(&made), &again).code, 0);
    assert_eq!(fs::read(again.join("a.txt")).unwrap(), b"one\n", "by the commit, and not by the branch");
}

/// AT A TERMINAL the plan is shown and a word is typed: a `no` and an empty line end it
/// with nothing sent, and any other word is asked for again, a `y` and the word that
/// ends uploads among them.
#[test]
fn a_person_publishes_by_a_typed_word_and_by_no_other() {
    let stand = Stand::new();
    let folder = stand.folder("project", &FILES);
    committed(&folder);
    let line = ["import", s(&folder), "--published", "--git", "main"];
    let before = head(&stand);
    for keys in ["no\n", "\n", "y\nPublish it\nend\n"] {
        let (code, out, seen) = at_a_terminal(&stand, &line, keys);
        assert_eq!((code, out.as_str(), head(&stand)), (3, "refused\n", before), "{keys:?}: {seen}");
        assert!(seen.contains("Type `publish` to publish all of this, for good, or `no`") && seen.contains("Nothing was published."), "{keys:?}: {seen}");
    }
    let (code, out, seen) = at_a_terminal(&stand, &line, "publish\n");
    assert!(code == 0 && out.starts_with("landed ") && out.lines().count() == 1, "{out}: {seen}");
    // The plan ahead of the word, once.
    for part in ["This project will follow refs/heads/main.", "a.txt", "What can be done instead: `--private`"] {
        let at = seen.find(part).unwrap_or_else(|| panic!("{part}: {seen}"));
        assert!(at < seen.find("Type `publish`").expect("it is asked"), "{part} is read ahead of the yes: {seen}");
    }
    assert!(!seen.contains("--yes="), "a person is given no digest: {seen}");
    // From when on words are public, and how far, whatever was counted right before.
    let at = |part: &str| seen.find(part).unwrap_or_else(|| panic!("{part}: {seen}"));
    let (sent, goes, public) = (at("1 of 1 files sent by the upload"), at("From here on words go out, and each is public for good"), at(" positions are public, and 3 of 3 files' words are public whole"));
    assert!(sent < goes && goes < public && public < at(" files have their page"), "{seen}");
    assert_eq!(seen.matches("From here on words go out").count(), 1, "{seen}");
}

/// WHAT THE MACHINE KNOWS OF A PROJECT is kept beside the keys that the line names, as the
/// import made it, with nothing said; where it cannot be kept the project stands all the
/// same, and the answer says that it was not and names the file.
#[test]
fn what_the_machine_knows_of_a_project_stands_beside_the_keys() {
    let stand = Stand::new();
    let folder = stand.folder("project", &FILES);
    committed(&folder);
    let publishes = |more: &[&str]| {
        let line = [&[s(&folder), "--published", "--git", "main"], more].concat();
        let digest = digest_of(&stand.import(&line));
        stand.import(&[&line[..], &[&format!("--yes={digest}")]].concat())
    };
    let kept = |tree: &str| {
        let boards: Vec<_> = fs::read_dir(stand.store.join("states")).expect("it stands").map(|entry| entry.unwrap().path()).filter(|path| path.is_dir()).collect();
        assert_eq!(boards.len(), 1, "{boards:?}");
        boards[0].join(tree)
    };
    let landed = publishes(&[]);
    assert!(landed.code == 0 && !landed.err.contains("did not keep"), "{landed:?}");
    let state = landed.out.trim().strip_prefix("landed ").expect("a state").to_string();
    let first = kept(&project_of(&landed));
    let text = fs::read_to_string(&first).expect("it is kept");
    assert!(text.contains(&format!("\"state\":\"{state}\"")) && text.contains("\"docs/b.md\""), "{text}");

    let boards = first.parent().unwrap();
    fs::remove_dir_all(boards).unwrap();
    fs::write(boards, "in the way").unwrap();
    fs::write(folder.join("a.txt"), b"two\n").unwrap();
    git(&folder, &["commit", "-q", "-am", "two"]);
    let landed = publishes(&["--name", "second"]);
    assert!(landed.code == 0 && landed.out.starts_with("landed "), "{landed:?}");
    assert!(landed.err.contains("this machine did not keep which state") && landed.err.contains(s(boards)), "{}", landed.err);
    assert_eq!(fs::read(boards).unwrap(), b"in the way");
}

/// A LINE WITH A BAD YES is a wrong line, and nothing is asked of the board.
#[test]
fn a_bare_yes_and_one_that_is_no_digest_are_wrong_lines() {
    let stand = Stand::new();
    let folder = stand.folder("project", &FILES);
    committed(&folder);
    let before = head(&stand);
    for yes in ["--yes", "--yes=", "--yes=publish", "--yes=ABCD", &format!("--yes={}", "AB".repeat(32)), &format!("--yes={}", "ab".repeat(31))] {
        let run = stand.import(&[s(&folder), "--published", "--git", "main", yes]);
        assert_eq!((run.code, run.out.as_str(), head(&stand)), (2, "", before), "{yes}: {run:?}");
    }
}

/// A STOP IS LISTED WITH BOTH WAYS ON, and each line that is printed does what is said
/// of it, typed from any folder: the continue and the giving up under a yes of their
/// own.
#[test]
fn a_stopped_project_is_listed_with_both_ways_on_and_each_line_works() {
    for gives_up in [false, true] {
        let stand = Stand::new();
        let folder = stand.folder("project", &FILES);
        let commit = committed(&folder);
        let line = [s(&folder), "--published", "--git", "main"];
        let yes = format!("--yes={}", digest_of(&stand.import(&line)));
        let mut published = 0;
        stand.under(move |_, body| {
            published += usize::from(crate::import::op_of(body) == "publish");
            if published > 2 { crate::common::Passing::Lost } else { crate::common::Passing::On }
        });
        let stopped = stand.import(&[&line[..], &[&yes]].concat());
        stand.under(|_, _| crate::common::Passing::On);
        // The board took a request whose answer never came, for all that this run knows.
        assert_eq!((stopped.code, stopped.out.as_str()), (3, "unknown\n"), "{stopped:?}");
        assert!(next_of(&stopped).starts_with("skep trees "), "{stopped:?}");

        let listed = skep(&["trees", "--board", &stand.at, "--dir", s(&stand.store)], &NO_GIT_SETTINGS, None);
        let all = [&listed.out[..], &listed.err].concat();
        let printed = |holds: &str| {
            let at = all.find(holds).and_then(|at| all[..at].rfind("skep import")).unwrap_or_else(|| panic!("{holds}: {all}"));
            all[at..].split(['`', '\n']).next().unwrap().trim_end().to_string()
        };
        let next = printed(if gives_up { "--abandon" } else { "--continue" });
        assert!(gives_up || next.contains(&format!("--git {commit}")), "{next}");
        // The continue is typed in a clone that holds the commit.
        let asked = typed(&next, &folder, &[]);
        let done = typed(&format!("{next} --yes={}", digest_of(&asked)), &folder, &[]);
        assert!(done.code == 0 && done.out.starts_with(if gives_up { "done" } else { "landed " }), "{done:?}");
        if !gives_up {
            let out = stand.dir.path().join("exported");
            assert_eq!(as_a_guest(&stand, &project_of(&done), &out).code, 0);
            assert!(FILES.iter().all(|(path, bytes)| fs::read(out.join(path)).unwrap() == *bytes));
        }
    }
}

/// WHATEVER AN ACCOUNT HOLDS, a folder in no git repository goes out as from an
/// account that holds nothing, and so does a commit of another repository: after a
/// commit that was only looked at, one that was published, a clean checkout, and one
/// that was stopped and given up, each act answers with the plan it had at first and
/// a digest. A repository that git cannot read is refused each time, before any write
/// and in git's own words: it is taken neither for a plain folder nor for one that holds
/// none of the account's commits. The folder is published last, with no git to run.
#[test]
fn what_an_account_holds_stops_no_plain_folder_and_no_other_commit() {
    let stand = Stand::new();
    let plain = stand.folder("plain", &[("a.txt", b"one\n"), ("b/c.md", b"two\n")]);
    let other = stand.folder("other", &[("other.txt", b"three\n")]);
    committed(&other);
    let broken = stand.folder("broken", &[("a.txt", b"one\n"), (".gitignore", b"a.txt\n")]);
    fs::create_dir(broken.join(".git")).unwrap();
    let project = stand.folder("project", &FILES);
    committed(&project);
    let checkout = stand.folder("checkout", &[("d.txt", b"four\n")]);
    committed(&checkout);
    let stopped = stand.folder("stopped", &[("e.txt", b"five\n"), ("f.txt", b"six\n"), ("g.txt", b"seven\n")]);
    committed(&stopped);

    let publish = |line: &[&str]| {
        let done = stand.import(&[line, &[&format!("--yes={}", digest_of(&stand.import(line)))]].concat());
        assert!(done.code == 0 && done.out.starts_with("landed "), "{done:?}");
    };
    let (project_line, checkout_line, stopped_line) = ([s(&project), "--published", "--git", "main"], [s(&checkout), "--published"], [s(&stopped), "--published", "--git", "main"]);
    let begun: [(&str, &dyn Fn()); 5] = [
        ("nothing", &|| ()),
        ("a commit looked at", &|| assert_eq!(stand.import(&[s(&project), "--private", "--git", "main"]).code, 0)),
        ("a commit", &|| publish(&project_line)),
        ("a clean checkout", &|| publish(&checkout_line)),
        ("a commit that was stopped and given up", &|| {
            let yes = format!("--yes={}", digest_of(&stand.import(&stopped_line)));
            // Once it has a name: one that was left with none may be of anything, and
            // is named by every plan.
            let mut published = 0;
            stand.under(move |_, body| {
                published += usize::from(crate::import::op_of(body) == "publish");
                if published > 2 { crate::common::Passing::Lost } else { crate::common::Passing::On }
            });
            assert_ne!(stand.import(&[&stopped_line[..], &[&yes]].concat()).code, 0);
            stand.under(|_, _| crate::common::Passing::On);
            let gives_up = [s(&stopped), "--published", "--abandon"];
            let asked = stand.import(&gives_up);
            if asked.code == 3 && asked.err.contains("--yes=") {
                assert_eq!(stand.import(&[&gives_up[..], &[&format!("--yes={}", digest_of(&asked))]].concat()).code, 0);
            }
        }),
    ];
    let mut first: Option<Vec<String>> = None;
    for (what, begin) in begun {
        begin();
        let before = head(&stand);
        let plans: Vec<String> = [&[s(&plain), "--published"][..], &[s(&other), "--published", "--git", "main"]]
            .into_iter()
            .map(|line| {
                let asked = stand.import(line);
                assert!(!asked.err.contains("`--git` names no commit"), "{what}: nobody typed it: {asked:?}");
                digest_of(&asked);
                asked.out
            })
            .collect();
        assert_eq!(first.get_or_insert_with(|| plans.clone()), &plans, "{what}: the plans of an account that holds nothing");
        let refused = stand.import(&[s(&broken), "--published"]);
        assert!(refused.code == 3 && refused.err.contains("git would not read it") && !refused.err.contains("--yes="), "{what}: {refused:?}");
        assert_eq!(head(&stand), before, "{what}: nothing written");
    }
    let without_git = |args: &[&str]| skep(&[&["import", s(&plain), "--published"], args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[("PATH", s(&stand.dir.path().join("nothing")))], None);
    let done = without_git(&[&format!("--yes={}", digest_of(&without_git(&[])))]);
    assert!(done.code == 0 && done.out.starts_with("landed "), "{done:?}");
    let out = stand.dir.path().join("read-back");
    assert_eq!(as_a_guest(&stand, &project_of(&done), &out).code, 0);
    assert_eq!((fs::read(out.join("a.txt")).unwrap(), fs::read(out.join("b/c.md")).unwrap()), (b"one\n".to_vec(), b"two\n".to_vec()));
}
