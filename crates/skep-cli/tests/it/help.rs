//! THE HELP, TYPED: each line that a page of `skep help` opens with is typed in a shell,
//! as it is printed, against a board (CLIENT-2979). The one thing that is changed of it is
//! what stands between `<` and `>`, which a person fills in too. The key store is the one of
//! the home folder, so that a line has nothing that is not on the page.
//!
//! Every line of every page is typed: [`Openings`] reads them off the program, and is
//! content at its end only where none is left; and the pages of the three tests are held
//! to be all there are. A line that asks a person is typed at a terminal, and answered; or,
//! where another suite walks that ceremony whole, it is typed on pipes, and gets as far as
//! asking for the terminal, all that the line says having been read by then.

#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use skep_client::store::FileStore;
use skep_identity::Fingerprint;

use crate::common::{on_a_terminal_typing, origin, s, scrub, shell_word, skep, spawn, Passing, Run};
use crate::import::{a_token, committed, op_of, put, Stand, NO_GIT_SETTINGS};
use crate::merge::Rig;

/// The pages of each test.
const PROJECTS: &[&str] = &[
    "health", "import", "trees", "list-tree", "export", "to-git", "change", "change new", "change show", "change mend", "change update", "seal", "judge", "land", "read-lines", "search-text", "edit-text", "rm", "diff", "restore", "merge", "share", "allow",
];
const KEYS: &[&str] = &["keygen", "fingerprint", "claim", "verify", "session", "enroll", "bind", "rotate", "retire", "recover", "hire", "handoff", "accept"];
const REGISTRIES: &[&str] = &["hint", "resolve", "deposit", "register", "review", "approve", "deny", "set-policy"];

/// Returns the lines to type of the page `page`, as it prints them.
fn opening_of(page: &str) -> Vec<String> {
    let run = skep(&["help"].into_iter().chain(page.split(' ')).collect::<Vec<_>>(), &[], None);
    assert_eq!(run.code, 0, "{run:?}");
    let opening = run.out.split_once("\nOptions:\n").expect("its options").0;
    opening.lines().filter(|line| line.starts_with("      skep ")).map(|line| line.trim_start().to_string()).collect()
}

/// The lines that are still to be typed, and what stands for each `<name>` in them.
struct Openings {
    left: BTreeSet<String>,
    /// Of a name that a line has twice, a value for each place, in order.
    fills: BTreeMap<&'static str, Vec<String>>,
    /// A folder with `skep` in it, for the shell to find.
    bin: tempfile::TempDir,
}

impl Openings {
    fn of(pages: &[&str], fills: &[(&'static str, &str)]) -> Openings {
        let bin = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_skep"), bin.path().join("skep")).unwrap();
        Openings { left: pages.iter().flat_map(|page| opening_of(page)).collect(), fills: fills.iter().map(|(name, value)| (*name, vec![value.to_string()])).collect(), bin }
    }

    /// Has `value` stand for `<name>` from here on.
    fn fill(&mut self, name: &'static str, value: impl ToString) {
        self.fills.insert(name, vec![value.to_string()]);
    }

    /// Has the first of `values` stand for the first `<name>` of a line, and so on.
    fn fill_each(&mut self, name: &'static str, values: [&str; 2]) {
        self.fills.insert(name, values.map(str::to_string).to_vec());
    }

    /// Returns `line`, which is one that a page opens with, with everything filled in.
    #[track_caller]
    fn filled(&mut self, line: &str) -> String {
        assert!(self.left.remove(line), "no page opens with `{line}`, or it was typed: {:#?}", self.left);
        let mut filled = line.to_string();
        for (name, values) in &self.fills {
            for value in values {
                filled = if values.len() == 1 { filled.replace(&format!("<{name}>"), value) } else { filled.replacen(&format!("<{name}>"), value, 1) };
            }
        }
        assert!(!filled.contains('<'), "{filled}");
        filled
    }

    fn shell(&self, home: &Path, at: &Path) -> Command {
        let mut shell = Command::new("/bin/sh");
        scrub(&mut shell).current_dir(at).env("HOME", home).envs(NO_GIT_SETTINGS);
        shell.env("PATH", format!("{}:{}", s(self.bin.path()), std::env::var("PATH").unwrap()));
        shell
    }

    /// Types `line` in the folder `at` by the key store of `home`, on pipes.
    #[track_caller]
    fn typed(&mut self, line: &str, home: &Path, at: &Path) -> Run {
        let filled = self.filled(line);
        let out = self.shell(home, at).args(["-c", &filled]).stdin(Stdio::null()).output().unwrap();
        Run { code: out.status.code().unwrap_or(-1), out: String::from_utf8(out.stdout).unwrap(), err: String::from_utf8(out.stderr).unwrap() }
    }

    /// Types it so and holds it to its end.
    #[track_caller]
    fn ends(&mut self, code: i32, line: &str, home: &Path, at: &Path) -> Run {
        let run = self.typed(line, home, at);
        assert_eq!(run.code, code, "`{line}`: {run:?}");
        run
    }

    /// Types it on pipes, where it asks for a terminal.
    #[track_caller]
    fn asks(&mut self, line: &str, home: &Path, at: &Path) {
        let run = self.ends(3, line, home, at);
        assert!(run.out.is_empty() && run.err.contains("terminal"), "`{line}`: {run:?}");
    }

    /// Types it at a terminal, `answers` typed behind it: what it printed as data, and what
    /// the terminal showed.
    #[track_caller]
    fn answered(&mut self, line: &str, home: &Path, at: &Path, answers: &str) -> (String, String) {
        let filled = self.filled(line);
        let (out, code) = (self.bin.path().join("out"), self.bin.path().join("code"));
        let _ = (fs::remove_file(&out), fs::remove_file(&code));
        let git = NO_GIT_SETTINGS.map(|(name, value)| format!("{name}={value}")).join(" ");
        let settings = format!("cd {}; export HOME={} PATH={}:\"$PATH\" {git}", shell_word(s(at)), shell_word(s(home)), shell_word(s(self.bin.path())));
        let seen = on_a_terminal_typing(&format!("{settings}; {filled} > {}; echo $? > {}", shell_word(s(&out)), shell_word(s(&code))), answers, &code);
        assert_eq!(fs::read_to_string(&code).unwrap_or_default().trim(), "0", "`{line}`: {seen}");
        (fs::read_to_string(&out).unwrap(), seen)
    }

    #[track_caller]
    fn done(self) {
        assert!(self.left.is_empty(), "never typed: {:#?}", self.left);
    }
}

/// A home folder whose key store is `store`.
fn home_with(at: PathBuf, store: &Path) -> PathBuf {
    fs::create_dir_all(&at).unwrap();
    std::os::unix::fs::symlink(store, at.join(".skep")).unwrap();
    at
}

/// The last line of the data of a run, behind its first word where it has two.
fn address(out: &str) -> String {
    out.lines().last().and_then(|line| line.split_whitespace().last()).unwrap_or_else(|| panic!("no address: {out}")).to_string()
}

/// The digest that a statement was given with: on the line that says yes to it, or by
/// itself.
#[track_caller]
fn digest(said: &str) -> String {
    let behind = |words: &str| said.match_indices(words).map(|(at, _)| said[at + words.len()..].chars().take_while(char::is_ascii_hexdigit).collect::<String>()).find(|digest| digest.len() == 64);
    behind("--yes=").or_else(|| behind("The digest of this statement: ")).unwrap_or_else(|| panic!("no digest: {said}"))
}

/// The tests here type the pages of every command that the list names, and of each word
/// behind `change`.
#[test]
fn no_page_is_left_out() {
    let list = skep(&["help"], &[], None).out;
    let named: BTreeSet<&str> = list.lines().skip_while(|line| !line.starts_with("Projects")).filter(|line| line.get(1..2) == Some(" ")).map(|line| line[2..].split(' ').next().unwrap()).collect();
    let typed: BTreeSet<&str> = [PROJECTS, KEYS, REGISTRIES].concat().into_iter().filter(|page| !page.contains(' ')).collect();
    assert_eq!(named, typed);
}

/// The lines on a project, a change, a text and its history, in the order in which a person
/// comes to them.
#[test]
fn every_line_on_a_project_does_what_the_help_says() {
    let stand = Stand::new();
    let root = stand.dir.path().to_path_buf();
    let home = home_with(root.join("home"), &stand.store);
    let mut lines = Openings::of(PROJECTS, &[("origin", &stand.at), ("account", "1.0.1"), ("title", "Mend the door"), ("summary", "It stuck in winter."), ("path", "a.txt"), ("n", "1"), ("m", "2")]);
    lines.ends(0, "skep health --board <origin>", &home, &root);

    // A commit: looked at, stopped and given up, stopped and gone on with, and whole.
    let repository = stand.folder("harbour", &[("a.txt", b"one\n"), ("b.txt", b"two\n")]);
    committed(&repository);
    let plan = lines.ends(0, "skep import . --published --git HEAD --dry-run --board <origin>", &home, &repository);
    assert!(plan.out.contains("a.txt"), "{plan:?}");
    let asked = lines.ends(3, "skep import . --published --git HEAD --board <origin>", &home, &repository);
    let yes = format!("--yes={}", digest(&(asked.out + &asked.err)));
    let stops = |line: &[&str]| {
        let mut published = 0;
        stand.under(move |_, body| {
            published += usize::from(op_of(body) == "publish");
            if published > 2 { Passing::Lost } else { Passing::On }
        });
        let run = stand.import(line);
        stand.under(|_, _| Passing::On);
        assert_eq!(run.code, 3, "{run:?}");
    };
    stops(&[s(&repository), "--published", "--git", "HEAD", &yes]);
    let (_, seen) = lines.answered("skep import . --git HEAD --continue --board <origin>", &home, &repository, "publish\n");
    assert!(seen.contains("public"), "{seen}");
    put(&repository, "b.txt", b"three\n");
    crate::import::git(&repository, &["commit", "-q", "-am", "another"]);
    let asked = stand.import(&[s(&repository), "--published", "--git", "HEAD"]);
    stops(&[s(&repository), "--published", "--git", "HEAD", &format!("--yes={}", digest(&(asked.out + &asked.err)))]);
    lines.answered("skep import . --git HEAD --abandon --board <origin>", &home, &repository, "give up\n");

    // A look, and a project of a folder.
    let look = stand.folder("look", &[("a.txt", b"seen\n")]);
    lines.ends(0, "skep import . --private --board <origin>", &home, &look);
    let folder = stand.folder("berths", &[("a.txt", b"one red door\ntwo grey walls\n"), ("src/b.txt", b"alpha\n")]);
    lines.answered("skep import . --published --board <origin>", &home, &folder, "publish\n");
    let listed = lines.ends(0, "skep trees --board <origin>", &home, &root);
    let tree = listed.out.lines().find(|row| row.ends_with("berths")).and_then(|row| row.split_whitespace().next()).unwrap_or_else(|| panic!("{listed:?}")).to_string();
    lines.fill("tree", &tree);
    assert!(lines.ends(0, "skep trees <account> --board <origin>", &home, &root).out.contains(&tree));

    // Read, and written out: from anywhere, and in its folder.
    assert!(lines.ends(0, "skep list-tree <tree> --board <origin>", &home, &root).out.contains("src/b.txt"));
    let out = root.join("out");
    fs::create_dir(&out).unwrap();
    lines.ends(0, "skep export <tree> --board <origin>", &home, &out);
    let here = out.join("berths");
    fs::remove_file(here.join("a.txt")).unwrap();
    lines.ends(0, "skep export", &home, &here);
    assert!(here.join("a.txt").exists(), "a file that was deleted there is written again");
    assert!(lines.ends(0, "skep list-tree", &home, &here).out.contains("src/b.txt"));
    let head = |stand: &Stand| stand.asked(|board, _| board.health().unwrap().log_position());
    lines.fill("position", head(&stand));
    lines.ends(0, "skep list-tree <tree> --at <position> --board <origin>", &home, &root);
    assert!(lines.ends(0, "skep read-lines <path> --tree <tree> --board <origin>", &home, &root).out.contains("one red door"));
    assert!(lines.ends(0, "skep read-lines <path>", &home, &here).out.contains("one red door"));
    lines.fill("words", "red door");
    for (line, at) in [("skep search-text \"<words>\" --tree <tree> --board <origin>", &root), ("skep search-text \"<words>\"", &here), ("skep search-text \"<words>\" --at <position> --tree <tree> --board <origin>", &root)] {
        assert!(lines.ends(0, line, &home, at).out.ends_with("\na.txt:1\tone red door\n"), "{line}");
    }
    lines.fill("words", ">");
    assert!(lines.ends(0, "skep search-text --tree <tree> --board <origin> -- \"-<words>\"", &home, &root).out.contains("no line holds '->'"));

    // A change of it: begun, edited, built, shown, moved and handed in.
    let elsewhere = lines.ends(0, "skep change new --hidden -m \"<title>\" --tree <tree> --board <origin>", &home, &root);
    assert!(elsewhere.out.starts_with("begun "), "{elsewhere:?}");
    let begun = lines.ends(0, "skep change new --hidden -m \"<title>\"", &home, &here);
    // A new file comes into the other one.
    put(&here, "new.txt", b"a bell\n");
    lines.fill("change", address(&elsewhere.out));
    lines.fill("file", "new.txt");
    let came = lines.ends(0, "skep import <file> --change <change>", &home, &here);
    assert!(came.out.starts_with("done: 1 new file came into the change"), "{came:?}");
    // It is taken out again there, and so is a file of the project's.
    lines.fill("path", "new.txt");
    assert!(lines.ends(0, "skep rm <path> --change <change>", &home, &here).out.starts_with("done: 1 file taken out"));
    lines.fill("path", "src/b.txt");
    assert!(lines.ends(0, "skep rm <path> --change <change> --tree <tree> --board <origin>", &home, &root).out.contains("removed  src/b.txt"));
    lines.fill("path", "a.txt");
    lines.fill("change", address(&begun.out));
    lines.fill_each("words", ["red door", "green gate"]);
    let edits = root.join("edits.json");
    fs::write(&edits, "[{\"old\": \"grey\", \"new\": \"white\"}]").unwrap();
    lines.fill("file", s(&edits));
    lines.ends(0, "skep edit-text <path> --change <change> --old \"<words>\" --new \"<words>\"", &home, &here);
    lines.ends(0, "skep edit-text <path> --change <change> --edits <file>", &home, &here);
    lines.fill("words", "white");
    assert!(lines.ends(0, "skep search-text \"<words>\" --change <change>", &home, &here).out.ends_with("\na.txt:2\ttwo white walls\n"));
    lines.fill_each("words", ["red door", "green gate"]);
    assert!(lines.ends(0, "skep diff --change <change>", &home, &here).out.contains("one green gate"));
    assert!(lines.ends(0, "skep diff <path> --change <change>", &home, &here).out.contains("two white walls"));
    assert!(lines.ends(0, "skep read-lines <path> --lines <n>-<m> --change <change>", &home, &here).out.contains("two white walls"));
    lines.ends(0, "skep export --change <change>", &home, &here);
    assert_eq!(fs::read_to_string(here.join("a.txt")).unwrap(), "one green gate\ntwo white walls\n");
    lines.ends(0, "skep change mend", &home, &here);
    lines.ends(0, "skep change mend --change <change> --tree <tree> --board <origin>", &home, &root);
    // Nothing of it is in doubt, which is said.
    lines.fill("position", head(&stand));
    let kept = lines.typed("skep change mend --keep <path> --as-of <position>", &home, &here);
    assert!(kept.code == 0 && kept.out.contains("nothing to settle"), "{kept:?}");
    lines.ends(0, "skep change update", &home, &here);
    lines.ends(0, "skep change update --change <change> --tree <tree> --board <origin>", &home, &root);
    assert!(lines.ends(0, "skep change show", &home, &here).out.contains("Mend the door"));
    let shown = lines.ends(0, "skep seal --dry-run -m \"<summary>\"", &home, &here);
    lines.fill("digest", digest(&(shown.out + &shown.err)));
    let sealed = lines.ends(0, "skep seal -m \"<summary>\" --yes=<digest>", &home, &here);
    assert!(sealed.out.starts_with("sealed "), "{sealed:?}");
    lines.fill("older seal", address(&sealed.out));
    lines.fill("summary", "It stuck in winter, and in summer.");
    let (out, seen) = lines.answered("skep seal -m \"<summary>\"", &home, &here, "seal\n");
    assert!(out.starts_with("sealed "), "{out} {seen}");
    lines.fill("seal", address(&out));
    let looked = lines.ends(0, "skep change show <seal> --board <origin>", &home, &root).out;
    assert!(looked.contains("Mend the door"), "{looked}");
    // Nobody judges in that project, so it would not land, which is said.
    for line in ["skep land <seal> --dry-run --board <origin>", "skep land <seal> --board <origin>"] {
        let waits = lines.typed(line, &home, &root);
        assert!(waits.code == 3 && waits.err.contains("not yet: 'Mend the door', made by 1.0.1"), "{waits:?}");
    }
    let altered = lines.ends(0, "skep diff <seal> --since <older seal> --board <origin>", &home, &root).out;
    assert!(altered.contains("no file reads otherwise") && altered.contains("The summary is another one"), "{altered}");
    let judged = root.join("judged");
    lines.fill("folder", s(&judged));
    lines.ends(0, "skep export --seal <seal> <folder> --board <origin>", &home, &root);
    assert_eq!(fs::read_to_string(judged.join("a.txt")).unwrap(), "one green gate\ntwo white walls\n");
    // Each of the three words, by the person whose project it is, in the place of the one before.
    lines.fill("digest", looked.split_once("The digest of what was read here: ").unwrap_or_else(|| panic!("no digest: {looked}")).1.lines().next().unwrap());
    lines.fill("why", "I tried the door.");
    lines.fill("what to alter", "Name the door.");
    for (line, word) in [
        ("skep judge <seal> --accept -m \"<why>\" --read=<digest> --board <origin>", "accept\n"),
        ("skep judge <seal> --decline -m \"<why>\" --read=<digest> --board <origin>", "decline\n"),
        ("skep judge <seal> --ask -m \"<what to alter>\" --read=<digest> --board <origin>", "ask\n"),
    ] {
        let (out, seen) = lines.answered(line, &home, &root, word);
        assert!(out.starts_with("judged "), "{out} {seen}");
    }

    // A document outside of a project: a draft of it edited, put back, merged and shared.
    let rig = Rig::over(&stand);
    let (_, version) = crate::editing::published(&rig, "one red door\ntwo grey walls\n");
    let draft = rig.stage(&version);
    let document = version.to_string().rsplit_once('.').unwrap().0.to_string();
    let was = head(&stand);
    for (name, value) in [("address", version.to_string()), ("draft", draft.to_string()), ("document", document)] {
        lines.fill(name, value);
    }
    assert!(lines.ends(0, "skep read-lines <address> --board <origin>", &home, &root).out.contains("one red door"));
    lines.ends(0, "skep edit-text <draft> --old \"<words>\" --new \"<words>\" --board <origin>", &home, &root);
    assert!(lines.ends(0, "skep diff <draft> --board <origin>", &home, &root).out.contains("one green gate"));
    lines.fill("address", rig.draft_with("the type of a merge"));
    let composed: Value = serde_json::from_str(&lines.ends(0, "skep merge --doc <document> --draft <draft> --kind <address> --board <origin>", &home, &root).out).unwrap();
    assert!(composed.is_object());
    let landed: Value = serde_json::from_str(&lines.ends(0, "skep merge --doc <document> --draft <draft> --new --kind <address> --board <origin>", &home, &root).out).unwrap();
    lines.fill("draft", landed["landed"]["draft"].as_str().unwrap_or_else(|| panic!("{landed}")));
    lines.ends(0, "skep merge --undo <draft> --kind <address> --board <origin>", &home, &root);
    lines.fill("draft", &draft);
    lines.fill_each("position", [&was.to_string(), &head(&stand).to_string()]);
    lines.ends(0, "skep restore <draft> --at <position> --as-of <position> --board <origin>", &home, &root);
    lines.fill("position", was);
    let filled_in = lines.ends(3, "skep restore <draft> --at <position> --board <origin>", &home, &root);
    assert!(filled_in.err.contains(&format!("skep restore {draft} --at {was} --as-of {} ", head(&stand))), "{filled_in:?}");

    // The reader's account is set aside from a copy of the store, which knows two accounts
    // from then on, where a line has to say by which it goes.
    let copy = root.join("a copy");
    assert!(Command::new("cp").arg("-Rp").arg(&stand.store).arg(&copy).status().unwrap().success());
    let reader = skep(&["handoff", "--account", "1.0.1.2", "--board", &stand.at, "--dir", s(&copy)], &[], None);
    assert_eq!(reader.code, 0, "{reader:?}");
    lines.fill("account", "1.0.1.2");
    let (granted, seen) = lines.answered("skep share --doc <draft> --to <account> --board <origin>", &home, &root, "1.0.1.2\n");
    let granted: Value = serde_json::from_str(&granted).unwrap_or_else(|e| panic!("{e}: {granted} {seen}"));
    lines.ends(0, "skep share --list --board <origin>", &home, &root);
    lines.ends(0, "skep share --list <account> --board <origin>", &home, &root);
    let grant = granted["at"].as_str().unwrap_or_else(|| panic!("{granted}")).to_string();
    lines.fill("grant", &grant);
    lines.ends(0, "skep share --revoke <grant> --board <origin>", &home, &root);

    // A value let past the check: one in a file, one in a draft, and the first stopped again.
    let token = a_token();
    put(&root, "keys.txt", format!("key {token}\n").as_bytes());
    lines.fill("path", "keys.txt");
    let (let_past, seen) = lines.answered("skep allow <path> --board <origin>", &home, &root, "allow\n");
    let let_past: Value = serde_json::from_str(&let_past).unwrap_or_else(|e| panic!("{e}: {let_past} {seen}"));
    lines.fill("draft", rig.draft_with(&format!("key {}\n", token.replace("a1", "d4"))));
    lines.answered("skep allow <draft> --board <origin>", &home, &root, "allow\n");
    lines.fill("line", let_past["line"].as_str().unwrap_or_else(|| panic!("{let_past}")));
    lines.ends(0, "skep allow --undo <line> --board <origin>", &home, &root);

    // Landings put into the repository that a project came from, on a board of its own.
    let both = crate::to_git::Both::new();
    let landing = both.lands_one("Paint the door", "red", "blue");
    let home = home_with(both.stand.dir.path().join("home"), &both.stand.store);
    for (name, value) in [("origin", both.stand.at.as_str()), ("tree", &both.project), ("landing", &landing), ("name", "landings")] {
        lines.fill(name, value);
    }
    assert!(lines.ends(0, "skep to-git <tree> --branch <name> --dry-run --board <origin>", &home, &both.repo).out.starts_with("done: 1 commit would go"));
    assert!(lines.ends(0, "skep to-git <landing> --branch <name> --board <origin>", &home, &both.repo).out.starts_with("done: 1 commit went"));
    assert!(lines.ends(0, "skep to-git <tree> --branch <name> --board <origin>", &home, &both.repo).out.starts_with("unchanged: "));
    lines.done();
}

/// The lines on keys and accounts: a board claimed at a terminal, a second device let in,
/// and each other ceremony as far as it asks for its person.
#[test]
fn every_line_on_keys_does_what_the_help_says() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let board = spawn(&root.join("board"), false);
    let homes = ["first", "second", "third", "agent", "given", "customer"].map(|name| root.join(name));
    homes.iter().for_each(|home| fs::create_dir(home).unwrap());
    let [first, second, third, agent, given, customer] = &homes;
    let mut lines = Openings::of(KEYS, &[("origin", &origin(board.port())), ("name", "a laptop"), ("account", "1.0.1"), ("number", "1")]);

    lines.answered("skep keygen", first, &root, "harbour\n");
    let papers = ["a", "b"].map(|name| root.join("papers").join(name));
    papers.iter().for_each(|paper| fs::create_dir_all(paper).unwrap());
    let (claimed, _) = lines.answered("skep claim --board <origin>", first, &root, &format!("\n\n{}\n{}\nRobin\n", s(&papers[0]), s(&papers[1])));
    assert!(claimed.contains("account 1.0.1"), "{claimed}");
    lines.ends(0, "skep fingerprint", first, &root);
    let key_of = |home: &Path| FileStore::open(home.join(".skep")).device_keys().unwrap()[0].fingerprint.to_hex();
    lines.fill("key", &key_of(first)[..12]);
    lines.ends(0, "skep fingerprint --select <key> --payload", first, &root);
    lines.ends(0, "skep verify --board <origin>", first, &root);
    let token = lines.ends(0, "skep session --board <origin>", first, &root).out;
    let close = lines.filled("skep session --close - --board <origin>");
    let closed = lines.shell(first, &root).env("SKEP_SESSION", token.trim()).args(["-c", &close]).output().unwrap();
    assert!(closed.status.success(), "{closed:?}");

    // The second device: its record, the first one's yes, and what that printed.
    let record = lines.ends(0, "skep keygen --label \"<name>\" --payload", second, &root).out;
    let file = root.join("record");
    lines.fill("file", s(&file));
    fs::write(&file, record.lines().next().unwrap()).unwrap();
    let (let_in, _) = lines.answered("skep enroll --payload <file> --board <origin>", first, &root, &format!("{}\n", &key_of(second)[..8]));
    assert!(let_in.contains("account 1.0.1"), "{let_in}");
    lines.fill("key", &key_of(second)[..12]);
    let again = lines.ends(0, "skep enroll --reply <key> --board <origin>", first, &root).out;
    assert!(again.contains("account 1.0.1"), "{again}");
    fs::write(&file, &again).unwrap();
    lines.answered("skep bind --payload <file> --board <origin>", second, &root, "hop\n");
    lines.answered("skep bind --account <account> --principal <number> --board <origin>", second, &root, "hop\n");

    // Its key replaced there, and the new one ended from the first device.
    let (rotated, _) = lines.answered("skep rotate --board <origin>", second, &root, &format!("a newer one\n{}\n", &key_of(second)[..8]));
    let new = rotated.lines().find_map(|line| line.strip_prefix("new ")).unwrap_or_else(|| panic!("{rotated}"));
    lines.fill("key", &new[..12]);
    let (retired, _) = lines.answered("skep retire --fingerprint <key> --board <origin>", first, &root, &format!("{}\n", &new[..8]));
    assert!(retired.contains(new), "{retired}");

    // An agent hired, and a part of the space given away.
    let places = |of: &str| {
        let places = ["a", "b"].map(|name| root.join(of).join(name));
        places.iter().for_each(|place| fs::create_dir_all(place).unwrap());
        format!("\n\n{}\n{}\n", s(&places[0]), s(&places[1]))
    };
    let keyed = |home: &Path, label: &str| skep(&["keygen", "--label", label, "--payload", "--dir", s(&home.join(".skep"))], &[], None).out.lines().next().unwrap().to_string();
    fs::write(&file, keyed(agent, "an agent")).unwrap();
    let (hired, _) = lines.answered("skep hire --payload <file> --board <origin>", first, &root, &format!("{}{}\n", places("the agent's"), &key_of(agent)[..8]));
    assert!(hired.contains("account 1.0.1.1.1"), "{hired}");
    lines.fill("address", "1.0.1.2");
    lines.ends(0, "skep handoff --account <address> --board <origin>", first, &root);
    let (theirs, _) = lines.answered("skep accept --account <address> --board <origin>", given, &root, &format!("a phone\n{}", places("theirs")));
    let theirs = theirs.lines().next().unwrap();
    fs::write(&file, theirs).unwrap();
    // Each key of the record is asked for, in its order.
    let shown: String = skep_identity::parse_enroll(theirs.as_bytes()).unwrap().iter().map(|entry| format!("{}\n", &Fingerprint::of(&entry.key).to_hex()[..8])).collect();
    let sheets: Vec<PathBuf> = papers.iter().map(|paper| fs::read_dir(paper).unwrap().next().unwrap().unwrap().path()).collect();
    let answers = format!("{shown}1.0.1.2\nf\n{}\nk\ny\n", s(&sheets[0]));
    let (gave, _) = lines.answered("skep handoff --account <address> --payload <file> --principal <number> --board <origin>", first, &root, &answers);
    assert!(gave.contains("account 1.0.1.2"), "{gave}");

    // What another suite walks to its end asks for its person here.
    fs::write(&file, keyed(third, "a third one")).unwrap();
    for line in [
        "skep rotate --payload <file> --board <origin>",
        "skep recover --anchor-lost --board <origin>",
        "skep hire --payload <file> --replaces <account> --board <origin>",
    ] {
        lines.asks(line, first, &root);
    }
    for line in ["skep recover --principal <number> --board <origin>", "skep recover --stolen --principal <number> --board <origin>"] {
        lines.asks(line, third, &root);
    }
    let theirs = ["a", "b"].map(|name| fs::read_dir(root.join("theirs").join(name)).unwrap().next().unwrap().unwrap().path());
    lines.fill_each("file", [s(&theirs[0]), s(&theirs[1])]);
    lines.ends(0, "skep accept --account <address> --reprint --anchor <file> --anchor <file>", given, &root);

    // A customer's board, which whoever hosts it claims for them.
    let hosted = spawn(&root.join("hosted"), false);
    lines.fill("origin", origin(hosted.port()));
    fs::write(&file, keyed(customer, "a customer")).unwrap();
    lines.fill("file", s(&file));
    let reply = lines.ends(0, "skep claim --hosted <file> --board <origin>", first, &root).out;
    let facts = root.join("reply");
    fs::write(&facts, &reply).unwrap();
    let bound = skep(&["bind", "--payload", s(&facts), "--board", &origin(hosted.port()), "--dir", s(&customer.join(".skep"))], &[], Some(b"alone\n"));
    assert_eq!(bound.code, 0, "{bound:?}");
    lines.ends(0, "skep verify --payload <file> --board <origin>", customer, &root);
    lines.done();
}

/// The lines on a registry, at the board of one who has not said its rules yet.
#[test]
fn every_line_on_a_registry_does_what_the_help_says() {
    let stand = Stand::new();
    let root = stand.dir.path().to_path_buf();
    let home = home_with(root.join("home"), &stand.store);
    let rules = root.join("rules.json");
    fs::write(&rules, "{}").unwrap();
    let door = format!("realm:{} door:1.1.0.1", "9f".repeat(32));
    let mut lines = Openings::of(REGISTRIES, &[("account", "1.0.1"), ("request", "1.0.1.0.1.0.2.3"), ("number", "1"), ("door", &door), ("address", "1.0.1.0.1"), ("origin", &stand.at)]);
    let hint = lines.ends(0, "skep hint --board <origin>", &home, &root).out;
    lines.fill("line", hint.trim());
    let resolved = lines.typed("skep resolve --address <address> --root-hint \"<line>\"", &home, &root);
    assert!([0, 3].contains(&resolved.code), "{resolved:?}");
    let deposited = lines.ends(0, "skep deposit --account <account> --origin <origin> --board <origin>", &home, &root);
    assert!(deposited.out.starts_with("endpoint "), "{deposited:?}");
    lines.ends(0, "skep review --board <origin>", &home, &root);
    lines.asks("skep register --door \"<door>\"", &home, &root);
    lines.asks("skep register --door \"<door>\" --existing-board", &home, &root);
    lines.asks("skep approve <request> --board <origin>", &home, &root);
    lines.asks("skep deny <request> --clause <number> --board <origin>", &home, &root);
    let key = FileStore::open(&stand.store).device_keys().unwrap()[0].path.clone();
    lines.fill("file", s(&key));
    let by_itself = lines.ends(3, "skep approve --auto --key <file> --board <origin>", &home, &root);
    assert!(by_itself.err.contains("policy"), "a door with no rules is not answered: {by_itself:?}");
    lines.fill("file", s(&rules));
    let refused = lines.ends(3, "skep set-policy <file> --board <origin>", &home, &root);
    assert!(refused.out.is_empty(), "{refused:?}");
    lines.done();
}
