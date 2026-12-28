//! The claims of the source, over folders and repositories each test makes
//! under the system temp dir.

use std::cell::{Cell as Counter, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use tempfile::TempDir;

use skep_cell::Cell;

use super::class::{Arm, Arms, BUFFER, Form, Format, IgnoredBy, LeftOut, Reading, Rule, TargetFault, Why, blob_id};
use super::folder::{By, Disk, Folder, Head, Listing, Recorded, Within, WorkTree};
use super::ignore::{Ignores, Name, PatternFault, Patterns, Rules};
use super::{Content, Entry, Origin, Refused, Source, commit, folder, may_fetch, version_in};
use crate::leak_gate::NO_SECRETS;

// ── THE SUITE'S OWN GIT ───────────────────────────────────────────────────

/// The settings of the suite's own git, each stated, so that no machine's own
/// changes an answer.
const SETTINGS: [(&str, &str); 8] = [
    ("core.ignorecase", "false"),
    ("core.precomposeunicode", "false"),
    ("core.fileMode", "true"),
    ("core.symlinks", "true"),
    ("core.excludesFile", "/dev/null"),
    // Else a commit leaves a process behind it, at work on the repository.
    ("maintenance.auto", "false"),
    ("user.name", "skep"),
    ("user.email", "skep@example.invalid"),
];

/// Runs the suite's own `git -C <at>`, fed `input`; returns its stdout whole.
///
/// # Panics
///
/// Where git cannot be run, or fails.
fn fed(at: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut git = Command::new("git");
    git.arg("-C").arg(at).args(args).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
    for name in skep_git::CLEARED_VARIABLES {
        git.env_remove(name);
    }
    let mut child = git.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("git runs");
    let mut stdin = child.stdin.take().expect("its stdin");
    let input = input.to_vec();
    // Written beside the read of its answer, so neither waits on the other.
    let writer = std::thread::spawn(move || stdin.write_all(&input).expect("its input is written"));
    let out = child.wait_with_output().expect("git ends");
    writer.join().expect("the writer");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

/// Runs the suite's own git with no input; returns its stdout trimmed.
pub(in crate::tree) fn git(at: &Path, args: &[&str]) -> String {
    String::from_utf8(fed(at, args, b"")).expect("git answers text").trim().to_string()
}

/// A repository of no commit, of the object format `format`.
fn repository_of(format: &str) -> TempDir {
    let tmp = tempfile::tempdir().expect("a temp dir");
    git(tmp.path(), &["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    for (name, value) in SETTINGS {
        git(tmp.path(), &["config", name, value]);
    }
    tmp
}

/// A repository of no commit, of SHA-1 ids.
pub(in crate::tree) fn repository() -> TempDir {
    repository_of("sha1")
}

// ── A CHILD OF THIS BINARY ────────────────────────────────────────────────

/// The variable a child reads what its parent handed it from.
const CHILD: &str = "SKEP_SOURCE_TEST_CHILD";

/// The line a child prints once its claims have run and held.
const HELD: &str = "the child's claims held";

/// Runs the test `name` alone in a child of this binary, handed `given`, under
/// `exports` and with no settings of git's but a repository's own.
///
/// The git the library starts goes by the variables of its process, which the
/// suite's other claims share. The child prints a line this reads: one that
/// ran no test is no pass.
///
/// # Panics
///
/// Where the child's claims did not all run and hold.
fn in_a_child(name: &str, given: &str, exports: &[(&str, &str)]) {
    in_a_child_of(module_path!(), name, given, exports);
}

/// Does the same for a test of the module `module`, as `module_path!` gives
/// it.
fn in_a_child_of(module: &str, name: &str, given: &str, exports: &[(&str, &str)]) {
    let module = module.split_once("::").expect("a module of the crate").1;
    let out = Command::new(std::env::current_exe().expect("the test binary"))
        .args([&format!("{module}::{name}"), "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, given)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .envs(exports.iter().copied())
        .output()
        .expect("run the child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && stdout.contains(HELD), "the child's claims did not all run and hold:\n{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
}

/// Makes the claims of the test `name` in a child, away from the machine's own
/// settings of git.
fn away_from_the_machine(name: &str, claims: impl FnOnce()) {
    away_from_the_machine_in(module_path!(), name, claims);
}

/// Does the same for a test of the module `module`, as `module_path!` gives
/// it.
pub(in crate::tree) fn away_from_the_machine_in(module: &str, name: &str, claims: impl FnOnce()) {
    if std::env::var_os(CHILD).is_none() {
        return in_a_child_of(module, name, "", &[]);
    }
    claims();
    println!("{HELD}");
}

// ── FOLDERS, AND WHAT IS READ OF THEM ─────────────────────────────────────

/// Writes `bytes` at `path` in `folder`, the folders above it made.
pub(in crate::tree) fn put(folder: &Path, path: &str, bytes: impl AsRef<[u8]>) {
    let at = folder.join(path);
    fs::create_dir_all(at.parent().expect("a folder above")).expect("the folders above");
    fs::write(at, bytes).expect("a file is written");
}

/// Writes each of `files`, its path and its text.
pub(in crate::tree) fn put_all(folder: &Path, files: &[(&str, &str)]) {
    files.iter().for_each(|(path, text)| put(folder, path, text));
}

/// Commits all that git takes of `folder`.
pub(in crate::tree) fn commit_all(folder: &Path) -> String {
    git(folder, &["add", "-A"]);
    git(folder, &["commit", "-q", "--allow-empty", "-m", "a commit"]);
    git(folder, &["rev-parse", "HEAD"])
}

/// The rule of an act that names no pattern and no path, at a wide cap.
pub(in crate::tree) fn no_rule() -> Rule {
    rule_of(64 << 20)
}

/// The rule of an act that leaves out by `patterns`.
pub(in crate::tree) fn excluding(patterns: &[&str]) -> Rule {
    Rule::new(patterns.iter().map(|pattern| pattern.as_bytes().to_vec()).collect(), Vec::new(), 64 << 20).expect("each is a pattern")
}

/// The paths that come in.
pub(in crate::tree) fn paths(source: &Source) -> Vec<&str> {
    source.entries.iter().map(|entry| entry.path.as_str()).collect()
}

/// How many rows of what a source leaves out stand under each arm, in the order
/// the arms are asked.
fn counted(source: &Source) -> [usize; 5] {
    [Arm::Path, Arm::Kind, Arm::Exclude, Arm::Ignore, Arm::Binary].map(|arm| source.left_out.iter().filter(|left| left.why.arm() == Some(arm)).count())
}

/// The paths left out, each with the arm it counts under.
fn arms(source: &Source) -> Vec<(String, Option<Arm>)> {
    source.left_out.iter().map(|left| (super::shown(&left.path), left.why.arm())).collect()
}

/// Why `path` is left out.
pub(in crate::tree) fn why<'s>(source: &'s Source, path: &str) -> &'s Why {
    &source.left_out.iter().find(|left| left.path == path.as_bytes()).unwrap_or_else(|| panic!("{path} is left out of {source:?}")).why
}

/// The folder a source was read from.
pub(in crate::tree) fn folder_of(source: &Source) -> &Folder {
    match &source.origin {
        Origin::Folder(folder) => folder,
        Origin::Commit(_) => panic!("a folder was read"),
    }
}

/// The working tree a source was read from.
fn tree_of(source: &Source) -> &WorkTree {
    match &folder_of(source).by {
        By::Git(tree) => tree,
        by => panic!("git's own set was read, and not {by:?}"),
    }
}

/// How the working tree a source was read from stands to HEAD.
fn head_of(source: &Source) -> &Head {
    tree_of(source).head.as_ref().expect("HEAD names a commit")
}

/// Paths as their bytes.
pub(in crate::tree) fn bytes(paths: &[&str]) -> Vec<Vec<u8>> {
    paths.iter().map(|path| path.as_bytes().to_vec()).collect()
}

/// A path whose rights are taken away for as long as this stands.
struct Barred(PathBuf);

impl Barred {
    fn at(path: PathBuf) -> Barred {
        fs::set_permissions(&path, Permissions::from_mode(0o000)).expect("the rights are taken away");
        Barred(path)
    }
}

impl Drop for Barred {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, Permissions::from_mode(0o755));
    }
}

// ── the matcher of ignore patterns ────────────────────────────────────────

/// Returns whether `path` is left out by `ignores`, a folder above it first.
fn left_out(ignores: &Ignores, path: &[u8]) -> bool {
    let slashes: Vec<usize> = path.iter().enumerate().filter(|(_, b)| **b == b'/').map(|(at, _)| at).collect();
    let judged = |path: &[u8], folder| ignores.deciding(path, folder).is_some_and(|decision| !decision.pattern.takes_back);
    slashes.iter().any(|at| judged(&path[..*at], true)) || judged(path, false)
}

/// Returns whether `path` is left out by `rules`, a folder above it first.
fn ruled_out(rules: &Rules, path: &[u8]) -> bool {
    let judged = |path: &[u8], folder| rules.deciding(path, folder).is_some_and(|(_, decision)| !decision.pattern.takes_back);
    let above: Vec<&[u8]> = super::ignore::folders_above(path).filter(|above| !above.is_empty()).collect();
    above.into_iter().rev().any(|above| judged(above, true)) || judged(path, false)
}

/// Returns what git answers for `cases`, each an ignore file and the names
/// asked of it: the names it leaves out.
///
/// A case is a folder of one repository, its ignore file the one file on the
/// disk: the names stand in the index alone, since a disk may hold no `A`
/// beside `a`, and no name that is not UTF-8.
fn gits_answers(cases: &[(Vec<u8>, Vec<Vec<u8>>)]) -> Vec<BTreeSet<Vec<u8>>> {
    let tmp = repository();
    let blob = String::from_utf8(fed(tmp.path(), &["hash-object", "-w", "--stdin"], b"")).expect("an id");
    let mut index = Vec::new();
    for (n, (file, names)) in cases.iter().enumerate() {
        let folder = tmp.path().join(format!("c{n}"));
        std::fs::create_dir(&folder).expect("a case's folder");
        std::fs::write(folder.join(".gitignore"), file).expect("its ignore file");
        for name in names {
            index.extend([format!("100644 {}\tc{n}/", blob.trim()).as_bytes(), name, b"\0"].concat());
        }
    }
    fed(tmp.path(), &["update-index", "-z", "--index-info"], &index);
    let listed = fed(tmp.path(), &["ls-files", "-c", "-i", "-z", "--exclude-per-directory=.gitignore"], b"");
    let mut answers = vec![BTreeSet::new(); cases.len()];
    for path in listed.split(|b| *b == 0).filter(|path| !path.is_empty()) {
        let slash = path.iter().position(|b| *b == b'/').expect("a case's folder");
        let case: usize = std::str::from_utf8(&path[1..slash]).expect("digits").parse().expect("a case");
        answers[case].insert(path[slash + 1..].to_vec());
    }
    answers
}

/// A stream of numbers from a seed, the same on every machine.
struct Made(u64);

impl Made {
    /// The next number below `most`.
    fn below(&mut self, most: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % most as u64) as usize
    }

    /// One of `these`.
    fn of<'t, T: ?Sized>(&mut self, these: &[&'t T]) -> &'t T {
        these[self.below(these.len())]
    }
}

/// The pieces a made pattern is put together from: every form of the language,
/// over few letters, so that a made name often matches.
const FORMS: [&[u8]; 46] = [
    b"a", b"a", b"b", b"b", b"c", b"A", b".", b"-", b"#", b"!", b" ", b"\t", b"/", b"/", b"/", b"*", b"*", b"**", b"**/", b"/**", b"/**/", b"***", b"?", b"?", b"[ab]", b"[!a]", b"[^b]", b"[a-c]", b"[c-a]", b"[]a]", b"[a-]", b"[a\\]]", b"[a\\-c]", b"[[:alpha:]]", b"[[:space:]]", b"[[:foo:]]", b"[[:a]", b"[a", b"[", b"]", b"\\", b"\\a", b"\\*", b"{a,b}", "é".as_bytes(), b"\xff",
];

/// The pieces a made name is put together from.
const LETTERS: [&[u8]; 16] = [b"a", b"a", b"a", b"b", b"b", b"c", b"A", b".", b"-", b" ", b"]", b"[", b"\\", b"*", "é".as_bytes(), b"\xff"];

/// Makes an ignore file of one to four lines.
fn made_file(made: &mut Made) -> Vec<u8> {
    let mut file = Vec::new();
    for _ in 0..=made.below(3) {
        if made.below(4) == 0 {
            file.push(b'!');
        }
        for _ in 0..=made.below(4) {
            file.extend_from_slice(made.of(&FORMS));
        }
        file.extend_from_slice(made.of(&[&b"\n"[..], b"\n", b"\n", b"/\n", b" \n", b"\t\n", b"\r\n", b"\\ \n"]));
    }
    file
}

/// Makes `count` names, none standing inside another.
fn made_names(made: &mut Made, count: usize) -> Vec<Vec<u8>> {
    let mut names: BTreeSet<Vec<u8>> = BTreeSet::new();
    while names.len() < count {
        let parts: Vec<Vec<u8>> = (0..=made.below(3)).map(|_| (0..=made.below(3)).flat_map(|_| made.of(&LETTERS).to_vec()).collect()).collect();
        if parts.iter().any(|part| matches!(&part[..], b"." | b"..")) {
            continue;
        }
        let name = parts.join(&b'/');
        let inside = |name: &[u8], of: &[u8]| name.strip_prefix(of).is_some_and(|rest| rest.starts_with(b"/"));
        if !names.iter().any(|other| inside(other, &name) || inside(&name, other)) {
            names.insert(name);
        }
    }
    names.into_iter().collect()
}

/// Returns every case whose names the matcher and git judge apart, and how
/// many names the matcher leaves out.
fn apart(cases: &[(Vec<u8>, Vec<Vec<u8>>)], ours: impl Fn(usize, &[u8]) -> bool) -> (Vec<String>, usize) {
    let (mut faults, mut taken) = (Vec::new(), 0);
    for (n, ((file, names), gits)) in cases.iter().zip(gits_answers(cases)).enumerate() {
        let ours: BTreeSet<Vec<u8>> = names.iter().filter(|name| ours(n, name)).cloned().collect();
        taken += ours.len();
        for name in ours.symmetric_difference(&gits) {
            faults.push(format!("{} over {}: git leaves it out: {}", file.escape_ascii(), name.escape_ascii(), gits.contains(name)));
        }
    }
    (faults, taken)
}

/// Returns the ignore files of a folder whose one is `file`.
fn one_file(file: &[u8]) -> Ignores {
    let mut ignores = Ignores::default();
    ignores.add(b"", file);
    ignores
}

/// Every form of git's pattern language, with git's own answer: the ignore
/// file, the names it leaves out, and names it does not.
#[rustfmt::skip]
#[allow(clippy::type_complexity)]
const PINNED: &[(&str, &[u8], &[&[u8]], &[&[u8]])] = &[
    ("an empty line, and a comment", b"\n#a\na\n", &[b"a"], &[b"#a", b"b"]),
    ("a letter escaped at the start", b"\\#a\n\\!b\n", &[b"#a", b"!b"], &[b"a", b"b", b"\\#a"]),
    ("a `#` further on", b"a#b\n", &[b"a#b"], &[b"a"]),
    ("a space at the end", b"a  \n", &[b"a"], &[b"a ", b"a  "]),
    ("a space at the end, escaped", b"a\\ \n", &[b"a "], &[b"a", b"a\\"]),
    ("a tab at the end", b"a\t\n", &[b"a\t"], &[b"a"]),
    ("a space at the start", b" a\n", &[b" a"], &[b"a"]),
    ("a line of spaces", b"   \n", &[], &[b" ", b"   ", b"a"]),
    ("what a later line takes back", b"*\n!a\n", &[b"b", b"c/b"], &[b"a"]),
    ("what a later line leaves out again", b"a\n!a\na\n", &[b"a", b"b/a"], &[b"b/c"]),
    ("a line that takes back and stands first", b"!a\na\n", &[b"a"], &[b"b"]),
    ("`!` alone", b"!\n", &[], &[b"!", b"a"]),
    ("`/` alone", b"/\n", &[], &[b"a", b"b/c"]),
    ("a name", b"a\n", &[b"a", b"b/a", b"b/c/a", b"d/a/e"], &[b"ab", b"b/ab"]),
    ("a slash at the start", b"/a\n", &[b"a"], &[b"b/a"]),
    ("a slash inside", b"b/a\n", &[b"b/a"], &[b"a", b"c/b/a"]),
    ("a slash at the end", b"a/\n", &[b"a/b", b"c/a/b"], &[b"d/a"]),
    ("two slashes at the start", b"//a\n", &[], &[b"a", b"b/a"]),
    ("two slashes inside", b"d//a\n", &[], &[b"d/a"]),
    ("two slashes at the end", b"a//\n", &[], &[b"a/b"]),
    ("a path by `.`", b"./a\nb/.\n../c\n", &[], &[b"a", b"b/a", b"c"]),
    ("a star", b"*.o\n", &[b"a.o", b".o", b"b/a.o"], &[b"a.oo", b"o"]),
    ("a star and a slash", b"b/*\n", &[b"b/a", b"b/.a", b"b/c/d"], &[b"a", b"c/b/a"]),
    ("a star takes no slash", b"/a*c\n", &[b"ac", b"abc"], &[b"a/c"]),
    ("a question mark", b"?\n", &[b"a", b"b/a"], &[b"ab", "é".as_bytes()]),
    ("two for a letter of two bytes", b"??\n", &[b"ab", "é".as_bytes()], &[b"a"]),
    ("a question mark takes no slash", b"/a?c\n", &[b"abc"], &[b"a/c"]),
    ("a set", b"[ab]\n", &[b"a", b"b"], &[b"c", b"ab"]),
    ("a set of what is not", b"/x[!a]\n/y[^a]\n", &[b"xb", b"yb"], &[b"xa", b"ya", b"x/a"]),
    ("a range", b"[a-c]x\n", &[b"ax", b"cx"], &[b"dx", b"-x"]),
    ("a `]` first in a set", b"[]a]\n", &[b"]", b"a"], &[b"[", b"b"]),
    ("a `-` last in a set", b"[a-]\n", &[b"-", b"a"], &[b"b"]),
    ("a set takes no slash", b"/a[!b]c\n/a[.-0]d\n", &[b"axc", b"a.d"], &[b"a/c", b"a/d"]),
    ("a range the wrong way round", b"[c-ax]\n", &[b"x", b"c"], &[b"a", b"b", b"-"]),
    ("a class", b"a[[:digit:]]\nb[[:upper:]x]\n", &[b"a1", b"bA", b"bx"], &[b"aa", b"ba"]),
    ("a class there is none of", b"a[[:foo:]]\n", &[], &[b"af", b"a:", b"a["]),
    ("a set never closed", b"[a.c\n", &[], &[b"[a.c", b"a.c", b"a"]),
    ("a letter escaped in a set", b"[a\\]]\nx[a\\-c]\n", &[b"]", b"a", b"x-", b"xc"], &[b"\\", b"xb"]),
    ("a letter of two bytes in a set", "[é]\n".as_bytes(), &[b"\xc3"], &["é".as_bytes()]),
    ("a letter escaped", b"\\*\n\\a\n", &[b"*", b"a"], &[b"b", b"\\a"]),
    ("a backslash at the end", b"a\\\n", &[], &[b"a", b"a\\"]),
    ("two stars at the start", b"**/a\n", &[b"a", b"b/a", b"b/c/a"], &[b"b/ab"]),
    ("two stars at the end", b"b/**\n", &[b"b/a", b"b/c/d"], &[b"a", b"c/b/a"]),
    ("two stars between", b"a/**/b\n", &[b"a/b", b"a/x/b", b"a/x/y/b"], &[b"b", b"c/a/b"]),
    ("two stars and a slash alone", b"**/\n", &[b"b/a"], &[b"a"]),
    ("a slash and two stars alone", b"/**\n", &[b"a", b"b/a"], &[]),
    ("two stars inside a name", b"/a**c\n/x/**y\n", &[b"abc", b"x/zy"], &[b"a/c", b"x/z/y"]),
    ("three stars between", b"a/***/b\n", &[b"a/b", b"a/x/b", b"a/x/y/b"], &[b"b"]),
    ("braces", b"{a,b}\n", &[b"{a,b}"], &[b"a", b"b"]),
    ("a carriage return before the break", b"a\r\nb\r\r\n", &[b"a", b"b\r"], &[b"a\r", b"b"]),
    ("no break at the end", b"a", &[b"a"], &[b"b"]),
    ("a carriage return as the last byte", b"a\r", &[b"a"], &[b"a\r"]),
    ("a carriage return inside a line", b"a\rb\n", &[b"a\rb"], &[b"a", b"b"]),
    ("a byte-order mark", b"\xef\xbb\xbfa\n\xef\xbb\xbfb\n", &[b"a", b"\xef\xbb\xbfb"], &[b"b"]),
    ("a NUL in a line", b"a\0b\nc\n", &[b"a", b"c"], &[b"ab", b"b"]),
    ("a line that is not UTF-8", b"\xff*\n", &[b"\xff", b"\xffa"], &[b"a"]),
    ("the case of a letter", b"a\nB\n", &[b"a", b"B"], &[b"A", b"b"]),
    ("an accent, by its bytes", "\u{e9}\n".as_bytes(), &["\u{e9}".as_bytes()], &["e\u{301}".as_bytes()]),
    ("a folder left out is not entered", b"a\n!a/b\n!b\n", &[b"a/b", b"a/c/b"], &[b"b"]),
    ("what stands in a folder, taken back", b"/a/*\n!/a/b\n", &[b"a/c"], &[b"a/b"]),
];

#[test]
fn each_form_of_an_ignore_file_is_read_as_git_reads_it() {
    for (form, file, out, kept) in PINNED {
        let ignores = one_file(file);
        for (names, leaves_out) in [(out, true), (kept, false)] {
            for name in *names {
                assert_eq!(left_out(&ignores, name), leaves_out, "{form}: {} over {}", file.escape_ascii(), name.escape_ascii());
            }
        }
    }
}

/// The table's answers are git's own. Names that stand inside one another go
/// to a case each, since one index holds no file and folder of one name.
#[test]
fn the_pinned_forms_are_what_this_machines_git_answers() {
    #[allow(clippy::type_complexity)]
    let asked: Vec<(&str, bool, (Vec<u8>, Vec<Vec<u8>>))> = PINNED
        .iter()
        .flat_map(|(form, file, out, kept)| {
            let names = out.iter().map(|name| (*name, true)).chain(kept.iter().map(|name| (*name, false)));
            names.map(move |(name, leaves_out)| (*form, leaves_out, (file.to_vec(), vec![name.to_vec()])))
        })
        .collect();
    let cases: Vec<_> = asked.iter().map(|(_, _, case)| case.clone()).collect();
    for ((form, leaves_out, (_, names)), gits) in asked.iter().zip(gits_answers(&cases)) {
        assert_eq!(gits.contains(&names[0]), *leaves_out, "{form}: {}", names[0].escape_ascii());
    }
}

/// Every class git knows, over every byte a name may hold.
#[test]
fn each_class_of_a_set_holds_the_bytes_git_says() {
    let classes = ["alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "xdigit"];
    let names: Vec<Vec<u8>> = (1..=u8::MAX).filter(|b| *b != b'/').map(|b| vec![b'x', b]).collect();
    let cases: Vec<_> = classes.iter().map(|class| (format!("x[[:{class}:]]\n").into_bytes(), names.clone())).collect();
    let read: Vec<Ignores> = cases.iter().map(|(file, _)| one_file(file)).collect();
    let (faults, taken) = apart(&cases, |n, name| left_out(&read[n], name));
    assert!(faults.is_empty(), "{}", faults.join("\n"));
    assert!(taken > 300, "the classes take something: {taken}");
}

#[test]
fn a_pattern_of_many_stars_answers_at_once() {
    let file = [b"*a".repeat(200), b"b\n".to_vec()].concat();
    let began = Instant::now();
    assert!(!left_out(&one_file(&file), &b"a".repeat(4000)));
    assert!(began.elapsed().as_secs() < 10, "it took {:?}", began.elapsed());
}

/// How many names a made case asks about, and how many cases there are.
const MADE: (usize, usize) = (300, 100);

#[test]
fn the_matcher_answers_as_git_does_over_made_ignore_files() {
    let mut made = Made(1);
    let cases: Vec<(Vec<u8>, Vec<Vec<u8>>)> = (0..MADE.0).map(|_| (made_file(&mut made), made_names(&mut made, MADE.1))).collect();
    let read: Vec<Ignores> = cases.iter().map(|(file, _)| one_file(file)).collect();
    let (faults, taken) = apart(&cases, |n, name| left_out(&read[n], name));
    assert!(faults.is_empty(), "{} differ:\n{}", faults.len(), faults[..faults.len().min(20)].join("\n"));
    assert!(taken > 1_000, "the made files leave something out: {taken}");
    // Few made files tell a set that is never closed from the same letters, so
    // the seed is held to one that does.
    let told = cases.iter().zip(&read).filter(|((file, names), read)| {
        let letters = one_file(&open_sets_as_letters(file));
        names.iter().any(|name| left_out(read, name) != left_out(&letters, name))
    });
    assert!(told.count() > 0, "the seed makes no file whose open set matters");
}

/// Returns `file` with every `[` that no `]` follows on its line taken as a
/// letter.
fn open_sets_as_letters(file: &[u8]) -> Vec<u8> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    for line in file.split(|b| *b == b'\n') {
        let open = line.iter().rposition(|b| *b == b']').map_or(0, |at| at + 1);
        let mut escaped = false;
        let mut said = Vec::new();
        for (at, byte) in line.iter().enumerate() {
            if *byte == b'[' && at >= open && !escaped {
                said.push(b'\\');
            }
            escaped = *byte == b'\\' && !escaped;
            said.push(*byte);
        }
        lines.push(said);
    }
    lines.join(&b'\n')
}

/// Of two files in one folder, the pair answers as git does for one that holds
/// `.gitignore`'s lines and then `.skepignore`'s.
#[test]
fn a_skepignore_stands_over_the_gitignore_beside_it() {
    let mut made = Made(2);
    let pairs: Vec<[Vec<u8>; 2]> = (0..MADE.0).map(|_| [made_file(&mut made), made_file(&mut made)]).collect();
    let cases: Vec<_> = pairs.iter().map(|pair| (pair.concat(), made_names(&mut made, MADE.1))).collect();
    let read: Vec<Rules> = pairs
        .iter()
        .map(|[gits, skeps]| {
            let mut rules = Rules::default();
            rules.add(Name::Gitignore, b"", gits);
            rules.add(Name::Skepignore, b"", skeps);
            rules
        })
        .collect();
    let (faults, taken) = apart(&cases, |n, name| ruled_out(&read[n], name));
    assert!(faults.is_empty(), "{} differ:\n{}", faults.len(), faults[..faults.len().min(20)].join("\n"));
    assert!(taken > 1_000, "the made files leave something out: {taken}");
}

/// Git has no order for two names, so this one is held by hand: every
/// `.skepignore` stands over every `.gitignore`, the deeper of one name over
/// the higher.
#[test]
fn a_skepignore_stands_over_a_gitignore_of_any_folder() {
    let mut rules = Rules::default();
    rules.add(Name::Skepignore, b"", b"*.log\n!keep.txt\n");
    rules.add(Name::Gitignore, b"d", b"!a.log\nkeep.txt\nb.md\n");
    rules.add(Name::Skepignore, b"d/e", b"!c.log\n");
    let line = |path: &[u8]| rules.deciding(path, false).map(|(name, decision)| (name, decision.folder.to_vec(), decision.pattern.line, decision.pattern.takes_back));
    assert_eq!(line(b"d/a.log"), Some((Name::Skepignore, vec![], 1, false)), "a deeper .gitignore takes nothing back from a .skepignore");
    assert_eq!(line(b"d/keep.txt"), Some((Name::Skepignore, vec![], 2, true)), "a higher .skepignore takes back what a .gitignore leaves out");
    assert_eq!(line(b"d/b.md"), Some((Name::Gitignore, b"d".to_vec(), 3, false)));
    assert_eq!(line(b"d/e/c.log"), Some((Name::Skepignore, b"d/e".to_vec(), 1, true)));
    assert_eq!(line(b"d/e/f.log"), Some((Name::Skepignore, vec![], 1, false)));
    assert_eq!(line(b"d/other"), None);
}

#[test]
fn a_pattern_given_that_would_leave_out_nothing_is_refused() {
    for none in [&b""[..], b"#a", b"!", b"/", b"  ", b"!/"] {
        let given = vec![b"a".to_vec(), none.to_vec()];
        assert_eq!(Patterns::given(&given), Err(PatternFault::None { given: none.to_vec() }), "{}", none.escape_ascii());
    }
    assert_eq!(Patterns::given(&[b"a\nb".to_vec()]), Err(PatternFault::LineBreak { given: b"a\nb".to_vec() }));
}

// ── a file's id, and its class ────────────────────────────────────────────

/// Reads `bytes` as a file of its own size.
fn reading(bytes: &[u8], format: Format, by_byte: bool) -> Reading {
    Reading::of(bytes, bytes.len() as u64, Some(format), by_byte, NO_SECRETS.beside(None), false).expect("bytes in hand are read").expect("the size is its own")
}

#[test]
fn a_files_id_is_the_one_git_gives() {
    let million = b"a".repeat(1_000_000);
    #[rustfmt::skip]
    let vectors: [(&[u8], &str, &str); 4] = [
        (b"", "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813"),
        (b"hello\n", "ce013625030ba8dba906f756967f9e9ca394464a", "2cf8d83d9ee29543b34a87727421fdecb7e3f3a183d337639025de576db9ebb4"),
        (b"a\0b", "20b5be91886d0b6f26dc98a225c0dac05fe2c86e", "156f8d6ce2159c6f8d083e1e0386671ea6672a4af651e5998b11d02697a40647"),
        (&million, "de1fbf0c2f34f67f01f355f31ed0cf7319643c5e", "58c1b77092d2e48b2c6cbd0b91bcbd882f3c129f5f2633527afc7c23dd75ec56"),
    ];
    for (bytes, sha1, sha256) in vectors {
        for (format, id) in [(Format::Sha1, sha1), (Format::Sha256, sha256)] {
            assert_eq!(reading(bytes, format, false).id.as_deref(), Some(id), "{} bytes in {}", bytes.len(), format.name());
            assert_eq!(blob_id(format, bytes), id, "{} bytes in {}", bytes.len(), format.name());
        }
    }
}

#[test]
fn a_made_files_id_is_the_one_this_machines_git_works_out() {
    let mut made = Made(3);
    // Sizes about the reader's own buffer among them.
    let sizes = [1, 2, 9, 10, 99, 100, 255, 256, 4096, 7999, 8000, 8001, 65_535, 65_536, 65_537, 99_999, 100_000, 131_072, 131_073, 300_000];
    let files: Vec<Vec<u8>> = sizes.iter().map(|size| (0..*size).map(|_| made.below(256) as u8).collect()).collect();
    for format in [Format::Sha1, Format::Sha256] {
        let tmp = repository_of(format.name());
        for file in &files {
            let gits = String::from_utf8(fed(tmp.path(), &["hash-object", "--no-filters", "--stdin"], file)).expect("an id");
            assert_eq!(reading(file, format, false).id.as_deref(), Some(gits.trim()), "{} bytes in {}", file.len(), format.name());
        }
    }
}

#[test]
fn one_reading_gives_the_id_and_the_hash_of_the_cell() {
    let bytes = b"\0a binary".repeat(20_000);
    for format in [Format::Sha1, Format::Sha256] {
        let read = reading(&bytes, format, false);
        assert_eq!(read.id, Some(blob_id(format, &bytes)));
        assert_eq!(read.cell, Cell { hash: *blake3::hash(&bytes).as_bytes(), size: bytes.len() as u64 });
    }
}

#[test]
fn a_file_longer_or_shorter_than_it_was_is_not_read() {
    for size in [0, 4, 6, 1 << 20] {
        assert_eq!(Reading::of(&b"12345"[..], size, Some(Format::Sha1), false, NO_SECRETS.beside(None), false).expect("bytes in hand are read"), None, "{size}");
    }
}

/// A token of a service's, put together as the test runs.
fn a_token() -> String {
    ["gh", "p_", &"a1B2c3".repeat(6)].concat()
}

/// What the check for secrets found in a file of `bytes`: each value's line
/// and kind.
fn found_in(bytes: &[u8]) -> Vec<(u64, &'static str)> {
    let finds = reading(bytes, Format::Sha1, false).finds;
    assert!(!finds.failed, "the file was judged");
    finds.found.iter().map(|found| (found.line, found.kind.told())).collect()
}

/// EVERY FILE IS LOOKED THROUGH FOR SECRETS, whatever it is, in the one reading
/// that gives its hash: a binary by its bytes as they stand, though no address
/// and no line is looked for in one; and a file made to hold keys is known by
/// how it opens.
#[test]
fn a_binary_is_looked_through_for_secrets_as_it_stands() {
    let token = a_token();
    let binary = [b"\x89PNG\0\0", token.as_bytes(), b"\0ann@example.org"].concat();
    let read = reading(&binary, Format::Sha1, false);
    assert_eq!((read.form, read.addresses, read.lines.iter().count()), (Form::Binary, 0, 0));
    assert_eq!(found_in(&binary), [(1, "a token of GitHub's")]);
    assert_eq!(found_in(b"\x89PNG\0\0nothing of the kind"), []);
    assert_eq!(found_in(&[&[0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2][..], &[0; 40]].concat()), [(1, "a file made to hold keys")]);
}

/// A TEXT IN UTF-16 IS READ AS ITS LETTERS, in either order of its bytes, and
/// a secret in it is told by its line; a unit whose two bytes lie in two
/// buffers of the reading is one all the same.
#[test]
fn a_secret_in_a_text_of_utf_16_is_found_with_its_line() {
    let token = a_token();
    for low_first in [true, false] {
        let of = |text: &str| -> Vec<u8> { std::iter::once(0xfeff).chain(text.encode_utf16()).flat_map(|unit| if low_first { unit.to_le_bytes() } else { unit.to_be_bytes() }).collect() };
        assert_eq!(found_in(&of(&format!("one\ntwo\n\u{1f511} {token}\n"))), [(3, "a token of GitHub's")], "{low_first}");
        // A letter of two units across the edge of the first buffer, and then
        // the token across it.
        for before in [BUFFER / 2 - 2, BUFFER / 2 - 2 - token.len() / 2] {
            let text = of(&format!("{}\u{1f511}{token}", "x".repeat(before)));
            assert!(text.len() > BUFFER, "the premise: past one buffer");
            assert_eq!(found_in(&text), [(1, "a token of GitHub's")], "{low_first}, {before} letters before it");
        }
    }
}

/// A SECRET OVER THE EDGE OF TWO BUFFERS IS ONE MATCH, wherever in it the edge
/// lies; and one that ends right at the edge, or begins there, is told once.
#[test]
fn a_secret_over_the_edge_of_two_buffers_is_told_once() {
    let token = a_token();
    for before in BUFFER - token.len() - 1..=BUFFER + 1 {
        let text = [b"\n".repeat(2), vec![b' '; before - 2], token.clone().into_bytes(), b" and more\n".to_vec()].concat();
        assert_eq!(found_in(&text), [(3, "a token of GitHub's")], "{before} bytes before it");
    }
}

/// The rule of an act that names nothing, with this cap for one file.
fn rule_of(per_file_cap: u64) -> Rule {
    Rule::new(Vec::new(), Vec::new(), per_file_cap).expect("no pattern is none that fails")
}

#[test]
fn a_file_is_binary_by_a_nul_in_its_first_8000_bytes() {
    let nul_at = |at: usize| [b"a".repeat(at), b"\0".to_vec(), b"a".repeat(9_000 - at)].concat();
    let form = |bytes: &[u8]| reading(bytes, Format::Sha1, false).form;
    assert_eq!(form(&nul_at(0)), Form::Binary);
    assert_eq!(form(&nul_at(7_999)), Form::Binary, "the 8,000th byte is looked at");
    assert_eq!(form(&nul_at(8_000)), Form::Text, "the 8,001st is not");
    assert_eq!(form(b""), Form::Text);
    assert_eq!(form(b"\xff\xfea\0\n\0"), Form::Utf16);
    assert_eq!(form(b"\xfe\xff\0a\0\n"), Form::Utf16);
}

#[test]
fn a_binary_of_any_size_goes_by_the_upload_but_where_it_is_taken_a_byte_a_value() {
    let film = [b"\0\0\0\x20ftypisom\0\0\x02\0isomiso2avc1mp41".to_vec(), vec![7; 4_000]].concat();
    let rule = Rule::new(Vec::new(), vec![b"taken.bin".to_vec()], 64 << 20).expect("no pattern");
    for bytes in [vec![0; 20], vec![0; 20_000_000], film] {
        let read = reading(&bytes, Format::Sha1, false);
        assert_eq!(rule.upload(b"a.bin", &read), Ok(true), "{} bytes", bytes.len());
        assert!(read.lines.iter().next().is_none(), "no line is looked for in a binary");
        let read = reading(&bytes, Format::Sha1, true);
        assert_eq!(rule.upload(b"taken.bin", &read), Ok(false), "{} bytes", bytes.len());
        assert_eq!(read.lines.iter().sum::<u64>(), bytes.len() as u64);
    }
    for text in [&b"a text\n"[..], b"\xff\xfea\0"] {
        assert_eq!(rule.upload(b"a.txt", &reading(text, Format::Sha1, false)), Ok(false));
    }
}

#[test]
fn a_binary_past_the_cap_for_one_file_is_left_out_and_one_at_it_is_not() {
    let rule = rule_of(100);
    assert_eq!(rule.upload(b"a", &reading(&[0; 100], Format::Sha1, false)), Ok(true));
    let past = rule.upload(b"a", &reading(&[0; 101], Format::Sha1, false)).expect_err("one byte past the cap");
    assert_eq!((past.arm(), &past), (Some(Arm::Binary), &Why::PastCap { size: 101, cap: 100 }));
    assert_eq!(rule.upload(b"a", &reading(&b"a".repeat(101), Format::Sha1, false)), Ok(false), "a text is of any size");
}

#[test]
fn a_texts_lines_are_found_by_its_own_breaks() {
    let lengths = |bytes: &[u8]| reading(bytes, Format::Sha1, false).lines.iter().collect::<Vec<u64>>();
    assert!(lengths(b"").is_empty());
    assert_eq!(lengths(b"a\n\nbc"), [2, 1, 2]);
    assert_eq!(lengths(b"a\r\nb\n"), [3, 2]);
    // A UTF-16 break is a whole unit: U+0A0A and U+010A are none.
    assert_eq!(lengths(b"\xff\xfea\0\n\0\n\n\n\x01b\0"), [6, 6]);
    assert_eq!(lengths(b"\xfe\xff\0a\0\n\n\0\0b"), [6, 4]);
    // One whose length takes more than seven bits, and one past the buffer.
    let long = [b"a".repeat(200), b"\n".to_vec(), b"b".repeat(70_000), b"\n".to_vec()].concat();
    assert_eq!(lengths(&long), [201, 70_001]);
}

// ── a folder walked ───────────────────────────────────────────────────────

#[test]
fn nothing_is_opened_unclassed_or_reached_through_a_symlink() {
    away_from_the_machine("nothing_is_opened_unclassed_or_reached_through_a_symlink", || {
        let outside = tempfile::tempdir().expect("a temp dir");
        put(outside.path(), "secret", "s");
        let tmp = tempfile::tempdir().expect("a temp dir");
        put(tmp.path(), "a", "a");
        symlink(outside.path(), tmp.path().join("out")).expect("a symlink");
        assert!(Command::new("mkfifo").arg(tmp.path().join("pipe")).status().expect("mkfifo runs").success());
        let source = folder::read(tmp.path(), &no_rule()).expect("the folder is read");
        assert_eq!(paths(&source), ["a", "out"]);
        assert_eq!(source.entries[1].content, Content::Symlink { target: outside.path().as_os_str().as_encoded_bytes().to_vec() });
        assert_eq!(why(&source, "pipe"), &Why::Special("a pipe"));

        // A tracked file whose folder is now a symlink is one not there.
        let tmp = repository();
        put_all(tmp.path(), &[("a", "a"), ("d/secret", "of the commit")]);
        commit_all(tmp.path());
        fs::remove_dir_all(tmp.path().join("d")).expect("the folder goes");
        symlink(outside.path(), tmp.path().join("d")).expect("a symlink");
        let source = folder::read(tmp.path(), &no_rule()).expect("the working tree is read");
        assert_eq!(paths(&source), ["a", "d"]);
        assert_eq!((tree_of(&source).absent.len(), &head_of(&source).lacks.every), (0, &bytes(&["d/secret"])));
    });
}

/// The system's disk, but that each time a look's files are read `then` is
/// called, and each open is counted.
struct Watched<F> {
    opened: RefCell<BTreeMap<String, u32>>,
    looks: Counter<u32>,
    then: F,
}

impl<F: Fn(u32)> Watched<F> {
    fn new(then: F) -> Watched<F> {
        Watched { opened: RefCell::default(), looks: Counter::new(0), then }
    }
}

impl<F: Fn(u32)> Disk for Watched<F> {
    fn open(&self, path: &Path) -> io::Result<File> {
        *self.opened.borrow_mut().entry(path.file_name().expect("a file's name").to_string_lossy().into_owned()).or_default() += 1;
        File::open(path)
    }

    fn read_all(&self) {
        self.looks.set(self.looks.get() + 1);
        (self.then)(self.looks.get());
    }
}

/// The entry of a source at a path.
fn entry_at<'s>(source: &'s Source, path: &str) -> &'s Entry {
    source.entries.iter().find(|entry| entry.path == path).expect("the path comes in")
}

/// Git's id of what one entry of a source is, by its path.
fn id_at<'s>(source: &'s Source, path: &str) -> &'s str {
    entry_at(source, path).id.as_deref().expect("a repository stands around it")
}

/// The hash of the file at a path of a source.
fn hash_at(source: &Source, path: &str) -> [u8; 32] {
    let Content::File { reading, .. } = &entry_at(source, path).content else { panic!("{path} is a file") };
    reading.cell.hash
}

#[test]
fn a_file_that_changes_between_two_looks_is_read_again_and_then_refused() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    put_all(tmp.path(), &[("a", "a"), ("b", "b"), ("goes", "g")]);
    // Of the size it had, so that its times alone tell.
    let once = Watched::new(|look| {
        if look == 1 {
            put(tmp.path(), "a", "z");
            put(tmp.path(), "came", "c");
            fs::remove_file(tmp.path().join("goes")).expect("a file goes");
        }
    });
    let source = folder::read_by(tmp.path(), &no_rule(), &Recorded::default(), NO_SECRETS.beside(None), &once).expect("the second look is the first's again");
    assert_eq!(paths(&source), ["a", "b", "came"]);
    assert_eq!((hash_at(&source, "a"), &entry_at(&source, "a").id), (*blake3::hash(b"z").as_bytes(), &None), "of a plain folder no id of git's is worked out");
    assert_eq!(once.opened.borrow()["b"], 1, "what did not change is not read again");

    let ever = Watched::new(|look| put(tmp.path(), "a", format!("the look {look}")));
    let refused = folder::read_by(tmp.path(), &no_rule(), &Recorded::default(), NO_SECRETS.beside(None), &ever).expect_err("it changes again");
    assert_eq!(refused, Refused::Changed { paths: bytes(&["a"]) });
}

/// A `!` line brings an ignored folder back from wherever it stands above it
/// (TREE-RECORD-1046, TREE-RECORD-1049): in the folder read or in one beneath,
/// with a file in it that git tracks or none, and in a folder that was itself
/// taken back. Each file it brings is named, and the line is told as idle
/// nowhere.
#[test]
fn a_line_beneath_the_folder_read_brings_an_ignored_folder_back() {
    away_from_the_machine("a_line_beneath_the_folder_read_brings_an_ignored_folder_back", || {
        let named = |source: &Source| folder_of(source).taken_back.iter().map(|path| String::from_utf8_lossy(path).into_owned()).collect::<Vec<String>>();
        for (line_in, ignored_in) in [("pkg", ""), ("pkg", "pkg"), ("", "pkg"), ("pkg/deep", ""), ("pkg", "pkg/deep")] {
            for tracks_one in [false, true] {
                let what = format!("`!dist/` in {line_in:?}, `dist/` in {ignored_in:?}, a tracked file: {tracks_one}");
                let tree = repository();
                put(&tree.path().join(ignored_in), ".gitignore", "dist/\n");
                put(&tree.path().join(line_in), ".skepignore", "!dist/\n");
                put_all(tree.path(), &[("pkg/a", "a"), ("pkg/deep/dist/out", "o"), ("pkg/deep/dist/in/er", "i")]);
                if tracks_one {
                    put(tree.path(), "pkg/deep/dist/kept", "k");
                    git(tree.path(), &["add", "-f", "pkg/deep/dist/kept"]);
                }
                for (from, beneath) in [("", "pkg/deep/dist/"), ("pkg", "deep/dist/")] {
                    let source = folder::read(&tree.path().join(from), &no_rule()).expect("it is read");
                    let brought: Vec<String> = ["in/er", "out"].iter().map(|path| format!("{beneath}{path}")).collect();
                    assert!(brought.iter().all(|path| paths(&source).contains(&path.as_str())), "{what}, from {from:?}: {:?}", paths(&source));
                    assert_eq!(named(&source), brought, "{what}, from {from:?}");
                    assert!(source.idle.unmet.is_empty() && source.idle.unreached.is_empty(), "{what}, from {from:?}");
                }
            }
        }

        // One ignored folder in another, git tracking a file in each: a line
        // for both brings back the files of both, and a line for the outer one
        // none that the inner one's own line keeps out.
        for (lines, brought) in [("!pkg/\n!dist/\n", &["pkg/dist/out", "pkg/new"][..]), ("!pkg/\n", &["pkg/new"]), ("!dist/\n", &[])] {
            let tree = repository();
            put_all(tree.path(), &[(".gitignore", "pkg/\ndist/\n"), (".skepignore", lines), ("pkg/kept", "k"), ("pkg/new", "n"), ("pkg/dist/kept", "k"), ("pkg/dist/out", "o")]);
            git(tree.path(), &["add", "-f", "pkg/kept", "pkg/dist/kept"]);
            let source = folder::read(tree.path(), &no_rule()).expect("it is read");
            let come: Vec<&str> = paths(&source).into_iter().filter(|path| path.starts_with("pkg/") && !path.ends_with("kept")).collect();
            assert_eq!((&come[..], named(&source)), (brought, brought.iter().map(ToString::to_string).collect::<Vec<String>>()), "{lines:?}");
        }
    });
}

/// A log that is left out, and is there at one look and gone at the next, is no
/// file of the source's that changes: the first look stands.
#[test]
fn a_file_left_out_that_comes_and_goes_changes_nothing() {
    away_from_the_machine("a_file_left_out_that_comes_and_goes_changes_nothing", || {
        let (plain, tree) = (tempfile::tempdir().expect("a temp dir"), repository());
        for at in [plain.path(), tree.path()] {
            put_all(at, &[(".gitignore", "*.log\n"), ("a", "a"), ("d/b", "b"), ("d/there.log", "1")]);
            let churned = Watched::new(|look| {
                put(at, &format!("d/{look}.log"), "a line");
                let _ = fs::remove_file(at.join("d/there.log"));
            });
            let source = folder::read_by(at, &no_rule(), &Recorded::default(), NO_SECRETS.beside(None), &churned).expect("nothing that comes in changed");
            assert_eq!(paths(&source), [".gitignore", "a", "d/b"]);
            assert_eq!(churned.opened.borrow()["a"], 1, "and nothing is read again");
        }
    });
}

#[test]
fn one_open_of_a_file_gives_its_id_and_the_hash_of_its_cell() {
    away_from_the_machine("one_open_of_a_file_gives_its_id_and_the_hash_of_its_cell", || {
        for format in [Format::Sha1, Format::Sha256] {
            let tmp = repository_of(format.name());
            let film = b"\0film".repeat(30_000);
            put(tmp.path(), "film", &film);
            put(tmp.path(), "text", "t\n");
            let watched = Watched::new(|_| {});
            let source = folder::read_by(tmp.path(), &no_rule(), &Recorded::default(), NO_SECRETS.beside(None), &watched).expect("the working tree is read");
            assert_eq!(*watched.opened.borrow(), BTreeMap::from([("film".to_string(), 1), ("text".to_string(), 1)]));
            assert_eq!(id_at(&source, "film"), git(tmp.path(), &["hash-object", "--no-filters", "film"]));
            let Content::File { upload: true, reading, .. } = &source.entries[0].content else { panic!("a binary goes by the upload") };
            assert_eq!(reading.cell, Cell { hash: *blake3::hash(&film).as_bytes(), size: film.len() as u64 });
        }
    });
}

// ── git's own set ─────────────────────────────────────────────────────────

#[test]
fn a_working_tree_gives_gits_own_set() {
    away_from_the_machine("a_working_tree_gives_gits_own_set", || {
        let tmp = repository();
        let own = tempfile::NamedTempFile::new().expect("a temp file");
        fs::write(own.path(), "own.txt\n").expect("the person's list");
        git(tmp.path(), &["config", "core.excludesFile", own.path().to_str().expect("a text path")]);
        put(tmp.path(), ".gitignore", "*.log\ngen/\nheld.txt\nall/\n");
        put_all(tmp.path(), &[("held.txt", "tracked"), ("a", "a")]);
        git(tmp.path(), &["add", "-f", "held.txt", "a", ".gitignore"]);
        git(tmp.path(), &["commit", "-q", "-m", "a commit"]);
        put(tmp.path(), ".git/info/exclude", "secret.txt\nkept/*.key\n");
        put_all(tmp.path(), &[("secret.txt", "s"), ("own.txt", "o"), ("run.log", "r"), ("kept/a.key", "k"), ("kept/run.log", "r"), ("gen/one", "1"), ("new", "n")]);

        let source = folder::read(tmp.path(), &no_rule()).expect("the working tree is read");
        assert_eq!(paths(&source), [".gitignore", "a", "held.txt", "new"], "a tracked file that a pattern takes comes in");
        let line = |file: &str, line, pattern: &str| Why::Ignored(IgnoredBy { file: file.into(), line, pattern: pattern.into() });
        assert_eq!(why(&source, "run.log"), &line(".gitignore", 1, "*.log"));
        assert_eq!(why(&source, "gen"), &line(".gitignore", 2, "gen/"));
        assert_eq!(why(&source, "secret.txt"), &line(".git/info/exclude", 1, "secret.txt"));

        // The lines that take back: one that a `.gitignore` left out comes in,
        // none that another list does, and none beneath a folder left out.
        put(tmp.path(), ".skepignore", "!*.log\n!secret.txt\n!own.txt\n!kept/a.key\n!gen/one\n");
        let source = folder::read(tmp.path(), &no_rule()).expect("the working tree is read");
        assert_eq!(paths(&source), [".gitignore", ".skepignore", "a", "held.txt", "kept/run.log", "new", "run.log"]);
        assert_eq!(folder_of(&source).taken_back, bytes(&["kept/run.log", "run.log"]));
        for kept_out in ["secret.txt", "own.txt", "kept/a.key", "gen"] {
            assert_eq!(why(&source, kept_out).arm(), Some(Arm::Ignore), "{kept_out}");
        }
        let unreached: Vec<(usize, &[u8])> = source.idle.unreached.iter().map(|unreached| (unreached.line.line, unreached.beneath.as_deref().unwrap_or_default())).collect();
        assert_eq!(unreached, [(2, &b"gen"[..]), (3, b"gen"), (5, b"gen"), (4, b"")], "each line that took nothing back, and the folder that it could match beneath");

        // A folder that a line names itself is taken back, as in one file of
        // git's: the other patterns still serve within it.
        put_all(tmp.path(), &[("gen/run.o", "o"), ("gen/deep/x", "x"), ("all/y", "y")]);
        put(tmp.path(), ".gitignore", "*.o\ngen/\nall/\ndeep/\n");
        put(tmp.path(), ".git/info/exclude", "all/\n");
        put(tmp.path(), ".skepignore", "!gen/\n!all/\n!deep/\n");
        let source = folder::read(tmp.path(), &no_rule()).expect("the working tree is read");
        assert_eq!(folder_of(&source).taken_back, bytes(&["gen/deep/x", "gen/one"]));
        assert_eq!((why(&source, "gen/run.o").arm(), why(&source, "all").arm()), (Some(Arm::Ignore), Some(Arm::Ignore)));
    });
}

/// A line of a `.skepignore` takes back in a working tree what it takes back
/// in the same files with no repository.
#[test]
fn a_folder_gives_the_same_files_with_a_repository_and_without_one() {
    away_from_the_machine("a_folder_gives_the_same_files_with_a_repository_and_without_one", || {
        let files = [(".gitignore", "*.o\n/out/\nd/*\n!d/k\n"), (".skepignore", "!keep.o\n!/out/\nout/tmp\n*.md\n"), ("a.o", "1"), ("keep.o", "2"), ("out/x", "3"), ("out/a.o", "4"), ("out/tmp/z", "5"), ("d/k", "6"), ("d/l", "7"), ("n.md", "8"), ("s/keep.o", "9"), ("s/.gitignore", "t\n"), ("s/t", "10"), ("s/u", "11")];
        let plain = tempfile::tempdir().expect("a temp dir");
        put_all(plain.path(), &files);
        let tree = repository();
        put_all(tree.path(), &files);
        let (plain, tree) = (folder::read(plain.path(), &no_rule()).expect("a plain folder"), folder::read(tree.path(), &no_rule()).expect("a working tree"));
        assert_eq!(paths(&plain), [".gitignore", ".skepignore", "d/k", "keep.o", "out/x", "s/.gitignore", "s/keep.o", "s/u"]);
        assert_eq!(paths(&tree), paths(&plain));
        assert_eq!(arms(&tree), arms(&plain));
        for (gits, ours) in tree.left_out.iter().zip(&plain.left_out).filter(|(gits, _)| gits.path != b"out/a.o") {
            assert_eq!(gits, ours, "each by the same line");
        }
        assert_eq!(why(&tree, "out/a.o"), &Why::Git, "git would name the line of the folder taken back");
        assert_eq!(folder_of(&tree).taken_back, folder_of(&plain).taken_back);
    });
}

#[test]
fn a_path_in_the_middle_of_a_merge_refuses() {
    away_from_the_machine("a_path_in_the_middle_of_a_merge_refuses", || {
        let tmp = repository();
        put(tmp.path(), "a", "1\n");
        commit_all(tmp.path());
        git(tmp.path(), &["checkout", "-q", "-b", "other"]);
        put(tmp.path(), "a", "2\n");
        commit_all(tmp.path());
        git(tmp.path(), &["checkout", "-q", "main"]);
        put(tmp.path(), "a", "3\n");
        commit_all(tmp.path());
        let merged = Command::new("git").arg("-C").arg(tmp.path()).args(["merge", "-q", "other"]).output().expect("git runs");
        assert!(!merged.status.success(), "the two edits conflict");
        assert_eq!(folder::read(tmp.path(), &no_rule()), Err(Refused::Unmerged { paths: bytes(&["a"]) }));
    });
}

#[test]
fn what_cannot_be_read_refuses_by_name() {
    away_from_the_machine("what_cannot_be_read_refuses_by_name", || {
        let unread = |refused: Result<Source, Refused>| match refused {
            Err(Refused::Unread { paths }) => paths.into_iter().map(|(path, _)| String::from_utf8(path).expect("a text path")).collect::<Vec<String>>(),
            other => panic!("each is named, and not {other:?}"),
        };
        let files = [("a", "a"), ("d/b", "b"), ("e/.gitignore", "x\n"), ("e/.skepignore", "y\n"), ("e/x", "x"), ("e/y", "y")];
        let plain = tempfile::tempdir().expect("a temp dir");
        put_all(plain.path(), &files);
        for barred in ["a", "d", "e/.gitignore", "e/.skepignore"] {
            let _barred = Barred::at(plain.path().join(barred));
            assert_eq!(unread(folder::read(plain.path(), &no_rule())), [barred]);
            assert_eq!(folder::read(plain.path(), &excluding(&["/a", "/d", "/e"])).map(|source| source.entries.len()), Ok(0), "a pattern leaves it out on purpose");
        }

        let tree = repository();
        put_all(tree.path(), &files);
        for barred in ["a", "e/.skepignore"] {
            let _barred = Barred::at(tree.path().join(barred));
            assert_eq!(unread(folder::read(tree.path(), &no_rule())), [barred]);
        }
        // Git passes these over, ends well, and warns.
        for barred in ["d", "e/.gitignore", ".git/info/exclude"] {
            let _barred = Barred::at(tree.path().join(barred));
            match folder::read(tree.path(), &no_rule()) {
                Err(Refused::Warned { said, .. }) => assert!(said.contains(barred), "{barred}: {said}"),
                other => panic!("{barred}: git's warning refuses, and not {other:?}"),
            }
        }

        // A folder that is left out whole keeps nothing back where it cannot be
        // opened: by every rule in a plain folder, and in a working tree by the
        // lists that git goes by. Git is told nothing by the others, so it
        // warns; the line that the refusal gives gets past it.
        for (at, by_git) in [(plain.path(), false), (tree.path(), true)] {
            let rest = |rule: &Rule| folder::read(at, rule).map(|source| paths(&source).iter().any(|path| path.starts_with("d/")));
            for list in [".gitignore", ".skepignore", ""] {
                if !list.is_empty() {
                    put(at, list, "/d/\n");
                }
                let _barred = Barred::at(at.join("d"));
                let rule = if list.is_empty() { excluding(&["/d"]) } else { no_rule() };
                if by_git && list != ".gitignore" {
                    let Err(refused @ Refused::Warned { .. }) = rest(&rule) else { panic!("{list}: git warns") };
                    assert!(refused.to_string().contains("/.git/info/exclude"), "{refused}");
                    put(at, ".git/info/exclude", "/d/\n");
                    assert_eq!(rest(&rule), Ok(false), "{list}: past it");
                    fs::remove_file(at.join(".git/info/exclude")).expect("it goes");
                } else {
                    assert_eq!(rest(&rule), Ok(false), "{list} in {at:?}");
                }
                if !list.is_empty() {
                    fs::remove_file(at.join(list)).expect("it goes");
                }
            }
        }

        // An ignore file that is a symlink keeps nothing out for git, and is
        // passed over by neither.
        let list = tempfile::NamedTempFile::new().expect("a temp file");
        for (folder, name) in [(&plain, ".gitignore"), (&plain, ".skepignore"), (&tree, ".skepignore")] {
            symlink(list.path(), folder.path().join(name)).expect("a symlink");
            assert_eq!(unread(folder::read(folder.path(), &no_rule())), [name]);
            fs::remove_file(folder.path().join(name)).expect("it goes");
        }
        symlink(list.path(), tree.path().join(".gitignore")).expect("a symlink");
        assert!(matches!(folder::read(tree.path(), &no_rule()), Err(Refused::Warned { .. })));
    });
}

// ── a working tree against HEAD ───────────────────────────────────────────

#[test]
fn what_differs_from_head_is_counted_by_the_walk_itself() {
    away_from_the_machine("what_differs_from_head_is_counted_by_the_walk_itself", || {
        for format in ["sha1", "sha256"] {
            let tmp = repository_of(format);
            put_all(tmp.path(), &[("same", "s\n"), ("edited", "e\n"), ("hushed", "h\n"), ("ends", "l\n"), ("mode", "m\n"), ("gone", "g\n"), ("removed", "r\n")]);
            let id = commit_all(tmp.path());
            git(tmp.path(), &["update-index", "--assume-unchanged", "hushed"]);
            git(tmp.path(), &["rm", "-q", "removed"]);
            git(tmp.path(), &["config", "core.autocrlf", "input"]);
            put_all(tmp.path(), &[("edited", "another\n"), ("hushed", "an edit\n"), ("ends", "l\r\n")]);
            fs::set_permissions(tmp.path().join("mode"), Permissions::from_mode(0o755)).expect("a mode is set");
            fs::remove_file(tmp.path().join("gone")).expect("a file goes");
            assert!(!git(tmp.path(), &["status", "--porcelain"]).contains("hushed"), "git's own status passes the edit over");

            let source = folder::read(tmp.path(), &no_rule()).expect("the working tree is read");
            let head = head_of(&source);
            assert_eq!((&head.commit, head.reference.as_deref(), head.whole), (&id, Some(&b"refs/heads/main"[..]), false), "{format}");
            assert_eq!(head.changed, bytes(&["edited", "ends", "hushed", "mode"]), "{format}");
            assert_eq!(head.edited.every, bytes(&["edited", "mode"]), "{format}");
            assert_eq!(head.converted.every, bytes(&["ends"]), "{format}");
            assert_eq!(head.hidden.every, bytes(&["hushed"]), "{format}");
            // HEAD holds both, though git tracks the second no more.
            assert_eq!(head.lacks.every, bytes(&["gone", "removed"]), "{format}");
            assert_eq!((tree_of(&source).absent.len(), head.new.len()), (0, 0), "{format}");
        }
    });
}

/// WHAT STANDS WHERE THE COMMIT HAS A SUBMODULE IS NAMED, a file, a symlink and a folder of
/// files alike, and the folder is then no commit's (TREE-RECORD-1031, TREE-RECORD-1037).
#[test]
fn what_stands_in_a_submodules_place_is_named_and_states_no_commit() {
    away_from_the_machine("what_stands_in_a_submodules_place_is_named_and_states_no_commit", || {
        let stands: [(&str, fn(&Path), &[&str]); 3] = [
            ("a file", |at| put(at, "sub", "a file\n"), &["sub"]),
            ("a symlink", |at| symlink("a", at.join("sub")).expect("a symlink"), &["sub"]),
            ("a folder of files", |at| put_all(at, &[("sub/x", "x"), ("sub/deep/y", "y")]), &["sub/deep/y", "sub/x"]),
        ];
        for (what, stands, named) in stands {
            let tmp = repository();
            put(tmp.path(), "a", "a");
            commit_of_entries(tmp.path(), &[("100644", b"a", b"a"), ("160000", b"sub", b"")]);
            let clean = folder::read(tmp.path(), &no_rule()).expect("the working tree is read");
            assert!(head_of(&clean).whole && head_of(&clean).for_a_submodule.is_empty(), "{what}: the premise");
            stands(tmp.path());
            git(tmp.path(), &["rm", "-q", "--cached", "sub"]);
            let source = folder::read(tmp.path(), &no_rule()).expect("the working tree is read");
            let head = head_of(&source);
            assert_eq!((head.for_a_submodule.every.clone(), head.whole, head.new.len(), head.brings_more()), (bytes(named), false, 0, true), "{what}");
            assert_eq!(paths(&source), [&["a"], named].concat(), "{what}");
        }
    });
}

/// WHERE EVERY FILE OF A FOLDER IS AN EDIT, the folder is named as one, and a folder that
/// holds another file is not.
#[test]
fn a_folder_of_nothing_but_edits_is_named_as_one() {
    away_from_the_machine("a_folder_of_nothing_but_edits_is_named_as_one", || {
        let tmp = repository();
        put_all(tmp.path(), &[("all/one", "1"), ("all/deep/two", "2"), ("some/one", "1"), ("some/two", "2")]);
        commit_all(tmp.path());
        put_all(tmp.path(), &[("all/one", "mine"), ("all/deep/two", "mine"), ("some/one", "mine")]);
        let source = folder::read(tmp.path(), &no_rule()).expect("the working tree is read");
        let edited = &head_of(&source).edited;
        assert_eq!((&edited.named, &edited.every), (&bytes(&["all/", "some/one"]), &bytes(&["all/deep/two", "all/one", "some/one"])));
    });
}

/// GIT'S WORD BESIDE ITS LIST REFUSES THE READ: an ignore file above the folder that git
/// cannot open could be the one that takes a file back in or leaves a secret out, so what
/// git lists without it is gone by nowhere (SP-14).
#[test]
fn an_ignore_file_above_that_git_cannot_open_refuses_the_folder_beneath() {
    away_from_the_machine("an_ignore_file_above_that_git_cannot_open_refuses_the_folder_beneath", || {
        let tmp = repository();
        put_all(tmp.path(), &[(".gitignore", "out/\n"), ("pkg/.gitignore", "!out/\n"), ("pkg/out/a", "a"), ("pkg/out/my.env", "a key\n"), (".git/info/exclude", "*.env\n")]);
        let of_it = || folder::read(&tmp.path().join("pkg/out"), &no_rule());
        assert_eq!(paths(&of_it().expect("the folder is read")), ["a"], "the premise");
        let _barred = Barred::at(tmp.path().join("pkg/.gitignore"));
        let refused = of_it().expect_err("it is refused").to_string();
        assert!(refused.contains(".gitignore"), "{refused}");
    });
}

/// A LINE IS GONE BY wherever it decides for a path that comes in: `!README.md` behind
/// `*.md` is no idle one beside a folder that is left out whole, in a plain folder as in a
/// working tree.
#[test]
fn a_line_that_takes_a_file_back_is_not_called_idle_beside_an_ignored_folder() {
    away_from_the_machine("a_line_that_takes_a_file_back_is_not_called_idle_beside_an_ignored_folder", || {
        let files = [(".gitignore", "target/\n"), (".skepignore", "*.md\n!README.md\n"), ("README.md", "read\n"), ("notes.md", "mine\n"), ("target/doc/README.md", "made\n")];
        let (plain, tree) = (tempfile::tempdir().expect("a temp dir"), repository());
        for (what, at) in [("a plain folder", plain.path()), ("a working tree", tree.path())] {
            put_all(at, &files);
            let source = folder::read(at, &no_rule()).expect("the folder is read");
            assert_eq!(paths(&source), [".gitignore", ".skepignore", "README.md"], "{what}");
            assert!(source.idle.unmet.is_empty() && source.idle.unreached.is_empty(), "{what}: {:?}", source.idle);
        }
    });
}

/// A LINE THAT MATCHES NOTHING FOR ITS LETTERS' CASE IS NAMED by the walk itself, by its
/// file and its line: the folder that it was meant for comes in (TREE-RECORD-1875).
#[test]
fn a_line_of_another_case_leaves_nothing_out_and_is_named() {
    away_from_the_machine("a_line_of_another_case_leaves_nothing_out_and_is_named", || {
        let (plain, tree) = (tempfile::tempdir().expect("a temp dir"), repository());
        for (what, at) in [("a plain folder", plain.path()), ("a working tree", tree.path())] {
            put_all(at, &[(".skepignore", "*.log\nDocs/Internal/\n"), ("docs/internal/plan", "mine\n"), ("x.log", "x")]);
            let source = folder::read(at, &no_rule()).expect("the folder is read");
            assert_eq!(paths(&source), [".skepignore", "docs/internal/plan"], "{what}");
            assert_eq!(source.idle.unmet, [IgnoredBy { file: b".skepignore".to_vec(), line: 2, pattern: b"Docs/Internal/".to_vec() }], "{what}");
        }
    });
}

/// WHAT A CLEAN CHECKOUT LEAVES OUT OF ITS COMMIT is told apart from what no commit holds:
/// a file that a `.skepignore` or a pattern leaves out can be guessed at by the commit's id,
/// and one that git ignores cannot (TREE-RECORD-1879).
#[test]
fn only_what_the_commit_holds_and_the_folder_leaves_out_counts_as_left_out_of_it() {
    away_from_the_machine("only_what_the_commit_holds_and_the_folder_leaves_out_counts_as_left_out_of_it", || {
        let tmp = repository();
        put_all(tmp.path(), &[(".gitignore", "*.log\n"), ("a", "a"), ("held.key", "k")]);
        commit_all(tmp.path());
        put(tmp.path(), "my.log", "mine\n");
        let read = |rule: &Rule| {
            let source = folder::read(tmp.path(), rule).expect("the working tree is read");
            (head_of(&source).whole, head_of(&source).leaves_out)
        };
        assert_eq!(read(&no_rule()), (true, false), "a file that git ignores alone");
        assert_eq!(read(&excluding(&["*.key"])), (true, true), "a file that the commit holds");
        assert_eq!(read(&excluding(&["*.none"])), (true, false), "a pattern that matches nothing");
        put(tmp.path(), ".skepignore", "*.key\n");
        commit_all(tmp.path());
        assert_eq!(read(&no_rule()), (true, true), "by an ignore file of skep's");
    });
}

/// A program that a setting or an attribute of the repository's names, which
/// leaves its mark where it is started.
fn marks(at: &Path, name: &str) -> (PathBuf, String) {
    let (mark, program) = (at.join(format!("{name}-ran")), at.join(name));
    put(at, name, format!("#!/bin/sh\ntouch '{}'\ncat\n", mark.display()));
    fs::set_permissions(&program, Permissions::from_mode(0o755)).expect("a mode");
    let line = program.display().to_string();
    (mark, line)
}

/// NOTHING THAT THE REPOSITORY NAMES IS STARTED, and of a file with a filter it
/// is said that nobody knows whether it was edited (TREE-RECORD-1820,
/// TREE-RECORD-1872): one that git shows and one that it was told to hide, each
/// named once. A conversion that takes no program is still told as one.
#[test]
fn no_filter_is_run_and_what_one_leaves_unknown_is_told() {
    away_from_the_machine("no_filter_is_run_and_what_one_leaves_unknown_is_told", || {
        let tmp = repository();
        let own = tempfile::tempdir().expect("a temp dir");
        put_all(tmp.path(), &[("a.bin", "a\n"), ("hushed.bin", "h\n"), ("same.bin", "s\n"), ("b.txt", "b\n"), ("ends.txt", "e\n")]);
        commit_all(tmp.path());
        let mut marked = Vec::new();
        for (setting, name) in [("filter.own.clean", "clean"), ("filter.own.smudge", "smudge"), ("filter.own.process", "process"), ("diff.own.textconv", "textconv"), ("diff.own.command", "outside"), ("diff.external", "external"), ("core.fsmonitor", "monitor")] {
            let (mark, line) = marks(own.path(), name);
            git(tmp.path(), &["config", setting, &line]);
            marked.push(mark);
        }
        let mark_of = |hook: &str| {
            let (mark, _) = marks(own.path(), hook);
            fs::copy(own.path().join(hook), tmp.path().join(".git/hooks").join(hook)).expect("a hook");
            mark
        };
        fs::create_dir_all(tmp.path().join(".git/hooks")).expect("a folder");
        marked.extend(["post-index-change", "fsmonitor-watchman"].map(mark_of));
        git(tmp.path(), &["-c", "core.fsmonitor=", "update-index", "--assume-unchanged", "hushed.bin"]);
        put_all(tmp.path(), &[(".gitattributes", "*.bin filter=own diff=own\n*.txt text eol=lf\n"), ("a.bin", "another\n"), ("hushed.bin", "another\n"), ("b.txt", "another\n"), ("ends.txt", "e\r\n")]);
        for mark in &marked {
            let _ = fs::remove_file(mark);
        }
        let index = fs::read(tmp.path().join(".git/index")).expect("the index");

        let source = folder::read(tmp.path(), &no_rule()).expect("the working tree is read");
        let head = head_of(&source);
        assert_eq!(head.changed, bytes(&["a.bin", "b.txt", "ends.txt", "hushed.bin"]));
        assert_eq!((&head.filtered.every, &head.hidden_filtered.every), (&bytes(&["a.bin"]), &bytes(&["hushed.bin"])));
        assert_eq!((&head.edited.every, &head.converted.every, head.hidden.len(), head.unasked.len()), (&bytes(&["b.txt"]), &bytes(&["ends.txt"]), 0, 0));
        assert_eq!(hash_at(&source, "a.bin"), *blake3::hash(b"another\n").as_bytes(), "what comes in is what stands here");
        commit::read(tmp.path(), "HEAD", &no_rule()).expect("the commit is read");
        assert!(marked.iter().all(|mark| !mark.exists()), "started: {:?}", marked.iter().filter(|mark| mark.exists()).collect::<Vec<_>>());
        assert_eq!(fs::read(tmp.path().join(".git/index")).expect("the index"), index, "nothing under `.git` changed");
    });
}

#[test]
fn the_files_head_does_not_hold_are_counted_and_named() {
    away_from_the_machine("the_files_head_does_not_hold_are_counted_and_named", || {
        let tmp = repository();
        put_all(tmp.path(), &[("a", "a"), ("d/b", "b")]);
        let source = folder::read(tmp.path(), &no_rule()).expect("a repository with no commit is read");
        assert_eq!((paths(&source), &tree_of(&source).head), (vec!["a", "d/b"], &None), "there is no commit yet");

        commit_all(tmp.path());
        put_all(tmp.path(), &[("one", "1"), ("d/two", "2"), ("new/x", "x"), ("new/deep/y", "y"), ("staged", "s")]);
        git(tmp.path(), &["add", "staged"]);
        let source = folder::read(tmp.path(), &no_rule()).expect("the working tree is read");
        let head = head_of(&source);
        assert_eq!((head.new.len(), &head.new.named), (5, &bytes(&["d/two", "new/", "one", "staged"])));
        assert_eq!(head.changed.len(), 0);

        // A HEAD whose commit the repository lacks is no HEAD without one.
        put(tmp.path(), ".git/refs/heads/main", format!("{}\n", "1".repeat(40)));
        assert!(matches!(folder::read(tmp.path(), &no_rule()), Err(Refused::Unread { .. })));
    });
}

#[test]
fn a_clean_checkout_of_the_whole_tree_alone_is_the_commits() {
    away_from_the_machine("a_clean_checkout_of_the_whole_tree_alone_is_the_commits", || {
        let made = || {
            let tmp = repository();
            put_all(tmp.path(), &[(".gitignore", "*.o\n"), ("a", "a\n"), ("d/b", "b\n"), ("e/c", "c\n")]);
            commit_all(tmp.path());
            tmp
        };
        let whole = |at: &Path, rule: &Rule| head_of(&folder::read(at, rule).expect("the working tree is read")).whole;
        let tmp = made();
        put(tmp.path(), "left.o", "what git leaves out is no part of it");
        assert!(whole(tmp.path(), &no_rule()));
        assert!(whole(tmp.path(), &excluding(&["/d"])), "the rule leaves the folder out of the commit too");
        assert!(!whole(&tmp.path().join("d"), &no_rule()), "a folder beneath the root is a part");

        put(tmp.path(), "d/b", "another\n");
        assert!(!whole(tmp.path(), &no_rule()), "an edit");
        git(tmp.path(), &["update-index", "--assume-unchanged", "d/b"]);
        assert_eq!(git(tmp.path(), &["status", "--porcelain"]), "", "git calls it clean");
        assert!(!whole(tmp.path(), &no_rule()), "an edit git was told not to show");

        let tmp = made();
        fs::set_permissions(tmp.path().join("a"), Permissions::from_mode(0o755)).expect("a mode is set");
        assert!(!whole(tmp.path(), &no_rule()), "a mode");
        let tmp = made();
        put(tmp.path(), "new", "n");
        assert!(!whole(tmp.path(), &no_rule()), "a file the commit does not hold");
        let tmp = made();
        put(tmp.path(), ".git/info/exclude", ".skepignore\n");
        put(tmp.path(), ".skepignore", "/a\n");
        assert!(!whole(tmp.path(), &no_rule()), "the commit holds no such list, so an import of it would bring the file in");
        // One that the commit holds is gone by at both.
        let tmp = made();
        put(tmp.path(), ".skepignore", "/a\n");
        commit_all(tmp.path());
        assert!(whole(tmp.path(), &no_rule()), "the commit's own list leaves the file out of the commit too");

        let tmp = made();
        git(tmp.path(), &["sparse-checkout", "set", "d"]);
        let source = folder::read(tmp.path(), &no_rule()).expect("a sparse checkout is read");
        assert_eq!((head_of(&source).whole, &tree_of(&source).sparse, tree_of(&source).absent.len()), (false, &Listing { every: bytes(&["e/c"]), named: bytes(&["e/"]) }, 0));
    });
}

// ── a commit ──────────────────────────────────────────────────────────────

/// The commit a source was read from.
fn commit_of(source: &Source) -> &commit::Committed {
    match &source.origin {
        Origin::Commit(commit) => commit,
        Origin::Folder(_) => panic!("a commit was read"),
    }
}

#[test]
fn a_commit_comes_in_as_git_stores_it() {
    away_from_the_machine("a_commit_comes_in_as_git_stores_it", || {
        let tmp = repository();
        put_all(tmp.path(), &[(".skepignore", "*.txt\n"), ("a.txt", "a\n"), ("d/b.txt", "b\n"), ("d/run", "#!\n")]);
        put(tmp.path(), "long", "l\n".repeat(5 << 20));
        fs::set_permissions(tmp.path().join("d/run"), Permissions::from_mode(0o755)).expect("a mode is set");
        symlink("a.txt", tmp.path().join("link")).expect("a symlink");
        let id = commit_all(tmp.path());
        put_all(tmp.path(), &[("d/run", "dirty\n"), ("new", "n"), (".skepignore", "")]);

        let root = fs::canonicalize(tmp.path()).expect("the root's own path");
        let source = commit::read(tmp.path(), "HEAD", &no_rule()).expect("the commit is read");
        assert_eq!(paths(&source), [".skepignore", "d/run", "link", "long"], "its own `.skepignore` is gone by, as a folder's is");
        assert_eq!(why(&source, "d/b.txt"), &Why::Ignored(IgnoredBy { file: b".skepignore".to_vec(), line: 1, pattern: b"*.txt".to_vec() }));
        assert_eq!(source.entries.iter().map(|entry| entry.mode()).collect::<Vec<u32>>(), [0o100_644, 0o100_755, 0o120_000, 0o100_644]);
        assert_eq!(id_at(&source, "d/run"), blob_id(Format::Sha1, b"#!\n"));
        assert_eq!(source.entries[3].size(), 10 << 20, "one past what is held comes in as a stream");
        let commit = commit_of(&source);
        assert_eq!((&commit.commit, &commit.root, commit.skepignore), (&id, &root, true));

        let beneath = commit::read(&tmp.path().join("d"), "HEAD", &no_rule()).expect("the commit is read");
        assert_eq!(beneath, source, "the whole of it, from whichever folder is named");
        let bare = commit::read(&tmp.path().join(".git"), "HEAD", &no_rule()).expect("the commit is read");
        assert_eq!(bare.entries, source.entries);

        assert!(matches!(commit::read(tmp.path(), "nothing", &no_rule()), Err(Refused::NoCommit { .. })));
        assert!(matches!(commit::read(tmp.path(), "--all", &no_rule()), Err(Refused::NoCommit { .. })), "a revision is no option");
        let plain = tempfile::tempdir().expect("a temp dir");
        assert!(matches!(commit::read(plain.path(), "HEAD", &no_rule()), Err(Refused::NoRepository { .. })));
    });
}

/// Of the commits an account holds, a folder in no repository holds none. One whose
/// repository does not read is refused here too, and not only where its files are
/// read: it can break between the two.
#[test]
fn a_folder_in_no_repository_holds_no_commit_and_a_broken_one_is_refused() {
    away_from_the_machine("a_folder_in_no_repository_holds_no_commit_and_a_broken_one_is_refused", || {
        let tmp = repository();
        put(tmp.path(), "a", "a\n");
        let held = BTreeSet::from([commit_all(tmp.path())]);
        let asked = BTreeSet::from_iter(held.iter().cloned().chain(["0".repeat(40)]));
        assert_eq!(commit::holds(tmp.path(), &asked), Ok(held));
        let plain = tempfile::tempdir().expect("a temp dir");
        assert_eq!(commit::holds(plain.path(), &asked), Ok(BTreeSet::new()));
        fs::create_dir(plain.path().join(".git")).expect("a folder");
        assert!(matches!(commit::holds(plain.path(), &asked), Err(refused) if !matches!(refused, Refused::NoRepository { .. })));
    });
}

/// An ignore file of a commit that is a symlink is not followed, and what gets past
/// that is a new commit: nothing of a commit can be put in another's place.
#[test]
fn a_commit_whose_ignore_file_is_a_symlink_is_refused_with_a_way_past() {
    away_from_the_machine("a_commit_whose_ignore_file_is_a_symlink_is_refused_with_a_way_past", || {
        let tmp = repository();
        put_all(tmp.path(), &[("a", "a\n"), ("rules", "a\n")]);
        symlink("rules", tmp.path().join(".skepignore")).expect("a symlink");
        commit_all(tmp.path());
        let refused = commit::read(tmp.path(), "HEAD", &no_rule()).expect_err("it is not followed");
        assert_eq!(refused, Refused::LinkedList { path: b".skepignore".to_vec() });
        let said = refused.to_string();
        assert!(said.contains("by a commit, and import that commit") && !said.contains("take it out of the folder"), "{said}");
        fs::remove_file(tmp.path().join(".skepignore")).expect("the symlink goes");
        put(tmp.path(), ".skepignore", "a\n");
        commit_all(tmp.path());
        assert_eq!(paths(&commit::read(tmp.path(), "HEAD", &no_rule()).expect("it is read")), [".skepignore", "rules"]);
    });
}

#[test]
fn the_ref_a_revision_came_through_is_a_branchs_alone() {
    away_from_the_machine("the_ref_a_revision_came_through_is_a_branchs_alone", || {
        let tmp = repository();
        put(tmp.path(), "a", "a");
        let id = commit_all(tmp.path());
        git(tmp.path(), &["tag", "light"]);
        git(tmp.path(), &["tag", "-a", "noted", "-m", "a tag"]);
        let reference = |revision: &str| commit_of(&commit::read(tmp.path(), revision, &no_rule()).expect("the commit is read")).reference.clone();
        let main = Some(b"refs/heads/main".to_vec());
        assert_eq!([reference("main"), reference("HEAD")], [main.clone(), main]);
        for none in ["light", "noted", &id, "HEAD~0", "main^{commit}"] {
            assert_eq!(reference(none), None, "{none}");
        }
        git(tmp.path(), &["checkout", "-q", "--detach"]);
        assert_eq!(reference("HEAD"), None, "on no branch");
        assert_eq!(head_of(&folder::read(tmp.path(), &no_rule()).expect("the working tree is read")).reference, None);
    });
}

#[test]
fn a_commit_and_its_clean_checkout_give_the_same_files() {
    away_from_the_machine("a_commit_and_its_clean_checkout_give_the_same_files", || {
        let tmp = repository();
        put_all(tmp.path(), &[("a", "a\n"), ("d/run", "#!\n"), ("group", "g\n"), ("é", "e\n")]);
        for (path, mode) in [("d/run", 0o755), ("group", 0o641)] {
            fs::set_permissions(tmp.path().join(path), Permissions::from_mode(mode)).expect("a mode is set");
        }
        symlink("d/run", tmp.path().join("link")).expect("a symlink");
        commit_all(tmp.path());
        let commit = commit::read(tmp.path(), "HEAD", &no_rule()).expect("the commit is read");
        // A commit's files stand on no disk, which has said nothing of them.
        let unseen = |entry: Entry| Entry { seen: None, ..entry };
        let entries = || folder::read(tmp.path(), &no_rule()).expect("the working tree is read").entries.into_iter().map(unseen).collect::<Vec<Entry>>();
        assert_eq!(entries(), commit.entries, "one bit of a group's makes no file executable");

        // Where the disk's modes are not trusted the index's are taken.
        git(tmp.path(), &["config", "core.fileMode", "false"]);
        fs::set_permissions(tmp.path().join("a"), Permissions::from_mode(0o755)).expect("a mode is set");
        fs::set_permissions(tmp.path().join("d/run"), Permissions::from_mode(0o644)).expect("a mode is set");
        assert_eq!(entries(), commit.entries);
        // And where it holds no symlinks, a tracked one is a file of its target.
        git(tmp.path(), &["config", "core.symlinks", "false"]);
        fs::remove_file(tmp.path().join("link")).expect("the symlink goes");
        put(tmp.path(), "link", "d/run");
        assert_eq!(entries(), commit.entries);
    });
}

#[test]
fn nothing_is_fetched_into_a_partial_clone() {
    away_from_the_machine("nothing_is_fetched_into_a_partial_clone", || {
        let origin = repository();
        put(origin.path(), "a", "the bytes\n");
        git(origin.path(), &["config", "uploadpack.allowFilter", "true"]);
        git(origin.path(), &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        commit_all(origin.path());
        let tmp = tempfile::tempdir().expect("a temp dir");
        let clone = tmp.path().join("clone");
        let from = format!("file://{}", origin.path().display());
        git(tmp.path(), &["clone", "-q", "--no-checkout", "--filter=blob:none", &from, clone.to_str().expect("a text path")]);
        let id = blob_id(Format::Sha1, b"the bytes\n");
        let lacks = || git(&clone, &["rev-list", "--objects", "--missing=print", "HEAD"]).contains(&format!("?{id}"));
        assert!(lacks(), "the clone was made without it");
        match commit::read(&clone, "HEAD", &no_rule()) {
            // The id of what it holds is told to nobody: it may hold a secret.
            Err(refused @ Refused::Lacking { partial: true, .. }) => assert!(matches!(&refused, Refused::Lacking { paths, .. } if *paths == bytes(&["a"])) && !refused.to_string().contains(&id), "{refused}"),
            other => panic!("the object is lacking, and not {other:?}"),
        }
        assert!(lacks(), "and is lacking still");
    });
}

#[test]
fn an_older_git_may_fetch_into_a_partial_clone() {
    for (version, may) in [(Some("2.44.9"), true), (Some("1.99.0"), true), (None, true), (Some("2.45.0"), false), (Some("3.0"), false)] {
        assert_eq!(may_fetch(true, version), may, "{version:?}");
        assert!(!may_fetch(false, version), "a whole repository lacks nothing");
    }
    assert_eq!(version_in(b"git version 2.54.0 (Apple Git-157)\n").as_deref(), Some("2.54.0"));
    assert_eq!(version_in(b"git version 2.45.0.windows.1\n").as_deref(), Some("2.45.0"));
    assert_eq!(version_in(b"git version 2.45.0-rc1\n").as_deref(), Some("2.45.0"));
    assert_eq!(version_in(b"another program\n"), None);
}

// ── the arms, and their counts ────────────────────────────────────────────

/// Commits a tree of these entries, each a mode, a path and its bytes, with no
/// file on the disk: no disk holds every one of them.
fn commit_of_entries(at: &Path, entries: &[(&str, &[u8], &[u8])]) {
    let mut index = Vec::new();
    for (mode, path, bytes) in entries {
        let id = if *mode == "160000" { "1".repeat(40) } else { String::from_utf8(fed(at, &["hash-object", "-w", "--stdin"], bytes)).expect("an id") };
        index.extend([format!("{mode} {}\t", id.trim()).as_bytes(), path, b"\0"].concat());
    }
    fed(at, &["update-index", "-z", "--index-info"], &index);
    git(at, &["commit", "-q", "-m", "a commit"]);
}

#[test]
fn each_path_left_out_is_counted_once_under_its_first_arm() {
    away_from_the_machine("each_path_left_out_is_counted_once_under_its_first_arm", || {
        // One pattern that would take each of them, so that only the first arm
        // counts it.
        let rule = Rule::new(vec![b"out*".to_vec(), b"*.git*".to_vec(), b".skep".to_vec(), b".skep-folder".to_vec(), b"outer".to_vec()], Vec::new(), 100).expect("each is a pattern");
        let files = [("a", "a"), ("out", "o"), ("outer/x", "x"), ("outer/y", "y"), ("ign", "i"), ("ignored/x", "x"), ("ignored/y", "y"), (".skep-folder/r", "r"), ("deep/er/still/.skep-folder/r", "r"), ("deep/er/still/.skep-folder/s/t", "t"), (".skep/keys/k", "k"), ("deep/.skep/b/c", "c"), (".skepignore", "ign\nignored/\nout\nbig\n!big\n!.skep/\n!.skep-folder/\n")];
        let big = vec![0; 101];
        let counts = [2, 0, 2, 2, 1];

        let plain = tempfile::tempdir().expect("a temp dir");
        let tree = repository();
        for folder in [plain.path(), tree.path()] {
            put_all(folder, &files);
            put(folder, "big", &big);
        }
        // What git leaves out of the working tree, a folder whole and a file
        // by itself, counts beside what `.skepignore` does.
        put(tree.path(), ".git/info/exclude", "/gits/\n*.o\n");
        put_all(tree.path(), &[("gits/x", "x"), ("gits/y", "y"), ("objs/x.o", "x"), ("objs/y.o", "y"), ("out.o", "both")]);
        let plain = folder::read(plain.path(), &rule).expect("a plain folder is read");
        assert_eq!(counted(&plain), counts, "{:?}", arms(&plain));
        assert_eq!(paths(&plain), [".skepignore", "a"]);
        assert_eq!((why(&plain, ".skep-folder"), why(&plain, "deep/er/still/.skep-folder")), (&Why::Skeps, &Why::Skeps));
        assert_eq!((why(&plain, ".skep"), why(&plain, "deep/.skep")), (&Why::KeyStore, &Why::KeyStore));
        let read = folder::read(tree.path(), &rule).expect("a working tree is read");
        assert_eq!(counted(&read), [2, 0, 3, 5, 1], "{:?}", arms(&read));
        assert_eq!(paths(&read), paths(&plain));

        // At a commit each path is one, and its `.skepignore` alone is gone by.
        git(tree.path(), &["add", "-A"]);
        let commit = { git(tree.path(), &["commit", "-q", "-m", "a commit"]); commit::read(tree.path(), "HEAD", &rule).expect("the commit is read") };
        assert_eq!(counted(&commit), [2, 0, 3, 3, 1], "{:?}", arms(&commit));
        assert_eq!(paths(&commit), paths(&plain));
        assert_eq!((why(&commit, ".skep-folder"), why(&commit, "deep/er/still/.skep-folder")), (&Why::Skeps, &Why::Skeps));
        assert_eq!((why(&commit, ".skep"), why(&commit, "deep/.skep")), (&Why::KeyStore, &Why::KeyStore));
        assert_eq!(why(&commit, "outer/x"), &Why::Excluded { pattern: b"outer".to_vec() }, "the last pattern that takes the topmost folder");
    });
}

/// THE MAC'S OWN `.DS_Store` STAYS OUT OF A FOLDER, at any depth, whatever a line takes
/// back, and is told. One that the commit of HEAD holds comes in, so that a clean checkout
/// is its commit; one that git tracks and no commit holds does not. At a commit it comes in
/// as git holds it.
#[test]
fn finders_own_file_stays_out_of_a_folder_and_not_of_a_commit() {
    away_from_the_machine("finders_own_file_stays_out_of_a_folder_and_not_of_a_commit", || {
        let files = [("a", "a"), (".DS_Store", "\0one"), ("d/.DS_Store", "\0two"), ("d/b", "b"), ("my.DS_Store", "mine"), (".skepignore", "!.DS_Store\n")];
        let plain = tempfile::tempdir().expect("a temp dir");
        put_all(plain.path(), &files);
        let read = folder::read(plain.path(), &no_rule()).expect("a plain folder is read");
        assert_eq!(paths(&read), [".skepignore", "a", "d/b", "my.DS_Store"]);
        assert_eq!((why(&read, ".DS_Store"), why(&read, "d/.DS_Store")), (&Why::Finders, &Why::Finders));
        assert_eq!(Arms::of(&read.left_out), Arms { kind: true, ..Arms::default() });
        // One that a pattern takes is told by it, and a folder of that name is no file.
        let read = folder::read(plain.path(), &excluding(&["/.DS_Store"])).expect("it is read");
        assert!(matches!(why(&read, ".DS_Store"), Why::Excluded { .. }));
        put(plain.path(), "e/.DS_Store/c", "c");
        assert!(paths(&folder::read(plain.path(), &no_rule()).expect("it is read")).contains(&"e/.DS_Store/c"));

        let tree = repository();
        put_all(tree.path(), &[("a", "a"), ("d/.DS_Store", "\0two")]);
        git(tree.path(), &["add", "-A"]);
        git(tree.path(), &["commit", "-q", "-m", "a commit"]);
        put(tree.path(), ".DS_Store", "\0one");
        let whole = |read: &Source| head_of(read).whole;
        for (stands, staged) in [("one beside git", false), ("one that git tracks and no commit holds", true)] {
            if staged {
                git(tree.path(), &["add", "-f", ".DS_Store"]);
            }
            let read = folder::read(tree.path(), &no_rule()).expect("a working tree is read");
            assert_eq!((paths(&read), why(&read, ".DS_Store"), whole(&read)), (vec!["a", "d/.DS_Store"], &Why::Finders, true), "{stands}");
        }
        let commit = commit::read(tree.path(), "HEAD", &no_rule()).expect("the commit is read");
        assert_eq!((paths(&commit), commit.left_out.len()), (vec!["a", "d/.DS_Store"], 0));
    });
}

#[test]
fn what_no_tree_holds_is_left_out_by_its_name_or_its_kind() {
    away_from_the_machine("what_no_tree_holds_is_left_out_by_its_name_or_its_kind", || {
        let tmp = repository();
        let long = vec![b'l'; 4096];
        commit_of_entries(tmp.path(), &[
            ("100644", b"a", b"a"),
            ("100644", b"\xff", b"not UTF-8"),
            ("160000", b"module", b""),
            ("120000", b"empty", b""),
            ("120000", b"nul", b"a\0b"),
            ("120000", b"long", &long),
            ("120000", b"most", &long[1..]),
        ]);
        let rule = excluding(&["module", "empty", "nul", "long"]);
        let commit = commit::read(tmp.path(), "HEAD", &rule).expect("the commit is read");
        assert_eq!(paths(&commit), ["a", "most"]);
        assert_eq!((counted(&commit), Arms::of(&commit.left_out)), ([1, 4, 0, 0, 0], Arms { path: true, kind: true, ..Arms::default() }), "the kind stands ahead of the pattern");
        assert_eq!(why(&commit, "module"), &Why::Gitlink);
        for (path, fault) in [("empty", TargetFault::Empty), ("nul", TargetFault::Nul), ("long", TargetFault::Long)] {
            assert_eq!(why(&commit, path), &Why::Target(fault));
        }

        // Of a plain folder: one that holds nothing, and a repository in it.
        let plain = tempfile::tempdir().expect("a temp dir");
        put_all(plain.path(), &[("a", "a"), ("nest/.git/config", "c"), ("nest/.git/info/exclude", "e"), ("nest/x", "x"), ("link/.git", "gitdir: x")]);
        fs::create_dir_all(plain.path().join("void/inner")).expect("two folders");
        let source = folder::read(plain.path(), &excluding(&["inner"])).expect("a plain folder is read");
        assert_eq!(paths(&source), ["a", "nest/x"]);
        assert_eq!(arms(&source), [("link/.git".to_string(), Some(Arm::Path)), ("nest/.git".to_string(), Some(Arm::Path)), ("void/inner".to_string(), Some(Arm::Kind))]);
        assert_eq!(folder_of(&source).nested, bytes(&["link", "nest"]));

        // Of a working tree: a repository it does not track, a submodule.
        let tree = repository();
        put(tree.path(), "a", "a");
        fs::create_dir(tree.path().join("nest")).expect("a folder");
        git(&tree.path().join("nest"), &["init", "-q"]);
        put(tree.path(), "nest/x", "x");
        git(tree.path(), &["update-index", "--add", "--cacheinfo", &format!("160000,{},module", "1".repeat(40))]);
        let source = folder::read(tree.path(), &no_rule()).expect("a working tree is read");
        assert_eq!((paths(&source), why(&source, "nest"), why(&source, "module")), (vec!["a"], &Why::Nested, &Why::Gitlink));
    });
}

/// The folder is one of the repository's own, and then one that the
/// repository ignores, which is read as a plain one.
#[test]
fn a_skepignore_above_the_folder_leaves_out_as_one_inside_it_does() {
    away_from_the_machine("a_skepignore_above_the_folder_leaves_out_as_one_inside_it_does", || {
        for ignored in ["", "a/\n"] {
            let tmp = repository();
            put_all(tmp.path(), &[(".gitignore", ignored), (".skepignore", "*.key\n*.pem\n/a/sub/only\n"), ("a/.skepignore", "\n!open.pem\n")]);
            put_all(tmp.path(), &[("a/sub/x", "x"), ("a/sub/my.key", "k"), ("a/sub/d/deep.key", "k"), ("a/sub/one.pem", "p"), ("a/sub/open.pem", "p"), ("a/sub/only", "o")]);
            let source = folder::read(&tmp.path().join("a/sub"), &no_rule()).expect("the folder is read");
            assert_eq!(matches!(folder_of(&source).by, By::Git(_)), ignored.is_empty(), "read as {:?}", folder_of(&source).by);
            assert_eq!(paths(&source), ["open.pem", "x"], "ignored by {ignored:?}");
            for (path, line, pattern) in [("my.key", 1, "*.key"), ("d/deep.key", 1, "*.key"), ("one.pem", 2, "*.pem"), ("only", 3, "/a/sub/only")] {
                assert_eq!(why(&source, path), &Why::Ignored(IgnoredBy { file: b"../../.skepignore".to_vec(), line, pattern: pattern.as_bytes().to_vec() }), "{path}");
            }

            // The deeper file of one name decides, the folder's own the first.
            put(tmp.path(), "a/sub/.skepignore", "!my.key\n");
            let source = folder::read(&tmp.path().join("a/sub"), &no_rule()).expect("the folder is read");
            assert_eq!(paths(&source), [".skepignore", "my.key", "open.pem", "x"], "ignored by {ignored:?}");

            // One that no read can follow keeps nothing out unsaid.
            fs::remove_file(tmp.path().join("a/.skepignore")).expect("the file goes");
            symlink("../.skepignore", tmp.path().join("a/.skepignore")).expect("a symlink");
            let refused = folder::read(&tmp.path().join("a/sub"), &no_rule()).expect_err("an ignore file that is a symlink is not followed");
            assert!(matches!(&refused, Refused::Unread { paths } if paths[0].0 == b"../.skepignore"), "{refused:?}");

            // One that leaves out the folder itself is told, and no empty
            // import made of it.
            fs::remove_file(tmp.path().join("a/.skepignore")).expect("the symlink goes");
            put(tmp.path(), ".skepignore", "\nsub/\n");
            let refused = folder::read(&tmp.path().join("a/sub"), &no_rule()).expect_err("the folder is left out");
            let line = IgnoredBy { file: b"../../.skepignore".to_vec(), line: 2, pattern: b"sub/".to_vec() };
            assert_eq!(refused, Refused::LeftOut { path: fs::canonicalize(tmp.path().join("a/sub")).expect("the folder's own path"), line });
        }
    });
}

#[test]
fn a_git_directorys_shape_is_one_row_wherever_it_stands() {
    away_from_the_machine("a_git_directorys_shape_is_one_row_wherever_it_stands", || {
        let one_row = |at: &Path, kept: &[&str], what: &str| {
            let source = folder::read(at, &no_rule()).expect("the folder is read");
            assert_eq!((paths(&source), arms(&source)), (kept.to_vec(), vec![("inner/store.git".to_string(), Some(Arm::Kind))]), "{what}");
            assert_eq!((source.left_out[0].folder, &source.left_out[0].why), (true, &Why::GitDirectory), "{what}");
        };
        let made = |at: &Path| {
            put_all(at, &[("a", "a"), ("inner/b", "b")]);
            git(at, &["init", "-q", "--bare", "inner/store.git"]);
        };
        let (plain, tree) = (tempfile::tempdir().expect("a temp dir"), repository());
        for (at, what) in [(plain.path(), "a plain folder"), (tree.path(), "among untracked files")] {
            made(at);
            one_row(at, &["a", "inner/b"], what);
        }
        for at in [plain.path(), tree.path()] {
            put_all(at, &[(".gitignore", "store.git/\n"), (".skepignore", "!inner/store.git/\n")]);
            one_row(at, &[".gitignore", ".skepignore", "a", "inner/b"], "a line that would take it back in");
        }
        // The files in it one by one are no way in either.
        put_all(tree.path(), &[(".gitignore", "config\ndescription\n"), (".skepignore", "!config\n!description\n")]);
        one_row(tree.path(), &[".gitignore", ".skepignore", "a", "inner/b"], "a line that would take a file of it back in");

        // What git tracks comes in as git holds it, and the rest stays out.
        git(tree.path(), &["add", "-f", "inner/store.git/HEAD"]);
        let source = folder::read(tree.path(), &no_rule()).expect("the folder is read");
        assert_eq!(paths(&source), [".gitignore", ".skepignore", "a", "inner/b", "inner/store.git/HEAD"]);
        assert!(source.left_out.iter().all(|left| !left.folder && left.path.starts_with(b"inner/store.git/")), "a folder part of which comes in is not left out whole: {:?}", source.left_out);
    });
}

#[test]
fn one_pattern_leaves_the_same_paths_out_of_a_folder_and_a_commit() {
    away_from_the_machine("one_pattern_leaves_the_same_paths_out_of_a_folder_and_a_commit", || {
        let plain = tempfile::tempdir().expect("a temp dir");
        let tree = repository();
        git(tree.path(), &["config", "core.ignorecase", "true"]);
        for folder in [plain.path(), tree.path()] {
            put_all(folder, &[("a.txt", "a"), ("B.TXT", "b"), ("d/c.txt", "c"), ("d/e", "e"), ("tmp/x", "x"), ("tmp/y", "y")]);
        }
        commit_all(tree.path());
        for (patterns, kept) in [
            (&["*.txt"][..], &["B.TXT", "d/e", "tmp/x", "tmp/y"][..]),
            (&["*.txt  "], &["B.TXT", "d/e", "tmp/x", "tmp/y"]),
            (&["*", "!a.txt"], &["a.txt"]),
            (&["!a.txt", "a.txt"], &["B.TXT", "d/c.txt", "d/e", "tmp/x", "tmp/y"]),
            (&["tmp", "!tmp/x"], &["B.TXT", "a.txt", "d/c.txt", "d/e"]),
            (&["/d/*", "!/d/e"], &["B.TXT", "a.txt", "d/e", "tmp/x", "tmp/y"]),
        ] {
            let rule = excluding(patterns);
            for source in [folder::read(plain.path(), &rule), folder::read(tree.path(), &rule), commit::read(tree.path(), "HEAD", &rule)] {
                assert_eq!(paths(&source.expect("each is read")), kept, "{patterns:?}");
            }
        }
    });
}

#[test]
fn a_binary_past_the_cap_leaves_the_rest_to_come_in() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    put(tmp.path(), "at", vec![0; 50]);
    put(tmp.path(), "past", vec![0; 51]);
    put(tmp.path(), "text", "t".repeat(51));
    let source = folder::read(tmp.path(), &rule_of(50)).expect("the folder is read");
    assert_eq!(paths(&source), ["at", "text"]);
    assert_eq!(source.left_out, [LeftOut { path: b"past".to_vec(), folder: false, why: Why::PastCap { size: 51, cap: 50 } }]);
}

// ── what the folder is ────────────────────────────────────────────────────

#[test]
fn a_folder_of_a_repository_is_read_as_what_git_says_it_is() {
    away_from_the_machine("a_folder_of_a_repository_is_read_as_what_git_says_it_is", || {
        let tmp = repository();
        put_all(tmp.path(), &[(".gitignore", "*.log\nbuild/\n"), ("a", "a"), ("d/b", "b"), ("d/run.log", "r")]);
        commit_all(tmp.path());
        put_all(tmp.path(), &[("d/new", "n"), ("build/out/x", "x"), ("build/out/run.log", "r"), ("build/out/.gitignore", "*.tmp\n"), ("build/out/y.tmp", "y")]);

        let part = folder::read(&tmp.path().join("d"), &no_rule()).expect("a folder beneath the root is read");
        assert_eq!((paths(&part), &tree_of(&part).prefix[..]), (vec!["b", "new"], &b"d"[..]));
        assert_eq!((head_of(&part).changed.len(), &head_of(&part).new.every, tree_of(&part).absent.len()), (0, &bytes(&["new"]), 0));
        assert_eq!(why(&part, "run.log"), &Why::Ignored(IgnoredBy { file: b".gitignore".to_vec(), line: 1, pattern: b"*.log".to_vec() }));

        // One the repository ignores is read by the files in it, and git's own
        // line for it is told.
        let ignored = folder::read(&tmp.path().join("build/out"), &no_rule()).expect("an ignored folder is read");
        assert_eq!(paths(&ignored), [".gitignore", "run.log", "x"]);
        assert_eq!(folder_of(&ignored).by, By::ItsFilesIgnored { root: fs::canonicalize(tmp.path()).expect("the root"), line: IgnoredBy { file: b".gitignore".to_vec(), line: 2, pattern: b"build/".to_vec() } });
        // But where git tracks a file of it, the set is git's.
        git(tmp.path(), &["add", "-f", "build/out/x"]);
        assert_eq!(paths(&folder::read(&tmp.path().join("build/out"), &no_rule()).expect("a folder git tracks a file of")), ["x"]);

        let bare = tempfile::tempdir().expect("a temp dir");
        git(bare.path(), &["init", "-q", "--bare"]);
        for at in [bare.path().to_path_buf(), bare.path().join("hooks"), tmp.path().join(".git"), tmp.path().join(".git/refs")] {
            let refused = folder::read(&at, &no_rule()).expect_err("a git directory is no folder of files");
            assert_eq!(refused, Refused::GitDirectory { path: fs::canonicalize(&at).expect("the folder's own path") });
            assert!(refused.to_string().contains("`--git HEAD`"), "{refused}");
        }

        // A symlink into a repository is that repository.
        let elsewhere = tempfile::tempdir().expect("a temp dir");
        put(tmp.path(), ".git/info/exclude", "new\n");
        symlink(tmp.path().join("d"), elsewhere.path().join("link")).expect("a symlink");
        assert_eq!(paths(&folder::read(&elsewhere.path().join("link"), &no_rule()).expect("the folder is read")), ["b"]);
    });
}

/// Every way git fails where a repository stands. Each refuses with what was
/// found and with git's words, and none is read as a plain folder.
#[test]
fn no_failure_of_git_is_a_plain_folder() {
    const NAME: &str = "no_failure_of_git_is_a_plain_folder";
    if let Some(given) = std::env::var_os(CHILD) {
        let given = given.into_string().expect("the parent's lines are text");
        let (path, found) = given.split_once('\n').expect("two lines");
        match folder::read(Path::new(path), &no_rule()) {
            Err(refused @ Refused::Git { .. }) => {
                let Refused::Git { found: at, failure, theirs: None } = &refused else { unreachable!() };
                assert_eq!(at, Path::new(found));
                assert!(refused.to_string().contains(found) && refused.to_string().contains(&failure.to_string()), "{refused}");
            }
            other => panic!("git's failure refuses, and not {other:?}"),
        }
        return println!("{HELD}");
    }
    let made = |make: &dyn Fn(&Path)| {
        let tmp = repository();
        put(tmp.path(), "a", "a");
        make(tmp.path());
        tmp
    };
    let refused = |what: &str, at: &Path, found: &Path, exports: &[(&str, &str)]| {
        let real = |path: &Path| fs::canonicalize(path).unwrap_or_else(|e| panic!("{what}: {e}")).to_str().expect("a text path").to_string();
        let found = found.parent().map(|above| Path::new(&real(above)).join(found.file_name().expect("a name"))).expect("a folder above");
        in_a_child(NAME, &format!("{}\n{}", real(at), found.display()), exports);
    };
    let emptied = |at: &Path| {
        fs::remove_dir_all(at.join(".git")).expect("the repository goes");
        fs::create_dir(at.join(".git")).expect("an empty folder");
    };
    for (what, make) in [
        ("an empty .git", &emptied as &dyn Fn(&Path)),
        ("one with no HEAD", &|at| fs::remove_file(at.join(".git/HEAD")).expect("HEAD goes")),
        ("one that may not be opened", &|at| fs::set_permissions(at.join(".git"), Permissions::from_mode(0o000)).expect("no rights")),
        ("a gitfile that points nowhere", &|at| {
            fs::remove_dir_all(at.join(".git")).expect("the repository goes");
            put(at, ".git", "gitdir: /nowhere/at/all\n");
        }),
        ("a format git does not know", &|at| drop(git(at, &["config", "core.repositoryformatversion", "9"]))),
        ("an extension git does not know", &|at| drop((git(at, &["config", "core.repositoryformatversion", "1"]), git(at, &["config", "extensions.nothingKnown", "true"])))),
        ("a config that does not parse", &|at| put(at, ".git/config", "[core\n")),
    ] {
        let tmp = made(make);
        refused(what, tmp.path(), &tmp.path().join(".git"), &[]);
        let _ = fs::set_permissions(tmp.path().join(".git"), Permissions::from_mode(0o755));
    }
    let tmp = made(&|at| put(at, "d/b", "b"));
    let root = fs::canonicalize(tmp.path()).expect("the root's own path");
    refused("a ceiling at the root", &tmp.path().join("d"), &tmp.path().join(".git"), &[("GIT_CEILING_DIRECTORIES", root.to_str().expect("a text path"))]);
    refused("another owner's", tmp.path(), &tmp.path().join(".git"), &[("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")]);
    refused("a machine with no git", tmp.path(), &tmp.path().join(".git"), &[("PATH", "")]);
    let bare = tempfile::tempdir().expect("a temp dir");
    git(bare.path(), &["init", "-q", "--bare"]);
    refused("a bare one the person's settings bar", bare.path(), bare.path(), &[("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "safe.bareRepository"), ("GIT_CONFIG_VALUE_0", "explicit")]);
}

/// A `.git` that git passes over, going on to a repository above, is a failure
/// too: the lists of the one found are not gone by.
#[test]
fn a_repository_git_passes_over_is_not_read_by_the_one_above() {
    away_from_the_machine("a_repository_git_passes_over_is_not_read_by_the_one_above", || {
        let tmp = repository();
        put_all(tmp.path(), &[("inner/secret", "s"), ("shaped/HEAD", "no ref"), ("shaped/a", "a")]);
        for folder in ["inner/.git", "shaped/objects", "shaped/refs"] {
            fs::create_dir(tmp.path().join(folder)).expect("a folder");
        }
        let root = fs::canonicalize(tmp.path()).expect("the root's own path");
        for (folder, found) in [("inner", root.join("inner/.git")), ("shaped", root.join("shaped"))] {
            assert_eq!(folder::read(&tmp.path().join(folder), &no_rule()), Err(Refused::Other { found, root: root.clone() }));
        }
    });
}

/// A repository whose own settings say that its files stand elsewhere would
/// have them read by no list of its own.
#[test]
fn a_repository_whose_files_stand_elsewhere_is_refused_with_both_folders() {
    away_from_the_machine("a_repository_whose_files_stand_elsewhere_is_refused_with_both_folders", || {
        let (tmp, elsewhere) = (repository(), tempfile::tempdir().expect("a temp dir"));
        put_all(tmp.path(), &[("a", "a"), ("sub/b", "b")]);
        let real = |path: &Path| fs::canonicalize(path).expect("the folder's own path");
        for (named, what) in [(elsewhere.path(), "another folder"), (tmp.path().parent().expect("a folder above"), "one above"), (&tmp.path().join("sub"), "one beneath")] {
            git(tmp.path(), &["config", "core.worktree", named.to_str().expect("a text path")]);
            for at in [tmp.path().to_path_buf(), tmp.path().join("sub")] {
                let refused = folder::read(&at, &no_rule()).expect_err(what);
                assert!(matches!(&refused, Refused::Elsewhere { found, root } if *found == real(tmp.path()).join(".git") && real(root) == real(named)), "{what}: {refused:?}");
                let said = refused.to_string();
                assert!(said.contains(&real(tmp.path()).join(".git").display().to_string()) && said.contains(&real(named).display().to_string()) && said.contains("`core.worktree`"), "{what}: {said}");
            }
        }
        // To whoever reads a commit it is nothing, in the repository or in its
        // git directory, whatever that is called.
        git(tmp.path(), &["config", "--unset", "core.worktree"]);
        git(tmp.path(), &["add", "-A"]);
        git(tmp.path(), &["commit", "-q", "-m", "one"]);
        git(tmp.path(), &["config", "core.worktree", elsewhere.path().to_str().expect("a text path")]);
        let apart = tempfile::tempdir().expect("a temp dir");
        let moved = apart.path().join("kept-apart");
        fs::rename(tmp.path().join(".git"), &moved).expect("it is moved");
        assert_eq!(paths(&commit::read(&moved, "HEAD", &no_rule()).expect("the commit is read")), ["a", "sub/b"]);
        fs::rename(&moved, tmp.path().join(".git")).expect("it is moved back");
        assert_eq!(paths(&commit::read(tmp.path(), "HEAD", &no_rule()).expect("the commit is read")), ["a", "sub/b"]);
        // One that names the folder it stands in changes nothing.
        git(tmp.path(), &["config", "core.worktree", ".."]);
        assert_eq!(paths(&folder::read(tmp.path(), &no_rule()).expect("the folder is read")), ["a", "sub/b"]);
    });
}

#[test]
fn a_look_that_fails_is_no_plain_folder() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let folder = tmp.path().join("listed");
    fs::create_dir(&folder).expect("a folder");
    let real = fs::canonicalize(&folder).expect("the folder's own path");
    fs::set_permissions(&folder, Permissions::from_mode(0o400)).expect("it may be listed, and not searched");
    let refused = folder::read(&folder, &no_rule()).expect_err("whether a repository stands there is not known");
    fs::set_permissions(&folder, Permissions::from_mode(0o755)).expect("the rights come back");
    assert!(matches!(&refused, Refused::Look { at, .. } if *at == real.join(".git")), "{refused:?}");

    // One above it that may not be searched hides the folder itself.
    fs::create_dir(folder.join("inner")).expect("a folder");
    let barred = Barred::at(folder.clone());
    assert!(matches!(folder::read(&folder.join("inner"), &no_rule()), Err(Refused::NoFolder { .. })));
    drop(barred);
    put(tmp.path(), "file", "f");
    for none in ["file", "nothing"] {
        assert!(matches!(folder::read(&tmp.path().join(none), &no_rule()), Err(Refused::NoFolder { .. })), "{none}");
    }
}

#[test]
fn a_name_is_shown_as_its_text_and_escaped_where_it_could_pass_for_another() {
    for (name, shows) in [
        (&b""[..], "."),
        (b"src/a b.rs", "src/a b.rs"),
        ("caf\u{e9}".as_bytes(), "caf\u{e9}"),
        (b"a\nb", "a\\nb"),
        (b"a\x1b[2K", "a\\x1b[2K"),
        ("a\u{202e}gpj.sh".as_bytes(), "a\\xe2\\x80\\xaegpj.sh"),
        ("a\u{85}b".as_bytes(), "a\\xc2\\x85b"),
        (b"caf\xe9", "caf\\xe9"),
    ] {
        assert_eq!(super::shown(name), shows, "{name:?}");
    }
}

#[test]
fn a_plain_folder_is_read_with_no_git_on_the_machine() {
    const NAME: &str = "a_plain_folder_is_read_with_no_git_on_the_machine";
    if std::env::var_os(CHILD).is_none() {
        return in_a_child(NAME, "", &[("PATH", "")]);
    }
    let tmp = tempfile::tempdir().expect("a temp dir");
    put_all(tmp.path(), &[("a", "a"), ("d/b", "b"), (".gitignore", "d/\n")]);
    let source = folder::read(tmp.path(), &no_rule()).expect("git is not started");
    assert_eq!((paths(&source), &folder_of(&source).by), (vec![".gitignore", "a"], &By::ItsFiles));
    println!("{HELD}");
}

// ── WHAT THE FOLDER'S OWN RECORD NAMES ────────────────────────────────────

#[test]
fn a_path_the_folders_record_names_stays_though_an_ignore_file_leaves_it_out() {
    away_from_the_machine("a_path_the_folders_record_names_stays_though_an_ignore_file_leaves_it_out", || {
        let named = |paths: &[&str]| Recorded { paths: paths.iter().map(|path| path.as_bytes().to_vec()).collect(), ..Recorded::default() };
        // Each of these came in before the lines that leave it out were
        // written: one by its own name, one beneath a folder.
        let recorded = named(&["notes.log", "out/kept", "out/deep/gone", "out/other/one", "secret.key", "plain"]);
        let made = |at: &Path| {
            put_all(at, &[("plain", "p\n"), ("notes.log", "n\n"), ("other.log", "o\n"), ("out/kept", "k\n"), ("out/new", "x\n"), ("out/other/one", "1\n"), ("secret.key", "s\n")]);
            put(at, ".gitignore", "*.log\nout/\nsecret.key\n");
            put(at, ".skepignore", "*.key\nother/\n");
        };
        let in_git = repository();
        git(in_git.path(), &["commit", "-q", "--allow-empty", "-m", "first"]);
        let plain = tempfile::tempdir().expect("a temp dir");
        for tmp in [&in_git, &plain] {
            made(tmp.path());
            let source = folder::read_recorded(tmp.path(), &no_rule(), &recorded, NO_SECRETS.beside(None)).expect("the folder is read");
            // What a line written for this very act leaves out stays out, in
            // a folder of its own among them, and so does a file the record
            // does not name.
            assert_eq!(paths(&source), [".gitignore", ".skepignore", "notes.log", "out/kept", "plain"]);
            let left: Vec<&[u8]> = source.left_out.iter().map(|left| &left.path[..]).collect();
            assert_eq!(left, [&b"other.log"[..], b"out", b"secret.key"], "the folder is not entered");
            let unnamed = folder::read(tmp.path(), &no_rule()).expect("the folder is read");
            assert_eq!(unnamed.entries.len(), 3, "a folder with no record goes by its ignore files");
        }

        // An `--exclude` speaks of this act too, and a symlink is followed for
        // no path.
        let excluded = folder::read_recorded(plain.path(), &excluding(&["out"]), &recorded, NO_SECRETS.beside(None)).expect("the folder is read");
        assert!(excluded.entries.iter().all(|entry| !entry.path.starts_with("out/")));
        fs::rename(plain.path().join("out"), plain.path().join("moved")).expect("the folder is moved");
        symlink("moved", plain.path().join("out")).expect("a symlink");
        let through = folder::read_recorded(plain.path(), &no_rule(), &recorded, NO_SECRETS.beside(None)).expect("the folder is read");
        assert!(through.entries.iter().all(|entry| !entry.path.starts_with("out/")));
    });
}

/// WHAT AN EXPORT MADE IN THE PROJECT IS ANOTHER TREE'S (TREE-RECORD-1864):
/// left out whole and named, but for what git tracks there. What an import made
/// is walked as any other folder, one whose record does not read is left out,
/// and one that an export did not finish stops the import, unless a line leaves
/// it out. The folder given is read by git's own set whoever made it.
#[test]
fn a_folder_beneath_goes_by_the_act_that_made_it() {
    away_from_the_machine("a_folder_beneath_goes_by_the_act_that_made_it", || {
        let said = |at: &Path| match at.file_name().and_then(|name| name.to_str()) {
            Some("exported") => Within::Exported,
            Some("damaged") => Within::Unread,
            Some("half") => Within::Unfinished { tree: "1.0.1.0.9".into(), at: "1.0.1.0.9.0.2.7".into() },
            _ => Within::Open,
        };
        let recorded = Recorded { paths: BTreeSet::new(), within: &said };
        let read = |at: &Path, rule: &Rule| folder::read_recorded(at, rule, &recorded, NO_SECRETS.beside(None));
        let plain = tempfile::tempdir().expect("a temp dir");
        let in_git = repository();
        put_all(in_git.path(), &[("exported/tracked", "t\n")]);
        commit_all(in_git.path());
        for (tmp, comes_in) in [(&plain, vec!["a", "imported/b"]), (&in_git, vec!["a", "exported/tracked", "imported/b"])] {
            put_all(tmp.path(), &[("a", "a\n"), ("exported/x", "x\n"), ("exported/deep/y", "y\n"), ("damaged/z", "z\n"), ("imported/b", "b\n")]);
            let source = read(tmp.path(), &no_rule()).expect("the folder is read");
            assert_eq!(paths(&source), comes_in);
            let exported = if comes_in.len() == 2 { "exported" } else { "exported/x" };
            assert_eq!((why(&source, exported), why(&source, "damaged")), (&Why::Exported, &Why::RecordUnread));
            // Read by itself its files are git's own set, or its own.
            assert!(!paths(&read(&tmp.path().join("exported"), &no_rule()).expect("the folder itself is read")).is_empty());

            put(tmp.path(), "half/w", "w\n");
            let refused = read(tmp.path(), &no_rule()).expect_err("its files may be of two states");
            assert!(matches!(&refused, Refused::Unfinished { tree, .. } if tree == "1.0.1.0.9"), "{refused:?}");
            assert_eq!(paths(&read(tmp.path(), &excluding(&["half/"])).expect("a pattern leaves it out")), comes_in);
        }
        let sub = read(&in_git.path().join("exported"), &no_rule()).expect("the folder is read");
        assert!(matches!(folder_of(&sub).by, By::Git(_)), "{:?}", folder_of(&sub).by);
    });
}

#[test]
fn an_entry_carries_the_size_and_the_times_from_before_its_read() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    put_all(tmp.path(), &[("a", "one\n")]);
    let source = folder::read(tmp.path(), &no_rule()).expect("the folder is read");
    let before = source.entries[0].seen.expect("a file of a folder").stat;
    assert_eq!(before.size, 4);
    put(tmp.path(), "a", "longer\n");
    let later = folder::read(tmp.path(), &no_rule()).expect("the folder is read").entries[0].seen.expect("a file of a folder").stat;
    assert_eq!((before.size, later.size), (4, 7));
    assert_ne!(before.changed, later.changed);
}
