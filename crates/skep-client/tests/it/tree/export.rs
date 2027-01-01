//! A tree written out of the running board into a folder by
//! `skep_client::tree::export`: a look and a published tree whole; the same
//! folder brought from state to state; what a person changed there meanwhile;
//! a run killed at each of its steps and run again; and each thing that stops
//! one.
//!
//! [`States`] is a published tree of any states a test gives; [`Hooked`] is the
//! system's filesystem with a test's own hand in it at every change a run
//! makes; [`Alters`] is a dialer that gives some answers otherwise than the
//! board did.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::{symlink, MetadataExt};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use skep_client::dial::{DialError, Dialer, Headers, PlainHttp, Request, RequestHead, Response, StreamedResponse};
use skep_client::tree::export::{export, prove, Answer as Ended, At, Ending, Next, Reads, Unattended, Wanted, Where};
use skep_client::tree::typed::Settings;
use skep_client::tree::import::Ending as Imported;
use skep_client::tree::read::Reader;
use skep_client::tree::record::{self, Doing, Filesystem, Kind, MadeBy, Spot, System};
use skep_client::Origin;

mod away;
mod change;
mod kept;
mod killed;
mod outside;
mod steps;

use super::import::beside::each;
use super::import::{all_of, look_at, may_run, no_uploads, of_the_project, passes, project, put, recorded, Bench, Fate, Hand};
use super::*;

// ── a tree of any states ──────────────────────────────────────────────────

/// What a state has at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Is<'i> {
    /// A text.
    Text(&'i str),
    /// A text that may be run.
    Runs(&'i str),
    /// A symlink to this.
    Leads(&'i str),
    /// A file the board keeps whole.
    Stored(&'i [u8]),
    /// The document that stood at that path of the first state that had it,
    /// with this text: a rename.
    Was(&'i str, &'i str),
}

type State<'s> = &'s [(&'s str, Is<'s>)];

/// A published tree of some states, made by hand on a board of its own.
struct States {
    rig: Rig,
    tree: String,
    snapshots: Vec<String>,
}

/// A document of the tree: its address, its versions, and what the last holds.
struct Has {
    document: String,
    versions: u64,
    version: String,
    holds: (String, usize),
}

impl States {
    fn of(states: &[State<'_>]) -> States {
        let rig = Rig::new();
        let tree = rig.document();
        rig.designate(&tree);
        let mut made = States { rig, tree, snapshots: Vec::new() };
        let mut documents: BTreeMap<String, Has> = BTreeMap::new();
        let mut links: BTreeMap<String, String> = BTreeMap::new();
        for (k, state) in states.iter().enumerate() {
            made.lands(k, state, &mut documents, &mut links);
        }
        made
    }

    fn lands(&mut self, k: usize, state: State<'_>, documents: &mut BTreeMap<String, Has>, links: &mut BTreeMap<String, String>) {
        let (rig, tree) = (&self.rig, self.tree.as_str());
        let mut text = String::new();
        for (path, is) in state {
            text += &format!("{path}\n");
            if let Is::Leads(target) = is {
                text += &format!("to {target}\n");
            }
        }
        let act = if k == 0 { statement::ACT_FIRST_IMPORT } else { statement::ACT_COMMIT };
        let left_out = json!([statement::LEFT_OUT_EXCLUDE]);
        let stated = json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: act, statement::COMMIT: format!("{:040x}", k + 1), statement::EXCLUDE: ["*.key"], statement::LEFT_OUT: left_out});
        let said = Said { record: rig.record(&stated, &text), text };
        let line = |words: &str| {
            let at = said.at(&format!("{words}\n"));
            StoredIspan { width: at.width - 1, ..at }
        };
        let mut names: Vec<String> = Vec::new();
        for (path, is) in state {
            if let Is::Leads(target) = is {
                let link = links.entry(format!("{path} -> {target}")).or_insert_with(|| {
                    let to = line(&format!("to {target}"));
                    let to = StoredIspan { first: to.first + 3, width: to.width - 3, ..to };
                    rig.name(meta::symlink(tree, &[line(path)], &[to], None))
                });
                names.push(link.clone());
                continue;
            }
            let (key, holds): (&str, &str) = match is {
                Is::Text(text) | Is::Runs(text) => (path, text),
                Is::Was(first, text) => (first, text),
                Is::Stored(_) => (path, ""),
                Is::Leads(_) => unreachable!("met above"),
            };
            let cell = match is {
                Is::Stored(file) => Some((skep_cell::encode(&Sender::new(rig.board, &rig.bare).and_then(|sender| sender.send(&mut Cursor::new(file), file.len() as u64)).expect("the file sent")), *file)),
                _ => None,
            };
            let holds = cell.as_ref().map_or_else(|| (holds.to_string(), holds.len()), |(cell, _)| (cell.clone(), 1));
            let has = documents.entry(key.to_string()).or_insert_with(|| Has { document: rig.document(), versions: 0, version: String::new(), holds: (String::new(), 0) });
            if has.versions == 0 || has.holds != holds {
                let base = (has.versions > 0).then(|| (has.version.clone(), has.holds.1 as u64));
                let base = base.as_ref().map(|(version, extent)| (version.as_str(), *extent));
                let runs = match &cell {
                    Some((cell, _)) => vec![Run::New { atom: Some(cell), text: "" }],
                    None if holds.0.is_empty() => vec![],
                    None => vec![Run::New { atom: None, text: &holds.0 }],
                };
                let files: Vec<File<'_>> = cell.iter().map(|(_, file)| File::of(file)).collect();
                has.version = rig.version_with(&has.document, base, None, &runs, &files);
                has.versions += 1;
                has.holds = holds.clone();
            }
            names.push(has.version.clone());
            names.push(links.entry(format!("{path} {key}")).or_insert_with(|| rig.name(meta::path(tree, &[line(path)], &has.document, None))).clone());
            if let Is::Runs(_) = is {
                names.push(links.entry(format!("runs {key}")).or_insert_with(|| rig.name(meta::executable(tree, &has.document, None))).clone());
            }
        }
        let before = self.snapshots.last().map(String::as_str);
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let snapshot = rig.names(tree, &[said.whole()], &names, T_SNAPSHOT, before);
        self.snapshots.push(snapshot);
    }

    fn folder(&self, name: &str) -> PathBuf {
        fs::canonicalize(self.rig.dir.path()).expect("the temp dir").join(name)
    }

    /// An export of the `k`th state into `folder`.
    fn at(&self, k: usize, folder: &Path) -> Wanted {
        Wanted { tree: Some(self.tree.clone()), at: At::Snapshot(self.snapshots[k].clone()), change: None, into: Where::Folder(folder.to_path_buf()), settings: Settings::default() }
    }

    /// Exports it as a guest does, whom a published tree is open to.
    fn exports(&self, k: usize, folder: &Path) -> Ended {
        export(self.rig.board, None, &self.at(k, folder), &mut Unattended, &System)
    }

    /// Exports it, and asks that it ended well.
    fn exported(&self, k: usize, folder: &Path) -> Ended {
        let answer = self.exports(k, folder);
        assert!(matches!(answer.ending, Ending::Done | Ending::Unchanged), "{:?}", answer.said);
        answer
    }
}

// ── what stands in a folder ───────────────────────────────────────────────

/// Every file and symlink of a folder but skep's own, with its mode and its
/// bytes or target.
fn on_disk(folder: &Path) -> BTreeMap<String, (String, Vec<u8>)> {
    let mut found = BTreeMap::new();
    for (path, (mode, _, _, _, bytes)) in all_of(folder) {
        let name = path.strip_prefix(folder).expect("beneath it").to_str().expect("text").to_string();
        let row = match mode & 0o170_000 {
            0o040_000 => continue,
            0o120_000 => ("120000".to_string(), fs::read_link(&path).expect("a symlink").to_str().expect("text").as_bytes().to_vec()),
            _ => (if mode & 0o100 != 0 { "100755" } else { "100644" }.to_string(), bytes),
        };
        found.insert(name, row);
    }
    found
}

/// The same of a state.
fn of_state(state: State<'_>) -> BTreeMap<String, (String, Vec<u8>)> {
    let row = |is: &Is<'_>| match is {
        Is::Text(text) | Is::Was(_, text) => ("100644", text.as_bytes().to_vec()),
        Is::Runs(text) => ("100755", text.as_bytes().to_vec()),
        Is::Leads(target) => ("120000", target.as_bytes().to_vec()),
        Is::Stored(file) => ("100644", file.to_vec()),
    };
    state.iter().map(|(path, is)| (path.to_string(), (row(is).0.to_string(), row(is).1))).collect()
}

/// Every folder of a folder that holds nothing, but skep's own.
fn empty_folders(folder: &Path) -> Vec<PathBuf> {
    all_of(folder).into_iter().filter(|(path, (mode, ..))| mode & 0o170_000 == 0o040_000 && fs::read_dir(path).expect("it lists").count() == 0).map(|(path, _)| path).collect()
}

/// The bytes of every file set aside, in order.
fn aside(folder: &Path) -> Vec<Vec<u8>> {
    let aside = folder.join(".skep-folder/aside");
    let mut found = Vec::new();
    for number in fs::read_dir(aside).into_iter().flatten() {
        let number = number.expect("an entry").path();
        for copy in fs::read_dir(&number).into_iter().flatten() {
            let copy = copy.expect("an entry").path();
            found.push(fs::read_link(&copy).map_or_else(|_| fs::read(&copy).expect("it reads"), |target| target.to_str().expect("text").as_bytes().to_vec()));
        }
    }
    found.sort();
    found
}

/// Asks that a folder's record is what its files are: at its state, with none
/// it is going to; an entry for each path and no other; and nothing staged.
fn settled(folder: &Path, snapshot: &str) {
    let record = recorded(folder);
    assert_eq!((record.config.base.map(|base| base.snapshot).as_deref(), record.config.going), (Some(snapshot), None));
    assert!(!folder.join(".skep-folder/staging").exists() && !folder.join(".skep-folder/staged").exists(), "nothing is staged");
    assert!(record.files.is_some(), "the list reads");
}

/// Copies a folder with all that stands in it, skep's own among it.
fn copied(from: &Path, to: &Path) {
    fs::create_dir(to).expect("a new folder");
    for entry in fs::read_dir(from).expect("it lists") {
        let (from, to) = entry.map(|entry| (entry.path(), to.join(entry.file_name()))).expect("an entry");
        let seen = fs::symlink_metadata(&from).expect("it stands");
        if seen.is_dir() {
            copied(&from, &to);
        } else if seen.is_symlink() {
            symlink(fs::read_link(&from).expect("a symlink"), &to).expect("a symlink");
        } else {
            // Its mode goes with it, and its time, so that a look is not told
            // more by the copy than by the first.
            fs::copy(&from, &to).expect("a file");
            fs::File::options().read(true).open(&to).and_then(|file| file.set_modified(seen.modified()?)).expect("its time");
        }
    }
    fs::set_permissions(to, fs::metadata(from).expect("it stands").permissions()).expect("its mode");
}

/// Whether this disk takes two names that differ in case for one.
fn folds_case(at: &Path) -> bool {
    fs::write(at.join("CaSe"), b"").expect("a file");
    let folds = at.join("case").exists();
    fs::remove_file(at.join("CaSe")).expect("the test's own");
    folds
}

// ── a hand in the filesystem ──────────────────────────────────────────────

type Hook<'h> = Box<dyn FnMut(usize, Doing, &Path) -> io::Result<()> + 'h>;

/// The system's own filesystem, with `hook` told of each change first, by its
/// place in the run.
struct Hooked<'h> {
    met: Mutex<(usize, Hook<'h>)>,
}

impl<'h> Hooked<'h> {
    fn by(hook: impl FnMut(usize, Doing, &Path) -> io::Result<()> + 'h) -> Hooked<'h> {
        Hooked { met: Mutex::new((0, Box::new(hook))) }
    }

    fn steps(&self) -> usize {
        self.met.lock().unwrap_or_else(|killed| killed.into_inner()).0
    }
}

impl Filesystem for Hooked<'_> {
    fn before(&self, doing: Doing, path: &Path) -> io::Result<()> {
        let mut met = self.met.lock().expect("no run goes on after it was killed");
        let step = met.0;
        met.0 += 1;
        (met.1)(step, doing, path)
    }
}

/// What a killed run ends with.
struct Killed;

/// Runs an export that is killed before its `step`th change; whether it got so
/// far. Nothing of it runs after that, but that its lock goes with it.
fn killed_at(step: usize, board: &Board, reads: Option<&Reads>, wanted: &Wanted) -> Option<(Doing, PathBuf)> {
    let at = Mutex::new(None);
    let filesystem = Hooked::by(|now, doing, path: &Path| {
        if now == step {
            *at.lock().expect("one run") = Some((doing, path.to_path_buf()));
            resume_unwind(Box::new(Killed));
        }
        Ok(())
    });
    match catch_unwind(AssertUnwindSafe(|| export(board, reads, wanted, &mut Unattended, &filesystem))) {
        Ok(answer) => {
            assert!(matches!(answer.ending, Ending::Done | Ending::Unchanged), "{:?}", answer.said);
            None
        }
        Err(killed) => {
            assert!(killed.is::<Killed>(), "the run failed by itself");
            drop(filesystem);
            Some(at.into_inner().expect("one run").expect("where it was killed"))
        }
    }
}

// ── the first export ──────────────────────────────────────────────────────

/// A look, brought in from a folder and written into a new one, is that folder
/// again: every path, mode, target and byte. The folder is then its working
/// folder, by a record that says so, and nothing of it is owner-only but what
/// skep keeps for itself.
#[test]
fn a_look_is_written_out_as_it_was_brought_in() {
    let bench = Bench::new();
    let source = project(&bench);
    let (look, _) = bench.landed(&look_at(&source));
    let (tree, snapshot) = (look.tree.clone().expect("a tree"), look.snapshot.clone().expect("a state"));
    let folder = source.parent().expect("above it").join("made/out");
    let wanted = Wanted { tree: Some(tree.clone()), at: At::Current, change: None, into: Where::Folder(folder.clone()), settings: Settings::default() };
    let answer = export(&bench.board(), Some(&reads(&bench)), &wanted, &mut Unattended, &System);
    assert_eq!((answer.ending, answer.exit_code(), &answer.next), (Ending::Done, 0, &None), "{:?}", answer.said);
    assert_eq!(on_disk(&folder), of_the_project());
    assert_eq!(on_disk(&folder), on_disk(&source));

    let paths: Vec<String> = of_the_project().into_keys().collect();
    assert_eq!((&answer.written, answer.removed.len(), answer.again.len(), &answer.before), (&paths, 0, 0, &None));
    assert_eq!((answer.tree.as_ref(), answer.published, answer.snapshot.as_ref(), answer.folder.as_ref()), (Some(&tree), Some(false), Some(&snapshot), Some(&folder)));
    // It opens with what the folder is, each thing of it once, that a private
    // tree lies open on a disk among them; and then the state.
    assert!(answer.said[0].starts_with("The folder is output") && answer.said[3].contains(&format!("holds the state {} of the private tree {tree}. Written: 6 paths. Removed: 0 paths.", snapshot.snapshot)), "{:?}", answer.said);
    for says in ["The folder is output", "a look, for reading: no act writes in it", "whoever may read the folder can read the tree's files here"] {
        assert_eq!(answer.said.iter().filter(|line| line.contains(says)).count(), 1, "{says}: {:?}", answer.said);
    }

    let record = recorded(&folder);
    assert_eq!((record.config.tree.as_str(), record.config.principal, record.config.made_by, &record.config.base), (tree.as_str(), Some(1), MadeBy::Export, &Some(snapshot.clone())));
    let entries = record.files.expect("a list");
    assert_eq!(entries.iter().map(|entry| &entry.path).collect::<Vec<_>>(), paths.iter().collect::<Vec<_>>());
    for entry in &entries {
        let (stat, looked) = entry.stat.expect("its figures");
        let seen = fs::symlink_metadata(folder.join(&entry.path)).expect("it stands");
        assert_eq!((stat.size, stat.changed), (seen.size(), (seen.ctime(), seen.ctime_nsec())), "{}: read from the file in its place", entry.path);
        assert!(stat.changed <= looked, "{}: the moment is after the file was put there", entry.path);
        let symlink = matches!(entry.kind, Kind::Symlink { .. });
        assert_eq!((entry.document.is_none(), entry.version.is_none(), entry.at.is_none()), (symlink, true, symlink), "{}", entry.path);
    }
    settled(&folder, &snapshot.snapshot);

    // The person's umask is what is left of a mode, as after a checkout.
    let umask = {
        let made = folder.parent().expect("above it").join("plain");
        fs::write(&made, b"").expect("a file");
        fs::metadata(&made).expect("it stands").mode() & 0o777
    };
    let mode = |path: &str| fs::metadata(folder.join(path)).expect("it stands").mode() & 0o777;
    assert_eq!((mode("a.txt"), mode("logo.png")), (umask, umask));
    assert_eq!(mode("docs"), fs::metadata(folder.parent().expect("above it")).expect("it stands").mode() & 0o777);
    assert_eq!((mode(".skep-folder"), mode(".skep-folder/files"), mode(".skep-folder/config")), (0o700, 0o600, 0o600));

    // The same again reads no file of the board and touches none here.
    let before = all_of(&folder);
    let (wired, went) = bench.wired(passes());
    let again = export(&wired, Some(&reads(&bench)), &Wanted { tree: None, ..wanted }, &mut Unattended, &System);
    assert_eq!((again.ending, again.exit_code(), again.written.len(), &again.before), (Ending::Unchanged, 0, 0, &Some(snapshot)), "{:?}", again.said);
    assert_eq!(all_of(&folder), before);
    let read: Vec<String> = went.lock().unwrap().iter().filter(|went| went.frame["op"] == "retrieve_v" && !went.frame.to_string().contains("1.0.1.0.0") || went.line.contains("/blob")).map(|went| went.frame.to_string()).collect();
    assert!(read.iter().all(|frame| !entries.iter().filter_map(|entry| entry.document.as_ref()).any(|document| frame.contains(&format!("\"{document}\"")))), "no draft is read: {read:?}");
    assert!(!again.said.iter().any(|line| line.contains("whoever may read the folder")), "said once: {:?}", again.said);
}

fn reads(bench: &Bench) -> Reads {
    Reads { token: bench.bare.clone(), principal: 1, account: "1.0.1".to_string() }
}

/// The states most tests go between: what a state may do to a path, each once.
/// A text changes, a file goes, one comes, one is renamed, one may be run, a
/// file gives way to a folder and a folder to a file, a symlink is pointed
/// elsewhere, and a stored file is another.
const FIRST: State<'static> = &[
    (".gitattributes", Is::Text("* text\n")),
    ("changes.txt", Is::Text("one\n")),
    ("deep/er/goes.txt", Is::Text("goes\n")),
    ("empty", Is::Text("")),
    ("file", Is::Text("a file\n")),
    ("folder/a.txt", Is::Text("in a folder\n")),
    ("latest", Is::Leads("changes.txt")),
    ("logo.png", Is::Stored(b"\x89PNG\0one")),
    ("old name.txt", Is::Text("renamed\n")),
    ("run.sh", Is::Text("#!/bin/sh\n")),
    ("stays.txt", Is::Text("stays\n")),
];

const SECOND: State<'static> = &[
    (".gitattributes", Is::Text("* text\n")),
    ("changes.txt", Is::Text("two\n")),
    ("empty", Is::Text("")),
    ("file/b.txt", Is::Text("a folder now\n")),
    ("folder", Is::Text("a file now\n")),
    ("latest", Is::Leads("stays.txt")),
    ("logo.png", Is::Stored(b"\x89PNG\0two")),
    ("new/comes.txt", Is::Text("comes\n")),
    ("new name.txt", Is::Was("old name.txt", "renamed\n")),
    ("run.sh", Is::Runs("#!/bin/sh\n")),
    ("stays.txt", Is::Text("stays\n")),
];

/// One folder is brought to each state in turn, forward and back, and holds
/// exactly it, with no folder left empty; only what differs is written, and the
/// answer names all of that.
#[test]
fn a_folder_goes_from_state_to_state_and_only_what_differs_is_written() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    let first = states.exported(0, &folder);
    assert_eq!((on_disk(&folder), first.published), (of_state(FIRST), Some(true)));
    assert_eq!(recorded(&folder).config.principal, None, "a guest wrote it");
    assert!(first.said.iter().any(|line| line.contains(&format!("This is an older state of {}. The current one is {}.", states.tree, states.snapshots[1]))), "{:?}", first.said);
    // Once each, and compact after that.
    let says = |answer: &Ended, what: &str| answer.said.iter().any(|line| line.contains(what));
    assert!(says(&first, "This state leaves files out, by the rule its record states: those that the patterns given take, *.key.") && says(&first, "Not applied: .gitattributes. Every file stands here as it is stored"), "{:?}", first.said);

    let untouched = |folder: &Path| ["stays.txt", "empty", ".gitattributes"].map(|path| fs::symlink_metadata(folder.join(path)).map(|seen| (seen.ino(), seen.ctime(), seen.ctime_nsec())).expect("it stands"));
    let before = untouched(&folder);
    let second = states.exported(1, &folder);
    assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(SECOND), Vec::<PathBuf>::new()));
    assert_eq!(second.written, ["changes.txt", "file/b.txt", "folder", "latest", "logo.png", "new name.txt", "new/comes.txt", "run.sh"]);
    assert_eq!(second.removed, ["deep/er/goes.txt", "folder/a.txt", "file", "old name.txt"], "the deepest first");
    assert_eq!((second.again.len(), second.kept_files.len(), second.left.len()), (0, 0, 0));
    assert_eq!(second.before.map(|before| before.snapshot).as_ref(), Some(&states.snapshots[0]));
    assert_eq!(untouched(&folder), before, "what is the same is not written");
    assert!(says(&Ended { before: None, ..states.exported(1, &folder) }, "This state leaves files out, by the rule its record states: exclude.") && second.not_applied == [".gitattributes"], "{:?}", second.said);
    settled(&folder, &states.snapshots[1]);
    assert_eq!(recorded(&folder).files.expect("a list").len(), SECOND.len());

    let back = states.exported(0, &folder);
    assert_eq!((on_disk(&folder), empty_folders(&folder), back.ending), (of_state(FIRST), Vec::new(), Ending::Done));
    settled(&folder, &states.snapshots[0]);
}

// ── what a person changed ─────────────────────────────────────────────────

/// Every kind of change a person makes in the folder, before the tree moves on.
fn worked_in(folder: &Path) {
    // In the way of the next state, each: edited, edited though it goes,
    // edited though it is renamed, a mode, a symlink, a file where a folder
    // comes, one of their own where a file comes, and a stored file.
    fs::write(folder.join("changes.txt"), b"mine: changes\n").expect("an edit");
    fs::write(folder.join("deep/er/goes.txt"), b"mine: goes\n").expect("an edit");
    fs::write(folder.join("old name.txt"), b"mine: old name\n").expect("an edit");
    may_run(&folder.join("file"));
    fs::remove_file(folder.join("latest")).expect("a symlink");
    symlink("mine", folder.join("latest")).expect("a symlink");
    fs::write(folder.join("logo.png"), b"mine: logo\0").expect("an edit");
    fs::write(folder.join("new"), b"mine: new\n").expect("a file of theirs");
    // In nobody's way.
    fs::write(folder.join("stays.txt"), b"mine: stays\n").expect("an edit");
    put(&folder.join("notes/own.txt"), b"mine: own\n");
}

/// What a person wrote that stands in the way, as it is set aside.
fn mine() -> Vec<Vec<u8>> {
    let mut mine: Vec<Vec<u8>> = [&b"mine: changes\n"[..], b"mine: goes\n", b"mine: old name\n", b"a file\n", b"mine", b"mine: logo\0", b"mine: new\n"].iter().map(|bytes| bytes.to_vec()).collect();
    mine.sort();
    mine
}

/// The second state in a folder that was [`worked_in`].
fn second_beside_mine() -> BTreeMap<String, (String, Vec<u8>)> {
    let mut holds = of_state(SECOND);
    holds.insert("stays.txt".into(), ("100644".into(), b"mine: stays\n".to_vec()));
    holds.insert("notes/own.txt".into(), ("100644".into(), b"mine: own\n".to_vec()));
    holds
}

/// What stands in the way is moved aside whole, with the version it was made
/// from, and said first; an edit that is in nobody's way stays and is named;
/// and a file that nobody of skep's wrote is not touched. Each copy names what
/// brings it in, or says that this build has nothing that does (TREE-RECORD-1811).
#[test]
fn what_a_person_wrote_is_set_aside_or_left_and_said_first() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let entries = recorded(&folder).files.expect("a list");
    worked_in(&folder);
    let answer = states.exported(1, &folder);
    assert_eq!((on_disk(&folder), aside(&folder)), (second_beside_mine(), mine()), "{:?}", answer.said);
    assert_eq!(answer.left.iter().map(|left| left.path.as_str()).collect::<Vec<_>>(), ["stays.txt"]);
    settled(&folder, &states.snapshots[1]);

    let of = |path: &str| answer.kept_files.iter().find(|row| row.copy.path.as_deref() == Some(path)).unwrap_or_else(|| panic!("{path} is set aside: {:?}", answer.kept_files));
    let made_from = |path: &str| of(path).copy.base.as_ref().map(|made| made.entry.clone());
    for path in ["changes.txt", "deep/er/goes.txt", "old name.txt", "file", "logo.png", "latest"] {
        let base = made_from(path).unwrap_or_else(|| panic!("{path} has a base"));
        let entry = entries.iter().find(|entry| entry.path == path).expect("its entry");
        assert_eq!((&base.document, &base.version, &base.kind, &base.hash), (&entry.document, &entry.version, &entry.kind, &entry.hash), "{path}");
        assert_eq!(base.stat, None, "{path}");
    }
    assert_eq!(made_from("new"), None, "a file of their own was made from nothing");
    assert_eq!(answer.kept_files.len(), 7);

    // A text whose document is gone, or that never had one, comes in under another path; an
    // edit of a file that stands does not, and no line is given for it.
    let acts = |path: &str| of(path).acts.iter().map(|act| act.command.replace(&of(path).copy.at, "COPY")).collect::<Vec<_>>();
    let lacks = |path: &str| of(path).lacks.unwrap_or_default();
    for path in ["changes.txt", "old name.txt"] {
        assert!(acts(path).is_empty() && lacks(path).contains("`skep edit-text` makes one in a change"), "{path}: {:?}", of(path));
    }
    assert!(acts("logo.png").is_empty() && lacks("logo.png").contains("no newer form of such a file"), "{:?}", of("logo.png"));
    assert_eq!(acts("deep/er/goes.txt"), ["mv COPY deep/er/goes-2.txt && skep import deep/er/goes-2.txt"]);
    assert!(acts("file").is_empty() && lacks("file").contains("no file that may be run"), "its document is gone: {:?}", of("file"));
    assert_eq!(acts("new"), ["mv COPY new-2 && skep import new-2"]);
    assert!(acts("latest").is_empty() && lacks("latest").contains("where no symlink of a project points"), "the tree has pointed it elsewhere");
    assert!(of("latest").note.as_ref().is_some_and(|note| note.contains("at stays.txt since it was changes.txt")), "{:?}", of("latest").note);

    // Said first: the seven, then the one left, then the state.
    assert!(answer.said[..7].iter().all(|line| line.starts_with("Set aside: ") && line.contains("the only copy there is") && line.contains("git clean -fdx") && !line.contains("--replace") && !line.contains("skep mv")), "{:?}", answer.said);
    assert!(answer.said[7].starts_with("stays.txt was edited here, and is left as it stands") && answer.said[7].contains("To take it back, move the file out of this folder: the next `skep export`") && answer.said[7].contains("skep edit-text stays.txt") && !answer.said[7].contains("--discard"), "{:?}", answer.said);
    assert!(answer.said[8].contains(", but for the one file named above."), "{:?}", answer.said);

    // Still so at the next one, which changes nothing and names it again; and
    // each copy with it, as one that an earlier run set aside.
    let again = states.exported(1, &folder);
    assert_eq!((again.ending, again.left.len()), (Ending::Unchanged, 1), "{:?}", again.said);
    let named = |answer: &Ended, earlier: bool| answer.kept_files.iter().filter(|row| row.earlier == earlier).map(|row| (row.copy.at.clone(), row.acts.clone())).collect::<BTreeMap<_, _>>();
    assert_eq!((named(&again, true), named(&again, false).len()), (named(&answer, false), 0));
    assert!(again.said[..7].iter().all(|line| line.starts_with("Set aside before: ") && line.contains("the only copy there is")), "{:?}", again.said);
    let back = states.exported(0, &folder);
    assert_eq!((named(&back, false).len(), named(&back, true).len(), back.left.len()), (0, 7, 1), "`stays.txt` is one version in both");
    // Until somebody has taken it away.
    fs::remove_dir_all(folder.join(".skep-folder/aside/1")).expect("a person's to take away");
    assert_eq!(states.exported(0, &folder).kept_files.len(), 6);
}

/// In a look no act that brings a copy in is named, since a look takes none.
#[test]
fn a_file_edited_in_the_folder_of_a_look_is_found_by_its_draft_and_names_no_import() {
    let bench = Bench::new();
    let (look, _) = bench.landed(&look_at(&project(&bench)));
    let tree = look.tree.expect("a tree");
    let folder = bench.folder("out", &[]);
    let wanted = Wanted { tree: Some(tree.clone()), at: At::Current, change: None, into: Where::Folder(folder.clone()), settings: Settings::default() };
    let exports = || export(&bench.board(), Some(&reads(&bench)), &wanted, &mut Unattended, &System);
    exports();
    // A look's drafts are its owner's, and one that is typed in is another text
    // at the same document.
    let entry = |path: &str| recorded(&folder).files.expect("a list").into_iter().find(|entry| entry.path == path).expect("its entry");
    let draft = entry("a.txt").document.expect("a draft");
    let board = bench.board();
    let as_of = typed_at(&board, &bench.bare, &draft);
    let typed = board.op(Some(&bench.bare), &frames::insert_text(&draft, 1, "more ", as_of, None)).expect("it is typed");
    assert!(matches!(&typed, Answer::Document(answer) if answer["resp"] != "rejected"), "{typed:?}");
    fs::write(folder.join("a.txt"), b"mine\n").expect("an edit");
    fs::write(folder.join("run.sh"), b"mine too\n").expect("an edit");
    let answer = exports();
    assert_eq!((answer.ending, &answer.written[..]), (Ending::Done, &["a.txt".to_string()][..]), "{:?}", answer.said);
    assert_eq!((fs::read(folder.join("a.txt")).expect("it reads"), aside(&folder)), (b"more one\n".to_vec(), vec![b"mine\n".to_vec()]));
    let [kept] = &answer.kept_files[..] else { panic!("{:?}", answer.kept_files) };
    assert!(kept.acts.is_empty() && kept.copy.base.as_ref().is_some_and(|made| made.entry.document.as_ref() == Some(&draft) && made.entry.at.is_some() && made.board.0 == bench.origin().to_string()), "{kept:?}");
    assert!(!answer.said.join("\n").contains("skep import --replace") && answer.said[1].contains("To take it back, move the file out of this folder"), "{:?}", answer.said);
    assert!(entry("a.txt").at > Some(as_of) && exports().ending == Ending::Unchanged, "the entry gives the position it was read at");
}

/// A file deleted here is written again, and said to be; and where a new file
/// holds its bytes the two are named, since it may be that file renamed.
#[test]
fn a_file_gone_here_is_written_again_and_paired_with_a_new_one_of_its_bytes() {
    let states = States::of(&[FIRST]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::rename(folder.join("changes.txt"), folder.join("renamed.txt")).expect("a rename by hand");
    fs::remove_dir_all(folder.join("folder")).expect("a folder deleted");
    fs::remove_file(folder.join("empty")).expect("a file deleted");
    fs::write(folder.join("nothing"), b"").expect("a file of nothing");
    let answer = states.exported(0, &folder);
    assert_eq!(answer.again, ["changes.txt", "empty", "folder/a.txt"]);
    assert_eq!((answer.written == answer.again, answer.ending), (true, Ending::Done));
    let pairs: Vec<(&str, &str)> = answer.renamed.iter().map(|pair| (pair.gone.as_str(), pair.new.as_str())).collect();
    assert_eq!(pairs, [("changes.txt", "renamed.txt")], "two empty files have nothing to do with each other");
    assert!(answer.said[0].contains("renamed.txt holds what changes.txt held") && answer.said[0].contains("this build cannot give a file another name") && !answer.said[0].contains("skep mv"), "{:?}", answer.said);
    assert!(answer.said[1].contains("3 of them again, since they were gone here"), "{:?}", answer.said);
    assert!(folder.join("renamed.txt").exists() && fs::read(folder.join("changes.txt")).expect("it stands again") == b"one\n");
}

/// An edit is found though its size and its time are as they were, by the time
/// of its change; and a file whose figures moved and whose bytes did not is no
/// edit, and has its new figures entered.
#[test]
fn an_edit_that_keeps_its_size_and_its_time_is_found() {
    let states = States::of(&[FIRST]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let (edited, moved) = (folder.join("stays.txt"), folder.join("changes.txt"));
    let time = fs::metadata(&edited).and_then(|seen| seen.modified()).expect("its time");
    fs::write(&edited, b"Stays\n").expect("an edit");
    fs::File::options().write(true).open(&edited).and_then(|file| file.set_modified(time)).expect("its time put back");
    fs::write(&moved, b"one\n").expect("the same again");
    let answer = states.exported(0, &folder);
    assert_eq!((answer.ending, answer.left.iter().map(|left| left.path.as_str()).collect::<Vec<_>>()), (Ending::Unchanged, vec!["stays.txt"]), "{:?}", answer.said);
    let entry = recorded(&folder).files.expect("a list").into_iter().find(|entry| entry.path == "changes.txt").expect("its entry");
    let seen = fs::metadata(&moved).expect("it stands");
    assert_eq!(entry.stat.expect("its figures").0.changed, (seen.ctime(), seen.ctime_nsec()));
}

/// A file that holds the new state's text already, as where git brought it
/// there, is entered and not written, and is nobody's edit.
#[test]
fn a_file_that_holds_the_new_text_already_is_only_entered() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::write(folder.join("changes.txt"), b"two\n").expect("the new text");
    put(&folder.join("new/comes.txt"), b"comes\n");
    let which = || ["changes.txt", "new/comes.txt"].map(|path| fs::metadata(folder.join(path)).expect("it stands").ino());
    let before = which();
    let answer = states.exported(1, &folder);
    assert_eq!((which(), answer.kept_files.len()), (before, 0), "{:?}", answer.said);
    assert!(!answer.written.iter().any(|path| path == "changes.txt" || path == "new/comes.txt") && on_disk(&folder) == of_state(SECOND));
    assert_eq!((states.exported(1, &folder).ending, recorded(&folder).files.expect("a list").len()), (Ending::Unchanged, SECOND.len()));
}

/// The same edit set aside twice is one copy, with the base it had first; and
/// what is kept with a copy goes once a person has taken the copy away, but not
/// while an edited file stands at its path.
#[test]
fn a_copy_is_kept_once_and_what_was_kept_with_it_goes_after_it() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let edit = || fs::write(folder.join("changes.txt"), b"mine\n").expect("an edit");
    edit();
    let first = states.exported(1, &folder).kept_files.remove(0).copy;
    edit();
    let second = states.exported(0, &folder).kept_files.remove(0).copy;
    assert_eq!((&first, aside(&folder).len()), (&second, 1), "one copy, and its base stays");
    assert_eq!(first.at, ".skep-folder/aside/1/changes.txt");

    let told = folder.join(".skep-folder/aside/1.json");
    fs::rename(folder.join(&first.at), folder.join("stays.txt")).expect("moved out by hand, over another");
    // Put back at its own path, it may be that copy.
    fs::write(folder.join("changes.txt"), b"mine\n").expect("put back");
    states.exported(0, &folder);
    assert!(told.exists(), "an edited file stands at its path");
    fs::write(folder.join("changes.txt"), b"one\n").expect("as skep has it");
    states.exported(0, &folder);
    assert!(!told.exists() && !folder.join(".skep-folder/aside/1").exists());
}

// ── a run that was killed ─────────────────────────────────────────────────

/// Kills an export of the `k`th state into a copy of `from` at each of its
/// steps, some side by side, runs `then` of the same folder, and hands the
/// folder over.
fn at_each_step(states: &States, k: usize, from: Option<&Path>, then: usize, judged: impl Fn(&str, &Path, &Ended) + Sync) -> BTreeSet<String> {
    let met = Mutex::new(BTreeSet::new());
    let steps = each(|n| {
        let step = n - 1;
        let folder = states.folder(&format!("killed-{k}-{then}-{step}"));
        if let Some(from) = from {
            copied(from, &folder);
        }
        let Some((doing, path)) = killed_at(step, states.rig.board, None, &states.at(k, &folder)) else { return false };
        let what = format!("killed before step {step}, {doing:?} {}", path.display());
        // From the first write to the last the record names the state it goes
        // to, beside the one it was at, which it stays at till then.
        if let Ok(record::Standing::Record(record)) = record::look(&folder) {
            let was = from.and_then(|from| recorded(from).config.base);
            if matches!(doing, Doing::Exchange | Doing::Place | Doing::TakeOut | Doing::Enter) && !path.starts_with(folder.join(".skep-folder")) {
                assert_eq!((record.config.going.map(|going| going.snapshot).as_ref(), &record.config.base), (Some(&states.snapshots[k]), &was), "{what}");
            }
        } else {
            assert!(on_disk(&folder).is_empty(), "{what}: no file stands in a folder with no record");
        }
        met.lock().expect("no case failed").insert(format!("{doing:?}"));
        let answer = states.exports(then, &folder);
        assert!(matches!(answer.ending, Ending::Done | Ending::Unchanged), "{what}: {:?}", answer.said);
        settled(&folder, &states.snapshots[then]);
        assert_eq!(empty_folders(&folder), Vec::<PathBuf>::new(), "{what}");
        judged(&what, &folder, &answer);
        fs::remove_dir_all(&folder).expect("the test's own");
        true
    });
    assert!(steps > 0);
    met.into_inner().expect("no case failed")
}

/// A first export that is killed anywhere is finished by the same line, which
/// takes no file of skep's for a person's.
#[test]
fn a_first_export_killed_at_any_step_is_finished_by_the_next() {
    let states = States::of(&[FIRST, SECOND]);
    let met = at_each_step(&states, 0, None, 0, |what, folder, answer| {
        assert_eq!((on_disk(folder), aside(folder).len(), answer.left.len()), (of_state(FIRST), 0, 0), "{what}");
    });
    for doing in ["Stage", "Tell", "Configure", "MakeFolder", "Place", "Enter", "Remove"] {
        assert!(met.contains(doing), "no run was killed at {doing}: {met:?}");
    }
}

/// And it is gone on with by an export of another state.
#[test]
fn a_first_export_killed_at_any_step_is_gone_on_with_by_another_states() {
    let states = States::of(&[FIRST, SECOND]);
    at_each_step(&states, 0, None, 1, |what, folder, answer| {
        assert_eq!((on_disk(folder), aside(folder).len(), answer.left.len()), (of_state(SECOND), 0, 0), "{what}");
    });
}

/// A later export that is killed anywhere, in a folder that a person worked in,
/// loses nothing of theirs, and takes nothing of skep's for theirs: the next
/// run ends with the same folder and the same copies.
#[test]
fn a_later_export_killed_at_any_step_loses_nothing_and_is_finished() {
    let states = States::of(&[FIRST, SECOND]);
    let from = states.folder("from");
    states.exported(0, &from);
    worked_in(&from);
    let met = at_each_step(&states, 1, Some(&from), 1, |what, folder, _| {
        assert_eq!((on_disk(folder), aside(folder)), (second_beside_mine(), mine()), "{what}");
    });
    for doing in ["Exchange", "TakeOut", "SetAside", "RemoveFolder"] {
        assert!(met.contains(doing), "no run was killed at {doing}: {met:?}");
    }
}

/// So it is where the next export goes to a state further on: what the killed
/// one put in its places is known for skep's own by then too.
#[test]
fn a_later_export_killed_at_any_step_is_gone_on_with_to_a_state_further_on() {
    let third: State<'_> = &[("changes.txt", Is::Text("three\n")), ("file", Is::Text("a file again\n")), ("stays.txt", Is::Text("stays\n")), ("new/comes.txt", Is::Text("comes\n"))];
    let states = States::of(&[FIRST, SECOND, third]);
    let from = states.folder("from");
    states.exported(0, &from);
    worked_in(&from);
    at_each_step(&states, 1, Some(&from), 2, |what, folder, _| {
        let mut holds = of_state(third);
        holds.insert("stays.txt".into(), ("100644".into(), b"mine: stays\n".to_vec()));
        holds.insert("notes/own.txt".into(), ("100644".into(), b"mine: own\n".to_vec()));
        let set_aside = aside(folder);
        assert_eq!(on_disk(folder), holds, "{what}");
        // A file edited where the second state renamed or took it out is in the
        // way of the third too, and whether the second reached it is one.
        assert_eq!(set_aside, mine(), "{what}");
    });
}

/// A run killed between the steps, whose folder is then worked in, sets aside
/// what a person wrote over a file it had just put there, with that file's own
/// version for its base.
#[test]
fn an_edit_made_after_a_kill_is_told_from_the_text_that_went_in() {
    let states = States::of(&[FIRST, SECOND]);
    let from = states.folder("from");
    states.exported(0, &from);
    // Killed as the batch is entered: every file is in its place.
    let entered = Mutex::new(0);
    let filesystem = Hooked::by(|_, doing, _: &Path| {
        if doing == Doing::Enter && fs::read(from.join("changes.txt")).is_ok_and(|bytes| bytes == b"two\n") {
            *entered.lock().expect("one run") += 1;
            resume_unwind(Box::new(Killed));
        }
        Ok(())
    });
    let killed = catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &from), &mut Unattended, &filesystem)));
    assert!(killed.is_err() && *entered.lock().expect("one run") == 1);
    for path in ["changes.txt", "new/comes.txt"] {
        fs::write(from.join(path), b"mine\n").expect("an edit");
    }
    let answer = states.exported(1, &from);
    assert_eq!(answer.left.iter().map(|left| left.path.as_str()).collect::<Vec<_>>(), ["changes.txt", "new/comes.txt"], "{:?}", answer.said);
    let base = states.exported(0, &from).kept_files.into_iter().find(|row| row.copy.path.as_deref() == Some("changes.txt")).and_then(|row| row.copy.base).expect("a base");
    let version = base.entry.version.expect("a version");
    let mut reader = Reader::new(states.rig.board, None);
    let second = reader.at_address(&states.snapshots[1]).expect("the state");
    let skep_client::tree::names::Entry::File(file) = second.at("changes.txt").expect("the path").entry else { panic!("a file") };
    assert_eq!(Some(&version), file.version.as_ref(), "the edit was made over the second state's text");
}

/// A run that ends without a kill, for a disk that is full, leaves the folder
/// as it was where nothing was touched, and ends as one that the same line
/// finishes.
#[test]
fn a_disk_that_fails_stops_the_run_and_the_same_line_finishes_it() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    for (at, doing) in [(0, Doing::Stage), (0, Doing::Configure), (1, Doing::Stage), (1, Doing::TakeOut), (1, Doing::Exchange), (1, Doing::Enter), (1, Doing::Remove)] {
        if at == 1 {
            states.exported(0, &folder);
        } else if folder.exists() {
            fs::remove_dir_all(&folder).expect("the test's own");
        }
        let before = folder.exists().then(|| all_of(&folder));
        let full = Hooked::by(|_, now, _: &Path| if now == doing { Err(io::ErrorKind::StorageFull.into()) } else { Ok(()) });
        let answer = export(states.rig.board, None, &states.at(at, &folder), &mut Unattended, &full);
        assert_eq!((answer.ending, answer.exit_code(), &answer.next), (Ending::Stopped, 3, &Some(Next::Same)), "{doing:?}: {:?}", answer.said);
        assert!(full.steps() > 0);
        if doing == Doing::Stage {
            assert!(!answer.wrote && answer.said.last().is_some_and(|line| line == "No file of the folder was changed."), "{:?}", answer.said);
            assert_eq!(folder.exists().then(|| all_of(&folder)), before, "{doing:?}");
            assert!(!folder.join(".skep-folder/staging").exists() && (at == 1 || !folder.exists()), "nothing of the run's stays");
        }
        states.exported(at, &folder);
        assert_eq!(on_disk(&folder), of_state([FIRST, SECOND][at]), "{doing:?}");
    }
}

// ── a save made meanwhile ─────────────────────────────────────────────────

/// A save made at any moment of a run ends in a file: one made before the
/// exchange comes out and is set aside, one made where nothing stood is not
/// written over, and one made just after is found by the next look, as an edit
/// of the text that had come.
#[test]
fn a_save_made_while_a_run_is_at_work_ends_in_a_file() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let (saved, placed, late) = (folder.join("changes.txt"), folder.join("new/comes.txt"), folder.join("run.sh"));
    let mut done = BTreeSet::new();
    let saves = Hooked::by(|_, doing, path: &Path| {
        let mut once = |at: &Path, bytes: &[u8]| {
            if done.insert(at.to_path_buf()) {
                fs::write(at, bytes).expect("a save");
            }
        };
        match doing {
            Doing::Exchange if path == saved => once(&saved, b"saved as it went\n"),
            Doing::Place if path == placed => once(&placed, b"made as it came\n"),
            // The last of the batch is in its place, and none is entered.
            Doing::Enter if fs::read(&placed).is_ok_and(|bytes| bytes == b"comes\n") => {}
            _ if late.exists() && fs::metadata(&late).is_ok_and(|seen| seen.mode() & 0o100 != 0) => once(&late, b"saved after it came\n"),
            _ => {}
        }
        Ok(())
    });
    let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &saves);
    drop(saves);
    assert_eq!(answer.ending, Ending::Done, "{:?}", answer.said);
    assert_eq!(done.len(), 3, "each was made");
    assert_eq!(aside(&folder), [b"made as it came\n".to_vec(), b"saved as it went\n".to_vec()]);
    assert_eq!((fs::read(&saved).expect("it reads"), fs::read(&placed).expect("it reads")), (b"two\n".to_vec(), b"comes\n".to_vec()));
    assert_eq!((fs::read(&late).expect("it reads"), answer.left.iter().map(|left| left.path.as_str()).collect::<Vec<_>>()), (b"saved after it came\n".to_vec(), vec!["run.sh"]));
    let entry = recorded(&folder).files.expect("a list").into_iter().find(|entry| entry.path == "run.sh").expect("its entry");
    assert_eq!((entry.stat, entry.hash), (None, record::Hash::of(b"#!/bin/sh\n")), "it counts as edited from what skep put there");
    assert_eq!(states.exported(1, &folder).left.len(), 1);

    // What a program writes on into a file that came out is kept too.
    let writes_on = Hooked::by(|_, doing, _: &Path| {
        if doing == Doing::Configure {
            for number in fs::read_dir(folder.join(".skep-folder/staging")).into_iter().flatten().flatten() {
                if fs::read(number.path()).is_ok_and(|bytes| bytes == b"two\n") {
                    fs::write(number.path(), b"two\nand on\n").expect("a program holds it open");
                }
            }
        }
        Ok(())
    });
    export(states.rig.board, None, &states.at(0, &folder), &mut Unattended, &writes_on);
    assert!(aside(&folder).contains(&b"two\nand on\n".to_vec()), "{:?}", aside(&folder));
}

/// A file that its owner may not read stands in the way of nobody's knowledge:
/// it is moved aside as somebody's, and the run goes on.
#[test]
fn a_file_that_may_not_be_read_is_set_aside_like_any_other() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let rights = |at: &Path, mode: u32| fs::set_permissions(at, std::os::unix::fs::PermissionsExt::from_mode(mode)).expect("its mode");
    fs::write(folder.join("changes.txt"), b"mine\n").expect("an edit");
    put(&folder.join("new"), b"mine\n");
    for path in ["changes.txt", "new"] {
        rights(&folder.join(path), 0o200);
    }
    if fs::read(folder.join("new")).is_ok() {
        // Whoever may read every file is told nothing by this.
        return;
    }
    let answer = states.exported(1, &folder);
    assert_eq!((on_disk(&folder), answer.kept_files.len()), (of_state(SECOND), 2), "{:?}", answer.said);
    for row in &answer.kept_files {
        rights(&folder.join(&row.copy.at), 0o600);
        assert_eq!(fs::read(folder.join(&row.copy.at)).expect("it reads"), b"mine\n");
    }
}

/// Of two exports into one folder the second waits for the first, and then goes
/// by what that one left.
#[test]
fn a_second_export_waits_for_the_first() {
    struct Waits(std::sync::mpsc::Sender<()>);
    impl skep_client::tree::export::Seat for Waits {
        fn waiting(&mut self) {
            self.0.send(()).expect("the first listens");
        }
    }
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    let (origin, second) = (states.rig.board.dialed().clone(), states.at(1, &folder));
    let (waits, waited) = std::sync::mpsc::channel();
    let mut runs = None;
    let holds = Hooked::by(|_, doing, _: &Path| {
        if doing == Doing::Place && runs.is_none() {
            let (origin, second, waits) = (origin.clone(), second.clone(), waits.clone());
            runs = Some(std::thread::spawn(move || export(&Board::new(origin, PlainHttp::patient()), None, &second, &mut Waits(waits), &System)));
            waited.recv().expect("the second says that it waits");
        }
        Ok(())
    });
    let first = export(states.rig.board, None, &states.at(0, &folder), &mut Unattended, &holds);
    drop(holds);
    assert_eq!(first.ending, Ending::Done, "{:?}", first.said);
    let second = runs.expect("it was begun").join().expect("it ends");
    assert_eq!((second.ending, second.before.map(|before| before.snapshot).as_ref()), (Ending::Done, Some(&states.snapshots[0])), "{:?}", second.said);
    assert_eq!(on_disk(&folder), of_state(SECOND));
}

/// What another run made of the folder while this one waited for it is asked
/// again: a folder that became another tree's is refused then.
#[test]
fn a_folder_that_became_another_trees_while_an_export_waited_is_refused() {
    struct Makes<'a>(Option<skep_client::tree::record::Held>, &'a Path, String);
    impl skep_client::tree::export::Seat for Makes<'_> {
        fn waiting(&mut self) {
            fs::write(self.1.join(".skep-folder/config"), &self.2).expect("the other run's record");
            drop(self.0.take());
        }
    }
    let states = States::of(&[FIRST]);
    let (model, folder) = (states.folder("model"), states.folder("out"));
    states.exported(0, &model);
    let config = fs::read_to_string(model.join(".skep-folder/config")).expect("it reads").replace(&format!("\"tree\":\"{}\"", states.tree), "\"tree\":\"1.0.1.0.77\"");
    fs::create_dir(&folder).expect("a folder");
    let held = skep_client::tree::record::take(&folder, &mut || ()).expect("nobody has it");
    let answer = export(states.rig.board, None, &states.at(0, &folder), &mut Makes(Some(held), &folder, config.clone()), &System);
    assert_eq!((answer.ending, answer.wrote), (Ending::Refused, false), "{:?}", answer.said);
    assert!(answer.said.join("\n").contains("1.0.1.0.77"), "{:?}", answer.said);
    assert_eq!((all_of(&folder).len(), fs::read_to_string(folder.join(".skep-folder/config")).ok()), (0, Some(config)), "it is as the other run left it");
}

// ── names that a filesystem folds ─────────────────────────────────────────

/// A file and a folder renamed in case alone are there under the new name, with
/// what they hold, on a filesystem that takes both names for one and on one
/// that does not; and what else the folder holds stays.
#[test]
fn a_rename_in_case_alone_is_a_removal_and_then_a_write() {
    let one: State<'_> = &[("Read.txt", Is::Text("same\n")), ("Src/a.txt", Is::Text("a\n")), ("Src/b.txt", Is::Text("b\n"))];
    let two: State<'_> = &[("read.TXT", Is::Was("Read.txt", "same\n")), ("src/a.txt", Is::Was("Src/a.txt", "a\n")), ("src/b.txt", Is::Was("Src/b.txt", "b two\n"))];
    let states = States::of(&[one, two]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::write(folder.join("Src/own.o"), b"built").expect("a file of a build");
    let answer = states.exported(1, &folder);
    assert_eq!((answer.kept_files.len(), &answer.removed[..], &answer.written[..]), (0, &["Src/a.txt".to_string(), "Src/b.txt".into(), "Read.txt".into()][..], &["read.TXT".to_string(), "src/a.txt".into(), "src/b.txt".into()][..]), "{:?}", answer.said);
    let folds = folds_case(&states.folder(""));
    let mut holds = of_state(two);
    holds.insert(if folds { "src/own.o" } else { "Src/own.o" }.into(), ("100644".into(), b"built".to_vec()));
    assert_eq!(on_disk(&folder), holds, "by the names that a listing gives");
    assert_eq!(answer.respelled.len(), usize::from(folds));
    assert_eq!(states.exported(1, &folder).ending, Ending::Unchanged);
}

/// Two names, or two folders, that the disk takes for one are refused before
/// anything is written, by both names; on a disk that keeps them apart they are
/// two files. A disk may fold a name's case, and its Unicode form, each or
/// neither.
#[test]
fn names_that_the_disk_takes_for_one_are_refused_by_both() {
    let cases: State<'_> = &[("a/x", Is::Text("x\n")), ("A/y", Is::Text("y\n"))];
    let forms: State<'_> = &[("n\u{e9}", Is::Text("composed\n")), ("ne\u{301}", Is::Text("not\n"))];
    let states = States::of(&[cases, forms]);
    let at = states.folder("");
    fs::write(at.join("n\u{e9}"), b"").expect("a file");
    let folds = [folds_case(&at), at.join("ne\u{301}").exists()];
    for (k, (state, path, other)) in [(cases, "a", "A"), (forms, "n\u{e9}", "ne\u{301}")].into_iter().enumerate() {
        let folder = states.folder(&format!("out-{k}"));
        let answer = states.exports(k, &folder);
        if !folds[k] {
            assert_eq!(on_disk(&folder), of_state(state));
            continue;
        }
        assert_eq!((answer.ending, answer.exit_code(), answer.next.is_none()), (Ending::Refused, 3, true), "{:?}", answer.said);
        let [refused] = &answer.refused_paths[..] else { panic!("{:?}", answer.refused_paths) };
        assert!([(path, other), (other, path)].iter().any(|(path, other)| refused.path == *path && refused.why.contains(&format!("it and {other} for one name"))), "{refused:?}");
        assert!(!folder.exists(), "nothing is left of it");
    }
}

// ── what refuses an export ────────────────────────────────────────────────

/// What a refusal leaves: the ending, no line that comes next, and the folder
/// as it was. Returns what was said.
fn refused(what: &str, folder: &Path, exports: impl FnOnce() -> Ended) -> Ended {
    let before = folder.exists().then(|| (all_of(folder), fs::read(folder.join(".skep-folder/config")).ok(), folder.join(".skep-folder").exists()));
    let answer = exports();
    assert_eq!((answer.ending, answer.exit_code(), &answer.next, answer.wrote), (Ending::Refused, 3, &None, false), "{what}: {:?}", answer.said);
    let after = folder.exists().then(|| (all_of(folder), fs::read(folder.join(".skep-folder/config")).ok(), folder.join(".skep-folder").exists()));
    assert_eq!(after, before, "{what}: the folder is as it was");
    answer
}

/// A STATE THAT HAS A NAME OF SKEP'S OWN, OR A KEY STORE'S, IS WRITTEN NOWHERE, each such
/// path named: every reader of the folder would leave out what stands there. In other
/// letters it is refused where the disk takes the two for one, and stands where it does
/// not.
#[test]
fn a_state_with_a_path_under_either_name_is_refused_with_that_path() {
    const NAMES: [(&str, &str); 5] = [(".skep/a.txt", ".skep"), ("d/.skep/keys/b", ".skep"), ("d/.skep-folder/c", ".skep-folder"), ("e/.SKEP/f", ".skep"), ("g/.Skep-Folder/h", ".skep-folder")];
    let state: Vec<(&str, Is)> = NAMES.iter().map(|(path, _)| (*path, Is::Text("one\n"))).chain([("plain.txt", Is::Text("two\n"))]).collect();
    let states = States::of(&[&state]);
    let folder = states.folder("out");
    let folds = folds_case(&states.folder(""));
    let answer = refused("either name", &folder, || states.exports(0, &folder));
    for (path, name) in NAMES {
        let as_it_is = path.split('/').any(|part| part == name);
        let why = answer.refused_paths.iter().find(|refused| refused.path == path).map(|refused| refused.why.as_str());
        assert_eq!(why.is_some_and(|why| why.starts_with(&format!("`{name}` is ")) && why.contains("no file of a tree is written there")), as_it_is || folds, "{path}: {why:?}");
    }
    assert!(!answer.refused_paths.iter().any(|refused| refused.path == "plain.txt"), "{:?}", answer.refused_paths);
}

/// Whose the folder is, is asked first: one that holds files and no record, a
/// person's keys, another tree's, another board's, a board made again at the
/// same address among them, one that holds a change, and a record in an older
/// form. Each refusal names what gets past it.
#[test]
fn a_folder_that_is_not_this_trees_is_refused_with_the_way_on() {
    let states = States::of(&[FIRST]);
    let says = |what: &str, folder: &Path, words: &[&str]| {
        let answer = refused(what, folder, || states.exports(0, folder));
        assert!(words.iter().all(|word| answer.said.join("\n").contains(word)), "{what}: {:?}", answer.said);
    };
    let holds = states.folder("holds");
    put(&holds.join("own.txt"), b"mine\n");
    says("files", &holds, &["holds files already, own.txt among them", "a new folder, or an empty one"]);
    let others = states.folder("others");
    put(&others.join(".skep-folder/lock"), b"");
    put(&others.join(".skep-folder/notes"), b"not to be touched");
    says("another thing by skep's name", &others, &["The `.skep-folder` in", "it holds notes", "left as it is"]);
    let home = states.folder("home");
    put(&home.join(".skep/keys/one.key"), b"not to be touched");
    let before = all_of(&home);
    says("a person's keys", &home, &["holds files already, .skep among them", "a new folder, or an empty one"]);
    // Nor is anything written within a folder of either name, in whatever letters.
    for (within, called) in [(".skep/out", ".skep"), (".skep/keys/out", ".skep"), ("x/.SKEP/deep/er", ".skep"), (".skep-folder/out", ".skep-folder"), ("x/.Skep-Folder", ".skep-folder")] {
        says(within, &home.join(within), &[&format!("stands in a folder called `{called}`"), "Name a folder elsewhere"]);
    }
    assert!(all_of(&home) == before, "nothing is made there");

    let folder = states.folder("out");
    states.exported(0, &folder);
    let config = folder.join(".skep-folder/config");
    let as_it_was = fs::read_to_string(&config).expect("it reads");
    let with = |from: &str, to: &str| {
        assert!(as_it_was.contains(from), "{as_it_was}");
        fs::write(&config, as_it_was.replace(from, to)).expect("it is written");
    };
    let chain: String = states.rig.board.board_term().expect("the term").expect("H.1 stands").chain.iter().map(|b| format!("{b:02x}")).collect();
    let other = "cd".repeat(32);
    let origin = states.rig.board.dialed().to_string();
    with(&chain, &other);
    says("a board made again", &folder, &[&other[..12], &chain[..12], "made at the same address before this one was", "Export into a new folder"]);
    fs::write(&config, as_it_was.replace(&chain, &other).replace(&origin, "http://127.0.0.1:9")).expect("it is written");
    says("another board", &folder, &["on another board, http://127.0.0.1:9", &origin]);
    // What the record holds is its writer's word, and stays in its line.
    let forged = |text: &str| {
        let answer = refused(text, &folder, || states.exports(0, &folder));
        assert!(answer.said[0].contains("x\\n  next: y") && !answer.said.iter().any(|said| said.contains('\n')), "{:?}", answer.said);
    };
    fs::write(&config, as_it_was.replace(&chain, &other).replace(&origin, "x\\n  next: y")).expect("it is written");
    forged("a board with a line of its own");
    with("\"sealed\":null", "\"sealed\":\"x\\n  next: y\"");
    says("a sealed change by no address", &folder, &["its `sealed` does not read"]);
    with("\"change\":null", "\"change\":\"x\\n  next: y\"");
    says("a change by no address", &folder, &["its `change` does not read"]);
    with("\"change\":null", "\"change\":null,\"x\\n  next: y\":1");
    forged("a member with a line of its own");
    with(&format!("\"tree\":\"{}\"", states.tree), "\"tree\":\"1.0.1.0.77\"");
    says("another tree", &folder, &["1.0.1.0.77", &states.tree, "into a new folder"]);
    with("\"change\":null", "\"change\":\"1.0.1.0.99\"");
    says("a change, and another state than its own", &folder, &["This folder is in the change 1.0.1.0.99", "into a new folder"]);
    with("\"sealed\":null", "\"sealed\":\"1.0.1.0.99.1\"");
    says("a sealed change", &folder, &["holds the sealed change 1.0.1.0.99.1, laid over the state", "no change is made in it", "is written into a new folder"]);
    with("\"going\":null,", "");
    says("an older form", &folder, &["older form", "holds no `going`", "into a new folder"]);
    fs::write(&config, "{").expect("it is written");
    says("one that does not read", &folder, &["does not read"]);
    fs::write(&config, &as_it_was).expect("it is written");
    states.exported(0, &folder);
}

/// A board whose chain was not read, and one that gives none, each end an export
/// before anything is made, each by its own words and its own exit.
#[test]
fn no_folder_is_written_where_the_boards_chain_is_not_known() {
    let states = States::of(&[FIRST]);
    let folder = states.folder("out");
    struct Asked(PlainHttp, bool);
    impl Dialer for Asked {
        fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
            let body = String::from_utf8_lossy(&req.body);
            // The first request of a run asks for the chain.
            if !body.contains("retrieve_v") {
                return self.0.exchange(origin, req);
            }
            if self.1 {
                return Err(DialError::Connect("no connection".into()));
            }
            let none = json!({"resp": "rejected", "op": "retrieve_v", "code": "doc_not_registered", "disposition": "reorder", "site": {"addr": "1.0.1.0.2.1"}});
            Ok(Response { status: 200, headers: Headers::default(), body: none.to_string().into_bytes() })
        }
        fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn io::Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
            self.0.stream(origin, head, body, on_interim)
        }
    }
    let exports = |lost: bool| export(&Board::new(states.rig.board.dialed().clone(), Asked(PlainHttp::patient(), lost)), None, &states.at(0, &folder), &mut Unattended, &System);
    let answer = exports(true);
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Stopped, 4), "{:?}", answer.said);
    let answer = refused("none", &folder, || exports(false));
    assert!(answer.said[0].contains("This board gives no chain") && !folder.exists(), "{:?}", answer.said);
}

/// What the plan cannot carry out is said whole and before any write: a folder
/// of somebody's where a file comes, a folder beneath with a record of its own,
/// a name that is skep's own, a symlink that cannot be made, and a folder that
/// lets nothing in it change.
#[test]
fn what_a_plan_cannot_carry_out_is_said_at_once_and_before_any_write() {
    let long = "x".repeat(300);
    let far = "t".repeat(5000);
    let states = States::of(&[FIRST, SECOND, &[("a/.skep-folder/b", Is::Text("b\n")), ("leads", Is::Leads(&far)), (&long, Is::Text("long\n")), ("fine", Is::Text("fine\n"))]]);
    let folder = states.folder("out");
    states.exported(0, &folder);

    // Theirs stands in a folder that the second state has a file at; and one of
    // their own at another.
    put(&folder.join("folder/theirs.txt"), b"mine\n");
    fs::create_dir(folder.join("new name.txt")).expect("a folder of nothing");
    put(&folder.join("new/inner/.skep-folder/config"), b"{}");
    let answer = refused("folders", &folder, || states.exports(1, &folder));
    let why = |answer: &Ended, path: &str| answer.refused_paths.iter().find(|refused| refused.path == path).map(|refused| refused.why.clone());
    assert!(why(&answer, "folder").is_some_and(|why| why.contains("holds folder/theirs.txt, which no export wrote")), "{:?}", answer.refused_paths);
    assert_eq!(answer.refused_paths.len(), 1, "a folder that holds nothing is in nobody's way: {:?}", answer.refused_paths);
    fs::remove_file(folder.join("folder/theirs.txt")).expect("the test's own");
    put(&folder.join("new/.skep-folder/config"), b"{}");
    let answer = refused("a record beneath", &folder, || states.exports(1, &folder));
    assert!(why(&answer, "new").is_some_and(|why| why.contains("a record of its own")) && answer.said[1].starts_with("new: "), "{:?}", answer.said);
    fs::remove_dir_all(folder.join("new/.skep-folder")).expect("the test's own");

    let deep = folder.join("deep/er");
    fs::set_permissions(&deep, std::os::unix::fs::PermissionsExt::from_mode(0o555)).expect("its mode");
    let answer = refused("a folder that takes no write", &folder, || states.exports(1, &folder));
    fs::set_permissions(&deep, std::os::unix::fs::PermissionsExt::from_mode(0o755)).expect("its mode");
    assert!(why(&answer, "deep/er/goes.txt").is_some_and(|why| why.contains("deep/er, takes no write")), "{:?}", answer.refused_paths);
    states.exported(1, &folder);

    let new = states.folder("new");
    let answer = refused("names", &new, || states.exports(2, &new));
    let paths: BTreeSet<&str> = answer.refused_paths.iter().map(|refused| refused.path.as_str()).collect();
    assert_eq!(paths, BTreeSet::from(["a/.skep-folder/b", "leads", long.as_str()]), "each, and not the first alone");
}

/// A filesystem that cannot do what a working folder needs is refused by name.
#[test]
fn a_filesystem_with_no_exchange_is_refused_before_any_write() {
    struct Without(Doing);
    impl Filesystem for Without {
        fn exchange(&self, one: Spot<'_>, other: Spot<'_>) -> io::Result<()> {
            if self.0 == Doing::Exchange { Err(io::ErrorKind::Unsupported.into()) } else { System.exchange(one, other) }
        }
        fn place(&self, from: Spot<'_>, to: Spot<'_>) -> io::Result<()> {
            if self.0 == Doing::Place { fs::rename(from.path(), to.path()) } else { System.place(from, to) }
        }
    }
    let states = States::of(&[FIRST]);
    let folder = states.folder("out");
    for lacks in [Doing::Exchange, Doing::Place] {
        let answer = refused("the filesystem", &folder, || export(states.rig.board, None, &states.at(0, &folder), &mut Unattended, &Without(lacks)));
        assert!(answer.said[0].contains(&folder.display().to_string()) && answer.said[0].contains("use a folder on another one"), "{:?}", answer.said);
    }
}

/// A filesystem that keeps no executable bit gives no error, so it is tried: one
/// that drops the bit is refused for each file that may be run, and one that
/// gives it to every file for each that may not.
#[test]
fn a_filesystem_that_keeps_no_mode_is_refused_by_the_files_it_would_change() {
    struct Gives(u32);
    impl Filesystem for Gives {
        fn mode(&self, _: &Path, seen: u32) -> u32 {
            seen & !0o777 | self.0
        }
    }
    let states = States::of(&[&[("a.txt", Is::Text("one\n")), ("leads", Is::Leads("a.txt")), ("run.sh", Is::Runs("#!/bin/sh\n"))]]);
    let folder = states.folder("out");
    for (mode, changes) in [(0o644, "run.sh"), (0o755, "a.txt")] {
        let answer = refused("the mode", &folder, || export(states.rig.board, None, &states.at(0, &folder), &mut Unattended, &Gives(mode)));
        assert_eq!(answer.refused_paths.iter().map(|refused| refused.path.as_str()).collect::<Vec<_>>(), [changes], "{:?}", answer.refused_paths);
    }
}

/// A folder of another's record, of which most files differ, is taken for one
/// that was copied there, and nothing in it is set aside; a few edits are not.
#[test]
fn a_record_that_most_files_differ_from_stops_the_export() {
    let texts: Vec<String> = (0..20).map(|k| format!("f{k:02}")).collect();
    let state: Vec<(&str, Is<'_>)> = texts.iter().map(|path| (path.as_str(), Is::Text(path))).collect();
    let states = States::of(&[&state]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    for path in &texts[..10] {
        fs::write(folder.join(path), b"mine").expect("an edit");
    }
    assert_eq!(states.exported(0, &folder).left.len(), 10);
    fs::write(folder.join(&texts[10]), b"mine").expect("an edit");
    let answer = refused("suspect", &folder, || states.exports(0, &folder));
    assert!(answer.said[0].contains("11 of the 20 files that this folder's record names, 55% of them"), "{:?}", answer.said);
    // Files that are gone tell nothing of whose the record is.
    for path in &texts[..15] {
        fs::remove_file(folder.join(path)).expect("a file deleted");
    }
    assert_eq!(states.exported(0, &folder).again.len(), 15);
}

/// The folder's list is made again from the state it was at where it is lost: a
/// file as that state has it is entered, one that is not is named as one of
/// which nothing is known, and is handled as an edited one.
#[test]
fn a_lost_list_is_made_again_from_the_state_the_folder_was_at() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    let list = folder.join(".skep-folder/files");
    states.exported(0, &folder);
    let before = recorded(&folder).files.expect("a list");
    fs::write(folder.join("stays.txt"), b"mine: stays\n").expect("an edit");
    fs::write(folder.join("changes.txt"), b"mine: changes\n").expect("an edit");
    fs::write(folder.join("deep/er/goes.txt"), b"mine: goes\n").expect("an edit");
    let damaged = fs::read_to_string(&list).expect("text").replace("\"executable\":false", "\"executable\":7");
    fs::write(&list, damaged).expect("it is damaged");
    let same = states.exported(0, &folder);
    assert_eq!(same.left.iter().map(|left| (left.path.as_str(), left.unknown)).collect::<Vec<_>>(), [("changes.txt", true), ("deep/er/goes.txt", true), ("stays.txt", true)]);
    assert!(same.said[0].contains("whether it was edited here is not known"), "{:?}", same.said);
    let after = recorded(&folder).files.expect("a list");
    let but = |entries: &[record::File]| entries.iter().filter(|entry| !["changes.txt", "deep/er/goes.txt", "stays.txt"].contains(&entry.path.as_str())).map(|entry| (entry.path.clone(), entry.version.clone(), entry.hash.clone())).collect::<Vec<_>>();
    assert_eq!(but(&after), but(&before));

    fs::remove_file(&list).expect("it is lost");
    let next = states.exported(1, &folder);
    assert_eq!(aside(&folder), [b"mine: changes\n".to_vec(), b"mine: goes\n".to_vec()]);
    assert!(next.kept_files.iter().all(|row| row.copy.unknown && row.copy.base.is_none()), "{:?}", next.kept_files);
    let mut holds = of_state(SECOND);
    holds.insert("stays.txt".into(), ("100644".into(), b"mine: stays\n".to_vec()));
    assert_eq!(on_disk(&folder), holds);
}

// ── what the board does not give ──────────────────────────────────────────

/// What a dialer gives in an answer's place.
type Altered = Box<dyn Fn(&str, &Value, Value) -> Value + Send + Sync>;

/// A dialer that gives the answers of frames as `alters` has them, and streams
/// as `streams` does.
struct Alters {
    inner: PlainHttp,
    alters: Altered,
    streams: Box<dyn Fn(usize) -> Option<Result<Response, DialError>> + Send + Sync>,
    streamed: Mutex<usize>,
}

impl Alters {
    fn board(origin: &Origin, alters: impl Fn(&str, &Value, Value) -> Value + Send + Sync + 'static, streams: impl Fn(usize) -> Option<Result<Response, DialError>> + Send + Sync + 'static) -> Board {
        Board::new(origin.clone(), Alters { inner: PlainHttp::patient(), alters: Box::new(alters), streams: Box::new(streams), streamed: Mutex::new(0) })
    }
}

impl Dialer for Alters {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let mut answer = self.inner.exchange(origin, req)?;
        if let (Ok(frame), Ok(document)) = (serde_json::from_slice::<Value>(&req.body), serde_json::from_slice::<Value>(&answer.body)) {
            let op = frame["op"].as_str().unwrap_or_default().to_string();
            let altered = (self.alters)(&op, &frame, document.clone());
            if altered != document {
                answer.body = altered.to_string().into_bytes();
                answer.headers = Headers::default();
            }
        }
        Ok(answer)
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn io::Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        let n = {
            let mut streamed = self.streamed.lock().expect("one run");
            *streamed += 1;
            *streamed - 1
        };
        match (self.streams)(n) {
            Some(answer) => answer.map(|answer| StreamedResponse { status: answer.status, headers: answer.headers, body: Box::new(Cursor::new(answer.body)) }),
            None => self.inner.stream(origin, head, body, on_interim),
        }
    }
}

/// Puts `item` in the place of the one that holds exactly `text`.
fn with_item(answer: Value, text: &str, item: &Value) -> Value {
    let mut answer = answer;
    for held in answer["items"].as_array_mut().into_iter().flatten() {
        let Some(content) = held["content"].as_str() else { continue };
        if let Some((before, after)) = content.split_once(text) {
            let around = [before, after].map(|text| json!({"content": text}));
            let items = [around[0].clone(), item.clone(), around[1].clone()].into_iter().filter(|item| item["content"] != "").collect::<Vec<_>>();
            let all = answer["items"].as_array().expect("items").iter().flat_map(|held| if held["content"].as_str().is_some_and(|held| held.contains(text)) { items.clone() } else { vec![held.clone()] }).collect::<Vec<_>>();
            answer["items"] = json!(all);
            return answer;
        }
    }
    answer
}

/// A file that holds words its reader may not read, one that is short of
/// positions, and one that holds something that is no text are refused all
/// together, before the folder is touched, each by its path and its stretch;
/// hidden words by the document they stand in, and whose it is.
#[test]
fn a_file_that_does_not_come_whole_stops_the_export_and_every_one_is_named() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let board = Alters::board(
        states.rig.board.dialed(),
        |op, _, answer| {
            if op != "retrieve_v" {
                return answer;
            }
            let answer = with_item(answer, "wo\n", &json!({"withheld": {"origin": "1.0.1.4.0.7", "width": "3"}}));
            let answer = with_item(answer, "file now", &json!({"ref": "1.0.1.0.1.0.2.1"}));
            with_item(answer, "comes\n", &json!({"content": "come"}))
        },
        |_| None,
    );
    let answer = refused("short", &folder, || export(&board, None, &states.at(1, &folder), &mut Unattended, &System));
    let row = |path: &str| answer.refused_paths.iter().filter(|refused| refused.path == path).map(|refused| (refused.positions.clone(), refused.withheld.clone())).collect::<Vec<_>>();
    assert_eq!(row("changes.txt"), [(Some(2..5), Some(("1.0.1.4.0.7".to_string(), "1.0.1.4".to_string())))], "{:?}", answer.refused_paths);
    assert!(answer.said.iter().any(|line| line.starts_with("changes.txt, at positions 2 to 4: its words there are of 1.0.1.4.0.7, a document of 1.0.1.4's")), "{:?}", answer.said);
    let named = answer.refused_paths.iter().map(|refused| refused.path.as_str()).collect::<BTreeSet<_>>();
    assert_eq!(named, BTreeSet::from(["changes.txt", "folder", "new/comes.txt"]), "each, and not the first alone: {:?}", answer.refused_paths);
    assert_eq!(row("new/comes.txt").len(), 1, "{:?}", answer.refused_paths);
    let document = answer.document(None);
    let hidden = document["refused_paths"].as_array().expect("rows").iter().find(|row| row["path"] == "changes.txt").expect("its row").clone();
    assert_eq!((&hidden["from"], &hidden["to"], &hidden["document"], &hidden["owner"]), (&2.into(), &4.into(), &"1.0.1.4.0.7".into(), &"1.0.1.4".into()));
}

/// An item of a kind this build does not know keeps its own file out and no
/// other: the file is named, and an older one of an export's at its path goes.
#[test]
fn a_file_of_an_unknown_kind_is_left_out_and_its_older_text_goes() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let board = Alters::board(states.rig.board.dialed(), |op, _, answer| if op == "retrieve_v" { with_item(answer, "two\n", &json!({"ink": {"width": "4", "stroke": 7}})) } else { answer }, |_| None);
    let answer = export(&board, None, &states.at(1, &folder), &mut Unattended, &System);
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Done, 0), "{:?}", answer.said);
    assert_eq!(answer.not_rendered.iter().map(|file| (file.path.as_str(), &file.kinds[..])).collect::<Vec<_>>(), [("changes.txt", &["ink".to_string()][..])]);
    let mut holds = of_state(SECOND);
    holds.remove("changes.txt");
    assert_eq!(on_disk(&folder), holds);
    assert!(answer.removed.contains(&"changes.txt".to_string()));
    // A build that knows the kind writes it.
    assert_eq!((states.exported(1, &folder).written, on_disk(&folder)), (vec!["changes.txt".to_string()], of_state(SECOND)));
}

/// A stored file that the board lost, or holds damaged, refuses the export
/// before the folder is touched, by its hash, its size and the commit that
/// holds a copy; a busy board and one out of reach stop it, each by its own
/// exit; and a line that breaks once is asked again.
#[test]
fn a_stored_file_that_does_not_come_ends_the_export_by_what_kept_it() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    type Streams = Box<dyn Fn(usize) -> Option<Result<Response, DialError>> + Send + Sync>;
    let exports = |streams: Streams| export(&Alters::board(states.rig.board.dialed(), |_, _, answer| answer, streams), None, &states.at(1, &folder), &mut Unattended, &System);
    let refusal = |status: u16, name: &'static str| Response { status, headers: Headers::default(), body: json!({"error": name}).to_string().into_bytes() };
    for (name, status, says) in [("blob_missing", 410, "no longer has the file"), ("blob_damaged", 500, "copy of the file is damaged")] {
        let answer = refused(name, &folder, || exports(Box::new(move |_| Some(Ok(refusal(status, name))))));
        let [lost] = &answer.refused_paths[..] else { panic!("{:?}", answer.refused_paths) };
        assert_eq!((lost.path.as_str(), lost.file.as_ref().map(|cell| cell.size), lost.commit.clone()), ("logo.png", Some(8), Some(format!("{:040x}", 2))));
        assert!(lost.why.contains(says) && answer.said[1].contains(&blake3::hash(b"\x89PNG\0two").to_hex().to_string()), "{:?}", answer.said);
    }
    let before = all_of(&folder);
    // A line that breaks each time says nothing of the file.
    let broken = exports(Box::new(|_| Some(Ok(Response { status: 200, headers: Headers::default(), body: b"\x89P".to_vec() }))));
    assert_eq!((broken.ending, broken.exit_code(), &broken.next, all_of(&folder) == before), (Ending::Stopped, 4, &Some(Next::Same), true), "{:?}", broken.said);
    assert!(broken.said[1].contains("each time it was asked for the line broke, the last time after 2 bytes") && broken.refused_paths[0].file.is_none(), "{:?}", broken.said);
    let gone = exports(Box::new(|_| Some(Err(DialError::Connect("no connection".into())))));
    assert_eq!((gone.ending, gone.exit_code(), &gone.next, gone.halt.is_some()), (Ending::Stopped, 4, &Some(Next::Same), true), "{:?}", gone.said);
    assert_eq!(all_of(&folder), before);
    let once = exports(Box::new(|n| (n == 0).then(|| Ok(Response { status: 200, headers: Headers::default(), body: b"\x89P".to_vec() }))));
    assert_eq!((once.ending, on_disk(&folder)), (Ending::Done, of_state(SECOND)), "{:?}", once.said);
}

/// A stored file that ran out of its time says nothing of itself: the run stops
/// with it, asks for no later one and names the same line; and beside a file
/// that the board lost it is refused, both named, since that line would meet the
/// lost one again.
#[test]
fn a_fetch_that_ran_out_of_time_ends_the_run_and_names_its_file() {
    let states = States::of(&[&[("keep", Is::Text("k\n"))], &[("1.png", Is::Stored(b"\0one")), ("2.png", Is::Stored(b"\0two")), ("3.png", Is::Stored(b"\0three")), ("keep", Is::Text("k two\n"))]]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let late = || Some(Err(DialError::Timeout("read: it took too long".into())));
    let lost = || Some(Ok(Response { status: 410, headers: Headers::default(), body: json!({"error": "blob_missing"}).to_string().into_bytes() }));
    let runs = |streams: Box<dyn Fn(usize) -> Option<Result<Response, DialError>> + Send + Sync>| {
        let asked = std::sync::Arc::new(Mutex::new(0));
        let counts = asked.clone();
        let board = Alters::board(states.rig.board.dialed(), |_, _, answer| answer, move |n| {
            *counts.lock().expect("one run") += 1;
            streams(n)
        });
        let before = all_of(&folder);
        let answer = export(&board, None, &states.at(1, &folder), &mut Unattended, &System);
        assert_eq!(all_of(&folder), before, "nothing of the folder is touched: {:?}", answer.said);
        let asked = *asked.lock().expect("it ended");
        (answer, asked)
    };
    let named = |answer: &Ended| answer.refused_paths.iter().map(|refused| (refused.path.clone(), refused.file.is_some())).collect::<Vec<_>>();

    let (answer, asked) = runs(Box::new(move |n| if n == 1 { late() } else { None }));
    assert_eq!((answer.ending, answer.exit_code(), &answer.next, asked), (Ending::Stopped, 4, &Some(Next::Same), 2), "{:?}", answer.said);
    assert_eq!(named(&answer), [("2.png".to_string(), false)]);
    assert!(answer.said[1].starts_with("2.png: it is 4 bytes, and was waited for for") && !answer.said[1].contains("blake3"), "{:?}", answer.said);

    let (answer, asked) = runs(Box::new(move |n| match n { 0 => lost(), 1 => late(), _ => None }));
    assert_eq!((answer.ending, answer.exit_code(), &answer.next, asked), (Ending::Refused, 3, &None, 2), "{:?}", answer.said);
    assert_eq!(named(&answer), [("1.png".to_string(), true), ("2.png".to_string(), false)]);
}

/// A draft that is another each time it is read stops the run, which the same
/// line may finish; beside a lost file the run is refused, and names both.
#[test]
fn a_draft_that_goes_on_changing_stops_the_run_and_refuses_none() {
    let bench = Bench::new();
    let source = bench.folder("project", &[("a.txt", b"one\n"), ("b.txt", b"two\n"), ("c.png", b"\0stored")]);
    let (look, _) = bench.landed(&look_at(&source));
    let tree = look.tree.expect("a tree");
    let folder = bench.folder("out", &[]);
    let wanted = Wanted { tree: Some(tree), at: At::Current, change: None, into: Where::Folder(folder.clone()), settings: Settings::default() };
    let draft = {
        let board = bench.board();
        let found = Reader::new(&board, Some(&bench.bare)).current(wanted.tree.as_deref().expect("a tree")).expect("the state");
        let skep_client::tree::names::Entry::File(file) = found.at("a.txt").expect("the path").entry.clone() else { panic!("a file") };
        file.document
    };
    for lost in [false, true] {
        let (moves, count) = (draft.clone(), Mutex::new(1_000_000u64));
        let alters = move |op: &str, _: &Value, mut answer: Value| {
            if op == "doc_metadata" {
                for entry in answer["docs"].as_array_mut().into_iter().flatten().filter(|entry| entry["doc"] == moves.as_str()) {
                    let mut count = count.lock().expect("one run");
                    *count += 1;
                    entry["arranged_at"] = json!(*count);
                }
            }
            answer
        };
        let gone = move |_| lost.then(|| Ok(Response { status: 410, headers: Headers::default(), body: json!({"error": "blob_missing"}).to_string().into_bytes() }));
        let answer = export(&Alters::board(&bench.origin(), alters, gone), Some(&reads(&bench)), &wanted, &mut Unattended, &System);
        let named: Vec<&str> = answer.refused_paths.iter().map(|refused| refused.path.as_str()).collect();
        let ends = if lost { (Ending::Refused, None, vec!["a.txt", "c.png"]) } else { (Ending::Stopped, Some(Next::Same), vec!["a.txt"]) };
        assert_eq!((answer.ending, answer.next.clone(), named), ends, "{:?}", answer.said);
        assert_eq!((answer.exit_code(), on_disk(&folder)), (3, BTreeMap::new()), "{:?}", answer.said);
    }
}

/// A board that was put back to an older copy, as it answers of what it lost: no
/// snapshot, no version and no draft there, and an older position.
fn put_back(origin: &Origin, lost: Vec<String>, head: Option<u64>) -> Board {
    let is_lost = move |value: &Value| value.as_str().is_some_and(|address| lost.iter().any(|lost| lost == address));
    Alters::board(origin, move |op, frame, mut answer| {
        if let Some(head) = head.filter(|_| answer["as_of"].is_u64()) {
            answer["as_of"] = json!(head);
        }
        let asked = |name: &str| frame[name].as_array().cloned().unwrap_or_default();
        match op {
            "window_ftt" => {
                if let Some(links) = answer["links"].as_array_mut() {
                    links.retain(|row| !is_lost(&row["a"]) && !row["link"]["slots"].as_array().into_iter().flatten().flat_map(|slot| slot.as_array().into_iter().flatten()).any(|span| is_lost(&span["start"])));
                }
            }
            "read_link" => {
                for (link, row) in asked("links").iter().zip(answer["links"].as_array_mut().into_iter().flatten()).filter(|(link, _)| is_lost(link)) {
                    let _ = link;
                    *row = json!({"at": null, "link": null, "retracted_at": null, "time": null, "time_from": null});
                }
            }
            "doc_metadata" => {
                for (doc, row) in asked("docs").iter().zip(answer["docs"].as_array_mut().into_iter().flatten()).filter(|(doc, _)| is_lost(doc)) {
                    *row = json!({"code": "doc_not_registered", "disposition": "permanent", "site": {"addr": doc}});
                }
            }
            _ => {}
        }
        answer
    }, |_| None)
}

/// A board that lacks what the folder's record names was put back to an older
/// copy, and the folder may hold the only copy of what was written since: the
/// export is refused before its first write, and names what is missing. So it is
/// of the state that the folder is at, of one that a stopped run was going to,
/// and of a version that the record has at one path alone.
#[test]
fn a_board_that_lacks_what_the_record_names_is_refused_with_the_folder_as_it_was() {
    let states = States::of(&[FIRST, SECOND]);
    let origin = states.rig.board.dialed();
    let folder = states.folder("out");
    let at_the_second = || vec![states.snapshots[1].clone()];
    let lacks = |what: &str, folder: &Path, lost: Vec<String>, says: &[&str]| {
        let answer = refused(what, folder, || export(&put_back(origin, lost, None), None, &states.at(0, folder), &mut Unattended, &System));
        for says in says.iter().chain(&["This board lacks what the record of", "keep the folder until you have compared it with a new one", "export the tree into a new folder"]) {
            assert!(answer.said[0].contains(says), "{what}, {says}: {:?}", answer.said);
        }
        answer
    };
    states.exported(1, &folder);
    lacks("the state it is at", &folder, at_the_second(), &[&states.snapshots[1]]);

    // A run into the second state that was killed on its way.
    let stopped = states.folder("stopped");
    states.exported(0, &stopped);
    let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::TakeOut { resume_unwind(Box::new(Killed)) } else { Ok(()) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &stopped), &mut Unattended, &kills))).is_err());
    drop(kills);
    lacks("the state it was going to", &stopped, at_the_second(), &[&states.snapshots[1]]);

    // A path that an import entered is of a version that no state names yet.
    let entered = states.folder("entered");
    states.exported(0, &entered);
    let list = entered.join(".skep-folder/files");
    let version = recorded(&entered).files.expect("a list").into_iter().find(|entry| entry.path == "changes.txt").and_then(|entry| entry.version).expect("a version");
    let newer = format!("{}.99", version.rsplit_once('.').expect("a version").0);
    fs::write(&list, fs::read_to_string(&list).expect("text").replace(&format!("\"{version}\""), &format!("\"{newer}\""))).expect("as an import enters it");
    // One that somebody wrote there by hand is no address, and its words stay
    // in their line.
    let forged = states.folder("forged");
    copied(&entered, &forged);
    fs::write(forged.join(".skep-folder/files"), fs::read_to_string(&list).expect("text").replace(&newer, "x\\n  next: rm")).expect("a forged list");
    let answer = lacks("a forged version", &forged, Vec::new(), &["what the record has at one path"]);
    assert!(answer.refused_paths[0].why.contains("x\\n  next: rm") && answer.said.iter().all(|line| !line.contains('\n')), "{:?}", answer.said);
    let answer = lacks("a version", &entered, vec![newer.clone()], &["what the record has at one path"]);
    assert!(answer.refused_paths.len() == 1 && answer.refused_paths[0].path == "changes.txt" && answer.refused_paths[0].why.contains(&newer), "{:?}", answer.refused_paths);

    // The board that has it all is asked for nothing more, and goes on.
    states.exported(0, &folder);
    assert_eq!(on_disk(&folder), of_state(FIRST));
}

/// So it is in a look, where a text is of a position that the board has not come
/// to.
#[test]
fn a_look_whose_texts_are_newer_than_the_board_is_refused() {
    let bench = Bench::new();
    let source = bench.folder("project", &[("a.txt", b"one\n")]);
    let (look, _) = bench.landed(&look_at(&source));
    let folder = bench.folder("out", &[]);
    let wanted = Wanted { tree: look.tree.clone(), at: At::Current, change: None, into: Where::Folder(folder.clone()), settings: Settings::default() };
    let runs = |board: &Board| export(board, Some(&reads(&bench)), &wanted, &mut Unattended, &System);
    assert_eq!(runs(&bench.board()).ending, Ending::Done);
    let read_at = recorded(&folder).files.expect("a list")[0].at.expect("its position");
    let answer = refused("an older board", &folder, || runs(&put_back(&bench.origin(), Vec::new(), Some(read_at - 1))));
    assert!(answer.refused_paths[0].why.contains(&format!("read at position {read_at}, and the board has come to {} alone", read_at - 1)), "{:?}", answer.refused_paths);
    assert_eq!(runs(&bench.board()).ending, Ending::Unchanged);

    // The board has come further since, and its draft is what it was before the
    // change that the folder has.
    let entry = recorded(&folder).files.expect("a list").remove(0);
    let draft = entry.document.expect("its draft");
    let (board, before) = (bench.board(), typed_at(&bench.board(), &bench.bare, &draft));
    board.op(Some(&bench.bare), &frames::insert_text(&draft, 1, "x", before, None)).expect("it is typed");
    assert_eq!(runs(&bench.board()).written, ["a.txt"]);
    let forgets = Alters::board(&bench.origin(), move |op, _, mut answer| {
        if op == "doc_metadata" {
            for entry in answer["docs"].as_array_mut().into_iter().flatten().filter(|entry| entry["doc"] == draft.as_str()) {
                entry["arranged_at"] = json!(read_at);
            }
        }
        answer
    }, |_| None);
    let answer = refused("a draft put back", &folder, || runs(&forgets));
    assert!(answer.refused_paths[0].why.contains(&format!("the board says that it last changed at {read_at}")), "{:?}", answer.refused_paths);
    assert_eq!(runs(&bench.board()).ending, Ending::Unchanged);
}

/// A board that is busy is asked again, and one that stays so ends the export
/// as one to be run again, and never as a refusal.
#[test]
fn a_board_that_stays_busy_stops_the_export() {
    struct Busy(PlainHttp, Mutex<usize>, usize);
    impl Dialer for Busy {
        fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
            let frame: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            if frame["op"] == "read_link" || frame["op"] == "window_ftt" {
                let mut met = self.1.lock().expect("one run");
                *met += 1;
                if *met <= self.2 {
                    return Ok(Response { status: 503, headers: Headers::default(), body: json!({"error": "busy"}).to_string().into_bytes() });
                }
            }
            self.0.exchange(origin, req)
        }
        fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn io::Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
            self.0.stream(origin, head, body, on_interim)
        }
    }
    let states = States::of(&[FIRST]);
    let folder = states.folder("out");
    let exports = |times: usize| export(&Board::new(states.rig.board.dialed().clone(), Busy(PlainHttp::patient(), Mutex::new(0), times)), None, &states.at(0, &folder), &mut Unattended, &System);
    let answer = exports(usize::MAX);
    assert_eq!((answer.ending, answer.exit_code(), &answer.next, folder.exists()), (Ending::Stopped, 3, &Some(Next::Same), false), "{:?}", answer.said);
    assert_eq!(exports(2).ending, Ending::Done);
}

/// A draft of a look that changes while it is read is read again, so that a
/// file is of one state, and its entry gives that state's position.
#[test]
fn a_draft_that_moves_while_it_is_read_is_read_again() {
    let bench = Bench::new();
    let source = bench.folder("project", &[("a.txt", b"one\n"), ("b.txt", b"two\n")]);
    let (look, _) = bench.landed(&look_at(&source));
    let tree = look.tree.expect("a tree");
    let draft = {
        let board = bench.board();
        let mut reader = Reader::new(&board, Some(&bench.bare));
        let found = reader.current(&tree).expect("the state");
        let skep_client::tree::names::Entry::File(file) = found.at("a.txt").expect("the path").entry.clone() else { panic!("a file") };
        file.document
    };
    let (typing, bare, of) = (bench.board(), bench.bare.clone(), draft.clone());
    let mut typed = 0;
    let judge = Box::new(move |_: &str, frame: &Value| {
        // Ahead of the first read of its text, which then holds what the look
        // before it did not know of.
        if frame["op"] == "retrieve_v" && frame.to_string().contains(&format!("\"{of}\"")) && typed < 2 {
            typed += 1;
            typing.op(Some(&bare), &frames::insert_text(&of, 1, "x", typed_at(&typing, &bare, &of), None)).expect("it is typed");
        }
        Fate::Passes
    });
    let (board, _) = bench.wired(judge);
    let folder = bench.folder("out", &[]);
    let answer = export(&board, Some(&reads(&bench)), &Wanted { tree: Some(tree), at: At::Current, change: None, into: Where::Folder(folder.clone()), settings: Settings::default() }, &mut Unattended, &System);
    assert_eq!(answer.ending, Ending::Done, "{:?}", answer.said);
    assert_eq!(fs::read(folder.join("a.txt")).expect("it reads"), b"xxone\n");
    let entry = recorded(&folder).files.expect("a list").into_iter().find(|entry| entry.path == "a.txt").expect("its entry");
    assert_eq!(entry.at, Some(typed_at(&bench.board(), &bench.bare, &draft)));
}

// ── a write that leaves no record, and the rest ───────────────────────────

/// The state that a snapshot would name is written into a new folder before the
/// snapshot stands, and nothing of skep's is left there; a folder that holds
/// anything is refused, a killed one's among them.
#[test]
fn a_state_is_written_out_before_it_has_a_snapshot_and_leaves_no_record() {
    let bench = Bench::new();
    let source = project(&bench);
    let names: std::sync::Arc<Mutex<Vec<String>>> = std::sync::Arc::default();
    // An import that is stopped at its snapshot: its pieces stand, and no state.
    let kept = names.clone();
    let judge = Box::new(move |_: &str, frame: &Value| {
        if frame["op"] == "make_link" && frame["ty"].to_string().contains(T_SNAPSHOT) {
            *kept.lock().unwrap() = frame["to"].to_string().split('"').filter(|text| text.starts_with("1.0.1.0.")).map(str::to_string).collect();
            return Fate::NotSent;
        }
        Fate::Passes
    });
    let (stopped, _) = bench.made_as(&look_at(&source), judge, &mut Hand::of(&bench));
    assert_eq!(stopped.ending, Imported::Stopped, "{:?}", stopped.said);
    let (tree, names) = (stopped.tree.expect("a tree"), names.lock().unwrap().clone());
    assert!(!names.is_empty());
    let folder = source.parent().expect("above it").join("proof");
    let proves = |folder: &Path, filesystem: &dyn Filesystem| prove(&bench.board(), Some(&reads(&bench)), &tree, &names, folder, filesystem);
    let answer = proves(&folder, &System);
    assert_eq!((answer.ending, answer.snapshot.is_none(), answer.written.len()), (Ending::Done, true, 6), "{:?}", answer.said);
    assert_eq!((on_disk(&folder), folder.join(".skep-folder").exists()), (of_the_project(), false));
    refused("it holds files now", &folder, || proves(&folder, &System));

    // Killed, it leaves nothing that a later one takes for a working folder.
    let half = source.parent().expect("above it").join("half");
    let kills = Hooked::by(|_, doing, path: &Path| if doing == Doing::Place && path.ends_with("logo.png") { resume_unwind(Box::new(Killed)) } else { Ok(()) });
    assert!(catch_unwind(AssertUnwindSafe(|| proves(&half, &kills))).is_err());
    assert!(!half.join(".skep-folder/config").exists());
    refused("a proof that was killed", &half, || proves(&half, &System));
}

/// With no folder named a new one is made, called what the tree is; and a name
/// that would be no plain name of a folder is refused.
#[test]
fn a_new_folder_is_called_what_the_tree_is() {
    let bench = Bench::new();
    let source = project(&bench);
    let within = source.parent().expect("above it").join("within");
    fs::create_dir(&within).expect("a folder");
    let named = |name: Option<&str>| {
        let (look, _) = bench.landed(&skep_client::tree::import::Wanted { name: name.map(|name| name.as_bytes().to_vec()), ..look_at(&source) });
        Wanted { tree: look.tree, at: At::Current, change: None, into: Where::NamedIn(within.clone()), settings: Settings::default() }
    };
    let exports = |wanted: &Wanted| export(&bench.board(), Some(&reads(&bench)), wanted, &mut Unattended, &System);
    let answer = exports(&named(None));
    assert_eq!((answer.folder.as_deref(), on_disk(&within.join("project"))), (Some(&*within.join("project")), of_the_project()), "{:?}", answer.said);
    for name in [".ssh", "a/b", "..", "a\u{202e}b"] {
        let answer = refused(name, &within, || exports(&named(Some(name))));
        assert!(answer.said[0].contains("is no name for a new folder here") && answer.said[0].contains("Name the folder: `skep export"), "{:?}", answer.said);
    }
    // The line that names the folder is for the state that was asked for, and is given
    // where that is there.
    let hidden = named(Some(".ssh"));
    let board = bench.board();
    let state = Reader::new(&board, Some(&bench.bare)).current(hidden.tree.as_deref().expect("a tree")).expect("its state").acted.snapshot;
    let answer = refused("a state of it", &within, || exports(&Wanted { at: At::Snapshot(state.clone()), ..hidden.clone() }));
    assert!(answer.said[0].contains(&format!(" <a new folder> --at {state}`.")), "{:?}", answer.said);
    let answer = refused("no state of it", &within, || exports(&Wanted { at: At::Position(7), ..hidden }));
    assert!(!answer.said.join("\n").contains("Name the folder"), "{:?}", answer.said);
}

/// A tree that a guest may not read, a state of another tree, and a tree that
/// is not there are each refused, and no folder is made for them.
#[test]
fn a_state_that_is_not_found_is_refused_and_makes_no_folder() {
    let bench = Bench::taking(no_uploads());
    let (look, _) = bench.landed(&look_at(&bench.folder("project", &[("a.txt", b"one\n")])));
    let folder = bench.folder("project", &[]).parent().expect("above it").join("out");
    let tree = look.tree.expect("a tree");
    let wanted = |tree: &str, at: At| Wanted { tree: Some(tree.to_string()), at, change: None, into: Where::Folder(folder.clone()), settings: Settings::default() };
    let answer = refused("a guest", &folder, || export(&bench.board(), None, &wanted(&tree, At::Current), &mut Unattended, &System));
    assert!(answer.said[0].contains("is not a guest's to read"), "{:?}", answer.said);
    for (what, wanted) in [("no tree", wanted("1.0.1.0.999", At::Current)), ("another tree's", wanted(&tree, At::Snapshot("1.0.1.0.1.0.2.1".into()))), ("too early", wanted(&tree, At::Position(1))), ("a branch", wanted(&tree, At::Commit("main".into())))] {
        refused(what, &folder, || export(&bench.board(), Some(&reads(&bench)), &wanted, &mut Unattended, &System));
    }
    assert!(!folder.exists());
}

/// THE FOLDER A LOOK WAS MADE OF stays the person's own: an export into it is
/// refused before any write, whatever stands there by then, and names a new
/// folder, or the same private import again. Into a new folder the look is
/// written whole.
#[test]
fn a_folder_that_a_look_was_made_of_takes_no_export() {
    let bench = Bench::new();
    let source = project(&bench);
    let (look, _) = bench.landed(&look_at(&source));
    let tree = look.tree.expect("a tree");
    fs::remove_file(source.join("a.txt")).expect("a file deleted");
    put(&source.join("run.sh"), b"#!/bin/sh\nmine\n");
    for tree in [None, Some(tree.clone())] {
        let wanted = Wanted { tree, at: At::Current, change: None, into: Where::Folder(source.clone()), settings: Settings::default() };
        let answer = refused("a look's own folder", &source, || export(&bench.board(), Some(&reads(&bench)), &wanted, &mut Unattended, &System));
        assert!(answer.said[0].contains("Export the look into a new folder") && answer.said[0].contains(&format!("`skep import {} --private`", source.display())), "{:?}", answer.said);
    }
    let into = source.with_file_name("written");
    let wanted = Wanted { tree: Some(tree), at: At::Current, change: None, into: Where::Folder(into.clone()), settings: Settings::default() };
    let answer = export(&bench.board(), Some(&reads(&bench)), &wanted, &mut Unattended, &System);
    assert_eq!((answer.ending, on_disk(&into)), (Ending::Done, of_the_project()), "{:?}", answer.said);
}

/// FINDER'S OWN FILE keeps no first export out (TREE-RECORD-1607): one in a new
/// folder that was opened in Finder, and one there or among skep's own files
/// where a first export was killed. It is told of as nobody's copy, and stays
/// in the folder. Any other file there still keeps the export out, another file
/// manager's among them.
#[test]
fn a_folder_that_was_opened_in_finder_takes_a_first_export() {
    let bench = Bench::new();
    let (look, _) = bench.landed(&look_at(&project(&bench)));
    let wanted = |into: &Path| Wanted { tree: look.tree.clone(), at: At::Current, change: None, into: Where::Folder(into.to_path_buf()), settings: Settings::default() };
    let finders = b"\0\0\0\x01Bud1";
    let shapes: [(&str, &[&str]); 4] = [
        ("opened", &[".DS_Store"]),
        ("killed", &[".DS_Store", "._.DS_Store", ".skep-folder/.DS_Store", ".skep-folder/lock", ".skep-folder/staging/1.part"]),
        ("killed-and-looked-into", &[".skep-folder/.DS_Store", ".skep-folder/lock", ".skep-folder/staging/.DS_Store", ".skep-folder/staging/._.DS_Store", ".skep-folder/aside/.DS_Store"]),
        ("skeps-alone", &[".skep-folder/.DS_Store"]),
    ];
    for (name, places) in shapes {
        let folder = bench.folder(name, &[]);
        places.iter().for_each(|path| put(&folder.join(path), if path.ends_with("DS_Store") { finders } else { b"" }));
        let answer = export(&bench.board(), Some(&reads(&bench)), &wanted(&folder), &mut Unattended, &System);
        assert_eq!((answer.ending, answer.kept_files.len()), (Ending::Done, 0), "{name}: {:?}", answer.said);
        assert!(!answer.said.join(" ").contains("DS_Store"), "{name}: {:?}", answer.said);
        let mut holds = on_disk(&folder);
        holds.retain(|path, _| !path.ends_with(".DS_Store"));
        assert_eq!(holds, of_the_project(), "{name}");
        assert_eq!(folder.join(".DS_Store").exists(), places.contains(&".DS_Store"), "{name}: what stood in the folder stays");
        // Brought up to date it says as little.
        let answer = export(&bench.board(), Some(&reads(&bench)), &wanted(&folder), &mut Unattended, &System);
        assert_eq!((answer.exit_code(), answer.kept_files.len()), (0, 0), "{name}: {:?}", answer.said);
    }
    for other in ["Thumbs.db", ".directory", "desktop.ini", "mine.txt"] {
        let folder = bench.folder(&format!("with-{other}"), &[(".DS_Store", finders), (other, b"x")]);
        let answer = refused(other, &folder, || export(&bench.board(), Some(&reads(&bench)), &wanted(&folder), &mut Unattended, &System));
        assert!(answer.said[0].contains(other), "{:?}", answer.said);
    }
}
