//! Files of a working folder that a line names one by one, to be brought into a change of
//! the folder's project.
//!
//! Nothing here asks a board, and nothing is written but the folder's record at the end.
//!
//! **Which folder.** The one that the files lie in, by the nearest record above them, and
//! not the one that the line is typed in (SOURCE-CLIENT-1753). Files of two folders, or of
//! one and of none, are refused together ([`Apart`]; SOURCE-CLIENT-1786,
//! SOURCE-CLIENT-1821). Where they lie in no working folder each goes to the path that was
//! typed (SOURCE-CLIENT-1574).
//!
//! **Which name.** The one that the folder lists, where the disk takes the typed one for it
//! (SOURCE-CLIENT-1843). Nothing comes in through a symlink, for what it leads to may lie
//! outside the folder (SOURCE-CLIENT-1505).
//!
//! **Read once.** What is looked through for secrets, compared and sent is one reading.
//!
//! **What stays out.** A path that an ignore file, git or a pattern of the project's own
//! import leaves out is no less left out for being typed, since a shell types each name that
//! a `*` matches ([`left_out`]; TREE-RECORD-1877, TREE-RECORD-1876); so is a file of a
//! person's key store.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use super::checks::rule_of;
use super::keys::store_around;
use crate::allow::Lines;
use crate::leak_gate::kinds::holds_keys_by_name;
use crate::leak_gate::{agent_first, in_a_file, judged_by, look_at_name, sort_by_lines, InThing, Match, Out, OwnSecrets, Place, Stopped, ToAllow, Unjudged};
use crate::board::Token;
use crate::media::MAX_FILE_BYTES;
use crate::sheet::shell_word;
use crate::tree::read::Statement;
use crate::tree::record::{self, is_a_trees, Config, Entered, Fault, File, Hash, Kind, Standing};
use crate::tree::source::class::{is_text, LeftOut};
#[cfg(feature = "merge")]
use crate::tree::source::folder::listed;
use crate::tree::source::folder::{staying_out, Recorded};
use crate::tree::source::{shown, Refused};
use crate::tree::typed::Settings;

/// The most bytes that one line brings in: what one publication takes of new words, in
/// which a change is handed in whole or not at all (SOURCE-CLIENT-1849).
pub const MOST_BYTES: u64 = 1 << 20;

/// A file that a line names, as it stands in its folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// Its path from the project's root.
    pub path: String,
    /// Where it stands.
    pub at: PathBuf,
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Whether it may be run.
    pub may_run: bool,
}

impl Named {
    /// Returns whether it is a text, by the test that an import classes a file by.
    pub fn is_text(&self) -> bool {
        is_text(&self.bytes)
    }
}

/// Why a name is none of a file that can be brought in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTaken {
    /// Nothing stands there.
    Nothing,
    /// A folder does.
    Folder,
    /// Something else that is no file does.
    NoFile(&'static str),
    /// It is a symlink, or leads through the one at this place.
    Symlink(PathBuf),
    /// Its name is no text.
    NoName,
    /// No project holds a file under such a name.
    NoTrees,
    /// It leads to no place in a project, and there is no working folder to say which is
    /// meant: it is typed from the root, or with a `..`.
    NoPlace,
    /// It is in this key store.
    Keys(PathBuf),
    /// It is larger than any file that skep holds: its size.
    TooLarge(u64),
    /// It went on changing while it was read.
    Changed,
    /// It was not read.
    Unread(String),
}

/// The names of a line, found: the folder that they lie in, where there is one, and each.
#[derive(Debug)]
pub struct Found {
    /// The working folder's root with what its record says.
    pub folder: Option<(PathBuf, Config)>,
    /// What each name comes to, in the order of the line.
    pub files: Vec<(PathBuf, Result<Named, NotTaken>)>,
}

/// Why the names of a line go together to no project.
#[derive(Debug)]
pub enum Apart {
    /// They lie in two working folders.
    Two(PathBuf, PathBuf),
    /// One lies in a working folder and another in none.
    OneInNone {
        /// The folder.
        folder: PathBuf,
        /// The name that lies in none.
        other: PathBuf,
    },
    /// A folder's record does not read.
    Record(Fault),
}

/// Returns `typed` from the root of the system, each `..` taken with the name ahead of it;
/// the first symlink among those names is the inner error.
fn lexical(here: &Path, typed: &Path) -> Result<PathBuf, PathBuf> {
    let mut at = PathBuf::new();
    for part in here.join(typed).components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if fs::symlink_metadata(&at).is_ok_and(|seen| seen.is_symlink()) {
                    return Err(at);
                }
                at.pop();
            }
            part => at.push(part),
        }
    }
    Ok(at)
}

/// Finds the files that `typed` name, each from the folder `here`, and reads each once.
/// `stores` are the places where whoever imports keeps keys.
///
/// # Errors
///
/// [`Apart`]. What is wrong with one file alone is told with it.
pub fn find(here: &Path, typed: &[PathBuf], stores: &[PathBuf]) -> Result<Found, Apart> {
    let whole: Vec<Result<PathBuf, PathBuf>> = typed.iter().map(|typed| lexical(here, typed)).collect();
    let mut folder: Option<(PathBuf, PathBuf, Config)> = None;
    let mut in_none = None;
    for (typed, at) in typed.iter().zip(&whole) {
        let Ok(at) = at else { continue };
        match record::nearest(at.parent().unwrap_or(at)).map_err(Apart::Record)? {
            None => in_none = in_none.or(Some(typed)),
            Some((root, config)) => {
                let real = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
                match &folder {
                    Some((_, own, _)) if *own != real => return Err(Apart::Two(own.clone(), real)),
                    Some(_) => {}
                    None => folder = Some((root, real, config)),
                }
            }
        }
    }
    if let (Some((_, folder, _)), Some(other)) = (&folder, in_none) {
        return Err(Apart::OneInNone { folder: folder.clone(), other: other.clone() });
    }
    let one = |typed: &PathBuf, at: Result<PathBuf, PathBuf>| {
        let at = at.map_err(NotTaken::Symlink)?;
        // Each spells the folder's root in its own way, so the root is found anew for each.
        let root = match &folder {
            Some((_, real, _)) => at.ancestors().skip(1).find(|above| fs::canonicalize(above).is_ok_and(|above| above == *real)).map(Path::to_path_buf).ok_or_else(|| NotTaken::Symlink(at.parent().unwrap_or(&at).to_path_buf()))?,
            None if typed.components().any(|part| !matches!(part, Component::Normal(_) | Component::CurDir)) => return Err(NotTaken::NoPlace),
            None => here.to_path_buf(),
        };
        taken(&root, &at, stores)
    };
    let files = typed.iter().zip(whole).map(|(typed, at)| (typed.clone(), one(typed, at))).collect();
    Ok(Found { folder: folder.map(|(_, real, config)| (real, config)), files })
}

/// Reads the file at `at`, which lies beneath `root`.
fn taken(root: &Path, at: &Path, stores: &[PathBuf]) -> Result<Named, NotTaken> {
    let unread = |e: io::Error| NotTaken::Unread(e.to_string());
    let mut path = Vec::new();
    let mut place = root.to_path_buf();
    for name in at.strip_prefix(root).map_err(|_| NotTaken::NoPlace)?.components() {
        let typed = place.join(name);
        let seen = fs::symlink_metadata(&typed).map_err(|e| if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) { NotTaken::Nothing } else { unread(e) })?;
        if seen.is_symlink() {
            return Err(NotTaken::Symlink(typed));
        }
        // As the folder lists it: two spellings can find one file.
        let listed: Vec<_> = fs::read_dir(&place).and_then(|names| names.map(|entry| Ok(entry?.file_name())).collect::<io::Result<_>>()).map_err(unread)?;
        let own = if listed.iter().any(|own| own == name.as_os_str()) {
            name.as_os_str().to_os_string()
        } else {
            let is_it = |other: &&std::ffi::OsString| fs::symlink_metadata(place.join(other)).is_ok_and(|other| (other.dev(), other.ino()) == (seen.dev(), seen.ino()));
            listed.iter().find(is_it).cloned().ok_or(NotTaken::Nothing)?
        };
        place.push(&own);
        path.push(own.into_string().map_err(|_| NotTaken::NoName)?);
    }
    let seen = fs::symlink_metadata(&place).map_err(unread)?;
    if seen.is_dir() {
        return Err(NotTaken::Folder);
    }
    if !seen.is_file() {
        let kind = seen.file_type();
        return Err(NotTaken::NoFile(if kind.is_fifo() { "a pipe" } else if kind.is_socket() { "a socket" } else { "a device" }));
    }
    let path = path.join("/");
    if !is_a_trees(&path) {
        return Err(NotTaken::NoTrees);
    }
    if let Some(store) = store_around(&place, stores) {
        return Err(NotTaken::Keys(store));
    }
    // How much of it is new is asked later: one that the project has already sends nothing.
    if seen.len() > MAX_FILE_BYTES {
        return Err(NotTaken::TooLarge(seen.len()));
    }
    let look = |seen: &fs::Metadata| (seen.dev(), seen.ino(), seen.size(), seen.mtime(), seen.mtime_nsec(), seen.ctime(), seen.ctime_nsec());
    let mut file = fs::File::open(&place).map_err(unread)?;
    let mut bytes = Vec::new();
    if look(&file.metadata().map_err(unread)?) != look(&seen) {
        return Err(NotTaken::Changed);
    }
    Read::by_ref(&mut file).take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes).map_err(unread)?;
    if look(&file.metadata().map_err(unread)?) != look(&seen) || bytes.len() as u64 != seen.len() {
        return Err(NotTaken::Changed);
    }
    Ok(Named { path, at: place, bytes, may_run: seen.mode() & 0o100 != 0 })
}

// ── what the folder says of them ──────────────────────────────────────────

/// Reads what the record of the folder at `root` says of each path; `None` where the list is
/// lost, and is to be made again.
///
/// # Errors
///
/// A record that does not read, a list in another build's form among it.
pub fn entries(root: &Path) -> Result<Option<Vec<File>>, Fault> {
    Ok(match record::look(root)? {
        Standing::Record(record) => record.files,
        _ => None,
    })
}

/// Returns why each of `paths` stays out of the folder at `root`, where it does: by the
/// ignore files there, by git, or by a pattern that `statement`, the record of the project's
/// state, gives (TREE-RECORD-1876, TREE-RECORD-1877).
///
/// # Errors
///
/// What keeps the folder from being listed.
pub fn left_out(root: &Path, statement: Option<&Statement>, recorded: &[File], paths: &[&str]) -> Result<Vec<Option<LeftOut>>, Refused> {
    let rule = statement.map(rule_of).unwrap_or_default();
    let recorded = Recorded { paths: recorded.iter().map(|file| file.path.as_bytes().to_vec()).collect::<BTreeSet<_>>(), within: &record::within };
    staying_out(root, &rule, &recorded, paths)
}

/// Returns each path of the folder at `root` that an import would take, by the same rules.
///
/// # Errors
///
/// As [`left_out`]'s.
#[cfg(feature = "merge")]
pub(crate) fn listed_in(root: &Path, statement: Option<&Statement>, recorded: &[File]) -> Result<BTreeSet<Vec<u8>>, Refused> {
    let rule = statement.map(rule_of).unwrap_or_default();
    let recorded = Recorded { paths: recorded.iter().map(|file| file.path.as_bytes().to_vec()).collect::<BTreeSet<_>>(), within: &record::within };
    listed(root, &rule, &recorded)
}

/// What stands by now at a path of the folder's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Now {
    /// Nothing.
    Gone,
    /// What the record says, and no other text.
    Same,
    /// Something else.
    Other,
}

/// Looks what stands at the path of `entry` in the folder at `root`.
pub fn now(root: &Path, entry: &File) -> Now {
    let at = root.join(&entry.path);
    match fs::symlink_metadata(&at) {
        Err(_) => Now::Gone,
        Ok(seen) if seen.is_file() && fs::read(&at).is_ok_and(|bytes| Hash::of(&bytes) == entry.hash) => Now::Same,
        Ok(_) => Now::Other,
    }
}

/// Enters into the record of the folder at `root` that each of `files`, a path with its
/// bytes' hash, its draft and the position of that, is a text of the change at `change`, and
/// was the person's own before (SOURCE-CLIENT-1508, SOURCE-CLIENT-1851). With no size and no
/// times, by which a later edit could be taken for none (SOURCE-CLIENT-1108).
///
/// # Errors
///
/// [`Fault`]. Nothing is entered then.
pub fn enter(root: &Path, change: &str, files: &[(String, Hash, String, u64)], waiting: &mut dyn FnMut()) -> Result<(), Fault> {
    let held = record::take(root, waiting)?;
    let entry = |(path, hash, draft, at): &(String, Hash, String, u64)| {
        Entered::Stands(File { path: path.clone(), document: Some(draft.clone()), version: None, at: Some(*at), change: Some(change.to_string()), sealed: None, kind: Kind::File { executable: false }, stat: None, hash: hash.clone(), somebodys: true, unknown: false })
    };
    let entered = held.enter(&files.iter().map(entry).collect::<Vec<_>>());
    held.leave();
    entered
}

// ── the check for secrets ─────────────────────────────────────────────────

/// Looks through what would come in, each file with its name, before any of it is sent: a
/// match stops the import, for the seal would refuse the same words and none of them leaves
/// the board again (SOURCE-CLIENT-1865). `lines` is asked for the owner's, where anything was
/// found (PUB-2834). Returns what those let pass.
///
/// # Errors
///
/// [`Stopped`], with every match that no line lets pass and all that could not be judged.
pub fn looked_through(files: &[&Named], own: &OwnSecrets, token: &Token, lines: impl FnOnce() -> Lines) -> Result<Vec<String>, Box<Stopped>> {
    let secrets = own.beside(Some(token));
    let look = |lines: &Lines| {
        let (mut matches, mut failed, mut let_pass) = (Vec::new(), Vec::new(), Vec::new());
        for (n, file) in files.iter().enumerate() {
            let what = || Place::Thing(format!("the name of file {} of this line", n + 1));
            let in_its_name = look_at_name(secrets, file.path.as_bytes());
            let is_spelled = in_its_name.as_ref().is_ok_and(Vec::is_empty);
            let (met, not_judged) = match in_its_name {
                Ok(found) => (found.into_iter().map(|found| Match::of(found, what())).collect(), Vec::new()),
                Err(_) => (Vec::new(), vec![(what(), None)]),
            };
            let (met, not_judged, passes) = sort_by_lines(met, not_judged, lines);
            matches.extend(met);
            failed.extend(not_judged);
            let_pass.extend(passes);
            let path = if is_spelled { shown(file.path.as_bytes()) } else { format!("file {} of this line, whose name is not spelled here", n + 1) };
            let place = |line: Option<u64>| Place::File { path: path.clone(), line, commit: None };
            let InThing { matches: met, let_pass: passes, failed: not_judged, .. } = in_a_file(&file.bytes, holds_keys_by_name(file.path.as_bytes(), true), secrets, place, lines);
            matches.extend(met);
            failed.extend(not_judged);
            let_pass.extend(passes);
        }
        (matches, failed, let_pass)
    };
    let none = Lines::none();
    let (mut matches, mut failed, mut let_pass) = look(&none);
    let mut read = none.read();
    if !(matches.is_empty() && failed.is_empty()) {
        let lines = lines();
        (matches, failed, let_pass) = look(&lines);
        read = lines.read();
    }
    let unjudged: Vec<Unjudged> = failed.into_iter().map(|(place, _)| Unjudged::Failed(place)).chain(secrets.unread().iter().cloned().map(Unjudged::Key)).collect();
    if matches.is_empty() && unjudged.is_empty() {
        return Ok(let_pass.iter().map(|one| format!("Not stopped for: {one}.")).collect());
    }
    Err(Box::new(Stopped { matches, unjudged, unlooked: Vec::new(), let_pass, lines: read, out: Out::Nothing, only_merged: false }))
}

/// Says what stopped an import of files named one by one, a line each. `spells` gives the
/// path of a file, as a place tells it, as it is typed where the line was.
pub fn told(stopped: &Stopped, settings: &Settings, spells: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut said = vec![match stopped.matches.len() {
        0 => "Nothing was sent: there is something in it that the check for secrets could not judge.".to_string(),
        1 => "Nothing was sent: the check for secrets found one in it.".to_string(),
        n => format!("Nothing was sent: the check for secrets found {n} in it."),
    }];
    said.extend(stopped.matches.iter().map(|one| format!("- {one}")));
    said.extend(stopped.unjudged.iter().map(|one| format!("- not judged: {one}")));
    said.extend(stopped.let_pass.iter().map(|one| format!("- not stopped for: {one}")));
    said.push("What an import brings into a change stays on the board for good, private, and the change could not be handed in with it: so nothing of it is sent.".to_string());
    said.push(format!("It was {}.", judged_by()));
    said.extend(stopped.lines.told().map(|lines| format!("It was {lines}.")));
    said.push(format!("What can be done: {}.", agent_first(&stopped.out)));
    let allows = |place: &Place| match place {
        Place::File { path, line: Some(_), .. } => spells(path).map_or(ToAllow::Unnamed, |path| ToAllow::Line(format!("skep allow {}{}", shell_word(&path), settings.words()))),
        _ => ToAllow::Nowhere,
    };
    let acts = stopped.acts_on_files(&["take it out of the file, and type the same line again".to_string()], &allows);
    said.extend(acts.iter().enumerate().map(|(n, act)| format!("{}. {act}.", n + 1)));
    said
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{symlink, PermissionsExt};

    use super::*;

    fn paths(found: &Found) -> Vec<Result<&str, &NotTaken>> {
        found.files.iter().map(|(_, file)| file.as_ref().map(|file| file.path.as_str())).collect()
    }

    /// Outside of a working folder a file goes to the path that was typed; and each thing
    /// that is no plain file is told as what it is.
    #[test]
    fn each_name_is_told_as_what_stands_there() {
        let dir = tempfile::tempdir().expect("a folder");
        let top = fs::canonicalize(dir.path()).expect("it resolves");
        fs::create_dir_all(top.join("a/b")).expect("folders");
        fs::write(top.join("a/b/new.txt"), "x\n").expect("a file");
        fs::write(top.join("run.sh"), "x\n").expect("a file");
        fs::set_permissions(top.join("run.sh"), fs::Permissions::from_mode(0o755)).expect("a mode");
        symlink(top.join("a/b"), top.join("link")).expect("a symlink");
        symlink("run.sh", top.join("one")).expect("a symlink");
        let typed = ["a/b/new.txt", "./run.sh", "a/b", "none", "link/new.txt", "one", "../x", "a/../run.sh"].map(PathBuf::from);
        let found = find(&top, &typed, &[]).expect("one folder, or none");
        assert!(found.folder.is_none());
        assert_eq!(paths(&found), [Ok("a/b/new.txt"), Ok("run.sh"), Err(&NotTaken::Folder), Err(&NotTaken::Nothing), Err(&NotTaken::Symlink(top.join("link"))), Err(&NotTaken::Symlink(top.join("one"))), Err(&NotTaken::NoPlace), Err(&NotTaken::NoPlace)]);
        assert_eq!(found.files.iter().filter_map(|(_, file)| file.as_ref().ok()).map(|file| file.may_run).collect::<Vec<_>>(), [false, true]);
    }

    /// On a disk that takes two spellings for one name a file goes by the one that the folder
    /// lists, its folders' too, and on any other the one that was typed finds nothing
    /// (SOURCE-CLIENT-1843).
    #[test]
    fn a_name_is_spelled_as_the_folder_lists_it() {
        let dir = tempfile::tempdir().expect("a folder");
        let top = fs::canonicalize(dir.path()).expect("it resolves");
        fs::create_dir(top.join("Src")).expect("a folder");
        fs::write(top.join("Src/Cafe\u{301}.txt"), "x\n").expect("a file");
        let folds = top.join("src/CAFE\u{301}.TXT").exists();
        let found = find(&top, &["src/CAFE\u{301}.TXT", "Src/Cafe\u{301}.txt"].map(PathBuf::from), &[]).expect("none");
        assert_eq!(paths(&found), [if folds { Ok("Src/Cafe\u{301}.txt") } else { Err(&NotTaken::Nothing) }, Ok("Src/Cafe\u{301}.txt")]);
    }

    /// A key store is known by the folder that it is.
    #[test]
    fn no_file_of_a_key_store_is_taken() {
        let dir = tempfile::tempdir().expect("a folder");
        let top = fs::canonicalize(dir.path()).expect("it resolves");
        fs::create_dir_all(top.join("store/keys")).expect("folders");
        fs::write(top.join("store/keys/ab.key"), "x").expect("a file");
        fs::write(top.join("store/notes.txt"), "x").expect("a file");
        let found = find(&top, &["store/notes.txt", "store/keys/ab.key"].map(PathBuf::from), &[top.join("store")]).expect("none");
        assert!(found.files.iter().all(|(_, file)| *file == Err(NotTaken::Keys(top.join("store")))), "{:?}", paths(&found));
    }
}
