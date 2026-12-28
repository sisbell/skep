//! What the folder's filesystem keeps of a state, tried before anything of the
//! folder is touched.
//!
//! No table says which names a filesystem refuses, folds into one or gives back
//! in other bytes: one refuses a code point that Unicode has not assigned, and
//! takes a ligature for two letters its own way. So the names a state has are
//! made, in a folder of the staging folder's, wherever they are not plain ones
//! that every filesystem keeps apart, and what comes back is looked at
//! (TREE-RECORD-1609, TREE-RECORD-1612). The same is done of a symlink's
//! target (TREE-RECORD-1611) and of the executable bit.
//!
//! All that a trial makes is empty files, symlinks and folders, and nothing else
//! is taken away with it: a file that holds something is no trial's.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io;

use super::disk::{above, names_in};
use super::RefusedPath;
use crate::tree::dir::{is_no_folder, Dir, Id};
use crate::tree::names::{Entry, Names};
use crate::tree::record::{disk, Doing, Fault, Filesystem, FOLDER, NO_TREES};
use crate::tree::source::shown;

/// The folder that the names are tried in, beside the staged files.
pub(super) const TRIAL: &str = "trial";

/// Tries what `names` need of the filesystem that `staging` stands on, and
/// returns what it would not keep, each by its path.
///
/// # Errors
///
/// [`Fault::Own`] where something that is no trial's stands at its place;
/// [`Fault::Disk`] where the trial itself could not be made.
pub(super) fn refused(staging: &Dir, names: &Names, filesystem: &dyn Filesystem) -> Result<Vec<RefusedPath>, Fault> {
    let at = staging.at().join(TRIAL);
    if !clear(staging)? {
        return Err(Fault::Own { path: at, is: "a file" });
    }
    filesystem.before(Doing::Stage, &at).map_err(disk(&at, "made"))?;
    let trial = inner(staging, TRIAL)?;
    let mut refused = Vec::new();
    names_kept(&trial, names, &mut refused)?;
    skeps_own(&trial, names, &mut refused)?;
    modes_kept(&trial, names, filesystem, &mut refused)?;
    targets_kept(&trial, names, &mut refused)?;
    filesystem.before(Doing::Remove, &at).map_err(disk(&at, "taken away"))?;
    clear(staging)?;
    Ok(refused)
}

/// Makes a folder in `within`, and opens it.
fn inner(within: &Dir, name: &str) -> Result<Dir, Fault> {
    let name = OsStr::new(name);
    within.new_folder(name, 0o700).and_then(|()| within.enter(name)).map_err(disk(&within.at().join(name), "made"))
}

/// Takes away what a trial left in `staging`, and returns whether nothing
/// stands at its place then.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn clear(staging: &Dir) -> Result<bool, Fault> {
    cleared(staging, OsStr::new(TRIAL)).map_err(disk(&staging.at().join(TRIAL), "taken away"))
}

fn cleared(within: &Dir, name: &OsStr) -> io::Result<bool> {
    let dir = match within.enter(name) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(e) if is_no_folder(&e) => return Ok(false),
        dir => dir?,
    };
    let mut whole = true;
    for name in dir.names()? {
        let seen = dir.look(&name)?;
        if seen.is_dir() {
            whole &= cleared(&dir, &name)?;
        } else if seen.is_symlink() || seen.is_file() && seen.stat.size == 0 {
            dir.remove_file(&name)?;
        } else {
            whole = false;
        }
    }
    if whole {
        within.remove_folder(name)?;
    }
    Ok(whole)
}

/// Returns whether every filesystem keeps `name` as it is, and apart from any
/// other plain one that differs in more than its case.
fn is_plain(name: &str) -> bool {
    name.len() <= 200 && !name.ends_with(['.', ' ']) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-+@,=~()[]{}#%&!'".contains(&b))
}

/// Tries each folder's names, those of the folders in it among them: two of
/// them may be one there, though no two paths are.
fn names_kept(trial: &Dir, names: &Names, refused: &mut Vec<RefusedPath>) -> Result<(), Fault> {
    let mut folders: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for path in names.iter().map(Entry::path) {
        for whole in above(path).chain([path]) {
            let (folder, name) = whole.rsplit_once('/').unwrap_or(("", whole));
            folders.entry(folder).or_default().insert(name);
        }
    }
    let path_of = |folder: &str, name: &str| if folder.is_empty() { name.to_string() } else { format!("{folder}/{name}") };
    for (k, (folder, names)) in folders.iter().enumerate() {
        // Among plain names alone only a difference in case can be dropped.
        let doubtful: Vec<&&str> = if names.iter().all(|name| is_plain(name)) {
            let mut lower: BTreeMap<String, Vec<&&str>> = BTreeMap::new();
            for name in names {
                lower.entry(name.to_ascii_lowercase()).or_default().push(name);
            }
            lower.into_values().filter(|alike| alike.len() > 1).flatten().collect()
        } else {
            names.iter().collect()
        };
        if doubtful.is_empty() {
            continue;
        }
        let dir = inner(trial, &k.to_string())?;
        let mut made: BTreeMap<Id, &str> = BTreeMap::new();
        let mut kept: BTreeSet<&str> = BTreeSet::new();
        for name in doubtful {
            let (own, file) = (OsStr::new(name), dir.at().join(name));
            match dir.new_file(own, 0o600) {
                Ok(_) => {
                    made.insert(dir.look(own).map_err(disk(&file, "looked at"))?.id, name);
                    kept.insert(name);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let id = dir.look(own).map_err(disk(&file, "looked at"))?.id;
                    let other = made.get(&id).copied().unwrap_or_default();
                    let why = format!("this filesystem takes it and {} for one name", shown(path_of(folder, other).as_bytes()));
                    refused.push(RefusedPath::of(path_of(folder, name), why));
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded | io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem) => return Err(disk(&file, "made")(e)),
                Err(e) => refused.push(RefusedPath::of(path_of(folder, name), format!("this filesystem does not take the name: {e}"))),
            }
        }
        let listed = names_in(&dir)?;
        for name in kept.iter().filter(|name| !listed.iter().any(|listed| listed.as_encoded_bytes() == name.as_bytes())) {
            refused.push(RefusedPath::of(path_of(folder, name), "this filesystem gives the name back in other bytes"));
        }
    }
    Ok(())
}

/// Refuses each path with a name in it that this filesystem takes for one of
/// [`NO_TREES`] (TREE-RECORD-1610): skep's own folder, or that of a person's keys, under
/// which every reader leaves out what stands.
fn skeps_own(trial: &Dir, names: &Names, refused: &mut Vec<RefusedPath>) -> Result<(), Fault> {
    let mut dirs = Vec::new();
    for (k, own) in NO_TREES.into_iter().enumerate() {
        let dir = inner(trial, &format!("own-{k}"))?;
        dir.new_file(OsStr::new(own), 0o600).map_err(disk(dir.at(), "written"))?;
        dirs.push((own, dir));
    }
    let mut asked: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    for path in names.iter().map(Entry::path) {
        let doubtful = path.split('/').filter(|name| NO_TREES.iter().any(|own| name.eq_ignore_ascii_case(own)) || !name.is_ascii());
        let is_one = |name| *asked.entry(name).or_insert_with(|| dirs.iter().find(|(_, dir)| dir.look(OsStr::new(name)).is_ok()).map(|(own, _)| *own));
        if let Some(own) = doubtful.filter_map(is_one).next() {
            let is = if own == FOLDER { "the folder that holds what skep keeps" } else { "what the folder is called that a person's keys stand in" };
            refused.push(RefusedPath::of(path, format!("`{own}` is {is}, and no file of a tree is written there")));
        }
    }
    Ok(())
}

/// Tries the executable bit, where the state has a file that may be run. It is
/// the owner's bit alone that is asked of, so the two files that try it are the
/// owner's alone.
fn modes_kept(trial: &Dir, names: &Names, filesystem: &dyn Filesystem, refused: &mut Vec<RefusedPath>) -> Result<(), Fault> {
    let runs = |entry: &Entry| matches!(entry, Entry::File(file) if file.executable.is_some());
    let [plain, run] = [("plain", 0o600, false), ("run", 0o700, true)].map(|(name, mode, executable)| {
        let (own, at) = (OsStr::new(name), trial.at().join(name));
        let seen = trial.new_file(own, mode).and_then(|_| trial.look(own));
        seen.map(|seen| (filesystem.mode(&at, seen.mode) & 0o100 != 0) == executable).map_err(disk(&at, "made"))
    });
    let (plain, run) = (plain?, run?);
    for entry in names.iter().filter(|entry| matches!(entry, Entry::File(_)) && !if runs(entry) { run } else { plain }) {
        refused.push(RefusedPath::of(entry.path(), "whether a file may be run is not kept by this filesystem"));
    }
    Ok(())
}

/// Makes each symlink of the state, and reads its target back.
fn targets_kept(trial: &Dir, names: &Names, refused: &mut Vec<RefusedPath>) -> Result<(), Fault> {
    for (k, entry) in names.iter().enumerate() {
        let Entry::Symlink(symlink) = entry else { continue };
        let name = format!("to-{k}");
        let (own, at) = (OsStr::new(&name), trial.at().join(&name));
        let why = match trial.new_symlink(own, &symlink.target) {
            Err(e) if matches!(e.kind(), io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded) => return Err(disk(&at, "made")(e)),
            Err(e) => format!("a symlink with its target cannot be made here: {e}"),
            Ok(()) => match trial.target(own) {
                Ok(target) if target == symlink.target => continue,
                Ok(_) => "this filesystem gives its target back in other bytes".to_string(),
                Err(e) => return Err(disk(&at, "read")(e)),
            },
        };
        refused.push(RefusedPath::of(&symlink.path, why));
    }
    Ok(())
}
