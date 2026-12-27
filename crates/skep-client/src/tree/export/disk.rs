//! What stands in a working folder, looked at and never followed.
//!
//! An export reads the folder to compare it, and takes nothing of it for the
//! tree's text (TREE-RECORD-1577). It looks at a path by the filesystem's own
//! lookup of the path as it was recorded, so a name that the filesystem gives
//! back in another spelling is the same file (SOURCE-CLIENT-1056); and it goes
//! through no symlink, neither the last name of a path nor a folder above it
//! (TREE-RECORD-1576, SOURCE-CLIENT-1356).
//!
//! [`way`] is the one walk to a path: it opens each folder above it in the one
//! before, and gives the last of them held open, in which whoever changes
//! something then does so.

use std::collections::btree_map::{BTreeMap, Entry};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::tree::dir::{is_no_folder, Dir, Id};
use crate::tree::record::{disk, Fault, File, Filesystem, Hash, Held, Kind, Time};
use crate::tree::source::Stat;

/// What stands at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Seen {
    /// Nothing.
    Nothing,
    /// Nothing can: this name above it is no folder of this one's.
    Under(String),
    /// A file, whether it may be run, or a symlink with its target.
    One(One),
    /// A folder.
    Folder,
    /// A pipe, a socket or a device.
    Other,
}

impl Seen {
    /// Returns whether something stands there that is no folder.
    pub fn stands(&self) -> bool {
        matches!(self, Seen::One(_) | Seen::Other)
    }
}

/// A file or a symlink that was looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct One {
    /// What it is.
    pub kind: Kind,
    /// Its size and its times.
    pub stat: Stat,
    /// Which file it is.
    pub id: Id,
}

impl One {
    /// Returns whether the look alone tells that it is as `entry` has it: its
    /// figures are the entry's, and older than the moment they were looked at
    /// (SOURCE-CLIENT-1057, SOURCE-CLIENT-1060).
    ///
    /// A filesystem that keeps no change time tells nothing so
    /// (SOURCE-CLIENT-1064).
    pub fn is_believed(&self, entry: &File) -> bool {
        entry.stat.is_some_and(|(stat, looked)| stat == self.stat && self.kind == entry.kind && self.stat.modified < looked && self.stat.changed < looked && self.stat.changed != (0, 0))
    }
}

/// A file or a symlink read whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reading {
    /// What it is.
    pub kind: Kind,
    /// The hash of its bytes, or of its target.
    pub hash: Hash,
    /// Its size and its times, from before it was read.
    pub stat: Stat,
}

impl Reading {
    /// Returns whether it holds what `file` does: the kind, the executable bit
    /// or the target, and the bytes (SOURCE-CLIENT-1086).
    pub fn is(&self, file: &File) -> bool {
        self.kind == file.kind && self.hash == file.hash
    }
}

/// Returns the path of `path` in `folder`, for what is said of it.
pub(super) fn place(folder: &Path, path: &str) -> PathBuf {
    folder.join(OsStr::new(path))
}

/// Returns the names above `path`, the top one first.
pub(super) fn above(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.match_indices('/').map(|(at, _)| &path[..at])
}

/// Returns the folder that `path` stands in, by its path from the root, and its
/// own name in it.
pub(super) fn cut(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// Returns whether a look failed since nothing stands there, or nothing can: at
/// a name too long for the filesystem, which a plan refuses by itself, and in
/// what has come to be no folder.
fn holds_nothing(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidFilename) || is_no_folder(e)
}

/// Where the walk to a path came to.
pub(super) enum Way {
    /// To the folder it stands in, held open.
    To(Dir),
    /// To this name above it, at which no folder of this one's stands.
    Under(String),
    /// To a folder that is not there.
    Nothing,
}

/// Opens the folder at `path`, from the root of the folder `held`, and each
/// above it on the way; the root itself for no name.
///
/// Skep's own folder is none that a path of a tree's leads into, under whatever
/// spelling the filesystem finds it by.
///
/// # Errors
///
/// [`Fault::Disk`] where one of them stands and does not open.
pub(super) fn folder(held: &Held, path: &str) -> Result<Way, Fault> {
    let mut within: Option<Dir> = None;
    for whole in above(path).chain((!path.is_empty()).then_some(path)) {
        let from = within.as_ref().unwrap_or(held.top());
        match from.enter(OsStr::new(cut(whole).1)) {
            Ok(dir) if dir.id() == held.skeps().id() => return Ok(Way::Under(whole.to_string())),
            Ok(dir) => within = Some(dir),
            Err(e) if is_no_folder(&e) => return Ok(Way::Under(whole.to_string())),
            Err(e) if holds_nothing(&e) => return Ok(Way::Nothing),
            Err(e) => return Err(disk(&place(held.folder(), whole), "opened")(e)),
        }
    }
    let root = || held.top().again().map_err(disk(held.folder(), "opened"));
    Ok(Way::To(within.map_or_else(root, Ok)?))
}

/// Opens the folder that `path` stands in.
///
/// # Errors
///
/// As [`folder`]'s.
pub(super) fn way(held: &Held, path: &str) -> Result<Way, Fault> {
    folder(held, cut(path).0)
}

/// Looks at `path` in the folder `held`.
///
/// # Errors
///
/// [`Fault::Disk`] where it cannot be told what stands there.
pub(super) fn look(held: &Held, path: &str) -> Result<Seen, Fault> {
    match way(held, path)? {
        Way::To(dir) => look_in(&dir, OsStr::new(cut(path).1)),
        Way::Under(name) => Ok(Seen::Under(name)),
        Way::Nothing => Ok(Seen::Nothing),
    }
}

/// Looks at what stands at `name` in the folder `dir`.
///
/// # Errors
///
/// As [`look`]'s.
pub(super) fn look_in(dir: &Dir, name: &OsStr) -> Result<Seen, Fault> {
    let at = dir.at().join(name);
    let seen = match dir.look(name) {
        Ok(seen) => seen,
        Err(e) if holds_nothing(&e) => return Ok(Seen::Nothing),
        Err(e) => return Err(disk(&at, "looked at")(e)),
    };
    if seen.is_dir() {
        return Ok(Seen::Folder);
    }
    let kind = if seen.is_symlink() {
        match dir.target(name) {
            Ok(target) => Kind::Symlink { target },
            // It went, or gave way to something that is no symlink, since it was
            // looked at: whoever asks looks again at the step.
            Err(e) if holds_nothing(&e) || e.kind() == io::ErrorKind::InvalidInput => return Ok(Seen::Nothing),
            Err(e) => return Err(disk(&at, "read")(e)),
        }
    } else if seen.is_file() {
        // The one bit git goes by (SOURCE-CLIENT-1051).
        Kind::File { executable: seen.mode & 0o100 != 0 }
    } else {
        return Ok(Seen::Other);
    };
    Ok(Seen::One(One { kind, stat: seen.stat, id: seen.id }))
}

/// Reads the file or the symlink at `name` in `dir` whole; `None` where neither
/// stands there, or where the person's own rights do not let the file be read:
/// such a file is as its entry has it to nobody's knowledge, so it is handled as
/// somebody's.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn read_in(dir: &Dir, name: &OsStr) -> Result<Option<Reading>, Fault> {
    let Seen::One(one) = look_in(dir, name)? else { return Ok(None) };
    let hash = match &one.kind {
        Kind::Symlink { target } => Hash::of(target),
        Kind::File { .. } => match dir.file(name).and_then(hash_of) {
            Ok(hash) => hash,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied || holds_nothing(&e) => return Ok(None),
            Err(e) => return Err(disk(&dir.at().join(name), "read")(e)),
        },
    };
    Ok(Some(Reading { kind: one.kind, hash, stat: one.stat }))
}

/// Reads what stands at `path` in the folder `held`, as [`read_in`] does.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn read(held: &Held, path: &str) -> Result<Option<Reading>, Fault> {
    match way(held, path)? {
        Way::To(dir) => read_in(&dir, OsStr::new(cut(path).1)),
        Way::Under(_) | Way::Nothing => Ok(None),
    }
}

fn hash_of(mut file: fs::File) -> io::Result<Hash> {
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(Hash::blake3(hasher.finalize().as_bytes())),
            Ok(read) => drop(hasher.update(&buffer[..read])),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Returns the entry that says that `file` stands at its path in the folder
/// `held`, its figures read first and its bytes after them, `looked` the moment
/// before both (SOURCE-CLIENT-1061, SOURCE-CLIENT-1062).
///
/// It is the first of the two values; the second is whether the file still
/// holds what `file` does. Where it does not, or is gone, the entry has no
/// figures: a save made just after the file was put there is then found by the
/// next look.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn entry_of(held: &Held, file: &File, looked: Time) -> Result<(File, bool), Fault> {
    let same = read(held, &file.path)?.filter(|now| now.is(file));
    let stat = same.as_ref().map(|now| (now.stat, looked));
    Ok((File { stat, ..file.clone() }, same.is_some()))
}

/// Returns whether `path` is listed under that very spelling, each folder above
/// it among it, and not found under one that the filesystem takes for the same.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn is_listed(held: &Held, path: &str) -> Result<bool, Fault> {
    for whole in above(path).chain([path]) {
        let Way::To(dir) = way(held, whole)? else { return Ok(false) };
        if !names_in(&dir)?.iter().any(|name| name == cut(whole).1) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Lists every name in the folder `dir`, as the filesystem gives it.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn names_in(dir: &Dir) -> Result<Vec<OsString>, Fault> {
    dir.names().map_err(disk(dir.at(), "listed"))
}

/// The names in one folder, by the file that each is of.
pub(super) struct Listing(BTreeMap<Id, Vec<OsString>>);

impl Listing {
    /// Lists the folder `dir`, and asks which file each name there is of. A name
    /// that goes meanwhile is in it no more.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn of(dir: &Dir) -> Result<Listing, Fault> {
        let mut names: BTreeMap<Id, Vec<OsString>> = BTreeMap::new();
        for name in names_in(dir)? {
            if let Ok(seen) = dir.look(&name) {
                names.entry(seen.id).or_default().push(name);
            }
        }
        Ok(Listing(names))
    }

    /// Returns the name under which the file `id`, found here by `name`, is
    /// listed: that one, or the one that the filesystem takes for it. A file can
    /// have two names here that are links to it, and one of them alone is it.
    pub fn name_of(&self, id: Id, name: &OsStr) -> Option<&OsString> {
        let of_it = self.0.get(&id)?;
        let folded = |other: &&OsString| other.to_str().zip(name.to_str()).is_some_and(|(other, name)| other.to_lowercase() == name.to_lowercase());
        of_it.iter().find(|other| *other == name).or_else(|| of_it.iter().find(folded)).or(of_it.first())
    }
}

/// Returns those of `watched` at which a file or a symlink stands that is at
/// none of `others`' paths: a filesystem that takes two spellings for one name
/// finds one file by both. Each comes with the entry it had; of two that find one
/// file it is the one whose entry has it as it is.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn standing_apart<'p>(held: &Held, watched: impl Iterator<Item = (&'p str, Option<&'p File>)>, others: impl Iterator<Item = &'p str>) -> Result<BTreeSet<String>, Fault> {
    let mut found: Vec<(&str, Option<&File>, Id)> = Vec::new();
    for (path, entry) in watched {
        if let Seen::One(one) = look(held, path)? {
            found.push((path, entry, one.id));
        }
    }
    if found.is_empty() {
        return Ok(BTreeSet::new());
    }
    let ids: BTreeSet<Id> = found.iter().map(|(.., id)| *id).collect();
    let mut places = Places::default();
    let mut taken: BTreeMap<Spelled, BTreeSet<&str>> = BTreeMap::new();
    for path in others {
        if let Seen::One(one) = look(held, path)? {
            if ids.contains(&one.id) {
                if let Some(at) = places.of(held, path, one.id)? {
                    taken.entry(at).or_default().insert(path);
                }
            }
        }
    }
    let mut apart: BTreeMap<Spelled, Vec<(&str, Option<&File>)>> = BTreeMap::new();
    for (path, entry, id) in found {
        // One that went since is met by whoever looks next.
        let Some(at) = places.of(held, path, id)? else { continue };
        if taken.get(&at).is_none_or(|others| others.iter().all(|other| *other == path)) {
            apart.entry(at).or_default().push((path, entry));
        }
    }
    let mut stand = BTreeSet::new();
    for (at, paths) in apart {
        stand.insert(truest(held, &at, &paths)?.to_string());
    }
    Ok(stand)
}

/// Returns which of `others` finds, under another spelling, the file that stands
/// at `path`.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn found_as<'p>(held: &Held, path: &str, others: impl Iterator<Item = &'p str>) -> Result<Option<&'p str>, Fault> {
    let Seen::One(one) = look(held, path)? else { return Ok(None) };
    let mut places = Places::default();
    // Only a difference in case, or in what is not plain, can be dropped.
    let lower = path.to_lowercase();
    for other in others.filter(|other| *other != path && (!other.is_ascii() || other.to_lowercase() == lower)) {
        if matches!(look(held, other)?, Seen::One(found) if found.id == one.id) && places.of(held, other, one.id)? == places.of(held, path, one.id)? {
            return Ok(Some(other));
        }
    }
    Ok(None)
}

/// Returns which of `paths`, all of which find the file at `at`, speaks of it:
/// the one whose entry has it as it is, or else the one that is spelled so, with
/// the folders above it where one is.
fn truest<'p>(held: &Held, at: &Spelled, paths: &[(&'p str, Option<&File>)]) -> Result<&'p str, Fault> {
    if let [(path, _)] = paths {
        return Ok(path);
    }
    for (path, entry) in paths {
        if let Some(entry) = entry {
            if read(held, path)?.is_some_and(|reading| reading.is(entry)) {
                return Ok(path);
            }
        }
    }
    for (path, _) in paths {
        if is_listed(held, path)? {
            return Ok(path);
        }
    }
    Ok(paths.iter().find(|(path, _)| at.1 == cut(path).1).unwrap_or(&paths[0]).0)
}

/// Returns those of `paths` that find a file which another of them speaks of
/// ([`truest`]).
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn doubles<'p>(held: &Held, paths: impl Iterator<Item = (&'p File, Id)>) -> Result<BTreeSet<String>, Fault> {
    let mut by_id: BTreeMap<Id, Vec<&File>> = BTreeMap::new();
    for (entry, id) in paths {
        by_id.entry(id).or_default().push(entry);
    }
    let (mut places, mut doubles) = (Places::default(), BTreeSet::new());
    for (id, entries) in by_id.into_iter().filter(|(_, entries)| entries.len() > 1) {
        let mut same: BTreeMap<Spelled, Vec<(&str, Option<&File>)>> = BTreeMap::new();
        for entry in entries {
            if let Some(at) = places.of(held, &entry.path, id)? {
                same.entry(at).or_default().push((&entry.path, Some(entry)));
            }
        }
        for (at, paths) in same {
            let own = truest(held, &at, &paths)?;
            doubles.extend(paths.iter().map(|(path, _)| *path).filter(|path| *path != own).map(str::to_string));
        }
    }
    Ok(doubles)
}

/// Where a file is listed: in which folder, and by which name.
type Spelled = (Id, OsString);

/// The folders that were listed to tell where a file is, each once.
#[derive(Default)]
struct Places(BTreeMap<Id, Listing>);

impl Places {
    /// Returns where the file `id`, found by `path`, is listed.
    fn of(&mut self, held: &Held, path: &str, id: Id) -> Result<Option<Spelled>, Fault> {
        let Way::To(dir) = way(held, path)? else { return Ok(None) };
        let listing = match self.0.entry(dir.id()) {
            Entry::Occupied(listed) => listed.into_mut(),
            Entry::Vacant(new) => new.insert(Listing::of(&dir)?),
        };
        Ok(listing.name_of(id, OsStr::new(cut(path).1)).map(|name| (dir.id(), name.clone())))
    }
}

/// Waits until the disk holds the folder `dir` as it is.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn sync(filesystem: &dyn Filesystem, dir: &Dir) -> Result<(), Fault> {
    filesystem.sync(dir.at(), dir.handle()).map_err(disk(dir.at(), "made safe"))
}
