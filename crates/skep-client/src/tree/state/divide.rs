//! How a writer cuts a state into pieces.
//!
//! The cut is the writer's policy and no part of a tree's form: a reader goes
//! by what is reachable from a snapshot, however it was cut (TREE-RECORD-1262).
//! It sets what a landing writes, since a piece that comes out as it stood is
//! named again by its address and written no second time (TREE-RECORD-1264). So
//! two builds that write one tree must cut alike, or each writes the wide
//! folders of the other again.
//!
//! **Two pieces a folder** (TREE-RECORD-1263). The first names the versions of
//! the folder's files and the pieces of its sub-folders; the second names the
//! links that name its files, which change only with a name or a mode. A
//! symlink has no version, and stands in the second alone. A piece that would
//! name nothing is not written. The top folder's first piece is the snapshot
//! itself, which names the top folder's second besides.
//!
//! **At most 64 addresses a piece** (TREE-RECORD-1265 to TREE-RECORD-1267). A
//! piece past that is cut by its names: before the name whose hash is least,
//! with 8 addresses left on each side at the least, and so again each part of
//! more than 32. Over the parts stand index pieces, cut in the same way by the
//! first name of each part, until one is left. A cut chosen by a name stays
//! where it is when another name comes or goes; one chosen by a count would
//! move, and so would every cut after it.
//!
//! What two builds must agree on, beside those numbers:
//!
//! - the hash is BLAKE3, over the entry's own name in its folder, as bytes,
//!   and never over its path, so a folder renamed moves no cut in it;
//! - the names stand in the order of their bytes, a folder's like a file's;
//! - the whole digests are compared, and a tie falls to the lesser name;
//! - two addresses under one name, a file's path link and its executable link
//!   or a sub-folder's two pieces, stand on one side of every cut;
//! - an index piece draws no hash of its own.

use std::collections::BTreeMap;

/// The most addresses a piece names before it is cut.
const MOST: usize = 64;

/// The most addresses a part holds that is cut no further.
const PART: usize = 32;

/// The fewest addresses a cut leaves on either side.
const LEAST: usize = 8;

/// One entry of a state to be cut, by its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placed<'p> {
    /// Its path.
    pub path: &'p str,
    /// Which links name it.
    pub kind: PlacedKind,
}

/// What an entry is, by the links that name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacedKind {
    /// A file: a version, and a path link.
    File,
    /// A file that may be run: a version, a path link and an executable link.
    Executable,
    /// A symlink: a symlink link.
    Symlink,
}

/// One address that a piece names, by what stands there.
///
/// An entry is told by its place in the list that was cut, a piece by its
/// place in [`Division::pieces`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Named {
    /// The version of a file.
    Version(usize),
    /// The link that gives a file its path.
    Path(usize),
    /// The link that says a file may be run.
    Executable(usize),
    /// The link that is a symlink.
    Symlink(usize),
    /// Another piece.
    Piece(usize),
}

/// A state, cut into pieces.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Division {
    /// Each piece's addresses, every piece after the ones it names.
    pub pieces: Vec<Vec<Named>>,
    /// The snapshot's addresses.
    pub snapshot: Vec<Named>,
}

impl Division {
    /// Returns how many addresses the pieces and the snapshot name together.
    pub fn addresses(&self) -> u64 {
        self.pieces.iter().chain([&self.snapshot]).map(|names| names.len() as u64).sum()
    }
}

/// What one folder's two pieces name, each address under a name of the folder.
#[derive(Default)]
struct Folder<'p> {
    versions: Vec<(&'p str, Named)>,
    names: Vec<(&'p str, Named)>,
}

/// Cuts a state of these entries into pieces.
///
/// **Precondition.** No two entries have one path, and none stands inside
/// another, as in every state that is well formed.
pub fn divide(entries: &[Placed<'_>]) -> Division {
    let mut folders: BTreeMap<&str, Folder> = BTreeMap::from([("", Folder::default())]);
    for (n, Placed { path, kind }) in entries.iter().enumerate() {
        let (above, name) = split(path);
        let mut folder = above;
        while !folders.contains_key(folder) {
            folders.insert(folder, Folder::default());
            folder = split(folder).0;
        }
        let folder = folders.entry(above).or_default();
        match kind {
            PlacedKind::Symlink => folder.names.push((name, Named::Symlink(n))),
            PlacedKind::File => {
                folder.versions.push((name, Named::Version(n)));
                folder.names.push((name, Named::Path(n)));
            }
            PlacedKind::Executable => {
                folder.versions.push((name, Named::Version(n)));
                folder.names.extend([(name, Named::Path(n)), (name, Named::Executable(n))]);
            }
        }
    }
    let mut division = Division::default();
    // A folder's path is a start of the paths beneath it, so the last is
    // always one all whose sub-folders are done.
    while let Some((path, Folder { versions, names })) = folders.pop_last() {
        let versions = division.under_one(versions);
        let names = division.under_one(names);
        if path.is_empty() {
            let names = division.piece(names);
            division.snapshot = versions.into_iter().chain(names).collect();
        } else {
            let pieces = [division.piece(versions), division.piece(names)];
            let (above, name) = split(path);
            let folder = folders.entry(above).or_default();
            folder.versions.extend(pieces.into_iter().flatten().map(|piece| (name, piece)));
        }
    }
    division
}

/// Returns the folder that `path` stands in, and its own name there.
fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

impl Division {
    /// Adds a piece that names `named`; `None` where that is nothing.
    fn piece(&mut self, named: Vec<Named>) -> Option<Named> {
        if named.is_empty() {
            return None;
        }
        self.pieces.push(named);
        Some(Named::Piece(self.pieces.len() - 1))
    }

    /// Cuts `named` until one piece can name what is left, and returns what
    /// that one names.
    fn under_one(&mut self, mut named: Vec<(&str, Named)>) -> Vec<Named> {
        // Stable, so the two addresses under one name keep their order.
        named.sort_by(|(a, _), (b, _)| a.as_bytes().cmp(b.as_bytes()));
        while named.len() > MOST {
            let names: Vec<&[u8]> = named.iter().map(|(name, _)| name.as_bytes()).collect();
            let starts = cuts(&names);
            let ends = starts.iter().skip(1).copied().chain([named.len()]);
            let parts: Vec<(&str, Vec<Named>)> = starts.iter().zip(ends).map(|(start, end)| (named[*start].0, named[*start..end].iter().map(|(_, named)| *named).collect())).collect();
            named = parts.into_iter().filter_map(|(first, part)| Some((first, self.piece(part)?))).collect();
        }
        named.into_iter().map(|(_, named)| named).collect()
    }
}

/// Returns where each part of `names` begins, the first at 0.
///
/// `names` stand in order, and one may stand twice.
fn cuts(names: &[&[u8]]) -> Vec<usize> {
    let hashes: Vec<[u8; 32]> = names.iter().map(|name| *blake3::hash(name).as_bytes()).collect();
    let mut starts = vec![0];
    let mut parts = vec![(0, names.len())];
    while let Some((from, to)) = parts.pop() {
        if to - from <= PART {
            continue;
        }
        let between_two = |at: &usize| names[*at] != names[*at - 1];
        // The first of the least, which is the lesser name's.
        if let Some(at) = (from + LEAST..=to - LEAST).filter(between_two).min_by_key(|at| hashes[*at]) {
            starts.push(at);
            parts.extend([(from, at), (at, to)]);
        }
    }
    starts.sort_unstable();
    starts
}
