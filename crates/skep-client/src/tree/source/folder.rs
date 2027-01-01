//! The walk of a folder, plain or a git working tree's.
//!
//! The walk gives what a folder holds by the ignore files in it, and knows
//! nothing of what is done with the answer.
//!
//! **Which files.** A plain folder is listed from the top down, its `.git`
//! folders passed over and its `.gitignore` and `.skepignore` files read
//! together (TREE-RECORD-1057, TREE-RECORD-1038). In a git working tree git
//! says which files there are, the tracked and the untracked, and `.skepignore`
//! alone is read over that set (TREE-RECORD-1027), at the root and in a folder
//! beneath it alike, whichever act of skep's made the folder
//! (TREE-RECORD-1016). In either, each `.skepignore` between the repository's
//! root and the folder is read as well: it was written to keep something out of
//! this very act (TREE-RECORD-1041). A `!` line there takes back in what a
//! `.gitignore` leaves out, a folder with all that is in it where the line
//! names one, though git tracks another file there (TREE-RECORD-1049); and
//! nothing that `info/exclude` or the person's own list of excludes does: git
//! is asked for what it would leave out with every `.gitignore` out of account.
//! A folder the repository ignores, and tracks nothing in, has nothing in git's
//! set, and is read as a plain one, with the line that ignores it told
//! (TREE-RECORD-1358).
//!
//! **What a published tree's own record names stays** ([`Recorded`]). Such a
//! path came from the tree itself, so a `.gitignore` or git's own set leaves it
//! out no more, and one beneath a folder that either leaves out is looked at by
//! its own name, the folder not being entered (TREE-RECORD-1045). A
//! `.skepignore` and an `--exclude` speak of this very act, and still leave it
//! out. An import that makes a tree is given no such path (TREE-RECORD-1873).
//!
//! **What is left out.** Each entry is judged once, its folders before it, by
//! the arms in their order ([`Why`]). A folder left out is left out whole: it
//! is one path, and nothing beneath it is looked at or taken back. So is a
//! folder of a git directory's shape, whatever it is called: its settings may
//! hold a token (TREE-RECORD-1058); and a folder beneath that an export made,
//! whose files are another tree's (TREE-RECORD-1864). What git tracks in either
//! comes in as git holds it. An export that did not finish such a folder stops
//! the walk, unless a line or a pattern leaves the folder out.
//!
//! **The Mac's own `.DS_Store`** is left out by its name, at any depth, whatever a `!`
//! line says: no person put it there, and it can hold the names of what stands or stood
//! beside it. One that the commit of HEAD holds comes in as git has it, so that a clean
//! checkout is its commit. What a pattern leaves out ahead of that is told by the pattern.
//!
//! **Before any open.** Every entry is classed by `lstat`; a symlink is taken
//! as one and never followed, and a tracked path that stands beneath one is
//! absent (TREE-RECORD-1017, TREE-RECORD-1359, TREE-RECORD-1018). A file is
//! opened once, and only where the handle is the file the look saw.
//!
//! **Two looks.** Everything is listed and looked at before the first file is
//! read and again after the last. What came, went or changed between the two,
//! of the files that are read and of what git says of the tracked ones, is read
//! once more; what changes again refuses (TREE-RECORD-1020). What stays out
//! unread is not compared, and is told as the last look found it. Anything that
//! would come in and cannot be read refuses too, git's own warnings among them
//! (TREE-RECORD-1002); a folder that is left out whole may be closed.
//!
//! **Against HEAD.** In a working tree the answer says what of it the commit
//! does not hold, by the walk's own ids and modes and not by git's status,
//! which passes over an edit it was told not to show (TREE-RECORD-1031,
//! TREE-RECORD-1032, TREE-RECORD-1034). What git would store of a file is asked
//! where no attribute names a filter for it, and nothing is stored: a filter is
//! a program that the repository's own settings name, so of a file with one it
//! is said that nobody knows (TREE-RECORD-1820, TREE-RECORD-1872).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use skep_git::Repository;

use super::class::{Format, IgnoredBy, LeftOut, Reading, Rule, TARGET_BYTES, TargetFault, Why, blob_id};
use super::ignore::{Decision, Ignores, Name, Rules, folders_above, joined as within};
use super::{Capped, Content, Entry, Git, Idle, Origin, Place, Refused, Seen, Source, Stat, Unreached, is_git_directory, place};
use crate::hex;
use crate::leak_gate::kinds::holds_keys_by_name;
use crate::leak_gate::{Own, NO_SECRETS};
use crate::tree::state::name_form;

/// A folder, as a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// The folder, as the system resolves it. It is for the person's screen
    /// alone: no record holds a path of a machine (TREE-RECORD-1728).
    pub real: PathBuf,
    /// What a record knows the folder by.
    pub key: Key,
    /// The repositories that stand in it as folders of their own, where it is
    /// read as a plain one. Their files came in by the ignore files in them,
    /// and not by the lists git keeps elsewhere.
    pub nested: Vec<Vec<u8>>,
    /// The files that a `!` line of a `.skepignore` took back in.
    pub taken_back: Vec<Vec<u8>>,
    /// Every path that came in, those that the cap for one file keeps out among
    /// them: what the folder is held to when it is listed once more.
    pub came: BTreeSet<Vec<u8>>,
    /// By what the folder was read.
    pub by: By,
}

/// By what a folder was read.
#[derive(Debug, Clone, PartialEq, Eq)]
// A source holds one, so the room the larger takes is of no weight.
#[allow(clippy::large_enum_variant)]
pub enum By {
    /// By the ignore files in it: no repository stands at it or above it.
    ItsFiles,
    /// By the same, since the repository it stands in ignores it and tracks
    /// nothing in it (TREE-RECORD-1358).
    ItsFilesIgnored {
        /// The root of that repository.
        root: PathBuf,
        /// The line that ignores it.
        line: IgnoredBy,
    },
    /// By git's own set.
    Git(WorkTree),
}

/// What a record knows a folder by, across acts (TREE-RECORD-1727).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The folder's own name, as its bytes.
    pub name: Vec<u8>,
    /// The SHA-256 of its path as the system resolves it, in hexadecimal.
    pub path_sha256: String,
}

impl Key {
    /// Returns the key of the folder at `real`, a resolved path's bytes.
    pub fn of(real: &[u8]) -> Key {
        let name = real.rsplit(|b| *b == b'/').next().filter(|name| !name.is_empty()).unwrap_or(real);
        Key { name: name.to_vec(), path_sha256: hex::encode(&Sha256::digest(real)) }
    }
}

/// A folder of a git working tree, as git and the walk have it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkTree {
    /// The root of the working tree.
    pub root: PathBuf,
    /// The folder's path from the root, empty at the root itself: where it is
    /// not, the folder is a part of a repository.
    pub prefix: Vec<u8>,
    /// The version of the git that listed it, where it says one that reads.
    pub git_version: Option<String>,
    /// The paths git tracks that stand neither in the folder nor in HEAD
    /// (TREE-RECORD-1035).
    pub absent: Listing,
    /// The paths git tracks and has not checked out, which a sparse checkout
    /// leaves out by design (TREE-RECORD-1036).
    pub sparse: Listing,
    /// The folder against HEAD; `None` where there is no commit yet.
    pub head: Option<Head>,
}

/// Some paths of a folder, with the names a person is told them by.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// Each of them.
    pub every: Vec<Vec<u8>>,
    /// The same, a folder of nothing else as one, with a slash at its end.
    pub named: Vec<Vec<u8>>,
}

impl Listing {
    /// Returns `paths`, among `others`, all that stands beside them: a folder
    /// that holds one of those is not named whole.
    fn among(paths: BTreeSet<Vec<u8>>, others: &BTreeSet<Vec<u8>>) -> Listing {
        // By the folder, whether another stands in it: each is asked once.
        let mut holds: BTreeMap<&[u8], bool> = BTreeMap::new();
        let mut named: BTreeSet<Vec<u8>> = BTreeSet::new();
        for path in &paths {
            let mut whole = None;
            for folder in folders_above(path).filter(|folder| !folder.is_empty()) {
                let another = || {
                    let beneath = |path: &&Vec<u8>| path.starts_with(folder) && path.get(folder.len()) == Some(&b'/');
                    others.range([folder, b"/"].concat()..).take_while(beneath).any(|path| !paths.contains(path))
                };
                if *holds.entry(folder).or_insert_with(another) {
                    break;
                }
                whole = Some([folder, b"/"].concat());
            }
            named.insert(whole.unwrap_or_else(|| path.clone()));
        }
        Listing { named: named.into_iter().collect(), every: paths.into_iter().collect() }
    }

    /// Returns how many there are.
    pub fn len(&self) -> usize {
        self.every.len()
    }

    /// Returns whether there is none.
    pub fn is_empty(&self) -> bool {
        self.every.is_empty()
    }
}

/// Returns the names of `paths`, a folder in which nothing of `others` stands
/// but them as one, with a slash at its end.
pub(in crate::tree) fn named_whole<'p>(paths: impl IntoIterator<Item = &'p str>, others: impl IntoIterator<Item = &'p str>) -> Vec<Vec<u8>> {
    let owned = |path: &str| path.as_bytes().to_vec();
    Listing::among(paths.into_iter().map(owned).collect(), &others.into_iter().map(owned).collect()).named
}

/// How a folder of a working tree stands to the commit HEAD names.
///
/// Each path stands in one of the lists after [`Head::changed`], but for one in
/// [`Head::unasked`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Head {
    /// The commit's full id.
    pub commit: String,
    /// The full name of the branch HEAD is on; `None` where it is on none.
    pub reference: Option<Vec<u8>>,
    /// Whether what comes in is the commit's whole tree, less what the rule
    /// leaves out of the commit too: a record then names the commit
    /// (TREE-RECORD-1037).
    pub whole: bool,
    /// The files both hold that differ, by their ids or their modes.
    pub changed: Vec<Vec<u8>>,
    /// The edits among them that git shows.
    pub edited: Listing,
    /// Those that differ by a checkout's conversion alone: as git would store
    /// them, they are the commit's (TREE-RECORD-1033).
    pub converted: Listing,
    /// The edits that git was told not to show (TREE-RECORD-1034).
    pub hidden: Listing,
    /// Those for which an attribute names a filter, so that nobody knows
    /// whether an edit made them differ (TREE-RECORD-1872).
    pub filtered: Listing,
    /// Those of that kind that git was told not to show (TREE-RECORD-1848).
    pub hidden_filtered: Listing,
    /// Those that git did not say what it would store of, each with its words.
    pub unasked: Vec<(Vec<u8>, String)>,
    /// The files that come in and that the commit does not hold.
    pub new: Listing,
    /// What stands, and comes in, where the commit has a submodule
    /// (TREE-RECORD-1031).
    pub for_a_submodule: Listing,
    /// What the commit holds and the folder lacks (TREE-RECORD-1035).
    pub lacks: Listing,
    /// Whether the rule leaves a file of the commit's out.
    pub leaves_out: bool,
    /// Each `.skepignore` that the folder was read by and that the commit does not
    /// hold as it stands here, by its path from the repository's root: an import of
    /// the commit does not go by it so.
    pub other_lists: Vec<Vec<u8>>,
}

impl Head {
    /// Returns whether the folder brings in what the commit does not hold: an edit, one
    /// that git was told not to show among them, a file that the commit lacks, and one
    /// of which a filter, or git's silence, leaves it unknown (TREE-RECORD-1869). What a
    /// checkout alone converted is none, nor is what the folder lacks
    /// (TREE-RECORD-1870).
    pub(in crate::tree) fn brings_more(&self) -> bool {
        [&self.edited, &self.hidden, &self.filtered, &self.hidden_filtered, &self.new, &self.for_a_submodule].iter().any(|listing| !listing.is_empty()) || !self.unasked.is_empty()
    }
}

/// What the records that skep keeps in folders say, as far as a walk goes by
/// them.
pub struct Recorded<'r> {
    /// The paths that the folder's own record names, where that is of a
    /// published tree (TREE-RECORD-1045).
    pub paths: BTreeSet<Vec<u8>>,
    /// Tells of a folder beneath the one read what its own record says of it.
    pub within: &'r dyn Fn(&Path) -> Within,
}

impl Default for Recorded<'_> {
    /// Returns what is so where no folder has a record.
    fn default() -> Self {
        Recorded { paths: BTreeSet::new(), within: &|_| Within::Open }
    }
}

/// What a folder's own record says of it to a walk of a folder around it
/// (TREE-RECORD-1864).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Within {
    /// It is walked as any other: it has none, or an import made it.
    Open,
    /// An export made it.
    Exported,
    /// An export of it did not finish.
    Unfinished {
        /// The tree it is of.
        tree: String,
        /// The state it was being brought to.
        at: String,
    },
    /// It has one that does not read.
    Unread,
}

/// Reads `folder` by `rule`, no folder's record gone by and its files compared
/// with no secret of a client's.
///
/// # Errors
///
/// Those of [`read_recorded`].
pub fn read(folder: &Path, rule: &Rule) -> Result<Source, Refused> {
    read_recorded(folder, rule, &Recorded::default(), NO_SECRETS.beside(None))
}

/// Reads `folder` by `rule` and by what the records in it say, its files
/// compared with `own`, the secrets that the person's own client holds.
///
/// # Errors
///
/// - Those of [`place`], and [`Refused::GitDirectory`] at a git directory.
/// - [`Refused::MayFetch`] in a partial clone under an older git.
/// - [`Refused::LeftOut`] where a `.skepignore` above leaves out the folder.
/// - [`Refused::Git`] and [`Refused::Warned`] where git fails, or could not
///   read all it listed.
/// - [`Refused::Unmerged`] where the index holds a path unmerged.
/// - [`Refused::Unread`] where a folder, a file or an ignore file cannot be
///   read, each named.
/// - [`Refused::Unfinished`] where an export did not finish a folder beneath.
/// - [`Refused::Changed`] where files went on changing.
pub fn read_recorded(folder: &Path, rule: &Rule, recorded: &Recorded<'_>, own: Own<'_>) -> Result<Source, Refused> {
    read_by(folder, rule, recorded, own, &System)
}

/// The doors of the disk that a walk reads through.
///
/// The system's own is one; a test puts another in its place, to count what
/// is opened and to change a file between two looks.
pub(super) trait Disk {
    /// Opens a file to read it whole.
    fn open(&self, path: &Path) -> io::Result<File> {
        File::open(path)
    }

    /// Is told that every file of a look has been read, and the next look
    /// comes.
    fn read_all(&self) {}
}

/// The system's disk.
struct System;

impl Disk for System {}

/// Reads `folder` as [`read_recorded`] does, through `disk`.
pub(super) fn read_by(folder: &Path, rule: &Rule, recorded: &Recorded<'_>, own: Own<'_>, disk: &dyn Disk) -> Result<Source, Refused> {
    let plain = |real: PathBuf, above: Option<(PathBuf, Vec<u8>)>, by: By| {
        let walk = Walk { top: real, above, rule, recorded, own, disk, tree: None };
        let (listed, read) = walk.settled()?;
        Ok(walk.source(listed, read, by))
    };
    match place(folder)? {
        Place::Plain { real } => plain(real, None, By::ItsFiles),
        Place::GitDirectory { real, .. } | Place::Elsewhere { real, .. } => Err(Refused::GitDirectory { path: real }),
        Place::WorkTree { real, found, root, prefix, format } => {
            let git = Git { repository: Repository::at(&real), found };
            let git_version = git.version()?;
            git.held_whole(git_version.as_deref())?;
            let tree = Tree { git, prefix, format };
            if let Some(line) = tree.ignores_it()? {
                return plain(real, Some((root.clone(), tree.prefix)), By::ItsFilesIgnored { root, line });
            }
            let head = tree.head()?;
            let modes = tree.modes()?;
            let above = Some((root.clone(), tree.prefix.clone()));
            let walk = Walk { top: real, above, rule, recorded, own, disk, tree: Some((&tree, modes)) };
            let (mut listed, read) = walk.settled()?;
            tree.name_the_lines(&mut listed);
            let tracked = Beside::of(&listed);
            let (head, absent) = match head {
                Some(head) => tree.against(head, &listed, &read, rule).map(|(head, absent)| (Some(head), absent))?,
                None => (None, listed.absent.clone()),
            };
            let by = By::Git(WorkTree {
                root,
                prefix: tree.prefix.clone(),
                git_version,
                absent: Listing::among(absent, &tracked.all),
                sparse: Listing::among(listed.sparse.clone(), &tracked.all),
                head,
            });
            Ok(walk.source(listed, read, by))
        }
    }
}

/// Lists what comes in of `folder` by its path, as [`read_recorded`] finds it,
/// and reads no file of it: by this a plan made of the folder is told to hold
/// still.
///
/// # Errors
///
/// [`read_recorded`]'s, but those of a file's reading.
pub(in crate::tree) fn listed(folder: &Path, rule: &Rule, recorded: &Recorded<'_>) -> Result<BTreeSet<Vec<u8>>, Refused> {
    Ok(looked_at(folder, rule, recorded, false)?.items.into_keys().collect())
}

/// Returns why each of `paths` stays out of an import of `folder`, in their order; `None` for
/// one that comes in. A path in a folder that is left out whole is told by that folder. No
/// file is read.
///
/// # Errors
///
/// [`read_recorded`]'s, but those of a file's reading.
pub(crate) fn staying_out(folder: &Path, rule: &Rule, recorded: &Recorded<'_>, paths: &[&str]) -> Result<Vec<Option<LeftOut>>, Refused> {
    let listed = looked_at(folder, rule, recorded, true)?;
    let why = |path: &[u8]| {
        if listed.items.contains_key(path) {
            return None;
        }
        let stands = std::iter::once(path).chain(folders_above(path)).find_map(|at| listed.left_out.get(at).map(|(folder, why)| LeftOut { path: at.to_vec(), folder: *folder, why: why.clone() }));
        // What no list of git's has, git leaves out without a word.
        Some(stands.unwrap_or_else(|| LeftOut { path: path.to_vec(), folder: false, why: Why::Git }))
    };
    Ok(paths.iter().map(|path| why(path.as_bytes())).collect())
}

/// Lists `folder` once, and looks at all of it; with `names` git is asked for the line by
/// which it leaves each path out.
fn looked_at(folder: &Path, rule: &Rule, recorded: &Recorded<'_>, names: bool) -> Result<Listed, Refused> {
    let by = |top: PathBuf, above: Option<(PathBuf, Vec<u8>)>, tree: Option<(&Tree, Modes)>| {
        let mut listed = Walk { top, above, rule, recorded, own: NO_SECRETS.beside(None), disk: &System, tree }.look()?;
        if let Some((tree, _)) = tree.filter(|_| names) {
            tree.name_the_lines(&mut listed);
        }
        Ok(listed)
    };
    match place(folder)? {
        Place::Plain { real } => by(real, None, None),
        Place::GitDirectory { real, .. } | Place::Elsewhere { real, .. } => Err(Refused::GitDirectory { path: real }),
        Place::WorkTree { real, found, root, prefix, format } => {
            let tree = Tree { git: Git { repository: Repository::at(&real), found }, prefix, format };
            let above = Some((root, tree.prefix.clone()));
            if tree.ignores_it()?.is_some() {
                return by(real, above, None);
            }
            let modes = tree.modes()?;
            by(real, above, Some((&tree, modes)))
        }
    }
}

/// Every path that a look at a working tree told of but what is left out.
struct Beside {
    all: BTreeSet<Vec<u8>>,
}

impl Beside {
    fn of(listed: &Listed) -> Beside {
        Beside { all: listed.items.keys().chain(&listed.absent).chain(&listed.sparse).cloned().collect() }
    }
}

// ── ONE LOOK ──────────────────────────────────────────────────────────────

/// What a look at one file or symlink saw, by which a later look is told
/// whether it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Look {
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    /// Its device and its number there: a handle's say whether it is the file
    /// that was looked at.
    stands: (u64, u64),
}

impl Look {
    fn of(seen: &Metadata) -> Look {
        Look { size: seen.size(), modified: (seen.mtime(), seen.mtime_nsec()), changed: (seen.ctime(), seen.ctime_nsec()), stands: (seen.dev(), seen.ino()) }
    }

    /// Returns what it saw, as an entry carries it; `by_index` where git's
    /// index said what the entry is.
    fn seen(&self, by_index: bool) -> Seen {
        Seen { stat: Stat { size: self.size, modified: self.modified, changed: self.changed }, device: self.stands.0, by_index }
    }
}

/// A file or a symlink that no arm but the last leaves out.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    look: Look,
    kind: ItemKind,
    /// Whether git's index said what it is, and not the disk.
    by_index: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ItemKind {
    File { executable: bool },
    Symlink { target: Vec<u8> },
}

/// All that one look at a folder saw.
#[derive(Debug, Clone, Default)]
struct Listed {
    items: BTreeMap<Vec<u8>, Item>,
    /// By path: whether a folder is left out there whole, and why.
    left_out: BTreeMap<Vec<u8>, (bool, Why)>,
    nested: BTreeSet<Vec<u8>>,
    taken_back: BTreeSet<Vec<u8>>,
    idle: Idle,
    /// Of a working tree: tracked and not there, and not checked out.
    absent: BTreeSet<Vec<u8>>,
    sparse: BTreeSet<Vec<u8>>,
    /// The tracked paths git was told not to show an edit of.
    hushed: BTreeSet<Vec<u8>>,
    /// The folders git leaves out that a line took back in.
    entered: BTreeSet<Vec<u8>>,
    /// The ignore files gone by.
    rules: Rules,
    /// Of a working tree, git's id of each `.skepignore` that was read in it.
    lists: BTreeMap<Vec<u8>, String>,
    /// The same of each that stands above it, by its path from the root.
    lists_above: BTreeMap<Vec<u8>, String>,
}

impl Listed {
    /// Returns whether `later` saw the same files, as far as they are read, and
    /// heard the same of the tracked ones (TREE-RECORD-1020).
    fn is_as(&self, later: &Listed) -> bool {
        self.items == later.items && self.absent == later.absent && self.sparse == later.sparse && self.hushed == later.hushed
    }

    /// Returns the paths that `later` has otherwise of those, the folder itself
    /// where no path tells them apart.
    fn apart(&self, later: &Listed) -> Vec<Vec<u8>> {
        let mut apart = BTreeSet::new();
        for (one, other) in [(self, later), (later, self)] {
            apart.extend(one.items.iter().filter(|(path, item)| other.items.get(*path) != Some(item)).map(|(path, _)| path.clone()));
            for (own, others) in [(&one.absent, &other.absent), (&one.sparse, &other.sparse), (&one.hushed, &other.hushed)] {
                apart.extend(own.difference(others).cloned());
            }
        }
        if apart.is_empty() { vec![Vec::new()] } else { apart.into_iter().collect() }
    }

    /// Returns whether the rule leaves `path` out by its name alone: a path
    /// that stands in no folder of the disk's is asked about so.
    fn leaves_out(&self, path: &[u8], rule: &Rule) -> bool {
        let folders = folders_above(path).filter(|folder| !folder.is_empty());
        folders.map(|folder| (folder, true)).chain([(path, false)]).any(|(path, folder)| {
            rule.excludes(path, folder).is_some() || self.rules.skepignore.deciding(path, folder).is_some_and(|decision| !decision.pattern.takes_back)
        })
    }
}

/// The readings of the files, by path, each with the look it was read at.
type Read = BTreeMap<Vec<u8>, (Look, Option<Reading>)>;

/// How a working tree's modes are taken (TREE-RECORD-1029, TREE-RECORD-1030).
#[derive(Debug, Clone, Copy)]
struct Modes {
    /// Whether the disk's own bit is trusted, `core.fileMode`.
    trusted: bool,
    /// Whether symlinks are checked out as symlinks, `core.symlinks`.
    symlinks: bool,
}

/// One walk of one folder.
struct Walk<'w> {
    top: PathBuf,
    /// The root of the repository it stands in, where it does, and its path
    /// from there.
    above: Option<(PathBuf, Vec<u8>)>,
    rule: &'w Rule,
    recorded: &'w Recorded<'w>,
    own: Own<'w>,
    disk: &'w dyn Disk,
    /// The working tree it is a folder of, where git says what it holds.
    tree: Option<(&'w Tree, Modes)>,
}

impl Walk<'_> {
    fn at(&self, path: &[u8]) -> PathBuf {
        if path.is_empty() { self.top.clone() } else { self.top.join(OsStr::from_bytes(path)) }
    }

    /// Returns the format of the ids that git has for the files here.
    fn format(&self) -> Option<Format> {
        self.tree.map(|(tree, _)| tree.format)
    }

    /// Lists the folder and reads its files, until two looks agree.
    fn settled(&self) -> Result<(Listed, Read), Refused> {
        let mut listed = self.look()?;
        let mut read = Read::new();
        let mut last = false;
        loop {
            read.retain(|path, _| listed.items.contains_key(path));
            let mut unread = Vec::new();
            for (path, item) in &listed.items {
                let ItemKind::File { .. } = item.kind else { continue };
                if read.get(path).is_some_and(|(look, reading)| *look == item.look && reading.is_some()) {
                    continue;
                }
                match self.reading(path, &item.look) {
                    Ok(reading) => {
                        read.insert(path.clone(), (item.look.clone(), reading));
                    }
                    Err(e) => unread.push((path.clone(), e.to_string())),
                }
            }
            if !unread.is_empty() {
                return Err(Refused::Unread { paths: unread });
            }
            self.disk.read_all();
            let later = self.look()?;
            let torn: Vec<Vec<u8>> = read.iter().filter(|(_, (_, reading))| reading.is_none()).map(|(path, _)| path.clone()).collect();
            let same = listed.is_as(&later);
            if same && torn.is_empty() {
                // What stays out unread is told as it was found last.
                return Ok((later, read));
            }
            if last {
                return Err(Refused::Changed { paths: if same { torn } else { listed.apart(&later) } });
            }
            listed = later;
            last = true;
        }
    }

    /// Reads one file once; `None` where it is no longer the one looked at.
    fn reading(&self, path: &[u8], look: &Look) -> io::Result<Option<Reading>> {
        let file = match self.disk.open(&self.at(path)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            file => file?,
        };
        if Look::of(&file.metadata()?) != *look {
            return Ok(None);
        }
        Reading::of(file, look.size, self.format(), self.rule.per_byte().contains(path), self.own, holds_keys_by_name(path, true))
    }

    /// Lists the folder and looks at all of it once.
    fn look(&self) -> Result<Listed, Refused> {
        let rules = self.above.as_ref().map(|(_, prefix)| Rules::beneath(prefix)).unwrap_or_default();
        let mut looking = Looking { walk: self, rules, used: BTreeSet::new(), taken: BTreeSet::new(), verdicts: BTreeMap::new(), stands: BTreeMap::new(), git_directories: BTreeMap::new(), records: BTreeMap::new(), unread: Vec::new(), unfinished: None, considered: BTreeSet::new(), committed: BTreeSet::new(), listed: Listed::default() };
        looking.above()?;
        match self.tree {
            None => looking.plain(),
            Some((tree, _)) => looking.gits(tree)?,
        }
        looking.recorded();
        looking.ended()
    }

    /// Puts together what the walk answers.
    fn source(&self, listed: Listed, mut read: Read, by: By) -> Source {
        let format = self.format();
        let came = listed.items.keys().cloned().collect();
        let mut left_out = listed.left_out;
        let (mut entries, mut capped) = (Vec::new(), Vec::new());
        for (path, item) in listed.items {
            let text = String::from_utf8_lossy(&path).into_owned();
            let seen = Some(item.look.seen(item.by_index));
            match item.kind {
                ItemKind::Symlink { target } => entries.push(Entry { path: text, id: format.map(|format| blob_id(format, &target)), content: Content::Symlink { target }, seen }),
                ItemKind::File { executable } => {
                    let Some((_, Some(reading))) = read.remove(&path) else { continue };
                    match self.rule.upload(&path, &reading) {
                        Ok(upload) => entries.push(Entry { path: text, id: reading.id.clone(), content: Content::File { executable, upload, reading }, seen }),
                        Err(why) => {
                            capped.push(Capped { path: text, executable, cell: reading.cell });
                            left_out.insert(path, (false, why));
                        }
                    }
                }
            }
        }
        let left_out = left_out.into_iter().map(|(path, (folder, why))| LeftOut { path, folder, why }).collect();
        let folder = Folder { key: Key::of(self.top.as_os_str().as_bytes()), real: self.top.clone(), nested: listed.nested.into_iter().collect(), taken_back: listed.taken_back.into_iter().collect(), came, by };
        Source { entries, left_out, capped, idle: listed.idle, format, origin: Origin::Folder(folder) }
    }
}

/// One look under way.
struct Looking<'l> {
    walk: &'l Walk<'l>,
    /// The ignore files of the folders looked into.
    rules: Rules,
    /// The lines of a `.skepignore` that took back in what comes in: the file
    /// and the line.
    used: BTreeSet<(Vec<u8>, usize)>,
    /// The folders such a line took back, whose files came with them.
    taken: BTreeSet<Vec<u8>>,
    /// Whether each folder asked about comes in.
    verdicts: BTreeMap<Vec<u8>, bool>,
    /// Whether each folder asked about is one, by its own look and no
    /// symlink's.
    stands: BTreeMap<Vec<u8>, bool>,
    /// Whether each folder asked about has a git directory's shape; `None`
    /// where the look failed.
    git_directories: BTreeMap<Vec<u8>, Option<bool>>,
    /// What each folder asked about says of itself by its record.
    records: BTreeMap<Vec<u8>, Within>,
    /// What could not be read, with why.
    unread: Vec<(Vec<u8>, String)>,
    /// The first folder that would come in and that an export did not finish.
    unfinished: Option<Refused>,
    /// The paths that no other list of this look tells of, by which a line of
    /// an ignore file can be told to match something.
    considered: BTreeSet<Vec<u8>>,
    /// Each [`FINDERS`] that the commit of HEAD holds in the folder.
    committed: BTreeSet<Vec<u8>>,
    listed: Listed,
}

/// The name of the file in which Finder keeps how it shows a folder.
const FINDERS: &[u8] = b".DS_Store";

/// Returns whether `path` ends in that name.
fn is_finders(path: &[u8]) -> bool {
    path.rsplit(|b| *b == b'/').next() == Some(FINDERS)
}

impl Looking<'_> {
    /// Ends the look: what could not be read refuses, and an export that did
    /// not finish a folder here.
    fn ended(mut self) -> Result<Listed, Refused> {
        if !self.unread.is_empty() {
            return Err(Refused::Unread { paths: self.unread });
        }
        if let Some(refused) = self.unfinished {
            return Err(refused);
        }
        let told = |line: &IgnoredBy| (line.file.clone(), line.line);
        let mut unreached: Vec<Unreached> = Vec::new();
        for (folder, (whole, why)) in &self.listed.left_out {
            if !*whole || !matches!(why, Why::Ignored(_) | Why::Git) {
                continue;
            }
            for decision in self.rules.skepignore.taking_back_beneath(folder) {
                let line = line_of(&self.rules, Name::Skepignore, decision);
                if self.used.insert(told(&line)) {
                    unreached.push(Unreached { line, beneath: Some(folder.clone()) });
                }
            }
        }
        for decision in self.rules.skepignore.within().filter(|decision| decision.pattern.takes_back) {
            let line = line_of(&self.rules, Name::Skepignore, decision);
            if self.used.insert(told(&line)) {
                unreached.push(Unreached { line, beneath: None });
            }
        }
        let files = self.listed.items.keys().chain(&self.listed.absent).chain(&self.listed.sparse).chain(&self.considered).map(|path| (&path[..], false));
        let unmet = self.rules.skepignore.unmet(files.chain(self.listed.left_out.iter().map(|(path, (folder, _))| (&path[..], *folder))));
        let unmet = unmet.into_iter().map(|decision| line_of(&self.rules, Name::Skepignore, decision)).collect();
        self.listed.idle = Idle { unmet, unreached };
        self.listed.rules = self.rules;
        Ok(self.listed)
    }

    /// Reads the `.skepignore` of each folder between the repository's root
    /// and the one read, which stands in no folder that they leave out.
    fn above(&mut self) -> Result<(), Refused> {
        let Some((root, prefix)) = &self.walk.above else { return Ok(()) };
        for folder in folders_above(prefix) {
            let named = self.rules.skepignore.file_at(Name::Skepignore, folder);
            let at = root.join(OsStr::from_bytes(folder)).join(Name::Skepignore.as_str());
            match ignore_file(&at) {
                Ok(Some(file)) => {
                    if let Some(format) = self.walk.format() {
                        self.listed.lists_above.insert(within(folder, Name::Skepignore.as_str().as_bytes()), blob_id(format, &file));
                    }
                    self.rules.skepignore.add_above(folder, &file);
                }
                Ok(None) => {}
                Err(said) => self.not_read(&named, said),
            }
        }
        match self.rules.skepignore.leaving_the_top_out() {
            Some(decision) if self.unread.is_empty() => Err(Refused::LeftOut { path: self.walk.top.clone(), line: line_of(&self.rules, Name::Skepignore, decision) }),
            _ => Ok(()),
        }
    }

    fn leave(&mut self, path: &[u8], folder: bool, why: Why) {
        self.listed.left_out.insert(path.to_vec(), (folder, why));
    }

    fn not_read(&mut self, path: &[u8], said: impl ToString) {
        self.unread.push((path.to_vec(), said.to_string()));
    }

    /// Returns why `path` is left out by its name, ahead of any look at it.
    fn by_name(&self, path: &[u8], folder: bool, symlink: bool) -> Option<Why> {
        let of_a_folder = if folder { Why::by_a_folders_name(path) } else { None };
        of_a_folder.or_else(|| name_form(path, symlink).err().map(Why::Name))
    }

    /// Returns the pattern that leaves `path` out: an `--exclude`, then an
    /// ignore file's line.
    ///
    /// In a git working tree `gits` is what git says of it; in a plain folder
    /// the files read say so themselves. A `!` line that decides for a path has
    /// done its work, whatever it takes the path back from (TREE-RECORD-1051).
    fn by_pattern(&mut self, path: &[u8], folder: bool, gits: Gits) -> Option<Why> {
        if let Some(why) = self.walk.rule.excludes(path, folder) {
            return Some(why);
        }
        if gits == Gits::LeavesOutForGood {
            return Some(Why::Git);
        }
        if gits == Gits::Recorded {
            let decision = self.rules.skepignore.deciding(path, folder).filter(|decision| !decision.pattern.takes_back)?;
            return Some(Why::Ignored(line_of(&self.rules, Name::Skepignore, decision)));
        }
        let Some((name, decision)) = self.rules.deciding(path, folder) else {
            return (gits == Gits::LeavesOut).then_some(Why::Git);
        };
        if !decision.pattern.takes_back {
            return Some(Why::Ignored(line_of(&self.rules, name, decision)));
        }
        if name == Name::Skepignore {
            let over = gits == Gits::LeavesOut || self.rules.gitignore.deciding(path, folder).is_some_and(|under| !under.pattern.takes_back);
            let line = line_of(&self.rules, name, decision);
            self.used.insert((line.file, line.line));
            if over {
                if folder { self.taken.insert(path.to_vec()) } else { self.listed.taken_back.insert(path.to_vec()) };
            }
        }
        None
    }

    /// Takes a file or a symlink that no arm leaves out; `tracked` where git
    /// tracks it, so that it came in by no line.
    fn take(&mut self, path: Vec<u8>, item: Item, tracked: bool) {
        if !tracked && folders_above(&path).any(|folder| self.taken.contains(folder)) {
            self.listed.taken_back.insert(path.clone());
        }
        self.listed.items.insert(path, item);
    }

    /// Reads an ignore file of `folder`, where one stands there.
    fn read_ignore_file(&mut self, name: Name, folder: &[u8]) {
        let path = within(folder, name.as_str().as_bytes());
        match ignore_file(&self.walk.at(&path)) {
            Ok(Some(file)) => {
                if let (Name::Skepignore, Some(format)) = (name, self.walk.format()) {
                    self.listed.lists.insert(path, blob_id(format, &file));
                }
                self.rules.add(name, folder, &file);
            }
            Ok(None) => {}
            Err(said) => self.not_read(&path, said),
        }
    }

    /// Returns whether `folder` has a git directory's shape. A look that
    /// fails is told, and leaves nothing out.
    fn is_git_directory(&mut self, folder: &[u8]) -> bool {
        self.shape(folder, true)
    }

    /// Does the same; where the look fails that is told if `aloud`, and else
    /// counts as no such shape: a folder left out whole may be closed
    /// (TREE-RECORD-1002).
    fn shape(&mut self, folder: &[u8], aloud: bool) -> bool {
        if let Some(known @ Some(_)) = self.git_directories.get(folder) {
            return *known == Some(true);
        }
        let known = match is_git_directory(&self.walk.at(folder)) {
            Ok(known) => Some(known),
            Err((at, e)) => {
                let path = at.strip_prefix(&self.walk.top).unwrap_or(&at).as_os_str().as_bytes().to_vec();
                if aloud && !self.unread.iter().any(|(unread, _)| *unread == path) {
                    self.not_read(&path, e);
                }
                None
            }
        };
        self.git_directories.insert(folder.to_vec(), known);
        known == Some(true)
    }

    /// Returns what the record in `folder` says of it, a folder that no line
    /// and no pattern leaves out: an export that did not finish it stops the
    /// walk.
    fn record_of(&mut self, folder: &[u8]) -> Within {
        if let Some(known) = self.records.get(folder) {
            return known.clone();
        }
        let at = self.walk.at(folder);
        let says = (self.walk.recorded.within)(&at);
        if let (Within::Unfinished { tree, at: state }, None) = (&says, &self.unfinished) {
            self.unfinished = Some(Refused::Unfinished { folder: at, tree: tree.clone(), at: state.clone() });
        }
        self.records.insert(folder.to_vec(), says.clone());
        says
    }

    /// Judges an entry that is no folder, by its look: `held` is what the
    /// index holds there, and `gits` as [`Looking::by_pattern`] has it.
    fn entry(&mut self, path: Vec<u8>, seen: &Metadata, held: Option<u32>, gits: Gits) {
        let stands = seen.file_type();
        let modes = self.walk.tree.map(|(_, modes)| modes);
        // Where the disk holds no symlinks, a tracked one is a small file
        // that holds its target.
        let written = stands.is_file() && held == Some(0o120_000) && modes.is_some_and(|modes| !modes.symlinks);
        let symlink = stands.is_symlink() || written;
        let by_index = written || (!symlink && modes.is_some_and(|modes| !modes.trusted));
        if let Some(why) = self.by_name(&path, false, symlink) {
            return self.leave(&path, false, why);
        }
        let kind = if symlink {
            let at = self.walk.at(&path);
            let target = if !written {
                std::fs::read_link(&at).map(|target| target.into_os_string().into_vec())
            } else if seen.len() > TARGET_BYTES as u64 {
                return self.leave(&path, false, Why::Target(TargetFault::Long));
            } else {
                std::fs::read(&at)
            };
            let target = match target {
                Ok(target) => target,
                Err(e) => return self.not_read(&path, e),
            };
            if let Some(fault) = TargetFault::of(&target) {
                return self.leave(&path, false, Why::Target(fault));
            }
            ItemKind::Symlink { target }
        } else if stands.is_file() {
            ItemKind::File { executable: if by_index { held == Some(0o100_755) } else { seen.mode() & 0o100 != 0 } }
        } else {
            return self.leave(&path, false, Why::Special(special(&stands)));
        };
        let finders = (stands.is_file() && is_finders(&path) && !self.committed.contains(&path)).then_some(Why::Finders);
        match self.by_pattern(&path, false, gits).or(finders) {
            Some(why) => self.leave(&path, false, why),
            None => self.take(path, Item { look: Look::of(seen), kind, by_index }, held.is_some()),
        }
    }

    /// Looks by its own name at each path the folder's record names that
    /// something of git's left out (TREE-RECORD-1045).
    ///
    /// The folders above it are judged by what may still leave it out, and
    /// none of them is entered.
    fn recorded(&mut self) {
        let of_gits = |why: &Why| match why {
            Why::Git => true,
            Why::Ignored(line) => line.file.rsplit(|b| *b == b'/').next() == Some(Name::Gitignore.as_str().as_bytes()),
            _ => false,
        };
        let walk = self.walk;
        for path in &walk.recorded.paths {
            let left_out = |at: &[u8]| self.listed.left_out.get(at).is_some_and(|(_, why)| of_gits(why));
            if self.listed.items.contains_key(path) || !(left_out(path) || folders_above(path).any(left_out)) {
                continue;
            }
            let above: Vec<&[u8]> = folders_above(path).filter(|folder| !folder.is_empty()).collect();
            if above.into_iter().any(|folder| self.by_name(folder, true, false).is_some() || self.is_git_directory(folder) || self.by_pattern(folder, true, Gits::Recorded).is_some()) {
                continue;
            }
            if let Some(seen) = if self.stands_above(path) { self.seen(path) } else { None } {
                if !seen.is_dir() {
                    self.listed.left_out.remove(path);
                    self.entry(path.clone(), &seen, None, Gits::Recorded);
                }
            }
        }
    }

    // ── a plain folder ────────────────────────────────────────────────────

    /// Walks a plain folder from the top down.
    fn plain(&mut self) {
        let mut open = match self.names(b"") {
            Ok(names) => vec![(Vec::new(), names)],
            Err(e) => return self.not_read(b"", e),
        };
        while let Some((folder, names)) = open.pop() {
            if names.iter().any(|name| name == b".git") {
                self.listed.nested.insert(folder.clone());
            }
            for name in [Name::Gitignore, Name::Skepignore] {
                self.read_ignore_file(name, &folder);
            }
            for name in names {
                let path = within(&folder, &name);
                match std::fs::symlink_metadata(self.walk.at(&path)) {
                    // It went since the folder was listed, which the later
                    // look tells.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => self.not_read(&path, e),
                    Ok(seen) if seen.is_dir() => open.extend(self.folder(path)),
                    Ok(seen) => self.entry(path, &seen, None, Gits::Nothing),
                }
            }
        }
    }

    /// Judges a folder of a plain one; its names, where it is to be entered.
    fn folder(&mut self, path: Vec<u8>) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
        if let Some(why) = self.by_name(&path, true, false) {
            self.leave(&path, true, why);
            return None;
        }
        // Whether it is empty, a git directory or an export's is its kind, and
        // comes ahead of any pattern; one that does not open may still be left
        // out by one.
        let names = self.names(&path);
        if names.as_ref().is_ok_and(Vec::is_empty) {
            self.leave(&path, true, Why::EmptyFolder);
            return None;
        }
        let shape = is_git_directory(&self.walk.at(&path));
        if let Ok(true) = shape {
            self.leave(&path, true, Why::GitDirectory);
            return None;
        }
        // One that a pattern leaves out need not be finished.
        let says = if names.is_ok() { (self.walk.recorded.within)(&self.walk.at(&path)) } else { Within::Open };
        let kind = match says {
            Within::Exported => Some(Why::Exported),
            Within::Unread => Some(Why::RecordUnread),
            Within::Open | Within::Unfinished { .. } => None,
        };
        if let Some(why) = kind.or_else(|| self.by_pattern(&path, true, Gits::Nothing)) {
            self.leave(&path, true, why);
            return None;
        }
        if matches!(self.record_of(&path), Within::Unfinished { .. }) {
            return None;
        }
        match names.and_then(|names| shape.map(|_| names).map_err(|(_, e)| e)) {
            Ok(names) => Some((path, names)),
            Err(e) => {
                self.not_read(&path, e);
                None
            }
        }
    }

    /// Returns the names that stand in `folder`.
    fn names(&self, folder: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        std::fs::read_dir(self.walk.at(folder))?.map(|entry| Ok(entry?.file_name().into_vec())).collect()
    }

    // ── a git working tree ────────────────────────────────────────────────

    /// Looks at git's own set for the folder.
    fn gits(&mut self, tree: &Tree) -> Result<(), Refused> {
        self.read_ignore_file(Name::Skepignore, b"");
        let tracked = tree.tracked()?;
        // What git leaves out by other lists than a `.gitignore`, asked for
        // once a line could take something back.
        let mut elsewhere: Option<BTreeSet<Vec<u8>>> = None;
        let (untracked, ignored) = loop {
            let (untracked, ignored) = (tree.untracked(&self.listed.entered)?, tree.ignored(&self.listed.entered)?);
            // A folder taken back is entered by asking again, and one inside
            // it may be taken back in its turn.
            let before = self.listed.entered.len();
            self.take_back(tree, &ignored, &mut elsewhere)?;
            if self.listed.entered.len() == before {
                break (untracked, ignored);
            }
        };
        if tracked.iter().map(|tracked| &tracked.path).chain(&untracked).chain(&ignored).any(|path| is_finders(path)) {
            self.committed = tree.finders_at_head()?;
        }
        for Tracked { path, mode, hushed, sparse } in tracked {
            if !self.enters_above(&path) {
                self.considered.insert(path);
                continue;
            }
            let seen = if self.stands_above(&path) { self.seen(&path) } else { None };
            match seen {
                // A file or a symlink in the place of a submodule is what
                // stands there, and no other repository's commit.
                Some(seen) if !seen.is_dir() => {
                    if hushed || sparse {
                        self.listed.hushed.insert(path.clone());
                    }
                    self.entry(path, &seen, Some(mode), Gits::Nothing);
                }
                _ if mode == 0o160_000 => {
                    let why = self.by_name(&path, false, false).unwrap_or(Why::Gitlink);
                    self.leave(&path, false, why);
                }
                // A folder at a file's path is that file gone.
                _ => {
                    let out = self.by_name(&path, false, mode == 0o120_000).is_some() || self.walk.rule.excludes(&path, false).is_some() || self.rules.skepignore.deciding(&path, false).is_some_and(|decision| !decision.pattern.takes_back);
                    let lacking = match (out, sparse) {
                        (true, _) => &mut self.considered,
                        (false, true) => &mut self.listed.sparse,
                        (false, false) => &mut self.listed.absent,
                    };
                    lacking.insert(path);
                }
            }
        }
        for path in untracked {
            match path.strip_suffix(b"/") {
                Some(nested) if self.reaches(nested, true) => {
                    let why = self.by_name(nested, true, false).unwrap_or(Why::Nested);
                    self.leave(nested, true, why);
                }
                None if self.reaches(&path, true) && self.stands_above(&path) => {
                    if let Some(seen) = self.seen(&path) {
                        // A folder taken back takes nothing with it that
                        // another list of git's names.
                        let beneath = folders_above(&path).any(|folder| self.listed.entered.contains(folder));
                        let for_good = beneath && covers(tree.elsewhere(&mut elsewhere)?, &path);
                        self.entry(path, &seen, None, if for_good { Gits::LeavesOutForGood } else { Gits::Nothing });
                    }
                }
                _ => {}
            }
        }
        for path in ignored {
            let named = path.strip_suffix(b"/").unwrap_or(&path);
            if !self.reaches(named, false) {
                continue;
            }
            if path.len() > named.len() {
                // Left out whole, it may be closed: what it is is then not
                // asked, and git's word stands.
                let of_its_kind = |looking: &mut Self| looking.shape(named, false).then_some(Why::GitDirectory);
                let why = self.by_name(named, true, false).or_else(|| of_its_kind(self)).or_else(|| self.walk.rule.excludes(named, true)).unwrap_or(Why::Git);
                self.leave(named, true, why);
                continue;
            }
            let takes_back = self.takes_back(&path, false);
            let seen = match std::fs::symlink_metadata(self.walk.at(&path)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    if takes_back { self.not_read(&path, e) } else { self.leave(&path, false, Why::Git) };
                    continue;
                }
                seen => seen.ok(),
            };
            if let Some(seen) = seen.filter(|_| self.stands_above(&path)) {
                let for_good = takes_back && covers(tree.elsewhere(&mut elsewhere)?, &path);
                self.entry(path, &seen, None, if for_good { Gits::LeavesOutForGood } else { Gits::LeavesOut });
            }
        }
        Ok(())
    }

    /// Enters the folders that git leaves out, whole or though it tracks a file
    /// in them, and that a line of a `.skepignore` takes back in: `ignored` is
    /// what git leaves out (TREE-RECORD-1049).
    ///
    /// It goes from the top down. The line may stand in a folder above the one
    /// that it takes back, and is read once that one is entered; and whether a
    /// folder comes in for a line's sake is known only once git has said that
    /// it leaves the folder out, so none is judged before those above it are.
    fn take_back(&mut self, tree: &Tree, ignored: &BTreeSet<Vec<u8>>, elsewhere: &mut Option<BTreeSet<Vec<u8>>>) -> Result<(), Refused> {
        // Of a folder in which it tracks a file git lists each other path by
        // itself, whether a pattern takes the folder or the path alone: which
        // it is, git says of the folder.
        let mut above: BTreeMap<usize, BTreeSet<&[u8]>> = BTreeMap::new();
        for folder in ignored.iter().flat_map(|path| folders_above(path.strip_suffix(b"/").unwrap_or(path))).filter(|folder| !folder.is_empty()) {
            above.entry(folder.iter().filter(|byte| **byte == b'/').count()).or_default().insert(folder);
        }
        for folders in above.into_values() {
            let asked: Vec<Vec<u8>> = folders.into_iter().filter(|folder| !self.listed.entered.contains(*folder) && self.takes_back(folder, true)).map(<[u8]>::to_vec).collect();
            // Beneath a folder that was taken back git answers every question
            // by the line that left that one out, so the lines are read here.
            let (inside, asked): (Vec<Vec<u8>>, Vec<Vec<u8>>) = asked.into_iter().partition(|folder| folders_above(folder).any(|above| self.listed.entered.contains(above)));
            let inside: Vec<Vec<u8>> = inside.into_iter().filter(|folder| self.left_out_itself(folder)).collect();
            self.listed.entered.extend(tree.left_out_themselves(&asked)?);
            self.listed.entered.extend(inside);
        }
        for folder in ignored.iter().filter_map(|path| path.strip_suffix(b"/")) {
            if self.takes_back(folder, true) && !tree.elsewhere(elsewhere)?.contains(&[folder, b"/"].concat()) {
                self.listed.entered.insert(folder.to_vec());
            }
        }
        Ok(())
    }

    /// Returns whether a line of a `.gitignore` leaves out `folder` itself, and
    /// none of the folders above it that no line took back: nothing is taken
    /// back beneath one of those (TREE-RECORD-1048).
    fn left_out_itself(&self, folder: &[u8]) -> bool {
        let Some((root, prefix)) = &self.walk.above else { return false };
        let whole = within(prefix, folder);
        let mut lines = Ignores::default();
        for above in folders_above(&whole) {
            let at = root.join(OsStr::from_bytes(&within(above, Name::Gitignore.as_str().as_bytes())));
            // One that does not read keeps git from answering at all.
            if let Ok(Some(file)) = ignore_file(&at) {
                lines.add(above, &file);
            }
        }
        let out = |folder: &[u8]| lines.deciding(&within(prefix, folder), true).is_some_and(|decision| !decision.pattern.takes_back);
        out(folder) && !folders_above(folder).any(|above| !above.is_empty() && !self.listed.entered.contains(above) && out(above))
    }

    /// Returns whether a line of a `.skepignore` takes `path` back in, and
    /// nothing ahead of it leaves the path out.
    fn takes_back(&mut self, path: &[u8], folder: bool) -> bool {
        // The folders above are entered first, which reads their lines.
        self.reaches(path, false)
            && self.rules.skepignore.deciding(path, folder).is_some_and(|decision| decision.pattern.takes_back)
            && self.by_name(path, folder, false).is_none()
            && !(folder && self.shape(path, false))
            && self.walk.rule.excludes(path, folder).is_none()
    }

    /// Returns whether every folder above `path`, which git tracks, comes in,
    /// telling of the topmost that does not. An export that did not finish one
    /// of them is told: what it was writing may be this very file.
    fn enters_above(&mut self, path: &[u8]) -> bool {
        let mut above: Vec<&[u8]> = folders_above(path).filter(|folder| !folder.is_empty()).collect();
        above.reverse();
        above.into_iter().all(|folder| {
            let enters = self.enters(folder);
            if enters && self.stands_above(&within(folder, b".")) {
                self.record_of(folder);
            }
            enters
        })
    }

    /// Returns whether every folder above `path`, which git does not track,
    /// comes in, and none is a git directory or a folder that an export made;
    /// the topmost that is one is told of. A look at one that fails is told
    /// where `aloud`.
    fn reaches(&mut self, path: &[u8], aloud: bool) -> bool {
        let mut above: Vec<&[u8]> = folders_above(path).filter(|folder| !folder.is_empty()).collect();
        above.reverse();
        above.into_iter().all(|folder| {
            let named = self.by_name(folder, true, false).is_some();
            let shape = !named && self.shape(folder, aloud);
            if !shape && !self.enters(folder) {
                return false;
            }
            let why = match shape || named {
                true => shape.then_some(Why::GitDirectory),
                false => match self.record_of(folder) {
                    Within::Exported => Some(Why::Exported),
                    Within::Unread => Some(Why::RecordUnread),
                    Within::Open | Within::Unfinished { .. } => None,
                },
            };
            let Some(why) = why else { return true };
            // Where git tracks a file of it, the folder is not left out whole.
            let tracked = self.listed.items.range([folder, b"/"].concat()..).next().is_some_and(|(path, _)| path.starts_with(folder) && path.get(folder.len()) == Some(&b'/'));
            if tracked { self.leave(path, false, why) } else { self.leave(folder, true, why) };
            false
        })
    }

    /// Returns whether `folder`, all above which come in, comes in itself. Its
    /// `.skepignore` is read where it does.
    fn enters(&mut self, folder: &[u8]) -> bool {
        if let Some(verdict) = self.verdicts.get(folder) {
            return *verdict;
        }
        let gits = if self.listed.entered.contains(folder) { Gits::LeavesOut } else { Gits::Nothing };
        let why = self.by_name(folder, true, false).or_else(|| self.by_pattern(folder, true, gits));
        let enters = why.is_none();
        self.verdicts.insert(folder.to_vec(), enters);
        match why {
            Some(why) => self.leave(folder, true, why),
            None if self.stands_above(&within(folder, b".")) => self.read_ignore_file(Name::Skepignore, folder),
            None => {}
        }
        enters
    }

    /// Returns whether every folder above `path` is one, and none a symlink:
    /// nothing is reached through one.
    fn stands_above(&mut self, path: &[u8]) -> bool {
        let mut above: Vec<&[u8]> = folders_above(path).filter(|folder| !folder.is_empty()).collect();
        above.reverse();
        above.into_iter().all(|folder| {
            if let Some(stands) = self.stands.get(folder) {
                return *stands;
            }
            let stands = self.seen(folder).is_some_and(|seen| seen.is_dir());
            self.stands.insert(folder.to_vec(), stands);
            stands
        })
    }

    /// Looks at `path`; `None` where nothing is there, or where the look
    /// fails, which is told.
    fn seen(&mut self, path: &[u8]) -> Option<Metadata> {
        match std::fs::symlink_metadata(self.walk.at(path)) {
            Ok(seen) => Some(seen),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                self.not_read(path, e);
                None
            }
        }
    }
}

/// What git's own lists say of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gits {
    /// Nothing: git's set holds it, or git is not asked.
    Nothing,
    /// They leave it out, by a `.gitignore` that a line here may overrule.
    LeavesOut,
    /// They leave it out by a list of the person's own, which no line here
    /// overrules.
    LeavesOutForGood,
    /// The folder's own record names the path, so nothing they say of it
    /// counts.
    Recorded,
}

/// Returns where the line of a decision stands, for a person.
fn line_of(rules: &Rules, name: Name, decision: Decision<'_>) -> IgnoredBy {
    IgnoredBy { file: rules.skepignore.file_at(name, decision.folder), line: decision.pattern.line, pattern: decision.pattern.text.clone() }
}

/// Reads the ignore file at `at`, where one stands there; why it was not read.
fn ignore_file(at: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::symlink_metadata(at) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
        // Git reads none through a symlink either. Passed over, what it keeps
        // out would come in.
        Ok(seen) if seen.is_symlink() => Err("an ignore file that is a symlink is not followed".to_string()),
        Ok(seen) if !seen.is_file() => Ok(None),
        Ok(_) => std::fs::read(at).map(Some).map_err(|e| e.to_string()),
    }
}

/// Returns whether `listed`, a listing in which a folder left out whole stands
/// alone with a slash at its end, holds `path` or a folder above it.
fn covers(listed: &BTreeSet<Vec<u8>>, path: &[u8]) -> bool {
    listed.contains(path) || folders_above(path).any(|folder| !folder.is_empty() && listed.contains(&[folder, b"/"].concat()))
}

/// Returns what a file that is neither a file, a symlink nor a folder is.
fn special(kind: &std::fs::FileType) -> &'static str {
    if kind.is_fifo() {
        "a pipe"
    } else if kind.is_socket() {
        "a socket"
    } else {
        "a device"
    }
}

// ── WHAT GIT SAYS OF A WORKING TREE ───────────────────────────────────────

/// A folder of a working tree, asked of git.
struct Tree {
    git: Git,
    /// The folder's path from the root, empty at the root.
    prefix: Vec<u8>,
    /// The format of the repository's ids.
    format: Format,
}

/// One path of the index.
struct Tracked {
    path: Vec<u8>,
    mode: u32,
    /// Whether git was told to take it as unchanged.
    hushed: bool,
    /// Whether git was told not to check it out.
    sparse: bool,
}

/// The commit HEAD names, with its files.
struct AtHead {
    commit: String,
    reference: Option<Vec<u8>>,
    listing: Vec<skep_git::Entry>,
}

/// The listing of what git leaves out: a folder it leaves out whole as one.
const IGNORED: [&str; 6] = ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"];

impl Tree {
    /// Returns the line by which the repository ignores the folder, where it
    /// does and tracks nothing in it.
    fn ignores_it(&self) -> Result<Option<IgnoredBy>, Refused> {
        // Git refuses the question at the root, which nothing can ignore.
        if self.prefix.is_empty() {
            return Ok(None);
        }
        let answer = self.git.asked_with_no_word(&["check-ignore", "-v", "-z", "--stdin"], b".\0")?;
        Ok(answer.and_then(|answer| lines_named(&answer).into_iter().next()).map(|(_, line)| line))
    }

    /// Returns the commit HEAD names; `None` where there is none yet.
    fn head(&self) -> Result<Option<AtHead>, Refused> {
        let Some(id) = self.git.asked(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"], b"")? else {
            // A HEAD that names what the repository lacks is no HEAD with no
            // commit, and git's answer to this names no object.
            return match self.git.asked(&["rev-parse", "--verify", "--quiet", "HEAD"], b"")? {
                None => Ok(None),
                Some(lacked) => Err(Refused::Unread { paths: vec![(b"HEAD".to_vec(), format!("the repository holds no commit {}", String::from_utf8_lossy(&lacked).trim()))] }),
            };
        };
        let commit = String::from_utf8_lossy(&id).trim().to_string();
        let listing = self.git.repository.listing(&commit).map_err(|failure| self.git.refusal(failure))?;
        Ok(Some(AtHead { reference: self.git.reference("HEAD", &commit)?.0, commit, listing }))
    }

    /// Returns each [`FINDERS`] that the commit HEAD names holds in the folder.
    fn finders_at_head(&self) -> Result<BTreeSet<Vec<u8>>, Refused> {
        let listing = self.head()?.map(|head| head.listing).unwrap_or_default();
        Ok(listing.iter().filter_map(|entry| beneath(&entry.path, &self.prefix)).filter(|path| is_finders(path)).map(<[u8]>::to_vec).collect())
    }

    /// Returns how the working tree's modes are to be taken.
    fn modes(&self) -> Result<Modes, Refused> {
        let set = |name| Ok(self.git.run(["config", "--type=bool", "--default=true", "--get", name])?.trim_ascii() == b"true");
        Ok(Modes { trusted: set("core.fileMode")?, symlinks: set("core.symlinks")? })
    }

    /// Cuts a listing into its records; one cut short refuses.
    fn records<'l>(&self, listing: &'l [u8]) -> Result<Vec<&'l [u8]>, Refused> {
        skep_git::records(listing).map_err(|failure| self.git.refusal(failure))
    }

    /// Lists the paths of the index beneath the folder.
    fn tracked(&self) -> Result<Vec<Tracked>, Refused> {
        let listing = self.git.listing(["ls-files", "-z", "--stage", "-v"])?;
        let (mut tracked, mut unmerged) = (Vec::new(), BTreeSet::new());
        for record in self.records(&listing)? {
            let Some((entry, stage)) = tracked_of(record) else {
                return Err(self.git.refusal(skep_git::Error::Unreadable { record: record.escape_ascii().to_string() }));
            };
            if stage == 0 {
                tracked.push(entry);
            } else {
                unmerged.insert(entry.path);
            }
        }
        if unmerged.is_empty() { Ok(tracked) } else { Err(Refused::Unmerged { paths: unmerged.into_iter().collect() }) }
    }

    /// Lists what git neither tracks nor leaves out, `entered` taken back in;
    /// a repository of its own ends in a slash.
    fn untracked(&self, entered: &BTreeSet<Vec<u8>>) -> Result<Vec<Vec<u8>>, Refused> {
        let args = ["ls-files", "-z", "--others", "--exclude-standard"].map(|arg| OsStr::new(arg).to_owned());
        let listing = self.git.listing(args.into_iter().chain(self.entering(entered)))?;
        Ok(self.records(&listing)?.into_iter().map(<[u8]>::to_vec).collect())
    }

    /// Lists what git leaves out, `entered` taken back in: each file, and each
    /// folder left out whole with a slash at its end.
    ///
    /// Git names a folder all whose files a pattern takes one by one, and then
    /// the files; the files are what is left out. It names the folder asked in
    /// as `./`.
    fn ignored(&self, entered: &BTreeSet<Vec<u8>>) -> Result<BTreeSet<Vec<u8>>, Refused> {
        let args = IGNORED.map(|arg| OsStr::new(arg).to_owned());
        let listing = self.git.listing(args.into_iter().chain(self.entering(entered)))?;
        Ok(whole_folders_alone(self.records(&listing)?))
    }

    /// Lists what git would leave out with every `.gitignore` out of account:
    /// by `info/exclude`, and by the person's own list.
    ///
    /// The last list of names to look for in each folder is the one git goes
    /// by, and nothing can stand beneath `.git/none` in one.
    fn elsewhere<'k>(&self, known: &'k mut Option<BTreeSet<Vec<u8>>>) -> Result<&'k BTreeSet<Vec<u8>>, Refused> {
        if known.is_none() {
            let listing = self.git.listing(IGNORED.into_iter().chain(["--exclude-per-directory=.git/none"]))?;
            *known = Some(whole_folders_alone(self.records(&listing)?));
        }
        Ok(known.get_or_insert_default())
    }

    /// Returns the options that take `entered` back in, each folder a pattern
    /// from the root with every sign of the language escaped.
    fn entering<'e>(&'e self, entered: &'e BTreeSet<Vec<u8>>) -> impl Iterator<Item = std::ffi::OsString> + 'e {
        entered.iter().map(|folder| {
            let mut option = b"--exclude=!/".to_vec();
            for byte in within(&self.prefix, folder) {
                if b"\\*?[".contains(&byte) {
                    option.push(b'\\');
                }
                option.push(byte);
            }
            option.push(b'/');
            std::ffi::OsString::from_vec(option)
        })
    }

    /// Returns those of `folders`, each with a file in it that git tracks, that
    /// a `.gitignore` leaves out by a line for the folder itself, and none that
    /// stands beneath another so left out: nothing is taken back there
    /// (TREE-RECORD-1048).
    fn left_out_themselves(&self, folders: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, Refused> {
        if folders.is_empty() {
            return Ok(Vec::new());
        }
        let above = |folder: &Vec<u8>| folders_above(folder).filter(|above| !above.is_empty()).map(<[u8]>::to_vec).collect::<Vec<Vec<u8>>>();
        let asked: BTreeSet<Vec<u8>> = folders.iter().flat_map(|folder| above(folder).into_iter().chain([folder.clone()])).collect();
        let input: Vec<u8> = asked.iter().flat_map(|folder| [b"./", &folder[..], b"\0"].concat()).collect();
        // The index holds a file of each, and git says nothing of such a path
        // unless it is told to pass the index over.
        let answer = self.git.asked_with_no_word(&["check-ignore", "-v", "-z", "--no-index", "--stdin"], &input)?.unwrap_or_default();
        let named: BTreeMap<Vec<u8>, IgnoredBy> = lines_named(&answer).into_iter().filter_map(|(path, line)| Some((path.strip_prefix(b"./")?.to_vec(), line))).collect();
        let by_gitignore = |folder: &Vec<u8>| named.get(folder).is_some_and(|line| super::is_ignore_file(&line.file));
        Ok(folders.iter().filter(|folder| by_gitignore(folder) && !above(folder).iter().any(|above| named.contains_key(above))).cloned().collect())
    }

    /// Tells, of each path git leaves out, the line it goes by.
    ///
    /// It is for the person's screen: where git gives no line for one, its
    /// reason stays that git leaves it out.
    fn name_the_lines(&self, listed: &mut Listed) {
        // Git would name the line of a folder taken back for all beneath it.
        let entered = |path: &[u8]| folders_above(path).any(|folder| listed.entered.contains(folder));
        let asked: Vec<&Vec<u8>> = listed.left_out.iter().filter(|(path, (_, why))| *why == Why::Git && !entered(path)).map(|(path, _)| path).collect();
        if asked.is_empty() {
            return;
        }
        // From the folder asked in, so that no name is read as a pattern.
        let input: Vec<u8> = asked.iter().flat_map(|path| [b"./", &path[..], b"\0"].concat()).collect();
        let Ok(Some(answer)) = self.git.asked(&["check-ignore", "-v", "-z", "--stdin"], &input) else { return };
        for (path, line) in lines_named(&answer) {
            if let Some((_, why)) = path.strip_prefix(b"./").and_then(|path| listed.left_out.get_mut(path)) {
                *why = Why::Ignored(line);
            }
        }
    }

    /// Sets what the walk took beside the commit HEAD names; the second is what
    /// git tracks that stands neither there nor in the folder.
    fn against(&self, at: AtHead, listed: &Listed, read: &Read, rule: &Rule) -> Result<(Head, BTreeSet<Vec<u8>>), Refused> {
        let mut whole = self.prefix.is_empty() && listed.sparse.is_empty() && self.goes_by_the_commits_lists(&at, listed);
        let lists: Vec<(Vec<u8>, &String)> = listed.lists_above.iter().map(|(path, id)| (path.clone(), id)).chain(listed.lists.iter().map(|(path, id)| (within(&self.prefix, path), id))).collect();
        let held_as_it_stands: BTreeSet<&[u8]> = at.listing.iter().filter(|entry| lists.iter().any(|(path, id)| *path == entry.path && **id == entry.id)).map(|entry| &entry.path[..]).collect();
        let mut other_lists: Vec<Vec<u8>> = lists.iter().filter(|(path, _)| !held_as_it_stands.contains(&path[..])).map(|(path, _)| path.clone()).collect();
        let mut leaves_out = false;
        let (mut held, mut submodules) = (BTreeSet::new(), BTreeSet::new());
        let (mut changed, mut lacks, mut same_mode) = (BTreeSet::new(), BTreeSet::new(), BTreeMap::new());
        for entry in at.listing {
            let Some(path) = beneath(&entry.path, &self.prefix) else { continue };
            if entry.kind != skep_git::Kind::Blob {
                submodules.insert(path.to_vec());
                continue;
            }
            held.insert(path.to_vec());
            let Some(item) = listed.items.get(path) else {
                let of_skeps = |line: &IgnoredBy| line.file.rsplit(|b| *b == b'/').next() == Some(Name::Skepignore.as_str().as_bytes());
                match folders_above(path).chain([path]).find_map(|path| listed.left_out.get(path)).map(|(_, why)| why) {
                    // The rule leaves it out of the commit too, by the same
                    // lists.
                    Some(Why::Skeps | Why::KeyStore | Why::Name(_) | Why::Excluded { .. }) => leaves_out = true,
                    Some(Why::Ignored(line)) if of_skeps(line) => leaves_out = true,
                    Some(_) => whole = false,
                    None if listed.leaves_out(path, rule) => leaves_out = true,
                    None => {
                        whole = false;
                        if !listed.sparse.contains(path) {
                            lacks.insert(path.to_vec());
                        }
                    }
                }
                continue;
            };
            let reading = read.get(path).and_then(|(_, reading)| reading.as_ref());
            let (mode_is, id) = match (&item.kind, reading) {
                (ItemKind::Symlink { target }, _) => (entry.mode == 0o120_000, Some(blob_id(self.format, target))),
                (ItemKind::File { executable }, reading) => (entry.mode != 0o120_000 && *executable == (entry.mode & 0o100 != 0), reading.and_then(|reading| reading.id.clone())),
            };
            if mode_is && id.as_ref() == Some(&entry.id) {
                // The cap for one file keeps it out of the commit too.
                leaves_out |= reading.is_some_and(|reading| rule.upload(path, reading).is_err());
                continue;
            }
            whole = false;
            // One the cap leaves out is not coming in, so it is not said to
            // differ.
            if reading.is_none_or(|reading| rule.upload(path, reading).is_ok()) {
                changed.insert(path.to_vec());
                if mode_is && reading.is_some() {
                    same_mode.insert(path.to_vec(), entry.id);
                }
            }
        }
        let Stored { converted, filtered, unasked } = self.stored(same_mode)?;
        // One that a checkout alone converted has the commit's lines.
        other_lists.retain(|path| beneath(path, &self.prefix).is_none_or(|path| !converted.contains(path)));
        let hushed = |path: &&Vec<u8>| listed.hushed.contains(*path);
        let known: BTreeSet<&Vec<u8>> = converted.iter().chain(&filtered).chain(unasked.iter().map(|(path, _)| path)).collect();
        let edits: Vec<&Vec<u8>> = changed.iter().filter(|path| !known.contains(path)).collect();

        let comes_in = |path: &[u8]| read.get(path).and_then(|(_, reading)| reading.as_ref()).is_none_or(|reading| rule.upload(path, reading).is_ok());
        let mut new: BTreeSet<Vec<u8>> = listed.items.keys().filter(|path| !held.contains(*path) && comes_in(path)).cloned().collect();
        // What took a submodule's place, the path itself or a folder of files.
        let in_its_place = |path: &Vec<u8>| submodules.contains(path) || folders_above(path).any(|folder| submodules.contains(folder));
        let for_a_submodule: BTreeSet<Vec<u8>> = new.iter().filter(|path| in_its_place(path)).cloned().collect();
        new.retain(|path| !for_a_submodule.contains(path));
        whole &= new.is_empty() && for_a_submodule.is_empty();

        let absent = listed.absent.iter().filter(|path| !held.contains(*path)).cloned().collect();
        let beside: BTreeSet<Vec<u8>> = listed.items.keys().chain(&listed.absent).chain(&listed.sparse).chain(&held).cloned().collect();
        let listing = |paths: BTreeSet<Vec<u8>>| Listing::among(paths, &beside);
        let of = |paths: Vec<&Vec<u8>>| listing(paths.into_iter().cloned().collect());
        let head = Head {
            commit: at.commit,
            reference: at.reference,
            whole,
            edited: of(edits.iter().copied().filter(|path| !hushed(path)).collect()),
            hidden: of(edits.iter().copied().filter(hushed).collect()),
            filtered: of(filtered.iter().filter(|path| !hushed(path)).collect()),
            hidden_filtered: of(filtered.iter().filter(hushed).collect()),
            converted: of(converted.iter().collect()),
            unasked,
            new: listing(new),
            for_a_submodule: listing(for_a_submodule),
            lacks: listing(lacks),
            changed: changed.into_iter().collect(),
            leaves_out,
            other_lists,
        };
        Ok((head, absent))
    }

    /// Returns whether the `.skepignore` files that the walk went by are the
    /// commit's own, each as the commit holds it: what they leave out they then
    /// leave out of the commit too (TREE-RECORD-1037).
    fn goes_by_the_commits_lists(&self, at: &AtHead, listed: &Listed) -> bool {
        let list = |entry: &&skep_git::Entry| entry.path.rsplit(|b| *b == b'/').next() == Some(Name::Skepignore.as_str().as_bytes());
        let held: BTreeMap<&[u8], &str> = at.listing.iter().filter(list).map(|entry| (&entry.path[..], entry.id.as_str())).collect();
        let read = |path: &[u8]| listed.lists.get(path).map(String::as_str);
        listed.lists.iter().all(|(path, id)| held.get(&path[..]) == Some(&id.as_str()))
            && held.iter().all(|(path, id)| read(path) == Some(*id) || folders_above(path).any(|folder| listed.left_out.get(folder).is_some_and(|(whole, _)| *whole)))
    }

    /// Returns what git would store of each of the files, beside the id that
    /// the commit holds there.
    ///
    /// Git is asked for no file for which an attribute names a filter: the
    /// filter is a program that the repository's settings name
    /// (TREE-RECORD-1820). The others are asked one by one, so that one it
    /// fails on is told by its path and stops no other. Nothing is stored.
    fn stored(&self, files: BTreeMap<Vec<u8>, String>) -> Result<Stored, Refused> {
        let mut stored = Stored { converted: BTreeSet::new(), filtered: self.with_a_filter(files.keys())?, unasked: Vec::new() };
        for (path, id) in files {
            if stored.filtered.contains(&path) {
                continue;
            }
            let named = std::ffi::OsString::from_vec([b"--path=", &path[..]].concat());
            match self.git.repository.run([OsStr::new("hash-object"), &named, OsStr::new("--"), OsStr::from_bytes(&path)]) {
                Ok(output) => {
                    if output.stdout.trim_ascii() == id.as_bytes() {
                        stored.converted.insert(path);
                    }
                }
                Err(skep_git::Error::Failed { said, .. }) => stored.unasked.push((path, said.trim().to_string())),
                Err(failure) => return Err(self.git.refusal(failure)),
            }
        }
        Ok(stored)
    }

    /// Returns those of `paths` for which an attribute names a filter, by one
    /// call for all of them.
    fn with_a_filter<'p>(&self, paths: impl Iterator<Item = &'p Vec<u8>>) -> Result<BTreeSet<Vec<u8>>, Refused> {
        let input: Vec<u8> = paths.flat_map(|path| [&path[..], b"\0"].concat()).collect();
        if input.is_empty() {
            return Ok(BTreeSet::new());
        }
        let answer = self.git.asked(&["check-attr", "-z", "--stdin", "filter"], &input)?.unwrap_or_default();
        let fields: Vec<&[u8]> = answer.split(|b| *b == 0).collect();
        // Set with no value, or unset, it names none.
        let names_one = |value: &[u8]| ![&b"unspecified"[..], b"unset", b"set"].contains(&value);
        Ok(fields.as_chunks().0.iter().filter(|[_, _, value]: &&[&[u8]; 3]| names_one(value)).map(|[path, ..]| path.to_vec()).collect())
    }
}

/// What git would store of some files that differ from the commit's.
struct Stored {
    /// Those it would store as the commit does.
    converted: BTreeSet<Vec<u8>>,
    /// Those it was not asked of, an attribute naming a filter.
    filtered: BTreeSet<Vec<u8>>,
    /// Those it failed on, each with its words.
    unasked: Vec<(Vec<u8>, String)>,
}

/// Reads one record of the index's listing, and its stage.
fn tracked_of(record: &[u8]) -> Option<(Tracked, u8)> {
    let tab = record.iter().position(|b| *b == b'\t')?;
    let mut fields = std::str::from_utf8(&record[..tab]).ok()?.split(' ');
    let [tag, mode, _, stage, none] = std::array::from_fn(|_| fields.next());
    let (tag, mode, stage) = (tag?, u32::from_str_radix(mode?, 8).ok()?, stage?.parse().ok()?);
    if tag.len() != 1 || none.is_some() {
        return None;
    }
    let hushed = tag.as_bytes()[0].is_ascii_lowercase();
    Some((Tracked { path: record[tab + 1..].to_vec(), mode, hushed, sparse: tag.eq_ignore_ascii_case("S") }, stage))
}

/// Returns the paths of `listing` without each folder beneath which another
/// path of it stands, and without the folder asked in.
fn whole_folders_alone(listing: Vec<&[u8]>) -> BTreeSet<Vec<u8>> {
    let mut paths: BTreeSet<Vec<u8>> = listing.into_iter().filter(|path| *path != b"./").map(<[u8]>::to_vec).collect();
    let above: Vec<Vec<u8>> = paths.iter().zip(paths.iter().skip(1)).filter(|(folder, next)| folder.ends_with(b"/") && next.starts_with(folder)).map(|(folder, _)| folder.clone()).collect();
    above.iter().for_each(|folder| {
        paths.remove(folder);
    });
    paths
}

/// Reads git's answer to which line leaves each path out: the path, and the
/// line, where it does leave it out.
fn lines_named(answer: &[u8]) -> Vec<(Vec<u8>, IgnoredBy)> {
    let fields: Vec<&[u8]> = answer.split(|b| *b == 0).collect();
    let named = |[file, line, pattern, path]: &[&[u8]; 4]| {
        let line = std::str::from_utf8(line).ok()?.parse().ok()?;
        (!pattern.starts_with(b"!")).then(|| (path.to_vec(), IgnoredBy { file: file.to_vec(), line, pattern: pattern.to_vec() }))
    };
    fields.as_chunks().0.iter().filter_map(named).collect()
}

/// Returns `path` from `folder`, where it stands beneath it.
fn beneath<'p>(path: &'p [u8], folder: &[u8]) -> Option<&'p [u8]> {
    if folder.is_empty() { Some(path) } else { path.strip_prefix(folder)?.strip_prefix(b"/") }
}
