//! The walk of a folder, plain or a git working tree's.
//!
//! The walk gives what a folder holds by the ignore files in it, and knows
//! nothing of what is done with the answer.
//!
//! **Which files.** A plain folder is listed from the top down, its `.git`
//! folders passed over and its `.gitignore` and `.skepignore` files read
//! together (TREE-RECORD-1057, TREE-RECORD-1038). In a git working tree git
//! says which files there are, the tracked and the untracked, and `.skepignore`
//! alone is read over that set (TREE-RECORD-1027). In either, each
//! `.skepignore` between the repository's root and the folder is read as well:
//! it was written to keep something out of this very act (TREE-RECORD-1041). A
//! `!` line there takes back in what a `.gitignore` leaves out, and nothing
//! that `info/exclude` or the person's own list of excludes does: git is asked
//! for what it would leave out with every `.gitignore` out of account. A folder
//! the repository ignores has nothing in git's set, and is read as a plain one,
//! with the line that ignores it told (TREE-RECORD-1358).
//!
//! **What the folder's own record names stays** ([`Recorded`]). Such a path
//! came from the tree itself, so a `.gitignore` or git's own set leaves it out
//! no more, and one beneath a folder that either leaves out is looked at by
//! its own name, the folder not being entered (TREE-RECORD-1045). A
//! `.skepignore` and an `--exclude` speak of this very act, and still leave it
//! out.
//!
//! **What is left out.** Each entry is judged once, its folders before it, by
//! the arms in their order ([`Why`]). A folder left out is left out whole: it
//! is one path, and nothing beneath it is looked at or taken back. So is a
//! folder of a git directory's shape, whatever it is called: its settings may
//! hold a token (TREE-RECORD-1058). What git tracks in one comes in as git
//! holds it.
//!
//! **Before any open.** Every entry is classed by `lstat`; a symlink is taken
//! as one and never followed, and a tracked path that stands beneath one is
//! absent (TREE-RECORD-1017, TREE-RECORD-1359, TREE-RECORD-1018). A file is
//! opened once, and only where the handle is the file the look saw.
//!
//! **Two looks.** Everything is listed and looked at before the first file is
//! read and again after the last. What came, went or changed between the two
//! is read once more; what changes again refuses (TREE-RECORD-1020). So does
//! anything that cannot be read, git's own warnings among them
//! (TREE-RECORD-1002).
//!
//! **Against HEAD.** In a working tree the answer says what of it the commit
//! does not hold, by the walk's own ids and modes and not by git's status,
//! which passes over an edit it was told not to show (TREE-RECORD-1031,
//! TREE-RECORD-1032, TREE-RECORD-1034).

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
use super::commit::SKEPS_FOLDER;
use super::ignore::{Decision, Name, Rules, folders_above, joined as within};
use super::{Content, Entry, Git, Origin, Place, Refused, Seen, Source, Stat, is_git_directory, place};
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
    /// The `!` lines that took nothing back, since what they could match
    /// stands beneath a folder left out whole.
    pub unreached: Vec<Unreached>,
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
    /// By the same, though it stands beneath the root of the repository at this
    /// path, since an export made the folder (TREE-RECORD-1015).
    ItsFilesExported(PathBuf),
    /// By the same, since the repository it stands in ignores it, by this
    /// line.
    ItsFilesIgnored(IgnoredBy),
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

/// A line that takes back in, and reaches nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreached {
    /// The line.
    pub line: IgnoredBy,
    /// The first folder left out whole that it could match beneath.
    pub beneath: Vec<u8>,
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
    /// The paths git tracks that are not in the folder (TREE-RECORD-1035).
    pub absent: Vec<Vec<u8>>,
    /// The paths git tracks and has not checked out, which a sparse checkout
    /// leaves out by design.
    pub sparse: Vec<Vec<u8>>,
    /// The folder against HEAD; `None` where there is no commit yet.
    pub head: Option<Head>,
}

/// How a folder of a working tree stands to the commit HEAD names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The commit's full id.
    pub commit: String,
    /// The full name of the branch HEAD is on; `None` where it is on none.
    pub reference: Option<Vec<u8>>,
    /// Whether what comes in is the commit's whole tree, less what a rule
    /// leaves out of the commit too: a record then names the commit
    /// (TREE-RECORD-1037).
    pub whole: bool,
    /// The files both hold that differ, by their ids or their modes.
    pub changed: Vec<Vec<u8>>,
    /// Those of [`Head::changed`] that differ by a checkout's conversion
    /// alone: as git would store them, they are the commit's.
    pub converted: Vec<Vec<u8>>,
    /// Those of [`Head::changed`] that are edits git was told not to show.
    pub hidden: Vec<Vec<u8>>,
    /// Those of [`Head::changed`] whose filter failed, each with git's words:
    /// whether a conversion alone made them differ is not known.
    pub unfiltered: Unfiltered,
    /// How many files come in that the commit does not hold.
    pub new_files: u64,
    /// Their names, a folder the commit holds nothing of as one, with a slash
    /// at its end.
    pub new: Vec<Vec<u8>>,
}

/// The files a filter of git's failed on, each with git's words.
pub type Unfiltered = Vec<(Vec<u8>, String)>;

/// What a folder's own record says that a walk of it goes by.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recorded {
    /// The paths it names.
    pub paths: BTreeSet<Vec<u8>>,
    /// Whether an export made the folder a working folder: beneath a
    /// repository's root it is then read as a plain one (TREE-RECORD-1015),
    /// since the repository's own lists would keep files of it out. At a
    /// repository's own root git's set is taken whoever made the folder
    /// (TREE-RECORD-1016).
    pub by_export: bool,
}

/// Reads `folder` by `rule`, a folder with no record of its own, its files
/// compared with no secret of a client's.
///
/// # Errors
///
/// Those of [`read_recorded`].
pub fn read(folder: &Path, rule: &Rule) -> Result<Source, Refused> {
    read_recorded(folder, rule, &Recorded::default(), NO_SECRETS.beside(None))
}

/// Reads `folder` by `rule` and by what its own record says, its files
/// compared with `own`, the secrets that the person's own client holds.
///
/// # Errors
///
/// - Those of [`place`], and [`Refused::GitDirectory`] at a git directory.
/// - [`Refused::MayFetch`] in a partial clone under an older git.
/// - [`Refused::LeftOut`] where a `.skepignore` above leaves out the folder.
/// - [`Refused::Git`] and [`Refused::Warned`] where git fails, or could not
///   read all it listed.
/// - [`Refused::Unmerged`] in the middle of a merge.
/// - [`Refused::Unread`] where a folder, a file or an ignore file cannot be
///   read, each named.
/// - [`Refused::Changed`] where files went on changing.
pub fn read_recorded(folder: &Path, rule: &Rule, recorded: &Recorded, own: Own<'_>) -> Result<Source, Refused> {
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
pub(super) fn read_by(folder: &Path, rule: &Rule, recorded: &Recorded, own: Own<'_>, disk: &dyn Disk) -> Result<Source, Refused> {
    let plain = |real: PathBuf, above: Option<(PathBuf, Vec<u8>)>, by: By| {
        let walk = Walk { top: real, above, rule, recorded, own, disk, tree: None };
        let (listed, read) = walk.settled(Format::Sha1)?;
        Ok(walk.source(listed, read, Format::Sha1, by))
    };
    match place(folder)? {
        Place::Plain { real } => plain(real, None, By::ItsFiles),
        Place::GitDirectory { real, .. } => Err(Refused::GitDirectory { path: real }),
        Place::WorkTree { real, found, root, prefix, format } => {
            let git = Git { repository: Repository::at(&real), found };
            let git_version = git.version()?;
            git.held_whole(git_version.as_deref())?;
            let tree = Tree { git, prefix };
            if let Some(line) = tree.ignores_it()? {
                return plain(real, Some((root, tree.prefix)), By::ItsFilesIgnored(line));
            }
            if recorded.by_export && !tree.prefix.is_empty() {
                return plain(real, Some((root.clone(), tree.prefix)), By::ItsFilesExported(root));
            }
            let head = tree.head()?;
            let modes = tree.modes()?;
            let above = Some((root.clone(), tree.prefix.clone()));
            let walk = Walk { top: real, above, rule, recorded, own, disk, tree: Some((&tree, modes)) };
            let (mut listed, read) = walk.settled(format)?;
            tree.name_the_lines(&mut listed);
            let (head, gone) = match head {
                Some(head) => tree.against(head, &listed, &read, rule, format).map(|(head, gone)| (Some(head), gone))?,
                None => (None, Vec::new()),
            };
            listed.absent.extend(gone);
            let (absent, sparse) = (listed.absent.iter().cloned().collect(), listed.sparse.iter().cloned().collect());
            let by = By::Git(WorkTree { root, prefix: tree.prefix.clone(), git_version, absent, sparse, head });
            Ok(walk.source(listed, read, format, by))
        }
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

    /// Returns what it saw, as an entry carries it.
    fn seen(&self) -> Seen {
        Seen { stat: Stat { size: self.size, modified: self.modified, changed: self.changed }, device: self.stands.0 }
    }
}

/// A file or a symlink that no arm but the last leaves out.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    look: Look,
    kind: ItemKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ItemKind {
    File { executable: bool },
    Symlink { target: Vec<u8> },
}

/// All that one look at a folder saw.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Listed {
    items: BTreeMap<Vec<u8>, Item>,
    /// By path: whether a folder is left out there whole, and why.
    left_out: BTreeMap<Vec<u8>, (bool, Why)>,
    nested: BTreeSet<Vec<u8>>,
    taken_back: BTreeSet<Vec<u8>>,
    unreached: Vec<Unreached>,
    /// Of a working tree: tracked and not there, and not checked out.
    absent: BTreeSet<Vec<u8>>,
    sparse: BTreeSet<Vec<u8>>,
    /// The tracked paths git was told not to show an edit of.
    hushed: BTreeSet<Vec<u8>>,
    /// The folders git leaves out whole that a line took back in.
    entered: BTreeSet<Vec<u8>>,
}

impl Listed {
    /// Returns the paths that `later` has otherwise, the folder itself where
    /// no path tells them apart.
    fn apart(&self, later: &Listed) -> Vec<Vec<u8>> {
        let mut apart = BTreeSet::new();
        for (one, other) in [(self, later), (later, self)] {
            apart.extend(one.items.iter().filter(|(path, item)| other.items.get(*path) != Some(item)).map(|(path, _)| path.clone()));
            apart.extend(one.left_out.iter().filter(|(path, why)| other.left_out.get(*path) != Some(why)).map(|(path, _)| path.clone()));
            apart.extend(one.absent.difference(&other.absent).cloned());
        }
        if apart.is_empty() { vec![Vec::new()] } else { apart.into_iter().collect() }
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
    recorded: &'w Recorded,
    own: Own<'w>,
    disk: &'w dyn Disk,
    /// The working tree it is a folder of, where git says what it holds.
    tree: Option<(&'w Tree, Modes)>,
}

impl Walk<'_> {
    fn at(&self, path: &[u8]) -> PathBuf {
        if path.is_empty() { self.top.clone() } else { self.top.join(OsStr::from_bytes(path)) }
    }

    /// Lists the folder and reads its files, until two looks agree.
    fn settled(&self, format: Format) -> Result<(Listed, Read), Refused> {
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
                match self.reading(path, &item.look, format) {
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
            if later == listed && torn.is_empty() {
                return Ok((listed, read));
            }
            if last {
                return Err(Refused::Changed { paths: if later == listed { torn } else { listed.apart(&later) } });
            }
            listed = later;
            last = true;
        }
    }

    /// Reads one file once; `None` where it is no longer the one looked at.
    fn reading(&self, path: &[u8], look: &Look, format: Format) -> io::Result<Option<Reading>> {
        let file = match self.disk.open(&self.at(path)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            file => file?,
        };
        if Look::of(&file.metadata()?) != *look {
            return Ok(None);
        }
        Reading::of(file, look.size, format, self.rule.per_byte().contains(path), self.own, holds_keys_by_name(path, true))
    }

    /// Lists the folder and looks at all of it once.
    fn look(&self) -> Result<Listed, Refused> {
        let rules = self.above.as_ref().map(|(_, prefix)| Rules::beneath(prefix)).unwrap_or_default();
        let mut looking = Looking { walk: self, rules, used: BTreeSet::new(), taken: BTreeSet::new(), verdicts: BTreeMap::new(), stands: BTreeMap::new(), git_directories: BTreeMap::new(), unread: Vec::new(), listed: Listed::default() };
        looking.above()?;
        match self.tree {
            None => looking.plain(),
            Some((tree, _)) => looking.gits(tree)?,
        }
        looking.recorded();
        looking.ended()
    }

    /// Puts together what the walk answers.
    fn source(&self, listed: Listed, mut read: Read, format: Format, by: By) -> Source {
        let mut left_out = listed.left_out;
        let mut entries = Vec::new();
        for (path, item) in listed.items {
            let text = String::from_utf8_lossy(&path).into_owned();
            let seen = Some(item.look.seen());
            match item.kind {
                ItemKind::Symlink { target } => entries.push(Entry { path: text, id: blob_id(format, &target), content: Content::Symlink { target }, seen }),
                ItemKind::File { executable } => {
                    let Some((_, Some(reading))) = read.remove(&path) else { continue };
                    match self.rule.upload(&path, &reading) {
                        Ok(upload) => entries.push(Entry { path: text, id: reading.id.clone(), content: Content::File { executable, upload, reading }, seen }),
                        Err(why) => {
                            left_out.insert(path, (false, why));
                        }
                    }
                }
            }
        }
        let left_out = left_out.into_iter().map(|(path, (folder, why))| LeftOut { path, folder, why }).collect();
        let folder = Folder {
            key: Key::of(self.top.as_os_str().as_bytes()),
            real: self.top.clone(),
            nested: listed.nested.into_iter().collect(),
            taken_back: listed.taken_back.into_iter().collect(),
            unreached: listed.unreached,
            by,
        };
        Source { entries, left_out, format, origin: Origin::Folder(folder) }
    }
}

/// One look under way.
struct Looking<'l> {
    walk: &'l Walk<'l>,
    /// The ignore files of the folders looked into.
    rules: Rules,
    /// The lines of a `.skepignore` that took something back: the file and
    /// the line.
    used: BTreeSet<(Vec<u8>, usize)>,
    /// The folders such a line took back, whose files came with them.
    taken: BTreeSet<Vec<u8>>,
    /// Whether each folder asked about comes in.
    verdicts: BTreeMap<Vec<u8>, bool>,
    /// Whether each folder asked about is one, by its own look and no
    /// symlink's.
    stands: BTreeMap<Vec<u8>, bool>,
    /// Whether each folder asked about has a git directory's shape.
    git_directories: BTreeMap<Vec<u8>, bool>,
    /// What could not be read, with why.
    unread: Vec<(Vec<u8>, String)>,
    listed: Listed,
}

impl Looking<'_> {
    /// Ends the look: what could not be read refuses.
    fn ended(mut self) -> Result<Listed, Refused> {
        if !self.unread.is_empty() {
            return Err(Refused::Unread { paths: self.unread });
        }
        for (folder, (whole, why)) in &self.listed.left_out {
            if !*whole || !matches!(why, Why::Ignored(_) | Why::Git) {
                continue;
            }
            for decision in self.rules.skepignore.taking_back_beneath(folder) {
                let line = line_of(&self.rules, Name::Skepignore, decision);
                if self.used.insert((line.file.clone(), line.line)) {
                    self.listed.unreached.push(Unreached { line, beneath: folder.clone() });
                }
            }
        }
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
                Ok(Some(file)) => self.rules.skepignore.add_above(folder, &file),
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
        let named_skeps = || path.rsplit(|b| *b == b'/').next() == Some(SKEPS_FOLDER);
        if folder && named_skeps() { Some(Why::Skeps) } else { name_form(path, symlink).err().map(Why::Name) }
    }

    /// Returns the pattern that leaves `path` out: an `--exclude`, then an
    /// ignore file's line.
    ///
    /// In a git working tree `gits` is what git says of it; in a plain folder
    /// the files read say so themselves.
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
        let over = name == Name::Skepignore && (gits == Gits::LeavesOut || self.rules.gitignore.deciding(path, folder).is_some_and(|under| !under.pattern.takes_back));
        if over {
            let line = line_of(&self.rules, name, decision);
            self.used.insert((line.file, line.line));
            if folder { self.taken.insert(path.to_vec()) } else { self.listed.taken_back.insert(path.to_vec()) };
        }
        None
    }

    /// Takes a file or a symlink that no arm leaves out.
    fn take(&mut self, path: Vec<u8>, item: Item) {
        if folders_above(&path).any(|folder| self.taken.contains(folder)) {
            self.listed.taken_back.insert(path.clone());
        }
        self.listed.items.insert(path, item);
    }

    /// Reads an ignore file of `folder`, where one stands there.
    fn read_ignore_file(&mut self, name: Name, folder: &[u8]) {
        let path = within(folder, name.as_str().as_bytes());
        match ignore_file(&self.walk.at(&path)) {
            Ok(Some(file)) => self.rules.add(name, folder, &file),
            Ok(None) => {}
            Err(said) => self.not_read(&path, said),
        }
    }

    /// Returns whether `folder` has a git directory's shape. A look that
    /// fails is told, and leaves nothing out.
    fn is_git_directory(&mut self, folder: &[u8]) -> bool {
        if let Some(known) = self.git_directories.get(folder) {
            return *known;
        }
        let known = is_git_directory(&self.walk.at(folder)).unwrap_or_else(|(at, e)| {
            let path = at.strip_prefix(&self.walk.top).unwrap_or(&at).as_os_str().as_bytes().to_vec();
            self.not_read(&path, e);
            false
        });
        self.git_directories.insert(folder.to_vec(), known);
        known
    }

    /// Judges an entry that is no folder, by its look: `held` is what the
    /// index holds there, and `gits` as [`Looking::by_pattern`] has it.
    fn entry(&mut self, path: Vec<u8>, seen: &Metadata, held: Option<u32>, gits: Gits) {
        let kind = seen.file_type();
        let modes = self.walk.tree.map(|(_, modes)| modes);
        // Where the disk holds no symlinks, a tracked one is a small file
        // that holds its target.
        let written = kind.is_file() && held == Some(0o120_000) && modes.is_some_and(|modes| !modes.symlinks);
        let symlink = kind.is_symlink() || written;
        if let Some(why) = self.by_name(&path, false, symlink) {
            return self.leave(&path, false, why);
        }
        let item = if symlink {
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
        } else if kind.is_file() {
            let executable = match (modes, held) {
                (Some(Modes { trusted: false, .. }), held) => held == Some(0o100_755),
                _ => seen.mode() & 0o100 != 0,
            };
            ItemKind::File { executable }
        } else {
            return self.leave(&path, false, Why::Special(special(&kind)));
        };
        match self.by_pattern(&path, false, gits) {
            Some(why) => self.leave(&path, false, why),
            None => self.take(path, Item { look: Look::of(seen), kind: item }),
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
        // Whether it is empty, or a git directory, is its kind, and comes
        // ahead of any pattern; one that does not open may still be left out
        // by one.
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
        if let Some(why) = self.by_pattern(&path, true, Gits::Nothing) {
            self.leave(&path, true, why);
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
            let mut entered = Vec::new();
            for folder in ignored.iter().filter_map(|path| path.strip_suffix(b"/")) {
                if self.takes_back(folder, true) && !tree.elsewhere(&mut elsewhere)?.contains(&[folder, b"/"].concat()) {
                    entered.push(folder.to_vec());
                }
            }
            // A folder taken back is entered by asking again, and one inside
            // it may be taken back in its turn.
            let before = self.listed.entered.len();
            self.listed.entered.extend(entered);
            if self.listed.entered.len() == before {
                break (untracked, ignored);
            }
        };
        for Tracked { path, mode, hushed, sparse } in tracked {
            if !self.enters_above(&path) {
                continue;
            }
            if mode == 0o160_000 {
                let why = self.by_name(&path, false, false).unwrap_or(Why::Gitlink);
                self.leave(&path, false, why);
                continue;
            }
            let seen = if self.stands_above(&path) { self.seen(&path) } else { None };
            match seen {
                Some(seen) if !seen.is_dir() => {
                    if hushed || sparse {
                        self.listed.hushed.insert(path.clone());
                    }
                    self.entry(path, &seen, Some(mode), Gits::Nothing);
                }
                // A folder at a file's path is that file gone.
                _ => {
                    if self.by_name(&path, false, mode == 0o120_000).is_none() && self.by_pattern(&path, false, Gits::Nothing).is_none() {
                        if sparse { self.listed.sparse.insert(path) } else { self.listed.absent.insert(path) };
                    }
                }
            }
        }
        for path in untracked {
            match path.strip_suffix(b"/") {
                Some(nested) if self.reaches(nested) => {
                    let why = self.by_name(nested, true, false).unwrap_or(Why::Nested);
                    self.leave(nested, true, why);
                }
                None if self.reaches(&path) && self.stands_above(&path) => {
                    if let Some(seen) = self.seen(&path) {
                        self.entry(path, &seen, None, Gits::Nothing);
                    }
                }
                _ => {}
            }
        }
        for path in ignored {
            let named = path.strip_suffix(b"/").unwrap_or(&path);
            if !self.reaches(named) {
                continue;
            }
            if path.len() > named.len() {
                let of_its_kind = |looking: &mut Self| looking.is_git_directory(named).then_some(Why::GitDirectory);
                let why = self.by_name(named, true, false).or_else(|| of_its_kind(self)).or_else(|| self.walk.rule.excludes(named, true)).unwrap_or(Why::Git);
                self.leave(named, true, why);
            } else if let Some(seen) = if self.stands_above(&path) { self.seen(&path) } else { None } {
                let for_good = self.takes_back(&path, false) && covers(tree.elsewhere(&mut elsewhere)?, &path);
                self.entry(path, &seen, None, if for_good { Gits::LeavesOutForGood } else { Gits::LeavesOut });
            }
        }
        Ok(())
    }

    /// Returns whether a line of a `.skepignore` takes `path` back in, and
    /// nothing ahead of it leaves the path out.
    fn takes_back(&mut self, path: &[u8], folder: bool) -> bool {
        self.reaches(path) && self.by_name(path, folder, false).is_none() && !(folder && self.is_git_directory(path)) && self.walk.rule.excludes(path, folder).is_none() && self.rules.skepignore.deciding(path, folder).is_some_and(|decision| decision.pattern.takes_back)
    }

    /// Returns whether every folder above `path` comes in, telling of the
    /// topmost that does not.
    fn enters_above(&mut self, path: &[u8]) -> bool {
        let mut above: Vec<&[u8]> = folders_above(path).filter(|folder| !folder.is_empty()).collect();
        above.reverse();
        above.into_iter().all(|folder| self.enters(folder))
    }

    /// Returns whether every folder above `path`, which git does not track,
    /// comes in, and none is a git directory; the topmost that is one is told
    /// of.
    fn reaches(&mut self, path: &[u8]) -> bool {
        let mut above: Vec<&[u8]> = folders_above(path).filter(|folder| !folder.is_empty()).collect();
        above.reverse();
        above.into_iter().all(|folder| {
            if self.by_name(folder, true, false).is_some() || !self.is_git_directory(folder) {
                return self.enters(folder);
            }
            // Where git tracks a file of it, the folder is not left out whole.
            let tracked = self.listed.items.range([folder, b"/"].concat()..).next().is_some_and(|(path, _)| path.starts_with(folder) && path.get(folder.len()) == Some(&b'/'));
            if tracked { self.leave(path, false, Why::GitDirectory) } else { self.leave(folder, true, Why::GitDirectory) };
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
        let answer = self.git.asked(&["check-ignore", "-v", "-z", "--stdin"], b".\0")?;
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
        Ok(Some(AtHead { reference: self.git.reference("HEAD")?, commit, listing }))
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
                return Err(Refused::Git { found: self.git.found.clone(), failure: skep_git::Error::Unreadable { record: record.escape_ascii().to_string() } });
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

    /// Sets what the walk took beside the commit HEAD names; the second is
    /// what the commit holds that neither the index nor the folder does.
    fn against(&self, at: AtHead, listed: &Listed, read: &Read, rule: &Rule, format: Format) -> Result<(Head, Vec<Vec<u8>>), Refused> {
        let mut whole = self.prefix.is_empty() && listed.absent.is_empty() && listed.sparse.is_empty();
        let mut held = BTreeSet::new();
        let (mut changed, mut gone, mut same_mode) = (Vec::new(), Vec::new(), BTreeMap::new());
        for entry in at.listing {
            let Some(path) = beneath(&entry.path, &self.prefix) else { continue };
            held.insert(path.to_vec());
            if entry.kind != skep_git::Kind::Blob {
                continue;
            }
            let Some(item) = listed.items.get(path) else {
                match folders_above(path).chain([path]).find_map(|path| listed.left_out.get(path)) {
                    // The rule leaves it out of the commit too.
                    Some((_, Why::Skeps | Why::Name(_) | Why::Excluded { .. })) => {}
                    Some(_) => whole = false,
                    None => {
                        whole = false;
                        if !listed.absent.contains(path) && !listed.sparse.contains(path) {
                            gone.push(path.to_vec());
                        }
                    }
                }
                continue;
            };
            let reading = read.get(path).and_then(|(_, reading)| reading.as_ref());
            let (mode_is, id) = match (&item.kind, reading) {
                (ItemKind::Symlink { target }, _) => (entry.mode == 0o120_000, blob_id(format, target)),
                (ItemKind::File { executable }, reading) => (entry.mode != 0o120_000 && *executable == (entry.mode & 0o100 != 0), reading.map(|reading| reading.id.clone()).unwrap_or_default()),
            };
            if mode_is && id == entry.id {
                continue;
            }
            whole = false;
            // One the cap leaves out is not coming in, so it is not said to
            // differ.
            if reading.is_none_or(|reading| rule.upload(path, reading).is_ok()) {
                changed.push(path.to_vec());
                if mode_is && reading.is_some() {
                    same_mode.insert(path.to_vec(), entry.id);
                }
            }
        }
        let (converted, unfiltered) = self.converted(same_mode)?;
        let hidden = changed.iter().filter(|path| listed.hushed.contains(*path) && !converted.contains(path)).cloned().collect();
        let comes_in = |path: &[u8]| read.get(path).and_then(|(_, reading)| reading.as_ref()).is_none_or(|reading| rule.upload(path, reading).is_ok());
        let new: Vec<&Vec<u8>> = listed.items.keys().filter(|path| !held.contains(*path) && comes_in(path)).collect();
        whole &= new.is_empty();
        let head = Head { commit: at.commit, reference: at.reference, whole, changed, converted, hidden, unfiltered, new_files: new.len() as u64, new: named_whole(&new, &held) };
        Ok((head, gone))
    }

    /// Returns which of the files, each with the id the commit holds there,
    /// git would store as the commit does, and which a filter failed on.
    ///
    /// Each is asked by itself, so that a filter that fails is told by its
    /// file and stops no other. Nothing is stored.
    fn converted(&self, files: BTreeMap<Vec<u8>, String>) -> Result<(Vec<Vec<u8>>, Unfiltered), Refused> {
        let (mut converted, mut unfiltered) = (Vec::new(), Vec::new());
        for (path, id) in files {
            let named = std::ffi::OsString::from_vec([b"--path=", &path[..]].concat());
            match self.git.repository.run([OsStr::new("hash-object"), &named, OsStr::new("--"), OsStr::from_bytes(&path)]) {
                Ok(output) => {
                    if output.stdout.trim_ascii() == id.as_bytes() {
                        converted.push(path);
                    }
                }
                Err(skep_git::Error::Failed { said, .. }) => unfiltered.push((path, said.trim().to_string())),
                Err(failure) => return Err(self.git.refusal(failure)),
            }
        }
        Ok((converted, unfiltered))
    }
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

/// Returns the names of `new`, the topmost folder that `held` has nothing of
/// in the place of all beneath it, with a slash at its end.
fn named_whole(new: &[&Vec<u8>], held: &BTreeSet<Vec<u8>>) -> Vec<Vec<u8>> {
    let holds = |folder: &[u8]| held.range([folder, b"/"].concat()..).next().is_some_and(|path| path.starts_with(folder) && path.get(folder.len()) == Some(&b'/'));
    let names: BTreeSet<Vec<u8>> = new
        .iter()
        .map(|path| {
            let whole = folders_above(path).filter(|folder| !folder.is_empty() && !holds(folder)).last();
            whole.map_or_else(|| path.to_vec(), |folder| [folder, b"/"].concat())
        })
        .collect();
    names.into_iter().collect()
}
