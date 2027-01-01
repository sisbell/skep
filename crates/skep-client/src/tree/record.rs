//! What skep keeps in a working folder: the folder's record, its lock, and
//! the exchange of two files.
//!
//! A working folder holds the files of one tree. At its root skep keeps one
//! folder of its own, [`FOLDER`], and everything of skep's stands there
//! (SOURCE-CLIENT-1043): every reader of a folder leaves out what stands under
//! that name, so nothing here can come in as a file of a tree. The name is this
//! folder's alone: a person's keys stand in a folder of another
//! ([`STORE_NAME`]), and no reader takes what stands under that one either
//! ([`NO_TREES`]). In it stand
//!
//! - [`CONFIG`], which says what the folder is a copy of ([`Config`]). It is
//!   primary: where it does not read, nothing rebuilds it, and the act stops
//!   with its path (SOURCE-CLIENT-1065);
//! - [`FILES`], which says what stands at each path ([`File`]), a line for
//!   each, the last line of a path the one that counts (SOURCE-CLIENT-1055).
//!   It is derived: its first line names the tree it was written of, so one
//!   that a stop left beside another tree's `config` is told from the
//!   folder's own, and one that does not read whole is answered as none. One in
//!   another build's form is not lost, and is neither made again nor written over:
//!   whoever has to go by it stops ([`Fault::List`]). A run
//!   adds to its end what it did, a batch in one write (SOURCE-CLIENT-1054):
//!   what stands at a path now, or that nothing of skep's does;
//! - [`STAGING`], for files on their way in or out, with [`STAGED`], which says
//!   what each of them is, and [`CLEARED`], the same once none of them tells of
//!   the folder any more; and [`ASIDE`], for files set aside;
//! - [`GOES`], which names what a run was to take away: each file that was to
//!   go, and the folders that it was about to make or to leave empty. It lasts
//!   until a run has ended well, since any of them may be away till then, and
//!   come back;
//! - [`LOCK`]; and an ignore file that keeps git away from all of it
//!   (SOURCE-CLIENT-1047).
//!
//! It holds numbers and names and the text of no file (SOURCE-CLIENT-1046).
//!
//! **A folder that shows a change** is told of by members that no other record has
//! ([`Config::change`], [`Base::change`], [`File::change`]). A state that a run is
//! bringing the folder to stands with the change that is laid over it, and the
//! folder is in that change only once the run has ended
//! (SOURCE-CLIENT-1044): a stopped one leaves a record that says so of neither text.
//!
//! **A file that was somebody's** before skep entered it is marked
//! ([`File::somebodys`]), for as long as its text is that of an open change: the change
//! brought it in from a folder, and may let it go again, and no export wrote it. An entry
//! with no mark is spelled as if there were none. A build that knows neither the mark nor
//! [`Fault::List`] takes a list that holds one for lost, and makes it again.
//!
//! **So is one that holds a sealed change** ([`Config::sealed`], [`File::sealed`],
//! CHANGE-SETS-1127). `config` names the seal from its first writing on, since such a
//! folder never holds anything else; whether it holds all of it is told by the state that
//! the folder is still going to.
//!
//! **A look's folder has [`CONFIG`] alone** ([`Held::write_alone`]), with no
//! base in it and no list. The folder a look was made of stays the person's
//! own, who works on in it: a list of it would only grow untrue, and with no
//! record the next look could go to another board (SOURCE-CLIENT-1527).
//!
//! **Finder's own file is nobody's** ([`is_finders`]). Finder puts one into
//! each folder that it shows, so one in the folder or under [`FOLDER`] is no
//! sign of anything, and keeps no act out (TREE-RECORD-1607,
//! SOURCE-CLIENT-1649).
//!
//! **What stands there is somebody's to change, and is believed for its form
//! alone.** A folder can come from another person with its [`FOLDER`] in it. So
//! a path that a file here gives is held to the form of a tree's own names, and
//! to none that is skep's own (`is_a_trees`), before anything goes by it; and
//! a name of skep's own at which a symlink stands, or anything else that skep
//! does not make there, stops the act ([`Fault::Own`]). Nothing is written by a
//! path either: [`Held`] keeps the folder and its [`FOLDER`] open, and each
//! step is made in what was opened (TREE-RECORD-1575).
//!
//! **Whose the folder is, is looked at first** ([`look`]). One with no `config`
//! is an import's that did not end only where it holds nothing but what an
//! import puts there ahead of `config`, or files that skep set aside, which keep
//! no import out (SOURCE-CLIENT-1596, SOURCE-CLIENT-1663); one with files staged
//! in it is a first export's that did not end (SOURCE-CLIENT-1649); any other,
//! which somebody else put there, is left alone. The two files an import tries
//! the disk with are no sign of an export.
//!
//! **One run at a time** ([`take`]). The lock is the operating system's: it
//! goes with the run that holds it, however that run ends, and that a lock
//! file stands there means nothing (SOURCE-CLIENT-1049). A run that meets it
//! held waits (SOURCE-CLIENT-1048). What it orders is skep's own runs, and no
//! editor and no other tool.
//!
//! **`config` is written last.** Each file is put at its name whole
//! (SP-3), `files` ahead of `config`; so a run that is killed between the two
//! leaves the older record, or a folder that the next import takes as one
//! that did not end.
//!
//! **The exchange** ([`Filesystem::exchange`]). A file enters a working folder
//! and leaves it by an exchange of two files in one step, so that its path is
//! at no moment without one. A filesystem that has none can hold no working
//! folder (TREE-RECORD-1606), and no file can be exchanged between two of
//! them (SOURCE-CLIENT-1090). [`Held::trial`] asks it of the folder itself,
//! ahead of any write that would count on it. Which filesystem a path is on is
//! told by the folder it stands in, and never by the file: in some containers a
//! file answers another device than its folder's, and stands on the same one.
//!
//! **A moment is the folder's own** ([`Held::moment`]). Whether a file could
//! have changed since it was looked at is told by the clock its times are by,
//! which may run behind the machine's (SOURCE-CLIENT-1653).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ffi::OsStr;
use std::fs::{self, File as Handle, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};
use skep_util::file::{publish_in, read_lines, read_lines_from, Appender, Fsync, Lines, OnTail};

pub use super::dir::{Keeps, Spot};
use super::dir::{self, is_no_folder, Dir, Id};
use super::source::folder::Within;
use super::source::{shown, Stat};
use super::state::name_form;
use crate::address::{document_of, is_address_text};
use crate::store::STORE_NAME;

/// The folder that holds what skep keeps, at the root of a working folder.
pub const FOLDER: &str = ".skep-folder";
/// The names of the folders under which nothing is a file of a tree's, at any
/// depth: skep's own in a working folder, and that of a person's key store
/// (TREE-RECORD-1059, TREE-RECORD-1610).
pub(in crate::tree) const NO_TREES: [&str; 2] = [FOLDER, STORE_NAME];
/// The file that says what the folder is a copy of.
pub const CONFIG: &str = "config";
/// The file that says what stands at each path.
pub const FILES: &str = "files";
/// The folder of the files on their way in or out.
pub const STAGING: &str = "staging";
/// The file that says what each file in [`STAGING`] is.
pub const STAGED: &str = "staged";
/// What [`STAGED`] is called once every path it tells of is entered: it says
/// then what each file still in [`STAGING`] is, and nothing of the folder.
pub const CLEARED: &str = "cleared";
/// The file that names what a run was to take away, until one has ended well.
pub const GOES: &str = "goes";
/// The folder of the files set aside.
pub const ASIDE: &str = "aside";
/// The file that is locked.
pub const LOCK: &str = "lock";
/// The file by which git leaves the whole folder out.
const IGNORE: &str = ".gitignore";

/// Returns whether `name` is that of the file in which Finder keeps how a
/// folder is shown, or of what a filesystem keeps beside that file.
pub(in crate::tree) fn is_finders(name: &[u8]) -> bool {
    [&b".DS_Store"[..], b"._.DS_Store"].contains(&name)
}

/// The version of both files' form.
const VERSION: u64 = 1;

/// The most bytes of a `config` that are read.
const CONFIG_BYTES: u64 = 1 << 20;

// ── what the record says ──────────────────────────────────────────────────

/// What a working folder is a copy of (SOURCE-CLIENT-1044).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The board, by the origin it is reached at.
    pub origin: String,
    /// The board, by the first value of its chain, in hexadecimal. No record
    /// is written without it: a board made again has the same origin, and
    /// another chain (SOURCE-CLIENT-1678).
    pub chain: String,
    /// The tree.
    pub tree: String,
    /// The principal that made the record; `None` where a guest did.
    pub principal: Option<u64>,
    /// The open change that the folder holds the text of, laid over `base`, by the
    /// address of its document; `None` where it holds none, and while a run is
    /// still bringing it into one.
    pub change: Option<String>,
    /// The sealed change laid over the tree there, by its seal; also while a run is still
    /// writing it, and `going` stands.
    pub sealed: Option<String>,
    /// The one snapshot the folder was last brought to; `None` while its first
    /// export has not ended, and in a folder that a look was made of.
    pub base: Option<Base>,
    /// The snapshot that an export is bringing it to, entered before its first
    /// write and gone at its end (TREE-RECORD-1579): where one stands here the
    /// folder's files may be of two states.
    pub going: Option<Base>,
    /// The other states that exports were bringing it to since it was last
    /// whole, each stopped on its way: a file of one may stand here still, and
    /// is known for skep's own by it where [`FILES`] is lost.
    pub passed: Vec<Base>,
    /// Which act made the folder a working folder.
    pub made_by: MadeBy,
}

/// The snapshot a folder was last brought to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    /// Its address.
    pub snapshot: String,
    /// Its position on the board, where the board gives one.
    pub position: Option<u64>,
    /// The change that is laid over it, by the address of its document. The base in
    /// a folder's [`Config`] names none: [`Config::change`] does.
    pub change: Option<String>,
}

/// Which act made a folder a working folder: no later act changes it
/// (TREE-RECORD-1581).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MadeBy {
    /// An export.
    Export,
    /// An import.
    Import,
}

impl MadeBy {
    fn word(self) -> &'static str {
        match self {
            MadeBy::Export => "export",
            MadeBy::Import => "import",
        }
    }
}

/// What stands at one path of a working folder (SOURCE-CLIENT-1050).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// The path, from the folder's root.
    pub path: String,
    /// The document that holds its text; `None` for a symlink, which has
    /// none.
    pub document: Option<String>,
    /// The version its text is of; `None` in a private tree, whose documents
    /// have none.
    pub version: Option<String>,
    /// The position its text was read at, where no version names it.
    pub at: Option<u64>,
    /// The change whose text it is, where it is a change's: `document` is then the
    /// change's draft of the file.
    pub change: Option<String>,
    /// The seal whose text it is, where it is one that a sealed change makes: `version` is
    /// then the version that the change was laid over (SOURCE-CLIENT-1050).
    pub sealed: Option<String>,
    /// What it is.
    pub kind: Kind,
    /// The size and the times it had, and the moment they were looked at;
    /// `None` where it was saved over just after it was put there.
    pub stat: Option<(Stat, Time)>,
    /// The hash of its bytes, or of its target.
    pub hash: Hash,
    /// Whether the file was somebody's before skep entered it, as one is that an open change
    /// brings in from a folder: an export then leaves it where the change has it no more
    /// (SOURCE-CLIENT-1851, TREE-RECORD-1587).
    pub somebodys: bool,
    /// Whether its own entry was lost, and what stood there was not the text of
    /// the state the folder was at, which this entry then gives: whether it was
    /// edited here is not known (SOURCE-CLIENT-1067). It is kept here, since the
    /// next run would else find a file with no entry, and take it for one that
    /// somebody put where the tree has another.
    pub unknown: bool,
}

/// What a file of a working folder is. Of its permissions only the one bit is
/// kept (SOURCE-CLIENT-1051).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A file.
    File {
        /// Whether it may be run.
        executable: bool,
    },
    /// A symlink.
    Symlink {
        /// Its target's bytes.
        target: Vec<u8>,
    },
}

/// A hash, with the name of the function that made it, so that a build that
/// hashes another way takes no file for an edited one (SOURCE-CLIENT-1052).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hash {
    /// The function's name.
    pub function: String,
    /// The digest, in lowercase hexadecimal.
    pub digest: String,
}

/// The name of the hash this build makes.
const BLAKE3: &str = "blake3";
/// What stands for a function's name where the board gave no text to hash.
const NO_HASH: &str = "none";

impl Hash {
    /// Returns the hash whose digest is `digest`, BLAKE3's.
    pub fn blake3(digest: &[u8; 32]) -> Hash {
        Hash { function: BLAKE3.to_string(), digest: crate::hex::encode(digest) }
    }

    /// Returns what stands in a hash's place where there was no text to make one of: no file
    /// holds it.
    pub(in crate::tree) fn none() -> Hash {
        Hash { function: NO_HASH.to_string(), digest: String::new() }
    }

    /// Returns the hash of `bytes`.
    pub fn of(bytes: &[u8]) -> Hash {
        Hash::blake3(blake3::hash(bytes).as_bytes())
    }
}

/// A time of a clock, in seconds since the Unix epoch and nanoseconds past
/// them.
pub type Time = (i64, i64);

/// A folder's record, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// What the folder is a copy of.
    pub config: Config,
    /// What stands at each path, in the order of the paths; `None` where the
    /// list is missing, does not read whole, or was written of another tree,
    /// and is to be made again.
    pub files: Option<Vec<File>>,
}

/// What stands at a folder under [`FOLDER`].
#[derive(Debug, Clone, PartialEq, Eq)]
// One is read a run, so the room the largest takes is of no weight.
#[allow(clippy::large_enum_variant)]
pub enum Standing {
    /// Nothing.
    Nothing,
    /// What an import that did not end left there.
    Unfinished,
    /// What a first export that did not end left there: files on their way in,
    /// and no `config` yet.
    Exporting,
    /// The folder's record.
    Record(Record),
    /// What is not skep's record and not an import's. It is named by the first
    /// thing in it that is neither.
    Others {
        /// That thing's name.
        holds: String,
    },
}

impl Standing {
    /// Returns whether nothing of the folder's record moved between two looks:
    /// an unfinished one holds no more than none does.
    pub(in crate::tree) fn is_as(&self, before: &Standing) -> bool {
        let nothing = |standing: &Standing| matches!(standing, Standing::Nothing | Standing::Unfinished);
        self == before || nothing(self) && nothing(before)
    }
}

/// Why nothing that keeps a folder's record goes on at a board with no chain
/// (SOURCE-CLIENT-1678).
pub(in crate::tree) const NO_CHAIN: &str = "This board gives no chain, the value by which a folder's record tells one board from another made at the same address. No record is written without it.";

// ── what stops an act ─────────────────────────────────────────────────────

/// Why a working folder was not read, or not written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// A step at the disk failed.
    Disk {
        /// What it was done to.
        path: PathBuf,
        /// What was being done.
        doing: &'static str,
        /// What the system said.
        said: String,
        /// Of which kind that is.
        kind: io::ErrorKind,
    },
    /// Something stands at a name of skep's own that skep did not make there: a
    /// symlink, which would lead what is written elsewhere, among them.
    Own {
        /// The name's path.
        path: PathBuf,
        /// What it is.
        is: &'static str,
    },
    /// `config` does not read (SOURCE-CLIENT-1065).
    Config {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        said: String,
    },
    /// `config` is in an older form: it lacks something this one says
    /// (SOURCE-CLIENT-1679).
    Older {
        /// The file.
        path: PathBuf,
        /// What it lacks.
        lacks: String,
    },
    /// `config` was written by a newer build.
    Newer {
        /// The file.
        path: PathBuf,
        /// The version it names.
        version: u64,
    },
    /// A list of what skep wrote or staged is in another build's form
    /// (SOURCE-CLIENT-1734, TREE-RECORD-1894): a line of it stands whole and holds what this
    /// build does not know, or lacks what it asks for.
    List {
        /// The file.
        path: PathBuf,
        /// What shows it, as a clause.
        met: String,
    },
    /// The filesystem cannot exchange two files in one step
    /// (TREE-RECORD-1606).
    NoExchange {
        /// The folder that stands on it.
        folder: PathBuf,
        /// What the system said.
        said: String,
    },
    /// Paths stand on another filesystem than the folder's own
    /// (SOURCE-CLIENT-1090).
    Apart {
        /// Each of them.
        paths: Vec<String>,
    },
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Disk { path, doing, said, .. } => write!(f, "{} could not be {doing}: {said}", path.display()),
            Fault::Own { path, is } => write!(f, "{} is {is}, which skep did not make, at a name that skep keeps for itself. Nothing is written through it or over it: move it out of the folder, and run the same line again", path.display()),
            Fault::Config { path, said } => write!(f, "{} says what this folder is a copy of, and does not read: {said}. Nothing else says it, so it is left as it is", path.display()),
            Fault::Older { path, lacks } => write!(f, "{} is in an older form, which this build does not read: it holds no `{lacks}`", path.display()),
            Fault::Newer { path, version } => write!(f, "{} was written by a newer build (its version is {version}): use that one here", path.display()),
            Fault::List { path, met } => write!(f, "{} says what skep wrote in this folder, and is in the form of another build of skep: {met}. Nothing else says from which version a file was made that was edited here, so nothing is written over the list, and no file is judged by it. The build that wrote it can go on here", path.display()),
            Fault::NoExchange { folder, said } => {
                write!(f, "the filesystem that {} stands on cannot exchange two files in one step ({said}), so no file could be put in its place there without a moment with none: use a folder on another one", folder.display())
            }
            Fault::Apart { paths } => {
                let named: Vec<String> = paths.iter().map(|path| shown(path.as_bytes())).collect();
                write!(f, "on another filesystem than the folder itself, where no file can be put in its place in one step: {}", named.join(", "))
            }
        }
    }
}

impl std::error::Error for Fault {}

/// Returns the fault of a step that failed at `path`.
pub(in crate::tree) fn disk<'p>(path: &'p Path, doing: &'static str) -> impl Fn(io::Error) -> Fault + 'p {
    move |e| Fault::Disk { path: path.to_path_buf(), doing, said: e.to_string(), kind: e.kind() }
}

impl Fault {
    /// Returns the working folder whose record it is of; `None` for a fault of
    /// something else.
    pub fn folder(&self) -> Option<&Path> {
        let path = match self {
            Fault::Disk { path, .. } | Fault::Own { path, .. } | Fault::Config { path, .. } | Fault::Older { path, .. } | Fault::Newer { path, .. } | Fault::List { path, .. } => path,
            Fault::NoExchange { folder, .. } => return Some(folder),
            Fault::Apart { .. } => return None,
        };
        path.ancestors().find(|above| above.file_name().is_some_and(|name| name == FOLDER)).and_then(Path::parent)
    }

    /// Returns whether the system does not let this be done here, which it goes
    /// on not letting: a right that is lacking, or a filesystem that takes no
    /// write.
    pub fn is_barred(&self) -> bool {
        matches!(self, Fault::Disk { kind: io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem, .. })
    }
}

// ── the filesystem ────────────────────────────────────────────────────────

/// What a working folder asks of the filesystem it stands on.
///
/// The system's own is [`System`]; a test puts another in its place, for the
/// two answers that no filesystem of a test's machine gives.
pub trait Filesystem {
    /// Puts each of two files at the other's name, in one step.
    ///
    /// # Errors
    ///
    /// The system's, one that says the filesystem has no such step among
    /// them. Neither name is moved then.
    fn exchange(&self, one: Spot<'_>, other: Spot<'_>) -> io::Result<()> {
        dir::exchange(one, other)
    }

    /// Puts the file at `from` at the name `to`, in one step that fails where
    /// something stands there (SOURCE-CLIENT-1087).
    ///
    /// # Errors
    ///
    /// The system's: [`io::ErrorKind::AlreadyExists`] where something stands at
    /// `to`. Neither name is moved then.
    fn place(&self, from: Spot<'_>, to: Spot<'_>) -> io::Result<()> {
        dir::place(from, to)
    }

    /// Returns the mode that the new file at `path` has, from `seen`, the one a
    /// look at it told: some filesystems keep none, and give every file one.
    fn mode(&self, path: &Path, seen: u32) -> u32 {
        let _ = path;
        seen
    }

    /// Returns whether what stands at `path` is locked, from `seen`, what the
    /// system told: it may then not be moved, whoever owns it.
    fn locked(&self, path: &Path, seen: bool) -> bool {
        let _ = path;
        seen
    }

    /// Returns what keeps what stands at `path` from being moved, from `seen`,
    /// what the system told: a mount of its own, or whose it is.
    fn keeps(&self, path: &Path, seen: Option<Keeps>) -> Option<Keeps> {
        let _ = path;
        seen
    }

    /// Waits until the disk holds the file or the folder at `path`, which
    /// `handle` is open on.
    ///
    /// # Errors
    ///
    /// The system's.
    fn sync(&self, path: &Path, handle: &fs::File) -> io::Result<()> {
        let _ = path;
        dir::sync(handle)
    }

    /// Is told what a run is about to do to the folder, and at which path, and
    /// may refuse it.
    ///
    /// Every change that an export makes there is told of first, so that what
    /// each of them leaves behind it can be looked at.
    ///
    /// # Errors
    ///
    /// Whatever keeps the change from being made; the run then stops there.
    fn before(&self, doing: Doing, path: &Path) -> io::Result<()> {
        let _ = (doing, path);
        Ok(())
    }

    /// Returns which filesystem the folder at `path` is on, from `seen`, the
    /// one a look at it told.
    fn device(&self, path: &Path, seen: u64) -> u64 {
        let _ = path;
        seen
    }
}

/// A change that a run makes to a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Doing {
    /// A folder is made.
    MakeFolder,
    /// A file or a folder is given another spelling of its name.
    Respell,
    /// A folder that holds nothing is taken away.
    RemoveFolder,
    /// A file is written beside its place, or given the name it is staged
    /// under.
    Stage,
    /// What the staged files are is written down, or that they tell of the
    /// folder no more.
    Tell,
    /// A file is put where none stood.
    Place,
    /// Two files are put at each other's name.
    Exchange,
    /// A file is moved out of its place.
    TakeOut,
    /// A file is set aside, or what is kept with it is written.
    SetAside,
    /// A file of skep's own is deleted.
    Remove,
    /// What was done is added to [`FILES`].
    Enter,
    /// [`CONFIG`] is written.
    Configure,
}

/// The system's own filesystem.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

impl Filesystem for System {}

// ── the reads ─────────────────────────────────────────────────────────────

/// Reads what stands under `folder`, a folder's root. Nothing is written, and
/// no lock is taken.
///
/// # Errors
///
/// [`Fault::Disk`] where something there could not be read;
/// [`Fault::Config`], [`Fault::Older`] and [`Fault::Newer`] for a `config` that
/// is not read; [`Fault::List`] for a list in another build's form.
pub fn look(folder: &Path) -> Result<Standing, Fault> {
    let skeps = folder.join(FOLDER);
    match fs::symlink_metadata(&skeps) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Standing::Nothing),
        Err(e) => return Err(disk(&skeps, "looked at")(e)),
        // Neither is skep's, and nothing is written through a symlink.
        Ok(seen) if !seen.is_dir() => return Ok(Standing::Others { holds: if seen.is_symlink() { "a symlink" } else { "a file" }.to_string() }),
        Ok(_) => {}
    }
    let config = config_of(&skeps)?;
    let mut names = fs::read_dir(&skeps).and_then(|names| names.map(|entry| Ok(entry?.file_name().into_vec())).collect::<io::Result<Vec<Vec<u8>>>>()).map_err(disk(&skeps, "listed"))?;
    names.retain(|name| !is_finders(name));
    names.sort();
    // Some filesystems keep what they cannot say of a file in a second one, of
    // its name and `._` before it: such a one is as much skep's as the first.
    let first = |name: &[u8]| name.strip_prefix(b"._").unwrap_or(name).to_vec();
    if let (None, Some(other)) = (&config, names.iter().find(|name| !AHEAD_OF_CONFIG.iter().any(|own| own.as_bytes() == first(name)))) {
        return Ok(Standing::Others { holds: shown(other) });
    }
    for name in OWN_FOLDERS.iter().chain(&OWN_FILES) {
        let path = skeps.join(name);
        match fs::symlink_metadata(&path) {
            Ok(seen) if seen.is_dir() == OWN_FOLDERS.contains(name) && (seen.is_dir() || seen.is_file()) => {}
            Ok(seen) => return Err(Fault::Own { path, is: what_is(seen.is_symlink(), seen.is_dir(), seen.is_file()) }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(disk(&path, "looked at")(e)),
        }
    }
    if let Some(config) = config {
        let files = files_of(&skeps, &config.tree)?;
        return Ok(Standing::Record(Record { config, files }));
    }
    let staging = skeps.join(STAGING);
    let staged = match fs::read_dir(&staging) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        listed => {
            let mut names = listed.and_then(|names| names.map(|entry| Ok(entry?.file_name())).collect::<io::Result<Vec<_>>>()).map_err(disk(&staging, "listed"))?.into_iter();
            names.any(|name| !is_finders(name.as_encoded_bytes()) && !TRIALS.iter().any(|trial| first(name.as_encoded_bytes()) == trial.as_bytes()))
        }
    };
    let told = names.iter().any(|name| [STAGED, CLEARED, GOES].iter().any(|told| name == told.as_bytes()));
    Ok(if staged || told { Standing::Exporting } else { Standing::Unfinished })
}

/// Every name that a first import or a first export puts under [`FOLDER`]
/// before `config` stands there.
const AHEAD_OF_CONFIG: [&str; 11] = [LOCK, IGNORE, ".gitignore.tmp", STAGING, STAGED, CLEARED, GOES, ASIDE, FILES, "files.tmp", "config.tmp"];

/// Which of skep's own names are folders, and which files that are written in
/// place. The others are put at their names whole, over whatever stands there.
const OWN_FOLDERS: [&str; 2] = [STAGING, ASIDE];
const OWN_FILES: [&str; 5] = [LOCK, FILES, STAGED, CLEARED, GOES];

/// Says what stands at a name.
fn what_is(symlink: bool, folder: bool, file: bool) -> &'static str {
    match (symlink, folder, file) {
        (true, ..) => "a symlink",
        (_, true, _) => "a folder",
        (.., true) => "a file",
        _ => "a pipe, a socket or a device",
    }
}

/// Returns whether `path` may be a path of a tree's in a working folder: of the
/// form that a state's names have, so that it leads out of no folder, and with
/// neither of [`NO_TREES`] in it.
pub(crate) fn is_a_trees(path: &str) -> bool {
    name_form(path.as_bytes(), false).is_ok() && !path.split('/').any(|part| NO_TREES.iter().any(|name| part.eq_ignore_ascii_case(name)))
}

/// The two files that a run tries the exchange with.
pub(in crate::tree) const TRIALS: [&str; 2] = ["trial-one", "trial-other"];

/// Reads what the record of the folder at `folder` itself says, and of none
/// above it; `None` where it has none.
///
/// # Errors
///
/// As [`look`]'s of a `config` that does not read.
pub fn own(folder: &Path) -> Result<Option<Config>, Fault> {
    config_of(&folder.join(FOLDER))
}

/// Finds the folder whose record names a tree, `folder` or the nearest above
/// it (SOURCE-CLIENT-1069).
///
/// A [`FOLDER`] with no `config` in it is passed over.
///
/// # Errors
///
/// As [`look`]'s of a `config` that does not read, which stops the walk.
pub fn nearest(folder: &Path) -> Result<Option<(PathBuf, Config)>, Fault> {
    for at in folder.ancestors() {
        if let Some(config) = config_of(&at.join(FOLDER))? {
            return Ok(Some((at.to_path_buf(), config)));
        }
    }
    Ok(None)
}

/// Returns what the record of the folder at `folder` says of it to a walk of a
/// folder around it (TREE-RECORD-1864).
///
/// A first export writes [`CONFIG`] ahead of the first file that it puts in its
/// place, so a [`FOLDER`] with none says nothing of the files beside it.
pub(in crate::tree) fn within(folder: &Path) -> Within {
    let skeps = folder.join(FOLDER);
    // What a symlink leads to is no record of this folder.
    if !fs::symlink_metadata(&skeps).is_ok_and(|seen| seen.is_dir()) {
        return Within::Open;
    }
    match config_of(&skeps) {
        Ok(Some(Config { tree, going: Some(going), .. })) => Within::Unfinished { tree, at: going.snapshot },
        Ok(Some(Config { made_by: MadeBy::Export, .. })) => Within::Exported,
        Ok(Some(_) | None) => Within::Open,
        Err(_) => Within::Unread,
    }
}

/// Returns whether a run holds the lock of the working folder at `folder` now.
/// Nothing is made there, and a lock that is free is let go at once.
///
/// # Errors
///
/// [`Fault::Disk`] where the lock's file does not open.
pub(in crate::tree) fn is_held(folder: &Path) -> Result<bool, Fault> {
    let path = folder.join(FOLDER).join(LOCK);
    let lock = match Handle::open(&path) {
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Ok(false),
        lock => lock.map_err(disk(&path, "opened"))?,
    };
    match lock.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(disk(&path, "locked")(e)),
    }
}

/// Reads the `config` that stands in `skeps`; `None` where none does.
fn config_of(skeps: &Path) -> Result<Option<Config>, Fault> {
    let path = skeps.join(CONFIG);
    let bytes = match fs::symlink_metadata(&path) {
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Ok(None),
        Err(e) => return Err(disk(&path, "looked at")(e)),
        Ok(seen) if !seen.is_file() || seen.len() > CONFIG_BYTES => return Err(Fault::Config { path, said: "it is no file of this form".to_string() }),
        Ok(_) => fs::read(&path).map_err(disk(&path, "read"))?,
    };
    match Config::read(&bytes) {
        Ok(config) => Ok(Some(config)),
        Err(Unread::Newer(version)) => Err(Fault::Newer { path, version }),
        Err(Unread::Older(lacks)) => Err(Fault::Older { path, lacks }),
        Err(Unread::Not(said)) => Err(Fault::Config { path, said }),
    }
}

/// Reads the `files` that stand in `skeps` of the tree `tree`; `None` where
/// they are to be made again: where they are missing, are another tree's, or hold a line
/// that is damaged.
///
/// # Errors
///
/// [`Fault::List`] where a line is in another build's form, whatever else is wrong with the
/// list; [`Fault::Disk`].
fn files_of(skeps: &Path, tree: &str) -> Result<Option<Vec<File>>, Fault> {
    let path = skeps.join(FILES);
    let Some(read) = read_lines(&path).map_err(disk(&path, "read"))? else { return Ok(None) };
    let mut lines = read.lines.iter();
    let another = |met: String| Fault::List { path: path.clone(), met };
    let head = read.lines.first().and_then(|line| serde_json::from_slice::<Value>(line).ok()).unwrap_or_default();
    // Where the list was lost, what a run did since stands there with no such line ahead of it.
    let mut is_damaged = !head["version"].is_number();
    if !is_damaged {
        lines.next();
        if head["version"] != VERSION {
            return Err(another(format!("its version is {}, and this build knows {VERSION} alone", head["version"])));
        }
        if head["tree"] != tree {
            return Ok(None);
        }
        of_another_form(&head, &["version", "tree"]).map_err(another)?;
    }
    // The last line of a path stands. A line cut short is the tail, and was
    // never whole: the reader leaves it out.
    let mut files: BTreeMap<String, File> = BTreeMap::new();
    for line in lines {
        match Entered::read(line) {
            Ok(Entered::Stands(file)) => drop(files.insert(file.path.clone(), file)),
            Ok(Entered::Gone(path)) => drop(files.remove(&path)),
            Err(Unlike::Damaged) => is_damaged = true,
            Err(Unlike::Another(met)) => return Err(another(met)),
        }
    }
    Ok((!is_damaged).then(|| files.into_values().collect()))
}

// ── the forms ─────────────────────────────────────────────────────────────

/// Why a line of a list does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::tree) enum Unlike {
    /// It is cut short or garbled.
    Damaged,
    /// Another build wrote it: what shows that, as a clause.
    Another(String),
}

/// Asks that `value`, an object that stands whole, has the members `named` and no others.
///
/// # Errors
///
/// What it has or lacks, as a clause: another build wrote it.
pub(in crate::tree) fn of_another_form(value: &Value, named: &[&str]) -> Result<(), String> {
    let other = value.as_object().into_iter().flat_map(Map::keys).find(|key| !named.contains(&key.as_str()));
    if let Some(other) = other {
        return Err(format!("it holds `{}`, which this build does not know", shown(other.as_bytes())));
    }
    match named.iter().find(|name| value.get(**name).is_none()) {
        Some(lacked) => Err(format!("it holds no `{lacked}`, which this build asks for")),
        None => Ok(()),
    }
}

/// Why a file of the record's does not read.
enum Unread {
    /// A newer build wrote it.
    Newer(u64),
    /// It lacks this, and holds nothing that is not known.
    Older(String),
    /// It is not of the form.
    Not(String),
}

/// Reads `bytes` as one object with these members and no others.
fn members(bytes: &[u8], named: &[&str]) -> Result<Map<String, Value>, String> {
    let object = match serde_json::from_slice(bytes) {
        Ok(Value::Object(object)) => object,
        Ok(_) => return Err("it is no object".to_string()),
        Err(e) => return Err(e.to_string()),
    };
    if let Some(other) = object.keys().find(|key| !named.contains(&key.as_str())) {
        return Err(format!("it holds a member that is not known, `{}`", shown(other.as_bytes())));
    }
    match named.iter().find(|name| !object.contains_key(**name)) {
        Some(lacked) => Err(format!("it holds no `{lacked}`")),
        None => Ok(object),
    }
}

/// Returns the text of `value`, `None` for a null.
fn maybe(value: &Value) -> Option<Option<String>> {
    match value {
        Value::Null => Some(None),
        Value::String(text) => Some(Some(text.clone())),
        _ => None,
    }
}

/// Returns the number `value` holds, `None` for a null.
fn natural(value: &Value) -> Option<Option<u64>> {
    if value.is_null() { Some(None) } else { value.as_u64().map(Some) }
}

/// Returns whether `address` is a document's own, as a change's is.
fn is_a_document(address: &str) -> bool {
    is_address_text(address) && document_of(address).as_deref() == Some(address)
}

/// Returns whether `address` is one version of a document, as a seal's is.
fn is_a_version(address: &str) -> bool {
    is_address_text(address) && document_of(address).and_then(|document| address.strip_prefix(&document)?.strip_prefix('.')?.parse::<u64>().ok()).is_some()
}

/// Returns `value` with the member that names `change`, where there is one: what is in
/// no change is spelled as if there were no such member.
fn with_change(value: Value, change: Option<&String>) -> Value {
    with_member(value, "change", change)
}

fn with_member(mut value: Value, name: &str, text: Option<&String>) -> Value {
    if let Some(text) = text {
        value[name] = json!(text);
    }
    value
}

/// Reads that member: `None` within where it is not there, and without where it names
/// no change.
fn change_of(members: &Map<String, Value>) -> Option<Option<String>> {
    match members.get("change") {
        None => Some(None),
        Some(change) => change.as_str().filter(|change| is_a_document(change)).map(|change| Some(change.to_string())),
    }
}

/// Reads the member of a file that names a seal, as [`change_of`] reads that of a change.
fn seal_of(members: &Map<String, Value>) -> Option<Option<String>> {
    match members.get("sealed") {
        None => Some(None),
        Some(seal) => seal.as_str().filter(|seal| is_a_version(seal)).map(|seal| Some(seal.to_string())),
    }
}

impl Base {
    /// Returns the state as a document gives it.
    pub fn value(&self) -> Value {
        with_change(json!({"address": self.snapshot, "position": self.position}), self.change.as_ref())
    }

    /// Reads one, `None` within for a null.
    fn of(value: &Value) -> Option<Option<Base>> {
        let Value::Object(members) = value else { return value.is_null().then_some(None) };
        let change = change_of(members)?;
        let snapshot = members.get("address").filter(|_| members.len() == 2 + usize::from(change.is_some()))?.as_str().filter(|address| is_address_text(address) && document_of(address).is_some())?.to_string();
        Some(Some(Base { snapshot, position: natural(members.get("position")?)?, change }))
    }
}

/// What a line of [`FILES`] says of its path.
#[derive(Debug, Clone, PartialEq, Eq)]
// A batch of them is held at a time, so the room the larger takes is of no
// weight.
#[allow(clippy::large_enum_variant)]
pub enum Entered {
    /// This stands there.
    Stands(File),
    /// Nothing of skep's stands there any more.
    Gone(String),
}

impl Entered {
    /// Reads one line.
    fn read(line: &[u8]) -> Result<Entered, Unlike> {
        let value: Value = serde_json::from_slice(line).map_err(|_| Unlike::Damaged)?;
        match value.get("gone") {
            None => File::of(&value).map(Entered::Stands),
            Some(gone) => {
                of_another_form(&value, &["path", "gone"]).map_err(Unlike::Another)?;
                let path = value["path"].as_str().filter(|path| *gone == true && is_a_trees(path)).ok_or(Unlike::Damaged)?;
                Ok(Entered::Gone(path.to_string()))
            }
        }
    }

    fn written(&self) -> String {
        let value = match self {
            Entered::Stands(file) => file.value(),
            Entered::Gone(path) => json!({"path": path, "gone": true}),
        };
        value.to_string()
    }
}

impl Config {
    /// Returns the state that the folder shows, with the change that is laid over it;
    /// `None` where it shows none yet. Where [`Config::going`] stands, its files may be
    /// of that one too.
    pub fn shows(&self) -> Option<Base> {
        self.base.clone().map(|base| Base { change: self.change.clone(), ..base })
    }

    /// Returns the change that the folder is in, or that a run which has not ended was
    /// bringing it into.
    pub fn in_change(&self) -> Option<&str> {
        self.change.as_deref().or_else(|| self.going.as_ref()?.change.as_deref())
    }

    /// Returns the record of the folder once it has come to where it was going.
    pub(in crate::tree) fn arrived(&self) -> Config {
        let change = self.going.as_ref().and_then(|going| going.change.clone());
        Config { base: self.going.clone().map(|going| Base { change: None, ..going }), change, going: None, passed: Vec::new(), ..self.clone() }
    }

    fn read(bytes: &[u8]) -> Result<Config, Unread> {
        // The version is read ahead of the rest, whose members are its own.
        if let Some(version) = serde_json::from_slice::<Value>(bytes).ok().and_then(|value| value["version"].as_u64()).filter(|version| *version > VERSION) {
            return Err(Unread::Newer(version));
        }
        const MEMBERS: [&str; 11] = ["version", "origin", "chain", "tree", "principal", "change", "sealed", "base", "going", "passed", "made_by"];
        if let Ok(Value::Object(object)) = serde_json::from_slice(bytes) {
            let older = ["snapshot", "position"];
            let known = |key: &String| MEMBERS.contains(&key.as_str()) || older.contains(&key.as_str());
            let lacked = MEMBERS.iter().find(|name| !object.contains_key(**name) || (**name == "chain" && object["chain"].is_null()));
            if let (true, Some(lacked)) = (object.contains_key("version") && object.keys().all(known), lacked) {
                return Err(Unread::Older(lacked.to_string()));
            }
        }
        let object = members(bytes, &MEMBERS).map_err(Unread::Not)?;
        let bad = |name: &str| Unread::Not(format!("its `{name}` does not read"));
        let text = |name: &str| object[name].as_str().map(str::to_string).ok_or_else(|| bad(name));
        let either = |name: &str| maybe(&object[name]).ok_or_else(|| bad(name));
        if object["version"] != VERSION {
            return Err(bad("version"));
        }
        let state = |name: &str| Base::of(&object[name]).ok_or_else(|| bad(name));
        Ok(Config {
            origin: text("origin")?,
            // It is shown cut short, and a tree and a state in lines that a
            // person copies: each is held to its form.
            chain: text("chain").and_then(|chain| if chain.len() == 64 && chain.bytes().all(|b| b.is_ascii_hexdigit()) { Ok(chain) } else { Err(bad("chain")) })?,
            tree: text("tree").and_then(|tree| if is_address_text(&tree) && document_of(&tree).as_ref() == Some(&tree) { Ok(tree) } else { Err(bad("tree")) })?,
            principal: natural(&object["principal"]).ok_or_else(|| bad("principal"))?,
            change: either("change").and_then(|change| if change.as_deref().is_none_or(is_a_document) { Ok(change) } else { Err(bad("change")) })?,
            sealed: either("sealed").and_then(|seal| if seal.as_deref().is_none_or(is_a_version) { Ok(seal) } else { Err(bad("sealed")) })?,
            base: state("base")?,
            going: state("going")?,
            passed: object["passed"].as_array().and_then(|passed| passed.iter().map(|state| Base::of(state)?).collect()).ok_or_else(|| bad("passed"))?,
            made_by: match object["made_by"].as_str() {
                Some("export") => MadeBy::Export,
                Some("import") => MadeBy::Import,
                _ => return Err(bad("made_by")),
            },
        })
    }

    fn written(&self) -> String {
        let value = json!({
            "version": VERSION,
            "origin": self.origin,
            "chain": self.chain,
            "tree": self.tree,
            "principal": self.principal,
            "change": self.change,
            "sealed": self.sealed,
            "base": self.base.as_ref().map(Base::value),
            "going": self.going.as_ref().map(Base::value),
            "passed": self.passed.iter().map(Base::value).collect::<Vec<Value>>(),
            "made_by": self.made_by.word(),
        });
        format!("{value}\n")
    }
}

impl File {
    /// Reads what [`File::value`] gave.
    ///
    /// # Errors
    ///
    /// [`Unlike::Another`] for a member that is not known or not there, a mark that is none of
    /// this build's, and a hash of a function that it does not have (SOURCE-CLIENT-1052);
    /// [`Unlike::Damaged`] for anything else that does not read.
    pub(in crate::tree) fn of(value: &Value) -> Result<File, Unlike> {
        const MEMBERS: [&str; 12] = ["path", "document", "version", "at", "executable", "target_hex", "size", "modified", "changed", "looked", "hash", "unknown"];
        // Those that are spelled only where they say something.
        const AT_TIMES: [&str; 3] = ["change", "sealed", "somebodys"];
        if !value.is_object() {
            return Err(Unlike::Damaged);
        }
        let named: Vec<&str> = MEMBERS.into_iter().chain(AT_TIMES.into_iter().filter(|name| value.get(name).is_some())).collect();
        of_another_form(value, &named).map_err(Unlike::Another)?;
        if value.get("somebodys").is_some_and(|mark| *mark != true) {
            return Err(Unlike::Another(format!("its `somebodys` is {}, which this build does not know", shown(value["somebodys"].to_string().as_bytes()))));
        }
        let functions: Vec<&String> = value["hash"].as_object().into_iter().flat_map(Map::keys).collect();
        if let [function] = functions[..] {
            if ![BLAKE3, NO_HASH].contains(&function.as_str()) {
                return Err(Unlike::Another(format!("it has a hash made by `{}`, which this build does not have", shown(function.as_bytes()))));
            }
        }
        File::with(value).ok_or(Unlike::Damaged)
    }

    /// Reads the members of an entry whose names are known.
    fn with(value: &Value) -> Option<File> {
        let object = value.as_object()?;
        let (change, sealed) = (change_of(object)?, seal_of(object)?);
        let somebodys = object.contains_key("somebodys");
        let path = object["path"].as_str().filter(|path| is_a_trees(path))?.to_string();
        let kind = match (&object["executable"], maybe(&object["target_hex"])?) {
            (Value::Bool(executable), None) => Kind::File { executable: *executable },
            (Value::Null, Some(target)) => Kind::Symlink { target: crate::hex::decode(&target)? },
            _ => return None,
        };
        let time = |name: &str| Some((object[name].get(0)?.as_i64()?, object[name].get(1)?.as_i64()?));
        let stat = match &object["size"] {
            Value::Null => None,
            size => Some((Stat { size: size.as_u64()?, modified: time("modified")?, changed: time("changed")? }, time("looked")?)),
        };
        let hash = match object["hash"].as_object()?.iter().collect::<Vec<_>>()[..] {
            [(function, digest)] => Hash { function: function.clone(), digest: digest.as_str()?.to_string() },
            _ => return None,
        };
        Some(File { path, document: maybe(&object["document"])?, version: maybe(&object["version"])?, at: natural(&object["at"])?, change, sealed, kind, stat, hash, somebodys, unknown: object["unknown"].as_bool()? })
    }

    /// Returns it as an object.
    pub(in crate::tree) fn value(&self) -> Value {
        let (executable, target) = match &self.kind {
            Kind::File { executable } => (Some(executable), None),
            Kind::Symlink { target } => (None, Some(crate::hex::encode(target))),
        };
        let stat = self.stat.as_ref().map(|(stat, _)| stat);
        let value = json!({
            "path": self.path,
            "document": self.document,
            "version": self.version,
            "at": self.at,
            "executable": executable,
            "target_hex": target,
            "size": stat.map(|stat| stat.size),
            "modified": stat.map(|stat| stat.modified),
            "changed": stat.map(|stat| stat.changed),
            "looked": self.stat.as_ref().map(|(_, looked)| *looked),
            "hash": {(self.hash.function.as_str()): self.hash.digest},
            "unknown": self.unknown,
        });
        let mut value = with_member(with_change(value, self.change.as_ref()), "sealed", self.sealed.as_ref());
        if self.somebodys {
            value["somebodys"] = json!(true);
        }
        value
    }
}

// ── the lock, and what is written under it ────────────────────────────────

/// A working folder's lock, held until this value goes, with the folder itself
/// and its [`FOLDER`] held open.
#[derive(Debug)]
pub struct Held {
    /// The folder.
    top: Dir,
    /// Its [`FOLDER`].
    skeps: Dir,
    /// The locked file: the operating system lets the lock go with it.
    lock: Handle,
    /// Whether this run made [`FOLDER`].
    made: bool,
}

/// Takes the lock of the working folder at `folder`, making [`FOLDER`] with
/// its lock and its ignore file where they do not stand. `waiting` is told
/// once where another run holds the lock, and this one waits for it.
///
/// **Precondition.** [`look`] said that what stands there is skep's own, or
/// nothing. What it said is to be asked again under the lock: another run may
/// have ended since.
///
/// # Errors
///
/// [`Fault::Own`] where something stands at [`FOLDER`] or at [`LOCK`] that is
/// not skep's; [`Fault::Disk`] where the folder cannot be written.
pub fn take(folder: &Path, waiting: &mut dyn FnMut()) -> Result<Held, Fault> {
    let top = Dir::open(folder).map_err(disk(folder, "opened"))?;
    let (own, name) = (OsStr::new(FOLDER), OsStr::new(LOCK));
    let (at, path) = (folder.join(own), folder.join(own).join(name));
    let mut told = false;
    loop {
        let made = match top.new_folder(own, 0o700) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
            Err(e) => return Err(disk(&at, "made")(e)),
        };
        // A run that was refused took its own folder away again.
        let skeps = match top.enter(own) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            skeps => skeps.map_err(not_own(&at, "opened"))?,
        };
        let lock = match skeps.written(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            lock => lock.map_err(not_own(&path, "opened"))?,
        };
        let seen = lock.metadata().map_err(disk(&path, "looked at"))?;
        if !seen.is_file() {
            return Err(Fault::Own { path, is: what_is(false, seen.is_dir(), false) });
        }
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                if !std::mem::replace(&mut told, true) {
                    waiting();
                }
                lock.lock().map_err(disk(&path, "locked"))?;
            }
            Err(TryLockError::Error(e)) => return Err(disk(&path, "locked")(e)),
        }
        // The lock is of the file that stands at the name, and not of one
        // that was taken away while this run waited.
        let stands = |within: &Dir, name: &OsStr, id: Id| within.look(name).is_ok_and(|seen| seen.id == id);
        if !stands(&skeps, name, (seen.dev(), seen.ino())) || !stands(&top, own, skeps.id()) {
            continue;
        }
        // One that has another name too stands elsewhere as well, as in a copy
        // made of links, and what is written in it would be written there.
        if lock.metadata().map_err(disk(&path, "looked at"))?.nlink() > 1 {
            skeps.remove_file(name).map_err(disk(&path, "taken away"))?;
            continue;
        }
        let held = Held { top, skeps, lock, made };
        held.keep_git_out()?;
        return Ok(held);
    }
}

/// Returns the fault of a name of skep's own that did not open: what stands
/// there is another thing than skep makes, or the step failed.
fn not_own<'p>(path: &'p Path, doing: &'static str) -> impl Fn(io::Error) -> Fault + 'p {
    move |e| {
        if !is_no_folder(&e) {
            return disk(path, doing)(e);
        }
        let seen = fs::symlink_metadata(path).ok();
        let is = |of: fn(&fs::Metadata) -> bool| seen.as_ref().is_some_and(of);
        Fault::Own { path: path.to_path_buf(), is: what_is(seen.as_ref().is_none_or(fs::Metadata::is_symlink), is(fs::Metadata::is_dir), is(fs::Metadata::is_file)) }
    }
}

impl Held {
    /// Returns the folder that holds what skep keeps.
    pub(in crate::tree) fn skeps(&self) -> &Dir {
        &self.skeps
    }

    /// Returns the folder.
    pub(in crate::tree) fn top(&self) -> &Dir {
        &self.top
    }

    /// Returns the path of the folder's root, for what is said of it.
    pub(in crate::tree) fn folder(&self) -> &Path {
        self.top.at()
    }

    /// Opens the [`FOLDER`] that stands in the folder now: what is written of
    /// the folder is written there, whatever became of the one this run took.
    ///
    /// # Errors
    ///
    /// [`Fault::Own`] where a symlink or a file stands there; [`Fault::Disk`].
    fn own(&self) -> Result<Dir, Fault> {
        self.top.enter(OsStr::new(FOLDER)).map_err(not_own(self.skeps.at(), "opened"))
    }

    /// Asks that the [`FOLDER`] this run holds is the one that stands in the
    /// folder still, and its lock the one that stands there: with another in its
    /// place a second run could be at work beside this one.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`] where either was taken away or replaced since.
    pub(in crate::tree) fn is_here(&self) -> Result<(), Fault> {
        let gone = |path: &Path| Err(disk(path, "gone on with")(io::Error::other("it was taken away, or another put in its place, while this run was at work")));
        if !self.top.look(OsStr::new(FOLDER)).is_ok_and(|seen| seen.id == self.skeps.id()) {
            return gone(self.skeps.at());
        }
        let own = self.lock.metadata().map(|seen| (seen.dev(), seen.ino())).ok();
        if self.skeps.look(OsStr::new(LOCK)).ok().map(|seen| seen.id) != own {
            return gone(&self.skeps.at().join(LOCK));
        }
        Ok(())
    }

    /// Returns the time it is now by the clock of the folder's own filesystem,
    /// as the lock's file is given it by a write (SOURCE-CLIENT-1653).
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`] where the lock's file takes no write.
    pub fn moment(&self) -> Result<Time, Fault> {
        let path = self.skeps.at().join(LOCK);
        let seen = self.lock.write_all_at(b"\n", 0).and_then(|()| self.lock.metadata()).map_err(disk(&path, "written"))?;
        Ok((seen.mtime(), seen.mtime_nsec()))
    }

    /// Writes the ignore file that takes in everything beside it.
    fn keep_git_out(&self) -> Result<(), Fault> {
        const ALL: &[u8] = b"*\n";
        let mut bytes = Vec::new();
        let stands = self.skeps.file(OsStr::new(IGNORE)).and_then(|file| file.take(ALL.len() as u64 + 1).read_to_end(&mut bytes));
        if stands.is_ok() && bytes == ALL {
            return Ok(());
        }
        self.put(IGNORE, ALL)
    }

    /// Asks of the folder's own filesystem what a working folder needs: that
    /// it exchanges two files in one step, that it puts one where none stands
    /// by a step that writes over nothing, and that the folder of each of
    /// `paths` stands on the same one.
    ///
    /// # Errors
    ///
    /// [`Fault::NoExchange`], then [`Fault::Apart`]; [`Fault::Own`] where a file
    /// that is not skep's stands at the name of one it tries with;
    /// [`Fault::Disk`] where the trial itself could not be made.
    pub fn trial<'p>(&self, filesystem: &dyn Filesystem, paths: impl Iterator<Item = &'p str>) -> Result<(), Fault> {
        let staging = self.staging()?;
        let [one, other] = TRIALS.map(OsStr::new);
        for name in [one, other] {
            // What a killed trial left goes, and nothing else.
            match is_a_trials(&staging, name) {
                Ok(true) => staging.remove_file(name).map_err(disk(&staging.at().join(name), "taken away"))?,
                Ok(false) => return Err(Fault::Own { path: staging.at().join(name), is: "a file" }),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(disk(&staging.at().join(name), "looked at")(e)),
            }
        }
        let tried = (|| {
            for (name, bytes) in [(one, TRIED[0]), (other, TRIED[1])] {
                staging.new_file(name, 0o600).and_then(|mut file| file.write_all(bytes)).map_err(disk(&staging.at().join(name), "written"))?;
            }
            let none = |said: &str| Fault::NoExchange { folder: self.folder().to_path_buf(), said: said.to_string() };
            filesystem.exchange(staging.spot(one), staging.spot(other)).map_err(|e| none(&e.to_string()))?;
            let mut holds = Vec::new();
            staging.file(one).and_then(|mut file| file.read_to_end(&mut holds)).map_err(disk(&staging.at().join(one), "read"))?;
            if holds != TRIED[1] {
                return Err(none("it answered that it had, and neither file was moved"));
            }
            match filesystem.place(staging.spot(one), staging.spot(other)) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(none(&e.to_string())),
                Ok(()) => return Err(none("it put a file over another where it was asked not to")),
            }
            staging.remove_file(other).map_err(disk(&staging.at().join(other), "removed"))?;
            filesystem.place(staging.spot(one), staging.spot(other)).map_err(|e| none(&e.to_string()))
        })();
        for name in [one, other] {
            // Its own trial, and nothing of a person's: what stays goes at the
            // next one.
            let _ = staging.remove_file(name);
        }
        tried?;
        apart(self.folder(), filesystem.device(staging.at(), staging.id().0), filesystem, paths)
    }

    /// Returns the staging folder, made where it does not stand.
    ///
    /// # Errors
    ///
    /// As [`Held::own_folder`]'s.
    pub(in crate::tree) fn staging(&self) -> Result<Dir, Fault> {
        self.own_folder(STAGING)
    }

    /// Returns the folder `name` of skep's own, made where it does not stand.
    ///
    /// # Errors
    ///
    /// [`Fault::Own`] where something else stands there; [`Fault::Disk`].
    pub(in crate::tree) fn own_folder(&self, name: &str) -> Result<Dir, Fault> {
        let skeps = self.own()?;
        let path = skeps.at().join(name);
        match skeps.new_folder(OsStr::new(name), 0o700) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(disk(&path, "made")(e)),
            _ => skeps.enter(OsStr::new(name)).map_err(not_own(&path, "opened")),
        }
    }

    /// Puts `bytes` at the name `name` in [`FOLDER`] whole or not at all, over
    /// what stands there.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), Fault> {
        put(&self.own()?, name, bytes)
    }

    /// Reads the line file `name` in [`FOLDER`]; no lines where none stands.
    ///
    /// # Errors
    ///
    /// [`Fault::Own`] and [`Fault::Disk`].
    pub(in crate::tree) fn lines(&self, name: &str) -> Result<Vec<Vec<u8>>, Fault> {
        let path = self.skeps.at().join(name);
        match self.own()?.file(OsStr::new(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(not_own(&path, "read")(e)),
            Ok(mut file) => read_lines_from(&mut file).map(|Lines { lines, .. }| lines).map_err(disk(&path, "read")),
        }
    }

    /// Adds `lines` to the end of the line file `name` in [`FOLDER`], in one
    /// write that is waited for. A line cut short that stands there is cut off
    /// first.
    ///
    /// # Errors
    ///
    /// [`Fault::Own`] where something else than a file stands there;
    /// [`Fault::Disk`].
    pub(in crate::tree) fn add_lines(&self, name: &str, lines: impl Iterator<Item = String>) -> Result<(), Fault> {
        let lines = lines.collect::<Vec<String>>().join("\n");
        if lines.is_empty() {
            return Ok(());
        }
        let path = self.skeps.at().join(name);
        loop {
            let mut file = self.own()?.appended(OsStr::new(name)).map_err(not_own(&path, "opened"))?;
            let seen = file.metadata().map_err(disk(&path, "looked at"))?;
            if !seen.is_file() {
                return Err(Fault::Own { path, is: what_is(false, seen.is_dir(), false) });
            }
            // It stands elsewhere too, as in a copy made of links: this folder
            // has one of its own from here on.
            if seen.nlink() > 1 {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).map_err(disk(&path, "read"))?;
                self.put(name, &bytes)?;
                continue;
            }
            return Appender::over(file).and_then(|mut file| file.append(lines.as_bytes(), OnTail::Cut, Fsync::All)).map(drop).map_err(disk(&path, "written"));
        }
    }

    /// Adds what was done to the end of [`FILES`], a batch in one write that is
    /// waited for once (SOURCE-CLIENT-1054). A line that a kill cut short is cut
    /// off first.
    ///
    /// **Precondition.** The folder's record stands, and every file told of
    /// stands at its path and is safe on the disk (SOURCE-CLIENT-1053).
    ///
    /// # Errors
    ///
    /// [`Fault::Own`] where something else than a file stands there;
    /// [`Fault::Disk`].
    pub fn enter(&self, entered: &[Entered]) -> Result<(), Fault> {
        self.add_lines(FILES, entered.iter().map(Entered::written))
    }

    /// Writes [`CONFIG`] alone, whole.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`]. The one that stood before stands then.
    pub fn configure(&self, config: &Config) -> Result<(), Fault> {
        self.put(CONFIG, config.written().as_bytes())
    }

    /// Writes [`CONFIG`] as the whole of the folder's record, at the end of a
    /// look: a list that stood there goes first, so that no list ever stands
    /// beside a record that gives no base.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn write_alone(&self, config: &Config) -> Result<(), Fault> {
        let skeps = self.own()?;
        match skeps.remove_file(OsStr::new(FILES)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(disk(&skeps.at().join(FILES), "taken away")(e)),
            _ => {}
        }
        self.configure(config)
    }

    /// Writes the folder's record: `files`, then `config`.
    ///
    /// Each is put at its name whole, over what stood there.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`]. The record is then the one that stood before.
    pub fn write(&self, config: &Config, files: &[File]) -> Result<(), Fault> {
        self.write_files(&config.tree, files.iter())?;
        self.configure(config)
    }

    /// Writes [`FILES`] alone, whole: `files`, the entries of the tree `tree`.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`]. The one that stood before stands then.
    pub(in crate::tree) fn write_files<'f>(&self, tree: &str, files: impl Iterator<Item = &'f File>) -> Result<(), Fault> {
        let mut lines = format!("{}\n", json!({"version": VERSION, "tree": tree}));
        for file in files {
            lines.push_str(&format!("{}\n", file.value()));
        }
        self.put(FILES, lines.as_bytes())
    }

    /// Writes [`FILES`] again with a line for each path that stands there, where
    /// the lines behind them have come to outnumber those (SOURCE-CLIENT-1055).
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub(in crate::tree) fn shorten(&self) -> Result<(), Fault> {
        let skeps = self.skeps.at();
        let Some(config) = config_of(skeps)? else { return Ok(()) };
        let lines = self.lines(FILES)?.len();
        match files_of(skeps, &config.tree)? {
            Some(files) if lines > 2 * files.len() + 256 => self.write_files(&config.tree, files.iter()),
            _ => Ok(()),
        }
    }

    /// Takes away everything of skep's own from the folder, at the end of an act
    /// that leaves no record there. What was set aside stays.
    pub(in crate::tree) fn forget(self) {
        Held { made: true, ..self }.leave();
    }

    /// Lets the lock go at an act that wrote nothing, and takes away what this
    /// run made: an act that is refused leaves the folder as it was.
    pub fn leave(self) {
        if !self.made || self.is_here().is_err() {
            return;
        }
        let skeps = &self.skeps;
        // Each goes only where it is as this run made it: a folder that holds
        // something stays, and with it the one around it.
        let _ = skeps.remove_folder(OsStr::new(STAGING));
        if [STAGING, STAGED, CLEARED, GOES, ASIDE, CONFIG].iter().any(|kept| skeps.look(OsStr::new(kept)).is_ok()) {
            return;
        }
        for name in [IGNORE, LOCK] {
            let _ = skeps.remove_file(OsStr::new(name));
        }
        // What the filesystem itself put beside them.
        for name in [IGNORE, LOCK, STAGING, ".DS_Store"] {
            let _ = skeps.remove_file(OsStr::new(&format!("._{name}")));
        }
        let _ = skeps.remove_file(OsStr::new(".DS_Store"));
        if self.top.remove_folder(OsStr::new(FOLDER)).is_ok() {
            let _ = self.top.remove_file(OsStr::new(&format!("._{FOLDER}")));
        }
    }
}

/// What the two files of a trial hold.
const TRIED: [&[u8]; 2] = [b"one", b"two"];

/// Returns whether the file at `name` in `staging` is one that a trial left
/// there: it holds what a trial writes, or the first of it.
pub(in crate::tree) fn is_a_trials(staging: &Dir, name: &OsStr) -> io::Result<bool> {
    if !staging.look(name)?.is_file() {
        return Ok(false);
    }
    let mut holds = Vec::new();
    staging.file(name)?.take(8).read_to_end(&mut holds)?;
    Ok(TRIED.iter().any(|tried| tried.starts_with(&holds)))
}

/// Refuses the paths whose folder stands on another filesystem than `own`: the
/// folder that is there, for a path whose own is still to be made.
pub(in crate::tree) fn apart<'p>(folder: &Path, own: u64, filesystem: &dyn Filesystem, paths: impl Iterator<Item = &'p str>) -> Result<(), Fault> {
    let mut asked: BTreeMap<&str, bool> = BTreeMap::new();
    let mut apart: BTreeSet<String> = BTreeSet::new();
    for path in paths {
        // The nearest folder above it that is there, the top one at the last.
        let above = path.match_indices('/').map(|(at, _)| &path[..at]).rev().chain([""]);
        for within in above {
            let other = match asked.get(within) {
                Some(other) => Some(*other),
                None => {
                    let at = folder.join(within);
                    // A symlink is no folder of this one's.
                    let seen = fs::symlink_metadata(&at).ok().filter(fs::Metadata::is_dir);
                    let other = seen.map(|seen| filesystem.device(&at, seen.dev()) != own);
                    if let Some(other) = other {
                        asked.insert(within, other);
                    }
                    other
                }
            };
            if let Some(other) = other {
                if other {
                    apart.insert(path.to_string());
                }
                break;
            }
        }
    }
    if apart.is_empty() { Ok(()) } else { Err(Fault::Apart { paths: apart.into_iter().collect() }) }
}

/// Puts `bytes` at `name` in a folder of skep's own whole or not at all, over
/// what stands there.
pub(in crate::tree) fn put(dir: &Dir, name: &str, bytes: &[u8]) -> Result<(), Fault> {
    publish_in(dir, name, bytes, 0o600).map_err(disk(&dir.at().join(name), "written"))
}

#[cfg(test)]
mod tests;
