//! What skep keeps in a working folder: the folder's record, its lock, and
//! the exchange of two files.
//!
//! A working folder holds the files of one tree. At its root skep keeps one
//! folder of its own, [`FOLDER`], and everything of skep's stands there
//! (SOURCE-CLIENT-1043): every reader of a folder leaves out what stands under
//! that name, so nothing here can come in as a file of a tree. In it stand
//!
//! - [`CONFIG`], which says what the folder is a copy of ([`Config`]). It is
//!   primary: where it does not read, nothing rebuilds it, and the act stops
//!   with its path (SOURCE-CLIENT-1065);
//! - [`FILES`], which says what stands at each path ([`File`]), a line for
//!   each, the last line of a path the one that counts (SOURCE-CLIENT-1055).
//!   It is derived: its first line names the tree it was written of, so one
//!   that a stop left beside another tree's `config` is told from the
//!   folder's own, and one that does not read whole is answered as none;
//! - [`STAGING`], for files on their way in or out, and [`ASIDE`], for files
//!   set aside;
//! - [`LOCK`]; and an ignore file that keeps git away from all of it
//!   (SOURCE-CLIENT-1047).
//!
//! It holds numbers and names and the text of no file (SOURCE-CLIENT-1046).
//!
//! **Whose the folder is, is looked at first** ([`look`]). A folder of this
//! name stands in a person's home too, with their keys in it and a lock and no
//! `config`. So one with no `config` is an import's that did not end only
//! where it holds nothing but what an import puts there ahead of `config`
//! (SOURCE-CLIENT-1596, SOURCE-CLIENT-1597); any other is left alone.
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
//! ahead of any write that would count on it.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, DirBuilder, File as Handle, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{renameat_with, RenameFlags, CWD};
use serde_json::{json, Map, Value};
use skep_util::file::{publish_by, read_lines, temp_of, OnStale};

use super::source::{shown, Stat};

/// The folder that holds what skep keeps, at the root of a working folder.
pub const FOLDER: &str = ".skep";
/// The file that says what the folder is a copy of.
pub const CONFIG: &str = "config";
/// The file that says what stands at each path.
pub const FILES: &str = "files";
/// The folder of the files on their way in or out.
pub const STAGING: &str = "staging";
/// The folder of the files set aside.
pub const ASIDE: &str = "aside";
/// The file that is locked.
pub const LOCK: &str = "lock";
/// The file by which git leaves the whole folder out.
const IGNORE: &str = ".gitignore";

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
    /// The board, by the first value of its chain, in hexadecimal; `None`
    /// where the board has none yet.
    pub chain: Option<String>,
    /// The tree.
    pub tree: String,
    /// The principal that made the record.
    pub principal: u64,
    /// The open change that the folder holds the text of; `None` where it
    /// holds none.
    pub change: Option<String>,
    /// The sealed change laid over the tree there, by its seal.
    pub sealed: Option<String>,
    /// The one snapshot the folder was last brought to.
    pub base: Base,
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
    /// What it is.
    pub kind: Kind,
    /// The size and the times it had, and the moment they were looked at;
    /// `None` where it was saved over just after it was put there.
    pub stat: Option<(Stat, Time)>,
    /// The hash of its bytes, or of its target.
    pub hash: Hash,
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

impl Hash {
    /// Returns the hash whose digest is `digest`, BLAKE3's.
    pub fn blake3(digest: &[u8; 32]) -> Hash {
        Hash { function: BLAKE3.to_string(), digest: crate::hex::encode(digest) }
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
    /// The folder's record.
    Record(Record),
    /// What is not skep's record and not an import's: a person's key store,
    /// say. It is named by the first thing in it that is neither.
    Others {
        /// That thing's name.
        holds: String,
    },
}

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
    },
    /// `config` does not read (SOURCE-CLIENT-1065).
    Config {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        said: String,
    },
    /// `config` was written by a newer build.
    Newer {
        /// The file.
        path: PathBuf,
        /// The version it names.
        version: u64,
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
            Fault::Disk { path, doing, said } => write!(f, "{} could not be {doing}: {said}", path.display()),
            Fault::Config { path, said } => write!(f, "{} says what this folder is a copy of, and does not read: {said}. Nothing else says it, so it is left as it is", path.display()),
            Fault::Newer { path, version } => write!(f, "{} was written by a newer build (its version is {version}): use that one here", path.display()),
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
fn disk<'p>(path: &'p Path, doing: &'static str) -> impl Fn(io::Error) -> Fault + 'p {
    move |e| Fault::Disk { path: path.to_path_buf(), doing, said: e.to_string() }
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
    fn exchange(&self, one: &Path, other: &Path) -> io::Result<()> {
        Ok(renameat_with(CWD, one, CWD, other, RenameFlags::EXCHANGE)?)
    }

    /// Returns which filesystem what stands at `path` is on, from `seen`, the
    /// one a look at it told.
    fn device(&self, path: &Path, seen: u64) -> u64 {
        let _ = path;
        seen
    }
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
/// [`Fault::Config`] and [`Fault::Newer`] for a `config` that is not read.
pub fn look(folder: &Path) -> Result<Standing, Fault> {
    let skeps = folder.join(FOLDER);
    match fs::symlink_metadata(&skeps) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Standing::Nothing),
        Err(e) => return Err(disk(&skeps, "looked at")(e)),
        // Neither is skep's, and nothing is written through a symlink.
        Ok(seen) if !seen.is_dir() => return Ok(Standing::Others { holds: if seen.is_symlink() { "a symlink" } else { "a file" }.to_string() }),
        Ok(_) => {}
    }
    if let Some(config) = config_of(&skeps)? {
        let files = files_of(&skeps, &config.tree)?;
        return Ok(Standing::Record(Record { config, files }));
    }
    let mut names = fs::read_dir(&skeps).and_then(|names| names.map(|entry| Ok(entry?.file_name().into_vec())).collect::<io::Result<Vec<Vec<u8>>>>()).map_err(disk(&skeps, "listed"))?;
    names.sort();
    Ok(match names.iter().find(|name| !AHEAD_OF_CONFIG.iter().any(|own| own.as_bytes() == &name[..])) {
        Some(other) => Standing::Others { holds: shown(other) },
        None => Standing::Unfinished,
    })
}

/// Every name that a first import puts under [`FOLDER`] before `config`
/// stands there.
const AHEAD_OF_CONFIG: [&str; 7] = [LOCK, IGNORE, STAGING, ASIDE, FILES, "files.tmp", "config.tmp"];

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
        Err(Unread::Not(said)) => Err(Fault::Config { path, said }),
    }
}

/// Reads the `files` that stand in `skeps` of the tree `tree`; `None` where
/// they are to be made again.
fn files_of(skeps: &Path, tree: &str) -> Result<Option<Vec<File>>, Fault> {
    let path = skeps.join(FILES);
    let Some(read) = read_lines(&path).map_err(disk(&path, "read"))? else { return Ok(None) };
    let mut lines = read.lines.iter();
    let of_this_tree = lines.next().and_then(|line| members(line, &["version", "tree"]).ok()).is_some_and(|head| head["version"] == VERSION && head["tree"] == tree);
    if !of_this_tree {
        return Ok(None);
    }
    // The last line of a path stands. A line cut short is the tail, and was
    // never whole: the reader leaves it out.
    let mut files: BTreeMap<String, File> = BTreeMap::new();
    for line in lines {
        let Some(file) = File::read(line) else { return Ok(None) };
        files.insert(file.path.clone(), file);
    }
    Ok(Some(files.into_values().collect()))
}

// ── the forms ─────────────────────────────────────────────────────────────

/// Why a file of the record's does not read.
enum Unread {
    /// A newer build wrote it.
    Newer(u64),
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
        return Err(format!("it holds a member that is not known, `{other}`"));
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

impl Config {
    fn read(bytes: &[u8]) -> Result<Config, Unread> {
        // The version is read ahead of the rest, whose members are its own.
        if let Some(version) = serde_json::from_slice::<Value>(bytes).ok().and_then(|value| value["version"].as_u64()).filter(|version| *version > VERSION) {
            return Err(Unread::Newer(version));
        }
        let object = members(bytes, &["version", "origin", "chain", "tree", "principal", "change", "sealed", "snapshot", "position", "made_by"]).map_err(Unread::Not)?;
        let bad = |name: &str| Unread::Not(format!("its `{name}` does not read"));
        let text = |name: &str| object[name].as_str().map(str::to_string).ok_or_else(|| bad(name));
        let either = |name: &str| maybe(&object[name]).ok_or_else(|| bad(name));
        if object["version"] != VERSION {
            return Err(bad("version"));
        }
        let position = match &object["position"] {
            Value::Null => None,
            position => Some(position.as_u64().ok_or_else(|| bad("position"))?),
        };
        Ok(Config {
            origin: text("origin")?,
            chain: either("chain")?,
            tree: text("tree")?,
            principal: object["principal"].as_u64().ok_or_else(|| bad("principal"))?,
            change: either("change")?,
            sealed: either("sealed")?,
            base: Base { snapshot: text("snapshot")?, position },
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
            "snapshot": self.base.snapshot,
            "position": self.base.position,
            "made_by": self.made_by.word(),
        });
        format!("{value}\n")
    }
}

impl File {
    /// Reads one line.
    fn read(line: &[u8]) -> Option<File> {
        let named = ["path", "document", "version", "at", "executable", "target_hex", "size", "modified", "changed", "looked", "hash"];
        let object = members(line, &named).ok()?;
        let path = object["path"].as_str()?.to_string();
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
        let at = match &object["at"] {
            Value::Null => None,
            at => Some(at.as_u64()?),
        };
        Some(File { path, document: maybe(&object["document"])?, version: maybe(&object["version"])?, at, kind, stat, hash })
    }

    fn written(&self) -> String {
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
        });
        format!("{value}\n")
    }
}

// ── the lock, and what is written under it ────────────────────────────────

/// A working folder's lock, held until this value goes.
#[derive(Debug)]
pub struct Held {
    /// The folder's root.
    folder: PathBuf,
    /// The locked file: the operating system lets the lock go with it.
    _lock: Handle,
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
/// [`Fault::Disk`] where the folder cannot be written.
pub fn take(folder: &Path, waiting: &mut dyn FnMut()) -> Result<Held, Fault> {
    let skeps = folder.join(FOLDER);
    let path = skeps.join(LOCK);
    let mut told = false;
    loop {
        let made = match DirBuilder::new().mode(0o700).create(&skeps) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
            Err(e) => return Err(disk(&skeps, "made")(e)),
        };
        let lock = match OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&path) {
            Ok(lock) => lock,
            // A run that was refused took its own folder away again.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(disk(&path, "opened")(e)),
        };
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
        let same = |seen: &fs::Metadata| lock.metadata().is_ok_and(|own| (own.dev(), own.ino()) == (seen.dev(), seen.ino()));
        if fs::symlink_metadata(&path).as_ref().is_ok_and(same) {
            let held = Held { folder: folder.to_path_buf(), _lock: lock, made };
            held.keep_git_out()?;
            return Ok(held);
        }
    }
}

impl Held {
    fn skeps(&self) -> PathBuf {
        self.folder.join(FOLDER)
    }

    /// Writes the ignore file that takes in everything beside it.
    fn keep_git_out(&self) -> Result<(), Fault> {
        let path = self.skeps().join(IGNORE);
        if fs::read(&path).is_ok_and(|bytes| bytes == b"*\n") {
            return Ok(());
        }
        put(&path, b"*\n")
    }

    /// Asks of the folder's own filesystem what a working folder needs: that
    /// it exchanges two files in one step, and that each of `paths`, as a look
    /// told the filesystem it is on, stands on the same one.
    ///
    /// # Errors
    ///
    /// [`Fault::NoExchange`], then [`Fault::Apart`]; [`Fault::Disk`] where the
    /// trial itself could not be made.
    pub fn trial<'p>(&self, filesystem: &dyn Filesystem, paths: impl Iterator<Item = (&'p str, u64)>) -> Result<(), Fault> {
        let staging = self.skeps().join(STAGING);
        match DirBuilder::new().mode(0o700).create(&staging) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(disk(&staging, "made")(e)),
            _ => {}
        }
        let [one, other] = ["trial-one", "trial-other"].map(|name| staging.join(name));
        let tried = (|| {
            for (path, bytes) in [(&one, b"one"), (&other, b"two")] {
                fs::write(path, bytes).map_err(disk(path, "written"))?;
            }
            filesystem.exchange(&one, &other).map_err(|e| Fault::NoExchange { folder: self.folder.clone(), said: e.to_string() })?;
            match fs::read(&one) {
                Ok(bytes) if bytes == b"two" => Ok(()),
                Ok(_) => Err(Fault::NoExchange { folder: self.folder.clone(), said: "it answered that it had, and neither file was moved".to_string() }),
                Err(e) => Err(disk(&one, "read")(e)),
            }
        })();
        for path in [&one, &other] {
            // Its own trial, and nothing of a person's: what stays is written
            // over by the next one.
            let _ = fs::remove_file(path);
        }
        tried?;
        let own = fs::metadata(&staging).map(|seen| filesystem.device(&staging, seen.dev())).map_err(disk(&staging, "looked at"))?;
        apart(&self.folder, own, filesystem, paths)
    }

    /// Writes the folder's record: `files`, then `config`.
    ///
    /// Each is put at its name whole, over what stood there.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`]. The record is then the one that stood before.
    pub fn write(&self, config: &Config, files: &[File]) -> Result<(), Fault> {
        let mut lines = format!("{}\n", json!({"version": VERSION, "tree": config.tree}));
        for file in files {
            lines.push_str(&file.written());
        }
        put(&self.skeps().join(FILES), lines.as_bytes())?;
        put(&self.skeps().join(CONFIG), config.written().as_bytes())
    }

    /// Lets the lock go at an act that wrote nothing, and takes away what this
    /// run made: an act that is refused leaves the folder as it was.
    pub fn leave(self) {
        if !self.made {
            return;
        }
        let skeps = self.skeps();
        // Each goes only where it is as this run made it: a folder that holds
        // something stays, and with it the one around it.
        let _ = fs::remove_dir(skeps.join(STAGING));
        if fs::symlink_metadata(skeps.join(STAGING)).is_ok() || fs::symlink_metadata(skeps.join(CONFIG)).is_ok() {
            return;
        }
        let _ = fs::remove_file(skeps.join(IGNORE));
        let _ = fs::remove_file(skeps.join(LOCK));
        let _ = fs::remove_dir(&skeps);
    }
}

/// Refuses the paths that stand on another filesystem than `own`, each given
/// with the one that a look at it told.
pub(in crate::tree) fn apart<'p>(folder: &Path, own: u64, filesystem: &dyn Filesystem, paths: impl Iterator<Item = (&'p str, u64)>) -> Result<(), Fault> {
    let other = |(path, seen): &(&str, u64)| filesystem.device(&folder.join(OsStr::from_bytes(path.as_bytes())), *seen) != own;
    let paths: Vec<String> = paths.filter(other).map(|(path, _)| path.to_string()).collect();
    if paths.is_empty() { Ok(()) } else { Err(Fault::Apart { paths }) }
}

/// Puts `bytes` at `path` whole or not at all, over what stands there.
fn put(path: &Path, bytes: &[u8]) -> Result<(), Fault> {
    publish_by(path, &temp_of(path), 0o600, OnStale::Replace, |file| file.write_all(bytes)).map_err(|fail| disk(path, "written")(fail.error))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TREE: &str = "1.0.1.0.9";

    fn config() -> Config {
        Config {
            origin: "http://127.0.0.1:8642".into(),
            chain: Some("ab".repeat(32)),
            tree: TREE.into(),
            principal: 3,
            change: None,
            sealed: None,
            base: Base { snapshot: format!("{TREE}.0.2.7"), position: Some(410) },
            made_by: MadeBy::Import,
        }
    }

    /// A file that was looked at, one saved over since, and a symlink whose
    /// target is not text.
    fn files() -> Vec<File> {
        let stat = Stat { size: 3, modified: (1_700_000_000, 5), changed: (1_700_000_001, 999_999_999) };
        let file = |path: &str, kind: Kind, stat| File { path: path.into(), document: matches!(kind, Kind::File { .. }).then(|| "1.0.1.0.11".into()), version: None, at: Some(410), kind, stat, hash: Hash::of(path.as_bytes()) };
        vec![
            file("a b/é.txt", Kind::File { executable: true }, Some((stat, (1_700_000_002, 0)))),
            file("b", Kind::File { executable: false }, None),
            file("c", Kind::Symlink { target: b"\xff/x".to_vec() }, Some((stat, (0, 0)))),
        ]
    }

    /// A folder with its record written.
    fn recorded() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().expect("a temp dir");
        take(tmp.path(), &mut || panic!("nobody holds it")).expect("the lock").write(&config(), &files()).expect("it is written");
        tmp
    }

    fn record_of(folder: &Path) -> Record {
        match look(folder).expect("it reads") {
            Standing::Record(record) => record,
            other => panic!("no record: {other:?}"),
        }
    }

    #[test]
    fn a_record_reads_back_as_it_was_written_and_is_its_owners_alone() {
        let tmp = recorded();
        let skeps = tmp.path().join(FOLDER);
        assert_eq!(record_of(tmp.path()), Record { config: config(), files: Some(files()) });
        assert_eq!(fs::read(skeps.join(IGNORE)).expect("the ignore file"), b"*\n");
        let mode = |at: &Path| fs::metadata(at).expect("it is there").mode() & 0o777;
        assert_eq!((mode(&skeps), mode(&skeps.join(CONFIG)), mode(&skeps.join(FILES))), (0o700, 0o600, 0o600));

        // The last line of a path stands, and a line cut short was never one.
        let mut later = files().swap_remove(1);
        later.at = Some(500);
        let line = later.written();
        let mut appended = OpenOptions::new().append(true).open(skeps.join(FILES)).expect("it opens");
        appended.write_all(format!("{line}{}", &line[..40]).as_bytes()).expect("it is written");
        assert_eq!(record_of(tmp.path()).files.expect("they read")[1], later);
    }

    #[test]
    fn a_config_that_does_not_read_is_said_and_files_that_do_not_are_none() {
        let tmp = recorded();
        let skeps = tmp.path().join(FOLDER);
        let written = |change: &dyn Fn(&mut Value)| {
            let mut value: Value = serde_json::from_str(&config().written()).expect("it is an object");
            change(&mut value);
            fs::write(skeps.join(CONFIG), value.to_string()).expect("it is written");
            look(tmp.path())
        };
        for (what, change) in [
            ("a member that is not known", (|value: &mut Value| value["note"] = json!("x")) as fn(&mut Value)),
            ("a member lacking", |value| drop(value.as_object_mut().and_then(|members| members.remove("tree")))),
            ("a member of another kind", |value| value["principal"] = json!("3")),
        ] {
            assert!(matches!(written(&change), Err(Fault::Config { .. })), "{what}");
        }
        let newer = written(&|value| *value = json!({"version": 2, "of": "another form"}));
        assert!(matches!(newer, Err(Fault::Newer { version: 2, .. })), "{newer:?}");

        written(&|value| value["tree"] = json!("1.0.1.0.12")).expect("it reads");
        assert_eq!(record_of(tmp.path()).files, None, "they are another tree's");
        written(&|_| {}).expect("it reads");
        let lines = fs::read_to_string(skeps.join(FILES)).expect("they are text");
        fs::write(skeps.join(FILES), lines.replace("\"executable\":true", "\"executable\":7")).expect("they are written");
        assert_eq!(record_of(tmp.path()).files, None, "one line does not read");
        fs::remove_file(skeps.join(FILES)).expect("its own file");
        assert_eq!(record_of(tmp.path()).files, None, "none stand");
    }

    #[test]
    fn whose_a_folder_is_is_told_by_what_stands_in_it() {
        let tmp = tempfile::tempdir().expect("a temp dir");
        let skeps = tmp.path().join(FOLDER);
        let look = || look(tmp.path()).expect("it reads");
        assert_eq!(look(), Standing::Nothing);
        fs::create_dir(&skeps).expect("a folder");
        assert_eq!(look(), Standing::Unfinished);
        for name in [LOCK, IGNORE, FILES, "config.tmp"] {
            fs::write(skeps.join(name), b"").expect("a file");
            assert_eq!(look(), Standing::Unfinished, "{name}");
        }
        fs::create_dir(skeps.join("keys")).expect("a folder");
        assert_eq!(look(), Standing::Others { holds: "keys".into() });
        // Nothing is looked for behind a symlink.
        fs::rename(&skeps, tmp.path().join("other")).expect("it is moved");
        std::os::unix::fs::symlink("other", &skeps).expect("a symlink");
        assert_eq!(look(), Standing::Others { holds: "a symlink".into() });
    }

    #[test]
    fn the_nearest_record_above_is_the_one() {
        let tmp = recorded();
        let beneath = tmp.path().join("a/b");
        fs::create_dir_all(beneath.join(FOLDER)).expect("folders");
        let found = |at: &Path| nearest(at).map(|found| found.map(|(at, config)| (at, config.tree)));
        assert_eq!(found(&beneath), Ok(Some((tmp.path().to_path_buf(), TREE.to_string()))), "one that names no tree is passed over");
        fs::write(beneath.join(FOLDER).join(CONFIG), b"{").expect("it is written");
        assert!(matches!(found(&beneath), Err(Fault::Config { .. })), "one that does not read is not");
    }

    #[test]
    fn a_run_waits_for_the_one_that_holds_the_folder() {
        let tmp = tempfile::tempdir().expect("a temp dir");
        let first = take(tmp.path(), &mut || panic!("nobody holds it")).expect("the lock");
        std::thread::scope(|scope| {
            let (waits, waited) = std::sync::mpsc::channel();
            let folder = tmp.path();
            let second = scope.spawn(move || {
                let mut told = 0;
                take(folder, &mut || {
                    told += 1;
                    waits.send(()).expect("the first listens");
                })
                .map(|held| (held.made, told))
            });
            waited.recv().expect("the second says that it waits");
            // It wrote nothing, so its folder goes, the lock's file with it.
            first.leave();
            assert_eq!(second.join().expect("it ends"), Ok((true, 1)), "it holds the file that stands at the name");
        });
        // A lock file whose holder is gone holds back nobody.
        assert!(tmp.path().join(FOLDER).join(LOCK).exists());
        drop(take(tmp.path(), &mut || panic!("nobody holds it")).expect("the lock"));
    }

    /// A filesystem that answers as a test has it.
    struct Answers(fn(&Path, &Path) -> io::Result<()>, u64);

    impl Filesystem for Answers {
        fn exchange(&self, one: &Path, other: &Path) -> io::Result<()> {
            (self.0)(one, other)
        }
        fn device(&self, path: &Path, seen: u64) -> u64 {
            if path.ends_with("b") { seen + self.1 } else { seen }
        }
    }

    #[test]
    fn a_folder_is_tried_before_it_is_counted_on() {
        let tmp = tempfile::tempdir().expect("a temp dir");
        let held = take(tmp.path(), &mut || {}).expect("the lock");
        let own = fs::metadata(tmp.path()).expect("it is there").dev();
        let tried = |filesystem: &dyn Filesystem| held.trial(filesystem, [("a", own), ("d/b", own)].into_iter());
        let moves = |one: &Path, other: &Path| System.exchange(one, other);
        assert_eq!(tried(&System), Ok(()));
        assert!(matches!(tried(&Answers(|_, _| Err(io::Error::from(io::ErrorKind::Unsupported)), 0)), Err(Fault::NoExchange { .. })));
        assert!(matches!(tried(&Answers(|_, _| Ok(()), 0)), Err(Fault::NoExchange { .. })), "it says so, and moved neither");
        assert_eq!(tried(&Answers(moves, 1)), Err(Fault::Apart { paths: vec!["d/b".into()] }));
        assert_eq!(fs::read_dir(tmp.path().join(FOLDER).join(STAGING)).expect("it is there").count(), 0, "a trial leaves nothing");
        // Nothing of the run's stays, and what another put there does.
        fs::write(tmp.path().join(FOLDER).join(STAGING).join("kept"), b"x").expect("a file");
        held.leave();
        assert!(tmp.path().join(FOLDER).join(STAGING).join("kept").exists());
        fs::remove_file(tmp.path().join(FOLDER).join(STAGING).join("kept")).expect("the test's own");
        fs::remove_dir_all(tmp.path().join(FOLDER)).expect("the test's own");
        take(tmp.path(), &mut || {}).expect("the lock").leave();
        assert_eq!(look(tmp.path()), Ok(Standing::Nothing));
    }
}
