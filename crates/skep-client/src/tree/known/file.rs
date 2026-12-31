//! The files that hold what this machine last knew of each project.
//!
//! One stands at `<key store>/states/<chain>/<project>`: one line of JSON, and behind it
//! the SHA-256 of that line. So a file that was cut short or altered by a fault of the
//! disk does not read, and is not taken for a word against the board. It is written whole
//! to a file beside it and renamed (SP-2), at mode 0600 in folders of 0700 (SP-7), under
//! the one lock `<key store>/states/lock`: of two programs that write at one moment the
//! second meets what the first wrote.
//!
//! **Not found is the one absence** (SP-14). A folder on the way that does not open, a
//! symlink that leads nowhere and anything at the name but a file are each
//! [`Fault::Unread`]. And where this board has no file of the project, one of the same
//! project at the same origin under another chain is what was kept: a board that says it
//! is another one does not get rid of what was known of it.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Map, Value};
use skep_util::file::{publish_by, temp_of, OnStale};

use super::{sha256, told, Entry, Fault, Kept, Text};
use crate::address::is_address_text;
use crate::hex;
use crate::tree::record;

/// The folder in a person's key store that holds what was kept.
pub const FOLDER: &str = "states";

/// The file that is locked while one is written.
const LOCK: &str = "lock";

/// The form of the files that this build writes, and the one that it reads.
const FORM: u64 = 1;

/// What stands ahead of the hash in a file's last line.
const HASH: &str = "sha256 ";

/// How often the lock is tried, and how long is waited between two tries.
const TRIES: u32 = 200;
const PAUSE: Duration = Duration::from_millis(50);

/// What this machine knows of projects: the place where it is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    store: PathBuf,
}

/// Why something was not kept. What stood there before stands there still.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum NotKept {
    /// Another state of the project is kept already, and nothing that is kept is
    /// overwritten by one that did not know it.
    Another {
        /// The file.
        path: PathBuf,
        /// What it holds.
        stands: Box<Kept>,
    },
    /// What stands there cannot be read, or may not stand there.
    Fault(Fault),
    /// It could not be written.
    Unwritten {
        /// The file or folder.
        path: PathBuf,
        /// Why.
        why: String,
    },
}

impl fmt::Display for NotKept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotKept::Another { path, stands } => write!(f, "{} holds another state of it, {}, and was not overwritten. A board that was put back to an older copy gives out an address a second time", told(path), stands.state.as_deref().unwrap_or("one on its way")),
            NotKept::Fault(fault) => write!(f, "{fault}"),
            NotKept::Unwritten { path, why } => write!(f, "{} could not be written: {why}", told(path)),
        }
    }
}

impl std::error::Error for NotKept {}

impl From<Fault> for NotKept {
    fn from(fault: Fault) -> NotKept {
        NotKept::Fault(fault)
    }
}

impl Known {
    /// Returns what is known beside the keys in the key store at `store`. Nothing is
    /// read or made.
    pub fn in_store(store: &Path) -> Known {
        Known { store: std::path::absolute(store).unwrap_or_else(|_| store.to_path_buf()) }
    }

    fn root(&self) -> PathBuf {
        self.store.join(FOLDER)
    }

    /// Returns the file that holds what is kept of the project `tree` on the board whose
    /// chain begins with `board`.
    ///
    /// **Precondition.** Both are of the form that the board's own answers are read by:
    /// digits and dots, and 64 hexadecimal digits. Nothing is read or written by the path
    /// of any other ([`Known::kept`]).
    pub fn path_of(&self, board: &str, tree: &str) -> PathBuf {
        self.root().join(board).join(tree)
    }

    /// Refuses a place that lies in a working folder.
    pub(super) fn outside_every_folder(&self) -> Result<(), Fault> {
        let root = self.root();
        // The folders that stand on the way there, as the system resolves them; what does
        // not stand yet is in none.
        let stands = root.ancestors().find_map(|above| fs::canonicalize(above).ok());
        for above in stands.iter().flat_map(|stands| stands.ancestors()).chain(root.ancestors()) {
            if fs::symlink_metadata(above.join(record::FOLDER)).is_ok() {
                return Err(Fault::InAFolder { path: root.clone(), folder: above.to_path_buf() });
            }
        }
        Ok(())
    }

    /// Returns what is kept of the project `tree` on the board whose chain begins with
    /// `board`, and `None` where no file is there.
    ///
    /// # Errors
    ///
    /// [`Fault::Unread`], of a name that is no project's address or no board's chain too:
    /// neither leads out of the folder.
    pub fn kept(&self, board: &str, tree: &str) -> Result<Option<Kept>, Fault> {
        let path = self.path_of(board, tree);
        let unread = |path: &Path, why: String| Fault::Unread { path: path.to_path_buf(), why };
        if !is_address_text(tree) || hex::decode32(board).is_none() {
            return Err(unread(&self.root(), format!("`{}` on the board `{}` is no project's address", tree.escape_debug(), board.escape_debug())));
        }
        let bytes = match read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                // A name on the way that stands and leads nowhere is no absence.
                let dangles = path.ancestors().take_while(|above| above.starts_with(&self.store)).find(|above| fs::symlink_metadata(above).is_ok() && fs::metadata(above).is_err());
                return dangles.map_or(Ok(None), |at| Err(unread(at, "it is a symlink that leads nowhere".to_string())));
            }
            Err(error) => return Err(unread(&path, error.to_string())),
        };
        let kept = kept_of(&bytes).map_err(|why| unread(&path, why.to_string()))?;
        if kept.board != board || kept.tree != tree {
            return Err(unread(&path, format!("it is of {} on the board {}", kept.tree, kept.board)));
        }
        Ok(Some(kept))
    }

    /// Returns the file of the project `tree`, with what is kept in it: this board's; or
    /// where it has none, that of the board which stood at `origin` before under another
    /// chain.
    pub(super) fn found(&self, board: &str, origin: &str, tree: &str) -> Result<(PathBuf, Option<Kept>), Fault> {
        let path = self.path_of(board, tree);
        if let Some(kept) = self.kept(board, tree)? {
            return Ok((path, Some(kept)));
        }
        let root = self.root();
        let unread = |error: io::Error| Fault::Unread { path: root.clone(), why: error.to_string() };
        let boards = match fs::read_dir(&root) {
            Ok(boards) => boards,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok((path, None)),
            Err(error) => return Err(unread(error)),
        };
        let mut chains = Vec::new();
        for entry in boards {
            let name = entry.map_err(unread)?.file_name();
            chains.extend(name.to_str().filter(|name| *name != board && hex::decode32(name).is_some()).map(str::to_string));
        }
        chains.sort();
        for chain in chains {
            if let Some(kept) = self.kept(&chain, tree)?.filter(|kept| kept.origin == origin) {
                return Ok((self.path_of(&chain, tree), Some(kept)));
            }
        }
        Ok((path, None))
    }

    /// Keeps `kept` as what this machine last knew of its project. `over` is what the
    /// caller knew before: that alone is replaced, or a state that was only on its way.
    ///
    /// Of one and the same state, what was held to something takes the place of what was
    /// only served, whoever knew of it; and nothing that was only served takes its place.
    ///
    /// It is on the disk once this returns (SP-1).
    ///
    /// # Errors
    ///
    /// [`NotKept`], with what stood there standing.
    pub fn keep(&self, kept: &Kept, over: Option<&Kept>) -> Result<(), NotKept> {
        self.outside_every_folder()?;
        let path = self.path_of(&kept.board, &kept.tree);
        let at = |path: &Path| {
            let path = path.to_path_buf();
            move |error: io::Error| NotKept::Unwritten { path, why: error.to_string() }
        };
        // Before a folder is made: one that stands and does not read is said as that.
        self.kept(&kept.board, &kept.tree)?;
        let folder = self.root().join(&kept.board);
        if !folder.is_dir() {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&folder).map_err(at(&folder))?;
            // A folder that is new is on the disk once the one above it is.
            for above in folder.ancestors().skip(1).take(2) {
                File::open(above).and_then(|above| above.sync_all()).map_err(at(above))?;
            }
        }
        let lock = self.root().join(LOCK);
        let _held = locked(&lock).map_err(at(&lock))?;
        if let Some(stands) = self.kept(&kept.board, &kept.tree)? {
            if stands.says_the_same(kept) {
                return Ok(());
            }
            let same = stands.is_the_state(kept);
            if same && stands.held && !kept.held {
                return Ok(());
            }
            if stands.state.is_some() && !(same && kept.held && !stands.held) && !over.is_some_and(|over| over.says_the_same(&stands)) {
                return Err(NotKept::Another { path, stands: Box::new(stands) });
            }
        }
        publish_by(&path, &temp_of(&path), 0o600, OnStale::Replace, |file| file.write_all(&bytes_of(kept))).map_err(|failed| at(&path)(failed.error))
    }
}

/// Reads the file at `path`, which has to be one: a pipe would never end.
fn read(path: &Path) -> io::Result<Vec<u8>> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "it is no file"));
    }
    fs::read(path)
}

/// Takes the lock at `path`, which goes with the file that is returned.
fn locked(path: &Path) -> io::Result<File> {
    let file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(path)?;
    for _ in 0..TRIES {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => std::thread::sleep(PAUSE),
            Err(TryLockError::Error(error)) => return Err(error),
        }
    }
    Err(io::Error::new(ErrorKind::WouldBlock, "another program holds it"))
}

/// Returns the bytes of the file that holds `kept`.
pub(super) fn bytes_of(kept: &Kept) -> Vec<u8> {
    let entry = |(path, entry): (&String, &Entry)| {
        let said = match entry {
            Entry::File { version, executable, text } => {
                let (word, hash) = match text {
                    Text::Held(hash) => ("held", Some(hash)),
                    Text::Served(hash) => ("served", Some(hash)),
                    Text::NotHad => ("not_had", None),
                };
                json!({"version": version, "executable": executable, "text": word, "sha256": hash.map(|hash| hex::encode(hash))})
            }
            Entry::Symlink(target) => json!({"symlink_sha256": hex::encode(target)}),
        };
        (path.clone(), said)
    };
    let line = json!({
        "form": FORM,
        "board": kept.board,
        "origin": kept.origin,
        "tree": kept.tree,
        "state": kept.state,
        "held": kept.held,
        "statement_sha256": kept.statement.map(|hash| hex::encode(&hash)),
        "entries": kept.entries.as_ref().map(|entries| entries.iter().map(entry).collect::<Map<String, Value>>()),
    })
    .to_string();
    format!("{line}\n{HASH}{}\n", hex::encode(&sha256(line.as_bytes()))).into_bytes()
}

/// Reads the bytes of such a file; or says why they are none.
pub(super) fn kept_of(bytes: &[u8]) -> Result<Kept, &'static str> {
    const OTHER: &str = "it is not of the form that skep writes";
    let whole = bytes.strip_suffix(b"\n").and_then(|bytes| bytes.split_last_chunk::<64>());
    let (line, hash) = whole.and_then(|(line, hash)| Some((line.strip_suffix(HASH.as_bytes())?.strip_suffix(b"\n")?, hash))).ok_or("it is cut short, or was altered")?;
    if hex::encode(&sha256(line)).as_bytes() != hash {
        return Err("it was altered since it was written");
    }
    let value: Value = serde_json::from_slice(line).map_err(|_| OTHER)?;
    if value["form"].as_u64().ok_or(OTHER)? != FORM {
        return Err("another version of skep wrote it, in a form that this one does not know");
    }
    let text = |name: &str| value[name].as_str().map(str::to_string).ok_or(OTHER);
    // A member that may be null has to be there all the same.
    let maybe = |of: &Value, name: &str| match of.get(name) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        _ => Err(OTHER),
    };
    let hash = |text: Option<String>| text.map(|text| hex::decode32(&text).ok_or(OTHER)).transpose();
    let entry = |(path, said): (&String, &Value)| -> Result<(String, Entry), &'static str> {
        if let Some(target) = said.get("symlink_sha256") {
            return Ok((path.clone(), Entry::Symlink(target.as_str().and_then(hex::decode32).ok_or(OTHER)?)));
        }
        let text = match (said["text"].as_str(), hash(maybe(said, "sha256")?)?) {
            (Some("held"), Some(hash)) => Text::Held(hash),
            (Some("served"), Some(hash)) => Text::Served(hash),
            (Some("not_had"), None) => Text::NotHad,
            _ => return Err(OTHER),
        };
        Ok((path.clone(), Entry::File { version: said["version"].as_str().ok_or(OTHER)?.to_string(), executable: said["executable"].as_bool().ok_or(OTHER)?, text }))
    };
    let entries = match value.get("entries") {
        Some(Value::Null) => None,
        Some(Value::Object(entries)) => Some(entries.iter().map(entry).collect::<Result<BTreeMap<String, Entry>, _>>()?),
        _ => return Err(OTHER),
    };
    Ok(Kept { board: text("board")?, origin: text("origin")?, tree: text("tree")?, state: maybe(&value, "state")?, statement: hash(maybe(&value, "statement_sha256")?)?, entries, held: value["held"].as_bool().ok_or(OTHER)? })
}
