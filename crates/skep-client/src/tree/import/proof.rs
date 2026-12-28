//! The folder in which a published import is proven: its files written out of the
//! board as a stranger reads it, and held to the source.
//!
//! **It is tried before anything is sent** (TREE-RECORD-1898), by the very checks
//! that the write goes by, so that a disk which could not hold the project refuses
//! the import while nothing is public: two names that it takes for one, a mode or a
//! symlink that it does not keep, a path that is too long for it.
//!
//! **It is made anew**, in the folder that the line names by `--proof`, or among the
//! system's temporary files, readable by the person alone; and it is taken away once
//! it was tried, and again once the project was proven, however that ended. What was
//! found is in the answer. While the words go out none stands, so that a run which is
//! killed then leaves none. One that a kill left behind while the project was proven
//! stands there under its name, [`NAME`] and a number, and may be deleted.
//!
//! **What is compared** is every path, mode and byte (TREE-RECORD-1618): each file
//! by the hash and the size that the plan's reading gave, each symlink by its
//! target, and that nothing else stands there. Nobody runs the project's own tests
//! from it: a record says nothing of how that is done.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::ended::Then;
use super::{Run, Stop};
use crate::board::Board;
use crate::tree::export::{prove, tried, Ending as Written};
use crate::tree::names::{Entry as Name, File, Names, Symlink};
use crate::tree::plan::Plan;
use crate::tree::record::Filesystem;
use crate::tree::source::{shown, Content};

/// What the name of such a folder begins with.
const NAME: &str = "skep-proof";

/// The folder of one run's proof. It goes with the run.
pub(super) struct Proof {
    /// Its own folder, which holds the one that is written.
    at: PathBuf,
    /// Whether the line named the place.
    named: bool,
}

static MADE: AtomicU64 = AtomicU64::new(0);

impl Proof {
    /// Makes the folder within `place`, or among the system's temporary files.
    ///
    /// # Errors
    ///
    /// [`Stop::Failed`] with why none could be made there.
    pub(super) fn made(place: Option<&Path>) -> Result<Proof, Stop> {
        let within = place.map_or_else(std::env::temp_dir, Path::to_path_buf);
        let refused = |at: &Path, e: &io::Error| Stop::Failed(format!("the files are proven by writing them back out of the board into a folder of their own before the project has its state, and none could be made at {}: {e}; `--proof <folder>` names another place", shown(at.as_os_str().as_encoded_bytes())));
        loop {
            let at = within.join(format!("{NAME}-{}-{}", std::process::id(), MADE.fetch_add(1, Ordering::Relaxed)));
            match DirBuilder::new().mode(0o700).create(&at) {
                Ok(()) => return Ok(Proof { at, named: place.is_some() }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(refused(&at, &e)),
            }
        }
    }

    fn folder(&self) -> PathBuf {
        self.at.join("files")
    }

    /// Tries whether the files of `plan` could be written there.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] with what the disk would not keep, and what gets past it.
    pub(super) fn tried(&self, plan: &Plan, filesystem: &dyn Filesystem) -> Result<(), Stop> {
        let entries = plan.source.entries.iter().enumerate().map(|(k, entry)| match &entry.content {
            Content::File { executable, .. } => Name::File(File { path: entry.path.clone(), link: format!("{k}"), document: format!("{k}"), version: None, executable: executable.then(|| format!("{k}x")) }),
            Content::Symlink { target } => Name::Symlink(Symlink { path: entry.path.clone(), link: format!("{k}"), target: target.clone() }),
        });
        tried(&Names::over(entries), &self.folder(), filesystem).map_err(|(said, paths)| {
            let at = shown(self.at.parent().unwrap_or(&self.at).as_os_str().as_encoded_bytes());
            let mut lines = vec!["Nothing was sent: before the project has its state its files are written back out of the board into a folder of their own, and the disk there could not hold them as they are.".to_string()];
            lines.extend(Some(said).filter(|said| !said.is_empty()));
            lines.extend(paths.iter().map(|path| format!("  {}: {}", plan.struck().over(&shown(path.path.as_bytes())), path.why)));
            lines.push(format!(
                "That folder was at {at}{}. `--proof <folder>` names a folder on another disk, one that tells upper from lower case, say. The other way is a change of the names by a commit, or an `--exclude`.",
                if self.named { ", as the line has it" } else { ", among the system's temporary files" }
            ));
            Stop::Refused { said: lines, then: Then::Nothing }
        })
    }

    /// Writes the state that `names` would be out of `board` as a stranger reads it,
    /// and holds every path, mode and byte to `plan`'s source.
    ///
    /// # Errors
    ///
    /// [`Stop::Mismatched`] with each path that differs; what fails of a read or of
    /// the disk.
    fn holds(&self, board: &Board, tree: &str, names: &[String], plan: &Plan, filesystem: &dyn Filesystem) -> Result<(), Stop> {
        let answer = prove(board, None, tree, names, &self.folder(), filesystem);
        if !matches!(answer.ending, Written::Done | Written::Unchanged) {
            let why = answer.said.join(" ");
            return Err(match answer.halt {
                Some(halt) if answer.out_of_reach => Stop::Lost(halt),
                _ => Stop::NotRead(format!("the files were not written back out of the board whole: {why}")),
            });
        }
        let differs = differing(&self.folder(), plan).map_err(|e| Stop::Failed(format!("the files that were written back at {} do not read: {e}", self.folder().display())))?;
        if differs.is_empty() { Ok(()) } else { Err(Stop::Mismatched { files: differs, stands: true }) }
    }
}

impl Drop for Proof {
    fn drop(&mut self) {
        // It stands by itself, under a name that nothing else has.
        let _ = fs::remove_dir_all(&self.at);
    }
}

impl Run<'_> {
    /// Proves the import: writes the files of the state that `names` would be into
    /// the folder of the proof, and holds them to the source.
    pub(super) fn proves(&mut self, proof: &Proof, tree: &str, names: &[String], plan: &Plan) -> Result<(), Stop> {
        self.goes_on()?;
        match proof.holds(self.board, tree, names, plan, self.filesystem) {
            // What a second writing does not find again may lie in the first alone.
            Err(Stop::Mismatched { files, .. }) => {
                let again = Proof::made(self.wanted.proof.as_deref())?;
                let stands = matches!(again.holds(self.board, tree, names, plan, self.filesystem), Err(Stop::Mismatched { .. }));
                Err(Stop::Mismatched { files, stands })
            }
            proven => proven,
        }?;
        self.goes_on()
    }
}

/// Returns each path at which the folder `at` is not the source of `plan`.
fn differing(at: &Path, plan: &Plan) -> io::Result<Vec<String>> {
    let mut differs: BTreeSet<String> = BTreeSet::new();
    let mut held: BTreeSet<Vec<u8>> = BTreeSet::new();
    listed(at, at, &mut held)?;
    for (k, entry) in plan.source.entries.iter().enumerate() {
        let path = at.join(OsStr::from_bytes(entry.path.as_bytes()));
        let same = held.remove(entry.path.as_bytes())
            && match &entry.content {
                Content::Symlink { target } => fs::read_link(&path).is_ok_and(|now| now.as_os_str().as_bytes() == target),
                Content::File { executable, reading, .. } => {
                    let mut hash = blake3::Hasher::new();
                    let seen = fs::symlink_metadata(&path)?;
                    let size = if seen.is_file() { io::copy(&mut fs::File::open(&path)?, &mut hash)? } else { u64::MAX };
                    size == reading.cell.size && *hash.finalize().as_bytes() == reading.cell.hash && (seen.permissions().mode() & 0o100 != 0) == *executable
                }
            };
        if !same {
            differs.insert(plan.told_path(k));
        }
    }
    differs.extend(held.iter().map(|path| shown(path)));
    Ok(differs.into_iter().collect())
}

/// Takes every file and symlink beneath `at` into `held`, by its path from `top`.
fn listed(top: &Path, at: &Path, held: &mut BTreeSet<Vec<u8>>) -> io::Result<()> {
    for entry in fs::read_dir(at)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            listed(top, &path, held)?;
        } else if let Ok(within) = path.strip_prefix(top) {
            held.insert(within.as_os_str().as_bytes().to_vec());
        }
    }
    Ok(())
}
