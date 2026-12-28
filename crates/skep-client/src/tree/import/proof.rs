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
//! killed then leaves none.
//!
//! **One that a kill left behind is taken away by the next import** that makes its own
//! at the same place ([`Proof::others_left`]): it holds a whole project's files, and
//! nobody else knows of it. Whether a run is at work in one is told by the lock that
//! each run holds on a file in its own, which the operating system lets go with the
//! run, however that ended. One with no such file is left, and said.
//!
//! **What is compared** is every path, mode and byte (TREE-RECORD-1618): each file
//! by the hash and the size that the plan's reading gave, each symlink by its
//! target, and that nothing else stands there. Nobody runs the project's own tests
//! from it: a record says nothing of how that is done.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::ended::Then;
use super::{Run, Stop};
use crate::board::Board;
use crate::tree::export::{prove, tried, Ending as Written};
use crate::tree::names::{Entry as Name, File as Named, Names, Symlink};
use crate::tree::plan::Plan;
use crate::tree::record::Filesystem;
use crate::tree::source::{shown, Content};

/// What the name of such a folder begins with.
const NAME: &str = "skep-proof";

/// The file in it that its run holds locked.
const HELD: &str = "held";

/// The folder of one run's proof. It goes with the run.
pub(super) struct Proof {
    /// Its own folder, which holds the one that is written.
    at: PathBuf,
    /// Whether the line named the place.
    named: bool,
    /// The lock on [`HELD`], which goes with this value.
    _held: File,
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
                Ok(()) => {
                    let held = File::create(at.join(HELD)).and_then(|held| held.lock().map(|()| held)).map_err(|e| refused(&at, &e))?;
                    return Ok(Proof { at, named: place.is_some(), _held: held });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(refused(&at, &e)),
            }
        }
    }

    /// Takes away each folder beside this one that a run left which ended with no word
    /// of its own, and says of each what became of it.
    ///
    /// What cannot be listed or looked at is passed over: it hinders no proof.
    pub(super) fn others_left(&self) -> Vec<String> {
        let (Some(within), Ok(own)) = (self.at.parent(), fs::symlink_metadata(&self.at)) else { return Vec::new() };
        let Ok(beside) = fs::read_dir(within) else { return Vec::new() };
        let mut said = Vec::new();
        for entry in beside.flatten() {
            let path = entry.path();
            // Only what a run of this person's made, by its name and by whose it is.
            let is_one = is_a_proofs(&entry.file_name()) && path != self.at && fs::symlink_metadata(&path).is_ok_and(|seen| seen.is_dir() && seen.uid() == own.uid());
            if !is_one {
                continue;
            }
            let at = shown(path.as_os_str().as_encoded_bytes());
            match File::open(path.join(HELD)).map(|held| held.try_lock().map(|()| held)) {
                // Held till the folder is gone, so that no other run takes it too.
                Ok(Ok(held)) => match fs::remove_dir_all(&path) {
                    Ok(()) => {
                        drop(held);
                        said.push(format!("An import that was killed had left a project's files at {at}, the folder that it proved them in. It is taken away."));
                    }
                    Err(e) => said.push(format!("An import that was killed left a project's files at {at}, the folder that it proved them in, and it could not be taken away: {e}. It can be deleted.")),
                },
                // A run is at work in it.
                Ok(Err(_)) => {}
                // One that its run is only just making has no such file yet.
                Err(_) if fs::symlink_metadata(&path).and_then(|seen| seen.modified()).ok().and_then(|made| made.elapsed().ok()).is_none_or(|age| age < JUST_MADE) => {}
                Err(_) => said.push(format!("A folder that an import proved a project in lies at {at}, with the project's files. Whether a run is at work in it is not known, so it was left. Once no import runs here it can be deleted.")),
            }
        }
        said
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
            Content::File { executable, .. } => Name::File(Named { path: entry.path.clone(), link: format!("{k}"), document: format!("{k}"), version: None, executable: executable.then(|| format!("{k}x")) }),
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

/// How long after it was made a folder with no lock's file in it may still be getting
/// one.
const JUST_MADE: Duration = Duration::from_secs(60);

/// Returns whether `name` is one that [`Proof::made`] gives: [`NAME`] and two numbers.
fn is_a_proofs(name: &OsStr) -> bool {
    let numbers = name.to_str().and_then(|name| name.strip_prefix(NAME)?.strip_prefix('-')?.split_once('-'));
    numbers.is_some_and(|(process, nth)| [process, nth].iter().all(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())))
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

#[cfg(test)]
mod tests {
    use super::*;

    /// THE FOLDER OF A RUN THAT WAS KILLED is taken away by the next, and said; one that
    /// a run is at work in is left with no word, and so is all else that lies there. One
    /// that nothing tells of is left and said.
    #[test]
    fn what_a_killed_run_left_is_taken_away_and_one_at_work_is_not() {
        let dir = tempfile::tempdir().expect("a folder");
        let place = |name: &str| dir.path().join(name);
        let makes = |name: &str, lock: bool| {
            fs::create_dir_all(place(name).join("files/src")).expect("a folder");
            fs::write(place(name).join("files/src/a.txt"), b"one\n").expect("a file");
            lock.then(|| File::create(place(name).join(HELD)).expect("its lock's file"))
        };
        drop(makes("skep-proof-71-0", true));
        let at_work = makes("skep-proof-72-3", true).expect("its lock's file");
        at_work.lock().expect("a run at work holds it");
        makes("skep-proof-73-0", false);
        let others = ["skep-proof-74", "skep-proof-x-1", "skep-proof-75-0x", "another"];
        others.iter().for_each(|name| drop(makes(name, true)));
        let old = std::time::SystemTime::now() - 2 * JUST_MADE;
        let ages = |name: &str| File::open(place(name)).and_then(|folder| folder.set_modified(old)).expect("its time");
        let of = |said: &[String], name: &str| said.iter().filter(|line| line.contains(&format!("{name},"))).cloned().collect::<Vec<String>>();

        let proof = Proof::made(Some(dir.path())).expect("a folder");
        let said = proof.others_left();
        assert_eq!(said.len(), 1, "one that is just being made has no lock yet: {said:?}");
        assert!(of(&said, "skep-proof-71-0")[0].contains("It is taken away") && !place("skep-proof-71-0").exists(), "{said:?}");
        ages("skep-proof-73-0");
        let said = proof.others_left();
        assert!(said.len() == 1 && of(&said, "skep-proof-73-0")[0].contains("it was left"), "{said:?}");
        for stands in ["skep-proof-72-3", "skep-proof-73-0"].iter().chain(&others) {
            assert!(place(stands).join("files/src/a.txt").exists(), "{stands}");
        }
        // Its own goes with it, and a second run leaves it while it stands.
        let beside = Proof::made(Some(dir.path())).expect("a folder");
        assert!(beside.others_left().iter().all(|line| line.contains("skep-proof-73-0")) && proof.at.exists());
        let own = proof.at.clone();
        drop(proof);
        assert!(!own.exists());
    }
}
