//! The second read of a source, and the sending of what goes by the upload.
//!
//! **Why each file is read again** (TREE-RECORD-1023). A plan keeps no file: it
//! holds what one reading of each gave. So whatever is written on a board is
//! read a second time, and held to git's id of it that the plan has. A file
//! that is another by then is named, and nothing of it is sent: what a person
//! was shown is what is brought in, or nothing is.
//!
//! **Nothing of a tree stands while files are sent** (TREE-RECORD-1367). A send
//! that is refused leaves the files sent before it, under a lease of the
//! board's, and no more: a second start finds them by its deposit read and
//! sends what is left.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Cursor, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use skep_cell::Cell;
use skep_git::Repository;

use super::{first_line, Run, Sent, Stop, SESSION_ENDED};
use crate::media::upload::{deposits, Deposits, SendFault, Sender};
use crate::tree::plan::Plan;
use crate::tree::source::class::blob_id;
use crate::tree::source::{shown, Content, Entry, Origin, Source, Stat};

/// What tells one content from another: its hash and its size.
pub(super) type Held = ([u8; skep_cell::HASH_BYTES], u64);

/// Returns the content that goes by the upload at `entry`, where one does.
pub(super) fn uploaded(entry: &Entry) -> Option<&Cell> {
    match &entry.content {
        Content::File { upload: true, reading, .. } => Some(&reading.cell),
        _ => None,
    }
}

// ── the second read ───────────────────────────────────────────────────────

/// A source, to be read again.
pub(super) struct Again<'p> {
    source: &'p Source,
}

impl<'p> Again<'p> {
    pub(super) fn of(source: &'p Source) -> Again<'p> {
        Again { source }
    }

    fn at(folder: &std::path::Path, entry: &Entry) -> PathBuf {
        folder.join(std::ffi::OsStr::from_bytes(entry.path.as_bytes()))
    }

    /// Reads the files at `which`, places in the source's entries, and hands
    /// each one's bytes to `take`, in that order: one at a time is held.
    ///
    /// # Errors
    ///
    /// [`Stop::Changed`] with the first that is not what the plan read;
    /// whatever `take` gives; a repository that does not answer.
    pub(super) fn each(&self, which: &[usize], mut take: impl FnMut(usize, Vec<u8>) -> Result<(), Stop>) -> Result<(), Stop> {
        let entries = &self.source.entries;
        let held = |k: usize, bytes: Vec<u8>| if blob_id(self.source.format, &bytes) == entries[k].id { Ok(bytes) } else { Err(Stop::Changed(vec![entries[k].path.clone()])) };
        match &self.source.origin {
            Origin::Folder(folder) => {
                for k in which {
                    let bytes = whole(&Again::at(&folder.real, &entries[*k]), &entries[*k]).ok_or_else(|| Stop::Changed(vec![entries[*k].path.clone()]))?;
                    take(*k, held(*k, bytes)?)?;
                }
            }
            Origin::Commit(read) => {
                if which.is_empty() {
                    return Ok(());
                }
                let failed = |failure: skep_git::Error| Stop::Failed(failure.to_string());
                let ids: Vec<&str> = which.iter().map(|k| entries[*k].id.as_str()).collect();
                // Each was read whole to make the plan, so none is too long.
                let answers = Repository::at(&read.root).objects(ids, u64::MAX).map_err(failed)?;
                for (k, answer) in which.iter().zip(answers) {
                    let skep_git::Answer::Object(object) = answer.map_err(failed)? else {
                        return Err(Stop::Changed(vec![entries[*k].path.clone()]));
                    };
                    take(*k, held(*k, object.bytes)?)?;
                }
            }
        }
        Ok(())
    }

    /// Looks again at every file of a folder, just before the first write, and
    /// reads again each one whose figures moved.
    ///
    /// # Errors
    ///
    /// [`Stop::Changed`] with every file that is another, or gone.
    pub(super) fn unmoved(&self) -> Result<(), Stop> {
        let Origin::Folder(folder) = &self.source.origin else { return Ok(()) };
        let differs = |entry: &&Entry| {
            let path = Again::at(&folder.real, entry);
            let same = fs::symlink_metadata(&path).is_ok_and(|now| entry.seen.is_some_and(|seen| seen.stat == stat_of(&now)));
            !same && !is_as_read(&path, entry, self.source)
        };
        let changed: Vec<String> = self.source.entries.iter().filter(differs).map(|entry| entry.path.clone()).collect();
        if changed.is_empty() { Ok(()) } else { Err(Stop::Changed(changed)) }
    }
}

fn stat_of(seen: &fs::Metadata) -> Stat {
    Stat { size: seen.size(), modified: (seen.mtime(), seen.mtime_nsec()), changed: (seen.ctime(), seen.ctime_nsec()) }
}

/// Returns whether what stands at `path` is what the plan read there.
fn is_as_read(path: &std::path::Path, entry: &Entry, source: &Source) -> bool {
    match &entry.content {
        Content::Symlink { target } => fs::read_link(path).is_ok_and(|now| now.as_os_str().as_bytes() == target),
        Content::File { .. } => whole(path, entry).is_some_and(|bytes| blob_id(source.format, &bytes) == entry.id),
    }
}

/// Reads the file at `path` whole; `None` where it is not of the kind, the
/// size and the mode the plan has, or does not read.
fn whole(path: &std::path::Path, entry: &Entry) -> Option<Vec<u8>> {
    let Content::File { executable, .. } = entry.content else { return None };
    // A symlink put at the name since is not followed.
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let seen = file.metadata().ok()?;
    if !seen.is_file() || seen.len() != entry.size() || (seen.mode() & 0o100 != 0) != executable {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(entry.size()).ok()?);
    // One byte past its size tells a file that grew.
    let read: io::Result<usize> = file.take(entry.size() + 1).read_to_end(&mut bytes);
    (read.ok()? as u64 == entry.size()).then_some(bytes)
}

// ── the sending ───────────────────────────────────────────────────────────

impl Run<'_> {
    /// Sends every content of the plan's that goes by the upload and is not on
    /// the board: neither under a lease that the plan's deposit read lists,
    /// nor among `placed`, the cells the record holds already.
    ///
    /// A content that several paths share goes once. What is on the board and
    /// placed by nothing yet stands in the answer from here on, till its cell
    /// is written.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] naming the file that the board refused, with nothing
    /// of a tree written; [`Stop::Changed`]; what fails of a request.
    pub(super) fn send_files(&mut self, plan: &Plan, placed: &BTreeSet<Held>) -> Result<(), Stop> {
        let mut seen: BTreeSet<Held> = placed.clone();
        let contents: Vec<usize> = plan.source.entries.iter().enumerate().filter(|(_, entry)| uploaded(entry).is_some_and(|cell| seen.insert((cell.hash, cell.size)))).map(|(k, _)| k).collect();
        if contents.is_empty() {
            return Ok(());
        }
        let leased = |deposits: Option<&Deposits>, k: usize| uploaded(&plan.source.entries[k]).and_then(|cell| deposits?.find(cell)).map(|deposit| deposit.expires);
        let before = plan.told.deposits.as_ref().ok();
        let to_send: Vec<usize> = contents.iter().copied().filter(|k| leased(before, *k).is_none()).collect();
        let mut done = BTreeSet::new();
        let sent = self.send_each(plan, &to_send, &mut done);
        // What stands is read once, after the last send, or the one that
        // failed: when each lapses is the board's to say.
        let after = if done.is_empty() { None } else { deposits(self.board, Some(self.token)).ok() };
        let standing = |k: &usize| {
            let expires = leased(after.as_ref().or(before), *k).or_else(|| leased(before, *k));
            (expires.is_some() || done.contains(k)).then(|| Sent { path: plan.source.entries[*k].path.clone(), size: plan.source.entries[*k].size(), expires })
        };
        self.answer.sent = contents.iter().filter_map(standing).collect();
        sent
    }

    fn send_each(&mut self, plan: &Plan, to_send: &[usize], done: &mut BTreeSet<usize>) -> Result<(), Stop> {
        if to_send.is_empty() {
            return Ok(());
        }
        let entries = &plan.source.entries;
        let sender = Sender::new(self.board, self.token).map_err(|fault| match fault {
            SendFault::Closed => Stop::refused("This board takes no uploads any more. Nothing was sent."),
            fault => not_sent(fault, "the files that go by the upload"),
        })?;
        let of = to_send.len() as u64;
        Again::of(&plan.source).each(to_send, |k, bytes| {
            let length = bytes.len() as u64;
            let cell = sender.send(&mut Cursor::new(bytes), length).map_err(|fault| not_sent(fault, &shown(entries[k].path.as_bytes())))?;
            if uploaded(&entries[k]) != Some(&cell) {
                return Err(Stop::Changed(vec![entries[k].path.clone()]));
            }
            done.insert(k);
            self.seat.sent(done.len() as u64, of);
            Ok(())
        })
    }
}

/// Returns the stop of a send that failed, `what` being what it was of.
fn not_sent(fault: SendFault, what: &str) -> Stop {
    match fault {
        SendFault::Halt(halt) => Stop::halt(halt),
        SendFault::SessionEnded => Stop::Failed(SESSION_ENDED.to_string()),
        // The board's word on one file, which stops the act before it begins.
        fault => Stop::refused(format!("The board did not take {what}: {}. No tree was made.", first_line(&fault))),
    }
}
