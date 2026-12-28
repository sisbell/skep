//! The second read of a source, and the sending of what goes by the upload.
//!
//! **Why each file is read again** (TREE-RECORD-1023). A plan keeps no file: it
//! holds what one reading of each gave. So whatever is written on a board is
//! read a second time, and held to the hash and the size that the plan has of
//! it; a commit's object is held to its id besides. A file that is another by
//! then is named, and nothing of it is sent: what a person was shown is what is
//! brought in, or nothing is. Git's id of a file is no such measure, since two
//! files can be made that have one (TREE-RECORD-1022).
//!
//! **What git's index said is not asked of the disk** (TREE-RECORD-1029,
//! TREE-RECORD-1030): where a repository trusts no mode bit, or writes its
//! symlinks as small files, neither tells that a file changed.
//!
//! **Nothing of a tree stands while files are sent** (TREE-RECORD-1367). A send
//! that is refused leaves the files sent before it, under a lease of the
//! board's, and no more: a second start finds them by its deposit read and
//! sends what is left.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use skep_cell::Cell;
use skep_git::Repository;

use super::ended::Then;
use super::{first_line, Lies, Run, Seat, Sent, Stop};
use crate::media::upload::{deposits, Deposit, Deposits, SendFault, Sender, Why};
use crate::media::Patience;
use crate::tree::plan::Plan;
use crate::tree::record;
use crate::tree::source::class::{blob_id, Rule};
use crate::tree::source::folder::{self, Recorded};
use crate::tree::source::{shown, Content, Entry, Origin, Source, Stat};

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

    fn changed(entry: &Entry) -> Stop {
        Stop::Changed(vec![entry.path.clone()])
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
        match &self.source.origin {
            Origin::Folder(folder) => {
                for k in which {
                    let bytes = whole(&Again::at(&folder.real, &entries[*k]), &entries[*k]).filter(|bytes| is_the_plans(bytes, &entries[*k])).ok_or_else(|| Again::changed(&entries[*k]))?;
                    take(*k, bytes)?;
                }
            }
            Origin::Commit(read) => {
                if which.is_empty() {
                    return Ok(());
                }
                let failed = |failure: skep_git::Error| Stop::Failed(failure.to_string());
                let ids: Vec<&str> = which.iter().map(|k| entries[*k].id.as_deref().unwrap_or_default()).collect();
                // Each was read whole to make the plan, so none is too long.
                let answers = Repository::at(&read.root).objects(ids, u64::MAX).map_err(failed)?;
                for (k, answer) in which.iter().zip(answers) {
                    let entry = &entries[*k];
                    let skep_git::Answer::Object(object) = answer.map_err(failed)? else { return Err(Again::changed(entry)) };
                    let is_its_ids = self.source.format.is_none_or(|format| Some(blob_id(format, &object.bytes)) == entry.id);
                    if !is_its_ids || !is_the_plans(&object.bytes, entry) {
                        return Err(Again::changed(entry));
                    }
                    take(*k, object.bytes)?;
                }
            }
        }
        Ok(())
    }

    /// Looks again at the file or the symlink at `k`, and reads it again where
    /// its figures moved. A commit's is what its id says.
    ///
    /// # Errors
    ///
    /// [`Stop::Changed`] where it is another, or gone.
    pub(super) fn stands_as_read(&self, k: usize) -> Result<(), Stop> {
        let entry = &self.source.entries[k];
        if self.differs(entry) { Err(Again::changed(entry)) } else { Ok(()) }
    }

    /// Looks so at every file of a folder, just before the first write.
    ///
    /// # Errors
    ///
    /// [`Stop::Changed`] with every file that is another, or gone.
    pub(super) fn unmoved(&self) -> Result<(), Stop> {
        let changed: Vec<String> = self.source.entries.iter().filter(|entry| self.differs(entry)).map(|entry| entry.path.clone()).collect();
        if changed.is_empty() { Ok(()) } else { Err(Stop::Changed(changed)) }
    }

    /// Lists a folder once more by `rule`, just before the first write, and
    /// reads nothing of it: a file that has come since the plan read it, and a
    /// line of an ignore file that has, change what comes in as a file that
    /// changed does (TREE-RECORD-1865). What is left out may come and go.
    ///
    /// # Errors
    ///
    /// [`Stop::Changed`] with every path that has come or gone, or with the
    /// folder where it does not list any more: the checks made again say why.
    pub(super) fn lists_the_same(&self, rule: &Rule) -> Result<(), Stop> {
        let Origin::Folder(folder) = &self.source.origin else { return Ok(()) };
        let recorded = Recorded { paths: BTreeSet::new(), within: &record::within };
        let Ok(now) = folder::listed(&folder.real, rule, &recorded) else {
            return Err(Stop::Changed(vec![folder.real.to_string_lossy().into_owned()]));
        };
        let moved: Vec<String> = now.symmetric_difference(&folder.came).map(|path| String::from_utf8_lossy(path).into_owned()).collect();
        if moved.is_empty() { Ok(()) } else { Err(Stop::Changed(moved)) }
    }

    fn differs(&self, entry: &Entry) -> bool {
        let Origin::Folder(folder) = &self.source.origin else { return false };
        let path = Again::at(&folder.real, entry);
        let same = fs::symlink_metadata(&path).is_ok_and(|now| entry.seen.is_some_and(|seen| seen.stat == stat_of(&now)));
        !same && !is_as_read(&path, entry)
    }
}

fn stat_of(seen: &fs::Metadata) -> Stat {
    Stat { size: seen.size(), modified: (seen.mtime(), seen.mtime_nsec()), changed: (seen.ctime(), seen.ctime_nsec()) }
}

/// Returns whether `bytes` are those that the plan read at `entry`.
fn is_the_plans(bytes: &[u8], entry: &Entry) -> bool {
    match &entry.content {
        Content::File { reading, .. } => bytes.len() as u64 == reading.cell.size && blake3::hash(bytes).as_bytes() == &reading.cell.hash,
        Content::Symlink { target } => bytes == target,
    }
}

/// Returns whether what stands at `path` is what the plan read there.
fn is_as_read(path: &std::path::Path, entry: &Entry) -> bool {
    let by_index = entry.seen.is_some_and(|seen| seen.by_index);
    match &entry.content {
        // A small file stands for it where the repository writes them so.
        Content::Symlink { target } if by_index && fs::symlink_metadata(path).is_ok_and(|seen| seen.is_file()) => fs::read(path).is_ok_and(|now| now == *target),
        Content::Symlink { target } => fs::read_link(path).is_ok_and(|now| now.as_os_str().as_bytes() == target),
        Content::File { .. } => whole(path, entry).is_some_and(|bytes| is_the_plans(&bytes, entry)),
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
    let runs = entry.seen.is_some_and(|seen| seen.by_index) || (seen.mode() & 0o100 != 0) == executable;
    if !seen.is_file() || seen.len() != entry.size() || !runs {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(entry.size()).ok()?);
    // One byte past its size tells a file that grew.
    let read: io::Result<usize> = file.take(entry.size() + 1).read_to_end(&mut bytes);
    (read.ok()? as u64 == entry.size()).then_some(bytes)
}

// ── the sending ───────────────────────────────────────────────────────────

/// A file on its way to the board, which ends where the run is interrupted.
struct Interruptible<'s> {
    bytes: Cursor<Vec<u8>>,
    seat: &'s dyn Seat,
}

impl Interruptible<'_> {
    fn goes_on(&self) -> io::Result<()> {
        if self.seat.interrupted() { Err(io::Error::other("the run was interrupted")) } else { Ok(()) }
    }
}

impl Read for Interruptible<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.goes_on()?;
        self.bytes.read(buf)
    }
}

impl Seek for Interruptible<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.goes_on()?;
        self.bytes.seek(to)
    }
}

/// How often a file is sent again whose store failed under it.
const SENT_AGAIN: u32 = 3;

impl Run<'_> {
    /// Sends every content of the plan's that goes by the upload and is not on
    /// the board: neither under a lease that the plan's deposit read lists,
    /// nor in a record of the same source.
    ///
    /// A content that several paths share goes once. What is on the board and
    /// placed by nothing yet stands in the answer from here on, till its cell
    /// is written; what an earlier plan of this run sent, and this one has no
    /// use for, stands there too.
    ///
    /// # Errors
    ///
    /// [`Stop::Board`] naming the file that the board refused, with nothing
    /// of a tree written; [`Stop::Changed`]; what fails of a request.
    pub(super) fn send_files(&mut self, plan: &Plan) -> Result<(), Stop> {
        let entries = &plan.source.entries;
        let mut seen = plan.ground.stored.clone();
        let contents: Vec<usize> = (0..entries.len()).filter(|k| uploaded(&entries[*k]).is_some_and(|cell| seen.insert((cell.hash, cell.size)))).collect();
        if contents.is_empty() {
            return Ok(());
        }
        let leased = |deposits: Option<&Deposits>, k: usize| uploaded(&entries[k]).and_then(|cell| deposits?.find(cell)).map(|deposit| deposit.expires);
        let before = plan.told.deposits.as_ref().ok();
        let to_send: Vec<usize> = contents.iter().copied().filter(|k| leased(before, *k).is_none()).collect();
        let (mut done, mut trying) = (BTreeSet::new(), None);
        let sent = self.send_each(plan, &to_send, &mut done, &mut trying);
        // What stands is read once, after the last send, or the one that
        // failed: when each lapses is the board's to say, and whether it has
        // the one whose sending got no answer.
        let after = if done.is_empty() && trying.is_none() { None } else { deposits(self.board, Some(self.token)).ok() };
        let not_heard = after.is_none() && sent.as_ref().is_err_and(|stop| matches!(stop, Stop::Interrupted) || stop.is_unanswered() && !matches!(stop, Stop::Busy(_)));
        let standing = |k: &usize| {
            let expires = leased(after.as_ref().or(before), *k).or_else(|| leased(before, *k));
            let content = uploaded(&entries[*k]).map(|cell| (cell.hash, cell.size))?;
            let lies = if trying == Some(*k) && expires.is_none() { Lies::PerhapsSent } else { Lies::Unplaced };
            let is_told = expires.is_some() || done.contains(k) || trying == Some(*k) && not_heard;
            is_told.then(|| Sent { path: entries[*k].path.clone(), size: content.1, expires, lies, content })
        };
        let now: Vec<Sent> = contents.iter().filter_map(standing).collect();
        self.placed_before = before.map(|before| placed_of(before, |_| false));
        self.sent_now.extend(done.iter().filter_map(|k| uploaded(&entries[*k])).map(|cell| (cell.hash, cell.size)));
        self.sent_any |= !done.is_empty() || trying.is_some() && !matches!(sent, Err(Stop::SessionEnded));
        self.answer.sent.retain(|sent| now.iter().all(|now| now.content != sent.content));
        self.answer.sent.extend(now);
        sent
    }

    /// Takes each stored file whose cell stands in the first `reach` positions of the
    /// record for placed: nothing lists it as sent and not yet placed any more.
    pub(super) fn placed_upto(&mut self, plan: &Plan, reach: u64) {
        let by_then = plan.source.entries.iter().zip(&plan.words.entries).filter(|(_, words)| words.content.end <= reach).filter_map(|(entry, _)| uploaded(entry));
        self.answer.placed.extend(by_then.map(|cell| (cell.hash, cell.size)));
        let placed = &self.answer.placed;
        self.answer.sent.retain(|sent| !placed.contains(&sent.content));
    }

    /// Says of each stored file whose cell stands in the first `reach` positions of the
    /// record, and which is not placed yet, that a write with no verdict was to
    /// place it.
    pub(super) fn perhaps_placed(&mut self, plan: &Plan, reach: u64) {
        let ends = |path: &str| plan.source.entries.iter().position(|entry| entry.path == path).map(|k| plan.words.entries[k].content.end);
        self.answer.sent.iter_mut().filter(|sent| ends(&sent.path).is_some_and(|end| end <= reach)).for_each(|sent| sent.lies = Lies::PerhapsPlaced);
    }

    /// Says of each file that the answer lists as not yet placed whether a record of
    /// another tree of the account may name it: such a one is there for good, and no
    /// lease of it counts any more (MEDIA-1369).
    ///
    /// The board lists such a file while its lease lasts, and its own sum of what is
    /// not placed says how many bytes of the listed ones are. Which they are only the
    /// records of the other trees would say, whole, and a run that failed is not held
    /// up for those. So a file is taken for not placed where the sum alone says it: it
    /// is larger than all that is placed, or this run sent it and the sum of what is
    /// placed did not move. Of any other it is said that this was not looked at. Where
    /// the sum does not read, nothing more is said.
    pub(super) fn asks_whether_others_name_one(&mut self) {
        if !self.answer.sent.iter().any(|sent| sent.lies == Lies::Unplaced && sent.expires.is_some()) {
            return;
        }
        let Ok(now) = deposits(self.board, Some(self.token)) else { return };
        let own = |deposit: &Deposit| self.answer.placed.contains(&(deposit.hash, deposit.size));
        let placed = placed_of(&now, own);
        let as_before = self.placed_before.is_some_and(|before| placed <= before);
        let sent_now = &self.sent_now;
        let perhaps = |sent: &Sent| sent.lies == Lies::Unplaced && sent.size <= placed && !(as_before && sent_now.contains(&sent.content));
        self.answer.sent.iter_mut().filter(|sent| perhaps(sent)).for_each(|sent| sent.lies = Lies::PerhapsAnothers);
    }

    /// Sends the files at `to_send`: each that the board took goes to `done`,
    /// and `trying` holds the one whose sending came to no end.
    fn send_each(&mut self, plan: &Plan, to_send: &[usize], done: &mut BTreeSet<usize>, trying: &mut Option<usize>) -> Result<(), Stop> {
        if to_send.is_empty() {
            return Ok(());
        }
        let entries = &plan.source.entries;
        let sender = Sender::new(self.board, self.token).map_err(|fault| match fault {
            SendFault::Closed => Stop::Board("this board takes no uploads any more, and nothing was sent".to_string()),
            fault => not_sent(fault, "the files that go by the upload"),
        })?;
        let sender = sender.with_patience(Patience::of_an_act());
        let of = to_send.len() as u64;
        Again::of(&plan.source).each(to_send, |k, bytes| {
            self.goes_on()?;
            let length = bytes.len() as u64;
            let mut source = Interruptible { bytes: Cursor::new(bytes), seat: &*self.seat };
            let mut pauses = crate::board::PAUSES.iter().take(SENT_AGAIN as usize);
            *trying = Some(k);
            let cell = loop {
                match sender.send(&mut source, length) {
                    // The store failed under it, and kept nothing of it.
                    Err(SendFault::Refused(refusal)) if refusal.why == Why::BlobIo => match pauses.next() {
                        Some(pause) => std::thread::sleep(*pause),
                        None => return Err(Stop::Busy(format!("the board could not store {}: {refusal}", shown(entries[k].path.as_bytes())))),
                    },
                    Err(fault) if self.seat.interrupted() => {
                        // It was cut on its way, and so not taken.
                        if matches!(fault, SendFault::Source(_)) {
                            *trying = None;
                        }
                        return Err(Stop::Interrupted);
                    }
                    sent => break sent.map_err(|fault| not_sent(fault, &shown(entries[k].path.as_bytes())))?,
                }
            };
            if uploaded(&entries[k]) != Some(&cell) {
                return Err(Again::changed(&entries[k]));
            }
            *trying = None;
            done.insert(k);
            self.seat.sent(done.len() as u64, of);
            Ok(())
        })
    }
}

/// Returns how many bytes of the files that `deposits` lists a cell of the account's
/// names, those that `own` picks not counted.
fn placed_of(deposits: &Deposits, own: impl Fn(&Deposit) -> bool) -> u64 {
    let begun: u64 = deposits.uploads.iter().map(|open| open.offset).sum();
    let standing = || deposits.deposits.iter().filter(|deposit| !deposit.lapsed);
    let listed: u64 = standing().map(|deposit| deposit.size).sum();
    let owns: u64 = standing().filter(|deposit| own(deposit)).map(|deposit| deposit.size).sum();
    listed.saturating_sub(deposits.pending.saturating_sub(begun)).saturating_sub(owns)
}

/// Returns the stop of a send that failed, `what` being what it was of.
///
/// No hash of the file is told: it may hold a secret (TREE-RECORD-1955).
fn not_sent(fault: SendFault, what: &str) -> Stop {
    match fault {
        SendFault::Halt(halt) => Stop::halt(halt),
        SendFault::SessionEnded => Stop::SessionEnded,
        SendFault::StillBusy(refusal) => Stop::Busy(format!("the board did not take {what}: {refusal}")),
        SendFault::Differs { .. } => Stop::Board(format!("the board answered twice that it holds other bytes of {what} than were sent. Each counts against the account until its lease ends")),
        SendFault::Source(_) => Stop::Refused { said: vec![format!("{what} could not be read to its end.")], then: Then::Next(super::Next::Same) },
        // The board's word on one file, which stops the act before it begins.
        SendFault::Refused(refusal) => Stop::Board(format!("the board did not take {what}: {refusal}")),
        fault => Stop::Board(format!("the board did not take {what}: {}", first_line(&fault))),
    }
}
