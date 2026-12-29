//! What the feed's files hold that is safe on the disk, asked at each landing.
//!
//! A landing — a checkpoint that has its name — gives up older checkpoints
//! and the journal below them, and with them the source a lost line of the
//! feed could be made from again. The feed's files are kept whole from
//! genesis (OPS-1242), so nothing goes before what stands on it here is
//! safe: the kernel asks first (`Kernel::ask_before_giving_up`), and this
//! file answers ([`Safety::needed_above`]).
//!
//! **Three of the six files are waited for**, each for what it alone holds
//! once the journal is gone:
//!
//! * `commits.log` — a position's time, hand, op, documents and terms;
//! * `feed-attest.log` — an entry's signature (SO-I5 (d));
//! * `feed-index.log` — which documents a BARE position touched, and so who
//!   may be shown it. A recorded position's stand in its own line of
//!   `commits.log`, so where no bare position lies above what is safe of the
//!   index, the index is neither waited for nor holds anything back.
//!
//! The other three are derived from these at any open. No line is waited for
//! at its write: a signed write waits for the journal alone, whose marker
//! holds its signature until a landing has waited here. So a loss of power
//! can take, of the writes since the last landing, the time, the hand and
//! the documents, which no other file holds (OPS-1245, OPS-1250); their rows
//! and their signatures come back from the journal, which no landing gave
//! up.
//!
//! **The answer** is the position through which every file holds all that it
//! is needed for, safely: the lowest of the files' own. What each file holds
//! is read under the feed's lock, with a handle on the file as it stands at
//! its name then — a rewrite puts another file there — and the waits are
//! made with that lock released, so no page, no `/health` and no write waits
//! for them, save the write whose own checkpoint this is.
//!
//! **A wait that fails is never made good by a later one** (`doubt.rs`).
//! What it was for is in doubt until it is written again: for the uptime
//! nothing above what was safe before is given up, and the next open writes
//! the file anew, its bytes copied through the twin, before it takes any of
//! it for safe ([`Safety::write_anew`]). A failed wait refuses no write and
//! halts nothing, whichever file it is: the journal holds what is in doubt.
//! Where the note that would tell the next open cannot be made, the file is
//! not waited for at all, and what it holds is held back until the note can
//! be made, which each landing tries again.

use std::fs::File;
use std::io;
use std::path::Path;
use std::time::Instant;

use parking_lot::Mutex;
use skep_util::notice::Class;

use super::super::doubt::Doubts;
use super::super::sidecar::{FeedPending, FileNow, IoCause, SIDECAR_FILE};
use super::super::Lines;
use super::attest::ATTEST_FILE;
use super::derived::INDEX_FILE;
use super::StoppedFile;

/// The files a landing waits for, in the order it waits.
pub(super) const WAITED_FOR: [&str; 3] = [SIDECAR_FILE, ATTEST_FILE, INDEX_FILE];

/// The feed as a landing reads it under the feed's lock.
pub(super) struct FeedNow {
    /// The files, in [`WAITED_FOR`]'s order.
    pub files: [FileNow; 3],
    /// What the walk behind the listener has yet to land, where anything.
    pub rebuilding: Option<FeedPending>,
}

/// One file's standing with the disk, this uptime.
#[derive(Clone, Debug, Default)]
struct Standing {
    /// The position through which what the file holds is safe.
    ///
    /// It is 0 before the first wait of the uptime that ended well: what an
    /// earlier uptime wrote and did not wait for is as unsafe as a new line.
    safe_through: u64,
    /// Whether the last landing could not wait for it, which has been said.
    not_waited: bool,
}

/// Why a landing may not give up all that its settings name.
///
/// Its `Display` is the clause the landing's line carries, ending on what
/// lets it go: the end of what it waits on, by itself, or the operator's act.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeldFor {
    /// The newest write's own lines are not written yet.
    ///
    /// The checkpoint is of a write that is still being recorded: one its
    /// writer made inside that write, or the thread's beside it.
    InHand,
    /// The feed is being rebuilt behind the listener.
    Rebuilding(FeedPending),
    /// The feed's rebuilding ended short of its landing, for the uptime.
    RebuildingEnded(FeedPending),
    /// A file takes no further line this uptime.
    Stopped(StoppedFile),
    /// A wait for a file failed, or its rewrite at the open did.
    InDoubt(FileInDoubt),
    /// A file could not be waited for at this landing.
    NotWaited {
        /// The file, by name.
        name: &'static str,
        /// The cause, in the OS's words.
        cause: String,
    },
}

/// A feed file whose last wait failed, with what of it is known safe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileInDoubt {
    /// The file, by name.
    pub name: &'static str,
    /// The position through which the file is known safe on the disk.
    pub safe_through: u64,
    /// The failure, in its own words.
    pub cause: String,
}

impl std::fmt::Display for HeldFor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeldFor::InHand => f.write_str(
                "the newest write's own lines are not written yet, and what is held goes once \
                 they are",
            ),
            HeldFor::Rebuilding(pending) => write!(
                f,
                "the change feed is still being rebuilt over {pending}, and what is held goes as \
                 that ends"
            ),
            HeldFor::RebuildingEnded(pending) => write!(
                f,
                "the change feed's rebuilding ended short of {pending}, and a restart takes it up \
                 again — restart soon"
            ),
            HeldFor::Stopped(StoppedFile { name, since }) => write!(
                f,
                "{name} takes no line since position {since}, and a restart makes it whole — \
                 clear its cause, then restart soon"
            ),
            HeldFor::InDoubt(FileInDoubt { name, safe_through, cause }) => write!(
                f,
                "{name} may lack on the disk what it holds above position {safe_through} \
                 ({cause}), and a restart writes it anew — clear the cause, then restart soon"
            ),
            HeldFor::NotWaited { name, cause } => write!(
                f,
                "{name} could not be waited for ({cause}), and the next landing tries again"
            ),
        }
    }
}

/// The feed's files' standing with the disk, and the landings' waits.
///
/// Its own lock, never the feed's: a landing holds it for as long as the
/// disk takes, and the kernel's checkpoint mutex around it, so two landings
/// never wait at once.
pub(super) struct Safety {
    lines: Lines,
    /// What failed waits left in doubt, the walk's rewrites' among them.
    pub(super) doubts: Doubts,
    state: Mutex<State>,
    /// The test seams' waits: which fail, and what each made safe.
    #[cfg(any(test, feature = "test-hooks"))]
    seam: Mutex<Seam>,
    /// The test seam's hold on a wait ([`super::SyncHold`]).
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) hold: super::SyncHold,
}

#[derive(Default)]
struct State {
    /// In [`WAITED_FOR`]'s order.
    files: [Standing; 3],
    /// Why the last landing's answer lay below its own base; empty where not.
    held_for: Vec<HeldFor>,
}

/// The test seams of the waits.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Default)]
struct Seam {
    /// The files whose waits fail: once, or for good.
    failing: Vec<(&'static str, bool)>,
    /// What each file's last wait that ended well made safe.
    made_safe: Vec<(&'static str, MadeSafe)>,
}

/// What a wait that ended well made safe of a file (a test seam).
///
/// The file is told by its inode, since a rewrite puts another at its name:
/// what a wait made safe of the one is nothing of the other.
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MadeSafe {
    /// The file waited for.
    pub inode: u64,
    /// Its length as the wait began.
    pub bytes: u64,
}

impl Safety {
    /// Returns the standing at an open: nothing safe, nothing in doubt.
    pub(super) fn new(dir: &Path, lines: &Lines) -> Safety {
        Safety {
            lines: lines.clone(),
            doubts: Doubts::new(dir),
            state: Mutex::default(),
            #[cfg(any(test, feature = "test-hooks"))]
            seam: Mutex::default(),
            #[cfg(any(test, feature = "test-hooks"))]
            hold: super::SyncHold::new(),
        }
    }

    /// Writes `name` anew at an open where a wait for it may have failed.
    ///
    /// It runs before the open takes a line and only where the note stands
    /// ([`Doubts::stood_at_the_open`]): `rewrite` copies the file's bytes to
    /// a new one, synced and renamed over it, and answers how many. The note
    /// goes once that is done, and the open says it ([`WrittenAnewLine`]).
    /// Where the rewrite fails the board opens all the same, a feed file's
    /// loss being no outage: the note stays, the file is in doubt for the
    /// uptime, and the line says so ([`NotWrittenAnewLine`]).
    ///
    /// # Errors
    ///
    /// The outer failure `rewrite` answers: the file's own handle could not
    /// be opened again, so that no line could be written to it.
    pub(super) fn write_anew(
        &self,
        name: &'static str,
        rewrite: impl FnOnce() -> io::Result<Result<u64, io::Error>>,
    ) -> io::Result<()> {
        if !self.doubts.stood_at_the_open(name) {
            return Ok(());
        }
        let started = Instant::now();
        match rewrite()? {
            Ok(bytes) => {
                self.doubts.end(name, None);
                let elapsed_ms = started.elapsed().as_millis();
                self.lines.say(Class::Open, WrittenAnewLine { name, bytes, elapsed_ms });
            }
            Err(error) => {
                self.lines.say(Class::Failure, NotWrittenAnewLine { name, error: &error });
                self.doubts.end(name, Some(&error));
            }
        }
        Ok(())
    }

    /// Waits for the files, and answers the position nothing at or below is needed of.
    ///
    /// It is a landing's question (`Kernel::ask_before_giving_up`), `landed`
    /// the position its base embodies and `now` the feed as read under its
    /// lock. Each file that holds a line it is needed for and that no wait
    /// has made safe is waited for; one in doubt is not, since no wait would
    /// answer for it. The answer is the lowest position a file is safe
    /// through, of the files needed past it. What kept it below `landed` is
    /// kept for the landing's line ([`Safety::held_for`]).
    pub(super) fn needed_above(&self, now: FeedNow, landed: u64) -> u64 {
        let FeedNow { files, rebuilding } = now;
        let mut state = self.state.lock();
        let mut answer = u64::MAX;
        let mut held_for: Vec<HeldFor> = Vec::new();
        for (i, file) in files.into_iter().enumerate() {
            let name = WAITED_FOR[i];
            let standing = &mut state.files[i];
            let owed = |safe: u64| file.needed_through.is_some_and(|needed| needed > safe);
            let mut refused = None;
            let unwaited = file.holds_through > standing.safe_through;
            if unwaited && owed(standing.safe_through) && self.doubts.of(name).is_none() {
                match self.wait(name, &file.handle) {
                    Waited::Safe => {
                        standing.safe_through = file.holds_through;
                        standing.not_waited = false;
                    }
                    Waited::Failed(error) => {
                        let safe_through = standing.safe_through;
                        let line = WaitFailedLine { name, landed, safe_through, error: &error };
                        self.lines.say(Class::Failure, line);
                    }
                    Waited::NotTried(error) => {
                        if !std::mem::replace(&mut standing.not_waited, true) {
                            let line = NotWaitedLine { name, landed, error: &error };
                            self.lines.say(Class::Failure, line);
                        }
                        refused = Some(IoCause(&error).to_string());
                    }
                }
            }
            if !owed(standing.safe_through) {
                continue;
            }
            answer = answer.min(standing.safe_through);
            if standing.safe_through >= landed {
                continue;
            }
            let why = if let Some(cause) = self.doubts.of(name) {
                HeldFor::InDoubt(FileInDoubt { name, safe_through: standing.safe_through, cause })
            } else if let Some(cause) = refused {
                HeldFor::NotWaited { name, cause }
            } else if let Some(since) = file.stopped {
                HeldFor::Stopped(StoppedFile { name, since })
            } else if let Some(pending) = rebuilding {
                HeldFor::Rebuilding(pending)
            } else {
                HeldFor::InHand
            };
            if !held_for.contains(&why) {
                held_for.push(why);
            }
        }
        state.held_for = held_for;
        answer
    }

    /// Returns why the last landing's answer lay below its own base.
    ///
    /// Empty where every position it embodied was safe. The kernel says
    /// whether anything was held back for it (`Kernel::last_held_back`): a
    /// base of an older landing may already lie at or below the answer.
    pub(super) fn held_for(&self) -> Vec<HeldFor> {
        self.state.lock().held_for.clone()
    }

    /// Returns the files in doubt, for the standing line.
    pub(super) fn in_doubt(&self) -> Vec<FileInDoubt> {
        let state = self.state.lock();
        WAITED_FOR
            .into_iter()
            .zip(&state.files)
            .filter_map(|(name, standing)| {
                let cause = self.doubts.of(name)?;
                Some(FileInDoubt { name, safe_through: standing.safe_through, cause })
            })
            .collect()
    }

    /// Waits for one file, its note made before and removed after.
    fn wait(&self, name: &'static str, handle: &io::Result<File>) -> Waited {
        let handle = match handle {
            Ok(handle) => handle,
            Err(e) => return Waited::NotTried(io::Error::new(e.kind(), e.to_string())),
        };
        if let Err(e) = self.doubts.begin(name) {
            return Waited::NotTried(e);
        }
        #[cfg(any(test, feature = "test-hooks"))]
        let made = {
            self.hold.park();
            if self.fails_now(name) {
                let refused = io::Error::other("test seam: the wait refused");
                self.doubts.end(name, Some(&refused));
                return Waited::Failed(refused);
            }
            made_safe_of(handle)
        };
        if let Err(e) = handle.sync_data() {
            self.doubts.end(name, Some(&e));
            return Waited::Failed(e);
        }
        #[cfg(any(test, feature = "test-hooks"))]
        {
            let mut seam = self.seam.lock();
            seam.made_safe.retain(|(file, _)| *file != name);
            seam.made_safe.extend(made.map(|made| (name, made)));
        }
        self.doubts.end(name, None);
        Waited::Safe
    }

    /// The test seam: fails the next wait for `name`, or each from here on.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) fn fail_waits(&self, name: &str, for_good: bool) {
        let mut seam = self.seam.lock();
        seam.failing.retain(|(file, _)| *file != name);
        seam.failing.push((WAITED_FOR[place_of(name)], for_good));
    }

    /// Returns whether the seam fails this wait, disarming one armed for once.
    #[cfg(any(test, feature = "test-hooks"))]
    fn fails_now(&self, name: &str) -> bool {
        let mut seam = self.seam.lock();
        let armed = seam.failing.iter().find(|(file, _)| *file == name).copied();
        if let Some((_, false)) = armed {
            seam.failing.retain(|(file, _)| *file != name);
        }
        armed.is_some()
    }

    /// The test seam: what the last wait that ended well made safe of `name`.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) fn made_safe(&self, name: &str) -> Option<MadeSafe> {
        self.seam.lock().made_safe.iter().find(|(file, _)| *file == name).map(|(_, made)| *made)
    }
}

/// How one wait ended.
enum Waited {
    /// It ended well: what the file held as it began is on the disk.
    Safe,
    /// The OS refused it: what the file held may not be on the disk.
    Failed(io::Error),
    /// It was not made: the handle or the note was refused.
    NotTried(io::Error),
}

/// Returns `name`'s place in [`WAITED_FOR`].
///
/// # Panics
///
/// Panics where `name` is no file of it, which is the caller's bug.
#[cfg(any(test, feature = "test-hooks"))]
fn place_of(name: &str) -> usize {
    WAITED_FOR.iter().position(|file| *file == name).expect("a file a landing waits for")
}

/// Returns what stands in the file behind `handle` now, by inode and length.
#[cfg(any(test, feature = "test-hooks"))]
fn made_safe_of(handle: &File) -> Option<MadeSafe> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = handle.metadata().ok()?;
        Some(MadeSafe { inode: meta.ino(), bytes: meta.len() })
    }
    #[cfg(not(unix))]
    {
        let meta = handle.metadata().ok()?;
        Some(MadeSafe { inode: 0, bytes: meta.len() })
    }
}

/// A landing's wait for a file that failed, and what it costs.
///
/// The words: `{file}: the wait for the disk at the landing at position {s}
/// failed: {cause}; what the file holds above position {p} may not be on the
/// disk, whatever a later wait answers; no write is refused for it, and the
/// journal it can be made from again is held back and grows until a
/// restart, whose open writes the file anew — restart soon`, then the act
/// owed before that restart ([`IoCause::before_the_restart`]). A pure value,
/// pinned by `to_string()`; emitted under `Class::Failure`, once a file an
/// uptime, since a file in doubt is not waited for again.
struct WaitFailedLine<'a> {
    name: &'static str,
    landed: u64,
    safe_through: u64,
    error: &'a io::Error,
}

impl std::fmt::Display for WaitFailedLine<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cause = IoCause(self.error);
        write!(
            f,
            "{}: the wait for the disk at the landing at position {} failed: {cause}; what the \
             file holds above position {} may not be on the disk, whatever a later wait answers; \
             no write is refused for it, and the journal it can be made from again is held back \
             and grows until a restart, whose open writes the file anew — restart soon{}",
            self.name,
            self.landed,
            self.safe_through,
            cause.before_the_restart()
        )
    }
}

/// A landing that could not wait for a file at all.
///
/// The words: `{file}: the landing at position {s} could not wait for the
/// disk: {cause}; it gave up nothing the file's lines could still be made
/// from, and the next landing tries again`. A pure value, pinned by
/// `to_string()`; emitted under `Class::Failure`, once until a landing could.
struct NotWaitedLine<'a> {
    name: &'static str,
    landed: u64,
    error: &'a io::Error,
}

impl std::fmt::Display for NotWaitedLine<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: the landing at position {} could not wait for the disk: {}; it gave up nothing \
             the file's lines could still be made from, and the next landing tries again",
            self.name,
            self.landed,
            IoCause(self.error)
        )
    }
}

/// A file written anew at an open, after a wait that failed or was cut short.
///
/// The words: `{file}: a wait for the disk failed or was cut short before
/// this start, so the file was written anew: {bytes} bytes, safe on the
/// disk, in {d} ms`. A pure value, pinned by `to_string()`; emitted under
/// `Class::Open`.
struct WrittenAnewLine {
    name: &'static str,
    bytes: u64,
    elapsed_ms: u128,
}

impl std::fmt::Display for WrittenAnewLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: a wait for the disk failed or was cut short before this start, so the file was \
             written anew: {} bytes, safe on the disk, in {} ms",
            self.name, self.bytes, self.elapsed_ms
        )
    }
}

/// A file that could not be written anew at an open.
///
/// The words: `{file}: a wait for the disk failed or was cut short before
/// this start, and the file could not be written anew: {cause}; what it
/// holds may not be on the disk; no write is refused for it, and the
/// journal it can be made from again is held back and grows until a
/// start that can write it — restart soon`, then the act owed before that
/// restart. A pure value, pinned by `to_string()`; emitted under
/// `Class::Failure`.
struct NotWrittenAnewLine<'a> {
    name: &'static str,
    error: &'a io::Error,
}

impl std::fmt::Display for NotWrittenAnewLine<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cause = IoCause(self.error);
        write!(
            f,
            "{}: a wait for the disk failed or was cut short before this start, and the file could \
             not be written anew: {cause}; what it holds may not be on the disk; no write is \
             refused for it, and the journal it can be made from again is held back and grows \
             until a start that can write it — restart soon{}",
            self.name,
            cause.before_the_restart()
        )
    }
}

#[cfg(test)]
mod tests;
