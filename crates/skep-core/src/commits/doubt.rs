//! What a failed wait leaves in doubt of a feed file, kept past a restart.
//!
//! **A wait that fails is never made good by a later one.** The system may
//! report a lost page once and then hold it for written: a second wait ends
//! well over bytes that never reached the disk, and so does the first wait
//! of a new process, which reads the lines from the system's memory and
//! finds them whole. So what a failed wait was for is in doubt until it is
//! written again: a landing gives up nothing it could be made from
//! (`feed/safe.rs`), for the rest of the uptime, and the next open writes
//! the file anew before it takes any of it for safe.
//!
//! **The note.** What an open must know of an earlier uptime is whether a
//! wait of it failed, and a disk that fails a wait may refuse the word of
//! it. So the word is written first: `{file}.unsafe` is made beside the file
//! before a wait for it and removed after one that ended well, and where it
//! cannot be made the wait is not begun. A process ended inside a wait
//! leaves the note as a failed wait does, which costs the next open a
//! rewrite and nothing else. The note is not synced: a loss of power that
//! takes it has taken the system's memory too, and what the next open then
//! reads is what the disk holds.
//!
//! **Two waits for one file may overlap**: a landing's, for its lines, and
//! the walk's, for the name of the file it wrote anew (the directory's sync
//! after the rename). The one note stands for both, made by the first to
//! begin and removed by the last to end, where neither failed.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use skep_util::file::{remove, Appender};

use super::sidecar::{IoCause, RewriteFail};

/// The feed's files as their waits left them, this uptime.
///
/// Its lock is held for a file's creation or removal and never for a wait,
/// so the walk's landing takes it under the feed's.
pub(super) struct Doubts {
    dir: PathBuf,
    files: Mutex<BTreeMap<&'static str, Waits>>,
}

/// One file's waits.
#[derive(Default)]
struct Waits {
    /// How many are being made now.
    under_way: u32,
    /// The first failure, in its own words, until the file is written anew.
    failed: Option<String>,
}

impl Doubts {
    /// Returns the doubts at an open: none of this uptime's.
    pub(super) fn new(dir: &Path) -> Doubts {
        Doubts { dir: dir.to_path_buf(), files: Mutex::default() }
    }

    /// Notes that a wait for `name` begins.
    ///
    /// # Errors
    ///
    /// The OS refused the note, which is made empty and owner-only: the wait
    /// is not to be made, since nothing would tell the next open it failed.
    pub(super) fn begin(&self, name: &'static str) -> io::Result<()> {
        let mut files = self.files.lock();
        let waits = files.entry(name).or_default();
        if waits.under_way == 0 && waits.failed.is_none() {
            Appender::open(&self.note(name), 0o600)?;
        }
        waits.under_way += 1;
        Ok(())
    }

    /// Notes that a wait for `name` ended: well, or in `failure`.
    ///
    /// A note that cannot be removed costs the next open a rewrite of a file
    /// that is safe, and nothing else, so that failure is passed over.
    pub(super) fn end(&self, name: &'static str, failure: Option<&io::Error>) {
        let mut files = self.files.lock();
        let waits = files.entry(name).or_default();
        waits.under_way = waits.under_way.saturating_sub(1);
        if let Some(error) = failure {
            waits.failed.get_or_insert_with(|| IoCause(error).to_string());
        } else if waits.under_way == 0 && waits.failed.is_none() {
            let _ = remove(&self.note(name));
        }
    }

    /// Returns why `name` is in doubt, in the failure's own words.
    pub(super) fn of(&self, name: &str) -> Option<String> {
        self.files.lock().get(name)?.failed.clone()
    }

    /// Returns whether a wait for `name` failed or was cut short before this open.
    ///
    /// A look that cannot answer counts as a note that stands: a rewrite more
    /// is the harmless reading.
    pub(super) fn stood_at_the_open(&self, name: &str) -> bool {
        self.note(name).try_exists().unwrap_or(true)
    }

    /// Runs the walk's rewrite of `name`, its waits noted as a landing's are.
    ///
    /// The rewrite puts a new file at the name and syncs the directory. Where
    /// that sync fails the new file stands there to every reader, and a loss
    /// of power may bring the old one back, short of what the walk landed:
    /// what the walk made is in doubt, and stays so past a restart.
    ///
    /// # Errors
    ///
    /// The rewrite's own; and [`RewriteFail::BeforeRename`] where the note
    /// was refused, the rewrite not begun and the old file standing.
    pub(super) fn around(
        &self,
        name: &'static str,
        rewrite: impl FnOnce() -> Result<(), RewriteFail>,
    ) -> Result<(), RewriteFail> {
        self.begin(name).map_err(RewriteFail::BeforeRename)?;
        let ended = rewrite();
        self.end(
            name,
            match &ended {
                Err(RewriteFail::PastRename(error)) => Some(error),
                Ok(()) | Err(RewriteFail::BeforeRename(_)) => None,
            },
        );
        ended
    }

    /// Runs an open's own act on `name`, whose waits no uptime is there to hold.
    ///
    /// It is the purge of another journal's lines or the sort of a file found
    /// out of order: a failure of it fails the open, and the note then tells
    /// the next one to write the file anew, whichever wait it was.
    ///
    /// # Errors
    ///
    /// The act's own, or the note's, the act not begun.
    pub(super) fn through_the_open<T>(
        &self,
        name: &'static str,
        act: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.begin(name)?;
        let ended = act();
        self.end(name, ended.as_ref().err());
        ended
    }

    /// Returns the note's path beside `name`: `{name}.unsafe`.
    fn note(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.unsafe"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "commits.log";

    /// Checks that the note stands while any wait does, and after a failed one.
    ///
    /// Two waits overlap in either order: the note goes with the last to end
    /// well, stays where either failed, and no later wait takes it away.
    #[test]
    fn one_note_stands_for_every_wait_and_outlives_a_failed_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stands = || dir.path().join("commits.log.unsafe").exists();
        let doubts = Doubts::new(dir.path());
        doubts.begin(FILE).expect("noted");
        doubts.begin(FILE).expect("noted");
        doubts.end(FILE, None);
        assert!(stands() && doubts.of(FILE).is_none(), "one wait still runs");
        doubts.end(FILE, None);
        assert!(!stands(), "both ended well");

        doubts.begin(FILE).expect("noted");
        doubts.begin(FILE).expect("noted");
        doubts.end(FILE, Some(&io::Error::other("the first")));
        doubts.end(FILE, None);
        doubts.begin(FILE).expect("noted");
        doubts.end(FILE, Some(&io::Error::other("a later one")));
        assert!(stands());
        assert_eq!(doubts.of(FILE).as_deref(), Some("the first"));
        assert!(Doubts::new(dir.path()).stood_at_the_open(FILE), "and the next open reads it");
    }

    /// Checks which end of a rewrite leaves the file in doubt.
    ///
    /// Past the rename it does. Before it the old file stands, and where the
    /// note is refused the rewrite is not begun at all.
    #[test]
    fn a_rewrite_that_failed_past_its_rename_leaves_the_file_in_doubt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let doubts = Doubts::new(dir.path());
        doubts.around(FILE, || Ok(())).expect("rewritten");
        let before = || Err(RewriteFail::BeforeRename(io::Error::other("no room")));
        assert!(matches!(doubts.around(FILE, before), Err(RewriteFail::BeforeRename(_))));
        assert!(doubts.of(FILE).is_none() && !doubts.stood_at_the_open(FILE));

        std::fs::create_dir(dir.path().join("feed-index.log.unsafe")).expect("the name taken");
        let begun = || panic!("begun with no note");
        assert!(matches!(
            doubts.around("feed-index.log", begun),
            Err(RewriteFail::BeforeRename(_))
        ));

        let open = |ended: io::Result<()>| doubts.through_the_open("feed-attest.log", || ended);
        open(Err(io::Error::other("the open fails"))).expect_err("as the act answered");
        assert!(doubts.stood_at_the_open("feed-attest.log"), "whichever side it fell on");

        let past = || Err(RewriteFail::PastRename(io::Error::other("the directory's sync")));
        assert!(matches!(doubts.around(FILE, past), Err(RewriteFail::PastRename(_))));
        assert_eq!(doubts.of(FILE).as_deref(), Some("the directory's sync"));
        assert!(doubts.stood_at_the_open(FILE));
    }
}
