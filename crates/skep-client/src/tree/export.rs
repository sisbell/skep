//! A state of a tree written into a folder: the act, its checks, and how it
//! ends.
//!
//! [`export`] writes the files of one state into one folder, byte for byte as
//! the board stores them, and leaves in it a record of what was written
//! (*The export and the law*; [`record`](super::record)). The first writes into
//! a new or an empty folder; each later one brings the same folder from what
//! stands there to the state, and writes only what differs. [`prove`] writes a
//! state that has no snapshot yet, to be compared with what an import read, and
//! leaves no record (TREE-RECORD-1618, TREE-RECORD-1619).
//!
//! **The folder is output** (SOURCE-CLIENT-1042). An export reads it to compare
//! it and takes nothing there for the tree's text. It never deletes what it did
//! not write: an edited file in its way, or a file that somebody made, is moved
//! whole under `.skep-folder/aside` with the version it was made from, and said first
//! (TREE-RECORD-1592); an edited file that nothing new is to be written over is
//! left, and said first too (TREE-RECORD-1593). A copy set aside is told of by
//! every run until somebody has taken it away, since the run that set it aside
//! may have been killed before it said a word.
//!
//! **A file that was somebody's before skep entered it** stays where it is once the state
//! has nothing there, and is said so ([`Stays`]; SOURCE-CLIENT-1851, TREE-RECORD-1587).
//! That is one which an open change brought in from a folder: the change can let it go
//! again, and no export wrote it. Where the folder is not in that change its entry stays
//! for as long as the change has the file (SOURCE-CLIENT-1846), and where that could not be
//! read; else the entry goes, and the file is the person's own again.
//!
//! **Nothing outside the folder is touched** (TREE-RECORD-1575). The folder is
//! held open, and each step is made in a folder reached from it through no
//! symlink; what stands in its `.skep-folder` is held to its form before anything goes
//! by it.
//!
//! **A change of the project may be laid over the state** ([`Wanted::change`],
//! CODE-ORGANIZATION-1120): the files that it edits are then read from its drafts, and
//! the folder's record names it (`change`).
//!
//! **A sealed change is written into a folder of its own** ([`At::Seal`], `sealed`): the
//! state is the one that it was made over, and what it changes is what was handed in.
//!
//! **The order of the act.** Whatever can stop it is met while the folder is
//! still as it was (TREE-RECORD-1603, TREE-RECORD-1604):
//!
//! 1. the board's chain is read, without which no record is written
//!    (SOURCE-CLIENT-1678); whose the folder is, is asked; and its lock taken;
//! 2. the state is found, and refused where it is not well formed; and what
//!    the folder's record names is asked of the board, which may have been put
//!    back to an older copy: the folder can then hold the only copy of what was
//!    written since (*A board that lacks what the record names*);
//! 3. what a stopped run left in the staging folder is judged (`stage`), and
//!    the folder's list made again where it was lost; what stopped runs took
//!    away and came back since is entered again;
//! 4. every file that the record names is looked at, and the whole act planned
//!    (`plan`): each name, mode and target is tried on the folder's own
//!    filesystem (`keeps`), and all that keeps the act from being done is said
//!    at once;
//! 5. every file that differs is read of the board and staged, the files the
//!    board keeps whole among them, each held to its cell; and a change that is laid
//!    over the state is asked once more whether it is as it was read;
//! 6. the state the folder goes to is entered beside the one it was at;
//! 7. what goes is taken out, the deepest first; what comes is put in its place,
//!    the shallowest first and under the state's own spelling (`spell`), a batch
//!    at a time, each batch entered (`install`);
//! 8. every path of the state is looked at once more, and what of skep's has come
//!    back at a path that was to go is taken out too; the state becomes the
//!    folder's base; what came out as skep's own is deleted; and last, after one look
//!    more at the paths that were to go, it is entered that nothing stands there.
//!
//! **A run that was killed is gone on with by the next one**, which plans from
//! what stands: nothing says that an act was under way, and none is taken up by
//! what the record says of it (SOURCE-CLIENT-1099, TREE-RECORD-1601,
//! TREE-RECORD-1602).
//!
//! **A file that does not come whole stops it** (TREE-RECORD-1812), every such
//! file named: one that holds words its reader may not read, with the document
//! they stand in and whose it is; one that the board lost or holds damaged, by
//! its hash and its size. Only a file kept from coming whole by nothing but an
//! item of a kind this build does not know is left out and named, and an older
//! one that an export wrote there is taken away (TREE-RECORD-1573,
//! TREE-RECORD-1810).
//!
//! **What says nothing of a file stops it too, and is no refusal.** A draft that
//! goes on changing, and a stored file that does not come in the time that its
//! fetch is given, end the run `stopped`, the file named, since the same line may
//! bring it. No later file is asked for once one ran out of time. Beside a file
//! that did not come whole the run is refused, and names both: the same line
//! would meet that one again.

mod aside;
mod change;
mod disk;
mod install;
mod keeps;
mod plan;
mod said;
mod sealed;
mod spell;
mod stage;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::Instant;

use skep_address::Address;
use skep_cell::Cell;

use crate::address::{account_of, document_of, is_address_text};
use crate::board::{Board, Token};
use crate::halt::Halt;
use crate::hex;
use crate::media::fetch::{FetchFault, Fetcher, TRIES};
use crate::sheet::shell_word;
use crate::tree::dir::{Dir, Id};
use crate::tree::names::{Entry, File as Named, Names};
use crate::tree::plan::said::{bytes, lasted, sentence};
use crate::tree::read::{Came, FileRead, Found, Lacks, LeftOutOf, Reached, Reader, Refusal};
use crate::tree::record::{self, take, Base, Config, Doing, Fault, File, Filesystem, Hash, Held, Kind, MadeBy, Record, Standing, FOLDER, NO_CHAIN, NO_TREES};
use crate::tree::snapshot::read_back;
use crate::tree::source::shown;
use crate::tree::state::State;
use crate::tree::typed::{for_another, Settings, Typed};

use aside::Aside;
use change::Laid;
use disk::Seen;
use install::Installer;
use plan::{brought, Plan, Recorded, Somebodys, Want};
use sealed::{is_as_left, Lay};
use stage::{whole, Staged, Staging};

pub use aside::{Kept, Made};
pub use change::Change;
pub use said::{Act, Pair, Row};
pub use sealed::{what_it_holds, Seal, SealRead};

/// Returns the row of each file set aside in the folder at `folder`, for an act
/// that brings no state into it. `chain` is the first value of the board's.
pub(in crate::tree) fn kept_in(folder: &Path, chain: Option<&str>) -> Vec<Row> {
    aside::every(folder).into_iter().map(|copy| Row::with_no_state(copy, chain)).collect()
}

/// Returns whether so many of the files that a folder's record names, `differ` of
/// `stand`, are others there that the record is taken for another folder's, or an old one
/// (SOURCE-CLIENT-1068).
pub(in crate::tree) fn is_suspect(differ: usize, stand: usize) -> bool {
    plan::is_suspect(differ, stand)
}

/// How often what comes back to the folder at the end of a run is taken out
/// before the run stops.
const COMES_BACK: usize = 16;

/// The most bytes of one file whose bytes stand in its version that an export
/// writes. How long a file is was its writer's to say, and one is held in
/// memory whole.
pub const MAX_TEXT_BYTES: u64 = 512 * 1024 * 1024;

// ── what is asked ─────────────────────────────────────────────────────────

/// Which state of the tree is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum At {
    /// The current one.
    Current,
    /// The one that the snapshot at this address names.
    Snapshot(String),
    /// The one that was current at this position of the board.
    Position(u64),
    /// The one that came from this git commit, by its id or the first digits of
    /// it.
    Commit(String),
    /// The one that the seal at this address is over, with the sealed change laid over it:
    /// into a new or an empty folder alone, whose record names the seal.
    Seal(String),
}

/// Which folder is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Where {
    /// This one, made where it does not stand.
    Folder(PathBuf),
    /// A new one in this one, called what the tree is (SOURCE-CLIENT-1333).
    NamedIn(PathBuf),
}

/// An export, as its person asks for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// The tree; `None` where it is the one that the folder's record names.
    pub tree: Option<String>,
    /// The state; [`At::Current`] beside a change, which names the one that it is over.
    pub at: At,
    /// The change to be laid over its own state, by the address of its document; `None`
    /// where it is the one that the folder's record names, or none.
    pub change: Option<String>,
    /// The folder.
    pub into: Where,
    /// What stands behind each line that the answer gives to be typed: what a flag of
    /// the line gave, or the record of the folder that it goes by.
    pub settings: Settings,
}

/// Who an export reads as.
#[derive(Debug, Clone)]
pub struct Reads {
    /// The session's token.
    pub token: Token,
    /// The principal it was opened as, which the folder's record names.
    pub principal: u64,
    /// The account it acts as, by which a tree is told for the caller's own.
    pub account: String,
}

/// What an export has of whoever runs it: what they are told on the way.
pub trait Seat {
    /// Is told that another run holds the folder, and that this one waits.
    fn waiting(&mut self) {}

    /// Is told what the folder will hold, a sentence or a few to a line, where a sealed
    /// change is to be written: ahead of the first file (CHANGE-SETS-1456).
    fn foretold(&mut self, said: &[String]) {
        let _ = said;
    }

    /// Is told how many of the files that are to be written are read of the
    /// board, of how many.
    fn staged(&mut self, files: u64, of: u64) {
        let _ = (files, of);
    }

    /// Is told how many of them stand in the folder, of how many.
    fn wrote(&mut self, files: u64, of: u64) {
        let _ = (files, of);
    }
}

/// A seat of nobody's.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unattended;

impl Seat for Unattended {}

// ── the answer ────────────────────────────────────────────────────────────

/// How an export ended (SOURCE-CLIENT-1374).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The folder holds the state, and something of it was changed.
    Done,
    /// The folder held it already.
    Unchanged,
    /// The line, the folder's record, the plan or the board's files showed,
    /// before any write, that the act must not go on.
    Refused,
    /// It stopped, before its first write or after one.
    Stopped,
}

impl Ending {
    /// Returns its word, which is the outcome's too.
    pub fn word(self) -> &'static str {
        match self {
            Ending::Done => "done",
            Ending::Unchanged => "unchanged",
            Ending::Refused => "refused",
            Ending::Stopped => "stopped",
        }
    }
}

/// Which line comes next, where one does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// The same line again.
    Same,
}

/// A path that a refusal concerns, and why (SOURCE-CLIENT-1684).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedPath {
    /// The path.
    pub path: String,
    /// Why, as a clause.
    pub why: String,
    /// The positions of the file that came short, counted from 1.
    pub positions: Option<Range<u64>>,
    /// The document that hidden words stand in, and the account that owns it.
    pub withheld: Option<(String, String)>,
    /// The hash and the size of a file that the board lost or holds damaged.
    pub file: Option<Cell>,
    /// The git commit that holds a copy of it.
    pub commit: Option<String>,
}

impl RefusedPath {
    fn of(path: impl Into<String>, why: impl Into<String>) -> RefusedPath {
        RefusedPath { path: path.into(), why: why.into(), positions: None, withheld: None, file: None, commit: None }
    }
}

/// A file that was left out for an item of a kind this build does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRendered {
    /// Its path.
    pub path: String,
    /// The kinds, as the board names them.
    pub kinds: Vec<String>,
}

/// A file that was left as it stands: an edited one, or one that may be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    /// Its path.
    pub path: String,
    /// Whether it may be no edit: the folder's list had been lost
    /// (SOURCE-CLIENT-1067), or the state has no file there.
    pub unknown: bool,
    /// Whether the state has no file there: it came to stand, while the run was
    /// at work, where a file of the tree's was to go and was gone.
    pub apart: bool,
}

/// A file of the person's own that skep had entered for a change, and that stays where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stays {
    /// Its path.
    pub path: String,
    /// The change that it was brought into, by its document.
    pub change: String,
    /// The draft that holds its words there.
    pub draft: Option<String>,
    /// Whether that change, which the folder is then not in, has it still: the folder's list
    /// goes on telling of it. Else it is the person's own again. The inner error is why that
    /// was not read.
    pub still: Result<bool, String>,
}

/// The files of a change that are another in a later state of its project: each path, with
/// the one that it has there, `None` where the file is gone.
pub type Others = Vec<(String, Option<String>)>;

/// What a run did, and what stands after it.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// How it ended.
    pub ending: Ending,
    /// What it says, a sentence or a few to a line: what was set aside and what
    /// was left first.
    pub said: Vec<String>,
    /// What was said of a sealed change ahead of the first file; empty at any other
    /// export, and where the run ended before that.
    pub foretold: Vec<String>,
    /// What comes next.
    pub next: Option<Next>,
    /// The tree.
    pub tree: Option<String>,
    /// Whether it is published.
    pub published: Option<bool>,
    /// The folder.
    pub folder: Option<PathBuf>,
    /// The state that was written, or was to be.
    pub snapshot: Option<Base>,
    /// The state the folder was at before.
    pub before: Option<Base>,
    /// The change that is laid over the state; `None` where the folder is in none.
    pub change: Option<Change>,
    /// Where the project has another state by now than the one that the change is over,
    /// which of the change's files are another there. The inner error is that this was
    /// not read. `None` for a sealed change, whose [`SealRead::current`] tells of such a
    /// state.
    pub behind: Option<Result<Others, String>>,
    /// The sealed change that the line names, laid over the state.
    pub seal: Option<Seal>,
    /// Every path written, those of `again` among them.
    pub written: Vec<String>,
    /// Every path removed.
    pub removed: Vec<String>,
    /// Every path written again because the folder lacked it.
    pub again: Vec<String>,
    /// The files left as they stand that are edited, or may be.
    pub left: Vec<Left>,
    /// The files of the person's own that stay, since no export wrote them, though the folder's
    /// list had them and the state has nothing there.
    pub stays: Vec<Stays>,
    /// The paths at which the change that is laid over the state brings files in, and those of
    /// the files that it takes out.
    pub paths: (Vec<String>, Vec<String>),
    /// The files set aside, each with the acts that bring it in: those of this
    /// run, and then every one that stands since an earlier.
    pub kept_files: Vec<Row>,
    /// Each new file that holds the bytes of a file that was gone here.
    pub renamed: Vec<Pair>,
    /// The files and folders given the spelling of their names that the state
    /// has, each as it was and as it is.
    pub respelled: Vec<(String, String)>,
    /// The folders that held nothing and stood where the state has a file.
    pub emptied: Vec<String>,
    /// What the state leaves out, by the records that say it.
    pub left_out: LeftOutOf,
    /// The `.gitattributes` files of the state, none of which was applied.
    pub not_applied: Vec<String>,
    /// The files left out for an item of an unknown kind.
    pub not_rendered: Vec<NotRendered>,
    /// The paths that a refusal concerns.
    pub refused_paths: Vec<RefusedPath>,
    /// Whether anything of the folder was changed, or its record was: for what
    /// an earlier run had left there too.
    pub wrote: bool,
    /// Whether the folder's record names a state that the folder is being
    /// brought to, or something that the state lacks came back there at the
    /// run's end: its files may then be of two.
    pub halfway: bool,
    /// Whether the board was out of reach.
    pub out_of_reach: bool,
    /// Whether it was the board that refused.
    pub by_the_board: bool,
    /// The halt that stopped it, where one did.
    pub halt: Option<Halt>,
    /// What makes the lines that it gives to be typed.
    pub typed: Typed,
}

impl Answer {
    fn new() -> Answer {
        Answer {
            ending: Ending::Stopped,
            said: Vec::new(),
            foretold: Vec::new(),
            next: None,
            tree: None,
            published: None,
            folder: None,
            snapshot: None,
            before: None,
            change: None,
            behind: None,
            seal: None,
            written: Vec::new(),
            removed: Vec::new(),
            again: Vec::new(),
            left: Vec::new(),
            stays: Vec::new(),
            paths: (Vec::new(), Vec::new()),
            kept_files: Vec::new(),
            renamed: Vec::new(),
            respelled: Vec::new(),
            emptied: Vec::new(),
            left_out: LeftOutOf::default(),
            not_applied: Vec::new(),
            not_rendered: Vec::new(),
            refused_paths: Vec::new(),
            wrote: false,
            halfway: false,
            out_of_reach: false,
            by_the_board: false,
            halt: None,
            typed: Typed::default(),
        }
    }

    /// Returns the exit status it ends a command with (SOURCE-CLIENT-1374,
    /// SOURCE-CLIENT-1278): 0 for either good ending; 1 for the board's own
    /// refusal; 4 for a board out of reach where nothing was written, for an
    /// earlier run's sake either; else 3.
    pub fn exit_code(&self) -> i32 {
        match self.ending {
            Ending::Done | Ending::Unchanged => 0,
            Ending::Refused if self.by_the_board => 1,
            Ending::Stopped if self.out_of_reach && !self.wrote => 4,
            Ending::Refused | Ending::Stopped => 3,
        }
    }
}

// ── why a run stops ───────────────────────────────────────────────────────

/// Why a run went no further.
#[derive(Debug)]
enum Stop {
    /// A check of this client's own, with the paths it is of.
    Refused { said: Vec<String>, paths: Vec<RefusedPath> },
    /// The import that was to make this tree stopped, or still goes on, so it has no state:
    /// in these words.
    NoState { tree: String, reached: Reached, said: String },
    /// The board refused a read, in these words.
    Board(String),
    /// No answer came.
    Lost(Halt),
    /// The board was still busy, or ended the session.
    Busy(String),
    /// These files did not come, for causes that say nothing of them: one goes
    /// on changing, or one was given up when its time ran out. `lost` where the
    /// board was then no more in reach, with the halt that said so.
    NotRead { said: String, paths: Vec<RefusedPath>, lost: bool, halt: Option<Box<Halt>> },
    /// A step at this machine's disk failed.
    Disk(String),
    /// Something of the folder went on changing.
    Failed(String),
}

impl Stop {
    fn refused(said: impl Into<String>) -> Stop {
        Stop::Refused { said: vec![said.into()], paths: Vec::new() }
    }

    fn disk(what: &str, e: &dyn std::fmt::Display) -> Stop {
        Stop::Disk(format!("{what}: {e}"))
    }

    fn halt(halt: Halt) -> Stop {
        let first = halt.to_string().lines().next().unwrap_or_default().to_string();
        match &halt {
            Halt::Dial(_) => Stop::Lost(halt),
            Halt::Refused(refused) if refused.is_busy() => Stop::Busy(format!("the board is busy ({first})")),
            Halt::Refused(_) => Stop::Board(first),
            Halt::Halt(_) | Halt::Blocked(_) => Stop::refused(sentence(&halt.to_string())),
        }
    }
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Stop {
        match refusal {
            Refusal::Halt(halt) => Stop::halt(halt),
            Refusal::SessionEnded => Stop::Busy("the session has ended".to_string()),
            Refusal::NoState { ref tree, reached } if reached.stopped().is_some() => Stop::NoState { tree: tree.clone(), reached, said: sentence(&refusal.to_string()) },
            refusal => Stop::refused(sentence(&refusal.to_string())),
        }
    }
}

impl From<Fault> for Stop {
    fn from(fault: Fault) -> Stop {
        match fault {
            // The same line meets it again until a person has changed it.
            Fault::Disk { .. } if fault.is_barred() => Stop::refused(format!("{} Let it be read and written, or export the tree into a new folder.", sentence(&fault.to_string()))),
            Fault::Disk { .. } => Stop::Disk(fault.to_string()),
            fault @ Fault::List { .. } => Stop::refused(record_refused(&fault)),
            fault => Stop::refused(sentence(&fault.to_string())),
        }
    }
}

// ── a run ─────────────────────────────────────────────────────────────────

/// A run over one board and one folder.
struct Run<'r> {
    board: &'r Board,
    token: Option<&'r Token>,
    principal: Option<u64>,
    /// The account that the board is read as; `None` for a guest.
    account: Option<&'r str>,
    filesystem: &'r dyn Filesystem,
    seat: &'r mut dyn Seat,
    answer: Answer,
    /// The first value of the board's chain, once it was read.
    chain: Option<String>,
    /// Whether this run has begun to change the folder.
    began: bool,
}

/// Writes the state that `wanted` names into a folder, and leaves the folder's
/// record there.
///
/// Every ending is an answer, the refusals among them. `reads` is who the board
/// is asked as, a guest where there is none.
///
/// **Cost.** The reads that find the state ([`Reader`]); in a private tree one
/// `doc_metadata` for each 4,096 files; and of the files that differ from what
/// the folder's record says was written there, and of no other, the reads of
/// [`Reader::each_file`], with one fetch for each that the board keeps whole.
pub fn export(board: &Board, reads: Option<&Reads>, wanted: &Wanted, seat: &mut dyn Seat, filesystem: &dyn Filesystem) -> Answer {
    let mut answer = Answer { typed: wanted.typed(), seal: wanted.seal(), ..Answer::new() };
    answer.typed.dials(board.dialed());
    let mut run = Run { board, token: reads.map(|reads| &reads.token), principal: reads.map(|reads| reads.principal), account: reads.map(|reads| reads.account.as_str()), filesystem, seat, answer, chain: None, began: false };
    let came_to = run.exported(wanted).map_err(|stop| run.with_its_ways(stop));
    // Whatever it came to, and whoever set them aside.
    run.tells_of_every_copy(None);
    ended(run.answer, came_to, run.began)
}

/// Writes the state that a snapshot over `names` would be, before it stands,
/// into `folder`, a new or an empty one, and leaves no record there
/// (TREE-RECORD-1618, TREE-RECORD-1619).
///
/// It is the write that an import is proven by: the files are then held to the
/// ones that were read. `names` is what the snapshot is to name, pieces, name
/// links and files, and is read as any reader reads a state
/// (TREE-RECORD-1135).
pub fn prove(board: &Board, reads: Option<&Reads>, tree: &str, names: &[String], folder: &Path, filesystem: &dyn Filesystem) -> Answer {
    let mut seat = Unattended;
    let mut run = Run { board, token: reads.map(|reads| &reads.token), principal: None, account: None, filesystem, seat: &mut seat, answer: Answer::new(), chain: None, began: false };
    let came_to = run.proven(tree, names, folder);
    ended(run.answer, came_to, run.began)
}

/// Tries whether a state of `names` could be written into `folder`, a new or an
/// empty one, by all that would refuse it: the exchange of two files, and each
/// name, mode and symlink (TREE-RECORD-1898).
///
/// It is the trial of [`prove`]'s folder, made while nothing is public yet, by the
/// same checks as the write goes by. It asks no board, and leaves the folder as it
/// was.
///
/// # Errors
///
/// What the folder or its filesystem refuses, in sentences, with each path that it
/// would not keep.
pub(in crate::tree) fn tried(names: &Names, folder: &Path, filesystem: &dyn Filesystem) -> Result<(), (String, Vec<RefusedPath>)> {
    let said = |fault: Fault| (sentence(&fault.to_string()), Vec::new());
    let mut made = MadeFolders::default();
    let tried = (|| {
        made.to(folder).map_err(said)?;
        let folder = fs::canonicalize(folder).map_err(record::disk(folder, "found")).map_err(said)?;
        let held = take(&folder, &mut || {}).map_err(said)?;
        let refused = (|| {
            held.trial(filesystem, std::iter::empty())?;
            let recorded = Recorded::looked_at(&held, Vec::new(), held.moment()?)?;
            let plan = plan::plan(names, &recorded, &|_, _| false, &Somebodys::default(), &held)?;
            let staging = Staging::open(&held, filesystem)?;
            let refused = keeps::refused(staging.dir(), names, filesystem).and_then(|mut refused| {
                refused.extend(plan.refused(names, &held, staging.dir(), filesystem)?.refused);
                Ok(refused)
            });
            staging.abandon();
            refused
        })();
        held.leave();
        refused.map_err(said)
    })();
    made.leave();
    match tried {
        Ok(refused) if refused.is_empty() => Ok(()),
        Ok(mut refused) => {
            refused.sort_by(|a, b| a.path.cmp(&b.path));
            refused.dedup_by(|a, b| a.path == b.path);
            Err((String::new(), refused))
        }
        Err(refused) => Err(refused),
    }
}

/// Returns the answer of an export that `halt` ended before it asked the board
/// for anything of the tree: a session that was not opened, say.
pub fn halted(halt: Halt, wanted: &Wanted) -> Answer {
    stopped_early(wanted, Err(Stop::halt(halt)))
}

/// Returns the answer of an export that is refused before the board is asked for
/// anything: over a folder's record that does not read, say. Each of `said` is a
/// sentence.
pub fn turned_away(said: Vec<String>, wanted: &Wanted) -> Answer {
    stopped_early(wanted, Err(Stop::Refused { said, paths: Vec::new() }))
}

/// Ends a run that did nothing, with what the line itself says.
fn stopped_early(wanted: &Wanted, came_to: Result<Ending, Stop>) -> Answer {
    let mut answer = Answer { tree: wanted.tree.clone(), folder: wanted.folder(), typed: wanted.typed(), seal: wanted.seal(), ..Answer::new() };
    let kept = answer.folder.iter().flat_map(|folder| {
        let chain = chain_of_the_record(folder);
        aside::every(folder).into_iter().map(move |copy| Row::with_no_state(copy, chain.as_deref()))
    });
    let kept: Vec<Row> = kept.collect();
    answer.kept_files = kept;
    ended(answer, came_to, false)
}

/// Returns the refusal of a folder whose record is not gone by, with the way on
/// where a person has one.
pub fn record_refused(fault: &Fault) -> String {
    match fault {
        Fault::Older { .. } => format!("{} Export the tree into a new folder instead: the files here stay as they are.", sentence(&fault.to_string())),
        Fault::List { .. } => format!("{} Or export the tree into a new folder: the files here stay as they are.{}", sentence(&fault.to_string()), fault.folder().map(staged_there).unwrap_or_default()),
        fault => sentence(&fault.to_string()),
    }
}

/// Names each file that stands in the staging folder of the folder at `folder`, as a sentence
/// with a space ahead of it; nothing where there is none.
fn staged_there(folder: &Path) -> String {
    let staging = folder.join(FOLDER).join(record::STAGING);
    let names = fs::read_dir(&staging).into_iter().flatten().flatten().map(|entry| entry.file_name());
    let mut names: Vec<String> = names.filter(|name| !record::is_finders(name.as_encoded_bytes())).map(|name| shown(name.as_encoded_bytes())).collect();
    names.sort();
    if names.is_empty() {
        return String::new();
    }
    format!(" An export that was stopped left files in {}, each of which can be the only copy of an edit: {}.", shown(staging.as_os_str().as_encoded_bytes()), names.join(", "))
}

impl Wanted {
    /// Returns the lines that its answer gives, each by its settings.
    fn typed(&self) -> Typed {
        Typed::over(Path::new(""), None, self.settings.clone())
    }

    /// Returns the seal that the line names, of which nothing was read yet.
    fn seal(&self) -> Option<Seal> {
        if let At::Seal(address) = &self.at { Some(Seal { address: address.clone(), read: None }) } else { None }
    }

    /// Returns the folder that the line names, by its whole path; `None` where
    /// it is to be called what the tree is.
    fn folder(&self) -> Option<PathBuf> {
        match &self.into {
            Where::Folder(folder) => Some(std::path::absolute(folder).unwrap_or_else(|_| folder.clone())),
            Where::NamedIn(_) => None,
        }
    }
}

/// A folder that this run took, and what it made of it.
struct Taken {
    /// The folders that this run made for it, the top one first.
    made: MadeFolders,
    held: Held,
    record: Option<Record>,
}

/// The folders that a run made on the way to its own, the top one first: each by
/// the folder around it, its name there, and which folder it is.
#[derive(Default)]
struct MadeFolders(Vec<(Dir, OsString, Id)>);

impl MadeFolders {
    /// Makes the folder at `path` and each above it that does not stand.
    fn to(&mut self, path: &Path) -> Result<(), Fault> {
        let lacks: Vec<&Path> = path.ancestors().take_while(|above| !above.as_os_str().is_empty() && fs::symlink_metadata(above).is_err()).collect();
        let Some(top) = lacks.last() else { return Ok(()) };
        let from = top.parent().filter(|above| !above.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let mut within = Dir::open(from).map_err(record::disk(from, "opened"))?;
        for path in lacks.iter().rev() {
            let name = path.file_name().unwrap_or_default();
            // One that another run made meanwhile is that one's to take away.
            let made = match within.new_folder(name, 0o777) {
                Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
                made => made.map(|()| true).map_err(record::disk(path, "made"))?,
            };
            let inner = within.enter(name).map_err(record::disk(path, "opened"))?;
            let id = inner.id();
            let around = std::mem::replace(&mut within, inner);
            if made {
                self.0.push((around, name.to_os_string(), id));
            }
        }
        Ok(())
    }

    /// Takes them away again, where they hold nothing.
    fn leave(self) {
        for (within, name, id) in self.0.into_iter().rev() {
            if !within.look(&name).is_ok_and(|seen| seen.id == id) || within.remove_folder(&name).is_err() {
                break;
            }
        }
    }
}

impl Taken {
    /// Leaves the folder as it was found, where nothing was written in it.
    fn leave(self) {
        let Taken { made, held, .. } = self;
        held.leave();
        made.leave();
    }
}

/// What the fetch of a stored file came to.
enum Fetched {
    /// It came whole, and stands under this number; none where it was only asked
    /// for.
    Whole(Option<u64>),
    /// The board does not give it, for this cause.
    Lost(String),
    /// It did not come, for this cause, which says nothing of the file; `lost`
    /// where the board was then no more in reach, with the halt that said so.
    NotRead { why: String, lost: bool, halt: Option<Box<Halt>> },
}

/// What the state is made of, as a run needs it.
struct Wants<'w> {
    state: &'w State,
    /// The git commit that the state came from, where its record names one.
    commit: Option<String>,
    /// The change that is laid over it.
    laid: Option<&'w Laid>,
    /// The sealed change that is.
    sealed: Option<&'w Lay>,
}

impl Wants<'_> {
    /// Returns the address of the change that is laid over the state.
    fn change(&self) -> Option<&str> {
        self.laid.map(|laid| laid.kept.address())
    }

    /// Returns the paths that the change which is laid over the state brings files in at.
    fn brought_in(&self) -> BTreeSet<String> {
        self.laid.iter().flat_map(|laid| &laid.kept.document().added).map(|added| added.path.clone()).collect()
    }

    /// Returns the seal and the bytes of the file at `path`, where the sealed change makes it.
    fn sealed_text(&self, path: &str) -> Option<(&str, &[u8])> {
        self.sealed.and_then(|lay| Some((lay.seal.as_str(), lay.texts.get(path)?.as_slice())))
    }

    /// Returns the entry of that file, with no figures yet, and its bytes.
    fn brings_sealed(&self, file: &Named) -> Option<(File, &[u8])> {
        let (seal, bytes) = self.sealed_text(&file.path)?;
        Some((File { sealed: Some(seal.to_string()), ..brought(file, None, Hash::of(bytes), None) }, bytes))
    }
}

/// Returns what a tree called `label` is written to where no folder is named, a new one
/// of that name; `None` where that is no name for one.
///
/// It is the tree's owner's to choose, and becomes a name on the disk of whoever
/// exports it: one that opens with a dot could be one that a program there goes by.
pub(in crate::tree) fn a_folders_name(label: &[u8]) -> Option<&str> {
    std::str::from_utf8(label).ok().filter(|name| !name.is_empty() && !name.starts_with('.') && !name.contains(['/', '\\']) && !name.contains(char::is_control) && shown(name.as_bytes()) == **name)
}

impl Run<'_> {
    fn reader(&self) -> Reader<'_> {
        Reader::new(self.board, self.token)
    }

    /// Returns `stop` with the lines by which a tree whose import stopped is gone on with
    /// and given up, where that is what it is: to its owner by the settings of this line,
    /// and to anybody else as the owner would type them, who reaches the board where others
    /// do.
    fn with_its_ways(&self, stop: Stop) -> Stop {
        let Stop::NoState { tree, reached, said } = stop else { return stop };
        let own = account_of(&tree).is_some_and(|account| self.account == Some(&account));
        let (lists, gives_up) = if own {
            (self.answer.typed.trees(), self.answer.typed.gives_up_tree(&tree))
        } else {
            let at = self.board.health().map_or_else(|_| self.board.dialed().to_string(), |health| health.reached_at(self.board.dialed()));
            (for_another("skep trees", &at), for_another(&format!("skep import --abandon --tree {tree}"), &at))
        };
        let ways = if reached == Reached::Tree {
            let whose = if own { "" } else { " That is typed by the owner of the tree, at their own terminal." };
            format!("Nothing ties it to the files it was made of, so no import goes on with it. To give it up: `{gives_up}`.{whose}")
        } else {
            let whose = if own { "" } else { " Either is typed by the owner of the tree, at their own terminal." };
            format!("`{lists}` gives the line that goes on with it, where one does. To give it up: `{gives_up}`.{whose}")
        };
        Stop::Refused { said: vec![said, ways], paths: Vec::new() }
    }

    // ── the folder ────────────────────────────────────────────────────

    /// Reads the first value of the board's chain, without which no folder's
    /// record is written (SOURCE-CLIENT-1678).
    fn chain(&self) -> Result<String, Stop> {
        let term = self.board.board_term().map_err(Stop::halt)?;
        term.map(|term| hex::encode(&term.chain)).ok_or_else(|| Stop::refused(NO_CHAIN))
    }

    /// Takes the folder, its lock with it, once what stands there is known to be
    /// this tree's, or nothing.
    fn taken(&mut self, folder: &Path, tree: Option<&str>, chain: Option<&str>) -> Result<Taken, Stop> {
        let mut made = MadeFolders::default();
        loop {
            let standing = match self.is_free(folder, tree, chain) {
                Ok(standing) => standing,
                Err(stop) => {
                    made.leave();
                    return Err(stop);
                }
            };
            let taken = made.to(folder).and_then(|()| {
                let folder = fs::canonicalize(folder).map_err(record::disk(folder, "found"))?;
                let seat = &mut *self.seat;
                let held = take(&folder, &mut || seat.waiting())?;
                // What another run did between the look and the lock.
                let now = record::look(&folder)?;
                Ok((held, now))
            });
            let (held, now) = match taken {
                Ok(taken) => taken,
                Err(fault) => {
                    made.leave();
                    return Err(takes_no_folder(folder, fault));
                }
            };
            self.answer.folder = Some(held.folder().to_path_buf());
            if !now.is_as(&standing) {
                held.leave();
                continue;
            }
            let record = match now {
                Standing::Record(record) => Some(record),
                _ => None,
            };
            return Ok(Taken { made, held, record });
        }
    }

    /// Asks that what stands at `folder` is this tree's working folder, or
    /// nothing of anybody's (TREE-RECORD-1584, TREE-RECORD-1607,
    /// SOURCE-CLIENT-1006).
    fn is_free(&self, folder: &Path, tree: Option<&str>, chain: Option<&str>) -> Result<Standing, Stop> {
        let at = shown(folder.as_os_str().as_encoded_bytes());
        if folder.as_os_str().is_empty() {
            return Err(Stop::refused("The folder has no name. Name a new folder, or an empty one."));
        }
        // What stands there is skep's own, a folder's record among it, or a person's
        // keys (SOURCE-CLIENT-1070).
        let whole = std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf());
        let resolved = fs::canonicalize(folder).unwrap_or_default();
        let names = whole.components().chain(resolved.components());
        if let Some(own) = names.into_iter().find_map(|name| NO_TREES.into_iter().find(|own| name.as_os_str().eq_ignore_ascii_case(own))) {
            let holds = if own == FOLDER { "where skep keeps things of its own" } else { "as the one is that a person's keys stand in, and no export writes there" };
            return Err(Stop::refused(format!("{at} stands in a folder called `{own}`, {holds}. Name a folder elsewhere.")));
        }
        if self.answer.seal.is_some() && !matches!(record::look(folder), Ok(Standing::Record(_))) {
            self.stands_by_itself(folder, &at)?;
        }
        match fs::metadata(folder) {
            Err(e) if e.kind() == ErrorKind::NotFound && fs::symlink_metadata(folder).is_err() => return Ok(Standing::Nothing),
            // Another run made it between the two looks.
            Err(e) if e.kind() == ErrorKind::NotFound && fs::symlink_metadata(folder).is_ok_and(|seen| !seen.is_symlink()) => return self.is_free(folder, tree, chain),
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(Stop::refused(format!("{at} is a symlink that leads nowhere. Name a new folder, or an empty one."))),
            Err(e) => return Err(Stop::refused(format!("{at} is no folder that can be looked at: {e}. Name a new folder, or an empty one."))),
            Ok(seen) if !seen.is_dir() => return Err(Stop::refused(format!("{at} is no folder. Name a new folder, or an empty one."))),
            Ok(_) => {}
        }
        let standing = record::look(folder).map_err(|fault| match &fault {
            Fault::Older { .. } => Stop::refused(record_refused(&fault)),
            _ => Stop::from(fault),
        })?;
        match (&standing, chain) {
            (Standing::Others { holds }, _) => Err(Stop::refused(format!("The `{FOLDER}` in {at} is no record of a working folder: it holds {holds}. It is left as it is. Export into a new folder, or an empty one."))),
            (Standing::Record(record), Some(chain)) => {
                let Config { origin, chain: theirs, tree: own, base, going, .. } = &record.config;
                if let Some(seal) = &self.answer.seal {
                    self.goes_on_with(&seal.address, &record.config, chain, folder, &at)?;
                    return Ok(standing);
                }
                // A folder whose files git writes: a project that follows a branch was
                // made of it, and that is what the record of no state says here too
                // (TREE-RECORD-1948).
                if base.is_none() && going.is_none() && theirs == chain && self.is_published(own)? {
                    return Err(Stop::refused(format!(
                        "{at} is the folder that your project {own} was made of, which follows a branch: git writes the files there, and no export writes among them. What brings a change in is a commit on that branch, and then `skep sync`, which this build does not have yet. For the project's own files, name a new folder: `{}`.",
                        self.answer.typed.exports_anew(own, "")
                    )));
                }
                // The folder that a look was made of: the person works in it,
                // and nothing there is known for skep's.
                if base.is_none() && going.is_none() {
                    return Err(Stop::refused(format!(
                        "{at} is the folder that the look {own} was made of, and its files are a person's own to work in: no export writes among them. Export the look into a new folder; or, to see this folder as it now is, make another look of it: `{}`.",
                        self.answer.typed.looks_at(&whole)
                    )));
                }
                if theirs != chain {
                    let made_again = if *origin == self.board.dialed().to_string() { ", made at the same address before this one was" } else { "" };
                    return Err(Stop::refused(format!(
                        "{at} is the working folder of {own} on another board, {} (chain {}…){made_again}; this one is {} (chain {}…). Nothing of that board's can be given back by this one, so its files are left alone. Export into a new folder.",
                        shown(origin.as_bytes()),
                        opening(theirs),
                        self.board.dialed(),
                        opening(chain)
                    )));
                }
                if let Some(holds) = what_it_holds(&whole, &record.config, &self.answer.typed.settings) {
                    return Err(Stop::refused(format!("{holds} Nothing was written. The project itself is written into a new folder: `{}`.", self.answer.typed.exports_anew(own, ""))));
                }
                if let Some(tree) = tree.filter(|tree| tree != own) {
                    return Err(Stop::refused(format!("{at} is the working folder of the tree {own}, and the line names {tree}. One folder is one tree's: export {tree} into a new folder.")));
                }
                Ok(standing)
            }
            // A proof's folder is a new one.
            (Standing::Record(_), None) => Err(Stop::refused(format!("{at} is a working folder already. Name a new folder, or an empty one."))),
            (Standing::Nothing | Standing::Unfinished | Standing::Exporting, _) => {
                let dir = Dir::open(folder).map_err(record::disk(folder, "opened"))?;
                let names = dir.names().map_err(record::disk(folder, "listed"))?;
                // What some filesystems keep of skep's own folder beside it,
                // and what Finder puts into each folder that it shows.
                let finders = |name: &OsString| record::is_finders(name.as_encoded_bytes()) && dir.look(name).is_ok_and(|seen| seen.is_file());
                let own = |name: &OsString| finders(name) || [FOLDER.to_string(), format!("._{FOLDER}")].iter().any(|own| name == own.as_str());
                let others = names.into_iter().find(|name| !own(name));
                match others {
                    Some(other) => Err(Stop::refused(format!(
                        "{at} holds files already, {} among them, and no record of skep's. A first export writes into a new folder, or an empty one, so that it never writes among a person's files.",
                        shown(other.as_encoded_bytes())
                    ))),
                    None => Ok(standing),
                }
            }
        }
    }

    /// Asks the board whether `tree` is a published one: which a folder's record does not
    /// say.
    fn is_published(&self, tree: &str) -> Result<bool, Stop> {
        match self.reader().metadata(tree) {
            Ok(entry) => Ok(entry.as_ref().and_then(crate::board::answers::metadata).is_some_and(|meta| meta.published)),
            // The board says so of a private document alone.
            Err(Refusal::Withheld { .. }) => Ok(false),
            Err(refusal) => Err(refusal.into()),
        }
    }

    /// Returns the folder that the line means: a new one is called what the
    /// tree is (SOURCE-CLIENT-1333).
    ///
    /// # Errors
    ///
    /// Where the tree has no name that a folder can have: what the look for the state that
    /// the line asks comes to, since a line that names the folder would come to that too, as
    /// of a tree whose import stopped before it had a name; and else [`Stop::Refused`], with
    /// that line.
    fn folder_of(&self, wanted: &Wanted) -> Result<PathBuf, Stop> {
        let within = match &wanted.into {
            Where::Folder(folder) => return Ok(folder.clone()),
            Where::NamedIn(within) => within,
        };
        let tree = wanted.tree.as_deref().ok_or_else(|| no_tree(&self.answer.typed))?;
        let label = self.reader().label(tree)?.map(|label| label.text).unwrap_or_default();
        if let Some(name) = a_folders_name(&label) {
            return Ok(within.join(name));
        }
        if label.is_empty() && self.reader().metadata(tree)?.is_none() {
            return Err(Stop::refused(format!("No tree is at {}.", shown(tree.as_bytes()))));
        }
        self.finds(&mut self.reader(), tree, &wanted.at)?.map_err(|(stop, _)| stop)?;
        let which = match &wanted.at {
            At::Current => String::new(),
            At::Snapshot(address) => format!(" --at {}", shell_word(address)),
            At::Position(position) => format!(" --at {position}"),
            At::Commit(commit) => format!(" --git {}", shell_word(commit)),
            // Its folder is always named.
            At::Seal(seal) => format!(" --seal {}", shell_word(seal)),
        };
        let has = if label.is_empty() { "has no name to call a folder by".to_string() } else { format!("is called {}, which is no name for a new folder here", shown(&label)) };
        Err(Stop::refused(format!("The tree {tree} {has}. Name the folder: `{}`.", self.answer.typed.exports_anew(tree, &which))))
    }

    // ── the act ───────────────────────────────────────────────────────

    fn exported(&mut self, wanted: &Wanted) -> Result<Ending, Stop> {
        // What the line says is in the answer whatever the board does: the line
        // that comes next is made of it.
        self.answer.tree.clone_from(&wanted.tree);
        self.answer.folder = wanted.folder();
        let chain = self.chain()?;
        self.chain = Some(chain.clone());
        if let At::Seal(seal) = &wanted.at {
            return self.exported_seal(seal, wanted, &chain);
        }
        if wanted.tree.is_none() && matches!(wanted.into, Where::NamedIn(_)) {
            // Where nothing names a project either, a change is what the line is of.
            self.change_of(wanted, None, None)?;
        }
        let folder = self.folder_of(wanted)?;
        self.answer.folder = Some(std::path::absolute(&folder).unwrap_or_else(|_| folder.clone()));
        let taken = self.taken(&folder, wanted.tree.as_deref(), Some(&chain))?;
        let ended = self.go_on_in(wanted, &chain, &taken);
        if ended.is_err() && !self.answer.wrote && taken.record.is_none() {
            taken.leave();
        }
        ended
    }

    /// Adds to the answer each copy that stands in the folder and is not in it:
    /// those that an earlier run set aside, and may have been killed before it
    /// said so. `state` is the state the folder now holds, or is brought to, by
    /// which the acts for a copy are named, and whether it is a look's.
    fn tells_of_every_copy(&mut self, state: Option<(&Names, bool)>) {
        let Some(folder) = self.answer.folder.clone() else { return };
        let told: BTreeSet<String> = self.answer.kept_files.iter().map(|row| row.copy.at.clone()).collect();
        // Out of the board's reach the folder's record says which board it is.
        let chain = self.chain.clone().or_else(|| chain_of_the_record(&folder));
        for copy in aside::every(&folder).into_iter().filter(|copy| !told.contains(&copy.at)) {
            self.answer.kept_files.push(match state {
                Some((names, look)) => Row { earlier: true, ..Row::of(&copy, names, &folder, look, chain.as_deref()) },
                None => Row::with_no_state(copy, chain.as_deref()),
            });
        }
    }

    /// Finds the state of `tree` that `at` names: or the refusal of the read, with the stop
    /// that the act comes to by it.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where the state that is named is of another tree.
    fn finds(&self, reader: &mut Reader<'_>, tree: &str, at: &At) -> Result<Result<Found, (Stop, Refusal)>, Stop> {
        let found = match at {
            At::Current => reader.current(tree),
            At::Snapshot(address) if document_of(address).as_deref() != Some(tree) => return Err(Stop::refused(format!("{address} is no state of the tree {tree}."))),
            At::Snapshot(address) => reader.at_address(address),
            At::Position(position) => reader.at_position(tree, *position),
            At::Commit(commit) => reader.at_commit(tree, commit),
            // It is found by itself (`exported_seal`).
            At::Seal(seal) => return Err(Stop::refused(format!("{seal} is a seal, and no state of the tree {tree}."))),
        };
        Ok(found.map_err(|refusal| (not_found(&refusal, self.token.is_none()), refusal)))
    }

    /// Finds the state, and brings the folder to it.
    fn go_on_in(&mut self, wanted: &Wanted, chain: &str, taken: &Taken) -> Result<Ending, Stop> {
        let tree = wanted.tree.clone().or_else(|| taken.record.as_ref().map(|record| record.config.tree.clone())).ok_or_else(|| no_tree(&self.answer.typed))?;
        self.answer.tree = Some(tree.clone());
        self.answer.before = taken.record.as_ref().and_then(|record| record.config.shows());
        self.answer.halfway = taken.record.as_ref().is_some_and(|record| record.config.going.is_some());
        let change = self.change_of(wanted, Some(&tree), taken.record.as_ref().map(|record| &record.config))?;
        let mut reader = Reader::new(self.board, self.token);
        let (sought, laid) = match &change {
            None => (self.finds(&mut reader, &tree, &wanted.at)?.map_err(|(stop, refusal)| (stop, may_lack(&refusal))), None),
            Some(change) => match self.laid(change, &tree, &mut reader) {
                Ok(laid) => (Ok(laid.found.clone()), Some(laid)),
                Err(stop) => (Err(stop), None),
            },
        };
        let found = match sought {
            Ok(found) => found,
            Err((stop, may_lack)) => {
                // A board that was put back may lack the tree itself, or the
                // state or the change asked for: it is said so where the record
                // tells it.
                if let (Some(record), true) = (&taken.record, may_lack) {
                    self.holds_what_is_recorded(record, &taken.held, None, &BTreeMap::new(), &mut reader)?;
                }
                return Err(stop);
            }
        };
        let drafts = self.drafts(found.state.names())?;
        if let Some(record) = &taken.record {
            self.holds_what_is_recorded(record, &taken.held, Some(found.state.names()), &drafts, &mut reader)?;
        }
        let target = Base { snapshot: found.acted.snapshot.clone(), position: found.state.at(), change: change.clone() };
        self.answer.published = Some(found.acted.tree.published);
        self.answer.snapshot = Some(target.clone());
        let (left_out, statement) = reader.left_out(&found)?;
        self.answer.left_out = left_out;
        let follows = statement.as_ref().is_some_and(|statement| statement.reference.is_some());

        let first = taken.record.is_none();
        let old = taken.record.as_ref().map(|record| &record.config);
        // Where a file of a state that an earlier run did not come to the end of
        // may stand still.
        let stopped = old.into_iter().flat_map(|old| old.passed.iter().chain(&old.going));
        let shown = old.and_then(Config::shows);
        let passed: Vec<Base> = stopped.filter(|state| **state != target && shown.as_ref() != Some(*state)).cloned().collect();
        let config = Config {
            origin: self.board.dialed().to_string(),
            chain: chain.to_string(),
            tree,
            principal: self.principal.or_else(|| old.and_then(|old| old.principal)),
            // It is in the change once it has come to it, and is said so then.
            change: old.and_then(|old| old.change.clone()),
            sealed: None,
            base: old.and_then(|old| old.base.clone()),
            going: Some(target),
            passed,
            made_by: old.map_or(MadeBy::Export, |old| old.made_by),
        };
        let wants = Wants { state: &found.state, commit: statement.and_then(|statement| statement.commit), laid: laid.as_ref(), sealed: None };
        let ended = self.written(&wants, taken, Some(&config), &drafts, &mut reader);
        self.tells_of_every_copy(Some((found.state.names(), !found.acted.tree.published)));
        let ending = ended?;
        self.answer.ending = ending;
        self.answer.say(&found, first, follows);
        Ok(ending)
    }

    /// Writes the state that `names` would be into a new folder, and takes away
    /// what skep kept there on the way.
    fn proven(&mut self, tree: &str, names: &[String], folder: &Path) -> Result<Ending, Stop> {
        self.answer.tree = Some(tree.to_string());
        let mut reader = Reader::new(self.board, self.token);
        let home = reader.tree(tree)?;
        self.answer.published = Some(home.published);
        let taken = self.taken(folder, Some(tree), None)?;
        let ended = read_back(&mut reader, &home, names).map_err(Stop::from).and_then(|state| {
            let drafts = self.drafts(state.names())?;
            self.written(&Wants { state: &state, commit: None, laid: None, sealed: None }, &taken, None, &drafts, &mut reader)
        });
        if ended.is_ok() {
            // No record is left, so nothing of the folder says that it is one
            // of skep's; a file set aside meanwhile stays, and is named.
            taken.held.forget();
            self.answer.said = self.answer.kept_lines();
            let folder = self.answer.folder.as_ref().map(|folder| shown(folder.as_os_str().as_encoded_bytes())).unwrap_or_default();
            self.answer.said.push(format!("{folder} holds the {} files of the state that was read back.", self.answer.written.len()));
        } else if !self.answer.wrote {
            taken.leave();
        }
        ended
    }

    /// Brings the folder to `wants`' state. `config` is the folder's record as
    /// it is to stand while the run writes, and `None` where the run leaves
    /// none; `drafts` says when the text of each draft last changed.
    fn written(&mut self, wants: &Wants<'_>, taken: &Taken, config: Option<&Config>, drafts: &BTreeMap<String, u64>, reader: &mut Reader<'_>) -> Result<Ending, Stop> {
        let (held, folder, names) = (&taken.held, taken.held.folder(), wants.state.names());
        let chain = self.chain.clone();
        held.trial(self.filesystem, std::iter::empty())?;

        // What a stopped run left there, ahead of any plan.
        let own = taken.record.as_ref().map(|record| &record.config);
        let mut aside = Aside::read(held)?;
        let judged = stage::judge(held, self.filesystem, own, &mut aside)?;
        let finishes = judged.met || own.is_some_and(|own| own.going.is_some());
        // No act of a project's brings in what stands beside a sealed change.
        let look = !wants.state.tree().published || wants.sealed.is_some();
        self.answer.wrote |= judged.changed;
        self.answer.kept_files = judged.kept.iter().filter(|kept| !kept.is_finders()).map(|kept| Row::of(kept, names, folder, look, chain.as_deref())).collect();
        self.answer.respelled = judged.respelled;

        // The folder's list, as it stands after that, and what stands at each
        // path of it.
        let listed = match &taken.record {
            None => Some(Vec::new()),
            Some(_) => match record::look(folder)? {
                Standing::Record(record) => record.files,
                _ => return Err(Stop::Failed(format!("the record of {} was taken away while this run went on", folder.display()))),
            },
        };
        let now = held.moment()?;
        let mut entries = match listed {
            Some(entries) => entries,
            None if wants.sealed.is_some() => return Err(Stop::refused("An export of this sealed change was stopped here, and skep's own list of what it wrote is lost. So it is not gone on with here. Export the change into a new folder: what stands in this one stays as it is.")),
            None => self.listed_again(wants, own, taken, reader, now)?,
        };
        // What a stopped run took out, and what of skep's stands at its path all
        // the same: it came back since, and is planned for as any other. So is an
        // older text of skep's that stands where the list has a newer. Another
        // file there is left, and named at the run's end.
        let watched = judged.files;
        let known: BTreeMap<&str, &File> = entries.iter().map(|entry| (entry.path.as_str(), entry)).collect();
        let others = known.keys().copied().chain(names.iter().map(Entry::path));
        let mut came: Vec<File> = Vec::new();
        for path in disk::standing_apart(held, watched.iter().map(|(path, texts)| (path.as_str(), texts.last())), others)? {
            let (reading, texts) = (disk::read(held, &path)?, &watched[&path]);
            let holds = |text: &&File| reading.as_ref().is_some_and(|reading| reading.is(text));
            let own = match known.get(path.as_str()) {
                Some(entry) if holds(entry) => None,
                _ => texts.iter().find(holds),
            };
            came.extend(own.map(|entry| File { stat: None, ..entry.clone() }));
        }
        if !came.is_empty() && own.is_some() {
            self.filesystem.before(Doing::Enter, folder).map_err(record::disk(folder, "entered"))?;
            held.enter(&came.iter().cloned().map(record::Entered::Stands).collect::<Vec<_>>())?;
            self.answer.wrote = true;
        }
        entries.retain(|entry| came.iter().all(|came| came.path != entry.path));
        entries.extend(came);
        let recorded = Recorded::looked_at(held, entries, now)?;
        if let Some(plan::Suspect { differ, stand }) = recorded.suspect() {
            return Err(Stop::refused(format!(
                "{differ} of the {stand} files that this folder's record names, {}% of them, are not as it has them, so the record is taken for another folder's, or for an old one. Where they were all edited here, they are safe as they stand: export the tree into a new folder.",
                differ * 100 / stand
            )));
        }

        if wants.sealed.is_some() {
            is_as_left(held, &recorded.edited(), |path| names.at(path).is_some())?;
        }

        // The plan, and everything that keeps it from being carried out.
        let same_text = |own: &File, entry: &Entry| own.sealed.as_deref() == wants.sealed_text(entry.path()).map(|(seal, _)| seal) && names_text(own, entry, drafts);
        let somebodys = self.somebodys(wants, &recorded, reader);
        let mut plan = plan::plan(names, &recorded, &same_text, &somebodys, held)?;
        self.answer.stays.retain(|stays| plan.stays.contains_key(&stays.path));
        plan.empties.extend(judged.folders);
        let mut staging = Staging::open(held, self.filesystem)?;
        let refused = keeps::refused(staging.dir(), names, self.filesystem).and_then(|mut refused| {
            let kept_not = refused.len();
            let barred = plan.refused(names, held, staging.dir(), self.filesystem)?;
            refused.extend(barred.refused);
            Ok((kept_not, refused, barred.doubtful))
        });
        // A path that the system keeps as it is stops nothing where it holds
        // its text already, which the board alone tells.
        let refused = refused.map_err(Stop::from).and_then(|(kept_not, mut refused, mut doubtful)| {
            let moved = self.to_be_moved(wants, &plan, &recorded, doubtful.keys().cloned().collect(), held, now)?;
            refused.extend(moved.iter().filter_map(|path| doubtful.remove(path)));
            Ok((kept_not, refused))
        });
        let (kept_not, mut refused) = match refused {
            Ok(refused) => refused,
            Err(stop) => {
                staging.abandon();
                return Err(stop);
            }
        };
        if !refused.is_empty() {
            refused.sort_by(|a, b| a.path.cmp(&b.path));
            staging.abandon();
            return Err(Stop::Refused { said: vec![format!("This state cannot be written here as it is, at {}.{}", paths_of(refused.iter().map(|refused| &refused.path).collect::<BTreeSet<_>>().len()), if kept_not > 0 { " What the filesystem does not keep needs a folder on another one, or a change of the tree." } else { "" })], paths: refused });
        }

        // Every file in hand, before anything of the folder is touched.
        let staged = self.staged(wants, &mut plan, &recorded, &somebodys, &mut staging, held, now).and_then(|staged| {
            wants.laid.map_or(Ok(()), |laid| self.is_as_read(laid))?;
            Ok(staged)
        });
        let (staged, mut held_already) = match staged {
            Ok(staged) => staged,
            Err(stop) => {
                staging.abandon();
                return Err(stop);
            }
        };
        // A file that is left out may be one that has to go, and leave its
        // folder empty.
        if !self.answer.not_rendered.is_empty() {
            let left_out: BTreeSet<&str> = self.answer.not_rendered.iter().map(|file| file.path.as_str()).collect();
            let needed: BTreeSet<&str> = names.iter().map(Entry::path).filter(|path| !left_out.contains(path)).flat_map(disk::above).collect();
            plan.empties.extend(plan.out.keys().chain(&plan.gone).flat_map(|path| disk::above(path)).map(str::to_string));
            let kept = plan.kept_there(&needed, &BTreeSet::new(), held, staging.dir(), self.filesystem)?;
            if !kept.refused.is_empty() {
                staging.abandon();
                return Err(Stop::Refused { said: vec![format!("This state cannot be written here as it is, at {}.", paths_of(kept.refused.len()))], paths: kept.refused });
            }
        }
        // One that stood where something was left out was set aside after all.
        self.answer.stays.retain(|stays| plan.stays.contains_key(&stays.path));
        self.answer.renamed = said::renamed(held, &recorded, &plan, names)?;
        self.answer.not_applied = names.iter().filter(|entry| matches!(entry, Entry::File(_)) && entry.path().rsplit('/').next() == Some(".gitattributes")).map(|entry| entry.path().to_string()).collect();
        self.answer.left = plan.left.iter().map(|path| Left { path: path.clone(), unknown: recorded.is_unknown(path), apart: false }).collect();
        self.write(taken, config, plan, &recorded, staged, &mut held_already, watched, staging, aside, finishes, names, look)
    }

    /// Makes the folder's list again, by comparing each file that stands with
    /// its text in the state the folder was at, or, where runs stopped, in each
    /// that one was going to (SOURCE-CLIENT-1066). In a folder of a change each file
    /// that the change edits is compared with its draft first.
    ///
    /// The files that are neither have an entry that gives the first of the two
    /// texts and says so: whether they were edited cannot be told, by this run
    /// or by a later one ([`File::unknown`]).
    fn listed_again(&mut self, wants: &Wants<'_>, own: Option<&Config>, taken: &Taken, reader: &mut Reader<'_>, now: record::Time) -> Result<Vec<File>, Stop> {
        let held = &taken.held;
        let mut entries: BTreeMap<String, File> = BTreeMap::new();
        let mut unknown: BTreeMap<String, File> = BTreeMap::new();
        let mut not_known = |text: File| {
            unknown.entry(text.path.clone()).or_insert(File { stat: None, unknown: true, ..text });
        };
        let laid = own.and_then(Config::in_change).and(wants.change());
        let states = own.iter().flat_map(|own| own.base.iter().chain(&own.going).chain(&own.passed));
        for state in laid.map(|_| None).into_iter().chain(states.map(Some)) {
            let found = state.map(|state| reader.at_address(&state.snapshot).map_err(|refusal| match refusal {
                Refusal::Halt(_) | Refusal::SessionEnded => Stop::from(refusal),
                refusal => Stop::refused(format!("The list of what stands in this folder is lost, and the state it was at, {}, does not read, so it cannot be made again: {refusal}. Export into a new folder.", state.snapshot)),
            })).transpose()?;
            // The change's own files stand at no version.
            let names = found.as_ref().map_or(wants.state.names(), |found| found.state.names());
            let is_asked = |entry: &&Entry| state.is_some() || file_of(entry).is_some_and(|file| file.version.is_none());
            let change = laid.filter(|_| state.is_none());
            // Nothing tells by now whether a file that the change brings in was somebody's
            // before: it is taken for one (SOURCE-CLIENT-1851).
            let brought_in = change.map(|_| wants.brought_in()).unwrap_or_default();
            let mut files: Vec<&Named> = Vec::new();
            for entry in names.iter().filter(is_asked) {
                if entries.contains_key(entry.path()) {
                    continue;
                }
                match (entry, disk::look(held, entry.path())?) {
                    (Entry::File(file), Seen::One(_)) => files.push(file),
                    (Entry::Symlink(symlink), Seen::One(_)) => {
                        let (read, holds) = disk::entry_of(held, &of_symlink(symlink), now)?;
                        if holds {
                            entries.insert(symlink.path.clone(), read);
                        } else {
                            not_known(read);
                        }
                    }
                    // The folder had it, and lacks it now.
                    (Entry::Symlink(symlink), Seen::Nothing) => drop(entries.insert(symlink.path.clone(), of_symlink(symlink))),
                    (Entry::File(file), Seen::Nothing) => drop(entries.insert(file.path.clone(), brought(file, None, Hash::of(b""), change).somebodys_if(brought_in.contains(&file.path)))),
                    _ => {}
                }
            }
            reader.each_file(&files, MAX_TEXT_BYTES, |k, Came { at, read }| -> Result<(), Stop> {
                let hash = match read {
                    FileRead::Whole(bytes) => Some(Hash::of(&bytes)),
                    FileRead::Stored { cell, .. } => Some(Hash::blake3(&cell.hash)),
                    _ => None,
                };
                // One that the board does not give is not known either.
                let (read, holds) = disk::entry_of(held, &brought(files[k], at, hash.unwrap_or_else(Hash::none), change).somebodys_if(brought_in.contains(&files[k].path)), now)?;
                if holds {
                    entries.insert(read.path.clone(), read);
                } else {
                    not_known(read);
                }
                Ok(())
            })?;
        }
        unknown.retain(|path, _| !entries.contains_key(path));
        entries.append(&mut unknown);
        if let Some(own) = own {
            held.write_files(&own.tree, entries.values())?;
        }
        Ok(entries.into_values().collect())
    }

    /// Asks what is known of the files that the folder's list says were somebody's: of each
    /// that the state does not have, and that the folder took in for another change than the
    /// one laid over it, whether that change has it still.
    ///
    /// **Cost.** Nothing where there is none; else the read of each such change.
    fn somebodys(&mut self, wants: &Wants<'_>, recorded: &Recorded, reader: &Reader<'_>) -> Somebodys {
        let (change, brought) = (wants.change().map(str::to_string), wants.brought_in());
        let mut somebodys = Somebodys { change, brought, elsewhere: BTreeSet::new() };
        let mut read: BTreeMap<&String, Result<BTreeSet<String>, String>> = BTreeMap::new();
        for entry in recorded.entries.values().filter(|entry| entry.somebodys && wants.state.names().at(&entry.path).is_none()) {
            let Some(other) = entry.change.as_ref().filter(|other| somebodys.change.as_ref() != Some(*other)) else {
                self.answer.stays.push(Stays { path: entry.path.clone(), change: entry.change.clone().unwrap_or_default(), draft: entry.document.clone(), still: Ok(false) });
                continue;
            };
            let has = read.entry(other).or_insert_with(|| match crate::change::read(reader, other) {
                Ok(kept) => Ok(kept.document().added.iter().map(|added| added.path.clone()).collect()),
                Err(crate::change::Unread::Refused(refusal)) => Err(refusal.to_string()),
                Err(crate::change::Unread::Unknown(fault)) => Err(fault.to_string()),
            });
            let still = has.as_ref().map(|paths| paths.contains(&entry.path)).map_err(Clone::clone);
            // Where it is not known the entry stays, which alone says whose the file was.
            if still != Ok(false) {
                somebodys.elsewhere.insert(entry.path.clone());
            }
            self.answer.stays.push(Stays { path: entry.path.clone(), change: other.clone(), draft: entry.document.clone(), still });
        }
        somebodys
    }

    /// Returns which of `paths`, at each of which something stands that the
    /// system will not let be moved, do not hold what the state gives them.
    /// Where the board does not say what that is, the path is none of them: what
    /// keeps the file from coming is said by the read of it.
    fn to_be_moved(&self, wants_of: &Wants<'_>, plan: &Plan<'_>, recorded: &Recorded, paths: BTreeSet<String>, folder: &Held, now: record::Time) -> Result<Vec<String>, Stop> {
        let wants: Vec<&Want<'_>> = plan.wants.iter().filter(|want| paths.contains(want.entry.path())).collect();
        let mut moved: Vec<String> = Vec::new();
        let mut files: Vec<(&Want<'_>, &Named)> = Vec::new();
        for want in wants {
            match want.entry {
                Entry::Symlink(symlink) if stands_already(folder, want, &of_symlink(symlink), now)?.is_none() => moved.push(symlink.path.clone()),
                Entry::Symlink(_) => {}
                Entry::File(file) => match wants_of.brings_sealed(file) {
                    Some((brings, _)) if stands_already(folder, want, &brings, now)?.is_none() => moved.push(file.path.clone()),
                    Some(_) => {}
                    None => files.push((want, file)),
                },
            }
        }
        let named: Vec<&Named> = files.iter().map(|(_, file)| *file).collect();
        self.reader().each_file(&named, MAX_TEXT_BYTES, |k, Came { at, read }| -> Result<(), Stop> {
            let (want, file) = files[k];
            let hash = match read {
                FileRead::Whole(bytes) => Hash::of(&bytes),
                FileRead::Stored { cell, .. } => Hash::blake3(&cell.hash),
                // It is left out, and what an export wrote there goes.
                FileRead::Unknown(_) | FileRead::Refused(Refusal::UnknownCell { .. }) => {
                    if recorded.entries.contains_key(&file.path) {
                        moved.push(file.path.clone());
                    }
                    return Ok(());
                }
                FileRead::Short(_) | FileRead::Refused(_) => return Ok(()),
            };
            if stands_already(folder, want, &brought(file, at, hash, wants_of.change()), now)?.is_none() {
                moved.push(file.path.clone());
            }
            Ok(())
        })?;
        Ok(moved)
    }

    /// Asks that the board holds what the folder's record names: each state it
    /// was at or was being brought to, at the position the record has; each
    /// version and draft that `now`, the state it goes to, does not name; and
    /// every position that a text was read at. `drafts` says when the text of
    /// each draft of that state last changed.
    ///
    /// A board that was put back to an older copy keeps its chain's first value,
    /// and gives the positions and the addresses that it lost to later writes.
    /// What was written after that copy may then stand in this folder alone, and
    /// an export would take it away as skep's own.
    ///
    /// Of a look a draft tells more. What was read of one after the state's own
    /// position was read at the position it had last changed at, so a draft that
    /// last changed before that is one that lost the change, however far the
    /// board has come since.
    ///
    /// **Cost.** Nothing but a `read_link` for the states that the listing of
    /// the tree did not give, and a `doc_metadata` for each 4,096 texts that
    /// `now` does not name.
    ///
    /// # Errors
    ///
    /// The refusal, which names all that is missing; what fails of a read.
    fn holds_what_is_recorded(&self, record: &Record, held: &Held, now: Option<&Names>, drafts: &BTreeMap<String, u64>, reader: &mut Reader<'_>) -> Result<(), Stop> {
        let own = &record.config;
        let mut states: Vec<&Base> = own.base.iter().chain(&own.going).chain(&own.passed).collect();
        states.dedup();
        let mut lacks: Vec<String> = reader
            .not_held(&own.tree, &states)?
            .into_iter()
            .map(|state| format!("the state {}{}", state.snapshot, state.position.map_or_else(String::new, |at| format!(", made at position {at}"))))
            .collect();
        // What a stopped run took out may have come back, and goes as well.
        let mut watched = stage::Goes::read(held)?.files;
        for entry in record.files.iter().flatten() {
            watched.remove(&entry.path);
        }
        let entries = || record.files.iter().flatten().chain(watched.values().filter_map(|texts| texts.last()));
        let named: BTreeSet<&str> = now.into_iter().flat_map(Names::iter).filter_map(file_of).map(|file| file.version.as_deref().unwrap_or(&file.document)).collect();
        let text_of = |entry: &File| entry.version.clone().or_else(|| entry.document.clone());
        let texts: BTreeSet<String> = entries().filter_map(text_of).filter(|text| !named.contains(text.as_str())).collect();
        // What is no address is none that a board could hold, and is not asked.
        let (asked, mut gone): (BTreeSet<String>, BTreeSet<String>) = texts.into_iter().partition(|text| is_address_text(text));
        gone.append(&mut reader.no_document(&asked.into_iter().collect::<Vec<String>>())?);
        let head = reader.newest();
        let base = own.base.as_ref().and_then(|base| base.position);
        let lost = |entry: &File| {
            let changed = entry.document.as_ref().and_then(|document| drafts.get(document)).copied();
            entry.at.zip(changed).filter(|(at, changed)| changed < at && entry.version.is_none() && base.is_some_and(|base| *at > base))
        };
        let mut paths: Vec<RefusedPath> = Vec::new();
        for entry in entries() {
            if let Some(text) = text_of(entry).filter(|text| gone.contains(text)) {
                paths.push(RefusedPath::of(&entry.path, format!("the board does not hold {}, whose text the record has there", shown(text.as_bytes()))));
            } else if let Some((at, head)) = entry.at.filter(|_| entry.version.is_none()).zip(head).filter(|(at, head)| at > head) {
                paths.push(RefusedPath::of(&entry.path, format!("its text was read at position {at}, and the board has come to {head} alone")));
            } else if let Some((at, changed)) = lost(entry) {
                paths.push(RefusedPath::of(&entry.path, format!("its text was that of position {at}, and the board says that it last changed at {changed}")));
            }
        }
        if !paths.is_empty() {
            lacks.push(format!("what the record has at {}", paths_of(paths.len())));
        }
        if lacks.is_empty() {
            return Ok(());
        }
        let folder = shown(held.folder().as_os_str().as_encoded_bytes());
        Err(Stop::Refused {
            said: vec![format!(
                "This board lacks what the record of {folder} names: {}. So it is where a board was put back to an older copy. What was written since that copy was made may stand in this folder alone, and nowhere else: keep the folder until you have compared it with a new one. To go on, export the tree into a new folder.",
                lacks.join("; ")
            )],
            paths,
        })
    }

    /// Asks when the text of each draft last changed: of every file in a private
    /// tree, and of each that a change edits (TREE-RECORD-1582).
    fn drafts(&self, names: &Names) -> Result<BTreeMap<String, u64>, Stop> {
        let files: Vec<&Named> = names.iter().filter_map(file_of).filter(|file| file.version.is_none()).collect();
        if files.is_empty() {
            return Ok(BTreeMap::new());
        }
        let changed = self.reader().changed_at(&files)?;
        Ok(files.iter().zip(changed).filter_map(|(file, at)| Some((file.document.clone(), at?))).collect())
    }

    /// Reads every file that the plan is to write, and stages each that does
    /// not stand in its place already (TREE-RECORD-1601). Returns what is
    /// staged, and the entries of what stood there.
    ///
    /// # Errors
    ///
    /// Every file that does not come whole, together (TREE-RECORD-1812); what
    /// fails of a read or of this disk.
    fn staged(&mut self, wants: &Wants<'_>, plan: &mut Plan<'_>, recorded: &Recorded, somebodys: &Somebodys, staging: &mut Staging<'_>, folder: &Held, now: record::Time) -> Result<(Vec<Staged>, Vec<File>), Stop> {
        let of = plan.wants.len() as u64;
        let mut staged: Vec<Staged> = Vec::new();
        let mut stands: Vec<File> = Vec::new();
        let mut refused: Vec<RefusedPath> = Vec::new();
        let mut stored: Vec<(usize, Option<u64>, Cell, Address)> = Vec::new();
        let mut unknown: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        // The drafts that went on changing.
        let mut moving: Vec<RefusedPath> = Vec::new();
        let held = |want: &Want<'_>, brings: &File| -> Result<Option<File>, Stop> {
            let entry = stands_already(folder, want, brings, now)?;
            // By the entry it has, also where that is not gone by.
            let own = recorded.entries.get(&brings.path);
            Ok(entry.map(|entry| File { somebodys: somebodys.marks(brings, own, true), ..entry }))
        };
        let marked = |want: &Want<'_>, brings: File| File { somebodys: somebodys.marks(&brings, want.takes.as_ref(), false), ..brings };
        let files: Vec<(usize, &Named)> = plan.wants.iter().enumerate().filter_map(|(k, want)| Some((k, file_of(want.entry).filter(|file| wants.sealed_text(&file.path).is_none())?))).collect();
        let named: Vec<&Named> = files.iter().map(|(_, file)| *file).collect();
        let mut done = 0u64;
        for want in &plan.wants {
            let Entry::Symlink(symlink) = want.entry else { continue };
            let brings = of_symlink(symlink);
            match held(want, &brings)? {
                Some(entry) => stands.push(entry),
                None => {
                    let number = staging.write(brings.clone(), want.takes.clone(), |_| Ok(()))?;
                    staged.push(Staged { number, path: symlink.path.clone(), brings: Some(brings), takes: want.takes.clone() });
                }
            }
            done += 1;
        }
        // What was handed in is in hand already, of the read that its digest is of.
        for want in &plan.wants {
            let Some((file, (brings, bytes))) = file_of(want.entry).and_then(|file| Some((file, wants.brings_sealed(file)?))) else { continue };
            match held(want, &brings)? {
                Some(entry) => stands.push(entry),
                None => {
                    let number = staging.write(brings.clone(), want.takes.clone(), whole(bytes))?;
                    staged.push(Staged { number, path: file.path.clone(), brings: Some(brings), takes: want.takes.clone() });
                }
            }
            done += 1;
        }
        let reader = Reader::new(self.board, self.token);
        let seat = &mut *self.seat;
        reader.each_file(&named, MAX_TEXT_BYTES, |file, Came { at, read }| -> Result<(), Stop> {
            let (k, file) = files[file];
            let want = &plan.wants[k];
            match read {
                FileRead::Whole(bytes) if refused.is_empty() && moving.is_empty() => {
                    let brings = marked(want, brought(file, at, Hash::of(&bytes), wants.change()));
                    match held(want, &brings)? {
                        Some(entry) => stands.push(entry),
                        None => {
                            let number = staging.write(brings.clone(), want.takes.clone(), whole(&bytes))?;
                            staged.push(Staged { number, path: file.path.clone(), brings: Some(brings), takes: want.takes.clone() });
                        }
                    }
                    done += 1;
                    seat.staged(done, of);
                }
                // Nothing will be written: what is left to learn is which
                // others do not come.
                FileRead::Whole(_) => {}
                FileRead::Stored { cell, at: address } => stored.push((k, at, cell, address)),
                FileRead::Short(short) => refused.extend(short.into_iter().map(|short| came_short(&file.path, short.positions, short.lacks))),
                FileRead::Unknown(kinds) => drop(unknown.insert(k, kinds)),
                FileRead::Refused(Refusal::UnknownCell { .. }) => drop(unknown.insert(k, vec!["a stored file of a newer form".to_string()])),
                FileRead::Refused(refusal @ Refusal::Moving { .. }) => moving.push(RefusedPath::of(&file.path, refusal.to_string())),
                FileRead::Refused(refusal) => refused.push(RefusedPath::of(&file.path, refusal.to_string())),
            }
            Ok(())
        })?;

        // The files the board keeps whole, each held to its cell.
        let mut not_read: Option<(RefusedPath, bool, Option<Box<Halt>>)> = None;
        for (k, at, cell, address) in stored {
            let want = &plan.wants[k];
            let Some(file) = file_of(want.entry) else { continue };
            let brings = marked(want, brought(file, at, Hash::blake3(&cell.hash), wants.change()));
            let lost = match held(want, &brings)? {
                Some(entry) => {
                    stands.push(entry);
                    None
                }
                None => {
                    let only_asked = !(refused.is_empty() && moving.is_empty());
                    match self.fetched(&cell, &address, staging, &brings, want.takes.clone(), only_asked)? {
                        Fetched::Whole(number) => {
                            staged.extend(number.map(|number| Staged { number, path: file.path.clone(), brings: Some(brings), takes: want.takes.clone() }));
                            None
                        }
                        Fetched::Lost(why) => Some(why),
                        // The files after it would each be waited for as long.
                        Fetched::NotRead { why, lost, halt } => {
                            not_read = Some((RefusedPath::of(&file.path, why), lost, halt));
                            break;
                        }
                    }
                }
            };
            if let Some(why) = lost {
                refused.push(RefusedPath { file: Some(cell), commit: wants.commit.clone(), ..RefusedPath::of(&file.path, why) });
            }
            done += 1;
            self.seat.staged(done, of);
        }
        let changing = moving.len();
        let (mut lost, mut halt) = (false, None);
        if let Some((row, was_lost, by)) = not_read {
            (lost, halt) = (was_lost, by);
            moving.push(row);
        }
        if !refused.is_empty() {
            refused.append(&mut moving);
            refused.sort_by(|a, b| a.path.cmp(&b.path));
            let files: BTreeSet<&str> = refused.iter().map(|refused| refused.path.as_str()).collect();
            return Err(Stop::Refused { said: vec![format!("The board did not give every file of this state whole, so none was written: {} came short.", if files.len() == 1 { "one".to_string() } else { files.len().to_string() })], paths: refused });
        }
        if !moving.is_empty() {
            let mut said = Vec::new();
            if changing > 0 {
                said.push(format!("{} of this state went on changing on the board while {} read", if changing == 1 { "one file".to_string() } else { format!("{changing} files") }, if changing == 1 { "it was" } else { "they were" }));
            }
            if moving.len() > changing {
                said.push("one file of this state did not come from the board".to_string());
            }
            return Err(Stop::NotRead { said: sentence(&format!("{}, so none was written", said.join(", and "))), paths: moving, lost, halt });
        }
        staging.tell()?;

        // What is left out, and what an earlier export wrote there.
        for (k, kinds) in unknown {
            let want = &plan.wants[k];
            let path = want.entry.path().to_string();
            let stands = want.stands.is_some();
            if let Some(entry) = recorded.entries.get(&path).filter(|_| stands) {
                let goes = plan.goes_as(entry);
                plan.out.insert(path.clone(), goes);
            } else if recorded.entries.contains_key(&path) {
                plan.gone.push(path.clone());
            }
            self.answer.not_rendered.push(NotRendered { path, kinds });
        }
        let left_out: BTreeSet<&str> = self.answer.not_rendered.iter().map(|file| file.path.as_str()).collect();
        plan.wants.retain(|want| !left_out.contains(want.entry.path()));
        Ok((staged, stands))
    }

    /// Fetches the file that `cell` names into the staging folder. With
    /// `only_asked` it is asked for and not kept.
    ///
    /// # Errors
    ///
    /// The session's end, the board's own refusal, and this disk.
    fn fetched(&self, cell: &Cell, at: &Address, staging: &mut Staging<'_>, brings: &File, takes: Option<File>, only_asked: bool) -> Result<Fetched, Stop> {
        let fetcher = Fetcher::new(self.board, self.token);
        let began = Instant::now();
        let not_read = |why: &str, lost: bool| Fetched::NotRead { why: format!("it is {}, and was waited for for {}: {why}", bytes(cell.size), lasted(began.elapsed())), lost, halt: None };
        let judged = |fault: FetchFault| match fault {
            FetchFault::Halt(halt @ Halt::Dial(_)) => Ok(match not_read(halt.to_string().lines().next().unwrap_or_default(), true) {
                Fetched::NotRead { why, lost, .. } => Fetched::NotRead { why, lost, halt: Some(Box::new(halt)) },
                other => other,
            }),
            FetchFault::Halt(halt) => Err(Stop::halt(halt)),
            FetchFault::SessionEnded => Err(Stop::Busy("the session has ended".to_string())),
            FetchFault::StillBusy => Ok(not_read(&fault.to_string(), false)),
            // No answer came, or none whole: that is given less than the file.
            FetchFault::OutOfTime { waited, .. } if waited < fetcher.longest(cell.size) => Ok(not_read("that is all the time that the board is given to answer in, and no answer of its came whole", true)),
            FetchFault::OutOfTime { .. } => Ok(not_read("that is all the time it is given, and it did not come whole", true)),
            FetchFault::TooFew { came, .. } => Ok(not_read(&format!("each time it was asked for the line broke, the last time after {}", bytes(came)), true)),
            FetchFault::Silent { came, .. } => Ok(not_read(&format!("each time it was asked for the board fell silent, the last time after {}", bytes(came)), true)),
            FetchFault::Unwritten(error) => Err(Stop::disk("a file could not be staged", &error)),
            fault => Ok(Fetched::Lost(fault.to_string())),
        };
        let fetch = |into: &mut dyn std::io::Write, from: &mut dyn FnMut() -> Result<(), Stop>| -> Result<Fetched, Stop> {
            let mut tried = 1;
            loop {
                match fetcher.fetch(at, cell, into) {
                    Ok(()) => return Ok(Fetched::Whole(None)),
                    // A line that broke says nothing of the file: it is asked
                    // again from its start.
                    Err(fault) if fault.is_the_line() && tried < TRIES => from()?,
                    Err(fault) => return judged(fault),
                }
                tried += 1;
            }
        };
        if only_asked {
            return fetch(&mut std::io::sink(), &mut || Ok(()));
        }
        let mut not = None;
        let written = staging.write(brings.clone(), takes, |file| {
            let mut again = file.try_clone().map_err(|e| Stop::disk("a file could not be staged", &e))?;
            let mut from = || {
                use std::io::Seek;
                again.set_len(0).and_then(|()| again.rewind()).map_err(|e| Stop::disk("a file could not be staged", &e))
            };
            match fetch(file, &mut from)? {
                Fetched::Whole(_) => Ok(()),
                other => {
                    not = Some(other);
                    Err(Stop::Failed(String::new()))
                }
            }
        });
        match (written, not) {
            (_, Some(not)) => Ok(not),
            (written, None) => written.map(|number| Fetched::Whole(Some(number))),
        }
    }

    /// Carries the plan out: what goes, what comes, and what the folder's
    /// record says after each.
    #[allow(clippy::too_many_arguments)]
    fn write(&mut self, taken: &Taken, config: Option<&Config>, plan: Plan<'_>, recorded: &Recorded, mut staged: Vec<Staged>, stood: &mut Vec<File>, watched: stage::Texts, mut staging: Staging<'_>, aside: Aside, finishes: bool, names: &Names, look: bool) -> Result<Ending, Stop> {
        let held = &taken.held;
        let was = taken.record.as_ref().map(|record| &record.config);
        let same_base = config.is_some_and(|config| was.is_some_and(|was| was.shows() == config.going && was.going.is_none() && was.origin == config.origin));
        let enters = config.is_some_and(|config| config.going.as_ref().is_some_and(|going| going.change != config.change));
        let chain = self.chain.clone();
        let nothing = plan.out.is_empty() && staged.is_empty() && plan.gone.is_empty() && plan.alias.is_empty() && plan.let_go.is_empty() && stood.is_empty();
        if let (Some(config), false) = (config, nothing && same_base) {
            // The state it goes to, beside the one it was at, ahead of the
            // first write (TREE-RECORD-1579).
            self.filesystem.before(Doing::Configure, held.folder()).map_err(record::disk(held.folder(), "written"))?;
            (self.began, self.answer.wrote, self.answer.halfway) = (true, true, true);
            if was.is_none() {
                held.write_files(&config.tree, std::iter::empty())?;
            }
            held.configure(config)?;
        }
        let writes = !(plan.out.is_empty() && staged.is_empty());
        self.began |= writes;
        self.answer.wrote |= writes;

        // The deepest first, and then the shallowest first
        // (TREE-RECORD-1591).
        let depth = |path: &str| path.matches('/').count();
        let mut out: Vec<(String, Option<File>)> = plan.out.into_iter().collect();
        out.sort_by(|(a, _), (b, _)| depth(b).cmp(&depth(a)).then_with(|| a.cmp(b)));
        staged.sort_by(|a, b| depth(&a.path).cmp(&depth(&b.path)).then_with(|| a.path.cmp(&b.path)));
        let out = staging.numbers(out.into_iter())?;
        // A folder is needed for a file that is written in it, and not for one
        // that is left out.
        let left_out: BTreeSet<&str> = self.answer.not_rendered.iter().map(|file| file.path.as_str()).collect();
        let paths = || names.iter().map(Entry::path).filter(|path| !left_out.contains(path));
        let needed: BTreeSet<&str> = paths().flat_map(disk::above).collect();
        // What was somebody's is skep's own no more, wherever it is met from here on.
        let before: BTreeMap<String, File> = recorded.entries.iter().filter(|(path, _)| !(plan.let_go.contains(*path) || plan.stays.contains_key(*path))).map(|(path, entry)| (path.clone(), entry.clone())).collect();
        let mut installer = Installer::new(held, &before, paths().collect(), self.filesystem, staging, aside, config.cloned())?;
        // Nor is a text of it one of skep's that may come back.
        let mut watched = watched;
        watched.retain(|path, texts| {
            texts.retain(|text| !text.somebodys);
            !(texts.is_empty() || plan.let_go.contains(path) || plan.stays.contains_key(path))
        });
        installer.watches(watched);
        installer.were_absent(&plan.gone);
        installer.go_if_empty(plan.empties.iter().filter(|name| !needed.contains(name.as_str())).cloned());
        let gone: Vec<File> = plan.wants.iter().filter(|want| want.again).filter_map(|want| want.takes.clone()).collect();
        let let_go: Vec<record::Entered> = plan.let_go.iter().cloned().map(record::Entered::Gone).collect();
        let done = installer.enter(let_go).map_err(Stop::from).and_then(|()| installer.tell_what_goes(&out, &gone)).and_then(|()| installer.take_out(&out, &needed)).and_then(|()| {
            // What stood there already, under the state's own spelling; and
            // after a run that stopped every name, since that one may have
            // spelled some as another state has them.
            let twins = !plan.alias.is_empty();
            for file in stood.iter() {
                installer.spell(&file.path)?;
            }
            for path in paths().filter(|_| finishes || twins) {
                installer.spell(path)?;
            }
            let gone = plan.alias.iter().cloned().map(record::Entered::Gone);
            let stood = stood.drain(..).chain(recorded.righted.iter().filter(|file| !plan.let_go.contains(&file.path) && (names.at(&file.path).is_some() || plan.stays.contains_key(&file.path))).cloned()).map(record::Entered::Stands);
            installer.enter(gone.chain(stood).collect())?;
            for path in &plan.gone {
                installer.rid_of_empty(path)?;
            }
            let of = staged.len() as u64;
            let seat = &mut *self.seat;
            installer.put_in(&staged, |done| seat.wrote(done as u64, of))?;
            installer.last_look(paths())?;
            installer.come_back(&needed)?;
            if let (Some(config), false) = (config, nothing && same_base) {
                // The base moves last (SOURCE-CLIENT-1077).
                self.filesystem.before(Doing::Configure, held.folder()).map_err(record::disk(held.folder(), "written"))?;
                held.configure(&config.arrived())?;
                self.answer.halfway = false;
            }
            installer.delete_old()?;
            let edited = recorded.edited().into_iter().chain(installer.edited.iter().cloned()).collect();
            close(&mut installer, held, self.filesystem, config.is_some(), &needed, &edited, &mut self.answer.halfway)
        });
        // A run that stopped after the base had moved did not come to look for
        // what came back.
        if done.is_err() && self.began && !self.answer.halfway {
            self.answer.halfway = !installer.is_rid_of_all(&needed);
        }
        // What it did is said however it ends (SOURCE-CLIENT-1661).
        self.answer.kept_files.extend(installer.kept.iter().filter(|kept| !kept.is_finders()).map(|kept| Row::of(kept, names, held.folder(), look, chain.as_deref())));
        for path in std::mem::take(&mut installer.edited) {
            if !self.answer.left.iter().any(|left| left.path == path) {
                self.answer.left.push(Left { path, unknown: false, apart: false });
            }
        }
        self.answer.left.extend(std::mem::take(&mut installer.strays).into_iter().map(|path| Left { path, unknown: true, apart: true }));
        self.answer.respelled.append(&mut installer.respelled);
        self.answer.emptied = std::mem::take(&mut installer.emptied);
        self.answer.removed = std::mem::take(&mut installer.removed);
        self.answer.written = std::mem::take(&mut installer.written);
        self.answer.written.sort();
        let lacked: BTreeSet<&str> = plan.wants.iter().filter(|want| want.again).map(|want| want.entry.path()).collect();
        self.answer.again = self.answer.written.iter().filter(|path| lacked.contains(path.as_str())).cloned().collect();
        done?;
        let touched = installer.touched || !installer.kept.is_empty() || !plan.let_go.is_empty();
        Ok(if touched || finishes || enters || taken.record.is_none() { Ending::Done } else { Ending::Unchanged })
    }
}

/// Clears what the run kept for itself, and says last that nothing of
/// skep's stands at the paths that were to go and were not there, once none
/// of it has come back. Till that is said, a folder that somebody moved away
/// for the while is looked for by the next run, and so is one that was to go
/// once it held nothing. `halfway` is set while the folder may hold a file that
/// the state does not have.
///
/// # Errors
///
/// [`Stop::Disk`]; [`Stop::Failed`] where something goes on coming back.
fn close<'i>(installer: &mut Installer<'i>, held: &'i Held, filesystem: &'i dyn Filesystem, records: bool, needed: &BTreeSet<&str>, edited: &BTreeSet<String>, halfway: &mut bool) -> Result<(), Stop> {
    for _ in 0..COMES_BACK {
        installer.staging.finish()?;
        installer.aside.clear(held, filesystem, edited)?;
        if !records {
            return Ok(installer.staging.forget_what_goes()?);
        }
        held.shorten()?;
        let waits = installer.looks_for_any();
        if waits {
            filesystem.before(Doing::Enter, held.folder()).map_err(record::disk(held.folder(), "entered"))?;
        }
        if installer.staging.tells_what_goes() {
            let at = held.skeps().at().join(record::GOES);
            filesystem.before(Doing::Remove, &at).map_err(record::disk(&at, "taken away"))?;
        }
        // Nothing of the run's own comes between this look and the end.
        if !installer.has_come_back(needed)? {
            if waits {
                installer.stayed_away()?;
            }
            return Ok(installer.staging.forget_what_goes()?);
        }
        // The folder is not that state's until they are gone.
        *halfway = true;
        installer.staging = Staging::open(held, filesystem)?;
        installer.come_back(needed)?;
        installer.delete_old()?;
        *halfway = false;
    }
    *halfway = true;
    Err(Stop::Failed("files that this state does not have go on coming back to the folder".to_string()))
}

/// Returns `answer` as a run ends with it that came to `ended`, `began` whether
/// it had begun to change the folder.
fn ended(mut answer: Answer, ended: Result<Ending, Stop>, began: bool) -> Answer {
    let (ending, said) = match ended {
        Ok(ending) => {
            answer.ending = ending;
            return answer;
        }
        Err(Stop::Refused { said, paths }) => {
            answer.refused_paths = paths;
            (Ending::Refused, said)
        }
        Err(Stop::NoState { said, .. }) => (Ending::Refused, vec![said]),
        Err(Stop::Board(why)) => {
            answer.by_the_board = !began;
            (Ending::Refused, vec![sentence(&format!("the board refused a read: {why}"))])
        }
        Err(Stop::Lost(halt)) => {
            let said = vec![sentence(halt.to_string().lines().next().unwrap_or_default())];
            (answer.out_of_reach, answer.halt) = (true, Some(halt));
            (Ending::Stopped, said)
        }
        Err(Stop::NotRead { said, paths, lost, halt }) => {
            (answer.refused_paths, answer.out_of_reach, answer.halt) = (paths, lost, halt.map(|halt| *halt));
            (Ending::Stopped, vec![said])
        }
        Err(Stop::Busy(why) | Stop::Disk(why) | Stop::Failed(why)) => (Ending::Stopped, vec![sentence(&why)]),
    };
    // Once the folder is being changed, a refusal is a stop like any other: the
    // same line finishes the act.
    answer.ending = if began { Ending::Stopped } else { ending };
    answer.next = (answer.ending == Ending::Stopped).then_some(Next::Same);
    let kept = answer.kept_lines();
    answer.said = said.into_iter().chain(answer.refused_lines()).chain(kept).collect();
    answer.said.push(
        match (answer.halfway, began) {
            (true, _) if answer.seal.is_some() && answer.next.is_some() => "The folder does not hold all of the sealed change, and its record says so. The same line goes on with it from here.",
            (true, _) if answer.seal.is_some() => "The folder does not hold all of the sealed change, and its record says so. This run changed no file there.",
            (true, true) => "The folder may hold files of two states until the same line has ended well.",
            (true, false) => "This run changed no file of the tree here. An earlier export had not ended, so the folder may hold files of two states until one ends well.",
            (false, true) => "The folder holds the state, and what is left to do is among skep's own files there.",
            (false, false) => "No file of the folder was changed.",
        }
        .to_string(),
    );
    answer
}

/// Returns the opening of a chain's value, as many digits as tell two apart.
fn opening(chain: &str) -> String {
    chain.chars().take(12).collect()
}

/// Returns why the folder at `path` was not taken: one that lets nothing be made
/// in it is refused, since the same line meets that again.
fn takes_no_folder(path: &Path, fault: Fault) -> Stop {
    if fault.is_barred() {
        let at = shown(path.as_os_str().as_encoded_bytes());
        return Stop::refused(format!("{} So nothing can be written into {at}. Let the folder it names be written, or name another.", sentence(&fault.to_string())));
    }
    fault.into()
}

// ── what the act goes by ──────────────────────────────────────────────────

fn no_tree(typed: &Typed) -> Stop {
    Stop::refused(format!("No tree is named: no folder here has a record of one. `{}` writes one out, and `{}` lists yours.", typed.exports_one_anew("the tree's address"), typed.trees()))
}

/// Returns whether a board that was put back to an older copy could be why a read was
/// refused: one that lacks what was asked for.
fn may_lack(refusal: &Refusal) -> bool {
    !matches!(refusal, Refusal::Halt(_) | Refusal::SessionEnded | Refusal::Withheld { .. })
}

/// Returns the refusal of a state that was not found, with what a guest may do
/// about one that is not theirs to read.
fn not_found(refusal: &Refusal, guest: bool) -> Stop {
    match refusal {
        Refusal::Withheld { address } if guest => Stop::refused(format!("{address} is not a guest's to read. Name the key of an account that may read it, by `--key` or `--dir`.")),
        refusal => refusal.clone().into(),
    }
}

/// Returns the first value of the chain of the board that the record of the
/// folder at `folder` names, where a record reads there.
fn chain_of_the_record(folder: &Path) -> Option<String> {
    record::own(folder).ok().flatten().map(|config| config.chain)
}

/// Returns the entry of what stands at the path of `want` where that is what
/// `brings` brings there already; `now` is the moment before the look.
fn stands_already(folder: &Held, want: &Want<'_>, brings: &File, now: record::Time) -> Result<Option<File>, Stop> {
    if want.stands.as_ref().is_none_or(|one| one.kind != brings.kind) {
        return Ok(None);
    }
    let (entry, holds) = disk::entry_of(folder, brings, now)?;
    Ok(holds.then_some(entry))
}

fn file_of(entry: &Entry) -> Option<&Named> {
    match entry {
        Entry::File(file) => Some(file),
        Entry::Symlink(_) => None,
    }
}

/// Returns the entry of a symlink of the state, with no figures yet.
fn of_symlink(symlink: &crate::tree::names::Symlink) -> File {
    File { path: symlink.path.clone(), document: None, version: None, at: None, change: None, sealed: None, kind: Kind::Symlink { target: symlink.target.clone() }, stat: None, hash: Hash::of(&symlink.target), somebodys: false, unknown: false }
}

/// Returns whether a path's entry names the text that a state gives the path
/// (TREE-RECORD-1582): the version, or, of a draft, the document as it was at
/// the entry's position or before it.
fn names_text(own: &File, entry: &Entry, drafts: &BTreeMap<String, u64>) -> bool {
    match (entry, &own.kind) {
        (Entry::Symlink(symlink), Kind::Symlink { target }) => symlink.target == *target,
        (Entry::File(file), Kind::File { executable }) => {
            let text = match &file.version {
                Some(_) => own.version == file.version,
                None => own.version.is_none() && own.at.zip(drafts.get(&file.document)).is_some_and(|(at, changed)| *changed <= at),
            };
            text && own.document.as_ref() == Some(&file.document) && *executable == file.executable.is_some()
        }
        _ => false,
    }
}

/// Returns what is said of a stretch that did not come (TREE-RECORD-1797,
/// TREE-RECORD-1803).
fn came_short(path: &str, positions: Range<u64>, lacks: Lacks) -> RefusedPath {
    let (why, withheld) = match lacks {
        Lacks::Withheld { origin } => {
            let owner = account_of(&origin).unwrap_or_default();
            (format!("its words there are of {origin}, a document of {owner}'s that is not yours to read"), Some((origin, owner)))
        }
        Lacks::NoValue { kind } => (format!("the board gives a `{kind}` there, and no bytes"), None),
        Lacks::Nothing => ("the board gives nothing there".to_string(), None),
    };
    RefusedPath { positions: Some(positions), withheld, ..RefusedPath::of(path, why) }
}

fn paths_of(n: usize) -> String {
    if n == 1 { "one path".to_string() } else { format!("{n} paths") }
}
