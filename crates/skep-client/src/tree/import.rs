//! An import of a project's files as a private tree: the act, its checks, and
//! how it ends.
//!
//! [`import`] reads a folder or a git commit, checks everything that can be
//! known before a write, shows the plan, and then makes the tree: a look, which
//! its owner reads and nobody works in (TREE-RECORD-1749). [`abandon`] gives up
//! one that stopped. Neither publishes anything and neither signs anything.
//!
//! **A published import is refused**, here and whoever calls, before any
//! request ([`PUBLISHES_NOTHING_YET`]): the act that publishes one is not built.
//! Its plan is still shown, and judged as the act would be: where the check for
//! secrets finds one in it, the run ends as a refusal (TREE-RECORD-1682,
//! TREE-RECORD-1709).
//!
//! **Everything that would come in is looked through for secrets** as it is
//! read. A private import is told what was found and goes on (PUB-2841): where
//! its plan is shown, and in its answer however it ended, since a run that finds
//! nothing changed shows no plan.
//!
//! **The order of the act** (TREE-RECORD-1655). Each step stands on the one
//! before it, and no write follows a failed one:
//!
//! 1. each file that goes by the media upload is read a second time, held to
//!    the plan's own reading, and sent (`uploads`);
//! 2. the tree is minted, private, and designated in itself;
//! 3. the staging draft is minted, and takes, for a folder, the list of what
//!    the plan took; then the statement and the label (`staging`);
//! 4. the title link is written: from here on the board alone tells what the
//!    tree is of;
//! 5. the rest of the record's words go into the staging draft;
//! 6. each file gets a private draft that windows its stretch of the record,
//!    the names are linked, and the pieces, leaves first (`look`);
//! 7. all of it is read back as a reader reads it and held to the source;
//! 8. the designation is read again, the snapshot is written, and read back;
//! 9. for a folder, its record is written ([`record`]).
//!
//! **A stop leaves what landed, and a second start goes on with nothing
//! unasked** (`resume`). Each step first looks at what an earlier run left and
//! writes what is missing, so a continue is the act itself over a board that
//! holds a part of it (TREE-RECORD-1380). A plain start that meets a stopped
//! tree of the same source is refused and names the two ways on
//! (TREE-RECORD-1424, TREE-RECORD-1425).
//!
//! **A write whose answer was lost is asked again once, under its `id`**, and
//! never in another way: a read that finds nothing is no proof that nothing
//! landed while the first request may still be on its way (CLIENT-2233). With
//! no answer to the second ask the run ends, [`Ending::Unknown`].
//!
//! **No failed read is read as an absence** (SP-14): a look for a tree, a
//! link, a deposit or a draft that did not answer ends the run.
//!
//! **The lock.** A run over a folder holds the folder's lock from before its
//! first upload or write to its end, and one that had to wait for it makes
//! every check again, and shows its plan again where it is another one.

mod look;
mod resume;
mod staging;
mod uploads;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::address::{account_of, doc_1_of};
use crate::board::{frames, off_the_wire, send_write, Answer as Answered, Asked, Board, Health, Rejection, Token};
use crate::halt::Halt;
use crate::hex;
use crate::allow::Lines;
use crate::leak_gate::{Own, OwnSecrets};
use crate::media::upload::{deposits, end, ActFault, Deposits, Upload, Why as UploadWhy};
use crate::media::MAX_FILE_BYTES;
use crate::share::{issued, GrantState, Grantee};

use super::home::{self, newest_writes, stated, trees, Came, Listed};
use super::plan::editions::EditionBound;
use super::plan::said::{clock, day, row, sentence, the_check, unfinished, Struck};
use super::plan::{plan, Bounds, Ground, Named, Past, Plan, Terms, Told};
use super::read::{OutsideKey, Reached, Reader, Refusal, Statement};
use super::record::{self, Base, Config, Filesystem, Held, Record, Standing};
use super::source::class::Rule;
use super::source::folder::{Key, Recorded};
use super::source::{commit, folder, shown, Content, Origin, Source};
use look::Compared;
use resume::{Found, Landed};
use staging::{list_of, took, Draft};
use uploads::Again;

pub use resume::abandon;

/// Why a published import is refused: the act is not built.
pub const PUBLISHES_NOTHING_YET: &str = "This build does not have the published import yet, so nothing was published. `--dry-run` shows its plan, with each secret found in what it would publish, and `--private` brings the same files in for you alone.";

/// The most unfinished uploads a board keeps of one principal (wire.md
/// §Media, the standing bound). No answer states it.
pub const PLACES: usize = 8;

/// The most bytes of a tree's name.
const NAME_BYTES: usize = 1024;

// ── what is asked ─────────────────────────────────────────────────────────

/// Where an import's files are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceAt {
    /// In a folder, as it stands.
    Folder(PathBuf),
    /// In a commit.
    Commit {
        /// A folder of the repository.
        folder: PathBuf,
        /// What names the commit.
        revision: String,
    },
}

/// Which act a run is to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// It shows the plan and makes the tree.
    Make,
    /// It goes on with the tree of the same source whose import stopped.
    Continue,
    /// It shows the plan and ends, having judged it as the act would be.
    Plan,
}

/// An import, as its person asks for it.
#[derive(Debug, Clone)]
pub struct Wanted {
    /// Where its files are.
    pub source: SourceAt,
    /// Whether the tree is published, or private.
    pub published: bool,
    /// What is left out and how a file is classed.
    pub rule: Rule,
    /// What the tree is called; the folder's or the repository's own name where
    /// none is given.
    pub name: Option<Vec<u8>>,
    /// The act.
    pub act: Act,
}

/// Which stopped tree is given up.
#[derive(Debug, Clone)]
pub enum Stopped {
    /// The one of this source.
    Of(SourceAt),
    /// The one at this address, which nothing needs to tie to a source.
    Tree(String),
}

/// What an import knows of the session it reads and writes under: its facts.
///
/// The session itself stays with whoever opened it, who closes it once the
/// import has ended.
#[derive(Debug, Clone)]
pub struct Opened {
    /// Its token, which every request presents.
    pub token: Token,
    /// The principal it was opened as.
    pub principal: u64,
    /// The account it acts as.
    pub account: String,
}

/// What an import has of whoever makes it: a session, and what a person is
/// shown and asked.
///
/// Everything but the session and the client's own secrets has a silent answer:
/// a program is asked nothing and ends no upload (TREE-RECORD-1676).
pub trait Seat {
    /// Opens a session of the content scope for the import to write under, and
    /// keeps it. It is asked for once at the most, after the board has
    /// answered that it stands and is claimed.
    ///
    /// # Errors
    ///
    /// The halt that kept one from being opened.
    fn session(&mut self) -> Result<Opened, Halt>;

    /// Returns the secrets that the key store of whoever imports holds, with a
    /// board or without one, which what comes in is compared with
    /// ([`FileStore::own_secrets`](crate::store::FileStore::own_secrets)); and
    /// [`OwnSecrets::none`] where there is no store.
    fn own_secrets(&self) -> OwnSecrets;

    /// Is shown the plan, before anything of the act is sent, and again where
    /// the checks were made again and came to another.
    fn shown(&mut self, plan: &Plan) {
        let _ = plan;
    }

    /// Is told that another run holds the folder, and that this one waits.
    fn waiting(&mut self) {}

    /// Is asked, where no place is left for an upload, whether to end `open`;
    /// `said` says what stands and what an end does. A yes is a word typed by
    /// a person.
    fn ends(&mut self, said: &[String], open: &[Upload]) -> bool {
        let _ = (said, open);
        false
    }

    /// Is told something the run did on its way.
    fn told(&mut self, line: &str) {
        let _ = line;
    }

    /// Is told how many of the files that go by the upload are sent, of how
    /// many.
    fn sent(&mut self, files: u64, of: u64) {
        let _ = (files, of);
    }

    /// Is told how many of the plan's files are in, of how many.
    fn came(&mut self, files: u64, of: u64) {
        let _ = (files, of);
    }
}

// ── the answer ────────────────────────────────────────────────────────────

/// How a run ended (TREE-RECORD-1449).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The tree stands, its state read back.
    Landed,
    /// Nothing has changed since the look that stands, or since the commit's.
    Unchanged,
    /// A plan was asked for and made, or a stopped import given up.
    Done,
    /// A check refused it, and nothing was written.
    Refused,
    /// It stopped, before its first write or after one.
    Stopped,
    /// What was read back differs from the source, and no state was made.
    Mismatched,
    /// A write was sent and no answer to it came.
    Unknown,
}

impl Ending {
    /// Returns its word.
    pub fn word(self) -> &'static str {
        match self {
            Ending::Landed => "landed",
            Ending::Unchanged => "unchanged",
            Ending::Done => "done",
            Ending::Refused => "refused",
            Ending::Stopped => "stopped",
            Ending::Mismatched => "mismatched",
            Ending::Unknown => "unknown",
        }
    }

    /// Returns the outcome it is one of, by the word every verb answers.
    pub fn outcome(self) -> &'static str {
        match self {
            Ending::Landed | Ending::Done => "done",
            Ending::Mismatched | Ending::Stopped => "stopped",
            Ending::Unchanged | Ending::Refused | Ending::Unknown => self.word(),
        }
    }
}

/// Which line comes next, where one does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// The same line again.
    Same,
    /// The same line as this principal.
    As(u64),
    /// The same line with neither kind.
    WithNoKind,
    /// `import --continue` of the same source.
    Continue,
    /// `import --abandon`, of the tree given by its address or, where none is,
    /// of the same source.
    Abandon {
        /// The tree.
        tree: Option<String>,
    },
    /// The making of the account's home.
    Bind,
    /// `import --private` of this folder, whose look stays as it is.
    Look(PathBuf),
    /// `export` of this tree into this folder, which an export did not finish.
    Export {
        /// The tree.
        tree: String,
        /// The folder.
        folder: PathBuf,
        /// The state that it was bringing the folder to, which need not be the
        /// current one.
        at: String,
    },
}

/// How many of each kind of thing a run counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Made {
    /// Files' drafts.
    pub files: u64,
    /// The links that name them.
    pub names: u64,
    /// The pieces of the state.
    pub pieces: u64,
}

/// A file that lies on the board with nothing to name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// Its path.
    pub path: String,
    /// Its size.
    pub size: u64,
    /// When the board lets it go, in milliseconds since the Unix epoch; `None`
    /// where the board did not say.
    pub expires: Option<u64>,
}

/// What a run did, and what stands after it.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// How it ended.
    pub ending: Ending,
    /// What it says, a sentence or a few to a line, the ending's own first.
    pub said: Vec<String>,
    /// What comes next.
    pub next: Option<Next>,
    /// The plan, where one was made.
    pub plan: Option<Box<Plan>>,
    /// The tree it made, went on with, met or gave up.
    pub tree: Option<String>,
    /// The tree's record.
    pub record: Option<String>,
    /// The tree's snapshot.
    pub snapshot: Option<Base>,
    /// The trees that stand and bear on the act, beside the plan's.
    pub trees: Vec<Listed>,
    /// What a continue found and kept.
    pub adopted: Option<Made>,
    /// What this run made.
    pub landed: Option<Made>,
    /// The files on the board that nothing names yet.
    pub sent: Vec<Sent>,
    /// The files set aside in the folder, which stay.
    pub kept_files: Vec<String>,
    /// The files that are not as they were.
    pub differing_files: Vec<String>,
    /// The options that are not the first start's.
    pub differing_options: Vec<String>,
    /// Whether a write was acknowledged, or may have landed.
    pub wrote: bool,
    /// Whether it was the board that refused.
    pub by_the_board: bool,
    /// The halt that stopped it, where one did.
    pub halt: Option<Halt>,
    /// Whether the tree's designation stands, by which it is on its account's
    /// list: a tree with none is found by nobody, and cannot be given up.
    designated: bool,
    /// Whether the title link stands, by which the board alone tells what the
    /// tree is of: an import that stopped before it cannot go on.
    titled: bool,
    /// What the check for secrets found in the newest plan, as it is said.
    found: Vec<String>,
    /// What strikes a secret out of a name of that plan.
    struck: Struck,
}

impl Answer {
    fn new() -> Answer {
        Answer {
            ending: Ending::Stopped,
            said: Vec::new(),
            next: None,
            plan: None,
            tree: None,
            record: None,
            snapshot: None,
            trees: Vec::new(),
            adopted: None,
            landed: None,
            sent: Vec::new(),
            kept_files: Vec::new(),
            differing_files: Vec::new(),
            differing_options: Vec::new(),
            wrote: false,
            by_the_board: false,
            halt: None,
            designated: false,
            titled: false,
            found: Vec::new(),
            struck: Struck::default(),
        }
    }

    /// Returns whether the run ended at its plan, which is then what it says:
    /// one that was asked for alone, stopped by the check for secrets or not.
    fn ends_at_its_plan(&self) -> bool {
        self.plan.is_some() && matches!(self.ending, Ending::Done | Ending::Refused)
    }

    /// Returns `text`, which a caller says of the act, with each secret struck
    /// out that a name in the plan holds.
    pub fn without_secrets(&self, text: &str) -> String {
        self.struck.over(text)
    }

    /// Returns the answer as it is told: what the check for secrets found said
    /// last, however the run ended, and no secret in a name.
    fn told(mut self) -> Answer {
        self.said.append(&mut self.found);
        self.said = self.struck.over_all(self.said);
        for files in [&mut self.kept_files, &mut self.differing_files] {
            *files = self.struck.over_all(std::mem::take(files));
        }
        for sent in &mut self.sent {
            sent.path = self.struck.over(&sent.path);
        }
        self
    }

    /// Returns the exit status it ends a command with (SOURCE-CLIENT-1273 to
    /// 1290, SOURCE-CLIENT-1533).
    ///
    /// The board's own refusal is 1 where nothing was written, and a board out
    /// of reach is 4 there; after a write either is a stop like any other.
    pub fn exit_code(&self) -> i32 {
        match self.ending {
            Ending::Landed | Ending::Unchanged | Ending::Done => 0,
            Ending::Refused if self.by_the_board => 1,
            Ending::Stopped if !self.wrote => 4,
            Ending::Refused | Ending::Stopped | Ending::Mismatched | Ending::Unknown => 3,
        }
    }

    /// Returns the whole answer as one document, `repeat` the line that makes
    /// the import again and `next` the line that comes next.
    ///
    /// It holds every member of the plan's own document, where there is a plan;
    /// `said` is the plan's where the run ended at it, and else the ending's.
    /// `stopped_by` names the check for secrets where that ended the run
    /// (SOURCE-CLIENT-1287).
    pub fn document(&self, repeat: Option<&str>, next: Option<&str>) -> Value {
        let mut members = match self.plan.as_ref().map(|plan| plan.document()) {
            Some(Value::Object(members)) => members,
            _ => Map::new(),
        };
        // The trees that bear on the act: those the act met, or its plan's.
        let met = !self.trees.is_empty() || !members.contains_key("trees");
        let mut put = |name: &str, value: Value| members.insert(name.to_string(), value);
        put("outcome", json!(self.ending.outcome()));
        put("ending", json!(self.ending.word()));
        put("tree", json!(self.tree));
        put("record", json!(self.record));
        put("snapshot", json!(self.snapshot.as_ref().map(|base| json!({"address": base.snapshot, "position": base.position}))));
        if met {
            put("trees", json!(self.trees.iter().map(row).collect::<Vec<Value>>()));
        }
        let made = |made: Option<Made>| made.map(|made| json!({"files": made.files, "names": made.names, "pieces": made.pieces}));
        put("adopted", json!(made(self.adopted)));
        put("landed", json!(made(self.landed)));
        put("kept_files", json!(self.kept_files));
        put("differing_files", json!(self.differing_files));
        put("differing_options", json!(self.differing_options));
        put("repeat", json!(repeat));
        put("next", json!(next.map(|command| json!({"command": command, "same": self.next == Some(Next::Same)}))));
        put("by", json!(concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"))));
        put("git_version", json!(self.git_version()));
        put("stopped_by", if self.ending == Ending::Refused && self.ends_at_its_plan() { the_check() } else { Value::Null });
        if !self.ends_at_its_plan() {
            put("said", json!(self.said));
        }
        let sent: Vec<Value> = self.sent.iter().map(|sent| json!({"path": sent.path, "size": sent.size, "expires": sent.expires})).collect();
        match members.get_mut("uploads") {
            Some(Value::Object(uploads)) => {
                uploads.insert("sent".to_string(), json!(sent));
            }
            _ => {
                members.insert("uploads".to_string(), json!({"sent": sent}));
            }
        }
        let mut document = Value::Object(members);
        self.struck.over_value(&mut document);
        document
    }

    /// Returns the version of the git that read the source, where git did.
    pub fn git_version(&self) -> Option<&str> {
        match &self.plan.as_ref()?.source.origin {
            Origin::Commit(read) => read.git_version.as_deref(),
            Origin::Folder(folder) => match &folder.by {
                folder::By::Git(tree) => tree.git_version.as_deref(),
                folder::By::ItsFiles | folder::By::ItsFilesExported(_) | folder::By::ItsFilesIgnored(_) => None,
            },
        }
    }
}

// ── why a run stops ───────────────────────────────────────────────────────

/// Why a run went no further.
#[derive(Debug)]
enum Stop {
    /// A check of this client's own.
    Refused { said: Vec<String>, next: Option<Next> },
    /// The board refused a request, in these words.
    Board(String),
    /// No answer came to a request that wrote nothing, or none was sent.
    Lost(Halt),
    /// No answer came to a write, asked twice.
    Unknown(String),
    /// What was read back is not the source's.
    Mismatched(Vec<String>),
    /// These files are not as the plan read them.
    Changed(Vec<String>),
    /// The tree was given up while the import went on.
    GivenUp,
    /// Something of this machine, or of the source, failed on the way.
    Failed(String),
}

impl Stop {
    /// Returns the refusal that says `said`, with nothing to do next.
    fn refused(said: impl Into<String>) -> Stop {
        Stop::Refused { said: vec![said.into()], next: None }
    }

    /// Returns the refusal that names what to do next.
    fn before(said: impl Into<String>, next: Next) -> Stop {
        Stop::Refused { said: vec![said.into()], next: Some(next) }
    }

    fn halt(halt: Halt) -> Stop {
        match &halt {
            Halt::Dial(_) => Stop::Lost(halt),
            Halt::Refused(_) => Stop::Board(first_line(&halt)),
            Halt::Halt(_) | Halt::Blocked(_) => Stop::Failed(halt.to_string()),
        }
    }
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Stop {
        match refusal {
            Refusal::Halt(halt) => Stop::halt(halt),
            refusal => Stop::Failed(refusal.to_string()),
        }
    }
}

impl From<record::Fault> for Stop {
    fn from(fault: record::Fault) -> Stop {
        match &fault {
            // With that record gone the import finds the folder's look by the
            // folder's own name, and writes the record anew.
            record::Fault::Older { path, .. } => {
                let skeps = path.parent().unwrap_or(path);
                Stop::refused(format!("{fault}. Move {} out of the folder, and run the same line again.", skeps.display()))
            }
            _ => Stop::refused(format!("{fault}.")),
        }
    }
}

impl From<ActFault> for Stop {
    fn from(fault: ActFault) -> Stop {
        match fault {
            ActFault::Halt(halt) => Stop::halt(halt),
            ActFault::Refused(refusal) => Stop::Board(refusal.to_string()),
            ActFault::SessionEnded => Stop::Failed(SESSION_ENDED.to_string()),
        }
    }
}

const SESSION_ENDED: &str = "the session has ended";

/// Returns the first line of a fault's block, which names it.
fn first_line(fault: &impl fmt::Display) -> String {
    fault.to_string().lines().next().unwrap_or_default().to_string()
}

// ── a run ─────────────────────────────────────────────────────────────────

/// A run over one board, under one session.
struct Run<'r> {
    board: &'r Board,
    token: &'r Token,
    account: String,
    principal: u64,
    wanted: &'r Wanted,
    /// The secrets the client itself holds.
    own: &'r OwnSecrets,
    seat: &'r mut dyn Seat,
    filesystem: &'r dyn Filesystem,
    bounds: Bounds,
    /// When the folder was looked at, by the clock of its own filesystem.
    looked: record::Time,
    /// The first value of the board's chain, where a folder is read whose
    /// record is to name the board by it.
    chain: Option<String>,
    /// What an earlier run made, and this one keeps.
    kept: Made,
    /// What this run made.
    made: Made,
    /// What the frames of this run are told apart by in the session.
    stem: String,
    sent: u64,
    answer: Answer,
}

/// Which frames of a session are one run's: no two runs of a process share a
/// number, and no two processes a stem.
static RUNS: AtomicU64 = AtomicU64::new(0);

impl<'r> Run<'r> {
    fn new(board: &'r Board, opened: &'r Opened, wanted: &'r Wanted, own: &'r OwnSecrets, seat: &'r mut dyn Seat, filesystem: &'r dyn Filesystem) -> Run<'r> {
        let Opened { token, principal, account } = opened;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_nanos());
        let stem = format!("import-{}-{now}-{}", std::process::id(), RUNS.fetch_add(1, Ordering::Relaxed));
        Run { board, token, account: account.clone(), principal: *principal, wanted, own, seat, filesystem, bounds: Bounds::default(), looked: (0, 0), chain: None, kept: Made::default(), made: Made::default(), stem, sent: 0, answer: Answer::new() }
    }

    fn reader(&self) -> Reader<'r> {
        Reader::new(self.board, Some(self.token))
    }

    /// Returns the `id` of the next write.
    fn id(&mut self) -> String {
        self.sent += 1;
        format!("{}-{}", self.stem, self.sent)
    }

    /// Sends a write, and returns what the board acknowledged or refused.
    ///
    /// Where its answer is lost it is asked again once under its `id`
    /// ([`send_write`]).
    ///
    /// # Errors
    ///
    /// [`Stop::Unknown`] where a request that may have reached the board has no
    /// answer, and [`Stop::Lost`] where none can have.
    fn ask(&mut self, frame: &Value) -> Result<Result<Value, Rejection>, Stop> {
        let Asked { answer, taken, .. } = send_write(self.board, self.token, frame);
        let op = frame["op"].as_str().unwrap_or("write");
        let unknown = |run: &mut Self, why: &str| {
            run.answer.wrote = true;
            Err(Stop::Unknown(format!("whether the board took a `{op}` is not known: {why}")))
        };
        match answer {
            Ok(Answered::Document(answer)) => Ok(match Rejection::of(&answer) {
                Some(rejection) => Err(rejection),
                None => {
                    self.answer.wrote = true;
                    Ok(answer)
                }
            }),
            Ok(Answered::Closed) if taken => unknown(self, SESSION_ENDED),
            Ok(Answered::Closed) => Err(Stop::Failed(SESSION_ENDED.to_string())),
            Err(Halt::Dial(fault)) if taken || fault.reached() => unknown(self, &fault.to_string()),
            Err(halt) => Err(Stop::halt(halt)),
        }
    }

    /// Sends a write that the board has no reason to refuse.
    fn write(&mut self, frame: &Value) -> Result<Value, Stop> {
        let op = frame["op"].as_str().unwrap_or("write").to_string();
        self.ask(frame)?.map_err(|rejection| Stop::Board(format!("the board refused a `{op}`: {}", refusal_of(&rejection))))
    }

    /// Sends a write that mints, and returns the address with the position.
    fn mint(&mut self, frame: &Value) -> Result<(String, u64), Stop> {
        let answer = self.write(frame)?;
        match (crate::board::acked_addr(&answer), crate::board::acked_at(&answer)) {
            (Some(address), Some(at)) => Ok((address.to_string(), at)),
            _ => Err(Stop::Lost(off_the_wire("write", "it names no address"))),
        }
    }

    /// Sends a read, and returns its document.
    fn read(&self, frame: &Value) -> Result<Value, Stop> {
        match self.board.op(Some(self.token), frame).map_err(Stop::halt)? {
            Answered::Document(answer) => match Rejection::of(&answer) {
                Some(rejection) => Err(Stop::Board(format!("the board refused a read: {}", refusal_of(&rejection)))),
                None => Ok(answer),
            },
            Answered::Closed => Err(Stop::Failed(SESSION_ENDED.to_string())),
        }
    }
}

/// Returns a rejection as a person reads it: its name, and the board's words.
fn refusal_of(rejection: &Rejection) -> String {
    match rejection.detail() {
        Some(detail) => format!("`{}` ({detail})", rejection.key()),
        None => format!("`{}`", rejection.key()),
    }
}

// ── the import ────────────────────────────────────────────────────────────

/// Imports what `wanted` names as a private tree on `board`, or shows what it
/// would bring in.
///
/// Every ending is an answer, the refusals among them, and no part of one is
/// told by a panic or an error. What the check for secrets found in what comes
/// in is told in each, once a plan was made.
///
/// **Cost.** Beside the uploads: a health read, the reads of the checks, one
/// write a file's mint, one that fills it, one a name link and one a piece,
/// one insert for each 262,144 positions of the record, and the reading back.
pub fn import(board: Option<&Board>, wanted: &Wanted, seat: &mut dyn Seat, filesystem: &dyn Filesystem) -> Answer {
    let own = seat.own_secrets();
    let mut answer = imported(board, wanted, &own, seat, filesystem);
    answer.names_the_copies();
    answer.told()
}

/// Imports as [`import`] does; its answer is not yet told.
fn imported(board: Option<&Board>, wanted: &Wanted, own: &OwnSecrets, seat: &mut dyn Seat, filesystem: &dyn Filesystem) -> Answer {
    let planned = wanted.act == Act::Plan;
    if wanted.published && !planned {
        return ended(Answer::new(), wanted.act, Stop::refused(PUBLISHES_NOTHING_YET));
    }
    let done = |answer: Answer, stop: Result<(), Stop>| match stop {
        Ok(()) => answer,
        Err(stop) => ended(answer, wanted.act, stop),
    };
    if let Some(name) = &wanted.name {
        if name.is_empty() || name.len() > NAME_BYTES || name.contains(&b'\n') {
            return ended(Answer::new(), wanted.act, Stop::refused(format!("A tree's name is one line of 1 to {NAME_BYTES} bytes.")));
        }
    }
    let Some(board) = board else {
        const NONE: &str = "no board was named (`--board`, or SKEP_BOARD)";
        if !planned {
            return ended(Answer::new(), wanted.act, Stop::refused(format!("An import writes to a board, and {NONE}.")));
        }
        let mut answer = Answer::new();
        let made = plain_plan(wanted, own, Told::nothing(NONE), Ground::nothing(NONE), &mut answer);
        return done(answer, made);
    };

    let mut answer = Answer::new();
    let opened = open(board, seat);
    let (health, session) = match opened {
        Ok(opened) => opened,
        Err(none) if planned => {
            let NoSession { uploads, trusts_its_machine, claimant, why, .. } = *none;
            let bound = match claimant {
                Some(claimant) => EditionBound::read(board, &claimant).map_err(|halt| no_bound(&halt)),
                None => Err(why.clone()),
            };
            let named = Named { origin: board.dialed().to_string(), chain: None };
            let told = Told { uploads, bound, deposits: Err(why.clone()), account: None, trusts_its_machine };
            let made = plain_plan(wanted, own, told, Ground { board: Some(named), ..Ground::nothing(&why) }, &mut answer);
            return done(answer, made);
        }
        Err(none) => return ended(answer, wanted.act, none.stop),
    };
    let mut run = Run::new(board, &session, wanted, own, seat, filesystem);
    let made = if wanted.published { run.planned_published(&health) } else { run.made(&health) };
    let Run { answer, .. } = run;
    done(answer, made)
}

/// Answers an import given neither kind, which is to bring its files into the
/// tree that its folder is of: one that stands already (SOURCE-CLIENT-1500).
///
/// It writes nothing yet, and says of what it met why. Where no folder's
/// record names a tree it names the two kinds (SOURCE-CLIENT-1501); a look it
/// refuses by the look's name (TREE-RECORD-1749); and into a published tree it
/// cannot bring anything until that act stands.
///
/// Whether the tree is a look, the board alone says, and a guest is told it:
/// so this opens no session.
pub fn without_a_kind(board: Option<&Board>, source: &SourceAt) -> Answer {
    let (SourceAt::Folder(folder) | SourceAt::Commit { folder, .. }) = source;
    let mut answer = Answer::new();
    let stop = (|| {
        let folder = std::fs::canonicalize(folder).map_err(|e| Stop::refused(format!("{} is no folder to import: {e}", folder.display())))?;
        let Some((at, config)) = record::nearest(&folder)? else {
            return Err(Stop::refused(
                "This line gives no kind, and no tree stands at this folder to bring its files into. `--private` makes a private tree of them, a look that you alone read; `--published` makes a tree that everyone reads, for good.",
            ));
        };
        let tree = &config.tree;
        answer.tree = Some(tree.clone());
        answer.kept_files = kept_in(&at);
        finished(&at, &config)?;
        let Some(board) = board else {
            return Err(Stop::refused(format!("{} is the folder of the tree {tree}, and whether that is a look was not asked: no board was named (`--board`, or SKEP_BOARD).", at.display())));
        };
        writes_in(board, &at, &config)?;
        Err(Stop::refused(format!("{} An import into a tree that stands does not stand yet.", is_published(&at, tree))))
    })();
    let stop: Result<(), Stop> = stop;
    let mut answer = match stop {
        Ok(()) => answer,
        Err(stop) => ended(answer, Act::Make, stop),
    };
    answer.names_the_copies();
    answer
}

/// Refuses where the tree that the folder at `at` is of is a look, in which
/// no act writes (TREE-RECORD-1749).
///
/// The refusal names the look, and the three ways on: another look, which
/// shows the folder as it now is, a published tree, and a board of one's own.
fn writes_in(board: &Board, at: &Path, config: &Config) -> Result<(), Stop> {
    let tree = &config.tree;
    if !of_this_board(board, config)? {
        return Err(Stop::refused(another_boards(at, config)));
    }
    if published(&Reader::new(board, None), at, tree)? {
        return Ok(());
    }
    let folder = shown(at.as_os_str().as_encoded_bytes());
    Err(Stop::before(
        format!(
            "{folder} is the folder of {tree}, a private look: it is for reading, and no act writes in it. To see the folder as it now is, make another look beside it with `skep import --private`; to have a tree that is worked in, make a published one of the same files with `skep import --published`, which this build does not have yet; or work on a board of your own."
        ),
        Next::Look(at.to_path_buf()),
    ))
}

/// Refuses where the record of the folder at `at` names a state that an export
/// was still going to: the files there are of two states, or not all there
/// (TREE-RECORD-1809).
fn finished(at: &Path, config: &Config) -> Result<(), Stop> {
    let Some(going) = &config.going else { return Ok(()) };
    let (tree, folder) = (&config.tree, at.display());
    Err(Stop::before(
        format!("{folder} is the folder of {tree}, and an export that was bringing it to {} has not ended: its files may be of two states, or not all there. That export is to be finished first.", going.snapshot),
        Next::Export { tree: tree.clone(), folder: at.to_path_buf(), at: going.snapshot.clone() },
    ))
}

/// Why nothing that keeps a folder's record goes on at a board with no chain
/// (SOURCE-CLIENT-1678).
pub(in crate::tree) const NO_CHAIN: &str = "This board gives no chain, the value by which a folder's record tells one board from another made at the same address. No record is written without it.";

/// Reads the first value of the board's chain, in hexadecimal.
///
/// # Errors
///
/// A read that failed, as itself; and [`NO_CHAIN`] where the board answered
/// that it has none.
fn chain_of(board: &Board) -> Result<String, Stop> {
    let term = board.board_term().map_err(Stop::halt)?;
    term.map(|term| hex::encode(&term.chain)).ok_or_else(|| Stop::refused(NO_CHAIN))
}

/// Returns whether the board is the one that a folder's record names, by the
/// first value of its chain.
fn of_this_board(board: &Board, config: &Config) -> Result<bool, Stop> {
    Ok(chain_of(board)? == config.chain)
}

fn another_boards(at: &Path, config: &Config) -> String {
    format!("{0} is the working folder of {1} on another board, {2}: a folder is one tree's. Where that board is gone, move {0}/.skep out of the folder, and run the same line again.", at.display(), config.tree, config.origin)
}

/// Returns whether the tree that the folder at `at` is of is a published one.
fn published(reader: &Reader<'_>, at: &Path, tree: &str) -> Result<bool, Stop> {
    match reader.metadata(tree) {
        Ok(Some(entry)) => crate::board::answers::metadata(&entry).map(|meta| meta.published).ok_or_else(|| Stop::from(Refusal::shape("doc_metadata"))),
        Ok(None) => Err(Stop::refused(format!("{} is the working folder of {tree}, which is not on this board.", at.display()))),
        // The board says so of a private document alone.
        Err(Refusal::Withheld { .. }) => Ok(false),
        Err(refusal) => Err(refusal.into()),
    }
}

/// Why no session stands, with what is known of the board all the same.
struct NoSession {
    /// Whether the board takes uploads.
    uploads: Result<bool, String>,
    /// Whether it trusts the machine it runs on.
    trusts_its_machine: Result<bool, String>,
    /// The account that claimed it.
    claimant: Option<String>,
    /// The reason, for a plan.
    why: String,
    /// The stop an act comes to.
    stop: Stop,
}

/// Reads the board's health, and has a session opened.
fn open(board: &Board, seat: &mut dyn Seat) -> Result<(Health, Opened), Box<NoSession>> {
    let health = board.health().map_err(|halt| {
        let why = format!("the board gave no answer that reads ({})", first_line(&halt));
        Box::new(NoSession { uploads: Err(why.clone()), trusts_its_machine: Err(why.clone()), claimant: None, why, stop: Stop::halt(halt) })
    })?;
    let (uploads, trusts_its_machine) = said_of_itself(&health);
    let Some(claimant) = health.claimant().map(str::to_string) else {
        let why = "this board has not been claimed, so no account can import into it yet".to_string();
        let stop = Stop::refused("This board has not been claimed, so no account can import into it yet.");
        return Err(Box::new(NoSession { uploads, trusts_its_machine, claimant: None, why, stop }));
    };
    match seat.session() {
        Ok(session) => Ok((health, session)),
        Err(halt) => {
            let why = format!("no session of an account's was opened ({})", first_line(&halt));
            Err(Box::new(NoSession { uploads, trusts_its_machine, claimant: Some(claimant), why, stop: Stop::halt(halt) }))
        }
    }
}

/// Returns what a board's health says of the board: whether it takes uploads,
/// and whether it trusts the machine it runs on.
///
/// Each is read off the answer's own member, so that a board that did not say
/// is never taken for one that said no (SP-14).
fn said_of_itself(health: &Health) -> (Result<bool, String>, Result<bool, String>) {
    let said = |of: &str, member: &str| health.body[of][member].as_bool().ok_or_else(|| "the board does not say".to_string());
    (said("media", "uploads"), said("auth", "local_trust"))
}

fn no_bound(halt: &Halt) -> String {
    format!("the board gave no bound on an edition ({})", first_line(halt))
}

/// Reads the source of `wanted` by its rule, and by what the folder's own
/// record says, and looks through each file as it is read, `own` among what is
/// looked for.
fn read_source(wanted: &Wanted, rule: &Rule, recorded: &Recorded, own: Own<'_>) -> Result<Source, Stop> {
    match &wanted.source {
        SourceAt::Folder(folder) => folder::read_recorded(folder, rule, recorded, own),
        SourceAt::Commit { folder, revision } => commit::read_beside(folder, revision, rule, own),
    }
    .map_err(|refused| Stop::refused(refused.to_string()))
}

/// Returns what the tree is called: the name given, or the folder's own, or
/// that of the repository's root where a commit is read.
fn label_of(wanted: &Wanted, source: &Source) -> Vec<u8> {
    wanted.name.clone().unwrap_or_else(|| match &source.origin {
        Origin::Folder(folder) => folder.key.name.clone(),
        Origin::Commit(read) => Key::of(read.root.as_os_str().as_encoded_bytes()).name,
    })
}

/// Makes the plan where no session is there to judge the act by, and puts it
/// in `answer`.
fn plain_plan(wanted: &Wanted, own: &OwnSecrets, told: Told, ground: Ground, answer: &mut Answer) -> Result<(), Stop> {
    let own = own.beside(None);
    let source = read_source(wanted, &wanted.rule, &Recorded::default(), own)?;
    let label = label_of(wanted, &source);
    // With no session nobody reads whose lines count, nor the key they are made
    // under: what was found is told, and that none of them was held against it.
    let why = ground.readers.clone().err().unwrap_or_default();
    let terms = Terms { published: wanted.published, rule: &wanted.rule, label: &label, ground: &ground, own, lines: &|| Lines::not_read(why.clone()) };
    let plan = plan(source, &terms, told, &BTreeMap::new(), &Bounds::default()).map_err(past)?;
    planned(answer, plan);
    Ok(())
}

fn past(past: Past) -> Stop {
    Stop::refused(past.to_string())
}

/// Ends a run at its plan, as the act would end that the plan is of: one that
/// the check for secrets would stop is a refusal, and shows its whole plan.
fn planned(answer: &mut Answer, plan: Plan) {
    answer.ending = if plan.stops() { Ending::Refused } else { Ending::Done };
    answer.said = vec![plan.sentence()];
    answer.found_in(&plan);
    // The plan is what the run says, and names what the owner let pass, once; what
    // stops the act, or would, is said again behind it.
    answer.found = plan.met();
    answer.plan = Some(Box::new(plan));
}

/// Returns the answer a run ends with where it went no further.
fn ended(mut answer: Answer, act: Act, stop: Stop) -> Answer {
    let wrote = answer.wrote;
    let (ending, mut said, next) = match stop {
        Stop::Refused { said, next } => (if wrote { Ending::Stopped } else { Ending::Refused }, said, next),
        Stop::Board(why) => {
            answer.by_the_board = !wrote;
            (if wrote { Ending::Stopped } else { Ending::Refused }, vec![sentence(&why)], None)
        }
        Stop::Lost(halt) => {
            let said = vec![sentence(&first_line(&halt))];
            answer.halt = Some(halt);
            (Ending::Stopped, said, None)
        }
        Stop::Failed(why) => (if wrote { Ending::Stopped } else { Ending::Refused }, vec![sentence(&why)], None),
        Stop::Unknown(why) => (Ending::Unknown, vec![sentence(&why)], None),
        Stop::Changed(files) => {
            // What was staged names the files as they were, so a run that went
            // on would meet the same.
            let next = if answer.titled { Next::Abandon { tree: None } } else { Next::Same };
            let next = if wrote && !answer.titled { None } else { Some(next) };
            let said = format!("Not as the plan read {}: {}. Nothing of {} was sent.", if files.len() == 1 { "it" } else { "them" }, shown_all(&files), if files.len() == 1 { "it" } else { "them" });
            answer.differing_files = files;
            (if wrote { Ending::Stopped } else { Ending::Refused }, vec![said], next)
        }
        Stop::GivenUp => (Ending::Stopped, vec!["The tree was given up while this import went on, so no state was made of it.".to_string()], None),
        Stop::Mismatched(files) => {
            let said = vec![format!("What the board holds is not what was read, at: {}. No state was made of it.", shown_all(&files))];
            answer.differing_files = files;
            (Ending::Mismatched, said, None)
        }
    };
    answer.ending = ending;
    if !wrote && (ending == Ending::Stopped || answer.by_the_board) {
        said.push("Nothing was written.".to_string());
    }
    if wrote && act != Act::Plan {
        said.extend(answer.leavings());
    }
    if !answer.sent.is_empty() {
        said.extend(answer.unplaced());
    }
    answer.next = next.or_else(|| match ending {
        // A run that found everything and wrote nothing can differ too.
        _ if wrote || ending == Ending::Mismatched => Some(answer.way_on(ending, act)),
        Ending::Stopped => Some(Next::Same),
        _ => None,
    });
    answer.said = said;
    answer
}

/// Returns paths, joined for a person.
fn shown_all(paths: &[String]) -> String {
    paths.iter().map(|path| shown(path.as_bytes())).collect::<Vec<String>>().join(", ")
}

impl Answer {
    /// Keeps what the check for secrets found in `plan`, the newest one, for the
    /// answer to say however the run ends.
    fn found_in(&mut self, plan: &Plan) {
        self.found = plan.found();
        self.struck = plan.struck();
    }

    /// Says what a run that stopped after a write left on the board.
    fn leavings(&self) -> Vec<String> {
        let Some(tree) = &self.tree else {
            return vec!["If the tree was made, it stands on this board as one empty private page that nothing names.".to_string()];
        };
        if !self.designated {
            return vec![format!("What landed stays on this board: {tree}, one empty private page that nothing names.")];
        }
        if let Some(Base { snapshot, .. }) = &self.snapshot {
            return vec![format!("The tree {tree} stands, with its state {snapshot}.")];
        }
        let what = match &self.record {
            Some(record) => format!("the private tree {tree}, which has no state, with the words that came in until then in {record}"),
            None => format!("the private tree {tree}, one empty page"),
        };
        vec![format!("What landed stays on this board: {what}.")]
    }

    /// Says which files lie on the board with nothing to name them.
    fn unplaced(&self) -> Vec<String> {
        let first = self.sent.iter().filter_map(|sent| sent.expires).min();
        let named: Vec<String> = self.sent.iter().map(|sent| format!("{}{}", shown(sent.path.as_bytes()), sent.expires.map_or_else(String::new, |expires| format!(" until {}", day(expires))))).collect();
        vec![format!(
            "Sent and not yet placed, each counted against the account until the board lets it go: {}. A start{} finds them there and does not send them again.",
            named.join(", "),
            first.map_or_else(|| " before then".to_string(), |first| format!(" before {}", day(first)))
        )]
    }

    /// Returns what comes after a stop that left something.
    fn way_on(&self, ending: Ending, act: Act) -> Next {
        match &self.tree {
            // The state stands, or the write that was lost may: the same line
            // reads what does.
            _ if self.snapshot.is_some() || ending == Ending::Unknown => Next::Same,
            Some(_) if self.titled && ending == Ending::Mismatched && act == Act::Continue => Next::Abandon { tree: None },
            Some(_) if self.titled => Next::Continue,
            Some(tree) if self.designated => Next::Abandon { tree: Some(tree.clone()) },
            _ => Next::Same,
        }
    }
}

// ── the checks ────────────────────────────────────────────────────────────

/// What the checks came to.
struct Checked {
    plan: Plan,
    /// The folder, where one is read, as the system resolves it, with what of
    /// skep's stood in it.
    folder: Option<(PathBuf, Standing)>,
    way: Way,
}

/// What the act is to do.
enum Way {
    /// Make a tree.
    Make,
    /// Go on with this one.
    GoOn(Box<Landed>),
    /// Nothing: this look stands, and holds what the source does.
    Unchanged(Box<Listed>),
}

/// The account's trees, each with what its record states.
type Stated = Vec<(Listed, Option<Statement>)>;

impl Run<'_> {
    /// Makes the import, or goes on with one, or shows its plan.
    fn made(&mut self, health: &Health) -> Result<(), Stop> {
        let mut held: Option<Held> = None;
        let made = self.under_a_lock(health, &mut held);
        if let Some(held) = held {
            if !self.answer.wrote && !matches!(made, Ok(Some(()))) {
                // An act that wrote nothing leaves the folder as it was.
                held.leave();
            }
        }
        made.map(drop)
    }

    /// Makes the import under the folder's lock, which stands in `held` from
    /// the moment it is taken. `Some` where the folder's record was written.
    ///
    /// The plan is shown before anything is sent, and again where checks made
    /// again came to another: a file can change while this run waits.
    fn under_a_lock(&mut self, health: &Health, held: &mut Option<Held>) -> Result<Option<()>, Stop> {
        let mut shown: Option<Plan> = None;
        loop {
            let Checked { plan, folder, way } = self.checked(health)?;
            self.answer.found_in(&plan);
            if self.wanted.act == Act::Plan {
                // The plan names what the owner let pass, once.
                self.answer.found = plan.met();
                match way {
                    Way::Unchanged(look) => self.unchanged(&look, plan),
                    Way::Make | Way::GoOn(_) => planned(&mut self.answer, plan),
                }
                return Ok(None);
            }
            // What a look's own folder lacks is its record alone.
            let owed = match (&way, &folder) {
                (Way::Unchanged(look), Some((_, standing))) => !names(standing, look),
                (Way::Unchanged(_), None) => false,
                _ => true,
            };
            if !matches!(way, Way::Unchanged(_)) && shown.as_ref() != Some(&plan) {
                self.seat.shown(&plan);
            }
            if let (Some((at, standing)), None, true) = (&folder, &held, owed) {
                let mut waited = false;
                let seat = &mut self.seat;
                *held = Some(record::take(at, &mut || {
                    waited = true;
                    seat.waiting();
                })?);
                // What another run did while this one waited, or between its
                // checks and the lock, is met by the checks made again.
                if waited || !same(standing, &record::look(at)?) {
                    shown = Some(plan);
                    continue;
                }
            }
            if let Some(held) = &held {
                self.looked = held.moment()?;
            }
            match way {
                Way::Unchanged(look) => {
                    let written = match (&folder, held.as_ref(), owed) {
                        (Some((_, standing)), Some(held), true) => Some(self.record_of(&look, &plan, standing, held)?),
                        _ => None,
                    };
                    self.unchanged(&look, plan);
                    return Ok(written);
                }
                Way::Make | Way::GoOn(_) => {
                    let landed = if let Way::GoOn(landed) = way { *landed } else { Landed::default() };
                    if let (Some(held), Some(_)) = (held.as_ref(), &folder) {
                        held.trial(self.filesystem, plan.source.entries.iter().map(|entry| entry.path.as_str()))?;
                    }
                    self.act(plan, landed, folder.as_ref().map(|(_, standing)| standing).zip(held.as_ref()))?;
                    return Ok(folder.map(drop));
                }
            }
        }
    }

    /// Ends the run where nothing has changed since `look`.
    fn unchanged(&mut self, look: &Listed, plan: Plan) {
        let address = &look.tree.address;
        self.answer.ending = Ending::Unchanged;
        self.answer.said = vec![format!("Nothing has changed since your look {address}. Nothing was written."), PINS_NOTHING.to_string()];
        self.answer.tree = Some(address.clone());
        self.answer.record.clone_from(&look.record);
        self.answer.snapshot = look.came.snapshot().map(|(snapshot, position)| Base { snapshot: snapshot.to_string(), position });
        self.answer.trees = vec![look.clone()];
        self.answer.plan = Some(Box::new(plan));
    }

    /// Shows the plan of a published import, over what the board tells. The
    /// act itself is refused, so nothing but the plan is judged.
    fn planned_published(&mut self, health: &Health) -> Result<(), Stop> {
        let own = self.own.beside(Some(self.token));
        let source = read_source(self.wanted, &self.wanted.rule, &Recorded::default(), own)?;
        let near = self.trees().map(|stated| of_trees(&stated, commit_id(&source))).map_err(|stop| stop.said());
        let ground = self.ground(Err("only a private import's plan says it".to_string()), near, None);
        let told = self.told(health, goes_by_upload(&source));
        let label = label_of(self.wanted, &source);
        let terms = Terms { published: true, rule: &self.wanted.rule, label: &label, ground: &ground, own, lines: &|| Lines::read_for(self.board, self.token, &self.account) };
        let plan = plan(source, &terms, told, &BTreeMap::new(), &self.bounds).map_err(past)?;
        planned(&mut self.answer, plan);
        Ok(())
    }

    /// Reads what the board tells of itself and of the account, each thing it
    /// does not with the reason.
    fn told(&self, health: &Health, goes: bool) -> Told {
        let (uploads, trusts_its_machine) = said_of_itself(health);
        // What was sent is asked for only where a file is to go the same way.
        let deposits = match (goes, &uploads) {
            (false, _) => Err("no file goes by the upload".to_string()),
            (true, Ok(false)) => Err("this board takes no uploads".to_string()),
            (true, _) => deposits(self.board, Some(self.token)).map_err(|fault| format!("the board did not say what the account has left ({})", first_line(&fault))),
        };
        Told {
            uploads,
            bound: EditionBound::read(self.board, &self.account).map_err(|halt| no_bound(&halt)),
            deposits,
            account: Some(self.account.clone()),
            trusts_its_machine,
        }
    }

    fn ground(&self, readers: Result<Vec<Grantee>, String>, trees: Result<Vec<Listed>, String>, older_look: Option<Listed>) -> Ground {
        // Of a commit no record is written, and a plan may lack it.
        let chain = self.chain.clone().or_else(|| self.board.board_term().ok().flatten().map(|term| hex::encode(&term.chain)));
        Ground { board: Some(Named { origin: self.board.dialed().to_string(), chain }), readers, trees, older_look }
    }

    /// Reads the account's trees, and what each one's record states.
    ///
    /// One whose statement does not read is kept, and matches no source.
    fn trees(&self) -> Result<Stated, Stop> {
        let reader = self.reader();
        let listed = trees(&reader, &self.account)?;
        let stated = stated(&reader, &listed)?;
        Ok(listed.into_iter().zip(stated.into_iter().map(|statement| statement.and_then(Result::ok))).collect())
    }

    /// Makes every check there is before a write, in the order of
    /// TREE-RECORD-1664 and TREE-RECORD-1665, and plans.
    fn checked(&mut self, health: &Health) -> Result<Checked, Stop> {
        let planning = self.wanted.act == Act::Plan;
        self.has_a_home()?;

        // The folder's own record, ahead of the read that goes by it.
        let folder = match &self.wanted.source {
            SourceAt::Commit { .. } => None,
            SourceAt::Folder(folder) => {
                let at = std::fs::canonicalize(folder).map_err(|e| Stop::refused(format!("{} is no folder to import: {e}", folder.display())))?;
                let standing = record::look(&at)?;
                Some((at, standing))
            }
        };
        if folder.is_some() {
            // The act ends by writing the folder's record, which names the
            // board by it; a plan writes none, and only a read that failed
            // fails nothing there (TREE-RECORD-1710).
            self.chain = match chain_of(self.board) {
                Err(Stop::Refused { said, next }) => return Err(Stop::Refused { said, next }),
                Err(_) if planning => None,
                chain => Some(chain?),
            };
        }
        let mut recorded = Recorded::default();
        match folder.as_ref().map(|(at, standing)| (at, standing)) {
            Some((at, Standing::Others { holds })) => return Err(others(at, holds)),
            Some((at, Standing::Exporting)) => {
                self.answer.kept_files = kept_in(at);
                return Err(Stop::refused(format!(
                    "The `.skep` in {} is of an export that stopped before it wrote the folder's record. Run that export again, or, where it is not wanted, take `.skep` out of the folder and run the same line again.",
                    at.display()
                )))
            }
            Some((at, Standing::Unfinished)) => self.answer.kept_files = kept_in(at),
            Some((at, Standing::Record(record))) => {
                self.answer.kept_files = kept_in(at);
                finished(at, &record.config)?;
                self.gives_way(at, record)?;
                recorded.paths = record.files.iter().flatten().map(|file| file.path.as_bytes().to_vec()).collect();
                recorded.by_export = record.config.made_by == record::MadeBy::Export;
            }
            _ => {}
        }

        let own = self.own.beside(Some(self.token));
        let mut source = read_source(self.wanted, &self.wanted.rule, &recorded, own)?;
        let key = key_of(&source);
        let stated = self.trees()?;
        let of_it: Vec<(Listed, Statement)> = listed_with(&stated, &key).filter_map(|(listed, statement)| Some((listed.clone(), statement.clone()?))).collect();
        if let (OutsideKey::Folder { .. }, Some((listed, _))) = (&key, of_it.iter().find(|(listed, _)| listed.tree.published && matches!(listed.came, Came::Finished { .. }))) {
            self.answer.tree = Some(listed.tree.address.clone());
            self.answer.trees = vec![listed.clone()];
            let at = folder.as_ref().map_or(Path::new("."), |(at, _)| at);
            return Err(Stop::before(into_a_tree(at, &listed.tree.address), Next::WithNoKind));
        }

        // A stopped one of the same source, before a finished one.
        let going_on = self.latest_stopped(&of_it)?;
        let looks = |(listed, _): &&(Listed, Statement)| !listed.tree.published && listed.came.snapshot().is_some();
        // The newest is the one whose snapshot landed last, and never the one
        // minted last: of two looks the one begun first may end last.
        let newest = of_it.iter().filter(looks).max_by_key(|(listed, _)| listed.came.snapshot().and_then(|(_, at)| at)).cloned();

        let goes_on = self.wanted.act == Act::Continue;
        let mut rule = self.wanted.rule.clone();
        match (&going_on, goes_on) {
            (None, true) => {
                let stands = newest.as_ref().map_or_else(String::new, |(look, _)| format!(" Your look {} of it stands whole.", look.tree.address));
                return Err(Stop::before(format!("No import of this stopped, so there is none to go on with.{stands}"), Next::Same).without_next_where(newest.is_some()));
            }
            (Some((tree, statement)), false) => {
                let label = label_of(self.wanted, &source);
                return Err(self.stopped_already(tree, statement, &label));
            }
            (Some((tree, statement)), true) => {
                let differs = differing(&self.wanted.rule, statement, &label_of(self.wanted, &source), tree.label.as_deref());
                if !differs.is_empty() {
                    let said = format!("The import of {} was started under other options: {} differ. It goes on under the ones it was started with, or is given up.", tree.tree.address, named_options(&differs));
                    self.answer.differing_options = differs;
                    self.answer.tree = Some(tree.tree.address.clone());
                    return Err(Stop::before(said, Next::Abandon { tree: None }));
                }
                // By the cap the stopped run read by (TREE-RECORD-1741).
                if let Some(cap) = statement.options.per_file_cap.filter(|cap| *cap != self.wanted.rule.per_file_cap()) {
                    rule = Rule::new(rule.exclude().to_vec(), rule.per_byte().iter().cloned().collect(), cap).map_err(|fault| Stop::Failed(fault.to_string()))?;
                    source = read_source(self.wanted, &rule, &recorded, own)?;
                }
            }
            (None, false) => {}
        }
        if source.entries.is_empty() {
            return Err(Stop::refused("No file here comes in, so there is nothing to look at."));
        }

        let readers = self.readers().map_err(|stop| stop.said());
        let readers = if planning { readers } else { Ok(readers.map_err(|why| Stop::Failed(format!("who holds a grant of the whole account was not read: {why}")))?) };
        let mut told = self.told(health, goes_by_upload(&source));
        if let (Some((tree, statement)), true) = (&going_on, goes_on) {
            // What the stopped run left out for want of an upload stays out.
            if statement.options.no_uploads == Some(true) {
                told.uploads = Ok(false);
            } else if told.uploads == Ok(false) && goes_by_upload(&source) {
                return Err(Stop::refused(format!("This board takes no uploads now, and the import of {} that stopped took files that go by one. It can go on once the board takes them again.", tree.tree.address)));
            }
        }
        let near = of_trees(&stated, commit_id(&source));
        let compared = match &newest {
            Some((look, statement)) if !goes_on => Some(self.compared(look, statement, &source, told.uploads == Ok(true))?),
            _ => None,
        };
        let changed = compared.as_ref().is_some_and(|compared| *compared != Compared::Same);
        let older = newest.as_ref().filter(|_| changed).map(|(look, _)| look.clone());
        let ground = self.ground(readers, Ok(near), older);
        let label = label_of(self.wanted, &source);
        let bounds = self.bounds;
        let (board, token, account) = (self.board, self.token, self.account.clone());
        let make = |source: Source, told: Told| {
            let terms = Terms { published: false, rule: &rule, label: &label, ground: &ground, own, lines: &|| Lines::read_for(board, token, &account) };
            plan(source, &terms, told, &BTreeMap::new(), &bounds).map_err(past)
        };
        if let (Some((look, _)), Some(Compared::Same)) = (newest, compared) {
            return Ok(Checked { plan: make(source, told)?, folder, way: Way::Unchanged(Box::new(look)) });
        }
        let (way, placed) = match going_on {
            Some((tree, _)) => {
                let landed = self.landed(&tree, &source, &label, told.uploads != Ok(false))?;
                let placed = landed.placed.clone();
                (Way::GoOn(Box::new(landed)), placed)
            }
            None => (Way::Make, BTreeSet::new()),
        };
        let told = self.with_a_place(told, &source, &placed, planning)?;
        let mut plan = make(source, told)?;
        if let Way::GoOn(landed) = &way {
            // The one that stands is the one the tree will have.
            plan.statement.clone_from(&landed.statement);
        }
        if plan.source.entries.is_empty() {
            return Err(Stop::refused("No file here comes in: every one of them goes by the upload, and this board takes none."));
        }
        if let (Some((at, _)), true) = (&folder, planning) {
            self.apart(at, &plan)?;
        }
        Ok(Checked { plan, folder, way })
    }

    /// Says, at a plan alone, which paths stand on another filesystem than the
    /// folder's own. Whether that one exchanges two files is asked by the act,
    /// since it takes a write.
    fn apart(&self, at: &Path, plan: &Plan) -> Result<(), Stop> {
        use std::os::unix::fs::MetadataExt;
        let own = std::fs::metadata(at).map_err(|e| Stop::Failed(format!("{}: {e}", at.display())))?.dev();
        let own = self.filesystem.device(at, own);
        Ok(record::apart(at, own, self.filesystem, plan.source.entries.iter().map(|entry| entry.path.as_str()))?)
    }

    /// Refuses where the account has no home: a tree is never its first
    /// document (TREE-RECORD-1192, TREE-RECORD-1193).
    fn has_a_home(&self) -> Result<(), Stop> {
        match self.reader().metadata(&doc_1_of(&self.account))? {
            Some(_) => Ok(()),
            None => Err(Stop::before("This account has no home page yet. Run `skep bind` first; it makes one.", Next::Bind)),
        }
    }

    /// Refuses where the folder's record at `at` is not one that gives way to
    /// a look: another board's, another tree's, or another account's look
    /// (SOURCE-CLIENT-1109, SOURCE-CLIENT-1111).
    fn gives_way(&mut self, at: &Path, record: &Record) -> Result<(), Stop> {
        let Config { tree, principal, .. } = &record.config;
        self.answer.tree = Some(tree.clone());
        if !of_this_board(self.board, &record.config)? {
            return Err(Stop::refused(another_boards(at, &record.config)));
        }
        if published(&self.reader(), at, tree)? {
            return Err(Stop::before(into_a_tree(at, tree), Next::WithNoKind));
        }
        let at = at.display();
        let account = account_of(tree).unwrap_or_default();
        if account != self.account {
            // An export into the folder may have been made by a third.
            let (whose, next) = match principal.filter(|principal| *principal != self.principal) {
                Some(principal) => (format!(" as principal {principal}"), Some(Next::As(principal))),
                None => (String::new(), None),
            };
            return Err(Stop::Refused {
                said: vec![format!(
                    "{at} is the folder of a look of another account, {account}. Whoever holds that account's key can go on{whose}; anyone else can import a copy of the folder, without its `.skep`, under their own account."
                )],
                next,
            });
        }
        self.answer.tree = None;
        Ok(())
    }

    /// Reads who holds a live grant of the whole account, and so reads each
    /// document of it, those yet to be made among them.
    fn readers(&self) -> Result<Vec<Grantee>, Stop> {
        let issued = issued(self.board, Some(self.token), &self.account).map_err(Stop::halt)?;
        let whole = |prefix: &str| self.account == prefix || self.account.starts_with(&format!("{prefix}."));
        Ok(issued.into_iter().filter(|(grant, state)| *state == GrantState::Live && whole(&grant.prefix.to_string())).map(|(grant, _)| grant.grantee).collect())
    }

    /// Returns the refusal of a plain start whose source is a stopped tree's
    /// (TREE-RECORD-1424 to TREE-RECORD-1426).
    fn stopped_already(&mut self, tree: &Listed, statement: &Statement, label: &[u8]) -> Stop {
        let address = &tree.tree.address;
        let Came::Short(reached) = tree.came else { return Stop::Failed(format!("{address} has a state")) };
        let mut said = vec![format!(
            "An import of this stopped {}, or still goes on: its tree is {address}, and its record {}.",
            reached.stopped().unwrap_or("on its way"),
            tree.record.as_deref().unwrap_or("does not stand yet")
        )];
        if let Some(newest) = tree.newest.or(tree.started) {
            said.push(format!("Its newest write is at position {}{}.", newest.at, newest.time.map_or_else(String::new, |time| format!(", {}", clock(time)))));
        }
        let differs = differing(&self.wanted.rule, statement, label, tree.label.as_deref());
        if !differs.is_empty() {
            said.push(format!("It was started under other options: {} differ.", named_options(&differs)));
        }
        let others: Vec<&str> = self.answer.trees.iter().skip(1).map(|tree| tree.tree.address.as_str()).collect();
        if !others.is_empty() {
            said.push(format!("Another of this source stopped too: {}.", others.join(", ")));
        }
        said.push("To go on with it: `skep import --continue`; to give it up: `skep import --abandon`.".to_string());
        self.answer.differing_options = differs;
        self.answer.tree = Some(address.clone());
        self.answer.record.clone_from(&tree.record);
        Stop::Refused { said, next: Some(Next::Continue) }
    }

    /// Returns, of the trees of one source, the stopped one that a run goes on
    /// with or gives up: the one written to last, by its newest write. Every
    /// stopped one stands in the answer, that one first.
    fn latest_stopped(&mut self, of_it: &[(Listed, Statement)]) -> Result<Option<(Listed, Statement)>, Stop> {
        let (mut listed, statements): (Vec<Listed>, Vec<Statement>) = of_it.iter().filter(|(listed, _)| listed.came.is_stopped()).cloned().unzip();
        if listed.is_empty() {
            return Ok(None);
        }
        newest_writes(&self.reader(), &self.account, &mut listed)?;
        let mut both: Vec<(Listed, Statement)> = listed.into_iter().zip(statements).collect();
        both.sort_by_key(|(listed, _)| std::cmp::Reverse(listed.newest.or(listed.started).map(|moment| moment.at)));
        self.answer.trees = both.iter().map(|(listed, _)| listed.clone()).collect();
        Ok(Some(both.swap_remove(0)))
    }

    // ── a place for the uploads ───────────────────────────────────────

    /// Refuses where a file is still to be sent and the account has no place
    /// left for an upload, unless a person's typed word makes one
    /// (TREE-RECORD-1669, TREE-RECORD-1671, TREE-RECORD-1676); returns what the
    /// board tells after it.
    fn with_a_place(&mut self, told: Told, source: &Source, placed: &BTreeSet<uploads::Held>, planning: bool) -> Result<Told, Stop> {
        let open = match &told.deposits {
            Ok(deposits) if told.uploads == Ok(true) && wants_a_place(source, deposits, placed) => deposits.uploads.clone(),
            Ok(_) => return Ok(told),
            // No file goes by the upload, or the board takes none.
            Err(_) if told.uploads != Ok(true) || !goes_by_upload(source) => return Ok(told),
            Err(_) if planning => return Ok(told),
            Err(why) => {
                return Err(Stop::Failed(format!(
                    "what this account has sent was not read, and a file is only sent where it is known not to be there already: {why}. The list is of every file sent in the last days, and one too long to read is read again once they lapse"
                )))
            }
        };
        let mut said = vec!["This account has no place left for another upload.".to_string()];
        said.extend(open.iter().map(unfinished));
        let ends = !planning && self.seat.ends(&said, &open);
        if !ends {
            let first = open.iter().map(|open| open.expires).min().unwrap_or_default();
            said.push(format!("The first lapses on {}. From that day the same line can go on.", day(first)));
            return Err(Stop::Refused { said, next: Some(Next::Same) });
        }
        let mut sending = Vec::new();
        for upload in &open {
            match end(self.board, Some(self.token), &upload.id) {
                Ok(()) => {}
                // It lapsed, or another ended it.
                Err(ActFault::Refused(refusal)) if refusal.why == UploadWhy::NoUpload => {}
                Err(ActFault::Refused(refusal)) if refusal.why == UploadWhy::UploadHeld => sending.push(unfinished(upload)),
                Err(fault) => return Err(fault.into()),
            }
        }
        if !sending.is_empty() {
            self.seat.told(&format!("Still being sent, and left: {}.", sending.join("; ")));
        }
        let deposits = deposits(self.board, Some(self.token))?;
        if wants_a_place(source, &deposits, placed) {
            return Err(Stop::before("Every upload of this account is still being sent, so no place is free yet.", Next::Same));
        }
        self.seat.told("The uploads are ended, and the import goes on.");
        Ok(Told { deposits: Ok(deposits), ..told })
    }
}

// ── the act ───────────────────────────────────────────────────────────────

impl Run<'_> {
    /// Makes the tree that `plan` says, or what is missing of the one that
    /// `landed` says stands, and then the record of the folder it was read
    /// from.
    fn act(&mut self, plan: Plan, landed: Landed, folder: Option<(&Standing, &Held)>) -> Result<(), Stop> {
        let goes_on = landed.tree.is_some();
        let done = self.steps(&plan, landed, folder);
        if goes_on {
            (self.answer.adopted, self.answer.landed) = (Some(self.kept), Some(self.made));
        }
        if done.is_ok() {
            self.answer.ending = Ending::Landed;
            self.answer.said = self.said(&plan, goes_on);
        }
        self.answer.plan = Some(Box::new(plan));
        done
    }

    /// Takes the steps of the act in their one order. No write follows one
    /// that failed.
    fn steps(&mut self, plan: &Plan, landed: Landed, folder: Option<(&Standing, &Held)>) -> Result<(), Stop> {
        self.send_files(plan, &landed.placed)?;
        Again::of(&plan.source).unmoved()?;
        let goes_on = landed.tree.is_some();
        let Landed { tree, at, designation, mut draft, ahead, .. } = landed;
        let (tree, at, designation, ahead) = match tree {
            Some(tree) => (tree, at, designation, ahead),
            None => {
                let id = self.id();
                let (tree, at) = self.mint(&frames::create_document(&self.account, false, Some(&id)))?;
                self.answer.tree = Some(tree.clone());
                let id = self.id();
                let designation = self.link(home::designation(&tree, &self.account, Some(&id)))?;
                self.answer.designated = true;
                let id = self.id();
                let (record, minted) = self.mint(&frames::create_document(&self.account, false, Some(&id)))?;
                self.answer.record = Some(record.clone());
                draft = Draft { address: record, stands: 0, as_of: minted };
                let list = match &plan.source.origin {
                    Origin::Folder(_) => list_of(&took(&plan.source.entries)),
                    // Its id names every file of it.
                    Origin::Commit(_) => Vec::new(),
                };
                let ahead = self.stage_opening(&mut draft, &list, &plan.statement, &plan.label)?;
                let label = &plan.words.label;
                let label = self.arranged(&draft.address, draft.stands)?.of(ahead + label.start, label.end - label.start);
                let id = self.id();
                self.link(home::title(&tree, &label, Some(&id)))?;
                self.answer.titled = true;
                (tree, at, designation, ahead)
            }
        };
        self.stage_words(&mut draft, ahead, plan)?;
        let words = self.arranged(&draft.address, draft.stands)?.after(ahead);
        let mut found = if goes_on { self.found(&tree, at, plan, &words)? } else { Found::nothing(plan.source.entries.len()) };
        let documents = self.make_drafts(plan, &words, &mut found)?;
        let links = self.name_files(&tree, plan, &words, &documents, &mut found)?;
        let names = self.make_pieces(&tree, plan, &documents, &links, &found)?;
        let base = self.seal(&tree, &designation, plan, &words, &documents, &names)?;
        if let Some((standing, held)) = folder {
            self.write_record(&tree, &base, plan, &documents, standing, held)?;
        }
        Ok(())
    }

    /// Says what a landing made.
    fn said(&self, plan: &Plan, goes_on: bool) -> Vec<String> {
        let tree = self.answer.tree.as_deref().unwrap_or_default();
        let snapshot = self.answer.snapshot.as_ref().map_or("", |base| base.snapshot.as_str());
        let files = plan.source.entries.len();
        let files = format!("{files} {}", if files == 1 { "file" } else { "files" });
        let mut said = vec![match &plan.source.origin {
            Origin::Folder(folder) => format!("{} is now the folder of the private tree {tree}, a look at its {files}, whose state is {snapshot}.", shown(folder.real.as_os_str().as_encoded_bytes())),
            Origin::Commit(read) => format!("Commit {} is in the private tree {tree}, a look at its {files}, whose state is {snapshot}.", read.commit),
        }];
        said.push(PINS_NOTHING.to_string());
        if goes_on {
            let count = |made: Made| format!("{} of the files' drafts, {} of the links that name them and {} of the pieces", made.files, made.names, made.pieces);
            said.push(format!("Found from the run before and kept: {}. Made by this one: {}.", count(self.kept), count(self.made)));
        }
        if let Some(older) = &plan.ground.older_look {
            said.push(format!("Your older look {} stays beside it.", older.tree.address));
        }
        said
    }
}

impl Answer {
    /// Says which files stand set aside in the folder, however the run ended:
    /// each is the only copy of what somebody wrote, and the export that set it
    /// aside may have been stopped before it said so.
    fn names_the_copies(&mut self) {
        if !self.kept_files.is_empty() {
            self.said.push(format!("Set aside in `{}/{}` before, and left there: {}.", record::FOLDER, record::ASIDE, self.kept_files.join(", ")));
        }
    }
}

impl Stop {
    /// Returns the reason alone, for a plan that says what it could not ask.
    fn said(&self) -> String {
        match self {
            Stop::Refused { said, .. } => said.join(" "),
            Stop::Board(why) | Stop::Unknown(why) | Stop::Failed(why) => why.clone(),
            Stop::Lost(halt) => first_line(halt),
            Stop::Mismatched(files) | Stop::Changed(files) => shown_all(files),
            Stop::GivenUp => "the tree was given up".to_string(),
        }
    }

    /// Returns the stop with nothing next, where `so`.
    fn without_next_where(self, so: bool) -> Stop {
        match self {
            Stop::Refused { said, .. } if so => Stop::Refused { said, next: None },
            stop => stop,
        }
    }
}

/// What a look is, said in every answer over one (SOURCE-CLIENT-1525,
/// TREE-RECORD-1755).
const PINS_NOTHING: &str = "It is a look, for reading, and stays one: it pins nothing, so it shows what its files hold when it is read. A link you make on it stays on it, and a published tree is made of new words beside it.";

/// Returns whether an account with these deposits has every place for an
/// upload taken, and a file of `source` is still to be sent.
fn wants_a_place(source: &Source, deposits: &Deposits, placed: &BTreeSet<uploads::Held>) -> bool {
    let unsent = |entry: &super::source::Entry| uploads::uploaded(entry).is_some_and(|cell| deposits.find(cell).is_none() && !placed.contains(&(cell.hash, cell.size)));
    deposits.uploads.len() >= PLACES && source.entries.iter().any(unsent)
}

/// Returns whether a file of `source` goes by the media upload.
fn goes_by_upload(source: &Source) -> bool {
    source.entries.iter().any(|entry| matches!(entry.content, Content::File { upload: true, .. }))
}

/// Returns what the board knows a source by (TREE-RECORD-1769).
fn key_of(source: &Source) -> OutsideKey {
    match &source.origin {
        Origin::Folder(folder) => OutsideKey::Folder { name: folder.key.name.clone(), path_sha256: folder.key.path_sha256.clone() },
        Origin::Commit(read) => OutsideKey::Commit { id: read.commit.clone() },
    }
}

/// Returns the same of a source that is not read.
fn key_of_source(source: &SourceAt) -> Result<OutsideKey, Stop> {
    match source {
        SourceAt::Folder(folder) => {
            let real = std::fs::canonicalize(folder).map_err(|e| Stop::refused(format!("{} is no folder: {e}", folder.display())))?;
            let Key { name, path_sha256 } = Key::of(real.as_os_str().as_encoded_bytes());
            Ok(OutsideKey::Folder { name, path_sha256 })
        }
        SourceAt::Commit { folder, revision } => commit::named(folder, revision).map(|id| OutsideKey::Commit { id }).map_err(|refused| Stop::refused(refused.to_string())),
    }
}

/// Returns the trees whose record says that it was made of what `key` names.
fn listed_with<'s>(stated: &'s Stated, key: &'s OutsideKey) -> impl Iterator<Item = &'s (Listed, Option<Statement>)> {
    stated.iter().filter(move |(_, statement)| statement.as_ref().and_then(|statement| statement.key.as_ref()) == Some(key))
}

/// Returns the commit whose files a source is, whole.
fn commit_id(source: &Source) -> Option<&str> {
    match &source.origin {
        Origin::Commit(read) => Some(&read.commit),
        Origin::Folder(folder::Folder { by: folder::By::Git(folder::WorkTree { head: Some(folder::Head { commit, whole: true, .. }), .. }), .. }) => Some(commit),
        Origin::Folder(_) => None,
    }
}

/// Returns the trees a plan names: each with no title, and each published one
/// whose state is of `commit`.
fn of_trees(stated: &Stated, commit: Option<&str>) -> Vec<Listed> {
    let bears = |(listed, statement): &&(Listed, Option<Statement>)| match listed.came {
        Came::Short(Reached::Tree) => true,
        Came::Finished { .. } => listed.tree.published && commit.is_some() && statement.as_ref().and_then(|statement| statement.commit.as_deref()) == commit,
        Came::Short(_) => false,
    };
    stated.iter().filter(bears).map(|(listed, _)| listed.clone()).collect()
}

/// Returns the options of a person's in which a run differs from a record
/// (TREE-RECORD-1738), by the names they are given under.
fn differing(rule: &Rule, statement: &Statement, label: &[u8], stands: Option<&[u8]>) -> Vec<String> {
    let options = &statement.options;
    let mut differs = Vec::new();
    if options.published != Some(false) {
        differs.push("--private");
    }
    if options.exclude.as_deref() != Some(rule.exclude()) {
        differs.push("--exclude");
    }
    if options.per_byte.as_ref().is_none_or(|per_byte| !per_byte.iter().eq(rule.per_byte())) {
        differs.push("--per-byte");
    }
    if stands != Some(label) {
        differs.push("--name");
    }
    differs.into_iter().map(str::to_string).collect()
}

fn named_options(differs: &[String]) -> String {
    differs.iter().map(|option| format!("`{option}`")).collect::<Vec<String>>().join(", ")
}

/// Returns the refusal over a `.skep` that is not a folder's record.
///
/// It is said to hold a person's keys where it does, and only there
/// (SOURCE-CLIENT-1638).
fn others(at: &Path, holds: &str) -> Stop {
    let keys = if record::holds_keys(at) { ", as the one that holds a person's keys does" } else { "" };
    Stop::refused(format!("The `.skep` in {} is no record of a working folder: it holds {holds}{keys}. It is left as it is. A folder beneath this one can be imported.", at.display()))
}

/// Says that a folder is a published tree's, which an import with a kind does
/// not go into.
fn into_a_tree(at: &Path, tree: &str) -> String {
    format!("{} An import with neither `--private` nor `--published` brings files into a tree that stands, and does not stand yet.", is_published(at, tree))
}

fn is_published(at: &Path, tree: &str) -> String {
    format!("{} is the folder of the tree {tree}, which is published.", at.display())
}

/// Returns whether `standing` is the record of `look`'s state.
fn names(standing: &Standing, look: &Listed) -> bool {
    matches!(standing, Standing::Record(record) if record.config.tree == look.tree.address && record.files.is_some())
}

/// Returns whether nothing of the folder's record moved between two looks: an
/// unfinished one holds no more than none does.
pub(in crate::tree) fn same(before: &Standing, now: &Standing) -> bool {
    let nothing = |standing: &Standing| matches!(standing, Standing::Nothing | Standing::Unfinished);
    before == now || nothing(before) && nothing(now)
}

/// Lists the files set aside in the folder at `at`, by their places in the
/// folder that holds them.
fn kept_in(at: &Path) -> Vec<String> {
    let aside = format!("{}/{}/", record::FOLDER, record::ASIDE);
    super::export::kept_in(at).iter().map(|kept| shown(kept.strip_prefix(&aside).unwrap_or(kept).as_bytes())).collect()
}

/// The most bytes a file may have to go by the upload, where no board says
/// another: the board's own cap (MEDIA-1169).
pub const PER_FILE_CAP: u64 = MAX_FILE_BYTES;
