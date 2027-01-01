//! An import of a project's files as a tree: the act, its checks, and how it ends.
//!
//! [`import`] reads a folder or a git commit, checks everything that can be
//! known before a write, shows the plan, and then makes the tree: a private look,
//! which its owner reads and nobody works in (TREE-RECORD-1749), or a published
//! project, which anybody reads for good. [`abandon()`] gives up one that stopped.
//!
//! **A published import is of a commit, or of a folder as it stands**, once it has a
//! yes to exactly its plan (`publish`). A folder that holds what its commit does not is
//! refused before the yes, unless the line says that it is meant so.
//!
//! **Everything that would come in is looked through for secrets** as it is
//! read. A private import is told what was found and goes on (PUB-2841): where
//! its plan is shown, and in its answer however it ended, since a run that
//! finds nothing changed shows no plan. No answer repeats a secret, one that
//! stands in a name among them, and none gives a fingerprint of a file that
//! holds one (TREE-RECORD-1955). A published import is stopped by a match
//! (PUB-2832).
//!
//! **A look asks nothing, but where another account would read it at once**
//! (TREE-RECORD-1967): one that is neither above this account nor beneath it, and holds a
//! grant of the whole of it, reads each word as it comes in. Such an import waits for a
//! yes to exactly its plan, which says who that is.
//!
//! **The order of a look's act** (TREE-RECORD-1655). Each step stands on the one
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
//!    and its name at once, so that a stop leaves one page without a name at
//!    the most; then the symlinks are named, and the pieces made, leaves first
//!    (`look`);
//! 7. all of it is read back as a reader reads it and held to the source;
//! 8. the designation is read again, the snapshot is written, and read back;
//! 9. for a folder, its record is written ([`record`]).
//!
//! **A plan that no longer holds is made again** (TREE-RECORD-1865). Where a
//! file of the folder changes between the plan that was shown and the first
//! write, or the run had to wait for the folder's lock, every check is made
//! again; where that comes to another plan, what moved is said and the plan
//! shown, and the import goes on by it once. A second change ends the run. A
//! file that came meanwhile, and an ignore file that did, change nothing that
//! was read: so the folder is listed once more, with nothing read of it, just
//! before the first write.
//!
//! **A stop leaves what landed, and a second start goes on with nothing
//! unasked** (`goes_on`). A plain start that meets a stopped tree of the same
//! source is refused, and says all that a person needs to choose between the
//! two ways on, neither of which it hands on as the next command
//! (TREE-RECORD-1424, TREE-RECORD-1425): whether the first run still lives no
//! read can tell.
//!
//! **An interrupt is answered** (TREE-RECORD-1845): from the first file sent or
//! the first write on, a run that is interrupted makes no other write, and says
//! what stands ([`Seat::begins`], [`Seat::interrupted`]).
//!
//! **No failed read is read as an absence** (SP-14): a look for a tree, a
//! link, a deposit or a draft that did not answer ends the run.
//!
//! **The lock.** A run over a folder holds the folder's lock from before its
//! first upload or write to its end.
//!
//! **Files that are named one by one** come into an open change of a tree that stands, and
//! make none: [`named`] finds and reads them, and the writes are
//! [`change::bring`](crate::change::bring)'s.
//!
//! Its parts: `ask`, how a request is made; `ended`, how a run ends; `checks`,
//! all that comes before a write, and `keys`, which keeps a person's keys out ahead of
//! them all; `goes_on`, what a stop left and what the
//! source is beside it; `staging`, the record's draft; `uploads`, the second
//! read and the sending; `look`, the files' drafts to the snapshot; `abandon`;
//! and, of a published import alone, `ground`, its checks and its plan,
//! `knows`, what this machine keeps of the project,
//! `doing`, what a person is told that it is at, `publish`, its yes and its act, `parts`, how its record goes out, `signed`,
//! its writes, `proof`, the folder that it is proven in, `stands`, what an earlier
//! run left of it, `working`, the folder that a project was made of, `later`, what that is
//! beside what has landed in the project since, and `public`, what is public of it by when.

mod abandon;
mod ask;
mod checks;
mod doing;
mod ended;
mod goes_on;
mod ground;
mod keys;
mod knows;
mod later;
mod look;
pub mod named;
mod parts;
mod proof;
mod public;
mod publish;
mod signed;
mod staging;
mod stands;
mod uploads;
mod working;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::board::{frames, Board, ChangesAnswer, ChangesQuery, Health, Rejection, Token, Venue};
use crate::halt::Halt;
use crate::leak_gate::{Own, OwnSecrets};
use crate::media::upload::Upload;
use crate::media::MAX_FILE_BYTES;
use crate::sign::Signer;

use super::export::Row;
use super::home::{self, Listed};
use super::known::Known;
use super::plan::said::{clock, row, the_check, Struck};
use super::plan::since::Since;
use super::plan::uploads::Stored;
use super::plan::{Bounds, Plan};
use super::read::Reader;
use super::record::{self, Base, Filesystem, Held, Standing};
use super::source::class::Rule;
use super::source::{commit, folder, shown, Origin};
use super::typed::{Options, Settings, Typed};
use ask::Makes;
use ended::Stop;
use goes_on::{Found, Landed};
use staging::{list_of, took, Draft};
use uploads::Again;

pub use abandon::abandon;
pub use checks::{turned_away, without_a_kind};
pub use doing::Doing;
pub use later::{Behind, Past};
pub use public::Public;

/// The most unfinished uploads a board keeps of one principal (wire.md
/// §Media, the standing bound). No answer states it.
pub const PLACES: usize = 8;

/// The most bytes of a tree's name.
const NAME_BYTES: usize = 1024;

/// Returns whether a line can give `name` to a tree: one line of text, and not
/// too long a one.
fn is_a_name(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= NAME_BYTES && !name.contains(&b'\n')
}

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

impl SourceAt {
    /// Returns the lines over it, by the folder's whole path and the commit's
    /// id where git gives one.
    fn typed(&self, settings: &Settings) -> Typed {
        let (SourceAt::Folder(folder) | SourceAt::Commit { folder, .. }) = self;
        let whole = std::fs::canonicalize(folder).or_else(|_| std::path::absolute(folder)).unwrap_or_else(|_| folder.clone());
        let id = match self {
            SourceAt::Folder(_) => None,
            SourceAt::Commit { revision, .. } => Some(commit::named(folder, revision).unwrap_or_else(|_| revision.clone())),
        };
        Typed::over(&whole, id.as_deref(), settings.clone())
    }
}

/// Which act a run is to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// It shows the plan and makes the tree.
    Make,
    /// It goes on with the tree of the same source whose import stopped, by the
    /// options that the tree's record states. One that is given all the same
    /// and is another stops it (TREE-RECORD-1426).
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
    /// What stands behind each line that the answer gives to be typed: what a
    /// flag of the line gave, or the record of the folder it names.
    pub settings: Settings,
    /// The commit that this build is of; `None` where no commit holds what was
    /// built.
    pub built_from: Option<String>,
    /// The branch that a published tree is to follow, as `--ref` names it; the one
    /// that the revision goes through where none is given.
    pub reference: Option<String>,
    /// The digest that `--yes=` gives, of the plan that a yes is given to.
    pub yes: Option<String>,
    /// The folder that the proof of a published import is made in; one among the
    /// system's temporary files where none is given.
    pub proof: Option<PathBuf>,
    /// Whether a folder is published as it stands, with what its commit does not hold.
    pub allow_dirty: bool,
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
#[derive(Clone)]
pub struct Opened {
    /// Its token, which every request presents.
    pub token: Token,
    /// The principal it was opened as.
    pub principal: u64,
    /// The account it acts as.
    pub account: String,
    /// The key that opened it, by which each public write is signed; `None` where
    /// there is none to sign by, and nothing is published then.
    pub signer: Option<Arc<dyn Signer>>,
}

/// It prints whether there is a key, and nothing of it.
impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Opened { token, principal, account, signer } = self;
        f.debug_struct("Opened").field("token", token).field("principal", principal).field("account", account).field("signs", &signer.is_some()).finish()
    }
}

/// What a yes is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Word {
    /// To publish a project.
    Publishes,
    /// To publish what is still to go of one whose import stopped.
    GoesOn,
    /// To give up a published import.
    GivesUp,
    /// To bring in a private look that another account reads at once.
    IsRead,
}

/// What an import has of whoever makes it: a session, and what a person is
/// shown and asked.
///
/// Everything but the session, the client's own secrets, and where their keys and what is
/// known of their projects stand, has a silent answer:
/// a program is asked nothing, ends no upload (TREE-RECORD-1676) and says no yes,
/// which it gives by a digest.
pub trait Seat {
    /// Opens a session of the content scope for the import to write under, and
    /// keeps it. It is asked for after the board has answered that it stands and is
    /// claimed; and once more at the most, where the first one ended while a person
    /// was asked for a yes.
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

    /// Returns each folder that the keys of whoever imports may stand in: the key store
    /// that this run goes by, and the one in their own home folder where that is another
    /// ([`default_store_dir`](crate::store::default_store_dir)). No import takes a folder
    /// that one of them stands in (SOURCE-CLIENT-1788). One that does not stand may be
    /// among them.
    fn key_stores(&self) -> Vec<PathBuf>;

    /// Returns where this machine keeps what it knows of the projects of whoever imports,
    /// beside their keys ([`Known::in_store`]); `None` where they have no key store. A
    /// published import keeps there what it made (CHANGE-SETS-1497), and says so where it
    /// could not.
    fn known(&self) -> Option<Known>;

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

    /// Returns whether a person is there who can be asked for a yes.
    fn can_say_yes(&self) -> bool {
        false
    }

    /// Is asked for the yes to what was just shown: a word that a person types.
    fn says_yes(&mut self, word: Word) -> bool {
        let _ = word;
        false
    }

    /// Is told something the run did on its way.
    fn told(&mut self, line: &str) {
        let _ = line;
    }

    /// Is told that the run is about to send its first file, or to make its
    /// first write: an interrupt from here on is to be asked for by
    /// [`Seat::interrupted`], and no longer to end the process at once.
    fn begins(&mut self) {}

    /// Returns whether the run was interrupted since [`Seat::begins`], by its
    /// person or by the program that started it.
    fn interrupted(&self) -> bool {
        false
    }

    /// Is told how many of the files that go by the upload are sent, of how
    /// many.
    fn sent(&mut self, files: u64, of: u64) {
        let _ = (files, of);
    }

    /// Is told what a published import is at from here on, in a person's words, until
    /// it is told of something else: the steps that count nothing among them. `None`
    /// is told where a person is asked something.
    fn doing(&mut self, what: Option<Doing>) {
        let _ = what;
    }

    /// Is told that the next write makes words public: from here on a stop leaves
    /// public what has gone out.
    fn goes_public(&mut self) {}

    /// Is told how far the words of a published import are public by now.
    fn public(&mut self, how_far: HowFar) {
        let _ = how_far;
    }

    /// Is told how many of the plan's files are in, of how many.
    fn came(&mut self, files: u64, of: u64) {
        let _ = (files, of);
    }
}

/// How far the words of a published import are public ([`Seat::public`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HowFar {
    /// How many positions of its record are.
    pub positions: u64,
    /// How many it will have.
    pub of: u64,
    /// How many files have all their words public.
    pub files: u64,
    /// How many files and symlinks the project has.
    pub of_files: u64,
}

// ── the answer ────────────────────────────────────────────────────────────

/// How a run ended (TREE-RECORD-1449).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The tree stands, its state read back, whichever run wrote it.
    Landed,
    /// What was asked for stood already: nothing has changed since the look, or
    /// the import that was to be gone on with is finished.
    Unchanged,
    /// A plan was asked for and made, or a stopped import given up.
    Done,
    /// A check refused it, and nothing was written.
    Refused,
    /// It stopped, before its first write or after one.
    Stopped,
    /// What was read back differs from the source, and no state was made.
    Mismatched,
    /// What would be published has moved since the yes, and is stated again.
    Restated,
    /// A write was sent and no verdict on it came; or a read of a plan got no
    /// answer.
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
            Ending::Restated => "restated",
            Ending::Unknown => "unknown",
        }
    }

    /// Returns the outcome it is one of, by the word every verb answers.
    pub fn outcome(self) -> &'static str {
        match self {
            Ending::Landed | Ending::Done => "done",
            Ending::Mismatched | Ending::Stopped => "stopped",
            Ending::Unchanged | Ending::Refused | Ending::Restated | Ending::Unknown => self.word(),
        }
    }
}

/// Which line comes next, where one does ([`Answer::line_of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// The same line again.
    Same,
    /// The same line as this principal.
    As(u64),
    /// The same line with these patterns left out too.
    Without(Vec<Vec<u8>>),
    /// `import --continue` of the same source.
    Continue,
    /// `import --abandon` of the tree at this address.
    Abandon {
        /// The tree.
        tree: String,
    },
    /// The line that began the import: its kind, and the options of its record.
    Begin,
    /// The list of the account's trees, which says what stands.
    Trees,
    /// The making of the home of an account.
    Bind {
        /// The account.
        account: String,
        /// Its principal, where the board gave one.
        principal: Option<u64>,
    },
    /// The claim of the board again, which finishes one that was cut short.
    Claim,
    /// `import --private` of this folder, whose look stays as it is.
    Look(PathBuf),
    /// `export` of this tree into this folder, which an export did not finish.
    Export {
        /// The tree.
        tree: String,
        /// The folder.
        folder: PathBuf,
        /// The state that it was bringing the folder to, which need not be the
        /// current one; `None` where it was bringing the folder into a change, whose
        /// state the folder's record then names.
        at: Option<String>,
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

/// What is known of a file that was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lies {
    /// The board has it, and nothing names it.
    Unplaced,
    /// The board has it, nothing of this import names it, and a record of another tree
    /// of the account may: the board says that one of these files is named, and which
    /// one was not looked for.
    PerhapsAnothers,
    /// The board has it, and the write that names it got no answer.
    PerhapsPlaced,
    /// Its sending got no answer, and what the account has sent was not read.
    PerhapsSent,
}

impl Lies {
    /// Returns its word.
    pub fn word(self) -> &'static str {
        match self {
            Lies::Unplaced => "unplaced",
            Lies::PerhapsAnothers => "perhaps_anothers",
            Lies::PerhapsPlaced => "perhaps_placed",
            Lies::PerhapsSent => "perhaps_sent",
        }
    }
}

/// A file that lies on the board with nothing to name it, or may.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// Its path.
    pub path: String,
    /// Its size.
    pub size: u64,
    /// When the board lets it go, in milliseconds since the Unix epoch; `None`
    /// where the board did not say.
    pub expires: Option<u64>,
    /// What is known of it.
    pub lies: Lies,
    /// Which file it is.
    content: Stored,
}

/// What stays of an import that was given up, as it stood once it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stays {
    /// The uploaded files that its record names, each content once, with their
    /// bytes; `None` where nothing leads to a record that may name some.
    pub uploaded: Option<(u64, u64)>,
    /// The files of the account that nothing names, with their bytes and when
    /// the last of them goes; `None` where that was not read.
    pub let_go: Option<(u64, u64, Option<u64>)>,
}

/// The options that a line of an import gives.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    act: Act,
    published: bool,
    rule: Rule,
    name: Option<Vec<u8>>,
    /// The branch that it names, or that its revision goes through.
    reference: Option<Vec<u8>>,
    proof: Option<PathBuf>,
    allow_dirty: bool,
}

impl Line {
    fn options(&self) -> Options<'_> {
        Options { published: self.published, rule: &self.rule, name: self.name.as_deref(), reference: self.reference.as_deref(), proof: self.proof.as_deref(), allow_dirty: self.allow_dirty }
    }
}

/// What the import that a run is of was begun with, as its record has it or will.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Begun {
    published: bool,
    rule: Rule,
    name: Vec<u8>,
    reference: Option<Vec<u8>>,
    /// Whether the folder it is of was taken with what its commit does not hold. No
    /// record states it: the folder that is read says it, or the line.
    allow_dirty: bool,
}

/// How far an act had come: what an answer says it stopped at
/// (SOURCE-CLIENT-1307).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Its tree was being made.
    Opening,
    /// The words of its files were coming in.
    Words,
    /// The files were being named.
    Names,
    /// The state was being made.
    State,
}

impl Step {
    fn told(self) -> &'static str {
        match self {
            Step::Opening => "before its files came in",
            Step::Words => "while its files came in",
            Step::Names => "while its files were being named",
            Step::State => "while its state was being made",
        }
    }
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
    pub kept_files: Vec<Row>,
    /// What is public of a published import, and what stays in its private draft.
    pub public: Public,
    /// The files that are not as they were.
    pub differing_files: Vec<String>,
    /// The paths at which a folder is as skep knows it, and the project that was made of it
    /// has come to another thing since.
    pub behind_files: Vec<Behind>,
    /// The options that are not the first start's.
    pub differing_options: Vec<String>,
    /// What the folder is beside what a stopped import took.
    pub since: Option<Since>,
    /// What stays of an import that was given up.
    pub stays: Option<Stays>,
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
    /// Whether the tree stood before this run, which goes on with it.
    stood: bool,
    /// How far the act has come.
    step: Step,
    /// What the act still owes once its snapshot stands.
    owed: &'static str,
    /// Whether a run that went on met a secret in words that are public already.
    leaked: bool,
    /// Whether the line gave a digest for a yes.
    gave_a_yes: bool,
    /// Whether the run ended for want of a yes, so that its plan is what it says.
    states: bool,
    /// The digest of a giving up, which a yes to it is given by.
    pub digest: Option<String>,
    /// Whether no answer came from the board, with nothing written.
    out_of_reach: bool,
    /// Whether the source is a folder, and which commit its record names.
    of_a_folder: bool,
    commit: Option<String>,
    /// The lines of this run.
    typed: Typed,
    line: Option<Line>,
    /// The tree that a giving up names by its address.
    by_tree: Option<String>,
    /// Whether the line is an import's that gives no kind.
    gave_no_kind: bool,
    /// The board that the run asked, by the origin it dialed.
    board: Option<String>,
    /// The options of the import that this run is of, as its record has them or
    /// will: its tree's rule and name.
    begun: Option<Begun>,
    /// The build and the git that its record names.
    built: Option<(String, Option<String>)>,
    /// What the check for secrets found in the newest plan, as it is said.
    found: Vec<String>,
    /// Where each key file lies that could not be read.
    keys: Vec<String>,
    /// What may be left over of the stop that a continue goes on behind.
    left_over: Option<String>,
    /// What was said on the way, ahead of the ending: the plan that was shown,
    /// and what the run told besides.
    before: Vec<String>,
    /// What stands at the very end of the answer over a published project: which it
    /// is, who can read it and how another takes it.
    closes: Vec<String>,
    /// The line by which somebody else writes the project's files out.
    taken_by: Option<String>,
    /// What the write was to make on which no verdict came.
    unanswered: Option<Makes>,
    /// The stored files that a record of this source names by now.
    placed: BTreeSet<Stored>,
    /// What the source is called where no name is given.
    own_name: Option<Vec<u8>>,
    /// What strikes a secret out of a name.
    struck: Struck,
}

impl Answer {
    fn new(typed: Typed, wanted: Option<&Wanted>) -> Answer {
        let own_name = wanted.filter(|wanted| matches!(wanted.source, SourceAt::Folder(_))).map(|_| typed.name());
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
            public: Public::default(),
            differing_files: Vec::new(),
            behind_files: Vec::new(),
            differing_options: Vec::new(),
            since: None,
            stays: None,
            wrote: false,
            by_the_board: false,
            halt: None,
            designated: false,
            titled: false,
            stood: false,
            step: Step::Opening,
            owed: "the read that confirms it",
            leaked: false,
            gave_a_yes: wanted.is_some_and(|wanted| wanted.yes.is_some()),
            states: false,
            digest: None,
            out_of_reach: false,
            of_a_folder: wanted.is_some_and(|wanted| matches!(wanted.source, SourceAt::Folder(_))),
            commit: None,
            typed,
            line: wanted.map(|wanted| Line { act: wanted.act, published: wanted.published, rule: wanted.rule.clone(), name: wanted.name.clone(), reference: wanted.reference.as_ref().map(|reference| reference.clone().into_bytes()), proof: wanted.proof.clone(), allow_dirty: wanted.allow_dirty }),
            by_tree: None,
            gave_no_kind: false,
            board: None,
            begun: None,
            built: None,
            found: Vec::new(),
            keys: Vec::new(),
            left_over: None,
            before: Vec::new(),
            closes: Vec::new(),
            taken_by: None,
            unanswered: None,
            placed: BTreeSet::new(),
            own_name,
            struck: Struck::default(),
        }
    }

    /// Returns the line that `next` names; `None` where this run knows too
    /// little to write it.
    pub fn line_of(&self, next: &Next) -> Option<String> {
        let typed = &self.typed;
        match next {
            Next::Same => Some(self.given(typed)),
            Next::As(principal) => Some(self.given(&typed.as_principal(*principal))),
            Next::Without(patterns) => self.line.as_ref().map(|line| typed.makes_without(line.options(), line.act == Act::Plan, patterns)),
            Next::Continue => Some(typed.goes_on()),
            Next::Abandon { tree } => Some(typed.gives_up_tree(tree)),
            Next::Begin => self.begins_by(typed),
            Next::Trees => Some(typed.trees()),
            Next::Bind { account, principal } => Some(typed.binds(account, *principal)),
            Next::Claim => Some(typed.claims()),
            Next::Look(at) => Some(typed.looks_at(at)),
            Next::Export { tree, folder, at } => Some(typed.exports(tree, folder, at.as_deref())),
        }
    }

    /// Returns the line that begins the import anew, by the settings of `typed`.
    fn begins_by(&self, typed: &Typed) -> Option<String> {
        self.begun.as_ref().map(|begun| typed.makes(Options { reference: begun.reference.as_deref().filter(|_| !self.of_a_folder), ..self.options_of(begun) }, false))
    }

    /// Returns the line that this run was given, by the settings of `typed`.
    fn given(&self, typed: &Typed) -> String {
        match &self.line {
            Some(line) if line.act == Act::Continue => typed.goes_on_by(line.options()),
            Some(line) => typed.makes(line.options(), line.act == Act::Plan),
            None if self.gave_no_kind => typed.into_the_tree(),
            None => self.by_tree.as_ref().map_or_else(|| typed.gives_up(), |tree| typed.gives_up_tree(tree)),
        }
    }

    /// Returns the options that `begun` was begun with, as a line gives them.
    fn options_of<'b>(&self, begun: &'b Begun) -> Options<'b> {
        Options { published: begun.published, rule: &begun.rule, name: Some(&begun.name[..]).filter(|name| self.takes_a_name(name)), reference: begun.reference.as_deref(), proof: None, allow_dirty: begun.allow_dirty }
    }

    /// Returns the line that makes the import again, on this board or another. A
    /// published folder that is a commit, whole, is made again by that commit, which any
    /// clone holds, and by its branch: so the folder may change, and be gone.
    fn repeats(&self) -> Option<String> {
        match (&self.commit, &self.begun) {
            (Some(commit), Some(begun)) if self.of_a_folder && begun.published => Some(self.typed.over_commit(commit).makes(self.options_of(begun), false)),
            _ => self.line_of(&Next::Begin),
        }
    }

    /// Returns whether the line that begins the import gives the name `name`.
    /// It does, but for a source's own name that no line can give, since it
    /// holds a line break, is no text or opens as a flag does: the same source
    /// has it again with none given.
    fn takes_a_name(&self, name: &[u8]) -> bool {
        self.own_name.as_deref() != Some(name) || is_a_name(name) && std::str::from_utf8(name).is_ok() && !name.starts_with(b"-")
    }

    /// Returns whether `next` is the line that was typed. One that gave a yes is
    /// none that is handed on: it stands in the answer without its digest
    /// (TREE-RECORD-1957).
    fn is_the_same(&self, next: &Next) -> bool {
        !self.gave_a_yes && (*next == Next::Same || self.line_of(next) == self.line_of(&Next::Same))
    }

    /// Returns the line that comes next, with no secret in it.
    pub fn next_line(&self) -> Option<String> {
        self.line_of(self.next.as_ref()?).map(|line| self.struck.over(&line))
    }

    /// Returns the line that makes the import again, with no secret in it: the
    /// kind and the options of its record, whatever line ended it
    /// (TREE-RECORD-1780). `None` where no look stands to be made again.
    pub fn repeat_line(&self) -> Option<String> {
        matches!(self.ending, Ending::Landed | Ending::Unchanged).then(|| self.repeats()).flatten().map(|line| self.struck.over(&line))
    }

    /// Returns whether the run ended at its plan, which is then what it says:
    /// one that was asked for alone, stopped by the check for secrets or not.
    fn ends_at_its_plan(&self) -> bool {
        self.plan.as_ref().is_some_and(|plan| self.ending == Ending::Done || self.ending == Ending::Refused && plan.stops())
    }

    /// Returns whether the plan is what the run answers: the line asked for it
    /// alone, or the act waits for a yes that is given to it.
    pub fn answers_its_plan(&self) -> bool {
        self.states || self.line.as_ref().is_some_and(|line| line.act == Act::Plan)
    }

    /// Keeps what the check for secrets found in `plan`, the newest one, for
    /// the answer to say however the run ends.
    fn found_in(&mut self, plan: &Plan) {
        self.found = plan.found();
        self.keys = plan.where_keys_lie();
        self.struck = std::mem::take(&mut self.struck).and(&plan.struck());
    }

    /// Returns the answer as it is told, no secret in a name: what the check
    /// for secrets found said behind the rest, however the run ended, and the
    /// line that repeats the import last, but for what a reader of the project
    /// needs, which stands together at the end.
    fn told(mut self, own: Own<'_>) -> Answer {
        self.names_the_copies();
        self.said.extend(self.left_over.take());
        // A plan that is shown names what the owner let pass, once; what stops
        // the act, or would, is said again behind it.
        if let Some(plan) = self.plan.as_ref().filter(|_| self.answers_its_plan()) {
            self.found = plan.met();
        }
        self.said.append(&mut self.found);
        self.said.extend(self.says_how_to_repeat());
        self.said.extend(self.closes.iter().cloned());
        let lines = [self.next.as_ref().and_then(|next| self.line_of(next)), self.line_of(&Next::Begin), self.repeats()];
        let paths = self.sent.iter().map(|sent| &sent.path).chain(&self.differing_files).chain(self.behind_files.iter().map(|behind| &behind.path)).chain(self.since.iter().flat_map(Since::paths));
        let rows = self.kept_files.iter().map(Row::line);
        let texts: Vec<String> = lines.into_iter().flatten().chain(self.said.iter().chain(&self.before).chain(paths).cloned()).chain(rows).collect();
        self.struck = std::mem::take(&mut self.struck).and(&Struck::scan(own, texts.iter().map(String::as_bytes)));
        self.said = self.struck.over_all(self.said);
        self.before = self.struck.over_all(std::mem::take(&mut self.before));
        let next = self.next_line();
        let quoted = next.iter().map(|next| format!("`{next}`")).collect::<Vec<String>>();
        if Struck::cut_a_line(self.said.iter().chain(&quoted).map(String::as_str)) {
            self.said.push("A line above is not whole: a secret stood in it, and is not spelled here. Put it in where `(a secret)` stands.".to_string());
        }
        self.differing_files = self.struck.over_all(std::mem::take(&mut self.differing_files));
        for behind in &mut self.behind_files {
            behind.path = self.struck.over(&behind.path);
        }
        for sent in &mut self.sent {
            sent.path = self.struck.over(&sent.path);
        }
        self
    }

    /// Returns the answer with `said` ahead of all that the run told on its
    /// way: what whoever ran it said before.
    pub fn behind(mut self, said: Vec<String>) -> Answer {
        self.before.splice(0..0, said);
        self
    }

    /// Returns the answer with one line more behind the others, but ahead of
    /// the one that repeats the import and of those behind it, which stay the last.
    pub fn with(mut self, line: Option<String>) -> Answer {
        let last = self.said.len().saturating_sub(usize::from(self.repeat_line().is_some()) + self.closes.len());
        self.said.splice(last..last, line);
        self
    }

    /// Returns what the answer says, for the person's own screen: where a key
    /// file lies that was not read is among it, which no document gives.
    pub fn on_the_screen(&self) -> Vec<String> {
        self.said.iter().chain(&self.keys).cloned().collect()
    }

    /// Says how the import is made again, and what else that takes
    /// (TREE-RECORD-1780). Of a project it says what the line does where that stands
    /// already: it finds it, and makes no second one. Of a folder it says by what, since
    /// the path on the line can lead to it still where it was moved, by a symlink say, and
    /// a second one is made then once the folder's record is out (SOURCE-CLIENT-1799).
    fn says_how_to_repeat(&self) -> Option<String> {
        let line = self.repeat_line()?;
        let built = self.built.as_ref().map_or_else(String::new, |(by, git)| format!(" Its record names the build {by}{}.", git.as_ref().map_or_else(String::new, |git| format!(", and git {git} read it"))));
        // Of a folder that is a commit the line reads the commit, and no folder is made a
        // working one by it (SOURCE-CLIENT-1110).
        let no_folder = if self.of_a_folder && self.begun.as_ref().is_some_and(|begun| begun.published) && self.commit.is_some() {
            format!(" The project that it makes is of that commit and has no working folder: `{}` makes one.", self.typed.exports_one_anew("its address"))
        } else {
            String::new()
        };
        let by_what = format!("as long as `{}` stands in the folder, or the folder is called as it was and stands at the same path", record::FOLDER);
        let here = match (self.begun.as_ref().filter(|begun| begun.published), self.of_a_folder) {
            (None, _) => String::new(),
            (Some(_), false) => " On this board it finds the project that stands, and makes no second one; on another it makes one.".to_string(),
            // By the folder itself it is found; by its commit the line makes one of the commit.
            (Some(_), true) if self.commit.is_none() => format!(" It finds the project that stands, and makes no second one, {by_what}."),
            (Some(begun), true) => {
                let without = if begun.reference.is_some() { "`--git` and `--ref`" } else { "`--git`" };
                format!(" It makes another project beside this one, on this board too, and publishes every word again; it shows its plan first. The same line without {without} finds the one that stands, and makes none, {by_what}.")
            }
        };
        Some(format!("To make this import again: `{line}`.{here}{no_folder}{built} Nothing else outside this board keeps that line."))
    }

    /// Says which files stand set aside in the folder, however the run ended:
    /// each is the only copy of what somebody wrote, and the export that set it
    /// aside may have been stopped before it said so.
    fn names_the_copies(&mut self) {
        self.said.extend(self.kept_files.iter().map(Row::line));
    }

    /// Returns the exit status it ends a command with (SOURCE-CLIENT-1273 to
    /// 1290, SOURCE-CLIENT-1533).
    ///
    /// The board's own refusal is 1 where nothing was written, and a board out
    /// of reach is 4 there; after a write either is a stop like any other.
    pub fn exit_code(&self) -> i32 {
        match self.ending {
            // It went on past a secret in words that are public: what is left to do
            // is a person's (SOURCE-CLIENT-1558).
            _ if self.leaked => 3,
            Ending::Landed | Ending::Unchanged | Ending::Done => 0,
            Ending::Refused if self.by_the_board => 1,
            Ending::Stopped if self.out_of_reach => 4,
            Ending::Refused | Ending::Stopped | Ending::Mismatched | Ending::Restated | Ending::Unknown => 3,
        }
    }

    /// Returns the whole answer as one document.
    ///
    /// It holds every member of the plan's own document, where there is a plan,
    /// each as it is once the run has ended: of what goes by the upload, what
    /// is still to be sent. `sentence` is what the answer opens with.
    /// `said_before` is what the screen showed ahead of the ending, the plan
    /// that an act goes by among it, and `said` the ending's own lines, at a
    /// dry run the plan's ahead of them (SOURCE-CLIENT-1242). `stopped_by`
    /// names the check for secrets where that ended the run
    /// (SOURCE-CLIENT-1287). Of a line that a secret was struck out of, it says
    /// that it is not `whole`.
    pub fn document(&self) -> Value {
        let mut members = match self.plan.as_ref().map(|plan| plan.document()) {
            Some(Value::Object(members)) => members,
            _ => Map::new(),
        };
        let whole = |next: &Next| self.line_of(next).is_some_and(|line| self.struck.over(&line) == line);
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
        put("kept_files", json!(self.kept_files.iter().map(Row::value).collect::<Vec<Value>>()));
        if self.public.is_told() {
            put("public", self.public.value());
        }
        if let Some(digest) = &self.digest {
            put("digest", json!(digest));
        }
        put("differing_files", json!(self.differing_files));
        if !self.behind_files.is_empty() {
            put("behind_files", json!(self.behind_files.iter().map(Behind::value).collect::<Vec<Value>>()));
        }
        put("differing_options", json!(self.differing_options));
        put("since", json!(self.since.as_ref().map(Since::value)));
        if let Some(stays) = &self.stays {
            let of = |(files, bytes): (u64, u64)| json!({"files": files, "bytes": bytes});
            let go = stays.let_go.map(|(files, bytes, by)| json!({"files": files, "bytes": bytes, "by": by}));
            put("stays", json!({"uploaded": stays.uploaded.map(of), "let_go": go}));
        }
        let repeat = self.repeat_line();
        put("repeat_whole", json!(repeat.as_ref().map(|repeat| self.repeats().as_ref() == Some(repeat))));
        put("repeat", json!(repeat));
        put("next", json!(self.next.as_ref().zip(self.next_line()).map(|(next, command)| json!({"command": command, "same": self.is_the_same(next), "whole": whole(next)}))));
        let (by, git) = self.built.clone().unwrap_or_else(|| (String::new(), None));
        // Of a line that takes no key: what holds a secret is struck out of it as out
        // of any other.
        if let Some(command) = &self.taken_by {
            put("taken_by", json!({"command": command, "key": false, "account": false}));
        }
        put("by", if by.is_empty() { Value::Null } else { json!(by) });
        put("git_version", json!(git.or_else(|| self.git_version().map(str::to_string))));
        put("stopped_by", if self.ending == Ending::Refused && self.ends_at_its_plan() { the_check() } else { Value::Null });
        let mut said: Vec<String> = self.plan.as_ref().filter(|_| self.answers_its_plan()).map(|plan| plan.said()).unwrap_or_default();
        said.extend(self.said.iter().filter(|line| !said.contains(line)).cloned().collect::<Vec<String>>());
        put("said", json!(said));
        put("said_before", json!(self.before));
        put("sentence", json!(self.said.first()));
        let sent: Vec<Value> = self.sent.iter().map(|sent| json!({"path": sent.path, "size": sent.size, "expires": sent.expires, "is": sent.lies.word()})).collect();
        match members.get_mut("uploads") {
            Some(Value::Object(uploads)) => {
                uploads.insert("sent".to_string(), json!(sent));
                if let Some(plan) = self.plan.as_ref().filter(|_| !self.answers_its_plan()) {
                    self.uploads_now(plan, uploads);
                }
            }
            _ => {
                members.insert("uploads".to_string(), json!({"sent": sent}));
            }
        }
        let mut document = Value::Object(members);
        self.struck.over_value(&mut document);
        document
    }

    /// Puts what goes by the upload as it is once an act has ended: which files
    /// are still to be sent, and the bytes that are, that lie on the board with
    /// nothing to name them, and that a record names.
    fn uploads_now(&self, plan: &Plan, uploads: &mut Map<String, Value>) {
        let whole = matches!(self.ending, Ending::Landed | Ending::Unchanged);
        let leased = |content: &Stored| plan.told.deposits.as_ref().is_ok_and(|deposits| deposits.deposits.iter().any(|deposit| !deposit.lapsed && (deposit.hash, deposit.size) == *content));
        let (mut seen, mut to_send) = (BTreeSet::new(), Vec::new());
        let (mut bytes, mut held, mut placed) = (0, 0, 0);
        for entry in &plan.source.entries {
            let Some(content) = uploads::uploaded(entry).map(|cell| (cell.hash, cell.size)) else { continue };
            let first = seen.insert(content);
            let side = if whole || self.placed.contains(&content) || plan.ground.stored.contains(&content) {
                &mut placed
            } else if self.sent.iter().any(|sent| sent.content == content && sent.lies != Lies::PerhapsSent) || leased(&content) {
                &mut held
            } else {
                to_send.push(&entry.path);
                &mut bytes
            };
            *side += if first { content.1 } else { 0 };
        }
        uploads.extend([("to_send", json!(to_send)), ("bytes", json!(bytes)), ("held", json!(held)), ("placed", json!(placed))].map(|(name, value)| (name.to_string(), value)));
    }

    /// Returns the version of the git that read the source, where git did.
    pub fn git_version(&self) -> Option<&str> {
        self.plan.as_ref().and_then(|plan| git_of(&plan.source.origin))
    }
}

/// Returns the version of the git that read a source.
fn git_of(origin: &Origin) -> Option<&str> {
    match origin {
        Origin::Commit(read) => read.git_version.as_deref(),
        Origin::Folder(folder) => match &folder.by {
            folder::By::Git(tree) => tree.git_version.as_deref(),
            folder::By::ItsFiles | folder::By::ItsFilesIgnored { .. } => None,
        },
    }
}

/// Returns the first line of a fault's block, which names it.
fn first_line(fault: &impl fmt::Display) -> String {
    fault.to_string().lines().next().unwrap_or_default().to_string()
}

/// Returns a rejection as a person reads it: its name, and the board's words.
fn refusal_of(rejection: &Rejection) -> String {
    match rejection.detail() {
        Some(detail) => format!("`{}` ({detail})", rejection.key()),
        None => format!("`{}`", rejection.key()),
    }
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
    /// The key that signs what is public.
    signer: Option<Arc<dyn Signer>>,
    /// The digest that a yes was given to: the line's, or that of the plan a person
    /// said yes to.
    yes: Option<String>,
    /// The link that lists a published tree, once it stands.
    designation: Option<String>,
    /// Whether the board is read as a stranger reads it.
    stranger: bool,
    /// Where the board stands for those who read it, and the origin that others reach
    /// it at, once a published import has asked.
    reached: Option<(Result<Venue, String>, String)>,
    /// Whether this run holds the folder's lock.
    holds_the_folder: bool,
    /// Whether a typed word ended uploads on the way to the plan.
    ended_uploads: bool,
    /// Whether this run sent a file, or may have.
    sent_any: bool,
    /// The files that this run sent, by what they hold.
    sent_now: BTreeSet<Stored>,
    /// How many bytes of the files that the board listed ahead of the last sending a cell
    /// named, where that was read.
    placed_before: Option<u64>,
    /// Whether the seat was told that words go public from here on.
    said_public: bool,
    seat: &'r mut dyn Seat,
    filesystem: &'r dyn Filesystem,
    bounds: Bounds,
    /// The first value of the board's chain, where a folder is read whose
    /// record is to name the board by it.
    chain: Option<String>,
    /// The folder that a published import reads, as the system resolves it, with what of
    /// skep's stood in it as the checks were made.
    folder: Option<(PathBuf, Standing)>,
    /// The bytes of each file whose words are public and that the folder does not hold any
    /// more, by its place among the entries, as a continue reads them off the record.
    held_there: BTreeMap<usize, Vec<u8>>,
    /// The account's trees, where they were read just before the checks that need them.
    trees_read: Option<checks::Stated>,
    /// Why this machine did not keep what it knows of the project, where it did not.
    unkept: Option<knows::Unkept>,
    /// The SHA-256 of each file's bytes as they were read back, by its place among the
    /// entries.
    sums: BTreeMap<usize, [u8; 32]>,
    /// What an earlier run made, and this one keeps.
    kept: Made,
    /// What this run made.
    made: Made,
    /// When the newest name that a continue found was written, and by whose
    /// hand.
    before: String,
    /// What the frames of this run are told apart by in the session.
    stem: String,
    sent: u64,
    /// When the tree's designation was last read, once it stands.
    designation_read: Option<Instant>,
    /// How many positions the record's draft has where its last insert landed.
    reaches: u64,
    /// The rule that the source was read by: this line's, or at a continue the
    /// record's.
    rule: Rule,
    /// Why a read of the plan's got no answer that the plan goes without, where
    /// one did not.
    unasked: Option<String>,
    /// Whose space for their agents the account is, once that was read: nobody's, for
    /// most.
    space_of: Option<Option<String>>,
    answer: Answer,
}

/// Which frames of a session are one run's: no two runs of a process share a
/// number, and no two processes a stem.
static RUNS: AtomicU64 = AtomicU64::new(0);

impl<'r> Run<'r> {
    fn new(board: &'r Board, opened: &'r Opened, wanted: &'r Wanted, own: &'r OwnSecrets, seat: &'r mut dyn Seat, filesystem: &'r dyn Filesystem, mut answer: Answer) -> Run<'r> {
        let Opened { token, principal, account, signer } = opened;
        answer.typed.dials(board.dialed());
        answer.typed.signs_in_as(*principal);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_nanos());
        let stem = format!("import-{}-{now}-{}", std::process::id(), RUNS.fetch_add(1, Ordering::Relaxed));
        Run {
            board,
            token,
            account: account.clone(),
            principal: *principal,
            wanted,
            own,
            signer: signer.clone(),
            yes: wanted.yes.clone(),
            designation: None,
            stranger: false,
            reached: None,
            holds_the_folder: false,
            ended_uploads: false,
            sent_any: false,
            sent_now: BTreeSet::new(),
            placed_before: None,
            said_public: false,
            seat,
            filesystem,
            bounds: Bounds::default(),
            chain: None,
            folder: None,
            held_there: BTreeMap::new(),
            trees_read: None,
            unkept: None,
            sums: BTreeMap::new(),
            kept: Made::default(),
            made: Made::default(),
            before: String::new(),
            stem,
            sent: 0,
            designation_read: None,
            reaches: 0,
            rule: wanted.rule.clone(),
            unasked: None,
            space_of: None,
            answer,
        }
    }

    /// Returns whom the board is read as: this account, or a stranger with no
    /// session while what was published is read back.
    fn reads_by(&self) -> Option<&'r Token> {
        if self.stranger { None } else { Some(self.token) }
    }

    fn reader(&self) -> Reader<'r> {
        Reader::new(self.board, self.reads_by())
    }

    /// Returns the `id` of the next write.
    fn id(&mut self) -> String {
        self.sent += 1;
        format!("{}-{}", self.stem, self.sent)
    }

    /// Says when the write at position `at` was made and by whose hand, as the
    /// board testifies of it (TREE-RECORD-1464); nothing where it does not say.
    fn witnessed(&self, at: Option<u64>) -> String {
        let Some(at) = at else { return String::new() };
        let mut row = None;
        let query = ChangesQuery { since: at.saturating_sub(1), under: Some(&self.account), limit: Some(1), ..ChangesQuery::default() };
        let page = self.board.changes(Some(self.token), &query);
        if let Ok(ChangesAnswer::Page(page)) = page {
            row = page.changes.into_iter().find(|row| row["at"] == at);
        }
        row.map_or_else(String::new, |row| hand_of(&row))
    }
}

/// Says of a row of the feed when it was written and by whose hand.
fn hand_of(row: &Value) -> String {
    let when = row["time"].as_u64().map_or_else(String::new, |time| format!(" on {}", clock(time)));
    let hand = match row["key"].as_str() {
        Some("bare") => " by a session that no key signed".to_string(),
        Some("system") => " by the board itself".to_string(),
        Some(key) => format!(" under the key {key}"),
        None => String::new(),
    };
    format!("{when}{hand}")
}

// ── the import ────────────────────────────────────────────────────────────

/// Imports what `wanted` names into `board`, as a private look or, of a commit, as a
/// published project; or shows what it would bring in.
///
/// Every ending is an answer, the refusals among them, and no part of one is
/// told by a panic or an error. What the check for secrets found in what comes
/// in is told in each, once a plan was made.
///
/// Under every request a board that says it is busy is asked again a fixed few
/// times ([`Board::patiently`]).
///
/// **Cost.** Beside the uploads: a health read, the reads of the checks, one
/// write a file's mint, one that fills it, one a name link and one a piece,
/// one insert for each 262,144 positions of the record, a read of the
/// designation before each insert and once a second between the files, and the
/// reading back.
pub fn import(board: Option<&Board>, wanted: &Wanted, seat: &mut dyn Seat, filesystem: &dyn Filesystem) -> Answer {
    let own = seat.own_secrets();
    let _patiently = board.map(Board::patiently);
    checks::imported(board, wanted, &own, seat, filesystem).told(own.beside(None))
}

/// What an act has to go on with once every check is made.
struct Checked {
    /// The folder, where one is read, as the system resolves it, with what of
    /// skep's stood in it.
    folder: Option<(PathBuf, Standing)>,
    way: Way,
}

/// What the act is to do.
enum Way {
    /// Make a tree by this plan.
    Make(Box<Plan>),
    /// Go on with this one, by this plan.
    GoOn(Box<Landed>, Box<Plan>),
    /// Nothing: this look stands, and holds what the source does, but for these
    /// changed files that the cap for one file keeps out of any look.
    Unchanged(Box<Listed>, Vec<String>, Box<Plan>),
    /// Nothing: the import that was to be gone on with is finished, as this
    /// look. There is no plan: what the folder is by now is no word on what the
    /// look holds.
    Finished(Box<Listed>),
}

impl Way {
    fn plan(&self) -> Option<&Plan> {
        match self {
            Way::Make(plan) | Way::GoOn(_, plan) | Way::Unchanged(_, _, plan) => Some(plan),
            Way::Finished(_) => None,
        }
    }
}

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
    /// The plan is shown before anything is sent. Where a file changed since,
    /// or this run waited, it is made and shown again, once (TREE-RECORD-1865).
    fn under_a_lock(&mut self, health: &Health, held: &mut Option<Held>) -> Result<Option<()>, Stop> {
        let mut shown: Option<Box<Plan>> = None;
        let (mut moved_once, mut remade) = (false, 0);
        loop {
            let Checked { folder, way } = self.checked(health)?;
            if let Some(plan) = way.plan() {
                self.answer.found_in(plan);
            }
            if self.wanted.act == Act::Plan {
                match way {
                    Way::Unchanged(look, capped, plan) => self.unchanged(&look, &capped, *plan),
                    Way::Finished(look) => self.finished(&look),
                    Way::Make(plan) | Way::GoOn(_, plan) => checks::planned(&mut self.answer, *plan),
                }
                return self.unasked.take().map_or(Ok(None), |why| Err(Stop::not_known(&why)));
            }
            // What a look's own folder lacks is its record alone.
            let owed = match (&way, &folder) {
                (Way::Unchanged(look, ..) | Way::Finished(look), Some((_, standing))) => !names(standing, look),
                (Way::Unchanged(..) | Way::Finished(_), None) => false,
                _ => true,
            };
            if let Way::Make(plan) | Way::GoOn(_, plan) = &way {
                let moved = shown.as_ref().map(|before| before.moved_to(plan)).unwrap_or_default();
                // What another account reads at once waits for a yes to exactly this plan,
                // and is planned afresh behind it, as what is published is
                // (TREE-RECORD-1967).
                let waits = !plan.read_at_once_by().is_empty();
                if waits {
                    let digest = plan.digest().map_err(|lacks| Stop::NotRead(format!("what the yes would be given to is not known whole: {}", lacks.join("; "))))?;
                    if self.yes.as_ref() != Some(&digest) {
                        if self.wanted.yes.is_some() {
                            return Err(Stop::Restated { plan: plan.clone() });
                        }
                        self.asks_for_a_yes(plan, &moved, shown.is_some())?;
                        self.yes = Some(digest);
                        if let Way::Make(plan) | Way::GoOn(_, plan) = way {
                            shown = Some(plan);
                        }
                        continue;
                    }
                }
                if !moved.is_empty() && !waits {
                    if std::mem::replace(&mut moved_once, true) {
                        self.answer.plan = Some(plan.clone());
                        return Err(Stop::before(format!("What would come in changed a second time, so nothing of it comes in: {}.", moved.join("; ")), Next::Same));
                    }
                    self.tell(&format!("Since the plan was shown this has moved: {}. The plan as it is now:", plan.struck().over(&moved.join("; "))));
                }
                if shown.is_none() || !moved.is_empty() && !waits {
                    self.answer.before.extend(plan.ahead_of_the_act());
                    self.seat.shown(plan);
                }
            }
            if let (Some((at, standing)), None, true) = (&folder, &held, owed) {
                let mut waited = false;
                let seat = &mut self.seat;
                *held = Some(record::take(at, &mut || {
                    waited = true;
                    seat.waiting();
                })?);
                self.holds_the_folder = true;
                if waited {
                    self.answer.before.push(WAITS.to_string());
                }
                // What another run did while this one waited, or between its
                // checks and the lock, is met by the checks made again.
                if waited || !record::look(at)?.is_as(standing) {
                    if let Way::Make(plan) | Way::GoOn(_, plan) = way {
                        shown = Some(plan);
                    }
                    continue;
                }
            }
            let (plan, landed) = match way {
                Way::Unchanged(look, capped, plan) => {
                    let written = self.owed_record(&look, folder.as_ref(), held.as_ref().filter(|_| owed))?;
                    self.unchanged(&look, &capped, *plan);
                    return Ok(written);
                }
                Way::Finished(look) => {
                    let written = self.owed_record(&look, folder.as_ref(), held.as_ref().filter(|_| owed))?;
                    self.finished(&look);
                    return Ok(written);
                }
                Way::Make(plan) => (plan, None),
                Way::GoOn(landed, plan) => (plan, Some(*landed)),
            };
            match self.act(&plan, landed, folder.as_ref().map(|(_, standing)| standing).zip(held.as_ref())) {
                // A file moved before the first write: the plan no longer
                // holds.
                Err(Stop::Changed(_)) if !self.answer.wrote && !moved_once && remade < REMADE => {
                    remade += 1;
                    shown = Some(plan);
                }
                done => {
                    self.answer.plan = Some(plan);
                    done?;
                    return Ok(folder.map(drop));
                }
            }
        }
    }

    /// Says something on the way, which the answer's document has too.
    fn tell(&mut self, line: &str) {
        self.answer.before.push(line.to_string());
        self.seat.told(line);
    }

    /// Writes the record of the folder for a look that stands already, whose
    /// own import ended before it did; `Some` where it did.
    fn owed_record(&mut self, look: &Listed, folder: Option<&(PathBuf, Standing)>, held: Option<&Held>) -> Result<Option<()>, Stop> {
        let (Some((_, standing)), Some(held)) = (folder, held) else { return Ok(None) };
        self.write_record(&look.tree.address, standing, held).map(Some)
    }

    /// Says of `look` in the answer that it stands.
    fn stands_whole(&mut self, look: &Listed) {
        self.answer.ending = Ending::Unchanged;
        self.answer.tree = Some(look.tree.address.clone());
        self.answer.record.clone_from(&look.record);
        self.answer.snapshot = look.came.snapshot().map(|(snapshot, position)| Base { snapshot: snapshot.to_string(), position, change: None });
        self.answer.trees = vec![look.clone()];
    }

    /// Ends the run where nothing has changed since `look`, but for the files
    /// `capped`, whose change no look could hold (TREE-RECORD-1836).
    fn unchanged(&mut self, look: &Listed, capped: &[String], plan: Plan) {
        let address = &look.tree.address;
        let said = if capped.is_empty() {
            format!("Nothing has changed since your look {address}. Nothing was written on the board.")
        } else {
            let n = capped.len();
            format!(
                "Changed since your look {address}, and past the size that one file may have on this board now, so {} change is not in the look and no other was made for {} alone: {}. Nothing else has changed. Nothing was written on the board.",
                if n == 1 { "its" } else { "their" },
                if n == 1 { "it" } else { "them" },
                ended::shown_all(capped)
            )
        };
        self.answer.said = vec![said, PINS_NOTHING.to_string()];
        self.answer.said.extend(self.how_to_look_again(address, look.came.snapshot().map(|(snapshot, _)| snapshot.to_string()).as_deref()));
        self.answer.differing_files = capped.to_vec();
        self.answer.plan = Some(Box::new(plan));
        self.stands_whole(look);
    }

    /// Ends a continue whose import another run has finished, or its own first
    /// one, which stopped behind its state.
    fn finished(&mut self, look: &Listed) {
        let (address, (snapshot, at)) = (look.tree.address.clone(), look.came.snapshot().map(|(snapshot, at)| (snapshot.to_string(), at)).unwrap_or_default());
        let hand = self.witnessed(at);
        self.answer.said = vec![format!("This import is finished: your look {address} stands whole, with its state {snapshot}, which was found, and made{hand}. This run wrote nothing on the board."), PINS_NOTHING.to_string()];
        self.answer.said.extend(self.how_to_look_again(&address, Some(&snapshot)));
        self.stands_whole(look);
    }

    // ── the act ───────────────────────────────────────────────────────

    /// Makes the tree that `plan` says, or what is missing of the one that
    /// `landed` says stands, and then the record of the folder it was read
    /// from.
    fn act(&mut self, plan: &Plan, landed: Option<Landed>, folder: Option<(&Standing, &Held)>) -> Result<(), Stop> {
        if let (Some((_, held)), Origin::Folder(_)) = (folder, &plan.source.origin) {
            held.trial(self.filesystem, plan.source.entries.iter().map(|entry| entry.path.as_str()))?;
        }
        self.seat.begins();
        let goes_on = landed.is_some();
        // Whatever failed on the way of a run that was interrupted, a program
        // that it had started among it, the interrupt is what ended it.
        let done = match self.steps(plan, landed, folder) {
            Err(Stop::Failed(_)) if self.seat.interrupted() => Err(Stop::Interrupted),
            done => done,
        };
        if goes_on {
            (self.answer.adopted, self.answer.landed) = (Some(self.kept), Some(self.made));
        }
        let others = done?;
        self.answer.ending = Ending::Landed;
        self.answer.said = self.said(plan, goes_on, others);
        Ok(())
    }

    /// Takes the steps of the act in their one order. No write follows one
    /// that failed. It returns, where another run made the state, when and by
    /// whose hand.
    fn steps(&mut self, plan: &Plan, landed: Option<Landed>, folder: Option<(&Standing, &Held)>) -> Result<Option<String>, Stop> {
        self.send_files(plan)?;
        self.goes_on()?;
        let goes_on = landed.is_some();
        if let Some(landed) = &landed {
            self.before = self.witnessed(Some(landed.at));
        }
        Again::of(&plan.source).lists_the_same(&self.rule)?;
        let Landed { tree, at, designation, mut draft, ahead, .. } = match landed {
            // What the record still needs is held to its files as it is staged:
            // what came in before may have changed since.
            Some(landed) => landed,
            None => {
                Again::of(&plan.source).unmoved()?;
                self.open_the_tree(plan)?
            }
        };
        self.answer.step = Step::Words;
        self.stage_words(&mut draft, ahead, plan, &designation)?;
        self.answer.step = Step::Names;
        let words = self.arranged(&draft.address, draft.stands)?.after(ahead);
        let mut found = if goes_on { self.found(&tree, at, plan, &words)? } else { Found::nothing(plan.source.entries.len()) };
        let (documents, links) = self.make_files(&tree, &designation, plan, &words, &mut found)?;
        self.answer.step = Step::State;
        let names = self.make_pieces(&tree, plan, &documents, &links, &found)?;
        let others = self.seal(&tree, &designation, plan, &words, &documents, &names, None)?;
        if let Some((standing, held)) = folder {
            self.answer.owed = "the folder's record";
            self.write_record(&tree, standing, held)?;
        }
        Ok(others)
    }

    /// Mints the tree and its staging draft, and writes what ties them to the
    /// source: the first writes of the act.
    fn open_the_tree(&mut self, plan: &Plan) -> Result<Landed, Stop> {
        let id = self.id();
        let (tree, at) = self.mint(&frames::create_document(&self.account, false, Some(&id)))?;
        self.answer.tree = Some(tree.clone());
        let id = self.id();
        let designation = self.link(home::designation(&tree, &self.account, false, Some(&id)))?;
        self.answer.designated = true;
        let id = self.id();
        let (record, minted) = self.mint(&frames::create_document(&self.account, false, Some(&id)))?;
        self.answer.record = Some(record.clone());
        let mut draft = Draft { address: record, stands: 0, as_of: minted };
        let list = match &plan.source.origin {
            Origin::Folder(_) => list_of(&took(&plan.source.entries), None),
            // Its id names every file of it.
            Origin::Commit(_) => Vec::new(),
        };
        let ahead = self.stage_opening(&mut draft, &list, &plan.statement, &plan.label, &designation)?;
        let label = &plan.words.label;
        let label = self.arranged(&draft.address, draft.stands)?.of(ahead + label.start, label.end - label.start);
        let id = self.id();
        self.link(home::title(&tree, &label, Some(&id)))?;
        self.answer.titled = true;
        Ok(Landed { tree, at, designation, draft, ahead, statement: plan.statement.clone(), stands: 0 })
    }

    /// Says what a landing made; `others` where another run made its state.
    fn said(&self, plan: &Plan, goes_on: bool, others: Option<String>) -> Vec<String> {
        let tree = self.answer.tree.as_deref().unwrap_or_default();
        let snapshot = self.answer.snapshot.as_ref().map_or("", |base| base.snapshot.as_str());
        let files = plan.source.entries.len();
        let files = format!("{files} {}", if files == 1 { "file" } else { "files" });
        let mut said = vec![match &plan.source.origin {
            Origin::Folder(folder) => format!("The private tree {tree} is a look at {}, with its {files}, and its state is {snapshot}.", shown(folder.real.as_os_str().as_encoded_bytes())),
            Origin::Commit(read) => format!("Commit {} is in the private tree {tree}, a look at its {files}, whose state is {snapshot}.", read.commit),
        }];
        if let Some(hand) = others {
            said.push(format!("Another run made that state{hand}, and this one found it and made none."));
        }
        said.push(PINS_NOTHING.to_string());
        if goes_on {
            let count = |made: Made| format!("{} of the files' drafts, {} of the links that name them and {} of the pieces", made.files, made.names, made.pieces);
            said.push(format!("Adopted from the run before, whose newest name was written{}: the tree, its record and {}. Made by this one: {}.", self.before, count(self.kept), count(self.made)));
        }
        let begins = self.answer.line_of(&Next::Begin).unwrap_or_default();
        said.extend(self.answer.since.as_ref().map(|since| since.beside_the_look(&begins)).unwrap_or_default());
        if let Some(older) = &plan.ground.older_look {
            said.push(format!("Your older look {} stays beside it.", older.tree.address));
        }
        said.extend(self.how_to_look_again(tree, Some(snapshot)));
        said
    }

    /// Says what the folder of a look is to its owner, and how the look is
    /// checked from outside (SOURCE-CLIENT-1527, TREE-RECORD-1277).
    fn how_to_look_again(&self, tree: &str, snapshot: Option<&str>) -> Vec<String> {
        let SourceAt::Folder(folder) = &self.wanted.source else { return Vec::new() };
        let at = std::fs::canonicalize(folder).unwrap_or_else(|_| folder.clone());
        let mut said = vec!["This folder stays yours to work in. The line that made the look, typed again, makes a look of what you change here.".to_string()];
        if let Some(beside) = free_beside(&at) {
            said.push(format!("To check the look from outside: `{}` writes it into a new folder, to be held against this one.", self.answer.typed.exports(tree, &beside, snapshot)));
        }
        said
    }
}

/// What is said where another run holds the folder.
pub const WAITS: &str = "Another run holds this folder. This one waits until it has ended, and then looks again.";

/// How often a plan is made again for a file that would not hold still, where
/// it comes to the same each time.
const REMADE: u32 = 3;

/// Returns a path beside the folder at `at` where nothing stands, for a copy of
/// it.
fn free_beside(at: &std::path::Path) -> Option<PathBuf> {
    let (above, name) = (at.parent()?, at.file_name()?);
    (1..100).map(|n| {
        let mut name = name.to_os_string();
        name.push(if n == 1 { "-look".to_string() } else { format!("-look-{n}") });
        above.join(name)
    }).find(|path| std::fs::symlink_metadata(path).is_err())
}

/// What a look is, said in every answer over one (SOURCE-CLIENT-1525,
/// TREE-RECORD-1755).
const PINS_NOTHING: &str = "It is a look, for reading, and stays one: it pins nothing, so it shows what its files hold when it is read. A link you make on it stays on it, and a published tree is made of new words beside it.";

/// Returns whether `standing` is the record that `look` leaves in its folder.
fn names(standing: &Standing, look: &Listed) -> bool {
    matches!(standing, Standing::Record(record) if record.config.tree == look.tree.address && record.config.base.is_none() && record.config.going.is_none() && record.files.is_none())
}

/// The most bytes a file may have to go by the upload, where no board says
/// another: the board's own cap (MEDIA-1169).
pub const PER_FILE_CAP: u64 = MAX_FILE_BYTES;
