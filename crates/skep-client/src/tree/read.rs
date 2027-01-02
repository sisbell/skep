//! The reader of a tree over a board.
//!
//! A [`Reader`] is asked for a state by the address of its snapshot, by a
//! position or by a git commit, or for the current one; for what a path is at
//! a state, what a document is called, which state a record made or first
//! held a version; and for a file's bytes. It reads by lists: a state of
//! many thousand names is a handful of requests, never one a name.
//!
//! **What is refused.** A state is answered whole and well formed or not at
//! all: one past the reader's budget, or whose names pass a bound of their
//! own, or broken in any way its check names, is a [`Refusal`], and no part of
//! it is handed back (TREE-RECORD-1232, TREE-RECORD-1247).
//! A read the board refuses or that fails is a refusal of its own and never an
//! absence (SP-14), a busy board asked again three times first; a question that finds nothing says why.
//!
//! **What every answer says of itself.** The address of the snapshot it acted
//! on (TREE-RECORD-1330), and the [`Notice`]s: that a newer state stands, that
//! this one never was current, that its owner took it back or took the tree off
//! their listing, and that a private tree's state pins nothing. They are
//! facts; the words are the caller's (SP-10).
//!
//! **What is kept.** A reader reads each snapshot, piece and name link once
//! and keeps it by address, with a published tree's current snapshot, which it
//! asks the board for a successor of before each answer (TREE-RECORD-1352,
//! TREE-RECORD-1353). A private tree's snapshots can be taken back, so its
//! chain is walked afresh each time. Where the caller names a folder
//! ([`Reader::keeping`]) the links outlive the reader, in one file a tree under
//! the board's chain; no answer rests on that file, and with it removed every
//! answer is the same.
//!
//! **What an answer may keep.** What a tree holds is its writer's to say, and
//! anyone may write one. So the words of a state's names are held to two
//! bounds: the positions still to read to [`MAX_WORDS`], before any is read,
//! and the bytes to [`MAX_WORD_BYTES`], as they arrive. The names the reader
//! kept from an earlier read count in the bytes, so a state is read or refused
//! for its weight whatever was read before it. The names of a document in one
//! tree, the authors of a record, a label, the words that may be named again
//! and the statements of a tree's snapshots are each held to the same bytes.
//! Past a bound nothing of that read is kept. No bound stands on what a reader
//! keeps over its life, one answer after another.
//!
//! **What a read costs.** Each find's own doc gives its requests. In all of
//! them: a tree is one `doc_metadata` read, once for a published tree and
//! each time for a private one; its chain is two listings in pages the first
//! time, and one query for a successor after; the walk is one `read_link`
//! list for each 4,096 links of a level the reader does not hold; the check
//! is one `doc_metadata` list for each 4,096 versions it does not hold, and
//! one `retrieve_i` for each 4,096 names whose words it does not; and an
//! answer over a published tree asks once more, whether its owner still
//! lists it. A list the board or the dialer refuses for its size is asked
//! again as its halves; a part of a file or of its names, for what the
//! board's refusal says fits, and else as its halves
//! ([`read_parts`](crate::board::parts::read_parts)).
//!
//! **A file that is not text** stands in its document as a cell, which the
//! board keeps the file of ([`media`](crate::media)). A reader gives the file
//! it names, fetched and held to the cell, and never the cell's own bytes;
//! [`Reader::cell`] gives the cell alone.
//!
//! **Many files at once** are read by [`Reader::each_file`], a request for as
//! many as a delivery holds, each answered by itself: whole, or with every
//! stretch of it that did not come. The text at one address, in no state, is
//! read by [`Reader::text_at`].

mod bytes;
mod find;
mod many;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use serde_json::{json, Value};
use skep_registry::{honored_links, ChainLink, ChainTypes};

use crate::address::{account_of, document_of};
pub use crate::board::PAUSES;
use crate::board::answered::Answered;
use crate::board::answers::{self, at_document, ListFault};
use crate::board::frames::{
    self, Slot, MAX_WIRE_LIST, T_AUTHOR, T_CORRESPONDENCE, T_EXECUTABLE, T_HELD_REMOVAL, T_MARKS, T_PATH, T_PIECE, T_REPLACES, T_SNAPSHOT, T_STAGES_FOR, T_SYMLINK, T_TITLE, T_WORKS_ON,
};
use crate::board::{
    answer_too_large, link_page, link_value_page_listed, link_values, read_list, sole_entry, Answer, AtAnswer, Board, ChangesQuery, LinkSpan, LinkValue, LinkValuePage, ListAnswer, Rejection, Testimony, Token, Walked,
};
use crate::dial::DialError;
use crate::halt::Halt;
use crate::hex;
use crate::media::fetch::FetchFault;
use crate::meta::{self, own_document, Link, WordsFault};
use crate::publication::StoredIspan;

use super::record::Base;
use super::state::{check, order, walk, Fault, Member, State, Stopped, Text, Tree};

pub use bytes::{ExtentFault, FileBytes, FileCell};
pub use many::{Came, FileRead, Lacks, NoText, Short, TextAt};
pub(in crate::tree) use bytes::extent;
pub(in crate::tree) use find::{next_link, record_of};
pub(crate) use find::Passed;
pub use find::{Acted, Act, Author, Authors, Found, InTree, Label, LeftOutBy, LeftOutOf, Made, Name, NamesOf, Notice, Options, OutsideKey, PathAt, Standing, Start, Statement, StatementFault, Unheld, Where};

#[cfg(test)]
pub(super) mod tests;

/// The addresses a state's snapshot and pieces may name, each counted every
/// time, where the caller gives no other budget (TREE-RECORD-1232).
pub const BUDGET: u64 = 1 << 20;

/// The positions the words one answer reads may cover in all: a state's
/// names, or the names of a document in a tree.
///
/// A name link's words are any stretch of published text, and many links may
/// name one stretch, so the count of addresses does not bound what the names
/// weigh. It is 64 for each address of [`BUDGET`].
pub const MAX_WORDS: u64 = BUDGET * 64;

/// The most bytes of words one answer keeps.
///
/// The words are a state's names, those the reader kept before among them;
/// the names of a document in a tree, or the authors of a record; the
/// statements of a tree's snapshots.
///
/// The positions do not bound them. One position may hold a value as long as
/// the longest request, 8 MiB, and many links may name that one position.
///
/// It is 64 MiB, one byte for each position of [`MAX_WORDS`]. A name typed as
/// text takes one byte a position, so a bound under this one would refuse, for
/// its weight, a state of plain names that the positions let through; and a
/// higher one would admit no other name of that kind, only more of the long
/// values no path is made of. Beside it a reader holds one answer of the
/// board, the dialer's cap at most.
pub const MAX_WORD_BYTES: u64 = MAX_WORDS;

/// The most pages of a tree's own links of one kind that are read: over four million of
/// them, which only its owner writes. A board that goes on behind them has made them up.
const MOST_PAGES: usize = 1024;

/// The links that the first page of one account's links asks for: an account
/// says few things of one thing, and past them stand other accounts' links.
const FIRST_OF: u64 = 64;

/// Which of a tree's own links or its files' words an import wrote last, or
/// that a private tree's owner took its snapshot back.
///
/// Read off the tree's links by type (TREE-RECORD-1337), it is how far an
/// import came that stopped before its snapshot; and of a private tree it is
/// first asked whether there was one (TREE-RECORD-1339).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reached {
    /// The tree alone: it holds no title link.
    Tree,
    /// A title link, and no path link: the record or the files' documents.
    Label,
    /// Path links, and no piece: the names.
    Names,
    /// Pieces, and no snapshot: the pieces, or the reading back before the
    /// snapshot.
    Pieces,
    /// Snapshots, and none of them honored: each names a predecessor that is
    /// none of the tree's honored ones. In a private tree the first may have
    /// been taken back, and every later one then follows a snapshot no
    /// listing gives.
    Snapshots,
    /// A snapshot, which the owner of a private tree took back. No import
    /// stopped: the look was finished (TREE-RECORD-1339).
    TakenBack {
        /// The position of the retraction, where the board gives one.
        at: Option<u64>,
    },
}

impl Reached {
    /// Returns whether an import stopped there, to be gone on with or given
    /// up: no snapshot of it stands or stood.
    pub fn is_stopped(self) -> bool {
        matches!(self, Reached::Tree | Reached::Label | Reached::Names | Reached::Pieces)
    }

    /// Returns where the import stopped, in the words an answer says it by
    /// (SOURCE-CLIENT-1307), or `None` where none did.
    pub fn stopped(self) -> Option<&'static str> {
        match self {
            Reached::Tree => Some("before its files came in"),
            Reached::Label => Some("while its files came in"),
            Reached::Names => Some("while its files were being named"),
            Reached::Pieces => Some("while its state was being made"),
            Reached::Snapshots | Reached::TakenBack { .. } => None,
        }
    }
}

/// Why a reader answers no state, no name and no bytes.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Refusal {
    /// The read failed, or the board refused it for a cause of its own.
    Halt(Halt),
    /// The session the reader reads under has ended.
    SessionEnded,
    /// A document the answer needs is not the reader's to read.
    Withheld {
        /// The document.
        address: String,
    },
    /// No tree is at the address: it is no document's own address, or no
    /// document is there.
    NoTree {
        /// The address asked.
        address: String,
    },
    /// No document or version is at the address.
    NoDocument {
        /// The address asked.
        address: String,
    },
    /// No snapshot is at the address: no link is there, or a link of another
    /// type or typed wider.
    NotASnapshot {
        /// The address asked.
        address: String,
    },
    /// The state names more addresses than the reader's budget
    /// (TREE-RECORD-1232).
    PastBudget {
        /// The snapshot.
        snapshot: String,
        /// The addresses named where the read stopped; it read no further to
        /// learn the whole count.
        named: u64,
        /// The budget.
        budget: u64,
    },
    /// The words the answer needs cover more positions than [`MAX_WORDS`].
    PastWords {
        /// The snapshot or the tree whose words they are, or the one link.
        address: String,
        /// The positions they cover.
        positions: u64,
    },
    /// The words the answer needs hold more bytes than one answer keeps.
    ///
    /// The bound is [`MAX_WORD_BYTES`]. How many they hold is not told: the
    /// read stopped at the value that passed it.
    TooHeavy {
        /// The snapshot or the tree whose words they are, or the one link.
        address: String,
        /// The bound, in bytes.
        most: u64,
    },
    /// The board holds no value at an address a name's words cover.
    NoWords {
        /// The address.
        address: String,
    },
    /// The state is not well formed (TREE-RECORD-1247).
    Broken {
        /// The snapshot.
        snapshot: String,
        /// The first condition it breaks.
        fault: Fault,
    },
    /// The tree has no honored snapshot, so it has no state (TREE-RECORD-1336).
    NoState {
        /// The tree.
        tree: String,
        /// How far the tree's import came.
        reached: Reached,
    },
    /// The tree was given up before it had a state: its owner took its designation
    /// back, and no import goes on with it (TREE-RECORD-1432).
    GivenUp {
        /// The tree.
        tree: String,
        /// Whether it is published, so that what it had brought in stays public.
        published: bool,
        /// Whether it is one empty page: it was given up before anything of its
        /// files had come in.
        empty: bool,
    },
    /// The position stands before the tree's first state.
    NoStateAt {
        /// The tree.
        tree: String,
        /// The position asked.
        position: u64,
        /// The first honored snapshot.
        first: String,
        /// Its position.
        first_at: u64,
    },
    /// The state at a position cannot be told: the board gives no position
    /// for a snapshot that may be the one.
    Undated {
        /// The snapshot.
        snapshot: String,
    },
    /// The name is no commit id: not 4 to 64 hexadecimal digits. A branch, a
    /// tag or an expression is a repository's to resolve (TREE-RECORD-1327).
    NotACommitId {
        /// The name asked.
        name: String,
    },
    /// The prefix begins the ids of several commits the tree holds.
    AmbiguousCommit {
        /// The prefix asked.
        prefix: String,
        /// Every commit it begins.
        commits: Vec<String>,
    },
    /// The tree holds no state of the commit (TREE-RECORD-1328).
    NoCommit(Box<Unheld>),
    /// The statement of the snapshot's record does not read, or is none of a
    /// snapshot's (TREE-RECORD-1722).
    Statement {
        /// The snapshot.
        snapshot: String,
        /// What is wrong with it.
        fault: StatementFault,
    },
    /// No state names the record (TREE-RECORD-1348).
    NoStateOfRecord {
        /// The record.
        record: String,
        /// The snapshots that name it and do not count: homed in a tree of
        /// another account, or honored in none.
        snapshots: Vec<String>,
    },
    /// No honored state of the tree names the version (TREE-RECORD-1351).
    NoStateOfVersion {
        /// The version asked.
        version: String,
        /// The version of the same document the current state holds.
        current: Option<String>,
        /// Why the current state did not say, where it could not be read.
        unread: Option<Box<Refusal>>,
        /// The documents the version's new words come from. Empty where its
        /// change only took words out; `None` where the board keeps no terms
        /// that tell its new words from the rest.
        records: Option<Vec<String>>,
        /// When the version was minted, where the board says.
        time: Option<Testimony>,
    },
    /// Nothing stands at the path in the state.
    NoPath {
        /// The snapshot.
        snapshot: String,
        /// The path asked.
        path: String,
    },
    /// A symlink stands at the path, and it has no bytes of its own.
    NotAFile {
        /// The snapshot.
        snapshot: String,
        /// The path asked.
        path: String,
    },
    /// How long the file is cannot be told (TREE-RECORD-1311).
    NoExtent {
        /// The version, or the document in a private tree.
        address: String,
        /// Why.
        fault: ExtentFault,
    },
    /// The file is longer than the caller takes.
    TooLong {
        /// The version, or the document in a private tree.
        address: String,
        /// Its positions.
        extent: u64,
        /// The most the caller takes.
        most: u64,
    },
    /// The file the board keeps whole is longer than the caller takes.
    ///
    /// It is so by the size its cell states, and nothing of it was fetched.
    StoredTooLong {
        /// The version, or the document in a private tree.
        address: String,
        /// The size its cell states.
        size: u64,
        /// The most the caller takes.
        most: u64,
    },
    /// The version holds a cell and something else.
    ///
    /// A file kept whole is one position, its cell, so what this version says
    /// is no one file (TREE-RECORD-1316).
    CellNotAlone {
        /// The version, or the document in a private tree.
        address: String,
    },
    /// The version holds a blind document's cell.
    ///
    /// Its owner keeps the file, and the board has none of it.
    BlindCell {
        /// The version, or the document in a private tree.
        address: String,
    },
    /// The version holds a cell of no schema this build reads.
    ///
    /// Its value names a media kind, and is never taken for a file's bytes
    /// (MEDIA-1093).
    UnknownCell {
        /// The version, or the document in a private tree.
        address: String,
    },
    /// The file a cell names was not fetched, or is not that file.
    Stored {
        /// The version, or the document in a private tree.
        address: String,
        /// Why.
        fault: Box<FetchFault>,
    },
    /// The file holds a run of a document that is not the reader's to read,
    /// so none of it is answered (TREE-RECORD-1251).
    WithheldRun {
        /// The version, or the document in a private tree.
        address: String,
        /// The document the run was written in.
        origin: String,
    },
    /// The file is a draft that was written again each time it was read, so
    /// no reading of it is of one state (TREE-RECORD-1570).
    Moving {
        /// The document.
        address: String,
    },
    /// The folder the reader keeps links in could not be written.
    Folder {
        /// The file or folder.
        path: PathBuf,
        /// The failure.
        error: String,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Halt(halt) => write!(f, "{halt}"),
            Refusal::SessionEnded => f.write_str("the session has ended"),
            Refusal::Withheld { address } => write!(f, "{address} is not yours to read"),
            Refusal::NoTree { address } => write!(f, "no tree is at {address}"),
            Refusal::NoDocument { address } => write!(f, "no document is at {address}"),
            Refusal::NotASnapshot { address } => write!(f, "no snapshot is at {address}"),
            Refusal::PastBudget { snapshot, named, budget } => write!(f, "the state {snapshot} names more than {budget} addresses: reading stopped at {named}"),
            Refusal::PastWords { address, positions } => write!(f, "the names of {address} cover {positions} positions, past {MAX_WORDS}"),
            Refusal::TooHeavy { address, most } => write!(f, "the words of {address} hold more than {most} bytes, the most one answer keeps"),
            Refusal::NoWords { address } => write!(f, "a name's words cover {address}, where the board holds nothing"),
            Refusal::Broken { snapshot, fault } => write!(f, "the state {snapshot} is not well formed: {fault}"),
            Refusal::NoState { tree, reached } => {
                write!(f, "the tree {tree} has no state: ")?;
                match (reached, reached.stopped()) {
                    (Reached::TakenBack { at: Some(at) }, _) => write!(f, "its owner took its snapshot back, at position {at}"),
                    (Reached::TakenBack { at: None }, _) => f.write_str("its owner took its snapshot back"),
                    // Nothing of the tree says what it was made of, so no
                    // import can go on with it (TREE-RECORD-1430).
                    (Reached::Tree, Some(stopped)) => write!(f, "its import stopped {stopped}, or still goes on"),
                    (_, Some(stopped)) => write!(f, "its import stopped {stopped}, or still goes on. Whoever began it can go on with it: by `--continue` and the commit that it came from, in any clone that holds it, or, where it came from a folder, at that folder's path alone, with the files that it still needs as they were"),
                    (_, None) => f.write_str("none of its snapshots is honored"),
                }
            }
            Refusal::GivenUp { tree, published: true, empty: true } => write!(f, "the project {tree} was given up before any word of it was published, and no import goes on with it. It stays public as one empty page"),
            Refusal::GivenUp { tree, published: true, empty: false } => write!(f, "the project {tree} was given up before it had a state, and no import goes on with it. What it had published by then stays public for good"),
            Refusal::GivenUp { tree, published: false, .. } => write!(f, "the tree {tree} was given up before it had a state, and no import goes on with it. What it had brought in by then stays on the board for good, private"),
            Refusal::NoStateAt { tree, position, first, first_at } => write!(f, "the tree {tree} has no state at {position}: its first is {first}, at {first_at}"),
            Refusal::Undated { snapshot } => write!(f, "the board gives no position for the state {snapshot}"),
            Refusal::NotACommitId { name } => write!(f, "`{name}` is no commit id: in the repository, `git rev-parse '{name}^{{commit}}'` answers the id it names"),
            Refusal::AmbiguousCommit { prefix, commits } => write!(f, "{prefix} begins the ids of {} commits: {}", commits.len(), commits.join(", ")),
            Refusal::NoCommit(unheld) => write!(f, "{unheld}"),
            Refusal::Statement { snapshot, fault } => write!(f, "the statement of the state {snapshot} {fault}"),
            Refusal::NoStateOfRecord { record, .. } => write!(f, "no state names the record {record}"),
            Refusal::NoStateOfVersion { version, .. } => write!(f, "no state of the tree names {version}"),
            Refusal::NoPath { snapshot, path } => write!(f, "the state {snapshot} names nothing at `{path}`"),
            Refusal::NotAFile { snapshot, path } => write!(f, "`{path}` is a symlink in the state {snapshot}"),
            Refusal::NoExtent { address, fault } => write!(f, "how long {address} is cannot be told: {fault}"),
            Refusal::TooLong { address, extent, most } => write!(f, "{address} holds {extent} positions, past the {most} asked for"),
            Refusal::StoredTooLong { address, size, most } => write!(f, "the file at {address} is {size} bytes, past the {most} asked for"),
            Refusal::CellNotAlone { address } => write!(f, "{address} holds a stored file and something else beside it, which is no one file"),
            Refusal::BlindCell { address } => write!(f, "the file at {address} is kept by its owner, and the board has none of it"),
            Refusal::UnknownCell { address } => write!(f, "{address} names a stored file in a form this build does not read"),
            Refusal::Stored { address, fault } => write!(f, "the file at {address} was not read: {fault}"),
            Refusal::WithheldRun { address, origin } => write!(f, "{address} holds words of {origin}, which is not yours to read"),
            Refusal::Moving { address } => write!(f, "{address} was changed again each time it was read"),
            Refusal::Folder { path, error } => write!(f, "{}: {error}", path.display()),
        }
    }
}

impl std::error::Error for Refusal {}

impl Refusal {
    /// Returns whether the read itself failed, whatever it was asked of: a
    /// question about many trees stops at one of these, and passes over a tree
    /// that is refused for a cause of its own.
    pub(crate) fn is_of_the_read(&self) -> bool {
        matches!(self, Refusal::Halt(_) | Refusal::SessionEnded)
    }

    /// Returns the refusal a board's rejection is, `about` the address the
    /// read was of where the rejection names none.
    pub(crate) fn of(rejection: &Rejection, about: &str, answer: &Value) -> Refusal {
        if rejection.code() == "withheld" {
            return Refusal::Withheld { address: rejection.site().addr.clone().unwrap_or_else(|| about.to_string()) };
        }
        Refusal::Halt(rejection.refused(answer))
    }

    /// Returns the refusal of an answer that is none the wire gives to `op`.
    pub(crate) fn shape(op: &str) -> Refusal {
        Refusal::Halt(Halt::Dial(DialError::Response(format!("no answer to {op} the wire gives"))))
    }

    /// Returns the refusal a failed read of words is.
    ///
    /// `about` is the address whose words they are, and `most` the bound the
    /// whole answer is held to: the read is given what the words the reader
    /// has already leave of it.
    fn of_words(fault: WordsFault<Refusal>, about: &str, most: u64) -> Refusal {
        match fault {
            WordsFault::Read(fault) => (*fault).into(),
            WordsFault::Nothing { address } => Refusal::NoWords { address },
            WordsFault::TooHeavy { .. } => Refusal::TooHeavy { address: about.to_string(), most },
        }
    }
}

impl From<ListFault<Refusal>> for Refusal {
    fn from(fault: ListFault<Refusal>) -> Refusal {
        match fault {
            ListFault::Read(refusal) => refusal,
            ListFault::Refused { about, rejection, answer } => Refusal::of(&rejection, &about, &answer),
            ListFault::Shape { frame, .. } => Refusal::shape(frame["op"].as_str().unwrap_or("a read")),
        }
    }
}

/// Returns whether a refusal is the dialer's of an answer past its cap.
pub(crate) fn too_large(refusal: &Refusal) -> bool {
    matches!(refusal, Refusal::Halt(halt) if answer_too_large(halt))
}

// ── the reader ────────────────────────────────────────────────────────────

/// A reader of trees over one board, with what it has read.
///
/// It reads under the token it is made with, or as a guest. What it keeps
/// grows with what it is asked: the links of every state read, each once.
pub struct Reader<'a> {
    board: &'a Board,
    token: Option<&'a Token>,
    budget: u64,
    /// The most bytes of words one answer keeps: [`MAX_WORD_BYTES`].
    most: u64,
    folder: Option<PathBuf>,
    trees: BTreeMap<String, Kept>,
    /// The newest position that an answer was given at.
    newest: Cell<Option<u64>>,
    /// The oldest.
    oldest: Cell<Option<u64>>,
    /// What was answered in this reading, where it is one in which nothing is asked twice.
    answered: Option<Rc<Answered>>,
}

/// What a reader keeps of one tree. None of it is an authority: each was
/// read of the board, and what can change is asked again.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Kept {
    /// The tree, where it is published: a published document stays so.
    tree: Option<Tree>,
    /// A published tree's honored snapshots, in order.
    chain: Vec<String>,
    /// The snapshots, pieces and name links read, by address.
    links: BTreeMap<String, LinkValue>,
    /// The versions a published tree's states name.
    members: BTreeMap<String, Member>,
    /// The words of the name links.
    texts: BTreeMap<String, Text>,
    /// What each snapshot's record states.
    statements: BTreeMap<String, Stated>,
}

/// A snapshot's statement as the reader keeps it: decoded, and weighed.
///
/// A statement may spell a member as long as its value is, so an answer over
/// many kept ones is held to the same bound as one that reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stated {
    /// How many bytes its value holds.
    weight: u64,
    /// What it says, or what is wrong with it.
    says: Result<Statement, StatementFault>,
}

/// A tree's snapshots as one read found them.
struct Chain {
    /// The honored ones, in order: the last is current.
    honored: Vec<String>,
    /// Every one the listing gave; `None` where the chain was gone on with
    /// from what the reader keeps, and no listing was read.
    listed: Option<BTreeSet<String>>,
}

impl Chain {
    /// Returns the current snapshot.
    fn current(&self) -> Option<&str> {
        self.honored.last().map(String::as_str)
    }
}

/// The links of one kind a listing gave, and the ones among them that count.
pub(in crate::tree) struct Folded {
    /// The honored ones, in order: the last is current.
    pub(in crate::tree) honored: Vec<String>,
    /// Every one, in address order, with its value.
    pub(in crate::tree) links: Vec<(String, LinkValue)>,
}

impl Folded {
    /// Folds `links`, all of the type `kind` and of one tree in address order,
    /// by `follows`, the tree's `replaces` links (TREE-RECORD-1319).
    pub(in crate::tree) fn of(kind: &str, links: Vec<(String, LinkValue)>, follows: &[(String, LinkValue)]) -> Folded {
        let chain = honored_links(&chain_of(kind), None, links.iter().chain(follows).map(|(address, value)| chain_link(address, value)));
        let honored = chain.into_iter().map(str::to_string).collect();
        Folded { honored, links }
    }

    /// Returns the current one, with its value.
    pub(in crate::tree) fn current(&self) -> Option<&(String, LinkValue)> {
        self.valued(self.honored.last()?)
    }

    /// Returns the first one, with its value.
    pub(in crate::tree) fn first(&self) -> Option<&(String, LinkValue)> {
        self.valued(self.honored.first()?)
    }

    fn valued(&self, link: &str) -> Option<&(String, LinkValue)> {
        self.links.iter().find(|(address, _)| address == link)
    }
}

/// The four-set of a query, each slot one address or open.
#[derive(Default, Clone, Copy)]
pub(crate) struct Asked<'q> {
    pub(crate) home: Option<&'q str>,
    pub(crate) from: Option<&'q str>,
    pub(crate) to: Option<&'q str>,
    pub(crate) ty: &'q [&'q str],
}

impl<'a> Reader<'a> {
    /// Returns a reader over `board` that reads under `token`, or as a guest
    /// where it is `None`, with [`BUDGET`] and no folder. Nothing is read.
    pub fn new(board: &'a Board, token: Option<&'a Token>) -> Reader<'a> {
        Reader { board, token, budget: BUDGET, most: MAX_WORD_BYTES, folder: None, trees: BTreeMap::new(), newest: Cell::new(None), oldest: Cell::new(None), answered: None }
    }

    /// Has `act` read, each request of which is sent once: what is asked for again gets the
    /// answer that it got. So all that `act` tells is of one reading, and two things that it
    /// tells of one address were read there once. Ahead of it and behind it each read is asked
    /// for anew.
    pub fn in_one_go<T>(&mut self, act: impl FnOnce(&mut Reader<'a>) -> T) -> T {
        let held = self.answered.clone();
        self.answered.get_or_insert_with(Rc::default);
        let told = act(self);
        self.answered = held;
        told
    }

    /// Returns what this reading keeps the answers in, where it is one.
    pub(crate) fn answers(&self) -> Option<Rc<Answered>> {
        self.answered.clone()
    }

    /// Returns the reader making one reading, in which it asks the board for nothing twice, nor
    /// for what `answered` holds: what can change is then told as it stood when it was first
    /// asked for.
    pub(crate) fn in_one_reading(mut self, answered: Rc<Answered>) -> Reader<'a> {
        self.answered = Some(answered);
        self
    }

    /// Returns the reader with a budget of `named` addresses a state, each
    /// counted every time the snapshot or a piece names it.
    pub fn with_budget(mut self, named: u64) -> Reader<'a> {
        self.budget = named;
        self
    }

    /// Returns the reader keeping what it reads under `folder` too.
    ///
    /// A tree's file is read the first time the tree is asked about and
    /// written by [`Reader::save`] alone. It stands at
    /// `<folder>/<chain>/<tree>.json`, `<chain>` the hexadecimal chain of the
    /// board's first head record, and names both inside (TREE-RECORD-1357). It
    /// holds public facts alone: the links and versions of a published tree,
    /// and nothing of a private one. A file of another board or another tree,
    /// or one that does not read, is never used and is set aside beside its
    /// name; a board that serves no chain keeps nothing here.
    pub fn keeping(mut self, folder: impl Into<PathBuf>) -> Reader<'a> {
        self.folder = Some(folder.into());
        self
    }

    /// Returns the board that it reads, and the session that it reads under.
    pub(crate) fn under(&self) -> (&'a Board, Option<&'a Token>) {
        (self.board, self.token)
    }

    /// Returns the links of the project at `tree` that it has read so far, by address: what
    /// the board answered, whatever signs it.
    pub(crate) fn links_read(&self, tree: &str) -> impl Iterator<Item = (&String, &LinkValue)> {
        self.trees.get(tree).into_iter().flat_map(|kept| &kept.links)
    }

    // ── the dial ──────────────────────────────────────────────────────

    /// Sends one frame and answers its document.
    pub(crate) fn op(&self, frame: &Value) -> Result<Value, Refusal> {
        match &self.answered {
            Some(answered) => {
                let answer = answered.document(frame, || self.sends(frame))?;
                self.answered_at(&answer);
                Ok(answer)
            }
            None => self.sends(frame),
        }
    }

    fn sends(&self, frame: &Value) -> Result<Value, Refusal> {
        match patiently(self.board, || self.board.op(self.token, frame))? {
            Answer::Document(answer) => {
                self.answered_at(&answer);
                Ok(answer)
            }
            Answer::Closed => Err(Refusal::SessionEnded),
        }
    }

    /// Sends one frame to be answered as of the position `at`. That the board keeps no
    /// state so old, or that `at` is no position of it, is an answer and no fault.
    pub(crate) fn op_at(&self, at: u64, frame: &Value) -> Result<AtAnswer, Refusal> {
        let ask = || match self.board.op_at(self.token, at, frame)? {
            // Its refusal, by which a busy board is asked again.
            busy @ AtAnswer::Busy => at_document(busy).map(|_| AtAnswer::Busy).map_err(Halt::Refused),
            answer => Ok(answer),
        };
        match patiently(self.board, ask)? {
            AtAnswer::Closed => Err(Refusal::SessionEnded),
            answer => Ok(answer),
        }
    }

    /// Sends one frame and answers it as a list, its entries left as bytes.
    pub(crate) fn list(&self, frame: &Value) -> Result<ListAnswer, Refusal> {
        match &self.answered {
            Some(answered) => {
                let answer = answered.list(frame, || self.sends_for_a_list(frame))?;
                self.answered_at(answer.document());
                Ok(answer)
            }
            None => self.sends_for_a_list(frame),
        }
    }

    fn sends_for_a_list(&self, frame: &Value) -> Result<ListAnswer, Refusal> {
        let answer = patiently(self.board, || self.board.op_list(self.token, frame))?.ok_or(Refusal::SessionEnded)?;
        self.answered_at(answer.document());
        Ok(answer)
    }

    fn answered_at(&self, answer: &Value) {
        let as_of = answer["as_of"].as_u64();
        self.newest.set(self.newest.get().max(as_of));
        self.oldest.set(self.oldest.get().into_iter().chain(as_of).min());
    }

    /// Returns the newest position that the board gave this reader an answer at:
    /// it had come so far by then. `None` where no answer said one.
    pub(in crate::tree) fn newest(&self) -> Option<u64> {
        self.newest.get()
    }

    /// Returns the oldest position that the board gave this reader an answer
    /// at: what was read stood so by then, and no answer is of before it
    /// (SOURCE-CLIENT-1326). `None` where no answer said one. Over one reading that it shares
    /// with others, each answer that it goes by counts, whichever of them asked.
    pub fn oldest(&self) -> Option<u64> {
        self.oldest.get()
    }

    /// Returns which of `states`, snapshots of the tree at `tree` each with the
    /// position it was made at, the board does not hold: those at whose address
    /// no snapshot stands, or one that was made at another position. One that
    /// its owner took back is held.
    ///
    /// **Cost.** One `read_link` for those that this reader has not met.
    pub(in crate::tree) fn not_held<'b>(&mut self, tree: &str, states: &[&'b Base]) -> Result<Vec<&'b Base>, Refusal> {
        let addresses: Vec<String> = states.iter().map(|state| state.snapshot.clone()).collect();
        let values = self.links(tree, &addresses)?;
        let holds = |(state, value): (&&'b Base, Option<LinkValue>)| {
            let same = |value: LinkValue| value.typed_exactly(T_SNAPSHOT) && value.at.zip(state.position).is_none_or(|(at, own)| at == own);
            (!value.is_some_and(same)).then_some(*state)
        };
        Ok(states.iter().zip(values).filter_map(holds).collect())
    }

    /// Returns which of `addresses`, documents' or versions', the board holds
    /// nothing at. One that is not the reader's to read is there.
    ///
    /// **Cost.** One `doc_metadata` for each 4,096.
    pub(in crate::tree) fn no_document(&self, addresses: &[String]) -> Result<BTreeSet<String>, Refusal> {
        let mut none = BTreeSet::new();
        read_list(addresses, frames::doc_metadata, |frame| self.list(frame), too_large, |index, entry, _| {
            if Rejection::of_entry(entry, "doc_metadata").is_some_and(|rejection| rejection.code() == "doc_not_registered") {
                none.insert(addresses[index].clone());
            }
            true
        })?;
        Ok(none)
    }

    /// Reads the change feed under this reader's session, handing each row to
    /// `each` ([`Board::feed_after`]).
    pub(crate) fn feed_after(&self, query: &ChangesQuery<'_>, mut each: impl FnMut(&Value)) -> Result<Walked<()>, Refusal> {
        let row = |row: &Value| {
            each(row);
            None
        };
        match self.board.feed_after(self.token, query, row).map_err(Refusal::Halt)? {
            Walked::Closed => Err(Refusal::SessionEnded),
            walked => Ok(walked),
        }
    }

    /// Returns the documents that hold a word of `document`, itself among
    /// them, in address order: each its own address, and not a version's.
    pub(in crate::tree) fn holding(&self, document: &str) -> Result<BTreeSet<String>, Refusal> {
        let none = || Refusal::NoDocument { address: document.to_string() };
        let entry = self.metadata(document)?.ok_or_else(none)?;
        let count = answers::metadata(&entry).and_then(|meta| meta.own_count).ok_or_else(|| Refusal::shape("doc_metadata"))?;
        if count == 0 {
            return Ok(BTreeSet::new());
        }
        let answer = self.op(&frames::find_docs_containing(document, 1, count))?;
        if let Some(rejection) = Rejection::of(&answer) {
            return Err(Refusal::of(&rejection, document, &answer));
        }
        let holders = answers::addrs(&answer).ok_or_else(|| Refusal::shape("find_docs_containing"))?;
        Ok(holders.into_iter().filter_map(document_of).collect())
    }

    /// Reads one page of the links `asked` matches, with their values: `n` at
    /// most, past `cur`.
    ///
    /// The board matches by overlap and answers active links alone, so each
    /// row is still the caller's to hold to what it asked (TREE-RECORD-1323).
    fn page(&self, asked: Asked<'_>, cur: Option<&str>, n: u64) -> Result<LinkValuePage, Refusal> {
        let spans = |addresses: &[&str]| addresses.iter().flat_map(|address| unit_spans(address)).collect::<Vec<Value>>();
        let one = |address: Option<&str>| address.map(|address| spans(&[address]));
        let (home, from, to, ty) = (one(asked.home), one(asked.from), one(asked.to), spans(asked.ty));
        let frame = frames::window_four_values(slot(&home), slot(&from), slot(&to), Slot::Spans(&ty), cur, n);
        self.page_of(&frame, asked.home.or(asked.to).or(asked.from).unwrap_or_default(), cur)
    }

    /// Reads the page `frame` asks for, past `cur`, `about` the address a
    /// refusal that names none is said of.
    fn page_of(&self, frame: &Value, about: &str, cur: Option<&str>) -> Result<LinkValuePage, Refusal> {
        let answer = self.list(frame)?;
        if let Some(rejection) = Rejection::of(answer.document()) {
            return Err(Refusal::of(&rejection, about, answer.document()));
        }
        let page = link_value_page_listed(&answer).ok_or_else(|| Refusal::shape("window_ftt"))?;
        // A page that neither ends the read nor moves it on is no page.
        let moved = page.next.as_deref().is_some_and(|next| cur.is_none_or(|cur| order(cur, next).is_lt()));
        if !page.exhausted && !moved {
            return Err(Refusal::shape("window_ftt"));
        }
        Ok(page)
    }

    /// Reads every link homed in one of `homes` and typed exactly as one of
    /// `kinds`, in address order: the links of many trees by one query.
    pub(in crate::tree) fn every_in(&self, homes: &[String], kinds: &[&str]) -> Result<Vec<(String, LinkValue)>, Refusal> {
        let ty: Vec<Value> = kinds.iter().flat_map(|kind| unit_spans(kind)).collect();
        let mut rows = Vec::new();
        for homes in homes.chunks(MAX_WIRE_LIST) {
            let spans: Vec<Value> = homes.iter().flat_map(|home| unit_spans(home)).collect();
            let named: BTreeSet<&str> = homes.iter().map(String::as_str).collect();
            let mut cur = None;
            loop {
                let frame = frames::window_four_values(Slot::Spans(&spans), Slot::Any, Slot::Any, Slot::Spans(&ty), cur.as_deref(), MAX_WIRE_LIST as u64);
                let page = self.page_of(&frame, &homes[0], cur.as_deref())?;
                rows.extend(page.links.into_iter().filter(|(address, value)| home_of(address).is_some_and(|home| named.contains(home)) && kinds.iter().any(|kind| value.typed_exactly(kind))));
                if page.exhausted {
                    break;
                }
                cur = page.next;
            }
        }
        Ok(rows)
    }

    /// Finds the links that lead from the words of `document`, or to it or to them, and that
    /// say something of them: a comment, say. Those that skep writes for itself are none of
    /// them: the names and the modes that a project gives its files, a title, an author, and
    /// what ties one text to another that it was made of.
    ///
    /// **Cost.** Two queries, each once more for each 4,096 links past the first.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub fn links_on(&self, document: &str) -> Result<BTreeSet<String>, Refusal> {
        const OWN: [&str; 13] = [T_PATH, T_EXECUTABLE, T_SYMLINK, T_TITLE, T_AUTHOR, T_CORRESPONDENCE, T_REPLACES, T_STAGES_FOR, T_WORKS_ON, T_MARKS, T_HELD_REMOVAL, T_SNAPSHOT, T_PIECE];
        let spans: Vec<Value> = unit_spans(document).into_iter().collect();
        // The board matches by overlap: one on the whole account covers the document too.
        let beneath = format!("{document}.");
        let is_on_it = |value: &LinkValue| value.from.iter().chain(&value.to).any(|span| span.start == document || span.start.starts_with(&beneath));
        let mut found = BTreeSet::new();
        for (from, to) in [(Slot::Spans(&spans), Slot::Any), (Slot::Any, Slot::Spans(&spans))] {
            let mut cur = None;
            loop {
                let page = self.page_of(&frames::window_four_values(Slot::Any, from, to, Slot::Any, cur.as_deref(), MAX_WIRE_LIST as u64), document, cur.as_deref())?;
                found.extend(page.links.into_iter().filter(|(_, value)| is_on_it(value) && !OWN.iter().any(|own| value.typed_exactly(own))).map(|(link, _)| link));
                if page.exhausted {
                    break;
                }
                cur = page.next;
            }
        }
        Ok(found)
    }

    /// Reads every link of `account`'s, or of an account beneath it, that is typed at or under
    /// `ty` and one end of which, the one that `end` names, meets any of `spans`; `about` is
    /// what those lie in, for a refusal.
    ///
    /// The read begins at the account's own address and ends with the first link of somebody
    /// else, so however many a stranger wrote, and however heavy, none of theirs is read
    /// (SP-17). The board tells that they meet and no more: how much of an end lies there is the
    /// caller's to look at. `None` stands for a link that the board names and does not serve.
    pub(crate) fn links_over(&self, account: &str, end: Ends, spans: &[Value], ty: &str, about: &str) -> Result<Vec<(String, Option<LinkValue>)>, Refusal> {
        let (ty, beneath) = (unit_spans(ty), format!("{account}."));
        let (from, to) = match end {
            Ends::From => (Slot::Spans(spans), Slot::Any),
            Ends::To => (Slot::Any, Slot::Spans(spans)),
        };
        let (mut found, mut cur) = (Vec::new(), account.to_string());
        loop {
            let answer = self.op(&frames::window_four(Slot::Any, from, to, Slot::Spans(&ty), Some(&cur), MAX_WIRE_LIST as u64))?;
            if let Some(rejection) = Rejection::of(&answer) {
                return Err(Refusal::of(&rejection, about, &answer));
            }
            let page = link_page(&answer).ok_or_else(|| Refusal::shape("window_ftt"))?;
            found.extend(page.batch.into_iter().take_while(|link| link.starts_with(&beneath)));
            if page.exhausted || found.is_empty() {
                break;
            }
            match page.next {
                Some(next) if next.starts_with(&beneath) && order(&cur, &next).is_lt() => cur = next,
                _ => break,
            }
        }
        let values = link_values(&found, |frame| self.list(frame), too_large)?;
        Ok(found.into_iter().zip(values).collect())
    }

    /// Returns those of `documents` that a link leads to, of whatever type and
    /// from wherever: each is something to somebody.
    pub(in crate::tree) fn linked_to(&self, documents: &[String]) -> Result<BTreeSet<String>, Refusal> {
        let mut linked = BTreeSet::new();
        for asked in documents.chunks(MAX_WIRE_LIST) {
            let spans: Vec<Value> = asked.iter().flat_map(|document| unit_spans(document)).collect();
            let mut cur = None;
            loop {
                let frame = frames::window_four_values(Slot::Any, Slot::Any, Slot::Spans(&spans), Slot::Any, cur.as_deref(), MAX_WIRE_LIST as u64);
                let page = self.page_of(&frame, &asked[0], cur.as_deref())?;
                for span in page.links.iter().flat_map(|(_, value)| &value.to) {
                    let leads = |document: &&String| span.start.strip_prefix(document.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'));
                    linked.extend(asked.iter().find(leads).cloned());
                }
                if page.exhausted {
                    break;
                }
                cur = page.next;
            }
        }
        Ok(linked)
    }

    /// Reads every link `asked` matches that `keep` keeps, in address order.
    pub(crate) fn every(&self, asked: Asked<'_>, keep: impl FnMut(&str, &LinkValue) -> bool) -> Result<Vec<(String, LinkValue)>, Refusal> {
        self.every_within(usize::MAX, asked, keep)
    }

    /// Reads as [`Reader::every`] does, `most` pages at the most: a list that goes on behind
    /// them is no answer.
    fn every_within(&self, most: usize, asked: Asked<'_>, mut keep: impl FnMut(&str, &LinkValue) -> bool) -> Result<Vec<(String, LinkValue)>, Refusal> {
        let (mut rows, mut cur, mut pages) = (Vec::new(), None, 0);
        loop {
            pages += 1;
            if pages > most {
                return Err(Refusal::shape("window_ftt"));
            }
            let page = self.page(asked, cur.as_deref(), MAX_WIRE_LIST as u64)?;
            rows.extend(page.links.into_iter().filter(|(address, value)| keep(address, value)));
            if page.exhausted {
                return Ok(rows);
            }
            cur = page.next;
        }
    }

    /// Reads every link `asked` matches that stands in a document of `account`'s
    /// own and that `keep` keeps, in address order.
    ///
    /// The read begins at the account's own address and ends with the first link
    /// of another account, so what anybody else has written of the same thing is
    /// not read through, and the board is never asked for all of an account's
    /// homes (CHANGE-SETS-1093). An account's own documents stand ahead of those
    /// of the accounts beneath it.
    pub(crate) fn every_of(&self, account: &str, asked: Asked<'_>, mut keep: impl FnMut(&str, &LinkValue) -> bool) -> Result<Vec<(String, LinkValue)>, Refusal> {
        let (mut rows, mut cur, mut n) = (Vec::new(), account.to_string(), FIRST_OF);
        loop {
            let page = self.page(asked, Some(&cur), n)?;
            for (address, value) in page.links {
                if account_of(&address).as_deref() != Some(account) {
                    return Ok(rows);
                }
                if keep(&address, &value) {
                    rows.push((address, value));
                }
            }
            match page.next {
                Some(next) if !page.exhausted => cur = next,
                _ => return Ok(rows),
            }
            n = MAX_WIRE_LIST as u64;
        }
    }

    /// Reads the link at `address`; `None` where the board has none there.
    pub(crate) fn link_at(&self, address: &str) -> Result<Option<LinkValue>, Refusal> {
        Ok(link_values(&[address], |frame| self.list(frame), too_large)?.pop().flatten())
    }

    /// Reads the addresses of the links that `asked` matches, in address order from
    /// `cur` on, at most `pages` requests: them, and whether those are all.
    ///
    /// No link's value is asked, so how heavy somebody made one is no matter here.
    pub(crate) fn addresses(&self, asked: Asked<'_>, cur: Option<&str>, pages: usize) -> Result<(Vec<String>, bool), Refusal> {
        let spans = |addresses: &[&str]| addresses.iter().flat_map(|address| unit_spans(address)).collect::<Vec<Value>>();
        let one = |address: Option<&str>| address.map(|address| spans(&[address]));
        let (home, from, to, ty) = (one(asked.home), one(asked.from), one(asked.to), spans(asked.ty));
        let (mut all, mut cur) = (Vec::new(), cur.map(str::to_string));
        for _ in 0..pages {
            let answer = self.op(&frames::window_four(slot(&home), slot(&from), slot(&to), Slot::Spans(&ty), cur.as_deref(), MAX_WIRE_LIST as u64))?;
            if let Some(rejection) = Rejection::of(&answer) {
                return Err(Refusal::of(&rejection, asked.to.unwrap_or_default(), &answer));
            }
            let page = link_page(&answer).ok_or_else(|| Refusal::shape("window_ftt"))?;
            all.extend(page.batch);
            if page.exhausted {
                return Ok((all, true));
            }
            // A page that neither ends the read nor moves it on is no page.
            if !page.next.as_deref().is_some_and(|next| cur.as_deref().is_none_or(|cur| order(cur, next).is_lt())) {
                return Err(Refusal::shape("window_ftt"));
            }
            cur = page.next;
        }
        Ok((all, false))
    }

    /// Reads which version is the newest of each of `documents`: `None` where the board
    /// holds none there.
    ///
    /// **Cost.** One `doc_metadata` for each 4,096.
    pub(crate) fn heads(&self, documents: &[String]) -> Result<Vec<Option<String>>, Refusal> {
        let (mut heads, mut refused) = (vec![None; documents.len()], None);
        read_list(documents, frames::doc_metadata, |frame| self.list(frame), too_large, |index, entry, _| {
            match Rejection::of_entry(entry, "doc_metadata") {
                Some(rejection) if rejection.code() == "doc_not_registered" => {}
                Some(rejection) => drop(refused.get_or_insert_with(|| Refusal::of(&rejection, &documents[index], entry))),
                None => heads[index] = entry["head"].as_str().map(str::to_string),
            }
            true
        })?;
        refused.map_or(Ok(heads), Err)
    }

    // ── the tree and its links ────────────────────────────────────────

    /// Returns what is kept of `tree`, its file read the first time.
    fn kept(&mut self, tree: &str) -> Result<&mut Kept, Refusal> {
        if !self.trees.contains_key(tree) {
            let kept = match self.file_of(tree)? {
                Some((file, chain)) => opened(&file, &chain, tree).unwrap_or_default(),
                None => Kept::default(),
            };
            self.trees.insert(tree.to_string(), kept);
        }
        Ok(self.trees.entry(tree.to_string()).or_default())
    }

    /// Returns the tree at `address`, a document's own address.
    ///
    /// A published tree is read once; a private one each time, since its
    /// owner may publish it.
    pub(in crate::tree) fn tree(&mut self, address: &str) -> Result<Tree, Refusal> {
        let none = || Refusal::NoTree { address: address.to_string() };
        let address = own_document(address).ok_or_else(none)?;
        if let Some(tree) = &self.kept(&address)?.tree {
            return Ok(tree.clone());
        }
        let entry = self.metadata(&address)?.ok_or_else(none)?;
        let meta = answers::metadata(&entry).ok_or_else(|| Refusal::shape("doc_metadata"))?;
        let tree = Tree { address: address.clone(), owner: meta.owner, published: meta.published };
        if tree.published {
            self.kept(&address)?.tree = Some(tree.clone());
        }
        Ok(tree)
    }

    /// Reads how the board describes the document or version at `address`:
    /// `None` where it holds none.
    pub(crate) fn metadata(&self, address: &str) -> Result<Option<Value>, Refusal> {
        let answer = self.op(&frames::doc_metadata(&[address]))?;
        match Rejection::of_one(&answer) {
            Some(rejection) if rejection.code() == "doc_not_registered" => Ok(None),
            Some(rejection) => Err(Refusal::of(&rejection, address, &answer)),
            None => sole_entry(&answer).cloned().map(Some).ok_or_else(|| Refusal::shape("doc_metadata")),
        }
    }

    /// Reads the links at `addresses` of the tree `tree`, those not kept by
    /// lists: `None` in the place of an address no link is at.
    fn links(&mut self, tree: &str, addresses: &[String]) -> Result<Vec<Option<LinkValue>>, Refusal> {
        let kept = self.kept(tree)?;
        let missing: Vec<String> = addresses.iter().filter(|address| !kept.links.contains_key(*address)).cloned().collect();
        let read = link_values(&missing, |frame| self.list(frame), too_large)?;
        let kept = self.kept(tree)?;
        kept.links.extend(missing.into_iter().zip(read).filter_map(|(address, value)| Some((address, value?))));
        Ok(addresses.iter().map(|address| kept.links.get(address).cloned()).collect())
    }

    // ── the chains ────────────────────────────────────────────────────

    /// Reads a chain of the tree cold: every link of the type `kind` that
    /// `keep` keeps, in address order, and the honored ones among them
    /// (TREE-RECORD-1321, TREE-RECORD-1346).
    ///
    /// It is two listings, the links and then the tree's `replaces` links. A
    /// link and its companion are one commit, so a link that lands between
    /// the two listings is in neither as this reads them, and none is met
    /// without the one it follows.
    fn folded(&self, tree: &Tree, kind: &str, keep: impl Fn(&LinkValue) -> bool) -> Result<Folded, Refusal> {
        let home = tree.address.as_str();
        let of_kind = |ty: &'static str| move |address: &str, value: &LinkValue| home_of(address) == Some(home) && value.typed_exactly(ty);
        let links = self.every_within(MOST_PAGES, Asked { home: Some(home), ty: &[kind], ..Asked::default() }, |address, value| home_of(address) == Some(home) && value.typed_exactly(kind) && keep(value))?;
        let follows = self.every_within(MOST_PAGES, Asked { home: Some(home), ty: &[T_REPLACES], ..Asked::default() }, of_kind(T_REPLACES))?;
        Ok(Folded::of(kind, links, &follows))
    }

    /// Returns the tree's honored snapshots as they stand now.
    ///
    /// A published tree's are gone on with from the last one kept, by one
    /// query for each that landed since and one that finds none: a snapshot
    /// once read never leaves the chain (TREE-RECORD-1353). A private tree's
    /// may, its last one included, so nothing kept of its chain is asked: it is
    /// walked afresh.
    fn chain(&mut self, tree: &Tree) -> Result<Chain, Refusal> {
        let keeps = tree.published;
        let mut chain = if keeps { self.kept(&tree.address)?.chain.clone() } else { Vec::new() };
        let Some(mut last) = chain.last().cloned() else {
            let Folded { honored, links } = self.folded(tree, T_SNAPSHOT, |_| true)?;
            let listed = links.iter().map(|(address, _)| address.clone()).collect();
            let kept = self.kept(&tree.address)?;
            kept.links.extend(links);
            if keeps {
                kept.chain = honored.clone();
            }
            return Ok(Chain { honored, listed: Some(listed) });
        };
        while let Some(next) = self.successor(tree, &last)? {
            last.clone_from(&next);
            chain.push(next);
        }
        self.kept(&tree.address)?.chain = chain.clone();
        Ok(Chain { honored: chain, listed: None })
    }

    // ── a state ───────────────────────────────────────────────────────

    /// Reads the state `snapshot` names, whole and checked.
    ///
    /// `value` is the snapshot's own. What the state names is read by lists,
    /// a level of links at a time.
    pub(in crate::tree) fn state(&mut self, tree: &Tree, snapshot: &str, value: &LinkValue) -> Result<State, Refusal> {
        let budget = self.budget;
        let walked = walk(tree, snapshot, value, budget, |addresses| self.links(&tree.address, addresses)).map_err(|stopped| match stopped {
            Stopped::Read(refusal) => refusal,
            Stopped::PastBudget { named, budget } => Refusal::PastBudget { snapshot: snapshot.to_string(), named, budget },
            Stopped::Fault(fault) => Refusal::Broken { snapshot: snapshot.to_string(), fault },
        })?;
        let members = self.members(tree, walked.documents())?;
        self.read_texts(&tree.address, snapshot, walked.links())?;
        let texts = &self.kept(&tree.address)?.texts;
        check(walked, &members, texts).map_err(|fault| Refusal::Broken { snapshot: snapshot.to_string(), fault })
    }

    /// Reads how the board describes each of `addresses`, the versions a
    /// state of `tree` names or a private tree's documents, by lists.
    ///
    /// One the board holds no document at is left out. In a published tree
    /// one the reader may not read is a version of a private document, which
    /// the check refuses by that name; in a private tree it is the reader's
    /// own refusal.
    fn members(&mut self, tree: &Tree, addresses: &[String]) -> Result<BTreeMap<String, Member>, Refusal> {
        let kept = self.kept(&tree.address)?;
        let mut members: BTreeMap<String, Member> = addresses.iter().filter_map(|address| Some((address.clone(), kept.members.get(address)?.clone()))).collect();
        let missing: Vec<&String> = addresses.iter().filter(|address| !members.contains_key(*address)).collect();
        let (mut read, mut refused): (Vec<(String, Member)>, Option<Refusal>) = (Vec::new(), None);
        read_list(&missing, frames::doc_metadata, |frame| self.list(frame), too_large, |index, entry, _| {
            let address = missing[index];
            match Rejection::of_entry(entry, "doc_metadata") {
                Some(rejection) if rejection.code() == "doc_not_registered" => true,
                Some(rejection) if rejection.code() == "withheld" && tree.published => {
                    let document = document_of(address).unwrap_or_else(|| address.clone());
                    read.push((address.clone(), Member { document, published: false, at: None }));
                    true
                }
                Some(rejection) => {
                    refused.get_or_insert_with(|| Refusal::of(&rejection, address, entry));
                    true
                }
                None => {
                    let member = answers::metadata(entry).and_then(|meta| Some(Member { document: meta.doc?, published: meta.published, at: meta.at }));
                    let told = member.is_some();
                    read.extend(member.map(|member| (address.clone(), member)));
                    told
                }
            }
        })?;
        if let Some(refused) = refused {
            return Err(refused);
        }
        if tree.published {
            self.kept(&tree.address)?.members.extend(read.iter().filter(|(_, member)| member.published).cloned());
        }
        members.extend(read);
        Ok(members)
    }

    /// Reads the words of `links`, name links of the tree `tree`, that are
    /// not kept yet, by lists, and keeps them. `about` is the address whose
    /// names they are.
    ///
    /// The names of `links` are one answer's, so those kept already count
    /// with those read: what is refused for its weight does not turn on what
    /// was read before it.
    fn read_texts(&mut self, tree: &str, about: &str, links: &[(String, Link)]) -> Result<(), Refusal> {
        let kept = self.kept(tree)?;
        let mut missing: Vec<&String> = Vec::new();
        let mut asked: Vec<&[StoredIspan]> = Vec::new();
        let mut held = 0u64;
        for (address, link) in links {
            if let Some(text) = kept.texts.get(address) {
                held = held.saturating_add((text.name.len() + text.target.len()) as u64);
                continue;
            }
            let (name, target): (&[StoredIspan], &[StoredIspan]) = match link {
                Link::Path { words, .. } => (words, &[]),
                Link::Symlink { words, target } => (words, target),
                Link::Executable { .. } => continue,
            };
            missing.push(address);
            asked.extend([name, target]);
        }
        let mut texts = self.words(about, held, &asked)?.into_iter();
        let read: Vec<(String, Text)> = missing.into_iter().map(|address| (address.clone(), Text { name: texts.next().unwrap_or_default(), target: texts.next().unwrap_or_default() })).collect();
        self.kept(tree)?.texts.extend(read);
        Ok(())
    }

    /// Reads the words of many names, by lists.
    ///
    /// `about` is the address whose names they are, and `held` the bytes of
    /// the same answer's words that the reader has already. They are held to
    /// [`MAX_WORDS`] before a read is cut, and to [`MAX_WORD_BYTES`] as they
    /// arrive: how wide a span is and how long a value is are a stranger's to
    /// write.
    ///
    /// # Errors
    ///
    /// [`Refusal::PastWords`], before a read; [`Refusal::TooHeavy`], before a
    /// read where `held` alone passes the bound; then what fails of a read.
    pub(crate) fn words(&self, about: &str, held: u64, slots: &[&[StoredIspan]]) -> Result<Vec<Vec<u8>>, Refusal> {
        let positions = slots.iter().flat_map(|slot| slot.iter()).fold(0u64, |sum, span| sum.saturating_add(span.width));
        if positions > MAX_WORDS {
            return Err(Refusal::PastWords { address: about.to_string(), positions });
        }
        let room = self.most.checked_sub(held).ok_or_else(|| Refusal::TooHeavy { address: about.to_string(), most: self.most })?;
        meta::words(slots, room, |frame| self.op(frame), too_large).map_err(|fault| Refusal::of_words(fault, about, self.most))
    }

    // ── the folder ────────────────────────────────────────────────────

    /// Returns the file `tree` is kept in and the board's chain: `None` where
    /// the reader has no folder or the board serves no chain.
    fn file_of(&self, tree: &str) -> Result<Option<(PathBuf, String)>, Refusal> {
        let Some(folder) = &self.folder else { return Ok(None) };
        let Some(term) = self.board.board_term().map_err(Refusal::Halt)? else { return Ok(None) };
        let chain = hex::encode(&term.chain);
        Ok(Some((folder.join(&chain).join(format!("{tree}.json")), chain)))
    }

    /// Writes what the reader keeps of each published tree it has read into
    /// its folder, and returns the files.
    ///
    /// Each is written whole beside its name and renamed over the file before
    /// it, folders `0700` and files `0600`. A file that stands at the name
    /// and is not this board's and this tree's is set aside first, under the
    /// first free `<tree>.json.aside.<n>`, and nothing is written over it. No
    /// file is written with no folder, or on a board that serves no chain.
    /// The one read it may send is the board's first head record, where the
    /// board has not been asked for it.
    ///
    /// # Errors
    ///
    /// [`Refusal::Halt`] where the board's chain cannot be read;
    /// [`Refusal::Folder`] with the first file or folder that fails, the ones
    /// before it written.
    pub fn save(&self) -> Result<Vec<PathBuf>, Refusal> {
        let mut saved = Vec::new();
        for (address, kept) in &self.trees {
            let Some(tree) = kept.tree.as_ref().filter(|tree| tree.published) else { continue };
            let Some((file, chain)) = self.file_of(address)? else { continue };
            written(&file, &chain, tree, kept).map_err(|error| Refusal::Folder { path: file.clone(), error: error.to_string() })?;
            saved.push(file);
        }
        Ok(saved)
    }
}

/// Asks by `ask`, and again after each of [`PAUSES`] where the board answers
/// that it is busy and took nothing of the request. A board that is held to
/// asking again itself ([`Board::patiently`]) has been asked by then.
fn patiently<T>(board: &Board, ask: impl Fn() -> Result<T, Halt>) -> Result<T, Refusal> {
    for pause in PAUSES {
        match ask() {
            Err(Halt::Refused(refused)) if refused.is_busy() && !(board.is_patient() && refused.is_the_boards()) => std::thread::sleep(pause),
            asked => return asked.map_err(Refusal::Halt),
        }
    }
    ask().map_err(Refusal::Halt)
}

/// Returns the unit span at `address`, as a slot of a query takes it.
fn unit_spans(address: &str) -> Vec<Value> {
    match frames::unit_span(address) {
        Value::Array(spans) => spans,
        span => vec![span],
    }
}

/// An end of a link, by which a query finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ends {
    /// What it leads from.
    From,
    /// What it leads to.
    To,
}

/// Returns the slot over `spans`, open where they are none.
fn slot(spans: &Option<Vec<Value>>) -> Slot<'_> {
    spans.as_deref().map_or(Slot::Any, Slot::Spans)
}

/// Returns the home of the link at `address`, or `None` where it is no
/// link's.
pub(crate) fn home_of(address: &str) -> Option<&str> {
    address.rsplit_once(".0.2.").map(|(home, _)| home)
}

/// Returns the one address a slot names by its own unit span.
fn one_unit(slot: &[LinkSpan]) -> Option<&str> {
    match slot {
        [span] if span.is_unit() => Some(&span.start),
        _ => None,
    }
}

/// Returns the types the chain of the links typed `kind` is told by.
fn chain_of(kind: &str) -> ChainTypes<&str> {
    ChainTypes { kind, replaces: T_REPLACES }
}

/// Returns a link as the rule of a chain reads it.
fn chain_link<'l>(address: &'l str, value: &'l LinkValue) -> ChainLink<&'l str> {
    ChainLink { address, from: one_unit(&value.from), to: one_unit(&value.to), ty: one_unit(&value.ty) }
}

// ── a kept file ───────────────────────────────────────────────────────────

/// Reads the file at `path` as what was kept of `tree` on the board whose
/// chain is `chain`.
///
/// `None` where no file is there or it cannot be used: it names another board
/// or another tree, or does not read. One that cannot be used is set aside;
/// where even that fails nothing is lost, since it is not used and
/// [`written`] sets it aside again before it writes.
fn opened(path: &Path, chain: &str, tree: &str) -> Option<Kept> {
    let bytes = fs::read(path).ok()?;
    let kept = kept_of(&bytes, chain, tree);
    if kept.is_none() {
        let _ = set_aside(path);
    }
    kept
}

/// Reads a kept file's bytes, or `None` where they are of another board or
/// another tree, or are no whole file of this form.
fn kept_of(bytes: &[u8], chain: &str, tree: &str) -> Option<Kept> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    if v["board"].as_str()? != chain {
        return None;
    }
    if v["tree"].as_str()? != tree {
        return None;
    }
    let position = |at: &Value| if at.is_null() { Some(None) } else { at.as_u64().map(Some) };
    let slot = |spans: &Value| -> Option<Vec<LinkSpan>> { spans.as_array()?.iter().map(|span| Some(LinkSpan { start: span[0].as_str()?.to_string(), width: span[1].as_str()?.to_string() })).collect() };
    let link = |v: &Value| Some(LinkValue { from: slot(&v["from"])?, to: slot(&v["to"])?, ty: slot(&v["ty"])?, at: position(&v["at"])?, time: None, retracted_at: None });
    let member = |v: &Value| Some(Member { document: v["document"].as_str()?.to_string(), published: true, at: position(&v["at"])? });
    let links = v["links"].as_object()?.iter().map(|(address, v)| Some((address.clone(), link(v)?))).collect::<Option<BTreeMap<_, _>>>()?;
    let members = v["members"].as_object()?.iter().map(|(address, v)| Some((address.clone(), member(v)?))).collect::<Option<_>>()?;
    let snapshots = v["chain"].as_array()?.iter().map(|address| address.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()?;
    if !snapshots.iter().all(|address| links.get(address).is_some_and(|value| value.typed_exactly(T_SNAPSHOT))) {
        return None;
    }
    let tree = Tree { address: tree.to_string(), owner: v["owner"].as_str()?.to_string(), published: true };
    Some(Kept { tree: Some(tree), chain: snapshots, links, members, ..Kept::default() })
}

/// Writes what is kept of `tree` at `path`, whole, by a rename.
fn written(path: &Path, chain: &str, tree: &Tree, kept: &Kept) -> io::Result<()> {
    let slot = |spans: &[LinkSpan]| spans.iter().map(|span| json!([span.start, span.width])).collect::<Vec<Value>>();
    let links: serde_json::Map<String, Value> = kept.links.iter().map(|(address, v)| (address.clone(), json!({"at": v.at, "from": slot(&v.from), "to": slot(&v.to), "ty": slot(&v.ty)}))).collect();
    let members: serde_json::Map<String, Value> = kept.members.iter().map(|(address, member)| (address.clone(), json!({"document": member.document, "at": member.at}))).collect();
    let bytes = json!({"board": chain, "tree": tree.address, "owner": tree.owner, "chain": kept.chain, "links": links, "members": members}).to_string();
    if let Some(folder) = path.parent() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(folder)?;
    }
    match fs::read(path) {
        Ok(standing) if kept_of(&standing, chain, &tree.address).is_none() => set_aside(path).map(drop)?,
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let temp = skep_util::file::temp_of(path);
    skep_util::file::publish_by(path, &temp, 0o600, skep_util::file::OnStale::Replace, |file| io::Write::write_all(file, bytes.as_bytes())).map_err(|failed| failed.error)
}

/// Moves the file at `path` to the first free `<path>.aside.<n>` and returns
/// that name. The name is taken by a link that fails where a file stands, so
/// nothing is written over (SP-21).
fn set_aside(path: &Path) -> io::Result<PathBuf> {
    let mut n = 1u64;
    loop {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".aside.{n}"));
        let aside = PathBuf::from(name);
        match fs::hard_link(path, &aside) {
            Ok(()) => return fs::remove_file(path).map(|()| aside),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => n += 1,
            Err(error) => return Err(error),
        }
    }
}
