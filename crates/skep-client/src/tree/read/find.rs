//! The finds: which state, which name, which act; and what each says of
//! itself.
//!
//! Every way of asking for a state ends in one place, `acted`, where the
//! answer takes its address and its [`Notice`]s, so a state says the same of
//! itself however it was asked for. A row the board answers is kept only
//! where its stored slots are what was asked, since the board matches by
//! overlap (TREE-RECORD-1323), and a snapshot, a name or an author counts only
//! where an honored snapshot stands behind it.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fmt;

use serde_json::Value;
use skep_registry::honored_links;

use crate::address::{account_of, doc_1_of, document_of};
use crate::board::answers::{self, Stretches};
use crate::board::frames::{self, MAX_WIRE_LIST, T_AUTHOR, T_PATH, T_PIECE, T_REPLACES, T_SNAPSHOT, T_SYMLINK, T_TITLE, T_TREE_DESIGNATION};
use crate::board::{image_pass, link_value, link_values, read_list, testimony, whole_image, LinkSpan, LinkValue, Pass, Rejection, Testimony, T_RETRACTION};
use crate::hex;
use crate::meta::{self, content, own_document, Link, WordsFault};
use crate::publication::{StoredIspan, SOURCE_TOOK};
use crate::tree::names::{reusable, Entry, Reusable};
use crate::tree::source::class::{Arm, Arms, BINARY_FIRST_BYTES};
use crate::tree::source::shown;
use crate::tree::state::{InOrder, State, Text, Tree};
use crate::tree::statement;

use super::{bytes, chain_link, chain_of, home_of, one_unit, too_large, Asked, Chain, Folded, Reached, Reader, Refusal, Stated};

/// The links one page of a walk up asks for. The least address is walked
/// first, so most of what names a version is never read (TREE-RECORD-1350).
const UP: u64 = 64;

// ── what an answer says of itself ─────────────────────────────────────────

/// A fact about the state an answer acted on, each once in an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notice {
    /// The snapshot is not the tree's current one (TREE-RECORD-1331).
    NotCurrent {
        /// The current one; `None` where the tree has none.
        current: Option<String>,
    },
    /// The snapshot never was current: its writer lost a race, or it follows
    /// a snapshot that is none of the honored ones (TREE-RECORD-1258).
    NeverCurrent,
    /// The owner of a private tree took the snapshot back. Whether it was
    /// current before is not told.
    TakenBack {
        /// The position of the retraction, where the board gives one.
        at: Option<u64>,
    },
    /// The owner of a published tree has taken it off their listing: no
    /// designation of theirs names it (TREE-RECORD-1335).
    OffTheListing,
    /// The tree is private, so its state pins nothing: its files are what
    /// their documents hold when they are read (TREE-RECORD-1755).
    PinsNothing,
    /// The statements of these honored snapshots do not read, so a commit
    /// one of them names was not found by it.
    StatementsRefused {
        /// Each snapshot, with what is wrong with its statement.
        snapshots: Vec<(String, StatementFault)>,
    },
}

/// What an answer acted on (TREE-RECORD-1330).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acted {
    /// The tree.
    pub tree: Tree,
    /// The address of the snapshot: what a person can keep, link to and
    /// check, where a path or a commit id holds only at a state.
    pub snapshot: String,
    /// What is to be said of it.
    pub notices: Vec<Notice>,
}

/// A state that was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// What the answer acted on.
    pub acted: Acted,
    /// The state, whole and well formed.
    pub state: State,
    /// The older honored states of the same commit, where the ask was by a
    /// commit and several states are of it; none otherwise (TREE-RECORD-1325).
    pub others: Vec<String>,
}

/// What stands at a path of a state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathAt<'f> {
    /// What the answer acted on.
    pub acted: &'f Acted,
    /// The file, with its link, its document and its version, or the symlink,
    /// with its target.
    pub entry: &'f Entry,
}

impl Found {
    /// Returns what stands at `path` in this state (TREE-RECORD-1341).
    ///
    /// **Cost.** It reads nothing.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoPath`] where the state names nothing so.
    pub fn at(&self, path: &str) -> Result<PathAt<'_>, Refusal> {
        match self.state.names().at(path) {
            Some(entry) => Ok(PathAt { acted: &self.acted, entry }),
            None => Err(Refusal::NoPath { snapshot: self.acted.snapshot.clone(), path: path.to_string() }),
        }
    }
}

// ── a record's statement ──────────────────────────────────────────────────

/// The act that made a record, as its statement names it (TREE-RECORD-1724).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// A project's first import.
    FirstImport,
    /// One commit of a history or a sync.
    Commit,
    /// An import that takes paths the tree holds already, its lines matched
    /// by comparing the two texts.
    Reimport,
    /// An undo.
    Undo,
    /// Another write of an earlier state forward.
    ForwardWrite,
    /// The landing of a change made in skep, a revert's among them.
    Landing,
    /// An import that adds paths to a tree that stands.
    Import,
    /// An act this reader does not know, as it is spelled.
    Other(String),
}

impl Act {
    /// Returns the act `name` spells.
    pub(crate) fn of(name: &str) -> Act {
        match name {
            statement::ACT_FIRST_IMPORT => Act::FirstImport,
            statement::ACT_COMMIT => Act::Commit,
            statement::ACT_REIMPORT => Act::Reimport,
            statement::ACT_UNDO => Act::Undo,
            statement::ACT_FORWARD_WRITE => Act::ForwardWrite,
            statement::ACT_LANDING => Act::Landing,
            statement::ACT_IMPORT => Act::Import,
            other => Act::Other(other.to_string()),
        }
    }
}

/// Where a tree's line of commits begins (TREE-RECORD-1737).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// At the root commit, whose id this is.
    History(String),
    /// At this commit, imported as a state with nothing before it.
    State(String),
}

/// What an act took its files from, by the name it has outside any board
/// (TREE-RECORD-1769): the same thing is found by it again, and never by an
/// address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutsideKey {
    /// A git commit.
    Commit {
        /// Its full id.
        id: String,
    },
    /// A folder.
    Folder {
        /// Its own name.
        name: Vec<u8>,
        /// The SHA-256 of its path, in lowercase hexadecimal.
        path_sha256: String,
    },
}

impl OutsideKey {
    /// Reads the key of the folder that `value` gives, the first atom of the list of
    /// what an import took of it; `None` where it is no such atom, or gives none.
    pub(in crate::tree) fn in_a_list(value: &[u8]) -> Option<OutsideKey> {
        let value: Value = serde_json::from_slice(value).ok()?;
        let name = match &value[statement::FOLDER_NAME] {
            Value::String(text) => text.as_bytes().to_vec(),
            _ => twin_of(&value[format!("{}{}", statement::FOLDER_NAME, statement::HEX)])?,
        };
        let path_sha256 = value[statement::FOLDER_PATH_SHA256].as_str().filter(|digest| digest.len() == 64)?.to_string();
        (value["type"] == SOURCE_TOOK && value["part"] == 1).then_some(OutsideKey::Folder { name, path_sha256 })
    }
}

/// What the person who made a record asked for, and what the board then took
/// (TREE-RECORD-1738, TREE-RECORD-1091).
///
/// `None` says that the record does not say, which is no value of an option.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    /// Whether the tree is published.
    pub published: Option<bool>,
    /// The patterns given to leave files out, in order.
    pub exclude: Option<Vec<Vec<u8>>>,
    /// The paths of the binaries taken a byte a value.
    pub per_byte: Option<Vec<Vec<u8>>>,
    /// The most bytes of one file by which files were left out.
    pub per_file_cap: Option<u64>,
}

/// What a state leaves out, by what one record states of it (TREE-RECORD-1615).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftOutBy {
    /// The honored snapshot whose record it is.
    pub snapshot: String,
    /// The arms of the rule that left anything out.
    pub arms: Arms,
    /// The rule: what the person asked for and what the board took, with the
    /// classification that is read beside it.
    pub options: Options,
}

/// What the records behind a state say that it leaves out.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LeftOutOf {
    /// One for each record whose arms stand for the state, the state's own
    /// first.
    pub records: Vec<LeftOutBy>,
    /// The snapshot whose record does not say, or does not read, and why: what
    /// it leaves out is then not known.
    pub unsaid: Option<(String, String)>,
}

/// What a record's statement says, of what this reader reads in it. `None` says
/// that a member is missing; one that it does not know, or whose value it
/// cannot go by, is named in [`Statement::unknown`], for a run that takes the
/// record's change up (TREE-RECORD-1832).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Statement {
    /// The act that made the record.
    pub act: Option<Act>,
    /// The full id of the commit the state came from.
    pub commit: Option<String>,
    /// The full name of the branch that the tree follows; `None` where it follows
    /// none (TREE-RECORD-1736).
    pub reference: Option<Vec<u8>>,
    /// Where the tree's line of commits begins.
    pub start: Option<Start>,
    /// What the act took its files from; `None` where it took none, does not
    /// say, or names a kind this reader does not know, and of a published folder
    /// ([`Statement::from_a_folder`]).
    pub key: Option<OutsideKey>,
    /// Whether it took them from a folder. A published statement says that much and
    /// no more: which folder, the tree's own private draft says (TREE-RECORD-1771).
    pub from_a_folder: bool,
    /// What the person asked for.
    pub options: Options,
    /// The arms of the rule that left anything out (TREE-RECORD-1072).
    pub left_out: Option<Arms>,
    /// The snapshot the act was planned over; `None` at a first import, whose
    /// statement says `null`.
    pub base: Option<String>,
    /// The version of the git that was asked.
    pub git_version: Option<String>,
    /// The build that wrote the record.
    pub by: Option<String>,
    /// The members that this build does not know, or whose value it cannot go
    /// by, as they are spelled.
    pub unknown: Vec<String>,
}

/// What is wrong with a record's statement.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatementFault {
    /// The record is not the reader's to read.
    Withheld {
        /// The record.
        record: String,
    },
    /// The board holds nothing at the record's first position.
    Nothing {
        /// The position's address.
        address: String,
    },
    /// The first value the snapshot's `from` names is no JSON object.
    NotAnObject,
    /// Its `type` is not a snapshot's, or it has none (TREE-RECORD-1722).
    Type {
        /// What it says; `None` where the member is missing.
        says: Option<String>,
    },
    /// A member is there and does not hold what it must.
    Member {
        /// The member.
        name: &'static str,
    },
    /// It says that the tree was made of a folder, and the tree's private draft, which
    /// alone says of which, does not.
    Folder {
        /// That draft, where one is found.
        draft: Option<String>,
    },
}

impl fmt::Display for StatementFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StatementFault::Withheld { record } => write!(f, "stands in {record}, which is not yours to read"),
            StatementFault::Nothing { address } => write!(f, "is missing: nothing is at {address}"),
            StatementFault::NotAnObject => f.write_str("is no JSON object"),
            StatementFault::Type { says: Some(says) } => write!(f, "is of the type `{}`, and no snapshot's", shown(says.as_bytes())),
            StatementFault::Type { says: None } => f.write_str("names no type"),
            StatementFault::Member { name } => write!(f, "holds a `{name}` that does not read"),
            StatementFault::Folder { draft: Some(draft) } => write!(f, "says that it was made of a folder, and the private draft {draft}, which alone says of which, does not say it"),
            StatementFault::Folder { draft: None } => f.write_str("says that it was made of a folder, and the private draft that alone says of which is not found"),
        }
    }
}

impl Statement {
    /// Reads the statement `bytes` hold.
    ///
    /// # Errors
    ///
    /// [`StatementFault::NotAnObject`], [`StatementFault::Type`], or
    /// [`StatementFault::Member`] with the first member that does not read.
    pub fn of(bytes: &[u8]) -> Result<Statement, StatementFault> {
        let v: Value = serde_json::from_slice(bytes).map_err(|_| StatementFault::NotAnObject)?;
        let members = v.as_object().ok_or(StatementFault::NotAnObject)?;
        let held = |name: &str| members.get(name).filter(|value| !value.is_null());
        let text = |name: &'static str| held(name).map(|value| value.as_str().ok_or(StatementFault::Member { name })).transpose();
        let says = text(statement::TYPE)?;
        if says != Some(statement::TYPE_SNAPSHOT) {
            return Err(StatementFault::Type { says: says.map(str::to_string) });
        }
        let act = text(statement::ACT)?.map(Act::of);
        let commit = text(statement::COMMIT)?.map(|id| commit_id(id).ok_or(StatementFault::Member { name: statement::COMMIT })).transpose()?;
        let start = held(statement::START).map(|value| start_of(value).ok_or(StatementFault::Member { name: statement::START })).transpose()?;
        // A value that is not UTF-8 stands under its member's twin.
        let bytes = |name: &'static str| match held(name) {
            Some(value) => value.as_str().map(|text| Some(text.as_bytes().to_vec())).ok_or(StatementFault::Member { name }),
            None => held(&format!("{name}{}", statement::HEX)).map(|value| twin_of(value).ok_or(StatementFault::Member { name })).transpose(),
        };
        let key = match text(statement::SOURCE)? {
            Some(statement::SOURCE_GIT) => Some(OutsideKey::Commit { id: commit.clone().ok_or(StatementFault::Member { name: statement::COMMIT })? }),
            Some(statement::SOURCE_FOLDER) => {
                let (name, digest) = (bytes(statement::FOLDER_NAME)?, text(statement::FOLDER_PATH_SHA256)?);
                if name.is_none() && digest.is_none() && members.get(statement::PUBLISHED) == Some(&Value::Bool(true)) {
                    None
                } else {
                    let name = name.ok_or(StatementFault::Member { name: statement::FOLDER_NAME })?;
                    let path_sha256 = digest.filter(|digest| digest.len() == 64).ok_or(StatementFault::Member { name: statement::FOLDER_PATH_SHA256 })?;
                    Some(OutsideKey::Folder { name, path_sha256: path_sha256.to_string() })
                }
            }
            // A source of a kind this reader does not know has no key it can
            // name, and the rest of the statement still reads.
            Some(_) | None => None,
        };
        let from_a_folder = text(statement::SOURCE)? == Some(statement::SOURCE_FOLDER);
        let flag = |name: &'static str| held(name).map(|value| value.as_bool().ok_or(StatementFault::Member { name })).transpose();
        let list = |name: &'static str| held(name).map(|value| list_of(name, value).ok_or(StatementFault::Member { name })).transpose();
        let options = Options {
            published: flag(statement::PUBLISHED)?,
            exclude: list(statement::EXCLUDE)?,
            per_byte: list(statement::PER_BYTE)?,
            per_file_cap: held(statement::PER_FILE_CAP).map(|value| value.as_u64().ok_or(StatementFault::Member { name: statement::PER_FILE_CAP })).transpose()?,
        };
        let base = text(statement::BASE)?.map(str::to_string);
        let left_out = held(statement::LEFT_OUT).map(|value| arms_of(value).ok_or(StatementFault::Member { name: statement::LEFT_OUT })).transpose()?;
        let reference = bytes(statement::REF)?;
        let git_version = text(statement::GIT_VERSION)?.map(str::to_string);
        let by = text(statement::BY)?.map(str::to_string);
        let unknown = members.iter().filter(|(name, value)| !goes_by(name, value)).map(|(name, _)| name.clone()).collect();
        Ok(Statement { act, commit, reference, start, key, from_a_folder, options, left_out, base, git_version, by, unknown })
    }

    /// Returns what the record of a first import says it was made of, and the
    /// build that wrote it, where its statement does not read as a whole: by
    /// this alone a tree is known to be of a source all the same.
    pub fn key_alone(bytes: &[u8]) -> (Option<OutsideKey>, Option<String>) {
        let Ok(Value::Object(mut members)) = serde_json::from_slice(bytes) else { return (None, None) };
        let by = members.get(statement::BY).and_then(Value::as_str).map(str::to_string);
        let names = [statement::TYPE, statement::SOURCE, statement::COMMIT, statement::FOLDER_NAME, statement::FOLDER_PATH_SHA256, statement::PUBLISHED];
        members.retain(|name, value| names.contains(&name.trim_end_matches(statement::HEX)) && (name != statement::PUBLISHED || value.is_boolean()));
        let key = Statement::of(Value::Object(members).to_string().as_bytes()).ok().and_then(|statement| statement.key);
        (key, by)
    }
}

/// Returns whether this build knows a statement's member `name`, and can go by
/// `value` where it knows but one.
fn goes_by(name: &str, value: &Value) -> bool {
    let is = |only: &str| value.as_str() == Some(only);
    match name.strip_suffix(statement::HEX).unwrap_or(name) {
        statement::TYPE
        | statement::ACT
        | statement::COMMIT
        | statement::START
        | statement::REF
        | statement::FOLDER_NAME
        | statement::FOLDER_PATH_SHA256
        | statement::BASE
        | statement::PUBLISHED
        | statement::EXCLUDE
        | statement::PER_BYTE
        | statement::PER_FILE_CAP
        | statement::LEFT_OUT
        | statement::GIT_VERSION
        | statement::BY => true,
        statement::SOURCE => is(statement::SOURCE_FOLDER) || is(statement::SOURCE_GIT),
        statement::BINARY_FIRST_BYTES => value.as_u64() == Some(BINARY_FIRST_BYTES as u64),
        statement::UTF16_MARK_IS_TEXT => value.as_bool() == Some(true),
        statement::DEFAULT_GRAIN => is(statement::GRAIN_BYTE),
        statement::NOT_UTF8_CHANGE => is(statement::ONE_CHANGE),
        statement::UTF16_CHANGE => is(statement::WHOLE_UNITS),
        statement::OBJECT_FORMAT => value.is_string(),
        statement::POSITION_BUDGET | statement::UNIT_BUDGET => value.is_u64(),
        statement::AUTHORS_RECORDED => value.is_boolean(),
        _ => false,
    }
}

/// Returns the arms that a statement says left anything out.
fn arms_of(value: &Value) -> Option<Arms> {
    let arm = |value: &Value| {
        Some(match value.as_str()? {
            statement::LEFT_OUT_PATH => Arm::Path,
            statement::LEFT_OUT_KIND => Arm::Kind,
            statement::LEFT_OUT_EXCLUDE => Arm::Exclude,
            statement::LEFT_OUT_IGNORE => Arm::Ignore,
            statement::LEFT_OUT_BINARY => Arm::Binary,
            _ => return None,
        })
    };
    value.as_array()?.iter().map(arm).collect()
}

/// Returns the bytes a `_hex` twin gives (TREE-RECORD-1733).
fn twin_of(value: &Value) -> Option<Vec<u8>> {
    hex::decode(value.as_str()?)
}

/// Returns the values of a statement's list `name`: each a text, or an object
/// of its one twin.
fn list_of(name: &str, value: &Value) -> Option<Vec<Vec<u8>>> {
    let of = |value: &Value| match value {
        Value::String(text) => Some(text.as_bytes().to_vec()),
        Value::Object(members) if members.len() == 1 => twin_of(members.get(&format!("{name}{}", statement::HEX))?),
        _ => None,
    };
    value.as_array()?.iter().map(of).collect()
}

/// Returns the start a statement's member says: an object of the one member
/// that names its kind.
fn start_of(value: &Value) -> Option<Start> {
    let members = value.as_object().filter(|members| members.len() == 1)?;
    let (kind, id) = members.iter().next()?;
    let id = commit_id(id.as_str()?)?;
    match kind.as_str() {
        statement::START_HISTORY => Some(Start::History(id)),
        statement::START_STATE => Some(Start::State(id)),
        _ => None,
    }
}

/// Returns `id` where it is a full commit id as git writes one: 40 or 64
/// lowercase hexadecimal digits, for SHA-1 or SHA-256.
fn commit_id(id: &str) -> Option<String> {
    let digits = id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (matches!(id.len(), 40 | 64) && digits).then(|| id.to_string())
}

/// What a tree says of a commit it holds no state of (TREE-RECORD-1328).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unheld {
    /// The tree.
    pub tree: String,
    /// The commit id or prefix asked.
    pub commit: String,
    /// How many commits the tree holds a state of.
    pub held: usize,
    /// The tree's first honored snapshot.
    pub first: String,
    /// Where its line of commits begins, as that snapshot's statement says:
    /// `None` where it says none, a folder's import among them.
    pub start: Option<Start>,
    /// The honored snapshots whose statements do not read. The commit may be
    /// one of theirs.
    pub refused: Vec<(String, StatementFault)>,
}

impl fmt::Display for Unheld {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the tree {} holds no state of the commit {}. ", self.tree, self.commit)?;
        // What is said of the line is true of any commit that is not on it: one
        // before its first, one of a side branch, one made since its newest.
        const LINE: &str = "The line follows first parents alone, so a commit of a side branch is not on it, nor one made since its newest state";
        let unread = self.refused.iter().any(|(snapshot, _)| *snapshot == self.first);
        match &self.start {
            Some(Start::History(root)) => write!(f, "Its line of commits begins at the root commit {root}. {LINE}. ")?,
            Some(Start::State(commit)) => write!(f, "Its line of commits begins at {commit}, which was imported as a state, with no commit before it. {LINE}. ")?,
            None if unread && self.held > 0 => write!(f, "Where its line of commits begins is not known, since the statement of its first state does not read. {LINE}. ")?,
            None if unread => f.write_str("Whether it has a line of commits is not known, since the statement of its first state does not read. ")?,
            None if self.held > 0 => write!(f, "Its first state does not say where its line of commits begins. {LINE}. ")?,
            None if self.refused.is_empty() => f.write_str("No state of it names a commit. ")?,
            None => f.write_str("No state of it whose statement reads names a commit. ")?,
        }
        if !self.refused.is_empty() {
            let named: Vec<String> = self.refused.iter().map(|(snapshot, fault)| format!("{snapshot}, whose statement {fault}")).collect();
            write!(f, "What {} of was not read, and the commit may be one of theirs: {}. ", if named.len() == 1 { "this state is" } else { "these states are" }, named.join("; "))?;
        }
        write!(
            f,
            "Where a repository has the commit, `git checkout {}` in it brings its files, and an import of the history that leads to it into a new tree would hold it as a state, which this build of skep does not have yet",
            self.commit
        )
    }
}

// ── the answers about names and acts ──────────────────────────────────────

/// Which trees a document's names are asked of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Where<'w> {
    /// The tree at this address.
    Tree(&'w str),
    /// Every tree the reader may read. Anyone may publish a tree that calls
    /// another's document by a name of their own.
    Everywhere,
}

/// What a document is called (TREE-RECORD-1342).
#[derive(Debug, Clone, PartialEq)]
pub struct NamesOf {
    /// The document.
    pub document: String,
    /// Each tree asked that has a path link to it, in address order; the one
    /// tree named, where one was.
    pub trees: Vec<InTree>,
}

impl NamesOf {
    /// Returns whether any state of a tree asked names the document.
    pub fn is_named(&self) -> bool {
        self.trees.iter().any(|tree| !tree.names.is_empty())
    }
}

/// What a document is called in one tree.
#[derive(Debug, Clone, PartialEq)]
pub struct InTree {
    /// The tree's address.
    pub tree: String,
    /// Its names there, current and former, in the address order of their
    /// links.
    pub names: Vec<Name>,
    /// The path links to it that no honored state names: a stopped run's, a
    /// lost race's. None of them is a name the document has.
    pub unnamed: Vec<String>,
    /// What is to be said of the tree's states.
    pub notices: Vec<Notice>,
    /// Why this tree did not answer, where many were asked and this one is
    /// refused: a state of it is broken, or past the budget.
    pub refused: Option<Refusal>,
}

/// One name of a document in a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// The path's bytes. A former name's have not been held to a name's form,
    /// since the older state that holds it is not read.
    pub path: Vec<u8>,
    /// The path link.
    pub link: String,
    /// Whether the current state names it.
    pub standing: Standing,
}

/// Whether a name stands or stood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// The tree's current state names it.
    Current {
        /// The current snapshot.
        snapshot: String,
    },
    /// An older honored state names it, and the current one does not.
    Former {
        /// The first honored snapshot that names it.
        snapshot: String,
    },
}

/// An honored state that a tree has had, and what its record states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Passed {
    /// The snapshot.
    pub(crate) snapshot: String,
    /// Its position.
    pub(crate) at: u64,
    /// What its record states, or what is wrong with that; `None` where it names
    /// no record.
    pub(crate) said: Option<Result<Statement, StatementFault>>,
}

/// Who made a state, when, and by what act (TREE-RECORD-1224).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// What the answer acted on.
    pub acted: Acted,
    /// The position of the snapshot's commit, off the link.
    pub at: Option<u64>,
    /// When it committed, off the link; `None` where the board has no
    /// reading.
    pub time: Option<Testimony>,
    /// The account that made it: that of the snapshot's home.
    pub account: String,
    /// The record its `from` names; `None` where it names none.
    pub record: Option<String>,
    /// What that record's statement says; `None` where there is no record.
    /// It never says who or when.
    pub statement: Option<Statement>,
}

/// Who a record names as the authors of its words (TREE-RECORD-1550).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authors {
    /// What the answer acted on: the honored snapshot that names the record.
    pub acted: Acted,
    /// The record.
    pub record: String,
    /// Each author once, in the address order of their links. None says that
    /// no one is named, and never that the record's owner wrote the words.
    pub authors: Vec<Author>,
}

/// One author a record names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Author {
    /// The name's bytes.
    pub name: Vec<u8>,
    /// The words of the record the author wrote.
    pub wrote: Vec<StoredIspan>,
    /// The author link: the first of any that are equal in value.
    pub link: String,
}

/// What a tree is called (TREE-RECORD-1346).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    /// The label's bytes.
    pub text: Vec<u8>,
    /// The title link it is.
    pub link: String,
    /// What is to be said of the tree.
    pub notices: Vec<Notice>,
}

// ── the finds ─────────────────────────────────────────────────────────────

impl Reader<'_> {
    /// Returns the state named by the snapshot at `snapshot`
    /// (TREE-RECORD-1318).
    ///
    /// It answers any snapshot of a tree, the current one, an older one or one
    /// that never was current, and says which.
    ///
    /// **Cost.** The module's, for the tree, its chain and the state; and the
    /// snapshot's own `read_link`, each time in a private tree, whose owner
    /// may have taken it back.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotASnapshot`], [`Refusal::NoTree`] or
    /// [`Refusal::Withheld`] for the address; then the state's own:
    /// [`Refusal::PastBudget`] for the addresses it names,
    /// [`Refusal::PastWords`] and [`Refusal::TooHeavy`] for the positions and
    /// the bytes of its names, [`Refusal::NoWords`], [`Refusal::Broken`], and
    /// what fails of a read.
    pub fn at_address(&mut self, snapshot: &str) -> Result<Found, Refusal> {
        let (tree, value) = self.snapshot_at(snapshot)?;
        let chain = self.chain(&tree)?;
        self.found(&tree, &chain, snapshot, &value, Vec::new())
    }

    /// Returns the current state of the tree at `tree` (TREE-RECORD-1319).
    ///
    /// **Cost.** The module's. Of a published tree this reader has read
    /// before, on which nothing has landed, it is two requests: the query for
    /// a successor, and the one for the owner's listing.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoTree`] or [`Refusal::Withheld`] for the address;
    /// [`Refusal::NoState`] where no snapshot is honored, with how far its
    /// import came, by four requests more at most, or six in a private tree,
    /// and a page more for each 4,096 of its pieces, or [`Refusal::GivenUp`] where
    /// its owner gave it up; then the state's own, as
    /// [`Reader::at_address`] gives them.
    pub fn current(&mut self, tree: &str) -> Result<Found, Refusal> {
        let tree = self.tree(tree)?;
        let chain = self.chain(&tree)?;
        let snapshot = self.last_of(&tree, &chain)?;
        self.honored_state(&tree, &chain, &snapshot, Vec::new())
    }

    /// Returns the state the tree at `tree` had at `position`: the honored
    /// snapshot with the greatest position at or below it (TREE-RECORD-1322).
    ///
    /// **Cost.** [`Reader::current`]'s: the search is over the chain, and
    /// reads nothing.
    ///
    /// # Errors
    ///
    /// [`Reader::current`]'s; [`Refusal::NoStateAt`] where the position is
    /// before the first honored snapshot's; [`Refusal::Undated`] where the
    /// board gives no position for the snapshot that may be the one.
    pub fn at_position(&mut self, tree: &str, position: u64) -> Result<Found, Refusal> {
        let tree = self.tree(tree)?;
        let chain = self.chain(&tree)?;
        self.last_of(&tree, &chain)?;
        let links = &self.kept(&tree.address)?.links;
        let at_of = |snapshot: &String| links.get(snapshot).and_then(|value| value.at);
        // The search is over the ones the board gives a position for: the
        // state is the one before the first that is too late, and where that
        // one has no position it is not passed over for an older.
        let placed: Vec<(usize, u64)> = chain.honored.iter().enumerate().filter_map(|(k, snapshot)| Some((k, at_of(snapshot)?))).collect();
        let late = placed.get(placed.partition_point(|(_, at)| *at <= position)).map_or(chain.honored.len(), |(k, _)| *k);
        let Some(snapshot) = late.checked_sub(1).map(|k| chain.honored[k].clone()) else {
            let first = chain.honored[0].clone();
            return Err(Refusal::NoStateAt { tree: tree.address.clone(), position, first_at: at_of(&first).unwrap_or_default(), first });
        };
        if at_of(&snapshot).is_none() {
            return Err(Refusal::Undated { snapshot });
        }
        self.honored_state(&tree, &chain, &snapshot, Vec::new())
    }

    /// Returns the state of the git commit `name` in the tree at `tree`:
    /// `name` a full commit id, or the first four digits or more of one no
    /// other commit of the tree shares (TREE-RECORD-1324 to TREE-RECORD-1326).
    ///
    /// Where several honored states are of the commit the newest answers and
    /// [`Found::others`] names the rest. A state whose statement does not read
    /// is passed over and named in a notice, since the commit may be its.
    ///
    /// **Cost.** [`Reader::current`]'s, and one `retrieve_i` for each 4,096
    /// honored snapshots whose statements the reader does not hold; one
    /// `doc_metadata` more where a record is not the reader's to read.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotACommitId`], before anything is read;
    /// [`Reader::current`]'s; [`Refusal::TooHeavy`] naming the tree, where the
    /// statements of its honored snapshots hold more bytes in all than one
    /// answer keeps; [`Refusal::AmbiguousCommit`]; [`Refusal::NoCommit`], with
    /// where the tree's line of commits begins.
    pub fn at_commit(&mut self, tree: &str, name: &str) -> Result<Found, Refusal> {
        if !(4..=64).contains(&name.len()) || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Refusal::NotACommitId { name: name.to_string() });
        }
        let asked = name.to_ascii_lowercase();
        let tree = self.tree(tree)?;
        let chain = self.chain(&tree)?;
        self.last_of(&tree, &chain)?;
        let statements = self.statements(&tree.address, &chain.honored)?;
        let mut commits: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
        let mut refused: Vec<(String, StatementFault)> = Vec::new();
        for (snapshot, statement) in chain.honored.iter().zip(&statements) {
            match statement {
                Some(Ok(Statement { commit: Some(commit), .. })) => commits.entry(commit).or_default().push(snapshot),
                Some(Ok(_)) | None => {}
                Some(Err(fault)) => refused.push((snapshot.clone(), fault.clone())),
            }
        }
        // A whole id is itself, though a longer one of another format begins
        // with it.
        let held: Vec<&str> = match commits.contains_key(asked.as_str()) {
            true => vec![&asked],
            false => commits.keys().copied().filter(|commit| commit.starts_with(&asked)).collect(),
        };
        let mut states: Vec<String> = match held.as_slice() {
            [] => {
                let start = statements.first().and_then(|statement| statement.as_ref()?.as_ref().ok()?.start.clone());
                let first = chain.honored.first().cloned().unwrap_or_default();
                return Err(Refusal::NoCommit(Box::new(Unheld { tree: tree.address.clone(), commit: asked, held: commits.len(), first, start, refused })));
            }
            [commit] => commits[commit].iter().map(|snapshot| snapshot.to_string()).collect(),
            several => return Err(Refusal::AmbiguousCommit { prefix: asked.clone(), commits: several.iter().map(|commit| commit.to_string()).collect() }),
        };
        let newest = states.pop().unwrap_or_default();
        let mut found = self.honored_state(&tree, &chain, &newest, states)?;
        if !refused.is_empty() {
            found.acted.notices.push(Notice::StatementsRefused { snapshots: refused });
        }
        Ok(found)
    }

    /// Returns what the document at `document` is called, now and before, in
    /// the tree or the trees `asked` names (TREE-RECORD-1342 to
    /// TREE-RECORD-1344).
    ///
    /// A path link counts where its `to` is the document's own span: one to a
    /// version of it, which the board answers too, is dropped. Each that
    /// counts is current where the tree's current state names it, former
    /// where only an older honored one does, and apart where none does, so an
    /// answer with no name says that no state names the document. An older
    /// state is not read: what is told of it is the one link it names.
    ///
    /// **Cost.** One query, in pages; then for each tree [`Reader::current`]'s,
    /// one request or more for each former or unnamed link, a step up through
    /// the pieces that name it each, and one for their words.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoDocument`] where the address is no document's own. Of one
    /// tree, that tree's own refusal, save that one with no state answers with
    /// every link apart; of every tree, what fails of the read itself, a tree
    /// that is refused standing with its refusal. A tree's own is its current
    /// state's, or [`Refusal::PastWords`] or [`Refusal::TooHeavy`] naming the
    /// tree, for the document's names there. Each tree is held to those bounds
    /// by itself, so one written to pass them has no other refused.
    pub fn names_of(&mut self, document: &str, asked: Where<'_>) -> Result<NamesOf, Refusal> {
        let document = own_document(document).ok_or_else(|| Refusal::NoDocument { address: document.to_string() })?;
        let one = match asked {
            Where::Tree(tree) => Some(self.tree(tree)?),
            Where::Everywhere => None,
        };
        let home = one.as_ref().map(|tree| tree.address.as_str());
        let rows = self.every(Asked { home, to: Some(&document), ty: &[T_PATH], ..Asked::default() }, |_, value| names_document(value, &document))?;
        let mut homes: BTreeMap<InOrder, Vec<(String, LinkValue)>> = BTreeMap::new();
        if let Some(tree) = &one {
            homes.insert(InOrder(tree.address.clone()), Vec::new());
        }
        for (link, value) in rows {
            if let Some(tree) = home_of(&link).and_then(own_document) {
                homes.entry(InOrder(tree)).or_default().push((link, value));
            }
        }
        let mut trees = Vec::with_capacity(homes.len());
        for (InOrder(home), links) in homes {
            let in_tree = self.names_in(&home, &document, links);
            trees.push(match in_tree {
                Err(refused) if one.is_none() && !refused.is_of_the_read() => InTree { tree: home, names: Vec::new(), unnamed: Vec::new(), notices: Vec::new(), refused: Some(refused) },
                in_tree => in_tree?,
            });
        }
        Ok(NamesOf { document, trees })
    }

    /// Returns what `links`, the path links to `document` homed in the tree at
    /// `home`, are to that tree's states.
    fn names_in(&mut self, home: &str, document: &str, links: Vec<(String, LinkValue)>) -> Result<InTree, Refusal> {
        let tree = self.tree(home)?;
        let chain = self.chain(&tree)?;
        let now = match chain.current() {
            Some(current) => Some(self.read_honored(&tree, current)?),
            None => None,
        };
        let honored: BTreeSet<&str> = chain.honored.iter().map(String::as_str).collect();
        let (mut named, mut unnamed): (Vec<(String, LinkValue, Standing)>, Vec<String>) = Default::default();
        for (link, value) in links {
            let current = now.as_ref().filter(|state| state.names().of(document).is_some_and(|file| file.link == link));
            let standing = match current {
                Some(state) => Some(Standing::Current { snapshot: state.snapshot().to_string() }),
                None => self.first_naming(&tree, &honored, &link)?.map(|snapshot| Standing::Former { snapshot }),
            };
            match standing {
                Some(standing) => named.push((link, value, standing)),
                None => unnamed.push(link),
            }
        }
        let words: Vec<Vec<StoredIspan>> = named.iter().map(|(_, value, _)| content(&value.from).unwrap_or_default()).collect();
        let slots: Vec<&[StoredIspan]> = words.iter().map(Vec::as_slice).collect();
        let paths = self.words(home, 0, &slots)?;
        let names = named.into_iter().zip(paths).map(|((link, _, standing), path)| Name { path, link, standing }).collect();
        Ok(InTree { tree: tree.address.clone(), names, unnamed, notices: self.of_the_tree(&tree)?, refused: None })
    }

    /// Returns the state the record at `record` made: the honored snapshot
    /// that names the record's first position first, in a tree of the
    /// record's own account (TREE-RECORD-1348).
    ///
    /// A look's record begins behind the list of what its plan took, which
    /// stands ahead of it in the same draft and is no part of it
    /// (TREE-RECORD-1752), so in a private tree the snapshot is the one whose
    /// first word stands in the draft, wherever that is.
    ///
    /// **Cost.** One query; then the tree and its chain for each tree of that
    /// account whose snapshot names the record; and, of a published tree, one
    /// request for the owner's listing. The state itself is not read.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoDocument`] where the address is no document's own;
    /// [`Refusal::NoStateOfRecord`] where none counts.
    pub fn of_record(&mut self, record: &str) -> Result<Acted, Refusal> {
        let record = own_document(record).ok_or_else(|| Refusal::NoDocument { address: record.to_string() })?;
        let opens = |value: &LinkValue| content(&value.from).and_then(|words| words.first().filter(|span| span.document().as_deref() == Some(&record)).map(|span| span.first));
        let rows = self.every(Asked { from: Some(&record), ty: &[T_SNAPSHOT], ..Asked::default() }, |_, value| value.typed_exactly(T_SNAPSHOT) && opens(value).is_some())?;
        for (snapshot, value) in &rows {
            let Some(home) = home_of(snapshot).and_then(own_document) else { continue };
            if account_of(&home) != account_of(&record) {
                continue;
            }
            let tree = self.tree(&home)?;
            if tree.published && opens(value) != Some(1) {
                continue;
            }
            let chain = self.chain(&tree)?;
            if chain.honored.contains(snapshot) {
                return self.acted(&tree, &chain, snapshot, value);
            }
        }
        Err(Refusal::NoStateOfRecord { record, snapshots: rows.into_iter().map(|(snapshot, _)| snapshot).collect() })
    }

    /// Returns the snapshot that made the version at `version` in the tree at
    /// `tree`: the first honored one that reaches it (TREE-RECORD-1350).
    ///
    /// In a private tree `version` is the document itself. The links that
    /// name it are walked up from, always the least address not yet walked,
    /// so the first honored snapshot met is the earliest that holds it.
    ///
    /// **Cost.** The tree and its chain; one request for each address walked,
    /// as many as pieces stand between the version and that snapshot where no
    /// writer was stopped; and one for the owner's listing. The state itself
    /// is not read. Where none holds the version: the current state, one
    /// `doc_metadata` and the version's image, in pages of 4,096 ispans.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoStateOfVersion`] where no honored snapshot reaches it,
    /// with the version the current state holds and where the version's new
    /// words come from.
    pub fn of_version(&mut self, tree: &str, version: &str) -> Result<Acted, Refusal> {
        let tree = self.tree(tree)?;
        let chain = self.chain(&tree)?;
        let honored: BTreeSet<&str> = chain.honored.iter().map(String::as_str).collect();
        if let Some(snapshot) = self.first_naming(&tree, &honored, version)? {
            let value = self.link(&tree, &snapshot)?;
            return self.acted(&tree, &chain, &snapshot, &value);
        }
        let entry = self.metadata(version)?.ok_or_else(|| Refusal::NoDocument { address: version.to_string() })?;
        let document = answers::metadata(&entry).and_then(|meta| meta.doc).ok_or_else(|| Refusal::shape("doc_metadata"))?;
        let (current, unread) = match chain.current().map(|current| self.read_honored(&tree, current)) {
            None => (None, None),
            Some(Ok(state)) => (state.names().of(&document).map(|file| file.version.clone().unwrap_or_else(|| file.document.clone())), None),
            Some(Err(refusal)) if refusal.is_of_the_read() => return Err(refusal),
            Some(Err(refusal)) => (None, Some(Box::new(refusal))),
        };
        let records = self.new_words_of(version, &entry)?;
        Err(Refusal::NoStateOfVersion { version: version.to_string(), current, unread, records, time: testimony(&entry) })
    }

    /// Returns who made the state at `snapshot`, when, and by what act.
    ///
    /// Who and when are read off the snapshot link itself and its home,
    /// whatever the record's statement says of them (TREE-RECORD-1224); the act
    /// is the statement's.
    ///
    /// **Cost.** The tree and its chain, one `read_link`, one `retrieve_i`
    /// where the reader does not hold the statement, and the owner's listing.
    /// The state itself is not read.
    ///
    /// # Errors
    ///
    /// [`Reader::at_address`]'s for the address; [`Refusal::Statement`] where
    /// the record's statement does not read or is of another type
    /// (TREE-RECORD-1722).
    pub fn made(&mut self, snapshot: &str) -> Result<Made, Refusal> {
        let tree = self.tree_of(snapshot)?;
        let (mut value, mut time) = (None, None);
        read_list(&[snapshot], frames::read_link, |frame| self.list(frame), too_large, |_, entry, _| {
            time = testimony(entry);
            link_value(entry).map(|read| value = read).is_some()
        })?;
        let value = self.met(&tree, snapshot, value)?;
        let chain = self.chain(&tree)?;
        let acted = self.acted(&tree, &chain, snapshot, &value)?;
        let statement = match self.statements(&tree.address, &[snapshot.to_string()])?.pop().flatten() {
            Some(statement) => Some(statement.map_err(|fault| Refusal::Statement { snapshot: snapshot.to_string(), fault })?),
            None => None,
        };
        let account = account_of(&tree.address).unwrap_or_else(|| tree.owner.clone());
        Ok(Made { acted, at: value.at, time, account, record: record_of(&value), statement })
    }

    /// Returns the honored states of a tree from its first to the one at
    /// `snapshot`, in order, each with what its record states, and the position of
    /// the state that followed that one, where one did. `None` where the snapshot
    /// is none of the honored ones.
    ///
    /// **Cost.** The tree and its chain, and one `retrieve_i` for each 4,096
    /// statements that the reader does not hold. No state is read.
    ///
    /// # Errors
    ///
    /// [`Reader::at_address`]'s for the address; [`Refusal::Undated`] where the
    /// board gives no position for one of them; [`Refusal::TooHeavy`] naming the
    /// tree, for the weight of the statements; what fails of a read.
    pub(crate) fn line_to(&mut self, snapshot: &str) -> Result<Option<(Vec<Passed>, Option<u64>)>, Refusal> {
        let tree = self.tree_of(snapshot)?;
        let chain = self.chain(&tree)?;
        let Some(last) = chain.honored.iter().position(|honored| honored == snapshot) else { return Ok(None) };
        let states = &chain.honored[..=last];
        let said = self.statements(&tree.address, states)?;
        let links = &self.kept(&tree.address)?.links;
        let at = |snapshot: &String| links.get(snapshot).and_then(|value| value.at).ok_or_else(|| Refusal::Undated { snapshot: snapshot.clone() });
        let passed = states.iter().zip(said).map(|(snapshot, said)| Ok(Passed { snapshot: snapshot.clone(), at: at(snapshot)?, said })).collect::<Result<_, Refusal>>()?;
        Ok(Some((passed, chain.honored.get(last + 1).map(at).transpose()?)))
    }

    /// Returns what the state `found` leaves out, by the records that say it,
    /// and what its own record states.
    ///
    /// An act that brought in the whole tree speaks for all of it, a commit that
    /// was brought in again among them. One that brought in a part, an import
    /// into a tree that stands or a landing, speaks for its own part, and what
    /// is said of the state it was planned over stands beside it and is never
    /// joined with it (TREE-RECORD-1074).
    ///
    /// An undo and any other forward write restored an older state, and what is
    /// left out is what that one's records say (TREE-RECORD-1878). Its `base`
    /// is the state it was written over and not that one, and no member names
    /// it yet, so what is left out is said not to be known. So it is at an act
    /// this reader does not know, beside what that act's own record says.
    ///
    /// **Cost.** One `retrieve_i` for each 4,096 honored snapshots whose
    /// statements the reader does not hold; one more where the state was never
    /// current.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooHeavy`] naming the tree; what fails of a read. A
    /// statement that does not read is no error: the answer says so.
    pub fn left_out(&mut self, found: &Found) -> Result<(LeftOutOf, Option<Statement>), Refusal> {
        let tree = &found.acted.tree;
        let chain = self.chain(tree)?;
        let upto = chain.honored.iter().position(|snapshot| *snapshot == found.acted.snapshot);
        let snapshots = upto.map_or_else(|| vec![found.acted.snapshot.clone()], |at| chain.honored[..=at].to_vec());
        let stated: BTreeMap<String, Option<Result<Statement, StatementFault>>> = snapshots.iter().cloned().zip(self.statements(&tree.address, &snapshots)?).collect();
        let own = stated.get(&found.acted.snapshot).cloned().flatten().and_then(Result::ok);
        let mut left = LeftOutOf::default();
        let mut at = Some(found.acted.snapshot.clone());
        let mut met: BTreeSet<String> = BTreeSet::new();
        while let Some(snapshot) = at.take().filter(|snapshot| met.insert(snapshot.clone())) {
            let unsaid = |why: String| Some((snapshot.clone(), why));
            match stated.get(&snapshot) {
                Some(Some(Ok(statement))) => {
                    let part = matches!(statement.act, Some(Act::Import | Act::Landing));
                    if let Some(arms) = statement.left_out {
                        left.records.push(LeftOutBy { snapshot: snapshot.clone(), arms, options: statement.options.clone() });
                    }
                    match &statement.act {
                        // A landing leaves nothing out of its own.
                        Some(Act::Import | Act::Landing) => {}
                        Some(Act::Undo | Act::ForwardWrite) => left.unsaid = unsaid("it restored an earlier state, and its record does not say which".to_string()),
                        Some(Act::Other(act)) => left.unsaid = unsaid(format!("its record names an act that this build of skep does not know, `{}`, and what that did to the rest is not told", shown(act.as_bytes()))),
                        None => left.unsaid = unsaid("its record does not name the act that made it".to_string()),
                        Some(Act::FirstImport | Act::Commit | Act::Reimport) if statement.left_out.is_none() => left.unsaid = unsaid("its record does not say".to_string()),
                        Some(Act::FirstImport | Act::Commit | Act::Reimport) => {}
                    }
                    at = statement.base.clone().filter(|_| part);
                }
                Some(Some(Err(fault))) => left.unsaid = unsaid(format!("the statement of its record {fault}")),
                Some(None) => left.unsaid = unsaid("it has no record".to_string()),
                None => left.unsaid = unsaid("it is none of the tree's earlier states".to_string()),
            }
        }
        Ok((left, own))
    }

    /// Returns the authors the record at `record` names in the tree at `tree`
    /// (TREE-RECORD-1550, TREE-RECORD-1551).
    ///
    /// They count where an honored snapshot's `from` names the record: a
    /// stopped or a lost run's record stays in the tree with its author links,
    /// and they say nothing. Links equal in value count once.
    ///
    /// **Cost.** The tree and its chain, one query, one `retrieve_i` for the
    /// names, and the owner's listing.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoDocument`] where the address is no document's own;
    /// [`Refusal::NoStateOfRecord`] where no honored snapshot names it;
    /// [`Refusal::PastWords`] or [`Refusal::TooHeavy`] naming the tree, for
    /// the authors' names.
    pub fn authors(&mut self, tree: &str, record: &str) -> Result<Authors, Refusal> {
        let record = own_document(record).ok_or_else(|| Refusal::NoDocument { address: record.to_string() })?;
        let tree = self.tree(tree)?;
        let chain = self.chain(&tree)?;
        let links = &self.kept(&tree.address)?.links;
        let naming = chain.honored.iter().find_map(|snapshot| links.get(snapshot).filter(|value| records_of(value).contains(&record)).map(|value| (snapshot.clone(), value.clone())));
        let Some((snapshot, value)) = naming else { return Err(Refusal::NoStateOfRecord { record, snapshots: Vec::new() }) };
        let home = tree.address.as_str();
        let rows = self.every(Asked { home: Some(home), to: Some(&record), ty: &[T_AUTHOR], ..Asked::default() }, |link, value| {
            home_of(link) == Some(home) && value.typed_exactly(T_AUTHOR) && value.to_at_or_under(&record)
        })?;
        let mut counted: BTreeSet<[Vec<(String, u64)>; 2]> = BTreeSet::new();
        let mut kept: Vec<(String, Vec<StoredIspan>, Vec<StoredIspan>)> = Vec::new();
        for (link, value) in rows {
            let (Some(name), Some(wrote)) = (content(&value.from).filter(|name| !name.is_empty()), content(&value.to)) else { continue };
            if counted.insert([spelled(&name), spelled(&wrote)]) {
                kept.push((link, name, wrote));
            }
        }
        let names = self.words(home, 0, &kept.iter().map(|(_, name, _)| name.as_slice()).collect::<Vec<_>>())?;
        let authors = kept.into_iter().zip(names).map(|((link, _, wrote), name)| Author { name, wrote, link }).collect();
        Ok(Authors { acted: self.acted(&tree, &chain, &snapshot, &value)?, record, authors })
    }

    /// Returns, for each of `texts`, the published words a later act of the
    /// tree at `tree` may name again as a path, or `None` where it must
    /// publish them (TREE-RECORD-1292).
    ///
    /// Words count where an honored snapshot's `from` names their record.
    ///
    /// **Cost.** The tree and its chain, one listing of its path links and
    /// one of its symlinks, in pages, and the words of those the reader does
    /// not hold.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoTree`] or [`Refusal::Withheld`] for the tree;
    /// [`Refusal::PastWords`] or [`Refusal::TooHeavy`] naming the tree, for the
    /// words of all its path links and symlinks; what fails of a read.
    pub fn reusable(&mut self, tree: &str, texts: &[&[u8]]) -> Result<Vec<Option<Reusable>>, Refusal> {
        let tree = self.tree(tree)?;
        let chain = self.chain(&tree)?;
        let home = tree.address.as_str();
        let links = self.every(Asked { home: Some(home), ty: &[T_PATH, T_SYMLINK], ..Asked::default() }, |link, value| home_of(link) == Some(home) && Link::of(value).is_some())?;
        let named: Vec<(String, Link)> = links.iter().filter_map(|(link, value)| Some((link.clone(), Link::of(value)?))).collect();
        self.read_texts(home, home, &named)?;
        let kept = self.kept(home)?;
        let honored: BTreeSet<String> = chain.honored.iter().filter_map(|snapshot| kept.links.get(snapshot)).flat_map(records_of).collect();
        let nothing = Text::default();
        let held = || links.iter().map(|(link, value)| (link.as_str(), value, kept.texts.get(link).unwrap_or(&nothing).name.as_slice()));
        Ok(texts.iter().map(|text| reusable(text, held(), &honored)).collect())
    }

    /// Returns the current label of the tree at `tree`, or `None` where it has
    /// none (TREE-RECORD-1346).
    ///
    /// The tree's title links are folded as its snapshots are. A label can be
    /// retracted, and the one before it then stands again, so nothing kept of
    /// the chain is used.
    ///
    /// **Cost.** The tree, two listings and one `retrieve_i`; and the owner's
    /// listing.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoTree`] or [`Refusal::Withheld`] for the tree;
    /// [`Refusal::PastWords`] or [`Refusal::TooHeavy`] naming the title link,
    /// for the label's words; what fails of a read.
    pub fn label(&mut self, tree: &str) -> Result<Option<Label>, Refusal> {
        let tree = self.tree(tree)?;
        let Folded { honored, links } = self.folded(&tree, T_TITLE, |value| value.to_exactly(&tree.address))?;
        let Some(link) = honored.last().cloned() else { return Ok(None) };
        let words = links.iter().find(|(address, _)| *address == link).and_then(|(_, value)| content(&value.from)).unwrap_or_default();
        let text = self.words(&link, 0, &[&words])?.pop().unwrap_or_default();
        Ok(Some(Label { text, link, notices: self.of_the_tree(&tree)? }))
    }

    // ── what the finds share ──────────────────────────────────────────

    /// Returns the tree the snapshot at `snapshot` would be homed in.
    fn tree_of(&mut self, snapshot: &str) -> Result<Tree, Refusal> {
        let home = home_of(snapshot).filter(|home| own_document(home).as_deref() == Some(*home));
        self.tree(home.ok_or_else(|| Refusal::NotASnapshot { address: snapshot.to_string() })?)
    }

    /// Reads the snapshot at `snapshot` with its tree.
    ///
    /// A private tree's is read each time: whether its owner took it back is
    /// the board's to say.
    fn snapshot_at(&mut self, snapshot: &str) -> Result<(Tree, LinkValue), Refusal> {
        let tree = self.tree_of(snapshot)?;
        let asked = [snapshot.to_string()];
        let mut value = match tree.published {
            true => self.links(&tree.address, &asked)?,
            false => link_values(&asked, |frame| self.list(frame), too_large)?,
        };
        let value = self.met(&tree, snapshot, value.pop().flatten())?;
        Ok((tree, value))
    }

    /// Returns `value`, what was read at `snapshot`, where it is a snapshot
    /// of `tree`, and keeps it.
    fn met(&mut self, tree: &Tree, snapshot: &str, value: Option<LinkValue>) -> Result<LinkValue, Refusal> {
        let value = value.filter(|value| value.typed_exactly(T_SNAPSHOT)).ok_or_else(|| Refusal::NotASnapshot { address: snapshot.to_string() })?;
        self.kept(&tree.address)?.links.insert(snapshot.to_string(), value.clone());
        Ok(value)
    }

    /// Returns the link at `address` of `tree`, one the reader has met.
    fn link(&mut self, tree: &Tree, address: &str) -> Result<LinkValue, Refusal> {
        self.links(&tree.address, &[address.to_string()])?.pop().flatten().ok_or_else(|| Refusal::NotASnapshot { address: address.to_string() })
    }

    /// Returns the current snapshot, or the refusal that says why there is
    /// none.
    fn last_of(&self, tree: &Tree, chain: &Chain) -> Result<String, Refusal> {
        match chain.current() {
            Some(current) => Ok(current.to_string()),
            None => {
                let reached = self.reached(tree, chain)?;
                // Whoever is told that an import stopped is told how it is gone on
                // with, which nobody can once it was given up.
                Err(if reached.is_stopped() && !self.is_named_a_tree(tree)? {
                    Refusal::GivenUp { tree: tree.address.clone(), published: tree.published, empty: reached == Reached::Tree }
                } else {
                    Refusal::NoState { tree: tree.address.clone(), reached }
                })
            }
        }
    }

    /// Reads the state of an honored snapshot of `tree`.
    fn read_honored(&mut self, tree: &Tree, snapshot: &str) -> Result<State, Refusal> {
        let value = self.link(tree, snapshot)?;
        self.state(tree, snapshot, &value)
    }

    /// Returns the found state of an honored snapshot of `tree`.
    fn honored_state(&mut self, tree: &Tree, chain: &Chain, snapshot: &str, others: Vec<String>) -> Result<Found, Refusal> {
        let value = self.link(tree, snapshot)?;
        self.found(tree, chain, snapshot, &value, others)
    }

    /// Reads the state at `snapshot`, whose link is `value`, and what is to
    /// be said of it.
    fn found(&mut self, tree: &Tree, chain: &Chain, snapshot: &str, value: &LinkValue, others: Vec<String>) -> Result<Found, Refusal> {
        let state = self.state(tree, snapshot, value)?;
        Ok(Found { acted: self.acted(tree, chain, snapshot, value)?, state, others })
    }

    /// Returns what an answer over `snapshot` says of it: its address and its
    /// notices, in the order [`Notice`] lists them.
    ///
    /// Every find of a state takes them here, so that a state says the same
    /// whichever way it was asked for.
    fn acted(&self, tree: &Tree, chain: &Chain, snapshot: &str, value: &LinkValue) -> Result<Acted, Refusal> {
        let mut notices = Vec::new();
        if chain.current() != Some(snapshot) {
            notices.push(Notice::NotCurrent { current: chain.current().map(str::to_string) });
            if !chain.honored.iter().any(|honored| honored == snapshot) {
                // The link was read before the listing, so one the listing of
                // a private tree lacks was taken back.
                let taken = !tree.published && chain.listed.as_ref().is_some_and(|listed| !listed.contains(snapshot));
                notices.push(if taken { Notice::TakenBack { at: value.retracted_at } } else { Notice::NeverCurrent });
            }
        }
        notices.extend(self.of_the_tree(tree)?);
        Ok(Acted { tree: tree.clone(), snapshot: snapshot.to_string(), notices })
    }

    /// Returns what an answer over any state of `tree` says: of a private
    /// tree that it pins nothing, of a published one that its owner has taken
    /// it off their listing, where they have.
    fn of_the_tree(&self, tree: &Tree) -> Result<Vec<Notice>, Refusal> {
        if !tree.published {
            return Ok(vec![Notice::PinsNothing]);
        }
        Ok(if self.designated(tree)? { Vec::new() } else { vec![Notice::OffTheListing] })
    }

    /// Asks whether the owner of `tree` designates it: whether an active
    /// designation in their doc 1 names it (TREE-RECORD-1335).
    fn designated(&self, tree: &Tree) -> Result<bool, Refusal> {
        let listing = doc_1_of(&tree.owner);
        let asked = Asked { home: Some(&listing), to: Some(&tree.address), ty: &[T_TREE_DESIGNATION], ..Asked::default() };
        self.any(asked, |link, value| home_of(link) == Some(listing.as_str()) && value.typed_exactly(T_TREE_DESIGNATION) && names_exactly(&value.to, &tree.address))
    }

    /// Asks whether any link `asked` matches is one `keep` keeps: one row
    /// first, and the rest in pages only while none is.
    fn any(&self, asked: Asked<'_>, keep: impl Fn(&str, &LinkValue) -> bool) -> Result<bool, Refusal> {
        let (mut cur, mut n) = (None, 1);
        loop {
            let page = self.page(asked, cur.as_deref(), n)?;
            if page.links.iter().any(|(link, value)| keep(link, value)) {
                return Ok(true);
            }
            if page.exhausted {
                return Ok(false);
            }
            (cur, n) = (page.next, MAX_WIRE_LIST as u64);
        }
    }

    /// Returns how far an import came that left `tree` with no honored
    /// snapshot: the furthest of its steps a link of the tree shows, asked
    /// from the last one back, a row each (TREE-RECORD-1337).
    ///
    /// Of a private tree it is first asked whether its owner took a snapshot
    /// back, which makes it a look that was finished and no import that
    /// stopped (TREE-RECORD-1339).
    fn reached(&self, tree: &Tree, chain: &Chain) -> Result<Reached, Refusal> {
        if chain.listed.as_ref().is_some_and(|listed| !listed.is_empty()) {
            return Ok(Reached::Snapshots);
        }
        match self.stopped_at(tree)? {
            // Nothing in it says that it is one, and nothing names it one or ever
            // did: it is a document like any other, and there is no import to give
            // up.
            Reached::Tree if !self.is_named_a_tree(tree)? && !self.was_named_a_tree(tree)? => Err(Refusal::NoTree { address: tree.address.clone() }),
            reached => Ok(reached),
        }
    }

    /// Asks whether a designation names `tree`: one in its owner's doc 1, or, of
    /// a private one, in itself.
    fn is_named_a_tree(&self, tree: &Tree) -> Result<bool, Refusal> {
        if self.designated(tree)? {
            return Ok(true);
        }
        let own = Asked { home: Some(&tree.address), ty: &[T_TREE_DESIGNATION], ..Asked::default() };
        self.any(own, |link, value| home_of(link) == Some(tree.address.as_str()) && value.typed_exactly(T_TREE_DESIGNATION) && names_exactly(&value.to, &tree.address))
    }

    /// Asks whether the document at `address` is a tree: whether a snapshot, a
    /// piece, a path or a title of one stands in it, or a designation names it
    /// or did.
    ///
    /// Such a document holds links and no words, so a read of its text alone
    /// would take it for an empty file.
    ///
    /// **Cost.** One `doc_metadata` and one query where it is one that has a
    /// title; two or three queries more where it has none, and where it is no
    /// tree.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoTree`] where no document is there; [`Refusal::Withheld`]
    /// where it is not the reader's to read; what fails of a read.
    pub fn is_a_tree(&mut self, address: &str) -> Result<bool, Refusal> {
        const OWN: [&str; 4] = [T_SNAPSHOT, T_PIECE, T_PATH, T_TITLE];
        let tree = self.tree(address)?;
        let home = tree.address.as_str();
        let own = Asked { home: Some(home), ty: &OWN, ..Asked::default() };
        Ok(self.any(own, |link, value| home_of(link) == Some(home) && OWN.iter().any(|ty| value.typed_exactly(ty)))? || self.is_named_a_tree(&tree)? || self.was_named_a_tree(&tree)?)
    }

    /// Asks whether a designation that was taken back since named `tree`.
    fn was_named_a_tree(&self, tree: &Tree) -> Result<bool, Refusal> {
        let home = if tree.published { doc_1_of(&tree.owner) } else { tree.address.clone() };
        Ok(self.taken_back_in(&home)?.iter().any(|value| value.typed_exactly(T_TREE_DESIGNATION) && names_exactly(&value.to, &tree.address)))
    }

    /// Reads the links of the document `home` that its owner took back, by the
    /// retractions there, in the order of those: one query, and one list of links
    /// where there are any.
    pub(in crate::tree) fn taken_back_in(&self, home: &str) -> Result<Vec<LinkValue>, Refusal> {
        let retractions = self.every(Asked { home: Some(home), ty: &[T_RETRACTION], ..Asked::default() }, |link, value| value.typed_exactly(T_RETRACTION) && home_of(link) == Some(home))?;
        let mut targets: Vec<String> = Vec::new();
        for (_, value) in &retractions {
            if let [span] = &value.to[..] {
                if home_of(&span.start) == Some(home) && !targets.contains(&span.start) {
                    targets.push(span.start.clone());
                }
            }
        }
        Ok(link_values(&targets, |frame| self.list(frame), too_large)?.into_iter().flatten().collect())
    }

    /// Returns how far the import of `tree` came, of which no snapshot is
    /// listed.
    ///
    /// An import writes a tree's snapshot right after its last piece, or, of a
    /// state with no name, after its title. So what a private tree's owner may
    /// have taken back stands at the address after that one, which the board
    /// still answers.
    pub(in crate::tree) fn stopped_at(&self, tree: &Tree) -> Result<Reached, Refusal> {
        let home = tree.address.as_str();
        let of_kind = |ty: &'static str| move |link: &str, value: &LinkValue| home_of(link) == Some(home) && value.typed_exactly(ty);
        for (ty, step) in [(T_PIECE, Reached::Pieces), (T_PATH, Reached::Names), (T_TITLE, Reached::Label)] {
            let asked = Asked { home: Some(home), ty: &[ty], ..Asked::default() };
            // A name stands ahead of the pieces, and no snapshot after it.
            if tree.published || step == Reached::Names {
                if self.any(asked, of_kind(ty))? {
                    return Ok(step);
                }
            } else if let Some((last, _)) = self.every(asked, of_kind(ty))?.pop() {
                return Ok(self.taken_back_after(&last)?.unwrap_or(step));
            }
        }
        Ok(Reached::Tree)
    }

    /// Asks whether the link after `last` is a snapshot that was taken back.
    fn taken_back_after(&self, last: &str) -> Result<Option<Reached>, Refusal> {
        let Some(next) = next_link(last) else { return Ok(None) };
        let value = link_values(&[next], |frame| self.list(frame), too_large)?.pop().flatten();
        Ok(value.filter(|value| value.typed_exactly(T_SNAPSHOT) && value.retracted_at.is_some()).map(|value| Reached::TakenBack { at: value.retracted_at }))
    }

    /// Returns the honored snapshot that follows `last`, a published tree's
    /// honored one: the earliest snapshot whose `replaces` names it, by one
    /// query (TREE-RECORD-1320).
    ///
    /// `None` says that nothing has landed since. Of two that follow it the
    /// first by address is honored, and the other's writer lost the race.
    pub(super) fn successor(&mut self, tree: &Tree, last: &str) -> Result<Option<String>, Refusal> {
        let home = tree.address.as_str();
        let rows = self.every(Asked { home: Some(home), to: Some(last), ty: &[T_REPLACES], ..Asked::default() }, |link, value| {
            home_of(link) == Some(home) && value.typed_exactly(T_REPLACES) && value.to_exactly(last)
        })?;
        let followers: BTreeSet<InOrder> = rows.iter().filter_map(|(_, value)| one_unit(&value.from)).filter(|from| home_of(from) == Some(home)).map(|from| InOrder(from.to_string())).collect();
        let followers: Vec<String> = followers.into_iter().map(|follower| follower.0).filter(|follower| InOrder(follower.clone()) > InOrder(last.to_string())).collect();
        let values = self.links(home, &followers)?;
        let read = followers.iter().zip(&values).filter_map(|(follower, value)| Some(chain_link(follower, value.as_ref()?)));
        let follows = rows.iter().map(|(link, value)| chain_link(link, value));
        Ok(honored_links(&chain_of(T_SNAPSHOT), Some(last), read.chain(follows)).first().map(ToString::to_string))
    }

    /// Returns the first snapshot of `honored` that reaches `address`, itself
    /// or through the pieces of `tree`: `None` where none does
    /// (TREE-RECORD-1350).
    ///
    /// A link is named only from above its own address, so from the least
    /// address not yet walked nothing leads back to an earlier snapshot. The
    /// links that name an address are read a page at a time, and the rest of
    /// a page's list waits its turn behind the page's last address.
    fn first_naming(&mut self, tree: &Tree, honored: &BTreeSet<&str>, address: &str) -> Result<Option<String>, Refusal> {
        /// What stands at an address of the walk.
        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        enum Up {
            /// A snapshot or a piece that leads to the address asked.
            Link { snapshot: bool },
            /// More of the links that name `of`, past the cursor.
            More { of: String, past: Option<String> },
        }
        let home = tree.address.as_str();
        let mut walk: BinaryHeap<Reverse<(InOrder, Up)>> = BinaryHeap::from([Reverse((InOrder(address.to_string()), Up::More { of: address.to_string(), past: None }))]);
        let mut met: BTreeSet<String> = BTreeSet::new();
        while let Some(Reverse((InOrder(at), up))) = walk.pop() {
            let (of, past) = match up {
                Up::Link { .. } if honored.contains(at.as_str()) => return Ok(Some(at)),
                // No piece and no snapshot names a snapshot.
                Up::Link { snapshot: true } => continue,
                Up::Link { snapshot: false } => (at, None),
                Up::More { of, past } => (of, past),
            };
            let page = self.page(Asked { home: Some(home), to: Some(&of), ty: &[T_SNAPSHOT, T_PIECE], ..Asked::default() }, past.as_deref(), UP)?;
            for (link, value) in &page.links {
                let snapshot = value.typed_exactly(T_SNAPSHOT);
                if home_of(link) == Some(home) && (snapshot || value.typed_exactly(T_PIECE)) && names_exactly(&value.to, &of) && met.insert(link.clone()) {
                    walk.push(Reverse((InOrder(link.clone()), Up::Link { snapshot })));
                }
            }
            if let (false, Some(next)) = (page.exhausted, page.next) {
                walk.push(Reverse((InOrder(next.clone()), Up::More { of, past: Some(next) })));
            }
        }
        Ok(None)
    }

    /// Reads what the record of each of `snapshots` states, those not kept by
    /// lists: `None` where the snapshot's `from` is empty, since then there is
    /// no record (TREE-RECORD-1222).
    ///
    /// The statement is the first value the `from` names (TREE-RECORD-1720).
    /// One the reader may not read, or that is not there, is a fault of that
    /// snapshot and not kept; the board refuses a list whole for one withheld
    /// record, so the records are then asked about and the rest read without
    /// them.
    ///
    /// Many snapshots may name one record, so the statements of one ask are
    /// held to one answer's bytes in all, those kept already counted with
    /// those read.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooHeavy`] naming the tree; what fails of a read.
    fn statements(&mut self, tree: &str, snapshots: &[String]) -> Result<Vec<Option<Result<Statement, StatementFault>>>, Refusal> {
        let most = self.most;
        let kept = self.kept(tree)?;
        let mut wanted: Vec<(String, StoredIspan)> = Vec::new();
        let mut held = 0u64;
        for snapshot in snapshots {
            if let Some(stated) = kept.statements.get(snapshot) {
                held = held.saturating_add(stated.weight);
                continue;
            }
            let first = kept.links.get(snapshot).and_then(|value| content(&value.from)).and_then(|words| words.into_iter().next());
            wanted.extend(first.map(|span| (snapshot.clone(), StoredIspan { width: 1, ..span })));
        }
        let room = most.checked_sub(held).ok_or_else(|| Refusal::TooHeavy { address: tree.to_string(), most })?;
        let mut told: BTreeMap<String, Result<Statement, StatementFault>> = BTreeMap::new();
        let mut asked_about = false;
        while !wanted.is_empty() {
            let slots: Vec<&[StoredIspan]> = wanted.iter().map(|(_, span)| std::slice::from_ref(span)).collect();
            match meta::words(&slots, room, |frame| self.op(frame), too_large) {
                Ok(values) => {
                    let read: Vec<(String, Stated)> = wanted.drain(..).zip(values).map(|((snapshot, _), value)| (snapshot, Stated { weight: value.len() as u64, says: Statement::of(&value) })).collect();
                    self.kept(tree)?.statements.extend(read);
                }
                Err(WordsFault::Nothing { address }) => {
                    let missing = |span: &StoredIspan| format!("{}.{}", span.chain, span.first) == address;
                    told.extend(wanted.iter().filter(|(_, span)| missing(span)).map(|(snapshot, _)| (snapshot.clone(), Err(StatementFault::Nothing { address: address.clone() }))));
                    wanted.retain(|(_, span)| !missing(span));
                }
                Err(fault) => match Refusal::of_words(fault, tree, most) {
                    Refusal::Withheld { .. } if !asked_about => {
                        asked_about = true;
                        let withheld = self.withheld_of(wanted.iter().filter_map(|(_, span)| span.document()).collect())?;
                        let hidden = |span: &StoredIspan| span.document().filter(|record| withheld.contains(record));
                        told.extend(wanted.iter().filter_map(|(snapshot, span)| Some((snapshot.clone(), Err(StatementFault::Withheld { record: hidden(span)? })))));
                        wanted.retain(|(_, span)| hidden(span).is_none());
                    }
                    refusal => return Err(refusal),
                },
            }
        }
        let kept = self.kept(tree)?;
        Ok(snapshots.iter().map(|snapshot| told.get(snapshot).or_else(|| kept.statements.get(snapshot).map(|stated| &stated.says)).cloned()).collect())
    }

    /// Returns the statement of the record of each of `snapshots`, honored ones of the tree at
    /// `tree`, as the board stores it, byte for byte; `None` for one that leads from no
    /// record.
    ///
    /// **Cost.** One `retrieve_i` for each 4,096 of them, each time.
    ///
    /// # Errors
    ///
    /// What fails of a read, a record that is withheld among it.
    pub(crate) fn statements_as_stored(&mut self, tree: &str, snapshots: &[String]) -> Result<Vec<Option<Vec<u8>>>, Refusal> {
        let most = self.most;
        let kept = self.kept(tree)?;
        let first = |snapshot: &String| kept.links.get(snapshot).and_then(|value| content(&value.from)).and_then(|words| words.into_iter().next());
        let wanted: Vec<Option<StoredIspan>> = snapshots.iter().map(|snapshot| first(snapshot).map(|span| StoredIspan { width: 1, ..span })).collect();
        let slots: Vec<&[StoredIspan]> = wanted.iter().flatten().map(std::slice::from_ref).collect();
        let mut values = meta::words(&slots, most, |frame| self.op(frame), too_large).map_err(|fault| Refusal::of_words(fault, tree, most))?.into_iter();
        Ok(wanted.iter().map(|span| span.as_ref().and_then(|_| values.next())).collect())
    }

    /// Returns the tree at `tree` with all its honored snapshots, the first one first: the
    /// last is its current one.
    ///
    /// # Errors
    ///
    /// As [`Reader::current`], but for what is wrong with the state itself.
    pub(crate) fn honored(&mut self, tree: &str) -> Result<(Tree, Vec<String>), Refusal> {
        let tree = self.tree(tree)?;
        let chain = self.chain(&tree)?;
        self.last_of(&tree, &chain)?;
        Ok((tree, chain.honored))
    }

    /// Returns of each of `snapshots`, honored ones of the tree at `tree`, its position and
    /// whether the statement of its record names a landing: `None` where it has none that
    /// reads.
    ///
    /// **Cost.** One `retrieve_i` for each 4,096 whose statements the reader does not hold.
    pub(crate) fn landings_among(&mut self, tree: &str, snapshots: &[String]) -> Result<Vec<(Option<u64>, Option<bool>)>, Refusal> {
        let statements = self.statements(tree, snapshots)?;
        let links = self.links(tree, snapshots)?;
        let says = |statement: Option<Result<Statement, StatementFault>>| statement.and_then(Result::ok).map(|statement| statement.act == Some(Act::Landing));
        Ok(links.into_iter().zip(statements).map(|(link, statement)| (link.and_then(|link| link.at), says(statement))).collect())
    }

    /// Returns the link at `address` of the tree at `tree` as this reader goes by it.
    pub(crate) fn link_held(&mut self, tree: &str, address: &str) -> Result<Option<LinkValue>, Refusal> {
        Ok(self.links(tree, &[address.to_string()])?.pop().flatten())
    }

    /// Returns the honored snapshots of the tree at `tree` as far as `snapshot`, the first
    /// one first: each `replaces` the one before it. None where `snapshot` is not honored.
    pub(in crate::tree) fn led_to(&mut self, tree: &str, snapshot: &str) -> Result<Vec<String>, Refusal> {
        let tree = self.tree(tree)?;
        let mut honored = self.chain(&tree)?.honored;
        honored.truncate(honored.iter().position(|led| led == snapshot).map_or(0, |at| at + 1));
        Ok(honored)
    }

    /// Reads the statement of the record of `snapshot`, one of the tree at `tree`, as the
    /// board stores it: the bytes of the one value, never spelled again. `None` where the
    /// snapshot names no record.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotASnapshot`]; [`Refusal::NoWords`] where the board holds nothing
    /// there; [`Refusal::TooHeavy`]; what fails of a read.
    pub(in crate::tree) fn statement_bytes(&mut self, tree: &str, snapshot: &str) -> Result<Option<Vec<u8>>, Refusal> {
        let link = self.links(tree, &[snapshot.to_string()])?.pop().flatten().ok_or_else(|| Refusal::NotASnapshot { address: snapshot.to_string() })?;
        let Some(first) = content(&link.from).and_then(|words| words.into_iter().next()) else { return Ok(None) };
        let first = [StoredIspan { width: 1, ..first }];
        let most = self.most;
        Ok(meta::words(&[&first], most, |frame| self.op(frame), too_large).map_err(|fault| Refusal::of_words(fault, snapshot, most))?.pop())
    }

    /// Asks which of `documents` the reader may not read, by lists.
    fn withheld_of(&self, documents: BTreeSet<String>) -> Result<BTreeSet<String>, Refusal> {
        let documents: Vec<String> = documents.into_iter().collect();
        let mut withheld = BTreeSet::new();
        read_list(&documents, frames::doc_metadata, |frame| self.list(frame), too_large, |index, entry, _| {
            if Rejection::of_entry(entry, "doc_metadata").is_some_and(|rejection| rejection.code() == "withheld") {
                withheld.insert(documents[index].clone());
            }
            true
        })?;
        Ok(withheld)
    }

    /// Returns the documents the new words of the version at `version` were
    /// written in, in the order it holds them, `entry` its `doc_metadata`.
    ///
    /// The new words are what its shot placed: the whole of it where the shot
    /// named no stretches, else the positions placed for each stretch. `None`
    /// where the board keeps no terms that tell.
    fn new_words_of(&self, version: &str, entry: &Value) -> Result<Option<Vec<String>>, Refusal> {
        let Ok(extent) = bytes::extent(entry) else { return Ok(None) };
        // Where each run of new words stands in the version, its first
        // position and the one past its last. A stretch's `start` is the
        // base's, moved by what the ones before it grew.
        let placed: Vec<(u64, u64)> = match answers::shot_stretches(entry) {
            Stretches::Unnamed => vec![(1, extent + 1)],
            Stretches::Unread => return Ok(None),
            Stretches::Whole(stretches) => {
                let mut grown = 0i128;
                let run = |(start, width, placed): &(u64, u64, u64)| {
                    let first = i128::from(*start) + grown;
                    grown += i128::from(*placed) - i128::from(*width);
                    Some((u64::try_from(first).ok()?, u64::try_from(first + i128::from(*placed)).ok()?))
                };
                match stretches.iter().map(run).collect::<Option<Vec<_>>>() {
                    Some(runs) => runs.into_iter().filter(|(first, past)| first < past).collect(),
                    None => return Ok(None),
                }
            }
        };
        if extent == 0 || placed.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let answer = match image_pass(&frames::image(version, 1, extent), |frame| self.op(frame))? {
            Pass::Answered(answer) => answer,
            Pass::Moved { refusal, .. } => refusal,
        };
        if let Some(rejection) = Rejection::of(&answer) {
            return Err(Refusal::of(&rejection, version, &answer));
        }
        let image = whole_image(&answer).ok_or_else(|| Refusal::shape("image"))?;
        let mut documents: Vec<String> = Vec::new();
        for ispan in image.ispans() {
            let (first, past) = (ispan.ordinal, ispan.ordinal + ispan.width);
            let new = placed.partition_point(|(_, run_past)| *run_past <= first);
            if placed.get(new).is_some_and(|(run_first, _)| *run_first < past) {
                documents.extend(document_of(&ispan.prefix).filter(|document| !documents.contains(document)));
            }
        }
        Ok(Some(documents))
    }
}

/// Returns the address after a link's, in the same home.
pub(in crate::tree) fn next_link(link: &str) -> Option<String> {
    let (list, last) = link.rsplit_once('.')?;
    Some(format!("{list}.{}", last.parse::<u64>().ok()?.checked_add(1)?))
}

/// Returns whether `value` is a path link of `document`: its `to` that
/// document's own span, and not one beneath it (TREE-RECORD-1323).
fn names_document(value: &LinkValue, document: &str) -> bool {
    matches!(Link::of(value), Some(Link::Path { document: named, .. }) if named == document)
}

/// Returns whether a slot holds `address`'s own unit span, among others or
/// alone (TREE-RECORD-1323).
fn names_exactly(slot: &[LinkSpan], address: &str) -> bool {
    slot.iter().any(|span| span.start == address && span.is_unit())
}

/// Returns the record a snapshot's `from` names first.
pub(in crate::tree) fn record_of(value: &LinkValue) -> Option<String> {
    content(&value.from)?.first()?.document()
}

/// Returns every record a snapshot's `from` names.
fn records_of(value: &LinkValue) -> BTreeSet<String> {
    content(&value.from).unwrap_or_default().iter().filter_map(StoredIspan::document).collect()
}

/// Returns spans as a value two links' are compared by.
fn spelled(spans: &[StoredIspan]) -> Vec<(String, u64)> {
    spans.iter().map(|span| (format!("{}.{}", span.chain, span.first), span.width)).collect()
}
