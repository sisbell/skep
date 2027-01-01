//! A project's files, states and seals, held to what the records of its landings say.
//!
//! A signature holds a file's words by their addresses, and says nothing of the address at
//! which an act is served (SIGNED-OPS-1823). So whoever runs a board could serve another act
//! of the same owner in the place of the one that landed. What was meant stands in the
//! record of each landing: of every file that it changed the path, whether it may be run,
//! and the SHA-256 of its bytes, and with them the SHA-256 of the record before it. A
//! [`Project`] walks back over those records and holds what the board serves to them.
//!
//! **The walk** (CHANGE-SETS-1493) begins at the project's current state, whose snapshot and
//! record have to read *signed*, and goes from record to record: each has to have the
//! SHA-256 that the one after it gives, over the bytes that the board stores. It looks at no
//! signature on the way. It always begins at the current state, also for an older one that
//! is asked about, since only the record after a landing tells it from another.
//!
//! **Where it ends.** Beneath the project's first landing: there a file's version has to
//! stand in the state that this landing went over, which has to read *signed* as far as that
//! file (CHANGE-SETS-1487). Or at an act that is no landing and whose record does not give
//! the SHA-256 of the one before: whatever no record up to there names is then held by
//! nothing (CHANGE-SETS-1521). Which of the two it is, the board alone tells: whether any
//! state further back is a landing's.
//!
//! **A record never stands in for a file's own word** (CHANGE-SETS-1503). The act that made
//! the version is asked first, and where that does not read *signed* the file has its word.
//!
//! **What the word does not show is told with it** ([`Held`], [`NEWEST_HELD_BY_NOTHING`]):
//! that a file agrees with its record shows what the lander saw, and not that anybody
//! checked it.
//!
//! One [`Project`] is one go: it reads each thing once, and what came since it was begun it
//! does not know. It writes nothing.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use super::door::Stop;
use super::keys::home_of;
use super::places::Stretch;
use super::reader::{Go, Reader};
use super::state;
use super::word::{Covers, FileDiffers, Judged, LinkRead, Met, Place, RecordFault, Word};
use crate::address::document_of;
use crate::board::frames::{T_REPLACES, T_SNAPSHOT};
use crate::board::{LinkSpan, LinkValue};
use crate::change::sealed::{self, NoSeal};
use crate::media::MAX_FILE_BYTES;
use crate::meta::{content, Link};
use crate::publication::StoredIspan;
use crate::tree::known::sha256;
use crate::tree::landed::{says_landing, BaseHeld, Beneath, FileLanded, FileNow, Landed, Misread, Other};
use crate::tree::names::{Entry, File};
use crate::tree::read::{FileRead, Found, Reader as Trees, Refusal};
use crate::tree::state::{order, State, Tree};

/// What has to be said once beside every answer over a project in which a change has landed
/// (CHANGE-SETS-1493).
pub const NEWEST_HELD_BY_NOTHING: &str = "No later record tells whether another state stood in the place of the project's current one. Only the project's owner can know that from elsewhere.";

/// What was asked about files of one state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    /// The project.
    pub project: String,
    /// Its current state, from which the records were walked.
    pub current: String,
    /// The state that was asked about. Whether that state holds more than its record says
    /// was not looked at ([`Project::whole`] does).
    pub state: String,
    /// [`NEWEST_HELD_BY_NOTHING`], where a change has landed in the project: to be said once.
    pub newest: Option<&'static str>,
    /// Each file, in the order in which it was asked about.
    pub files: Vec<FileWord>,
}

/// The word of one file of a state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileWord {
    /// Its path.
    pub path: String,
    /// The version that the state holds there, where it holds a file.
    pub version: Option<String>,
    /// Its word. *Signed* is the word of the act that made the version, and where a change
    /// has landed in the project the file was held to its record too. It is not said that
    /// anybody checked it, nor that it is safe.
    pub word: Word,
    /// What held it.
    pub held: Held,
}

/// What a file that reads *signed* was held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// It does not read *signed*.
    Not,
    /// To no record, since no change has landed in the project.
    NothingLanded,
    /// To no record: none names its path since the project's first landing, and this state,
    /// beneath that landing, has the very version.
    NoRecord {
        /// The state.
        beneath: String,
    },
    /// To this record.
    ByRecord(Box<ByRecord>),
}

/// The record that held a file, and what it says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByRecord {
    /// The state whose record it is.
    pub state: String,
    /// The SHA-256 of the file's bytes, as the record gives it and as they were read.
    pub sha256: [u8; 32],
    /// How the text beneath was held when that act was made; and where that was to an older
    /// record, how it was there, and so on back.
    pub beneath: Vec<Under>,
    /// Each state on the way from the current one to this record whose lander held the state
    /// beneath to nothing.
    pub nothing_kept: Vec<String>,
}

/// How the text beneath a file was held, by one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Under {
    /// The state whose record says it.
    pub state: String,
    /// Whether that is a landing's. A record of another act that says
    /// [`Beneath::NotLookedAt`] says that nothing held the file.
    pub landing: bool,
    /// Its word. `None` where it has none for it.
    pub says: Option<Beneath>,
    /// Where it says [`Beneath::Recorded`], and the record that it was held to was not
    /// found under this path or does not hold: why.
    pub older_not_told: Option<Box<Met>>,
}

/// What was asked about a whole state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Whole {
    /// The state.
    pub state: String,
    /// The one that it replaced, where that is known.
    pub before: Option<String>,
    /// What came of it.
    pub answer: Compared,
    /// [`NEWEST_HELD_BY_NOTHING`], where a change has landed in the project.
    pub newest: Option<&'static str>,
}

/// Whether a state holds what the record of its act does not name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compared {
    /// No path differs from the state before without the record naming it, and everything
    /// by which the two were compared reads *signed*.
    NothingUnsaid,
    /// It cannot be said that nothing differs.
    NotDeterminable {
        /// Why: [`Met::Unsaid`] with each path, or what does not hold.
        why: Box<super::word::NotDeterminable>,
        /// Each link of the two states that does not read *signed*, with what it is met by.
        not_signed: Vec<(String, Met)>,
    },
    /// The state is no landing's and stands behind none, so no record speaks of it.
    NotAsked,
}

/// Which seal a landing brought in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealOf {
    /// The state that the landing made.
    pub state: String,
    /// What came of it.
    pub answer: Seal,
    /// [`NEWEST_HELD_BY_NOTHING`], where the state is the project's current one.
    pub newest: Option<&'static str>,
}

/// The seal that a landing brought in, by the link that its signature covers, and whether
/// it is the one that was read then (CHANGE-SETS-1501).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seal {
    /// This one, and it has the digest that the landing's record gives.
    TheSame {
        /// Its address.
        seal: String,
        /// The digest.
        digest: String,
    },
    /// Another seal is served in its place.
    Another {
        /// The address that the landing's link names.
        seal: String,
        /// The digest in the record.
        recorded: String,
        /// That of what is served there now.
        served: String,
    },
    /// The landing names this one, and whether it is still the one that was read then
    /// cannot be told.
    NotCompared {
        /// Its address.
        seal: String,
        /// Why.
        why: NotCompared,
    },
    /// Two links to what was sealed count, so nobody goes by either (CHANGE-SETS-1395).
    Two(Vec<String>),
    /// The state is no landing's.
    NoLanding,
    /// It cannot be told.
    NotDeterminable(super::word::NotDeterminable),
}

/// Why a seal could not be held to the digest in a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotCompared {
    /// The record does not read.
    Record(RecordFault),
    /// No digest can be made of what is served there: why, for a person.
    NoDigest(String),
}

/// Whether the states behind one lead to the current one, each signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Follows {
    /// The first state that stops it, with why: it does not read *signed*, its record does
    /// not hold, or it holds what its record does not name. `None` where nothing does.
    pub stopped_by: Option<(String, Met)>,
    /// Each state of which it could not be told whether it holds what its record does not
    /// name, with why.
    pub not_compared: Vec<(String, Met)>,
}

/// Why something was not found: the board's answer, or a read that failed.
enum Lacks {
    Met(Met),
    Failed(Refusal),
}

impl From<Stop> for Lacks {
    fn from(stop: Stop) -> Lacks {
        match stop {
            Stop::Met(met) => Lacks::Met(met),
            Stop::Halt(halt) => Lacks::Failed(Refusal::Halt(halt)),
        }
    }
}

impl From<Met> for Lacks {
    fn from(met: Met) -> Lacks {
        Lacks::Met(met)
    }
}

impl From<Refusal> for Lacks {
    fn from(refusal: Refusal) -> Lacks {
        Lacks::Failed(refusal)
    }
}

impl From<crate::halt::Halt> for Lacks {
    fn from(halt: crate::halt::Halt) -> Lacks {
        Lacks::Failed(Refusal::Halt(halt))
    }
}

/// Splits what was lacked into an answer and a failure.
fn met<T>(found: Result<T, Lacks>) -> Result<Result<T, Met>, Refusal> {
    match found {
        Ok(found) => Ok(Ok(found)),
        Err(Lacks::Met(met)) => Ok(Err(met)),
        Err(Lacks::Failed(refusal)) => Err(refusal),
    }
}

/// What the record of a state on the way says.
#[derive(Debug, Clone)]
enum Says {
    Landing(Landed),
    Other(Other),
    /// The state leads from no record.
    Nothing,
}

impl Says {
    fn files(&self) -> &[FileLanded] {
        match self {
            Says::Landing(landed) => &landed.files,
            Says::Other(other) => &other.files,
            Says::Nothing => &[],
        }
    }

    /// Returns what it gives for the SHA-256 of the record before it: `None` where it says
    /// nothing of that.
    fn before(&self) -> Option<Option<[u8; 32]>> {
        match self {
            Says::Landing(landed) => Some(landed.base_statement),
            Says::Other(other) => other.base_statement,
            Says::Nothing => None,
        }
    }

    fn base(&self) -> Option<&str> {
        match self {
            Says::Landing(landed) => Some(&landed.base),
            Says::Other(other) => other.base.as_deref(),
            Says::Nothing => None,
        }
    }
}

/// A state on the way, whose record is the one that the record after it gives.
#[derive(Debug, Clone)]
struct Step {
    state: String,
    /// What its snapshot replaces.
    replaced: Option<String>,
    statement: Option<Vec<u8>>,
    /// What its record says, or why it holds nothing.
    says: Result<Says, Met>,
}

/// Where the walk ended.
#[derive(Debug, Clone)]
enum End {
    /// What stands further back is held by nothing, for this.
    Broken(Met),
    /// At the state that the project's first landing went over.
    BeneathTheFirst(String),
    /// At an act whose record does not give the one before it.
    Behind { state: String, act: Option<String> },
}

/// Where a state stands on the way.
enum Reached {
    On(usize),
    /// At the state beneath the project's first landing, or before it.
    Beneath,
}

/// The words of a record by their addresses, as one signed act put them there.
type Words = Vec<(String, u64, Vec<Vec<u8>>)>;

/// A project, read in one go.
pub struct Project<'r, 'b> {
    reader: &'r Reader<'b>,
    trees: Trees<'b>,
    tree: Tree,
    /// The states that the board says lead to the current one, the first one first.
    honored: Vec<String>,
    /// The first of them that a landing made, by the board's word: looked for once.
    first_landing: Option<Option<usize>>,
    /// Whether a change has landed.
    landed: bool,
    way: Vec<Step>,
    end: Option<End>,
    links: HashMap<String, Result<LinkRead, Met>>,
    records: HashMap<String, Rc<Vec<Result<Words, Met>>>>,
    states: HashMap<String, Rc<Found>>,
    _go: Go<'r, 'b>,
}

fn unit_of(slot: &[LinkSpan]) -> Option<String> {
    match slot {
        [one] if one.is_unit() => Some(one.start.clone()),
        _ => None,
    }
}

fn does_not_hold(state: &str, why: RecordFault) -> Met {
    Met::RecordDoesNotHold { state: state.to_string(), why }
}

fn misread(misread: Misread) -> RecordFault {
    match misread {
        Misread::LaterForm(form) => RecordFault::LaterForm(form),
        misspelt => RecordFault::Misspelt(misspelt.to_string()),
    }
}

/// Returns what the statement `bytes` says, `landing` whether the board's row says that its
/// act was one.
fn says(bytes: &[u8], landing: bool) -> Result<Says, RecordFault> {
    if landing || says_landing(bytes) { Landed::of(bytes).map(Says::Landing) } else { Other::of(bytes).map(Says::Other) }.map_err(misread)
}

impl<'b> Reader<'b> {
    /// Returns the project at `tree`, whose files, states and seals can then be asked about.
    ///
    /// **Cost.** The project's states by two listings, the act that made the current state
    /// whole, and, where that is no landing, the statements of the states before it, one
    /// request for each 4,096.
    ///
    /// # Errors
    ///
    /// What fails of a read; and as [`Trees::current`] where `tree` is no project that the
    /// reader may read, or has no state.
    pub fn project(&self, tree: &str) -> Result<Project<'_, 'b>, Refusal> {
        let go = self.one_go();
        let mut trees = Trees::new(self.door().board, self.door().token);
        // Within one reading nothing is asked for a second time by this either.
        if let Some(answered) = self.door().answered() {
            trees = trees.in_one_reading(answered);
        }
        let (tree, honored) = trees.honored(tree)?;
        let mut project = Project {
            reader: self,
            trees,
            tree,
            honored,
            first_landing: None,
            landed: true,
            way: Vec::new(),
            end: None,
            links: HashMap::new(),
            records: HashMap::new(),
            states: HashMap::new(),
            _go: go,
        };
        match met(project.begin())? {
            Ok(Some(step)) => project.way.push(step),
            Ok(None) => project.landed = false,
            Err(met) => project.end = Some(End::Broken(met)),
        }
        Ok(project)
    }
}

impl Project<'_, '_> {
    /// Returns the project's current state, by the board's word.
    pub fn current(&self) -> &str {
        self.honored.last().map_or("", String::as_str)
    }

    /// Returns the project's first state, by the board's word.
    pub fn first(&self) -> Option<&str> {
        self.honored.first().map(String::as_str)
    }

    /// Returns whether a change has landed in the project, by the board's word.
    pub fn has_landed(&self) -> bool {
        self.landed
    }

    fn newest(&self) -> Option<&'static str> {
        self.landed.then_some(NEWEST_HELD_BY_NOTHING)
    }

    fn told(&self, met: Met) -> super::word::NotDeterminable {
        met.told(self.reader.door().token.is_some())
    }

    // ── the walk ──────────────────────────────────────────────────────

    /// Reads the current state by its own act, `None` where nothing has landed.
    fn begin(&mut self) -> Result<Option<Step>, Lacks> {
        let current = self.current().to_string();
        let judged = self.reader.word_of(&current)?;
        if let Word::Signed(signed) = &judged.word {
            if let Covers::Landing { landing, .. } = &signed.covers {
                if landing.state != current {
                    return Err(Met::ServedOtherwise(current).into());
                }
                let statement = landing.statement().map(<[u8]>::to_vec);
                return self.step(current, Some(landing.replaced.clone()), statement, true).map(Some);
            }
        }
        if self.first_landing()?.is_none() {
            return Ok(None);
        }
        let link = self.link_signed(&current)?;
        let statement = match content(&link.from).and_then(|words| words.into_iter().next()) {
            Some(first) => Some(self.first_went_out(&StoredIspan { width: 1, ..first })?),
            None => None,
        };
        self.step(current, link.replaces, statement, false).map(Some)
    }

    /// Returns a state on the way, its record held to what the state itself replaces.
    fn step(&self, state: String, replaced: Option<String>, statement: Option<Vec<u8>>, landing: bool) -> Result<Step, Lacks> {
        let said = match &statement {
            Some(bytes) => says(bytes, landing),
            None if landing => Err(RecordFault::Misspelt("it does not begin with a word of its own, or the state leads from another".to_string())),
            None => Ok(Says::Nothing),
        };
        let mut says = said.map_err(|why| does_not_hold(&state, why));
        if let Ok(said) = &says {
            let before = said.before();
            if before.is_some() && said.base() != replaced.as_deref() {
                says = Err(does_not_hold(&state, RecordFault::BaseIsNotTheReplaced { base: said.base().map(str::to_string), replaced: replaced.clone() }));
            } else if let (Some(None), Some(beneath)) = (before, &replaced) {
                let link = self.reader.door().links(std::slice::from_ref(beneath))?.pop().flatten();
                if link.is_none_or(|link| !link.from.is_empty()) {
                    says = Err(does_not_hold(&state, RecordFault::SaysNoneBeneath { beneath: beneath.clone() }));
                }
            }
        }
        Ok(Step { state, replaced, statement, says })
    }

    /// Returns which of the states that lead to the current one is the first that a landing
    /// made: its record says so, or where that does not read its row does.
    fn first_landing(&mut self) -> Result<Option<usize>, Lacks> {
        if let Some(first) = self.first_landing {
            return Ok(first);
        }
        let tree = self.tree.address.clone();
        let honored = self.honored.clone();
        let mut first = None;
        for (index, (at, says)) in self.trees.landings_among(&tree, &honored)?.into_iter().enumerate() {
            let landing = match (says, at) {
                (Some(says), _) => says,
                // One that nobody can tell is taken for one: then less is told, and nothing
                // wrong.
                (None, None) => true,
                (None, Some(at)) => match self.reader.door().row(at) {
                    Ok(row) => row["op"] == "land" || (row["op"].is_null() && row["link"].is_null()),
                    Err(Stop::Met(_)) => true,
                    Err(halt) => return Err(halt.into()),
                },
            };
            if landing {
                first = Some(index);
                break;
            }
        }
        self.first_landing = Some(first);
        Ok(first)
    }

    /// Goes one state further back, and returns whether there was one.
    ///
    /// **Cost.** Two requests, whatever that state changed.
    fn goes_back(&mut self) -> Result<bool, Refusal> {
        if self.end.is_some() {
            return Ok(false);
        }
        match met(self.further())? {
            Ok(Ok(step)) => self.way.push(step),
            Ok(Err(end)) => self.end = Some(end),
            Err(met) => self.end = Some(End::Broken(met)),
        }
        Ok(self.end.is_none())
    }

    /// Reads the state before the last one on the way, or says where the way ends.
    fn further(&mut self) -> Result<Result<Step, End>, Lacks> {
        let Some(last) = self.way.last().cloned() else { return Err(Met::NotInTheLine(self.current().to_string()).into()) };
        let said = last.says?;
        let Some(hash) = said.before() else {
            let act = if let Says::Other(other) = &said { other.act.clone() } else { None };
            return Ok(Err(End::Behind { state: last.state, act }));
        };
        let Some(before) = last.replaced else { return Err(does_not_hold(&last.state, RecordFault::BaseIsNotTheReplaced { base: said.base().map(str::to_string), replaced: None }).into()) };
        let gone = || does_not_hold(&before, RecordFault::NoSnapshot);
        // A link's number rises with each that is written, so a way back ends.
        let (home, number) = home_of(&before).filter(|(home, _)| *home == self.tree.address).ok_or_else(gone)?;
        if order(&before, &last.state) != Ordering::Less {
            return Err(gone().into());
        }
        let companion = format!("{home}.0.2.{}", number.checked_add(1).ok_or_else(gone)?);
        let door = self.reader.door();
        let mut pair = door.links(&[before.clone(), companion])?.into_iter();
        let link = pair.next().flatten().filter(|link| link.typed_exactly(T_SNAPSHOT)).ok_or_else(gone)?;
        let replaced = pair.next().flatten().filter(|next| next.at == link.at && next.typed_exactly(T_REPLACES) && unit_of(&next.from).as_ref() == Some(&before)).and_then(|next| unit_of(&next.to));
        let statement = match content(&link.from).and_then(|words| words.into_iter().next()) {
            // A record's statement is its first value, and a state leads from that one first.
            Some(first) if first.first == 1 => door.by_address(&[Stretch { prefix: first.chain, first: 1, width: 1, place: 0 }])?.pop().flatten(),
            _ => None,
        };
        // That a record which says «none» meets none was looked at as it was read.
        if let Some(hash) = hash {
            match &statement {
                None => return Err(does_not_hold(&before, RecordFault::NoneThere).into()),
                Some(bytes) if sha256(bytes) != hash => return Err(does_not_hold(&before, RecordFault::AnotherThanRecorded { by: last.state }).into()),
                Some(_) => {}
            }
        }
        let step = self.step(before.clone(), replaced, statement, false)?;
        if !matches!(step.says, Ok(Says::Other(_) | Says::Nothing)) {
            return Ok(Ok(step));
        }
        // An act that is no landing: does one stand further back?
        let at = self.honored.iter().position(|state| *state == before).ok_or_else(|| Met::ServedOtherwise(before.clone()))?;
        Ok(match self.first_landing()? {
            Some(first) if first < at => Ok(step),
            _ => Err(End::BeneathTheFirst(before)),
        })
    }

    /// Finds where `state` stands on the way, and walks as far.
    fn reach(&mut self, state: &str) -> Result<Reached, Lacks> {
        let mut at = 0;
        loop {
            if let Some(step) = self.way.get(at) {
                if step.state == state {
                    return Ok(Reached::On(at));
                }
                at += 1;
            } else if !self.goes_back()? {
                break;
            }
        }
        let place = |one: &str| self.honored.iter().position(|honored| honored == one);
        Err(match (&self.end, place(state)) {
            (_, None) => Met::NotInTheLine(state.to_string()),
            (Some(End::BeneathTheFirst(beneath)), Some(asked)) if place(beneath).is_some_and(|beneath| asked <= beneath) => return Ok(Reached::Beneath),
            (Some(End::Broken(met)), _) => met.clone(),
            (Some(End::Behind { state, act }), _) => Met::BehindAnAct { path: None, state: state.clone(), act: act.clone() },
            _ => Met::NotInTheLine(state.to_string()),
        }
        .into())
    }

    /// Finds the newest record that names `path`, from the state at `from` on the way back:
    /// its place there and what it says; `None` where none does as far as the state beneath
    /// the first landing.
    fn names(&mut self, path: &str, from: usize) -> Result<Option<(usize, FileLanded)>, Lacks> {
        let mut at = from;
        loop {
            while at >= self.way.len() {
                if !self.goes_back()? {
                    return match self.end.clone() {
                        Some(End::BeneathTheFirst(_)) => Ok(None),
                        Some(End::Behind { state, act }) => Err(Met::BehindAnAct { path: Some(path.to_string()), state, act }.into()),
                        Some(End::Broken(met)) => Err(met.into()),
                        None => Err(Met::NotInTheLine(path.to_string()).into()),
                    };
                }
            }
            let files = self.way[at].says.as_ref().map_err(Clone::clone)?.files();
            if let Ok(found) = files.binary_search_by(|file| file.path.as_bytes().cmp(path.as_bytes())) {
                return Ok(Some((at, files[found].clone())));
            }
            at += 1;
        }
    }

    // ── what reads signed by its own act ──────────────────────────────

    /// Reads the links at `addresses`, each with the one behind it, ahead of their being
    /// asked about, in lists.
    fn ahead(&self, addresses: &[String]) -> Result<(), Lacks> {
        let with_the_next = addresses.iter().flat_map(|address| {
            let next = home_of(address).map(|(home, number)| format!("{home}.0.2.{}", number.saturating_add(1)));
            std::iter::once(address.clone()).chain(next)
        });
        let wanted: Vec<String> = with_the_next.collect::<BTreeSet<_>>().into_iter().collect();
        self.reader.door().links(&wanted)?;
        Ok(())
    }

    /// Returns the link at `address` of the project as the act that wrote it covers it, and
    /// holds to it what this project's reader of states goes by.
    fn link_signed(&mut self, address: &str) -> Result<LinkRead, Lacks> {
        if let Some(read) = self.links.get(address) {
            return Ok(read.clone()?);
        }
        let judged = self.reader.word_of(address)?;
        let held = self.trees.link_held(&self.tree.address.clone(), address)?;
        let read = covered_link(address, judged).and_then(|read| {
            let as_held = |held: &LinkValue| (&held.from, &held.to, &held.ty) == (&read.from, &read.to, &read.ty);
            if held.as_ref().is_some_and(as_held) { Ok(read) } else { Err(Met::ServedOtherwise(address.to_string())) }
        });
        self.links.insert(address.to_string(), read.clone());
        Ok(read?)
    }

    /// Returns the bytes of `words` as the signed act gives them that first put them out.
    ///
    /// **Cost.** Once for each document: its versions, and each of them read whole.
    fn first_went_out(&mut self, words: &StoredIspan) -> Result<Vec<u8>, Lacks> {
        let at = || format!("{}.{}", words.chain, words.first);
        let document = document_of(&words.chain).ok_or_else(|| Met::ServedOtherwise(at()))?;
        let acts = match self.records.get(&document) {
            Some(acts) => acts.clone(),
            None => {
                let acts = Rc::new(self.acts_of(&document)?);
                self.records.insert(document, acts.clone());
                acts
            }
        };
        let mut bytes = Vec::new();
        let mut number = words.first;
        while number < words.reach() {
            let holds = |(chain, first, values): &(String, u64, Vec<Vec<u8>>)| (*chain == words.chain).then(|| number.checked_sub(*first))?.and_then(|into| values.get(usize::try_from(into).ok()?..)).filter(|values| !values.is_empty()).map(<[Vec<u8>]>::to_vec);
            let found = acts.iter().filter_map(|act| act.as_ref().ok()).flatten().find_map(holds);
            let Some(values) = found else {
                // One of its versions does not read signed, and may have brought them.
                let unsigned = acts.iter().find_map(|act| act.as_ref().err());
                return Err(unsigned.cloned().unwrap_or_else(|| Met::ServedOtherwise(at())).into());
            };
            for value in values.iter().take(usize::try_from(words.reach() - number).unwrap_or(usize::MAX)) {
                bytes.extend_from_slice(value);
                number += 1;
            }
        }
        Ok(bytes)
    }

    /// Reads what each version of `document` put there, the oldest first.
    fn acts_of(&self, document: &str) -> Result<Vec<Result<Words, Met>>, Lacks> {
        let mut versions = state::versions(self.reader.door(), document)?;
        versions.sort_by_key(|(_, meta)| meta.at);
        let mut acts = Vec::with_capacity(versions.len());
        for (version, _) in versions {
            let judged = self.reader.word_of(&version)?;
            acts.push(match judged.word {
                Word::Signed(signed) => {
                    let places = match &signed.covers {
                        Covers::Publication(publication) => publication.places.as_slice(),
                        Covers::Landing { landing, .. } => landing.versions.iter().find(|one| one.version == version).map_or(&[][..], |one| one.places.as_slice()),
                        Covers::Link(_) => &[],
                    };
                    let words = places.iter().filter_map(|place| if let Place::Words { chain, first, values, .. } = place { Some((chain.clone(), *first, values.clone())) } else { None });
                    Ok(words.collect())
                }
                word => Err(Met::NotSigned { address: version, word: Box::new(word) }),
            });
        }
        Ok(acts)
    }

    /// Reads a state as the board serves it. One that is broken, or kept back in a part, is
    /// told as such, and no word on anybody.
    fn state_at(&mut self, state: &str) -> Result<Rc<Found>, Lacks> {
        if let Some(found) = self.states.get(state) {
            return Ok(found.clone());
        }
        let found = Rc::new(self.trees.at_address(state).map_err(|refusal| match refusal {
            failed @ (Refusal::Halt(_) | Refusal::SessionEnded) => Lacks::Failed(failed),
            refusal => Lacks::Met(Met::StateNotRead { state: state.to_string(), why: refusal.to_string() }),
        })?);
        self.states.insert(state.to_string(), found.clone());
        Ok(found)
    }

    /// Holds the name that the link at `address` gives to the words that first went out.
    fn name_signed(&mut self, address: &str, state: &State) -> Result<(), Lacks> {
        let read = self.link_signed(address)?;
        let value = LinkValue { from: read.from, to: read.to, ty: read.ty, at: None, time: None, retracted_at: None };
        let (words, target) = match Link::of(&value) {
            Some(Link::Path { words, .. }) => (words, Vec::new()),
            Some(Link::Symlink { words, target }) => (words, target),
            _ => return Ok(()),
        };
        let mut texts = [Vec::new(), Vec::new()];
        for (text, words) in texts.iter_mut().zip([&words, &target]) {
            for run in words {
                text.extend(self.first_went_out(run)?);
            }
        }
        let same = match state.names().by_link(address) {
            Some(Entry::File(file)) => file.path.as_bytes() == texts[0],
            Some(Entry::Symlink(symlink)) => symlink.path.as_bytes() == texts[0] && symlink.target == texts[1],
            None => false,
        };
        if same { Ok(()) } else { Err(Met::ServedOtherwise(address.to_string()).into()) }
    }

    /// Holds the state `found` to signatures as far as `file` (CHANGE-SETS-1487): its
    /// snapshot and its record, each piece on the way to the file, each name that such a
    /// piece names, and the words of the path.
    fn signed_as_far(&mut self, found: &Found, file: &File) -> Result<(), Lacks> {
        let state = &found.state;
        let namers = state.namers();
        let mut named_by: BTreeMap<&str, &str> = BTreeMap::new();
        for (namer, names) in namers {
            for name in names {
                named_by.entry(name).or_insert(namer);
            }
        }
        let mut way: BTreeSet<String> = BTreeSet::from([state.snapshot().to_string()]);
        for end in [Some(&file.link), file.version.as_ref(), file.executable.as_ref()].into_iter().flatten() {
            let mut at = end.as_str();
            while let Some(namer) = named_by.get(at).filter(|namer| !way.contains(**namer)) {
                way.insert(namer.to_string());
                at = namer;
            }
        }
        let names = way.iter().filter_map(|piece| namers.get(piece)).flatten().filter(|name| home_of(name).is_some() && !namers.contains_key(*name));
        let names: BTreeSet<String> = names.cloned().collect();
        self.ahead(&way.iter().chain(&names).cloned().collect::<Vec<_>>())?;
        for link in way.iter().chain(&names) {
            self.link_signed(link)?;
        }
        self.name_signed(&file.link, state)?;
        let snapshot = self.link_signed(state.snapshot())?;
        if let Some(first) = content(&snapshot.from).and_then(|words| words.into_iter().next()) {
            self.first_went_out(&StoredIspan { width: 1, ..first })?;
        }
        Ok(())
    }

    // ── files ─────────────────────────────────────────────────────────

    /// Returns the word of each file at `paths` in `state`, the current one where that is
    /// `None`.
    ///
    /// **Cost.** The state by lists; for each file the act that made its version, and its
    /// bytes, many to a request; two requests for each state on the way back to the oldest
    /// record that is asked for, once for all of `paths`; and for a file that no record
    /// names what the state beneath the first landing has to show of it.
    ///
    /// # Errors
    ///
    /// What fails of a read: then there is no word on any of them. A state that the board
    /// serves and that is none is no failure: each file of it is *not determinable here*.
    pub fn files<S: AsRef<str>>(&mut self, state: Option<&str>, paths: &[S]) -> Result<Files, Refusal> {
        let state = state.unwrap_or(self.current()).to_string();
        let found = match met(self.state_at(&state))? {
            Ok(found) => found,
            Err(why) => {
                let none = |path: &S| FileWord { path: path.as_ref().to_string(), version: None, word: Word::NotDeterminable(self.told(why.clone())), held: Held::Not };
                let files = paths.iter().map(none).collect();
                return Ok(Files { project: self.tree.address.clone(), current: self.current().to_string(), state, newest: self.newest(), files });
            }
        };
        let mut files = Vec::with_capacity(paths.len());
        // The files that are held to a record, for the one read of their bytes.
        let mut held: Vec<(usize, File, usize, FileLanded)> = Vec::new();
        for (index, path) in paths.iter().enumerate() {
            let path = path.as_ref().to_string();
            let file = match found.state.names().at(&path) {
                Some(Entry::File(file)) => Some(file.clone()),
                _ => None,
            };
            let version = file.as_ref().and_then(|file| file.version.clone());
            let (word, by) = match &file {
                None => (Word::NotDeterminable(self.told(Met::NoFile { state: state.clone(), path: path.clone() })), Held::Not),
                Some(file) => match met(self.file(&state, &found, file))? {
                    Ok((word, by, record)) => {
                        held.extend(record.map(|(at, says)| (index, file.clone(), at, says)));
                        (word, by)
                    }
                    Err(met) => (Word::NotDeterminable(self.told(met)), Held::Not),
                },
            };
            files.push(FileWord { path, version, word, held: by });
        }
        let read: Vec<&File> = held.iter().map(|(_, file, ..)| file).collect();
        let mut hashes: Vec<Result<[u8; 32], Met>> = Vec::with_capacity(read.len());
        let mut stored = Vec::new();
        let unread = |file: &File, why: String| Met::TextNotRead { version: file.version.clone().unwrap_or_default(), why };
        self.trees.each_file(&read, MAX_FILE_BYTES, |index, came| {
            hashes.push(match came.read {
                FileRead::Whole(bytes) => Ok(sha256(&bytes)),
                FileRead::Stored { .. } => {
                    stored.push(index);
                    Ok([0; 32])
                }
                FileRead::Refused(refusal) => Err(unread(read[index], refusal.to_string())),
                FileRead::Short(_) => Err(unread(read[index], "a stretch of it did not come".to_string())),
                FileRead::Unknown(_) => Err(unread(read[index], "it holds something of a kind that this build does not know".to_string())),
            });
            Ok::<(), Refusal>(())
        })?;
        for index in stored {
            hashes[index] = match self.trees.bytes(&found, &read[index].path, MAX_FILE_BYTES) {
                Ok(file) => Ok(sha256(&file.bytes)),
                Err(refusal @ (Refusal::Halt(_) | Refusal::SessionEnded)) => return Err(refusal),
                Err(refusal) => Err(unread(read[index], refusal.to_string())),
            };
        }
        for ((index, file, at, says), hash) in held.iter().zip(hashes) {
            let by = self.way[*at].state.clone();
            let differs = match (says.now, hash) {
                (None, _) => Err(vec![FileDiffers::TakenOut]),
                (Some(_), Err(met)) => {
                    (files[*index].word, files[*index].held) = (Word::NotDeterminable(self.told(met)), Held::Not);
                    continue;
                }
                (Some(now), Ok(hash)) => {
                    let differs: Vec<FileDiffers> = [(hash != now.sha256, FileDiffers::Bytes), (file.executable.is_some() != now.executable, FileDiffers::Mode)].into_iter().filter_map(|(differs, what)| differs.then_some(what)).collect();
                    if differs.is_empty() { Ok(hash) } else { Err(differs) }
                }
            };
            match differs {
                Err(differs) => (files[*index].word, files[*index].held) = (Word::NotDeterminable(self.told(Met::NotAsRecorded { path: file.path.clone(), by, differs })), Held::Not),
                Ok(sha256) => {
                    let beneath = self.beneath(&file.path, *at, says)?;
                    let nothing_kept = self.way[..=*at].iter().filter(|step| matches!(&step.says, Ok(Says::Landing(landed)) if landed.base_held == BaseHeld::NothingKept)).map(|step| step.state.clone()).collect();
                    files[*index].held = Held::ByRecord(Box::new(ByRecord { state: by, sha256, beneath, nothing_kept }));
                }
            }
        }
        Ok(Files { project: self.tree.address.clone(), current: self.current().to_string(), state, newest: self.newest(), files })
    }

    /// Returns the word of `file`, which `state` holds, by the act that made its version, and
    /// the record that it has to be held to, where there is one.
    #[allow(clippy::type_complexity)]
    fn file(&mut self, state: &str, found: &Found, file: &File) -> Result<(Word, Held, Option<(usize, FileLanded)>), Lacks> {
        let Some(version) = &file.version else { return Err(Met::NothingPinned(self.tree.address.clone()).into()) };
        let word = self.reader.word_of(version)?.word;
        if !matches!(word, Word::Signed(_)) {
            return Ok((word, Held::Not, None));
        }
        if !self.landed {
            return Ok((word, Held::NothingLanded, None));
        }
        let named = match self.reach(state)? {
            Reached::On(at) => self.names(&file.path, at)?,
            Reached::Beneath => {
                self.signed_as_far(found, file)?;
                return Ok((word, Held::NoRecord { beneath: state.to_string() }, None));
            }
        };
        if let Some(named) = named {
            return Ok((word, Held::Not, Some(named)));
        }
        let Some(End::BeneathTheFirst(beneath)) = self.end.clone() else { return Err(Met::NotInTheLine(state.to_string()).into()) };
        let under = self.state_at(&beneath)?;
        let there = match under.state.names().at(&file.path) {
            Some(Entry::File(there)) => Some(there.clone()),
            _ => None,
        };
        match there {
            Some(there) if there.version == file.version && there.executable.is_some() == file.executable.is_some() => {
                self.signed_as_far(&under, &there)?;
                Ok((word, Held::NoRecord { beneath }, None))
            }
            there => Err(Met::NoRecordNames { path: file.path.clone(), beneath, there: there.and_then(|there| there.version) }.into()),
        }
    }

    /// Returns how the text beneath a file was held, by the record at `at` and, as long as
    /// each says that it was held to an older one, by those.
    fn beneath(&mut self, path: &str, at: usize, says: &FileLanded) -> Result<Vec<Under>, Refusal> {
        let (mut under, mut at, mut says) = (Vec::new(), at, says.beneath);
        loop {
            let step = &self.way[at];
            under.push(Under { state: step.state.clone(), landing: matches!(step.says, Ok(Says::Landing(_))), says, older_not_told: None });
            if says != Some(Beneath::Recorded) {
                return Ok(under);
            }
            let older = met(self.names(path, at + 1))?;
            let why = match older {
                Ok(Some((older, named))) => {
                    (at, says) = (older, named.beneath);
                    continue;
                }
                Ok(None) => {
                    let beneath = if let Some(End::BeneathTheFirst(beneath)) = &self.end { beneath.clone() } else { String::new() };
                    Met::NoRecordNames { path: path.to_string(), beneath, there: None }
                }
                Err(met) => met,
            };
            if let Some(last) = under.last_mut() {
                last.older_not_told = Some(Box::new(why));
            }
            return Ok(under);
        }
    }

    /// Returns the file that the newest record which names `path` gives there, as far back as
    /// the state beneath the project's first landing. The inner `None` says that the record has
    /// the path taken out; the outer one that no record names it, or that nothing has landed.
    ///
    /// **Cost.** Two requests for each state on the way.
    ///
    /// # Errors
    ///
    /// The inner one is why it cannot be told; the outer one a read that failed.
    #[allow(clippy::type_complexity)]
    pub(crate) fn recorded(&mut self, path: &str) -> Result<Result<Option<Option<FileNow>>, Met>, Refusal> {
        if !self.landed {
            return Ok(Ok(None));
        }
        let current = self.current().to_string();
        let named = self.reach(&current).and_then(|reached| match reached {
            Reached::On(at) => self.names(path, at),
            Reached::Beneath => Ok(None),
        });
        Ok(met(named)?.map(|named| named.map(|(_, says)| says.now)))
    }

    // ── a whole state ─────────────────────────────────────────────────

    /// Returns whether `state`, the current one where that is `None`, holds a path otherwise
    /// than the state before it, and the record of the act that made it does not say so
    /// (CHANGE-SETS-1500).
    ///
    /// **Cost.** Both states by lists, and the act of each piece and each name of theirs.
    ///
    /// # Errors
    ///
    /// As [`Project::files`].
    pub fn whole(&mut self, state: Option<&str>) -> Result<Whole, Refusal> {
        let state = state.unwrap_or(self.current()).to_string();
        let newest = self.newest();
        if !self.landed {
            return Ok(Whole { state, before: None, answer: Compared::NotAsked, newest });
        }
        let (before, answer) = match met(self.reach(&state))? {
            Ok(Reached::Beneath) => (None, Compared::NotAsked),
            Err(met) => (None, self.not_told(met, Vec::new())),
            Ok(Reached::On(at)) => {
                let Step { replaced, says, .. } = self.way[at].clone();
                let answer = match (&replaced, says) {
                    (_, Err(met)) => self.not_told(met, Vec::new()),
                    (None, Ok(_)) => self.not_told(does_not_hold(&state, RecordFault::BaseIsNotTheReplaced { base: None, replaced: None }), Vec::new()),
                    (Some(before), Ok(says)) => self.compared(before, &state, says.files())?,
                };
                (replaced, answer)
            }
        };
        Ok(Whole { state, before, answer, newest })
    }

    fn not_told(&self, met: Met, not_signed: Vec<(String, Met)>) -> Compared {
        Compared::NotDeterminable { why: Box::new(self.told(met)), not_signed }
    }

    /// Compares two states, of which `files` is what the record of the later one names.
    fn compared(&mut self, before: &str, state: &str, files: &[FileLanded]) -> Result<Compared, Refusal> {
        let (earlier, later) = match (met(self.state_at(before))?, met(self.state_at(state))?) {
            (Ok(earlier), Ok(later)) => (earlier, later),
            (Err(why), _) | (_, Err(why)) => return Ok(self.not_told(why, Vec::new())),
        };
        let mut not_signed: Vec<(String, Met)> = Vec::new();
        for found in [&earlier, &later] {
            let namers = found.state.namers();
            let links: BTreeSet<String> = namers.keys().chain(namers.values().flatten()).filter(|name| home_of(name).is_some()).cloned().collect();
            if let Err(lacks) = met(self.ahead(&links.iter().cloned().collect::<Vec<_>>()))? {
                not_signed.push((found.state.snapshot().to_string(), lacks));
            }
            for link in links.iter().filter(|link| !not_signed.iter().any(|(held, _)| held == *link)).collect::<Vec<_>>() {
                let read = if namers.contains_key(link) { self.link_signed(link).map(drop) } else { self.name_signed(link, &found.state) };
                if let Err(why) = met(read)? {
                    not_signed.push((link.clone(), why));
                }
            }
        }
        let said = |path: &str| files.iter().any(|file| file.path == path && file.now.is_some() == later.state.names().at(path).is_some());
        let difference = earlier.state.difference(&later.state);
        let touched = difference.added.iter().chain(&difference.removed).chain(difference.changed.iter().flat_map(|change| [&change.before, &change.after]));
        let unsaid: BTreeSet<String> = touched.filter(|entry| matches!(entry, Entry::Symlink(_)) || !said(entry.path())).map(|entry| entry.path().to_string()).collect();
        if !unsaid.is_empty() {
            return Ok(self.not_told(Met::Unsaid { state: state.to_string(), paths: unsaid.into_iter().collect() }, not_signed));
        }
        Ok(match not_signed.first() {
            Some((_, why)) => self.not_told(why.clone(), not_signed.clone()),
            None => Compared::NothingUnsaid,
        })
    }

    // ── a seal ────────────────────────────────────────────────────────

    /// Returns which seal the landing brought in that made `state`, the current one where
    /// that is `None`.
    ///
    /// **Cost.** The landing whole; two requests for each state on the way to it; and the
    /// seal with the files of the state beneath it, as whoever judges it reads them.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub fn seal(&mut self, state: Option<&str>) -> Result<SealOf, Refusal> {
        let state = state.unwrap_or(self.current()).to_string();
        let newest = (state == self.current()).then_some(NEWEST_HELD_BY_NOTHING);
        let answer = match met(self.seal_of(&state))? {
            Ok(seal) => seal,
            Err(met) => Seal::NotDeterminable(self.told(met)),
        };
        Ok(SealOf { state, answer, newest })
    }

    fn seal_of(&mut self, state: &str) -> Result<Seal, Lacks> {
        if !self.landed {
            return Ok(Seal::NoLanding);
        }
        let Reached::On(at) = self.reach(state)? else { return Ok(Seal::NoLanding) };
        let Step { statement, says, .. } = self.way[at].clone();
        let judged = self.reader.word_of(state)?;
        let landing = match judged.word {
            Word::Signed(signed) => match signed.covers {
                Covers::Landing { landing, .. } => landing,
                _ => return Ok(Seal::NoLanding),
            },
            word => return Err(Met::NotSigned { address: state.to_string(), word: Box::new(word) }.into()),
        };
        // The record that the walk came to is the one that this landing signed.
        if landing.state != state || landing.statement() != statement.as_deref() {
            return Err(Met::ServedOtherwise(state.to_string()).into());
        }
        let seals: Vec<String> = landing.sealed().map(|link| unit_of(&link.to).unwrap_or_default()).collect();
        let [seal] = seals.as_slice() else { return Ok(Seal::Two(seals)) };
        let seal = seal.clone();
        let recorded = match says {
            Ok(Says::Landing(landed)) => crate::hex::encode(&landed.read),
            Err(Met::RecordDoesNotHold { why: why @ (RecordFault::Misspelt(_) | RecordFault::LaterForm(_)), .. }) => return Ok(Seal::NotCompared { seal, why: NotCompared::Record(why) }),
            Err(met) => return Err(met.into()),
            Ok(_) => return Ok(Seal::NoLanding),
        };
        let none = |why: String| Ok(Seal::NotCompared { seal: seal.clone(), why: NotCompared::NoDigest(why) });
        let read = match sealed::read(&self.trees, &seal) {
            Ok(Ok(sealed)) => sealed::look(&mut self.trees, &sealed),
            Ok(Err(no)) => return none(no_seal(&no)),
            Err(refusal) => Err(refusal),
        };
        match read {
            Ok(Ok((_, look))) if look.digest == recorded => Ok(Seal::TheSame { seal, digest: recorded }),
            Ok(Ok((_, look))) => Ok(Seal::Another { seal, recorded, served: look.digest }),
            Ok(Err(no)) => none(no_seal(&no)),
            Err(refusal @ (Refusal::Halt(_) | Refusal::SessionEnded)) => Err(refusal.into()),
            Err(refusal) => none(refusal.to_string()),
        }
    }

    // ── what follows a state that was kept ────────────────────────────

    /// Returns whether each state behind `kept` as far as the current one reads *signed*,
    /// has a record that gives the SHA-256 of the one before it, and holds nothing that its
    /// record does not name. `statement` is the SHA-256 of the kept state's own, as it was
    /// kept.
    ///
    /// **Cost.** For each such state its act whole, and that of each piece and each name.
    ///
    /// # Errors
    ///
    /// As [`Project::files`].
    pub fn follows(&mut self, kept: &str, statement: Option<[u8; 32]>) -> Result<Follows, Refusal> {
        let mut follows = Follows { stopped_by: None, not_compared: Vec::new() };
        let Some(from) = self.honored.iter().position(|state| state == kept) else {
            follows.stopped_by = Some((kept.to_string(), Met::NotInTheLine(kept.to_string())));
            return Ok(follows);
        };
        let (mut before, mut hash) = (kept.to_string(), statement);
        let behind: Vec<String> = self.honored[from + 1..].to_vec();
        for state in behind {
            let step = match met(self.signed_state(&state, &before, hash))? {
                Ok(step) => step,
                Err(why) => {
                    follows.stopped_by = Some((state, why));
                    return Ok(follows);
                }
            };
            let files = step.says.as_ref().map(|says| says.files().to_vec()).unwrap_or_default();
            match self.compared(&before, &state, &files)? {
                Compared::NotDeterminable { why, .. } if matches!(why.met, Met::Unsaid { .. }) => {
                    follows.stopped_by = Some((state, why.met));
                    return Ok(follows);
                }
                Compared::NotDeterminable { why, .. } => follows.not_compared.push((state.clone(), why.met)),
                Compared::NothingUnsaid | Compared::NotAsked => {}
            }
            (before, hash) = (state, step.statement.as_deref().map(sha256));
        }
        Ok(follows)
    }

    /// Reads `state` by its own act, and holds its record to the state before it.
    fn signed_state(&mut self, state: &str, before: &str, hash: Option<[u8; 32]>) -> Result<Step, Lacks> {
        let judged = self.reader.word_of(state)?;
        let landing = match &judged.word {
            Word::Signed(signed) => match &signed.covers {
                Covers::Landing { landing, .. } if landing.state == state => Some(landing.clone()),
                _ => None,
            },
            _ => None,
        };
        let step = match landing {
            Some(landing) => self.step(state.to_string(), Some(landing.replaced.clone()), landing.statement().map(<[u8]>::to_vec), true)?,
            None => {
                let link = self.link_signed(state)?;
                let statement = match content(&link.from).and_then(|words| words.into_iter().next()) {
                    Some(first) => Some(self.first_went_out(&StoredIspan { width: 1, ..first })?),
                    None => None,
                };
                self.step(state.to_string(), link.replaces, statement, false)?
            }
        };
        let says = step.says.as_ref().map_err(Clone::clone)?;
        if step.replaced.as_deref() != Some(before) {
            return Err(does_not_hold(state, RecordFault::BaseIsNotTheReplaced { base: says.base().map(str::to_string), replaced: step.replaced.clone() }).into());
        }
        if says.before() != Some(hash) {
            return Err(does_not_hold(before, RecordFault::AnotherThanRecorded { by: state.to_string() }).into());
        }
        Ok(step)
    }
}

/// Returns the link at `address` as the signed act `judged` covers it.
fn covered_link(address: &str, judged: Judged) -> Result<LinkRead, Met> {
    let signed = match judged.word {
        Word::Signed(signed) => signed,
        word => return Err(Met::NotSigned { address: address.to_string(), word: Box::new(word) }),
    };
    let found = match signed.covers {
        Covers::Link(link) => Some(link).filter(|link| link.address == address),
        Covers::Publication(publication) => publication.links.into_iter().find(|link| link.address == address),
        Covers::Landing { landing, .. } => landing.links.iter().find(|link| link.address == address).cloned(),
    };
    found.ok_or_else(|| Met::ServedOtherwise(address.to_string()))
}

/// Returns why an address gives no seal, for a person.
fn no_seal(no: &NoSeal) -> String {
    match no {
        NoSeal::NoVersion => "it is no version of a public document".to_string(),
        NoSeal::NoSeal => "it does not say that it is a seal".to_string(),
        NoSeal::Unknown(fault) => fault.to_string(),
    }
}
