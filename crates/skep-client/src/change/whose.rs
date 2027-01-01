//! Whose word counts on a change of a project, and why another's does not.
//!
//! A change lands on the yes of a judge whom the project names. A project names them
//! in one file, whose form the module [`judges`](super::judges) spells; [`Whose::read`]
//! reads it as it stands in one state, and [`Whose::word_of`] tells of an account and a
//! change whether its yes counts, and each reason why not. It writes nothing.
//!
//! **Two whose word counts** (CHANGE-SETS-1186): a judge whom the record names, and
//! the person whose project it is. An agent that owns the project does not count by
//! owning it.
//!
//! **The person** ([`person_of`], CHANGE-SETS-1100) is told by the owner's address
//! alone, and never by a word in the project, which its owner writes. So their word
//! counts whatever the record says, and where there is none. It lets nothing in alone
//! (CHANGE-SETS-1198), and is never taken for a judge's, also where the record names
//! them as one.
//!
//! **A record that counts** (CHANGE-SETS-1206) was brought by a landing on the
//! person's yes, and is word for word the last one that was. What an import, a sync or
//! an undo put there names nobody, so in a project on which nothing has landed no
//! judge counts. [`Brought`] says which it is. It is asked of the records of the
//! states, newest first, until one is met whose landing changed the file:
//!
//! - its statement calls the act a landing;
//! - one link leads from its record to what was sealed for it, no later than the state
//!   itself (CODE-ORGANIZATION-1403);
//! - the person had accepted that seal before the state was made, and nothing that
//!   they have said since, for as long as the state asked about was the newest one,
//!   takes that back.
//!
//! An act on the way that this build does not know, and that changed the file, may have
//! been a landing: then nobody counts.
//!
//! **A yes that does not count** (CHANGE-SETS-1199, CHANGE-SETS-1200): that of the
//! change's maker, of the account that lands it, which is the one that owns the
//! project, and of one beneath or above either; but a judge beneath the person counts
//! on a change of the person's own, and in a project where they land. An account that
//! was given to another party stands beneath its giver no longer. The keys tell that,
//! and nothing at or beneath a space for agents counts as given ([`share::agent_space_of`]).
//!
//! **Nor where one agent stands above both** (CHANGE-SETS-1434): above the judge and the
//! maker, or above the judge and the account that lands. An agent makes the keys of its
//! workers itself, so one program could sign the change and the yes to it. The nearest
//! account above the two tells it, by the addresses alone. Where that is the space that a
//! person keeps for agents, the person hired both, and either may judge the other's work.
//!
//! These hold of a yes alone. A no of a judge, or a word that asks for another seal,
//! counts all the same ([`Word::no_counts`]), since it lets nothing in.
//!
//! **What is not looked at.** Whether a judgment reads signed ([`Signed`],
//! CHANGE-SETS-1250), or the record and the seal that it landed from
//! (CHANGE-SETS-1435); and whether a landing put in place the very record that its seal
//! held ([`AsSealed`]). The module [`sealed`](super::sealed) reads what a seal holds, but
//! nothing here asks it, and the account that lands writes its records itself: so one
//! that owns another's project could name a seal that the person accepted for something
//! else. Whoever lands by this
//! answer has to look at each first.

use std::fmt;

use super::judged::{holding, is_a_link, Holding, NotTold, Of, Signed, Verdict};
use super::judges::{Judges, Met, PATH};
use crate::address::{account_of, parent_account, parse_address};
use crate::board::frames::{self, T_SEALED_FOR};
use crate::board::{AtAnswer, Board, KeySetAnswer};
use crate::halt::Halt;
use crate::share;
use crate::tree::names::Entry;
use crate::tree::read::{Act, Asked, Found, Passed, Reader, Refusal};

/// The most bytes that the record of the judges may have: 128 KiB, some thousands of
/// accounts and files.
pub const MAX_BYTES: u64 = 1 << 17;

/// Returns the person whose project the one owned by `owner` is: that account or,
/// where it lies at or beneath a space for agents, the one that the topmost such space
/// belongs to (CHANGE-SETS-1100).
///
/// Nothing is read. `None` where `owner` is no account's address.
pub fn person_of(owner: &str) -> Option<String> {
    let owner = parse_address(owner).filter(|_| account_of(owner).as_deref() == Some(owner))?;
    Some(share::agent_space_of(&owner).unwrap_or(owner).to_string())
}

/// Whose word counts in one state of a project.
#[derive(Debug, Clone, PartialEq)]
pub struct Whose {
    /// The project.
    pub tree: String,
    /// The state, by its snapshot.
    pub state: String,
    /// The account that owns the project, and so lands in it.
    pub owner: String,
    /// The person whose project it is.
    pub person: String,
    /// The record of the judges; `None` where nothing stands at its path.
    pub record: Option<Record>,
}

/// The record of a project's judges as it stands in one state.
///
/// What it says is given also where it does not count: it is told, and nobody goes by
/// it. Who counts is [`Whose::judges`].
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// What it says, or why it is not read.
    pub says: Result<Judges, Unread>,
    /// How it came to stand there.
    pub brought: Brought,
}

/// Why what stands at the record's path is not read as one.
#[derive(Debug, Clone, PartialEq)]
pub enum Unread {
    /// Its form is none that this build knows whole.
    Unknown(Met),
    /// It is no file that can be read, or is longer than [`MAX_BYTES`].
    NoFile(Box<Refusal>),
}

/// How a record came to stand in a state.
#[derive(Debug, Clone, PartialEq)]
pub enum Brought {
    /// By a landing on the person's yes, the last one that changed it.
    Landed {
        /// The state that the landing made.
        snapshot: String,
        /// What was sealed for it.
        seal: String,
        /// The person's yes to that.
        yes: Box<Holding>,
        /// Whether what was sealed held this very record.
        as_sealed: AsSealed,
    },
    /// By no landing on the person's yes: an import, a sync, an undo, or a landing
    /// that lacks that yes.
    NotLanded {
        /// The newest state whose landing changed the record without the person's yes.
        without_yes: Option<String>,
    },
    /// Another has taken the place of the last one that landed on the person's yes.
    Replaced {
        /// The state that this landing made.
        landed: String,
    },
    /// It is not known: this build does not know what a record or a judgment on the way
    /// says.
    Unknown {
        /// The state that it was met at.
        snapshot: String,
        /// What was met.
        why: String,
    },
    /// By nothing that counts: the project is a private look, on which nothing lands.
    Look,
    /// By nothing that counts: the state never was the project's current one.
    NeverCurrent,
}

/// Whether a landing put in place what its seal held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AsSealed {
    /// It was not looked at.
    NotLookedAt,
}

/// Why no judge counts in a state.
#[derive(Debug, Clone, PartialEq)]
pub enum Nobody {
    /// The project holds no record of its judges.
    NoRecord,
    /// The record is not read whole (CHANGE-SETS-1246).
    Unread(Unread),
    /// The record does not count, by how it came there (CHANGE-SETS-1206).
    NotBrought(Brought),
}

/// What is asked about a change.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Change {
    /// The account that made it.
    pub maker: String,
    /// The makers of the changes that will not land and whose words this one takes in.
    pub takes_words_of: Vec<String>,
    /// Whether it changes the record of the judges and nothing else: it goes in on the
    /// person's yes alone, and no judge's word is asked for or holds it
    /// (CHANGE-SETS-1204).
    pub is_of_the_record_alone: bool,
    /// The position of a landing of it, as of which the keys are read that tell whether an
    /// account was given to another party; `None` for now.
    pub before: Option<u64>,
}

/// What an account's word is on a change.
#[derive(Debug, Clone, PartialEq)]
pub struct Word {
    /// The account.
    pub account: String,
    /// Whose word it is.
    pub is: Is,
    /// Whether a yes of it counts.
    pub yes: Yes,
    /// Whether a no of it counts, or a word that asks for another seal: it keeps the
    /// change out.
    pub no_counts: bool,
}

/// Whose word an account's is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Is {
    /// The person's whose project it is. Their yes is no judge's, and lets in alone
    /// only a change of the record of the judges.
    ThePersons,
    /// A judge's whom the project names.
    AJudges,
    /// Neither: what it says is a comment (CHANGE-SETS-1187).
    Another,
}

/// Whether a yes counts.
#[derive(Debug, Clone, PartialEq)]
pub enum Yes {
    /// It does, as what [`Word::is`] says.
    Counts {
        /// Whether the judgment that gives it reads signed: without that it lets
        /// nothing in.
        signed: Signed,
    },
    /// It does not: every reason, those of who the account is first.
    DoesNot(Vec<WhyNot>),
}

/// Why a yes does not count.
#[derive(Debug, Clone, PartialEq)]
pub enum WhyNot {
    /// The account made the change.
    Maker,
    /// It made a change whose words this one takes in.
    MadeWordsOfIt,
    /// It stands beneath the maker.
    BeneathTheMaker,
    /// It stands above the maker.
    AboveTheMaker,
    /// One agent stands above it and the maker.
    OneAgentAboveItAndTheMaker,
    /// It lands the change.
    Lander,
    /// It stands beneath the account that lands.
    BeneathTheLander,
    /// It stands above the account that lands.
    AboveTheLander,
    /// One agent stands above it and the account that lands.
    OneAgentAboveItAndTheLander,
    /// The change is of the record of the judges alone, on which no judge is asked.
    OfTheRecordAlone,
    /// No judge counts in this state of the project.
    Nobody(Nobody),
    /// The project does not name it as a judge.
    NotNamed,
}

impl Whose {
    /// Reads whose word counts in the state `found`.
    ///
    /// **Cost.** The record's bytes, and what the records of the states up to this one
    /// say. For each state that was made by a landing or by an act that this build does
    /// not know, newest first until the last one that brought the record: that state and
    /// the one before it, and of a landing that changed the record its links and the
    /// person's judgments of its seal. On a project on which nothing has landed none of
    /// that is read.
    ///
    /// # Errors
    ///
    /// What fails of a read. A record that does not read, or that does not count, is no
    /// error.
    pub fn read(reader: &mut Reader<'_>, found: &Found) -> Result<Whose, Refusal> {
        let tree = &found.acted.tree;
        let owner = account_of(&tree.address).ok_or_else(|| Refusal::NoTree { address: tree.address.clone() })?;
        let person = person_of(&owner).ok_or_else(|| Refusal::NoTree { address: tree.address.clone() })?;
        let record = match found.state.names().at(PATH) {
            None => None,
            Some(_) => Some(Record { says: says(reader, found)?, brought: brought(reader, found, &owner, &person)? }),
        };
        Ok(Whose { tree: tree.address.clone(), state: found.acted.snapshot.clone(), owner, person, record })
    }

    /// Returns the record that counts: whom the project names.
    ///
    /// # Errors
    ///
    /// [`Nobody`]: that there is no record, that it is not read whole, or that it does
    /// not count, in this order.
    pub fn judges(&self) -> Result<&Judges, Nobody> {
        let record = self.record.as_ref().ok_or(Nobody::NoRecord)?;
        let says = record.says.as_ref().map_err(|unread| Nobody::Unread(unread.clone()))?;
        match &record.brought {
            Brought::Landed { .. } => Ok(says),
            brought => Err(Nobody::NotBrought(brought.clone())),
        }
    }

    /// Tells what the word of `account` is on `change`.
    ///
    /// **Cost.** One `key_set` for each account between two that stand one above the
    /// other; none where they do not, or beneath a space for agents.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub fn word_of(&self, board: &Board, account: &str, change: &Change) -> Result<Word, Halt> {
        let told = |is, yes, no_counts| Word { account: account.to_string(), is, yes, no_counts };
        let counts = Yes::Counts { signed: Signed::NotLookedAt };
        if account == self.person {
            return Ok(told(Is::ThePersons, counts, true));
        }
        let mut why = self.whose_yes_it_may_not_be(board, account, change)?;
        let judges = self.judges();
        let is_named = judges.as_ref().is_ok_and(|says| says.judges.iter().any(|judge| judge == account));
        if change.is_of_the_record_alone {
            why.push(WhyNot::OfTheRecordAlone);
        }
        match judges {
            Err(nobody) => why.push(WhyNot::Nobody(nobody)),
            Ok(_) if !is_named => why.push(WhyNot::NotNamed),
            Ok(_) => {}
        }
        let yes = if why.is_empty() { counts } else { Yes::DoesNot(why) };
        Ok(told(if is_named { Is::AJudges } else { Is::Another }, yes, is_named && !change.is_of_the_record_alone))
    }

    /// Tells the word of each judge on `change`, in the order of the record. Where none
    /// of their yeses counts nobody can let the change in (CHANGE-SETS-1245), but for a
    /// change of the record alone.
    ///
    /// # Errors
    ///
    /// The inner one is [`Whose::judges`]'s, where no judge counts on any change; the
    /// outer one is what fails of a read.
    pub fn words_of_the_judges(&self, board: &Board, change: &Change) -> Result<Result<Vec<Word>, Nobody>, Halt> {
        match self.judges() {
            Err(nobody) => Ok(Err(nobody)),
            Ok(says) => says.judges.iter().map(|judge| self.word_of(board, judge, change)).collect::<Result<_, _>>().map(Ok),
        }
    }

    /// Returns what of `account` keeps it from judging `change`, whoever the project
    /// names.
    fn whose_yes_it_may_not_be(&self, board: &Board, account: &str, change: &Change) -> Result<Vec<WhyNot>, Halt> {
        let mut why = Vec::new();
        let parts = [
            (change.maker.as_str(), WhyNot::Maker, WhyNot::BeneathTheMaker, WhyNot::AboveTheMaker, WhyNot::OneAgentAboveItAndTheMaker),
            (self.owner.as_str(), WhyNot::Lander, WhyNot::BeneathTheLander, WhyNot::AboveTheLander, WhyNot::OneAgentAboveItAndTheLander),
        ];
        for (other, own, beneath, above, one_agent) in parts {
            if account == other {
                why.push(own);
            } else if other != self.person && stands_beneath(board, account, other, change.before)? {
                // Whoever stands beneath the person may judge the person's own.
                why.push(beneath);
            } else if stands_beneath(board, other, account, change.before)? {
                why.push(above);
            } else if one_agent_above_both(account, other) {
                why.push(one_agent);
            }
        }
        if change.takes_words_of.iter().any(|maker| maker == account) {
            why.push(WhyNot::MadeWordsOfIt);
        }
        Ok(why)
    }
}

/// Returns whether the account `lower` stands beneath `upper`, at any depth, and no
/// account between them, itself among them, was given to another party
/// (CHANGE-SETS-1200).
///
/// One was given where keys of its own open it, but for one at or beneath a space for
/// agents: whoever made that made its keys too. With `before` those count that it had just
/// before that position, and where the board keeps nothing of then any more, those of now.
pub(crate) fn stands_beneath(board: &Board, lower: &str, upper: &str, before: Option<u64>) -> Result<bool, Halt> {
    if !lower.strip_prefix(upper).is_some_and(|rest| rest.starts_with('.')) {
        return Ok(false);
    }
    let mut at = lower.to_string();
    while at != upper {
        let is_an_agents = parse_address(&at).is_some_and(|account| share::agent_space_of(&account).is_some());
        if !is_an_agents && has_keys(board, &at, before)? {
            return Ok(false);
        }
        let Some(parent) = parent_account(&at) else { return Ok(false) };
        at = parent;
    }
    Ok(true)
}

/// Returns whether keys of its own open `account`, or opened it just before the position
/// `before`.
pub(crate) fn has_keys(board: &Board, account: &str, before: Option<u64>) -> Result<bool, Halt> {
    let then = match before.and_then(|before| before.checked_sub(1)) {
        Some(then) => key_set_then(board, account, then)?,
        None => None,
    };
    let set = match then {
        Some(set) => set,
        None => board.key_set(account)?,
    };
    Ok(matches!(set, KeySetAnswer::Set(keys) if !keys.is_empty()))
}

/// Reads the keys of `account` as they stood at the position `at`, or at the last one
/// before it that is one; `None` where the board keeps nothing of then any more.
fn key_set_then(board: &Board, account: &str, at: u64) -> Result<Option<KeySetAnswer>, Halt> {
    let asked = |at| board.op_at(None, at, &frames::key_set(account));
    let at = match asked(at)? {
        AtAnswer::NotAPosition { nearest: Some(nearest) } if nearest < at => nearest,
        AtAnswer::Document(_) => at,
        // A board that is busy has said nothing of its past.
        AtAnswer::Busy => return Err(Halt::face(format!("whether {account} had keys of its own at position {at} was not read"), "the board was busy with reads of its past", "type the same line again")),
        _ => return Ok(None),
    };
    board.key_set_at(account, at)
}

/// Returns whether one agent stands above both accounts: whether the nearest account
/// above the two lies beneath a space for agents, and is not the topmost such space
/// itself, where those meet whom a person hired (CHANGE-SETS-1434).
fn one_agent_above_both(one: &str, other: &str) -> bool {
    let mut above = parent_account(one);
    while let Some(at) = above {
        above = parent_account(&at);
        if other.strip_prefix(at.as_str()).is_some_and(|rest| rest.starts_with('.')) {
            // Beneath a space, and not at it: what stands above it is in the space too.
            return above.and_then(|parent| parse_address(&parent)).is_some_and(|parent| share::agent_space_of(&parent).is_some());
        }
    }
    false
}

/// Reads the record in `found`.
fn says(reader: &Reader<'_>, found: &Found) -> Result<Result<Judges, Unread>, Refusal> {
    Ok(bytes_of(reader, found)?.and_then(|bytes| Judges::of(&bytes).map_err(Unread::Unknown)))
}

/// Reads the bytes of the file at the record's path in `found`.
fn bytes_of(reader: &Reader<'_>, found: &Found) -> Result<Result<Vec<u8>, Unread>, Refusal> {
    match reader.bytes(found, PATH, MAX_BYTES) {
        Ok(file) => Ok(Ok(file.bytes)),
        // What the file is, and no failure of the read (SP-14).
        Err(
            refusal @ (Refusal::NotAFile { .. }
            | Refusal::NoExtent { .. }
            | Refusal::TooLong { .. }
            | Refusal::StoredTooLong { .. }
            | Refusal::CellNotAlone { .. }
            | Refusal::BlindCell { .. }
            | Refusal::UnknownCell { .. }
            | Refusal::WithheldRun { .. }
            | Refusal::NoPath { .. }),
        ) => Ok(Err(Unread::NoFile(Box::new(refusal)))),
        Err(refusal) => Err(refusal),
    }
}

/// Tells how the record that stands in `found` came there.
fn brought(reader: &mut Reader<'_>, found: &Found, owner: &str, person: &str) -> Result<Brought, Refusal> {
    if !found.acted.tree.published {
        return Ok(Brought::Look);
    }
    let Some((states, until)) = reader.line_to(&found.acted.snapshot)? else { return Ok(Brought::NeverCurrent) };
    let mut without_yes = None;
    for (k, state) in states.iter().enumerate().rev() {
        let unknown = |why: String| Ok(Brought::Unknown { snapshot: state.snapshot.clone(), why });
        let act = match &state.said {
            Some(Ok(statement)) => statement.act.as_ref(),
            Some(Err(_)) | None => None,
        };
        // Each of these is an act that asks nobody (CHANGE-SETS-1140).
        if matches!(act, Some(Act::FirstImport | Act::Commit | Act::Reimport | Act::Undo | Act::ForwardWrite | Act::Import)) {
            continue;
        }
        let here = reader.at_address(&state.snapshot)?;
        let before = match k.checked_sub(1) {
            Some(before) => Some(reader.at_address(&states[before].snapshot)?),
            None => None,
        };
        if entry_of(Some(&here)) == entry_of(before.as_ref()) {
            continue;
        }
        match (act, &state.said) {
            (Some(Act::Landing), _) => {}
            (Some(Act::Other(act)), _) => return unknown(format!("its act is `{}`, which this build does not know", crate::sheet::shown(act.as_bytes()))),
            (_, Some(Err(fault))) => return unknown(format!("the statement of its record {fault}")),
            _ => return unknown("its record names no act".to_string()),
        }
        let (seal, yes) = match yes_to(reader, state, owner, person, until)? {
            Landing::OnTheirYes(seal, yes) => (seal, yes),
            Landing::Without => {
                without_yes.get_or_insert_with(|| state.snapshot.clone());
                continue;
            }
            Landing::Unknown(why) => return unknown(why),
        };
        return Ok(match is_the_same(reader, found, &here)? {
            true => Brought::Landed { snapshot: state.snapshot.clone(), seal, yes, as_sealed: AsSealed::NotLookedAt },
            false => Brought::Replaced { landed: state.snapshot.clone() },
        });
    }
    Ok(Brought::NotLanded { without_yes })
}

/// Returns what stands at the record's path in a state, by its document and version.
fn entry_of(found: Option<&Found>) -> Option<(&str, Option<&str>)> {
    match found?.state.names().at(PATH)? {
        Entry::File(file) => Some((&file.document, file.version.as_deref())),
        Entry::Symlink(symlink) => Some((&symlink.link, None)),
    }
}

/// Returns whether the record in `now` is word for word the one in `landed`.
fn is_the_same(reader: &Reader<'_>, now: &Found, landed: &Found) -> Result<bool, Refusal> {
    if entry_of(Some(now)) == entry_of(Some(landed)) {
        return Ok(true);
    }
    // The same words may stand in another version, as after an import of them.
    Ok(match (bytes_of(reader, now)?, bytes_of(reader, landed)?) {
        (Ok(now), Ok(landed)) => now == landed,
        _ => false,
    })
}

/// Whether a landing went by the person's yes.
enum Landing {
    /// It did: what was sealed for it, and that yes.
    OnTheirYes(String, Box<Holding>),
    /// It did not.
    Without,
    /// It is not known: why.
    Unknown(String),
}

/// What the record of a landing says was sealed for it.
pub(crate) enum SealedFor {
    /// This version.
    One(String),
    /// Nothing.
    Nothing,
    /// It is not known: why.
    Unknown(String),
}

/// Reads what was sealed for the landing whose record is `record`, in a project of
/// `owner`'s, and which made its state at the position `at`.
pub(crate) fn sealed_for(reader: &Reader<'_>, record: &str, owner: &str, at: u64) -> Result<SealedFor, Refusal> {
    let first = format!("{record}.0.1.1");
    let mut sealed = Vec::new();
    let links = reader.every_of(owner, Asked { from: Some(&first), ty: &[T_SEALED_FOR], ..Asked::default() }, |_, value| {
        // One that was written later was no part of the landing.
        value.typed_exactly(T_SEALED_FOR) && value.from.iter().any(|span| span.start == first) && value.at.is_some_and(|own| own <= at)
    })?;
    for (link, value) in links {
        match value.to.as_slice() {
            [seal] if seal.is_unit() && !is_a_link(&seal.start) => sealed.push(seal.start.clone()),
            _ => return Ok(SealedFor::Unknown(format!("the link {link} does not name one version that was sealed"))),
        }
    }
    sealed.sort();
    sealed.dedup();
    Ok(match sealed.len() {
        0 => SealedFor::Nothing,
        1 => SealedFor::One(sealed.remove(0)),
        several => SealedFor::Unknown(format!("its record names {several} versions as what was sealed for it")),
    })
}

/// Reads whether the landing that made `state` went by the person's yes, and whether
/// that yes still held at `until`, when the state asked about was followed by another.
fn yes_to(reader: &mut Reader<'_>, state: &Passed, owner: &str, person: &str, until: Option<u64>) -> Result<Landing, Refusal> {
    let Some(record) = reader.made(&state.snapshot)?.record else { return Ok(Landing::Without) };
    let seal = match sealed_for(reader, &record, owner, state.at)? {
        SealedFor::One(seal) => seal,
        SealedFor::Nothing => return Ok(Landing::Without),
        SealedFor::Unknown(why) => return Ok(Landing::Unknown(why)),
    };
    let seal = &seal;
    let said = |before| holding(reader, &Of { seal, account: person, is_the_person: true, before });
    let mut yes = None;
    // As it stood when the change landed, and as it stands since.
    for before in [Some(state.at), until] {
        yes = match said(before) {
            Ok(Some(holding)) if holding.judgment.verdict == Verdict::Accepted => Some(holding),
            Ok(_) => return Ok(Landing::Without),
            Err(NotTold::Refused(refusal)) => return Err(refusal),
            Err(unknown) => return Ok(Landing::Unknown(unknown.to_string())),
        };
    }
    Ok(yes.map_or(Landing::Without, |yes| Landing::OnTheirYes(seal.clone(), Box::new(yes))))
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unread::Unknown(met) => write!(f, "{met}"),
            Unread::NoFile(refusal) => write!(f, "{refusal}"),
        }
    }
}

impl fmt::Display for Nobody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Nobody::NoRecord => write!(f, "the project names no judge: it has no file `{PATH}`"),
            Nobody::Unread(unread) => write!(f, "the project's `{PATH}` is not read, so it names no judge: {unread}"),
            Nobody::NotBrought(brought) => {
                write!(f, "the project's `{PATH}` names no judge who counts: ")?;
                match brought {
                    Brought::Landed { .. } => f.write_str("it counts"),
                    Brought::NotLanded { without_yes: None } => f.write_str("no landing brought it"),
                    Brought::NotLanded { without_yes: Some(state) } => write!(f, "the landing that made the state {state} changed it without the yes of the person whose project it is"),
                    Brought::Replaced { landed } => write!(f, "it is not the one that last landed on the yes of the person whose project it is, in the state {landed}"),
                    Brought::Unknown { snapshot, why } => write!(f, "how it came there is not known, for of the state {snapshot} {why}"),
                    Brought::Look => f.write_str("the project is private, and nothing lands on it"),
                    Brought::NeverCurrent => f.write_str("this state never was the project's current one"),
                }
            }
        }
    }
}

impl fmt::Display for WhyNot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WhyNot::Maker => "it made the change",
            WhyNot::MadeWordsOfIt => "the change takes in words of one that it made",
            WhyNot::BeneathTheMaker => "it stands beneath the account that made the change",
            WhyNot::AboveTheMaker => "it stands above the account that made the change",
            WhyNot::OneAgentAboveItAndTheMaker => "one agent stands above both it and the account that made the change",
            WhyNot::Lander => "it owns the project, and so lands the change",
            WhyNot::BeneathTheLander => "it stands beneath the account that owns the project, and so lands the change",
            WhyNot::AboveTheLander => "it stands above the account that owns the project, and so lands the change",
            WhyNot::OneAgentAboveItAndTheLander => "one agent stands above both it and the account that owns the project, and so lands the change",
            WhyNot::OfTheRecordAlone => "a change of the record of the judges waits for the person's yes alone",
            WhyNot::Nobody(nobody) => return write!(f, "{nobody}"),
            WhyNot::NotNamed => "the project does not name it as a judge",
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use skep_identity::Fingerprint;

    use super::super::judged::Judgment;
    use super::*;
    use crate::board::fake::{self, Fake};

    const PERSON: &str = "1.0.1";
    /// An agent of the person's, which owns the project in some of the cases.
    const AGENT: &str = "1.0.1.1.2";

    /// A project of `owner`'s whose record counts and names `judges`.
    fn whose(owner: &str, judges: &[&str]) -> Whose {
        let judgment = Judgment { link: "1.0.1.0.64.0.2.1".to_string(), verdict: Verdict::Accepted, why: Vec::new(), corrects: Vec::new(), at: Some(3) };
        let yes = Box::new(Holding { judgment, beside: Vec::new(), corrected: Vec::new(), signed: Signed::NotLookedAt });
        let says = Judges { judges: judges.iter().map(|judge| judge.to_string()).collect(), ..Judges::default() };
        let record = Record { says: Ok(says), brought: Brought::Landed { snapshot: format!("{owner}.0.9.0.2.5"), seal: "1.0.1.0.70.1".to_string(), yes, as_sealed: AsSealed::NotLookedAt } };
        Whose { tree: format!("{owner}.0.9"), state: format!("{owner}.0.9.0.2.5"), owner: owner.to_string(), person: person_of(owner).unwrap(), record: Some(record) }
    }

    /// A board on which `1.0.1`, `1.0.2` and `1.0.1.2`, which was handed over, hold keys
    /// of their own, and so do the agents `1.0.1.1.2`, `1.0.1.1.3` and `1.0.1.1.4.1`, whom
    /// nobody handed over.
    fn keyed() -> Board {
        let key = skep_signature::HybridSigner::from_seed(skep_signature::TAG_MLDSA65_ED25519, &[4; 32]).expect("tag 1").public_key().clone();
        let enrolled = json!([{"alg": key.alg(), "key": key.to_hex(), "fingerprint": Fingerprint::of(&key).to_hex(), "anchor": false}]);
        let fake = Fake::new(move |req| {
            let frame = fake::frame(req);
            assert_eq!(frame["op"], "key_set");
            let holds = ["1.0.1", "1.0.2", "1.0.1.2", "1.0.1.1.2", "1.0.1.1.3", "1.0.1.1.4.1"].contains(&frame["account"].as_str().unwrap());
            fake::json(200, json!({"as_of": 9, "resp": "key_set", "retired": [], "enrolled": if holds { enrolled.clone() } else { json!([]) }}))
        });
        fake::board(&fake)
    }

    fn by(maker: &str) -> Change {
        Change { maker: maker.to_string(), ..Change::default() }
    }

    /// The person is told by the owner's address, whoever owns the project.
    #[test]
    fn the_person_is_told_by_the_owners_address_alone() {
        for (owner, person) in [("1.0.1", "1.0.1"), ("1.0.1.1.2", "1.0.1"), ("1.0.1.1.2.1.4", "1.0.1"), ("1.0.1.1.2.7", "1.0.1"), ("1.0.1.1", "1.0.1"), ("1.0.1.2", "1.0.1.2"), ("1.0.1.2.1.7", "1.0.1.2"), ("1.0.3", "1.0.3")] {
            assert_eq!(person_of(owner).as_deref(), Some(person), "{owner}");
        }
        for wrong in ["1", "1.0.1.0.9", "x", "1.0.01"] {
            assert_eq!(person_of(wrong), None, "{wrong}");
        }
    }

    /// Whose yes counts, by who made the change, who lands it and who judges.
    #[test]
    fn a_yes_counts_by_who_made_the_change_and_who_lands_it() {
        use WhyNot::*;
        let board = keyed();
        let judge = "1.0.1.1.3";
        let cases: [(&str, &str, &str, &str, &[WhyNot]); 17] = [
            ("another agent of the person's", AGENT, "1.0.1.1.4", judge, &[]),
            ("a judge from outside", AGENT, "1.0.1.1.4", "1.0.2", &[]),
            ("the maker", AGENT, judge, judge, &[Maker]),
            ("the lander", AGENT, "1.0.1.1.4", AGENT, &[Lander]),
            ("the maker, who lands", AGENT, AGENT, AGENT, &[Maker, Lander]),
            ("an agent of the maker's", AGENT, "1.0.1.1.4", "1.0.1.1.4.1", &[BeneathTheMaker]),
            ("an agent of an agent of the maker's", AGENT, "1.0.1.1.4", "1.0.1.1.4.1.6", &[BeneathTheMaker]),
            ("whoever hired the maker", AGENT, "1.0.1.1.3.8", judge, &[AboveTheMaker]),
            ("an agent of the lander's", AGENT, "1.0.1.1.4", "1.0.1.1.2.1", &[BeneathTheLander]),
            ("whoever hired the lander", "1.0.1.1.3.1.2", "1.0.1.1.4", judge, &[AboveTheLander]),
            ("a judge beneath the person, on their own change", AGENT, PERSON, judge, &[]),
            ("a judge beneath the person, who lands", PERSON, "1.0.1.1.4", judge, &[]),
            ("a judge beneath the person, who made it and lands", PERSON, PERSON, "1.0.1.1.3.1.5", &[]),
            ("an agent of a person's from outside, on that one's change", AGENT, "1.0.2", "1.0.2.1.3", &[BeneathTheMaker]),
            ("an account that the maker handed over", "1.0.3", PERSON, "1.0.1.2", &[]),
            ("whoever handed the maker's account over", "1.0.3", "1.0.1.2.1.7", PERSON, &[]),
            ("an account of the maker's that nobody was given", "1.0.3", PERSON, "1.0.1.4", &[BeneathTheMaker]),
        ];
        for (case, owner, maker, judge, why) in cases {
            let word = whose(owner, &[judge]).word_of(&board, judge, &by(maker)).unwrap();
            let yes = if why.is_empty() { Yes::Counts { signed: Signed::NotLookedAt } } else { Yes::DoesNot(why.to_vec()) };
            assert_eq!((word.is, word.yes, word.no_counts), (Is::AJudges, yes, true), "{case}");
        }
        let takes = Change { takes_words_of: vec![judge.to_string()], ..by("1.0.1.1.4") };
        assert_eq!(whose(AGENT, &[judge]).word_of(&board, judge, &takes).unwrap().yes, Yes::DoesNot(vec![MadeWordsOfIt]));
    }

    /// Two workers of one agent may not judge each other, at any depth; two agents whom
    /// one person hired may.
    #[test]
    fn no_yes_counts_where_one_agent_stands_above_both() {
        use WhyNot::*;
        let board = keyed();
        let (worker, outside) = ("1.0.1.1.4.1.6", "1.0.2");
        let cases: [(&str, &str, &str, &str, &[WhyNot]); 13] = [
            ("two workers of one agent", AGENT, "1.0.1.1.4.1.7", worker, &[OneAgentAboveItAndTheMaker]),
            ("a worker's worker, and a worker of the same agent", AGENT, "1.0.1.1.4.1.7.1.2", worker, &[OneAgentAboveItAndTheMaker]),
            ("two accounts of one agent's, outside its space", AGENT, "1.0.1.1.4.2", "1.0.1.1.4.3", &[OneAgentAboveItAndTheMaker]),
            ("a worker of the agent whose other worker lands", "1.0.1.1.4.1.7", outside, worker, &[OneAgentAboveItAndTheLander]),
            ("one agent above the judge, the maker and the lander", "1.0.1.1.4.1.8", "1.0.1.1.4.1.7", worker, &[OneAgentAboveItAndTheMaker, OneAgentAboveItAndTheLander]),
            ("two workers of the agent that lands", "1.0.1.1.4", "1.0.1.1.4.1.7", worker, &[OneAgentAboveItAndTheMaker, BeneathTheLander]),
            ("two workers of an agent of an account that was handed over", "1.0.3", "1.0.1.2.1.7.1.1", "1.0.1.2.1.7.1.2", &[OneAgentAboveItAndTheMaker]),
            ("two agents of the person's", AGENT, "1.0.1.1.4", "1.0.1.1.3", &[]),
            ("workers of two agents of the person's", AGENT, "1.0.1.1.3.1.6", worker, &[]),
            ("two agents of an account that was handed over", "1.0.3", "1.0.1.2.1.7", "1.0.1.2.1.8", &[]),
            ("two agents of a person's from outside", AGENT, "1.0.2.1.3", "1.0.2.1.4", &[]),
            ("two accounts of the person's that are no agents", "1.0.3", "1.0.1.4", "1.0.1.5", &[]),
            ("numbers that begin alike", AGENT, "1.0.1.1.41.1.7", worker, &[]),
        ];
        for (case, owner, maker, judge, why) in cases {
            let word = whose(owner, &[judge]).word_of(&board, judge, &by(maker)).unwrap();
            let yes = if why.is_empty() { Yes::Counts { signed: Signed::NotLookedAt } } else { Yes::DoesNot(why.to_vec()) };
            assert_eq!((word.is, word.yes, word.no_counts), (Is::AJudges, yes, true), "{case}");
        }
    }

    /// The person's word is theirs and no judge's; and an account that nobody named, the
    /// owner among them, counts for nothing.
    #[test]
    fn the_person_counts_unnamed_and_an_owner_does_not() {
        let board = keyed();
        for (owner, judges) in [(AGENT, &[][..]), (AGENT, &[PERSON]), (PERSON, &[PERSON])] {
            for maker in [PERSON, "1.0.1.1.4"] {
                let word = whose(owner, judges).word_of(&board, PERSON, &by(maker)).unwrap();
                assert_eq!((word.is, word.yes, word.no_counts), (Is::ThePersons, Yes::Counts { signed: Signed::NotLookedAt }, true));
            }
        }
        let project = whose(AGENT, &["1.0.1.1.3"]);
        for (account, why) in [(AGENT, vec![WhyNot::Lander, WhyNot::NotNamed]), ("1.0.2", vec![WhyNot::NotNamed]), ("nobody", vec![WhyNot::NotNamed])] {
            let word = project.word_of(&board, account, &by("1.0.1.1.4")).unwrap();
            assert_eq!((word.is, word.yes, word.no_counts), (Is::Another, Yes::DoesNot(why), false), "{account}");
        }
    }

    /// On a change of the record alone no judge says yes or no, and the person does.
    #[test]
    fn a_change_of_the_record_waits_for_the_person_alone() {
        let (board, project) = (keyed(), whose(AGENT, &["1.0.1.1.3"]));
        let change = Change { is_of_the_record_alone: true, ..by("1.0.1.1.4") };
        let judge = project.word_of(&board, "1.0.1.1.3", &change).unwrap();
        assert_eq!((judge.yes, judge.no_counts), (Yes::DoesNot(vec![WhyNot::OfTheRecordAlone]), false));
        assert!(matches!(project.word_of(&board, PERSON, &change).unwrap(), Word { yes: Yes::Counts { .. }, no_counts: true, .. }));
    }

    /// Where the record does not count nobody whom it names does, and each is told why;
    /// the person, whom no record names, counts all the same.
    #[test]
    fn by_a_record_that_does_not_count_nobody_does() {
        let (board, judge, change) = (keyed(), "1.0.1.1.3", by("1.0.1.1.4"));
        let of = |record: Option<Record>| Whose { record, ..whose(AGENT, &[judge]) };
        let good = whose(AGENT, &[judge]).record.unwrap();
        let unknown = Unread::Unknown(Met::Member("checkers".to_string()));
        let brought = |brought: Brought| (Some(Record { brought: brought.clone(), ..good.clone() }), Nobody::NotBrought(brought));
        let cases = [
            (None, Nobody::NoRecord),
            (Some(Record { says: Err(unknown.clone()), ..good.clone() }), Nobody::Unread(unknown.clone())),
            (Some(Record { says: Err(unknown.clone()), brought: Brought::Look }), Nobody::Unread(unknown)),
            brought(Brought::NotLanded { without_yes: None }),
            brought(Brought::NotLanded { without_yes: Some("1.0.1.1.2.0.9.0.2.5".to_string()) }),
            brought(Brought::Replaced { landed: "1.0.1.1.2.0.9.0.2.5".to_string() }),
            brought(Brought::Unknown { snapshot: "1.0.1.1.2.0.9.0.2.5".to_string(), why: "its record names no act".to_string() }),
            brought(Brought::Look),
            brought(Brought::NeverCurrent),
        ];
        for (record, nobody) in cases {
            let project = of(record);
            let word = project.word_of(&board, judge, &change).unwrap();
            assert_eq!((word.is, word.yes, word.no_counts), (Is::Another, Yes::DoesNot(vec![WhyNot::Nobody(nobody.clone())]), false));
            assert_eq!(project.words_of_the_judges(&board, &change).unwrap(), Err(nobody.clone()));
            assert!(matches!(project.word_of(&board, PERSON, &change).unwrap(), Word { is: Is::ThePersons, yes: Yes::Counts { .. }, .. }));
            assert!(nobody.to_string().contains(PATH));
        }
        let words = whose(AGENT, &[judge, "1.0.1.1.4"]).words_of_the_judges(&board, &change).unwrap().unwrap();
        assert_eq!(words.iter().map(|word| matches!(word.yes, Yes::Counts { .. })).collect::<Vec<_>>(), [true, false], "of two judges the one who did not make it");
    }
}
