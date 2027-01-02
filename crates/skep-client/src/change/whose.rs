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
//!   itself (CODE-ORGANIZATION-1403); of a landing in one commit, one of those that its
//!   signature covers, and the seal there has the digest that the landing's record gives;
//! - the person had accepted that seal before the state was made, and nothing that
//!   they have said since, for as long as the state asked about was the newest one,
//!   takes that back.
//!
//! An act on the way that this build does not know, and that changed the file, may have
//! been a landing: then nobody counts.
//!
//! **Where anything has landed, each of these is held to its signature** (CHANGE-SETS-1435):
//! the states back to that landing, the link to the seal, the seal, the person's yes with the
//! digest of what is read of it, and the words of the record; and the seal has to hold the
//! record at its path, byte for byte as the landing put it in. The account that lands writes
//! its records itself, so one that owns another's project could else name a seal that the
//! person accepted for something else. [`Brought`] says which of them failed, and
//! [`Record::looked`] has all that was judged. Where the served records tell of no landing
//! and of no act that is not known, nobody is named, and no signature is looked at.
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
//! **A maker that is no account's address** is a reason against every yes, the person's too:
//! nobody can tell then whose work it is that is let in. So is one among the makers whose
//! words the change takes in.
//!
//! **What is not looked at here** is whether a judgment of the change that is asked about
//! reads signed ([`Signed::NotLookedAt`]): [`rests`](super::rests) looks, for whoever lands
//! by a yes.

use std::fmt;

use super::judged::{Holding, Signed};
use super::judges::{Judges, Met, PATH};
use super::rests::{self, thing::Thing};
use crate::address::{account_of, parent_account, parse_address};
use crate::board::frames;
use crate::board::{AtAnswer, Board, KeySetAnswer};
use crate::halt::Halt;
use crate::share;
use crate::tree::read::{Act, Found, Passed, Reader, Refusal};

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
    /// The record of the judges; `None` where nothing was found at its path.
    pub record: Option<Record>,
    /// Where nothing was: how that is known.
    pub none: NoRecord,
}

/// How it is known that a state has no record of its judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoRecord {
    /// It has one.
    HasOne,
    /// By what the board serves: no signature was looked at.
    AsServed,
    /// By the same, and whoever is told of it is told no more than that: where the project has
    /// moved since a change was sealed, its new state was not held to any signature.
    NoneShown,
    /// Every piece of the state reads signed, with every name and its words, and none gives
    /// the record's path.
    Signed,
    /// It is not known: the first of these that does not hold.
    NotTold(Box<Thing>),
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
    /// What was judged by its signature to tell that; empty where nothing was.
    pub looked: Vec<Thing>,
}

/// Why what stands at the record's path is not read as one.
#[derive(Debug, Clone, PartialEq)]
pub enum Unread {
    /// Its form is none that this build knows whole.
    Unknown(Met),
    /// It is no file that can be read, or is longer than [`MAX_BYTES`].
    NoFile(Box<Refusal>),
    /// The state does not read, so neither does what stands there: what is wrong with it.
    NoState(String),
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
        /// The person's yes to that, which reads signed and says what was read.
        yes: Box<Holding>,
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
    /// By a landing, or an act behind one, of which something is otherwise than it has to be.
    Otherwise {
        /// The state that it was met at.
        snapshot: String,
        /// What is otherwise.
        what: Otherwise,
    },
    /// It is not known: this build does not know what a record or a judgment on the way
    /// says, or could not determine whether something there reads signed.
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

/// What of a landing of the record is otherwise than it has to be.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Otherwise {
    /// Something that it rests on does not read signed, or is another account's: which, as a
    /// clause.
    NotSigned(String),
    /// What it names as sealed for it is no seal of which a digest can be made.
    NoSeal {
        /// The version that it names.
        seal: String,
        /// Why, as a clause.
        why: String,
    },
    /// Another seal is served in the place of the one that it landed from, by the digest in its
    /// record.
    AnotherSeal {
        /// The address at which it is served.
        seal: String,
    },
    /// It was sealed for another project.
    AnotherProjects {
        /// The seal.
        seal: String,
    },
    /// The person's yes to the seal does not count.
    NoYes {
        /// The seal.
        seal: String,
        /// Why, as a clause.
        why: String,
    },
    /// The seal changes other files, and not the record.
    NotInTheSeal {
        /// The seal.
        seal: String,
    },
    /// The seal holds the record with other words than the landing put in.
    OtherWords {
        /// The seal.
        seal: String,
    },
}

/// Why no judge counts in a state.
#[derive(Debug, Clone, PartialEq)]
pub enum Nobody {
    /// The project holds no record of its judges.
    NoRecord,
    /// The board shows none in the project's state, and no signature was looked at for it.
    NoneShown,
    /// Whether it holds one could not be determined: what was not shown, or does not hold.
    NotTold(Box<Thing>),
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
    /// The change was made by nobody's account: this stands in the place of its address.
    MakerIsNoAccount(String),
    /// The change takes in words of one that was made by nobody's account.
    WordsOfNoAccount(String),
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

impl Brought {
    /// Returns whether who counts by the record is not known: something by which it is told was
    /// not read, or does not read signed, as where a board keeps something back.
    pub fn is_not_known(&self) -> bool {
        matches!(self, Brought::Unknown { .. } | Brought::Otherwise { what: Otherwise::NotSigned(_), .. })
    }
}

impl Nobody {
    /// Returns whether it is not known that the project names no judge who counts: nothing
    /// then may be said that takes it for so.
    pub fn is_not_known(&self) -> bool {
        match self {
            Nobody::NoRecord => false,
            Nobody::NoneShown | Nobody::NotTold(_) | Nobody::Unread(Unread::NoState(_)) => true,
            Nobody::Unread(_) => false,
            Nobody::NotBrought(brought) => brought.is_not_known(),
        }
    }
}

impl Whose {
    /// Reads whose word counts in the state `found`.
    ///
    /// **Cost.** The record's bytes, and what the records of the states up to this one
    /// say. Where one of them was made by a landing, or by an act that this build does not
    /// know, each state from this one back to the landing that brought the record, by its
    /// signature; what gives the record its place in those that a landing made, and in the
    /// one before each; and of that landing its seal, with the files and the state that it is
    /// over, and the person's judgments of it. On a project on which nothing has landed none
    /// of that is read.
    ///
    /// # Errors
    ///
    /// What fails of a read. A record that does not read, or that does not count, is no
    /// error.
    pub fn read(reader: &mut Reader<'_>, found: &Found) -> Result<Whose, Refusal> {
        let tree = &found.acted.tree;
        let owner = account_of(&tree.address).ok_or_else(|| Refusal::NoTree { address: tree.address.clone() })?;
        let person = person_of(&owner).ok_or_else(|| Refusal::NoTree { address: tree.address.clone() })?;
        let (record, none) = match found.state.names().at(PATH) {
            None => (None, NoRecord::AsServed),
            Some(_) => {
                let (brought, looked) = brought(reader, found, &owner, &person)?;
                (Some(Record { says: says(reader, found, &brought)?, brought: brought.map_or_else(|brought| brought, |came| came.brought), looked }), NoRecord::HasOne)
            }
        };
        Ok(Whose { tree: tree.address.clone(), state: found.acted.snapshot.clone(), owner, person, record, none })
    }

    /// Returns this of a state that no signature was looked at of: that no record is shown
    /// there is then no word that there is none ([`NoRecord::NoneShown`]).
    pub(super) fn as_far_as_shown(mut self) -> Whose {
        if self.none == NoRecord::AsServed {
            self.none = NoRecord::NoneShown;
        }
        self
    }

    /// Returns whether any signature was looked at to tell whom the record names.
    pub fn has_looked(&self) -> bool {
        self.record.as_ref().is_some_and(|record| !record.looked.is_empty())
    }

    /// Returns whether the act at `address` was among what was looked at for that: a seal is
    /// where the record landed from it.
    pub fn has_looked_at(&self, address: &str) -> bool {
        self.record.as_ref().is_some_and(|record| record.looked.iter().any(|thing| thing.address == address))
    }

    /// Returns the record that counts: whom the project names.
    ///
    /// # Errors
    ///
    /// [`Nobody`]: that there is no record, or that this is not known, that it is not read
    /// whole, or that it does not count, in this order.
    pub fn judges(&self) -> Result<&Judges, Nobody> {
        let record = self.record.as_ref().ok_or_else(|| match &self.none {
            NoRecord::NotTold(thing) => Nobody::NotTold(thing.clone()),
            NoRecord::NoneShown => Nobody::NoneShown,
            _ => Nobody::NoRecord,
        })?;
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
        let mut why = of_no_account(change);
        if account == self.person {
            return Ok(told(Is::ThePersons, if why.is_empty() { counts } else { Yes::DoesNot(why) }, true));
        }
        why.extend(self.whose_yes_it_may_not_be(board, account, change)?);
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

/// Returns what of the makers of `change`, and of those whose words it takes in, keeps every
/// yes from counting: that one is no account's address.
fn of_no_account(change: &Change) -> Vec<WhyNot> {
    let is_one = |maker: &str| account_of(maker).as_deref() == Some(maker);
    let own = (!is_one(&change.maker)).then(|| WhyNot::MakerIsNoAccount(change.maker.clone()));
    own.into_iter().chain(change.takes_words_of.iter().filter(|maker| !is_one(maker)).map(|maker| WhyNot::WordsOfNoAccount(maker.clone()))).collect()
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

/// Reads the record in `found`: by the words that read signed, where it came by what
/// `brought` says and those were read, and else as the board serves it.
fn says(reader: &Reader<'_>, found: &Found, brought: &Result<rests::Came, Brought>) -> Result<Result<Judges, Unread>, Refusal> {
    let of = |bytes: &[u8]| Judges::of(bytes).map_err(Unread::Unknown);
    match brought {
        Ok(rests::Came { bytes: Some(bytes), .. }) => Ok(of(bytes)),
        _ => Ok(bytes_of(reader, found)?.and_then(|bytes| of(&bytes))),
    }
}

/// Reads the bytes of the file at the record's path in `found`.
pub(super) fn bytes_of(reader: &Reader<'_>, found: &Found) -> Result<Result<Vec<u8>, Unread>, Refusal> {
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

/// Tells how the record that stands in `found` came there, with all that was judged for it:
/// by signatures where anything has landed, and else by what the states' records say.
#[allow(clippy::type_complexity)]
fn brought(reader: &mut Reader<'_>, found: &Found, owner: &str, person: &str) -> Result<(Result<rests::Came, Brought>, Vec<Thing>), Refusal> {
    let (states, until) = match line_of(reader, found)? {
        Ok(line) => line,
        Err(brought) => return Ok((Err(brought), Vec::new())),
    };
    if states.iter().all(asks_nobody) {
        return Ok((Err(Brought::NotLanded { without_yes: None }), Vec::new()));
    }
    let (came, looked) = rests::of_the_record(reader, found, owner, person, until)?;
    Ok((Ok(came), looked))
}

/// Returns the states up to `found`, with when the next one came, where one did; or why
/// nothing that landed can have brought its record.
#[allow(clippy::type_complexity)]
pub(super) fn line_of(reader: &mut Reader<'_>, found: &Found) -> Result<Result<(Vec<Passed>, Option<u64>), Brought>, Refusal> {
    if !found.acted.tree.published {
        return Ok(Err(Brought::Look));
    }
    Ok(reader.line_to(&found.acted.snapshot)?.ok_or(Brought::NeverCurrent))
}

/// Returns whether the record of a state says that an act made it which asks nobody
/// (CHANGE-SETS-1140).
fn asks_nobody(state: &Passed) -> bool {
    let Some(Ok(statement)) = &state.said else { return false };
    matches!(statement.act, Some(Act::FirstImport | Act::Commit | Act::Reimport | Act::Undo | Act::ForwardWrite | Act::Import))
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unread::Unknown(met) => write!(f, "{met}"),
            Unread::NoFile(refusal) => write!(f, "{refusal}"),
            Unread::NoState(what) => write!(f, "the state does not read: {what}"),
        }
    }
}

impl fmt::Display for Nobody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Nobody::NoRecord => write!(f, "the project names no judge: it has no file `{PATH}`"),
            Nobody::NoneShown => write!(f, "the board shows no file `{PATH}` in the project's state, by which the project would name its judges, and no signature was looked at for that"),
            Nobody::NotTold(thing) => write!(f, "whether the project has a file `{PATH}`, which names its judges, could not be determined: {thing}"),
            Nobody::Unread(unread @ Unread::NoState(_)) => write!(f, "the project's `{PATH}` is not read, so whom it names as its judges is not known: {unread}"),
            Nobody::Unread(unread) => write!(f, "the project's `{PATH}` is not read, so it names no judge: {unread}"),
            Nobody::NotBrought(brought) => {
                match brought.is_not_known() {
                    true => write!(f, "whether the project's `{PATH}` names a judge who counts is not known, for ")?,
                    false => write!(f, "the project's `{PATH}` names no judge who counts: ")?,
                }
                match brought {
                    Brought::Landed { .. } => f.write_str("it counts"),
                    Brought::NotLanded { without_yes: None } => f.write_str("no landing brought it"),
                    Brought::NotLanded { without_yes: Some(state) } => write!(f, "the landing that made the state {state} changed it without the yes of the person whose project it is"),
                    Brought::Replaced { landed } => write!(f, "it is not the one that last landed on the yes of the person whose project it is, in the state {landed}"),
                    Brought::Otherwise { snapshot, what: what @ Otherwise::NotSigned(_) } => write!(f, "something that tells it, of the state {snapshot}, does not read signed: {what}"),
                    Brought::Otherwise { snapshot, what } => write!(f, "the act that made the state {snapshot} does not bring one that counts: {what}"),
                    Brought::Unknown { snapshot, why } => write!(f, "of the state {snapshot} {why}"),
                    Brought::Look => f.write_str("the project is private, and nothing lands on it"),
                    Brought::NeverCurrent => f.write_str("this state never was the project's current one"),
                }
            }
        }
    }
}

impl fmt::Display for Otherwise {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Otherwise::NotSigned(what) => f.write_str(what),
            Otherwise::NoSeal { seal, why } => write!(f, "what it names as sealed for it, {seal}, is no seal that can be gone by: {why}"),
            Otherwise::AnotherSeal { seal } => write!(f, "another seal is served at {seal} than the one that it landed from, by the digest in its record"),
            Otherwise::AnotherProjects { seal } => write!(f, "what it names as sealed for it, {seal}, is a change of another project"),
            Otherwise::NoYes { seal, why } => write!(f, "the yes of the person whose project it is to the seal {seal} does not count: {why}"),
            Otherwise::NotInTheSeal { seal } => write!(f, "the seal {seal}, which the person whose project it is said yes to, does not change that file"),
            Otherwise::OtherWords { seal } => write!(f, "the seal {seal}, which the person whose project it is said yes to, holds that file with other words than were put in"),
        }
    }
}

/// Returns what stands in the place of an address, as a sentence holds it.
fn shown(text: &str) -> String {
    crate::sheet::shown(text.chars().take(80).collect::<String>().as_bytes())
}

impl fmt::Display for WhyNot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WhyNot::Maker => "it made the change",
            WhyNot::MakerIsNoAccount(maker) => return write!(f, "the change was made by nobody's account: `{}` stands in the place of one", shown(maker)),
            WhyNot::WordsOfNoAccount(maker) => return write!(f, "the change takes in words of one that was made by nobody's account: `{}` stands in the place of one", shown(maker)),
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

    use super::super::judged::{Judgment, Verdict};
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
        let record = Record { says: Ok(says), brought: Brought::Landed { snapshot: format!("{owner}.0.9.0.2.5"), seal: "1.0.1.0.70.1".to_string(), yes }, looked: Vec::new() };
        Whose { tree: format!("{owner}.0.9"), state: format!("{owner}.0.9.0.2.5"), owner: owner.to_string(), person: person_of(owner).unwrap(), record: Some(record), none: NoRecord::HasOne }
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

    /// A maker that is nobody's account is a reason against every yes, the person's too, and so
    /// is one whose words the change takes in; a no counts all the same.
    #[test]
    fn no_yes_counts_on_the_work_of_no_account() {
        let (board, judge) = (keyed(), "1.0.1.1.3");
        let project = whose(AGENT, &[judge]);
        for wrong in ["", "nobody", "1.0.1.1.4.", "1.0.1.1.4.0.9", "1.0.01", "1"] {
            let takes = Change { takes_words_of: vec!["1.0.2".to_string(), wrong.to_string()], ..by("1.0.1.1.4") };
            for (change, why) in [(by(wrong), WhyNot::MakerIsNoAccount(wrong.to_string())), (takes, WhyNot::WordsOfNoAccount(wrong.to_string()))] {
                for (account, is) in [(PERSON, Is::ThePersons), (judge, Is::AJudges)] {
                    let word = project.word_of(&board, account, &change).unwrap();
                    assert_eq!((word.is, word.yes, word.no_counts), (is, Yes::DoesNot(vec![why.clone()]), true), "{wrong:?} and {account}");
                }
            }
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
        let of = |record: Option<Record>| Whose { none: if record.is_some() { NoRecord::HasOne } else { NoRecord::AsServed }, record, ..whose(AGENT, &[judge]) };
        let good = whose(AGENT, &[judge]).record.unwrap();
        let unknown = Unread::Unknown(Met::Member("checkers".to_string()));
        let brought = |brought: Brought| (Some(Record { brought: brought.clone(), ..good.clone() }), Nobody::NotBrought(brought));
        let cases = [
            (None, Nobody::NoRecord),
            (Some(Record { says: Err(unknown.clone()), ..good.clone() }), Nobody::Unread(unknown.clone())),
            (Some(Record { says: Err(unknown.clone()), brought: Brought::Look, looked: Vec::new() }), Nobody::Unread(unknown)),
            brought(Brought::NotLanded { without_yes: None }),
            brought(Brought::NotLanded { without_yes: Some("1.0.1.1.2.0.9.0.2.5".to_string()) }),
            brought(Brought::Replaced { landed: "1.0.1.1.2.0.9.0.2.5".to_string() }),
            brought(Brought::Unknown { snapshot: "1.0.1.1.2.0.9.0.2.5".to_string(), why: "its record names no act".to_string() }),
            brought(Brought::Otherwise { snapshot: "1.0.1.1.2.0.9.0.2.5".to_string(), what: Otherwise::NotInTheSeal { seal: "1.0.1.0.70.1".to_string() } }),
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
