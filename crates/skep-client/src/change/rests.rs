//! What a landing of a sealed change would rest on, held to its signatures.
//!
//! Whoever owns a project puts a change in on somebody's yes, and whoever runs the board
//! could show them another change, a yes that nobody gave, a project whose files go by other
//! names, or a list of judges that was taken back. [`Asks::about`] is asked about one seal
//! and one state, makes one reading of both, and answers with a [`Rests`]: by which word each
//! thing reads that a landing would rest on, and what was read there. It writes nothing. Where
//! a change stands ([`standing`](super::standing)), and what its landing would write
//! ([`landing`](crate::landing)), go by it.
//!
//! **A yes to the whole** ([`Rests::is_signed`]) is given only where each of these was looked
//! at and reads signed, for the account whose it has to be, and where a digest was made of
//! the seal. It does not say that the change may land: whose yes and whose no counts stands
//! beside it ([`Rests::voices`]).
//!
//! - **Of the change** (CHANGE-SETS-1289): its seal; each earlier version of its page; and
//!   each publication in which words first went out that it brings in, that its page quotes or
//!   that it moves within a file, with the same words there, and each version of that document
//!   before it.
//! - **Of the state** (CHANGE-SETS-1487): its snapshot; the record that this names, with its
//!   statement; each piece on the way to a file that the change touches and to the record of
//!   the judges, with every link that such a piece names; and each publication in which the
//!   words of such a file's path first went out. Where nothing is found at the record's path,
//!   or at a file's, every piece of the state is held, with every name and its words
//!   (CHANGE-SETS-1567): what does not hold then is told, and the path is among
//!   [`Rests::not_told`] or the record is [`NoRecord::NotTold`].
//!
//! **Everything comes from the one reading that verified it** (SIGNED-OPS-1820). The digest,
//! each file as it was and would be, its path, its mode and its version, every entry of each
//! piece on the way and the statement of the record beneath are handed back, and whoever lands
//! asks the board for none of them again. Asked again, all is read anew, and two answers can
//! be compared.
//!
//! **What it does not look at it says** ([`Rests::unlooked`]): whether the text beneath each
//! changed file reads signed (CHANGE-SETS-1490), and that a signature shows no address. What
//! the board can have kept back is said once a run ([`Asks::rests_on`], CHANGE-SETS-1498).
//!
//! The parts: [`thing`] is one thing with its word; `reading` the one reading, with the find
//! of where words first went out; `page` the sealed change; `ground` the state; `line` the
//! states one behind another; `record` how the record of the judges came; and [`said`] the
//! judgments.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use crate::address::{account_of, document_of};
use crate::board::answered::Answered;
use crate::board::frames::{T_REPLACES, T_SEALED_FOR};
use crate::board::{Board, Token};
use crate::tree::read::{home_of, Asked, Found, Reader, Refusal, Statement, StatementFault};
use crate::tree::state::order;
use crate::verify::reader::Reader as Signatures;
use crate::verify::word::{Retired, RESTS_ON};

use super::judged::{Of, Verdict};
use super::judges::{Judges, PATH};
use super::sealed::{self, Sealed};
use super::whose::{person_of, Brought, Change, Is, NoRecord, Record, Unread, Whose, WhyNot, Yes};

mod ground;
mod line;
mod page;
mod reading;
mod record;
pub mod said;
pub mod thing;

pub use ground::Piece;
pub use page::{Changed, NoDigest, Stretch};
pub(super) use record::Came;

use ground::{At, Ground};
use line::Kind;
use reading::{looked_before, Reading};
use record::Theirs;
use said::{Judged, Said};
use thing::{Side, Thing, What};

/// What no look of this answer finds, said in every one.
pub const UNLOOKED: [&str; 2] = [
    "Nobody looked whether the text beneath each changed file reads signed. Where the seal gives the SHA-256 of a file as it was, the text was held to that, so a false one is found that the change's maker was not shown. One that the maker, the judge and this look were shown alike would not have been found, nor, where the seal gives none, one that the judge and this look were.",
    "A true signature does not show at which address its content stood. An older state of the same owner's, or another act that the same account signed, can be served in the place of this one and reads signed there.",
];

/// What the board can keep back with nothing to show it, said once a run.
pub const KEPT_BACK: &str = "The board could have kept back a decline, an asking for another seal, a newer seal, or a yes of the person's to another list of judges. Nothing would then show it here.";

/// Asks a board what the landings of one run would rest on.
pub struct Asks<'b> {
    board: &'b Board,
    token: Option<&'b Token>,
    given: Cell<bool>,
    said: Cell<bool>,
    judged_at: Cell<Option<u64>>,
}

/// What the landing of a sealed change would rest on.
///
/// Two of them are equal where nothing of what they hold has moved.
#[derive(Debug, Clone, PartialEq)]
pub struct Rests {
    /// The seal that was asked about.
    pub seal: String,
    /// The state that the change was made over, by what the seal says; the one that was asked
    /// about, where the seal does not read.
    pub state: String,
    /// Another state that was asked about in its place. No yes to the whole is given then,
    /// since a landing goes over no other than the change's own.
    pub another_state: Option<String>,
    /// The account that the seal stands under, which made the change.
    pub maker: String,
    /// The seal, put together of what its signature covers; of one that does not read signed,
    /// as anybody reads it. `None` where it is no seal that this build knows whole.
    pub sealed: Option<Sealed>,
    /// The digest of what was read of the seal; or why there is none, and then no yes to it
    /// counts.
    pub digest: Result<String, NoDigest>,
    /// Each thing that the landing would rest on, with its word: the change's first.
    pub things: Vec<Thing>,
    /// Each file that the change touches, where a digest was made.
    pub files: Vec<Changed>,
    /// Each piece on the way, by what its signature covers.
    pub pieces: Vec<Piece>,
    /// The path of each file that the change touches, that the board does not show in the
    /// state, and of which it is not known whether anything stands there. Nothing lands over
    /// such a one.
    pub not_told: Vec<String>,
    /// What the record beneath says, where the state names one and it reads signed.
    pub record: Option<Beneath>,
    /// Whom the state's record of the judges names, held to its signatures.
    pub whose: Option<Whose>,
    /// Each other change on whose page words first went out that this one takes in.
    pub takes_from: Vec<TakenFrom>,
    /// What each account said of the change whose word counts on it, the person's first.
    pub voices: Vec<Voice>,
    /// What no look finds ([`UNLOOKED`]).
    pub unlooked: [&'static str; 2],
}

/// The record of the state beneath.
#[derive(Debug, Clone, PartialEq)]
pub struct Beneath {
    /// The address of its first word, which is the statement.
    pub address: String,
    /// The statement, as the board stores it.
    pub statement: Vec<u8>,
    /// What that says, with the patterns and the limits by which files were left out.
    pub says: Result<Statement, StatementFault>,
}

/// A change on whose page words first went out that another takes in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenFrom {
    /// The change, by its page.
    pub edition: String,
    /// The account that made it.
    pub maker: String,
    /// Whether a landing of it stands.
    pub landed: Landed,
}

/// Whether a landing of a change stands in a state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Landed {
    /// One does, in this state.
    Stands(String),
    /// None is served. A yes of its maker's does not count.
    No,
    /// It is not known: why, as a clause. A yes of its maker's does not count.
    NotTold(String),
}

/// What an account whose word counts said of the change.
#[derive(Debug, Clone, PartialEq)]
pub struct Voice {
    /// The account.
    pub account: String,
    /// Whose word it is.
    pub is: Is,
    /// Every reason for which no yes of this account counts on the change.
    pub why_not: Vec<WhyNot>,
    /// Whether a no of it keeps the change out.
    pub no_counts: bool,
    /// What it said of this seal.
    pub said: Said,
    /// What the person whose project it is said of each earlier seal that is a no, and holds;
    /// or of which this build does not know something, which keeps nothing out, and is told.
    pub earlier: Vec<Said>,
}

/// A key that signed what a landing would rest on, and was retired after that act. The act
/// counts as it did (CHANGE-SETS-1514).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredSince {
    /// Whose yes it signed; `None` where it signed the seal.
    pub yes_of: Option<String>,
    /// At which position it was retired; `None` where a record of the account was not read, so
    /// that it is not known whether it was.
    pub at: Option<u64>,
}

/// What of an account's keeps the change out.
#[derive(Debug, Clone, PartialEq)]
pub enum Against<'v> {
    /// This no, or this asking, of the seal that is named.
    Said(&'v str, &'v Judged),
    /// What this build does not know of its judgments: a clause.
    NotKnown(&'v str),
}

impl Voice {
    /// Returns what of this account's keeps the change out, by whatever word it reads.
    pub fn against(&self) -> Option<Against<'_>> {
        if !self.no_counts {
            return None;
        }
        if let Err(why) = &self.said.judged {
            return Some(Against::NotKnown(why));
        }
        std::iter::once(&self.said).chain(&self.earlier).find_map(|said| Some(Against::Said(&said.seal, said.against()?)))
    }

    /// Returns the yes of this account that counts on the change, where one does.
    pub fn yes(&self) -> Option<&Judged> {
        if !self.why_not.is_empty() || self.against().is_some() {
            return None;
        }
        self.said.yes()
    }
}

impl Rests {
    /// Returns whether each thing that the landing would rest on was looked at and reads
    /// signed, for the account whose it has to be, and a digest was made; and whether it is
    /// known of the record of the judges, and of each file of the change, that it stands in the
    /// state or that it does not.
    pub fn is_signed(&self) -> bool {
        let is_told = self.not_told.is_empty() && !self.whose.as_ref().is_some_and(|whose| matches!(whose.none, NoRecord::NotTold(_)));
        is_told && self.another_state.is_none() && self.digest.is_ok() && self.amiss().next().is_none()
    }

    /// Returns each key that was retired since it signed: that of the seal, and that of each yes
    /// that counts on the change.
    pub fn retired_since(&self) -> Vec<RetiredSince> {
        let told = |yes_of: Option<&String>, retired| match retired {
            Retired::No => None,
            Retired::Since(at) => Some(RetiredSince { yes_of: yes_of.cloned(), at: Some(at) }),
            Retired::NotKnown => Some(RetiredSince { yes_of: yes_of.cloned(), at: None }),
        };
        let seal = self.things.iter().find(|thing| thing.address == self.seal && thing.holds()).and_then(|thing| match &thing.reads {
            thing::Reads::Signed { retired, .. } => told(None, *retired),
            _ => None,
        });
        let yeses = self.voices.iter().filter_map(|voice| told(Some(&voice.account), voice.yes()?.retired()));
        seal.into_iter().chain(yeses).collect()
    }

    /// Returns an answer that holds nothing, for a test of what stands beside one.
    #[cfg(test)]
    pub(crate) fn of_nothing() -> Rests {
        Rests {
            seal: String::new(),
            state: String::new(),
            another_state: None,
            maker: String::new(),
            sealed: None,
            digest: Ok(String::new()),
            things: Vec::new(),
            files: Vec::new(),
            pieces: Vec::new(),
            not_told: Vec::new(),
            record: None,
            whose: None,
            takes_from: Vec::new(),
            voices: Vec::new(),
            unlooked: UNLOOKED,
        }
    }

    /// Returns each thing that stands in the way.
    pub fn amiss(&self) -> impl Iterator<Item = &Thing> {
        self.things.iter().filter(|thing| !thing.holds())
    }
}

impl<'b> Asks<'b> {
    /// Returns what asks `board`, under `token` where there is one, for one run.
    pub fn new(board: &'b Board, token: Option<&'b Token>) -> Asks<'b> {
        Asks { board, token, given: Cell::new(false), said: Cell::new(false), judged_at: Cell::new(None) }
    }

    /// Returns what has to be said once a run beside the answers, once one was given, and
    /// `None` ever after.
    pub fn rests_on(&self) -> Option<[&'static str; 2]> {
        (self.given.get() && !self.said.replace(true)).then_some([RESTS_ON, KEPT_BACK])
    }

    /// Reads what a landing of the change that was sealed as `seal`, over the state at
    /// `state`, would rest on: all anew, whatever was asked before.
    ///
    /// **Cost.** Each thing is asked for once. For the state the reads that find it, and some
    /// seven requests for each name in a piece on the way; for the change one look at each
    /// version that stood before its seal or before words that it takes in or moves; the key
    /// records of each account whose acts are looked at; the judgments of those whose word
    /// counts; and the states back to the landing that brought the record of the judges.
    ///
    /// **Where the record, or a file of the change, is not found** in a state that is looked at,
    /// every name of that state is judged: one request for each file that went out with its
    /// name, some few lists, and each such file's words, which the signature covers. An older
    /// state is such a one where the record came in later. Over projects as `skep import` makes
    /// them, a release build on the board's own machine, with files of some 1,300 bytes:
    ///
    /// | | 10 files | 5,000 files |
    /// |---|---|---|
    /// | the record is shown | 126 requests, 0.05 s | 245 requests, 4 s |
    /// | there is none | 92, 0.04 s | 5,334, 17 s |
    /// | a landing brought it, and the state before had none | 122, 0.06 s | 5,364, 16 s |
    /// | the change brings a file in, and there is no record | 62, 0.04 s | 5,212, 16 s |
    ///
    /// A look at the pieces alone that skep's own division would put the path in, which finds
    /// no record that another division holds, takes 117, 146 and 89 requests for the last
    /// three at 10 files, and 235, 265 and 2,352 at 5,000, in 2 to 4 s.
    ///
    /// # Errors
    ///
    /// A read that failed: then nothing is said of anything. What the board does not serve,
    /// or serves otherwise, is no error.
    pub fn about(&self, seal: &str, state: &str) -> Result<Rests, Refusal> {
        Ok(self.read(seal, Some(state), Rc::default())?.0)
    }

    /// Reads the same over the state that the seal itself says, in the one reading that
    /// `answered` keeps the answers of, and returns with it the reader that judged each act:
    /// whoever goes on over those two asks the board for none of it again.
    ///
    /// # Errors
    ///
    /// As [`Asks::about`]'s.
    pub(crate) fn over_its_own(&self, seal: &str, answered: Rc<Answered>) -> Result<(Rests, Signatures<'b>), Refusal> {
        self.read(seal, None, answered)
    }

    /// Reads what [`Asks::about`] does, in such a reading.
    ///
    /// # Errors
    ///
    /// As [`Asks::about`]'s.
    pub(crate) fn over(&self, seal: &str, state: &str, answered: Rc<Answered>) -> Result<(Rests, Signatures<'b>), Refusal> {
        self.read(seal, Some(state), answered)
    }

    /// Returns the lowest position of the board at which the last answer read a judgment.
    pub(crate) fn judged_at(&self) -> Option<u64> {
        self.judged_at.get()
    }

    fn read(&self, seal: &str, asked: Option<&str>, answered: Rc<Answered>) -> Result<(Rests, Signatures<'b>), Refusal> {
        let state = asked.unwrap_or_default();
        // The one finds and the other judges, over the same answers.
        let mut finds = Reader::new(self.board, self.token).in_one_reading(answered.clone());
        let hears = Reader::new(self.board, self.token).in_one_reading(answered.clone());
        let mut reading = Reading::new(self.board, self.token, answered);
        let maker = account_of(seal).unwrap_or_default();

        let mut page = reading.page(&finds, seal, &maker)?;
        let before = reading.versions_before(seal, &maker).map_err(Refusal::Halt)?;
        looked_before(&mut page.seal, before.iter().all(Thing::holds));
        let mut things: Vec<Thing> = [vec![page.seal.clone()], before, page.things.clone()].concat();

        let over = page.sealed.as_ref().map_or(state, |sealed| &sealed.says.state).to_string();
        let tree = home_of(&over).unwrap_or_default().to_string();
        let owner = account_of(&tree).unwrap_or_default();
        let ground = reading.ground(&mut finds, &over, &owner)?;
        let named: Vec<(String, String)> = page.sealed.iter().flat_map(|sealed| &sealed.says.files).map(page::named).collect();
        let (mut pieces, not_told) = reading.beneath(&ground, &named, &mut things)?;
        let (made, read) = reading.made(&over, &owner).map_err(Refusal::Halt)?;
        things.extend(read);
        let record = made.as_ref().and_then(|made| {
            let (first, statement) = (made.record.as_ref()?, made.statement.clone()?);
            Some(Beneath { address: format!("{}.{}", first.chain, first.first), says: Statement::of(&statement), statement })
        });

        let laid = match &ground.found {
            Ok(found) => reading.laid(&finds, &page, found)?,
            Err(why) => Err(page.sealed.as_ref().err().map_or_else(|| NoDigest::NotRead(format!("the state that it is over does not read: {why}")), |no| NoDigest::NoSeal(no.clone()))),
        };
        let (mut files, digest) = match laid {
            Ok((files, digest)) => (files, Ok(digest)),
            Err(no) => (Vec::new(), Err(no)),
        };
        for file in &mut files {
            reading.moved_words(file, &mut things)?;
        }

        let whose = self.whose(&mut reading, &mut finds, &ground, &tree, &mut pieces, &mut things)?;
        let own = document_of(seal);
        let takes_from = taken_from(&mut reading, &finds, &page, own.as_deref(), &over, &owner)?;
        let change = Change {
            maker: maker.clone(),
            takes_words_of: takes_from.iter().filter(|other| !matches!(other.landed, Landed::Stands(_))).map(|other| other.maker.clone()).collect(),
            // It did not land yet, so the keys count that are there now.
            before: None,
            is_of_the_record_alone: !named.is_empty() && named.iter().all(|(_, path)| path == PATH),
        };
        let voices = match &whose {
            // Of what is no version's address nobody can have said anything.
            Some(whose) if document_of(seal).is_some() => self.voices(&mut reading, &hears, whose, seal, &change, &digest)?,
            _ => Vec::new(),
        };
        reading.tells_what_was_found(&mut things).map_err(Refusal::Halt)?;
        self.given.set(true);
        self.judged_at.set(hears.oldest());
        let rests = Rests {
            seal: seal.to_string(),
            another_state: asked.filter(|asked| *asked != over).map(str::to_string),
            state: over,
            maker,
            sealed: page.sealed.as_ref().ok().cloned(),
            digest,
            things: once(things),
            files,
            pieces,
            not_told,
            record,
            whose,
            takes_from,
            voices,
            unlooked: UNLOOKED,
        };
        Ok((rests, reading.acts))
    }

    /// Tells whom the record of the judges names in the state, and judges what leads to it.
    fn whose(&self, reading: &mut Reading<'_>, finds: &mut Reader<'_>, ground: &Ground, tree: &str, pieces: &mut Vec<Piece>, things: &mut Vec<Thing>) -> Result<Option<Whose>, Refusal> {
        let owner = ground.owner.clone();
        let Some(person) = person_of(&owner) else { return Ok(None) };
        let mut own = Vec::new();
        let at = reading.entry(ground, PATH, &mut own)?;
        // Where it is not known something that was judged for it does not hold.
        let amiss = || own.iter().find(|thing| !thing.holds()).cloned().unwrap_or_else(|| Reading::limited(Side::State, What::Snapshot, &ground.snapshot, &owner, reading.acts.nothing_at(&ground.snapshot)));
        let (record, none) = match &at {
            At::Nothing => (None, NoRecord::Signed),
            At::NotTold if ground.stands(PATH) => (Some(Record { says: unread(finds, ground)?, brought: Brought::Unknown { snapshot: ground.snapshot.clone(), why: amiss().to_string() }, looked: Vec::new() }), NoRecord::HasOne),
            At::NotTold => (None, NoRecord::NotTold(Box::new(amiss()))),
            At::Stands(entry) => {
                let named = std::iter::once(entry.link.clone()).chain(entry.version.clone());
                for piece in reading.pieces(ground, named, &mut own)? {
                    if !pieces.iter().any(|known| known.address == piece.address) {
                        pieces.push(piece);
                    }
                }
                let mut looked = Vec::new();
                let aside = match &ground.found {
                    Ok(found) => super::whose::line_of(finds, found)?.err(),
                    Err(_) => None,
                };
                let brought = match aside {
                    Some(aside) => Err(aside),
                    None => {
                        let until = followed(reading, finds, ground, tree)?;
                        Ok(reading.came(finds, ground, entry, &Theirs { tree, owner: &owner, person: &person, until }, &mut looked)?)
                    }
                };
                let says = match &brought {
                    Ok(Came { bytes: Some(bytes), .. }) => Judges::of(bytes).map_err(Unread::Unknown),
                    _ => unread(finds, ground)?,
                };
                (Some(Record { says, brought: brought.map_or_else(|brought| brought, |came| came.brought), looked: once(looked) }), NoRecord::HasOne)
            }
        };
        things.extend(own);
        Ok(Some(Whose { tree: tree.to_string(), state: ground.snapshot.clone(), owner, person, record, none }))
    }

    /// Reads what each account said of the change whose word counts on it.
    fn voices(&self, reading: &mut Reading<'_>, finds: &Reader<'_>, whose: &Whose, seal: &str, change: &Change, digest: &Result<String, NoDigest>) -> Result<Vec<Voice>, Refusal> {
        let mut accounts = vec![whose.person.clone()];
        accounts.extend(whose.judges().ok().into_iter().flat_map(|says| says.judges.iter().cloned()).filter(|judge| *judge != whose.person));
        let edition = document_of(seal).unwrap_or_default();
        let own = sealed::number_of(&edition, seal).unwrap_or(1);
        let mut voices = Vec::with_capacity(accounts.len());
        for account in accounts {
            let word = whose.word_of(self.board, &account, change).map_err(Refusal::Halt)?;
            let is_the_person = account == whose.person;
            let said = reading.said(finds, &Of { seal, account: &account, is_the_person, before: None }, digest)?;
            let mut earlier = Vec::new();
            // Of an earlier seal only the person's no goes on holding (CHANGE-SETS-1207).
            for number in if is_the_person { 1..own } else { 0..0 } {
                let seal = sealed::version(&edition, number);
                let said = reading.said(finds, &Of { seal: &seal, account: &account, is_the_person, before: None }, &Err(NoDigest::NotRead("an earlier seal is not read for a yes".to_string())))?;
                if said.judged.is_err() || said.against().is_some_and(|one| one.judgment.verdict == Verdict::Declined) {
                    earlier.push(said);
                }
            }
            let why_not = match word.yes {
                Yes::Counts { .. } => Vec::new(),
                Yes::DoesNot(why) => why,
            };
            voices.push(Voice { account, is: word.is, why_not, no_counts: word.no_counts, said, earlier });
        }
        Ok(voices)
    }
}

/// Tells how the record of the judges that stands in `found` came there, with all that was
/// judged for it, in a reading of its own.
///
/// # Errors
///
/// A read that failed.
pub(super) fn of_the_record(finds: &mut Reader<'_>, found: &Found, owner: &str, person: &str, until: Option<u64>) -> Result<(Came, Vec<Thing>), Refusal> {
    let (board, token) = finds.under();
    let (mut reading, mut things) = (Reading::new(board, token, Rc::default()), Vec::new());
    let ground = reading.ground(finds, &found.acted.snapshot, owner)?;
    let came = match reading.entry(&ground, PATH, &mut things)? {
        At::Stands(entry) => {
            let theirs = Theirs { tree: &found.acted.tree.address, owner, person, until };
            reading.came(finds, &ground, &entry, &theirs, &mut things)?
        }
        At::Nothing | At::NotTold => Came { brought: record::ends(&ground.snapshot, &things), bytes: None },
    };
    Ok((came, once(things)))
}

/// Returns each of `things` once, in the order in which they were met.
fn once(things: Vec<Thing>) -> Vec<Thing> {
    let (mut at, mut all): (BTreeMap<_, usize>, Vec<Thing>) = (BTreeMap::new(), Vec::new());
    for thing in things {
        match at.entry((thing.side, thing.what, thing.address.clone())) {
            std::collections::btree_map::Entry::Vacant(free) => {
                free.insert(all.len());
                all.push(thing);
            }
            // What is wrong with it is told wherever it was met.
            std::collections::btree_map::Entry::Occupied(known) if all[*known.get()].holds() => all[*known.get()] = thing,
            std::collections::btree_map::Entry::Occupied(_) => {}
        }
    }
    all.sort_by_key(|thing| thing.side);
    all
}

/// Reads the record as the board serves it, for whoever is told of one that names nobody.
fn unread(finds: &Reader<'_>, ground: &Ground) -> Result<Result<Judges, Unread>, Refusal> {
    let found = match &ground.found {
        Ok(found) => found,
        Err(what) => return Ok(Err(Unread::NoState(what.clone()))),
    };
    Ok(super::whose::bytes_of(finds, found)?.and_then(|bytes| Judges::of(&bytes).map_err(Unread::Unknown)))
}

/// Returns when the state was followed by another that its owner signed, where it was.
fn followed(reading: &mut Reading<'_>, finds: &Reader<'_>, ground: &Ground, tree: &str) -> Result<Option<u64>, Refusal> {
    let links = reading.own_links(finds, &ground.owner, Asked { home: Some(tree), to: Some(&ground.snapshot), ty: &[T_REPLACES], ..Asked::default() })?;
    let mut behind: Vec<String> = links.into_iter().filter_map(|(_, link)| link.filter(|link| link.to_exactly(&ground.snapshot))?.from.first().map(|span| span.start.clone())).filter(|from| home_of(from) == Some(tree)).collect();
    behind.sort_by(|a, b| order(a, b));
    for next in behind {
        if let (Some(made), _) = reading.made(&next, &ground.owner).map_err(Refusal::Halt)? {
            if made.replaces.as_deref() == Some(ground.snapshot.as_str()) {
                return Ok(Some(made.at));
            }
        }
    }
    Ok(None)
}

/// Finds each other change on whose page words first went out that this one takes in, and
/// whether a landing of it stands in the state at `over`.
fn taken_from(reading: &mut Reading<'_>, finds: &Reader<'_>, page: &page::Page, own: Option<&str>, over: &str, owner: &str) -> Result<Vec<TakenFrom>, Refusal> {
    let mut all: Vec<TakenFrom> = Vec::new();
    for version in reading.takes_from(page)? {
        let Some(edition) = reading.change_of(&version)?.filter(|edition| Some(edition.as_str()) != own) else { continue };
        if all.iter().any(|known| known.edition == edition) {
            continue;
        }
        let maker = account_of(&edition).unwrap_or_default();
        let landed = landed(reading, finds, &edition, over, owner)?;
        all.push(TakenFrom { edition, maker, landed });
    }
    Ok(all)
}

/// Tells whether a landing of the change at `edition` stands in the state at `over`.
fn landed(reading: &mut Reading<'_>, finds: &Reader<'_>, edition: &str, over: &str, owner: &str) -> Result<Landed, Refusal> {
    let mut from = Vec::new();
    for (link, value) in reading.own_links(finds, owner, Asked { to: Some(edition), ty: &[T_SEALED_FOR], ..Asked::default() })? {
        let is_of_it = |value: &crate::board::LinkValue| value.typed_exactly(T_SEALED_FOR) && value.to.iter().any(|span| span.is_unit() && sealed::number_of(edition, &span.start).is_some());
        match value {
            None => return Ok(Landed::NotTold(format!("the board names the link {link} and does not serve it"))),
            Some(value) if !is_of_it(&value) => {}
            Some(_) => {
                let (thing, own) = reading.link_of(Side::State, What::SealedFor, &link, owner).map_err(Refusal::Halt)?;
                match own {
                    Some(own) => from.extend(own.from.iter().map(|span| span.start.clone())),
                    None => return Ok(Landed::NotTold(thing.to_string())),
                }
            }
        }
    }
    if from.is_empty() {
        return Ok(Landed::No);
    }
    let (mut stands, mut in_doubt) = (None, None);
    let walked = reading.walk_back(over, owner, |made| {
        // Of a landing in one commit its signature tells the seal, and no other link does.
        if let Some(sealed) = &made.landed_from {
            let of_it = sealed.iter().filter(|seal| sealed::number_of(edition, seal).is_some()).count();
            if of_it > 0 {
                stands = Some(made.snapshot.clone());
                if sealed.len() > 1 {
                    in_doubt = in_doubt.take().or(Some(format!("the landing that made the state {} names {} versions as what was sealed for it", made.snapshot, sealed.len())));
                }
            }
            return stands.is_none();
        }
        let first = made.record.as_ref().map(|first| format!("{}.{}", first.chain, first.first));
        match made.kind() {
            Kind::Landing if first.is_some_and(|first| from.contains(&first)) => stands = Some(made.snapshot.clone()),
            Kind::AsksNobody { takes_back: true } => in_doubt = in_doubt.take().or(Some(format!("the act that made the state {} can have taken it back", made.snapshot))),
            Kind::Unknown(why) => in_doubt = in_doubt.take().or(Some(format!("of the state {} {why}", made.snapshot))),
            _ => {}
        }
        stands.is_none()
    });
    if let Err((_, things)) = walked.map_err(Refusal::Halt)? {
        return Ok(Landed::NotTold(things.iter().find(|thing| !thing.holds()).map_or_else(|| "a state on the way was not read".to_string(), ToString::to_string)));
    }
    Ok(match (stands, in_doubt) {
        (Some(_), Some(why)) => Landed::NotTold(why),
        (Some(state), None) => Landed::Stands(state),
        // Its link leads from no state that this one was made over.
        (None, _) => Landed::No,
    })
}
