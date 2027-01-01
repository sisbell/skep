//! Which seal a landing brought in, and whose change that was: by the link that counts, and
//! by no other (CHANGE-SETS-1395).
//!
//! Whoever owns a project can write one more link from a landing's record at any time, and
//! whoever runs the board can serve one that nobody wrote. So a link tells what was sealed
//! for a landing only where it was made at the landing's own position and the landing's
//! signature covers it. Where two count so, nobody goes by either.
//!
//! **Who asks.** [`Seals::of`] tells it of a state to whoever moves a change past its own
//! landing, and [`Seals::change_of`] names the change that brought a line in, with its maker
//! (CHANGE-SETS-1063). [`recorded`] finds the landing of a seal for whoever tells where a
//! change stands. [`at_its_position`] is for a landing that goes into git, which is refused
//! for no word of its signature (TREE-RECORD-2054).
//!
//! **Held to the records** (CHANGE-SETS-1501). `verify::line` walks back from the project's
//! current state, and holds the seal to the digest in the landing's record. Where a record
//! behind the landing says nothing of those before it, as an undo's, or is one that this build
//! does not read, the landing's own signature tells the seal, and its own record the digest.
//!
//! **What is not known is said by name**: a landing whose record is of a later form, one that
//! does not read signed, and one in whose seal's place another is served.

use std::rc::Rc;

use super::rests::thing::Reads;
use super::sealed::{self, NoSeal, Sealed};
use crate::address::document_of;
use crate::board::answered::Answered;
use crate::board::frames::T_SEALED_FOR;
use crate::board::LinkValue;
use crate::hex;
use crate::tree::landed::{Landed, Misread};
use crate::tree::read::{Asked, Reader, Refusal};
use crate::verify::line::{NotCompared, Seal};
use crate::verify::reader::Reader as Signatures;
use crate::verify::word::{Covers, Landing, LinkRead, Met, NotDeterminable, RecordFault, Word};

/// What was sealed for a landing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SealedFor {
    /// This version.
    One(String),
    /// Nothing: no link counts.
    Nothing,
    /// It is not known: why, as a clause.
    Unknown(String),
}

/// A change that a landing brought in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brought {
    /// The seal that landed.
    pub seal: String,
    /// The change's page.
    pub edition: String,
    /// Its title.
    pub title: Vec<u8>,
    /// The account that made it.
    pub maker: String,
}

/// Tells of the landings of one project what was sealed for each, in one reading: it asks the
/// board for nothing twice, and what came since it was begun it does not know.
pub(crate) struct Seals<'b> {
    tree: String,
    trees: Reader<'b>,
    signatures: Signatures<'b>,
}

fn two(count: usize) -> String {
    format!("its record names {count} versions as what was sealed for it")
}

fn stated(state: Option<&str>) -> &str {
    state.unwrap_or("no state")
}

fn unread(fault: &RecordFault) -> String {
    match fault {
        RecordFault::LaterForm(form) => format!("the statement of its record is of a later form, {form}, which this build does not know"),
        RecordFault::Misspelt(what) => format!("the statement of its record is none that this build reads: {what}"),
        RecordFault::AnotherThanRecorded { by } => format!("its record is another than the one that the record of the later state {by} gives"),
        RecordFault::BaseIsNotTheReplaced { base, replaced } => format!("its record says that it went over {}, and the state says that it replaced {}", stated(base.as_deref()), stated(replaced.as_deref())),
        RecordFault::NoneThere => "a later record says that it has a record, and none is served".to_string(),
        RecordFault::SaysNoneBeneath { beneath } => format!("its record says that the state beneath, {beneath}, has none, and it has one"),
        RecordFault::NoSnapshot => "no state of the project is served there".to_string(),
    }
}

fn no_seal(no: &NoSeal) -> String {
    match no {
        NoSeal::NoVersion | NoSeal::NoSeal => "it does not read as a seal".to_string(),
        NoSeal::Unknown(fault) => fault.to_string(),
    }
}

/// Returns what the one link of `landing` to what was sealed names.
fn named_by(landing: &Landing) -> SealedFor {
    let seal = |link: &LinkRead| match link.to.as_slice() {
        [one] if one.is_unit() => Some(one.start.clone()),
        _ => None,
    };
    let seals: Vec<Option<String>> = landing.sealed().map(seal).collect();
    match seals.as_slice() {
        [] => SealedFor::Nothing,
        [Some(seal)] => SealedFor::One(seal.clone()),
        [None] => SealedFor::Unknown("its link to what was sealed for it does not name one version".to_string()),
        several => SealedFor::Unknown(two(several.len())),
    }
}

/// Returns the landing that made `state`, where its signature says that one did.
///
/// # Errors
///
/// The inner one is the word of a state that does not read signed; the outer one a read that
/// failed.
fn landing_of(signatures: &Signatures<'_>, state: &str) -> Result<Result<Option<std::sync::Arc<Landing>>, Word>, Refusal> {
    Ok(match signatures.word_of(state).map_err(Refusal::Halt)?.word {
        Word::Signed(signed) => Ok(match signed.covers {
            Covers::Landing { landing, .. } if landing.state == state => Some(landing),
            _ => None,
        }),
        word => Err(word),
    })
}

/// Returns whether what was met on the way to `state` says nothing of that landing: a record
/// behind it that does not give the one before, or that nobody can go by here, one that an act
/// took over from an earlier state among them.
fn is_of_another(met: &Met, state: &str) -> bool {
    match met {
        Met::BehindAnAct { .. } => true,
        Met::NotSigned { address, .. } => address != state,
        Met::RecordDoesNotHold { state: at, why: RecordFault::LaterForm(_) | RecordFault::Misspelt(_) | RecordFault::BaseIsNotTheReplaced { .. } } => at != state,
        _ => false,
    }
}

impl<'b> Seals<'b> {
    /// Returns it for the project at `tree`, asking the board that `reader` reads.
    pub(crate) fn new(reader: &Reader<'b>, tree: &str) -> Seals<'b> {
        let (board, token) = reader.under();
        let answered: Rc<Answered> = Rc::default();
        Seals { tree: tree.to_string(), trees: Reader::new(board, token).in_one_reading(Rc::clone(&answered)), signatures: Signatures::new(board, token).in_one_reading(answered) }
    }

    /// Tells what was sealed for the landing that made `state`.
    ///
    /// **Cost.** The project's states by two listings, once; the landing whole; two requests
    /// for each state on the way to it from the current one; and the seal, with the files of
    /// the state beneath it.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub(crate) fn of(&mut self, state: &str) -> Result<SealedFor, Refusal> {
        let answer = self.signatures.project(&self.tree)?.seal(Some(state))?.answer;
        let unknown = |why: String| Ok(SealedFor::Unknown(why));
        match answer {
            Seal::TheSame { seal, .. } => Ok(SealedFor::One(seal)),
            Seal::Another { seal, .. } => unknown(another(&seal)),
            Seal::NotCompared { why: NotCompared::Record(fault), .. } => unknown(unread(&fault)),
            Seal::NotCompared { seal, why: NotCompared::NoDigest(why) } => unknown(format!("what it landed, {seal}, could not be held to its record: {why}")),
            Seal::Two(several) => unknown(two(several.len())),
            Seal::NoLanding => Ok(SealedFor::Nothing),
            Seal::NotDeterminable(NotDeterminable { met, .. }) if is_of_another(&met, state) => self.by_itself(state),
            Seal::NotDeterminable(NotDeterminable { met: Met::NotSigned { word, .. }, .. }) => unknown(format!("it {}", Reads::of(&word, state))),
            Seal::NotDeterminable(NotDeterminable { met: Met::RecordDoesNotHold { why, .. }, .. }) => unknown(unread(&why)),
            Seal::NotDeterminable(limit) => unknown(format!("what was sealed for it could not be determined ({:?})", limit.met)),
        }
    }

    /// The same by the landing's own signature and its own record.
    fn by_itself(&mut self, state: &str) -> Result<SealedFor, Refusal> {
        let landing = match landing_of(&self.signatures, state)? {
            Ok(Some(landing)) => landing,
            Ok(None) => return Ok(SealedFor::Nothing),
            Err(word) => return Ok(SealedFor::Unknown(format!("it {}", Reads::of(&word, state)))),
        };
        let named = named_by(&landing);
        let SealedFor::One(seal) = &named else { return Ok(named) };
        let recorded = match landing.statement().map(Landed::of) {
            Some(Ok(landed)) => hex::encode(&landed.read),
            Some(Err(Misread::LaterForm(form))) => return Ok(SealedFor::Unknown(unread(&RecordFault::LaterForm(form)))),
            Some(Err(misspelt)) => return Ok(SealedFor::Unknown(unread(&RecordFault::Misspelt(misspelt.to_string())))),
            None => return Ok(SealedFor::Unknown("its record does not begin with a statement of its own".to_string())),
        };
        let not_held = |why: String| Ok(SealedFor::Unknown(format!("what it landed, {seal}, could not be held to its record: {why}")));
        let look = match sealed::read(&self.trees, seal)? {
            Ok(read) => sealed::look(&mut self.trees, &read),
            Err(no) => return not_held(no_seal(&no)),
        };
        match look {
            Ok(Ok((_, look))) if look.digest == recorded => Ok(named),
            Ok(Ok(_)) => Ok(SealedFor::Unknown(another(seal))),
            Ok(Err(no)) => not_held(no_seal(&no)),
            Err(refusal) if refusal.is_of_the_read() => Err(refusal),
            Err(refusal) => not_held(refusal.to_string()),
        }
    }

    /// Names the change that the landing which made `state` brought in; or why it is not
    /// known, as a clause.
    ///
    /// **Cost.** As [`Seals::of`].
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub(crate) fn change_of(&mut self, state: &str) -> Result<Result<Brought, String>, Refusal> {
        let seal = match self.of(state)? {
            SealedFor::One(seal) => seal,
            SealedFor::Nothing => return Ok(Err("no signature of a landing covers a link from its record to what was sealed".to_string())),
            SealedFor::Unknown(why) => return Ok(Err(why)),
        };
        // By the very answers that were held to the record.
        Ok(match sealed::read(&self.trees, &seal)? {
            Ok(Sealed { version, edition, says, title, .. }) => Ok(Brought { seal: version, edition, title, maker: says.maker }),
            Err(no) => Err(format!("what it landed, {seal}, is not known: {}", no_seal(&no))),
        })
    }
}

fn another(seal: &str) -> String {
    format!("another seal is served at {seal} than the one that was read as it landed")
}

/// Tells what was sealed for the landing that made `state` at the position `at`, whose record
/// is `record`, in a project of `owner`'s: where the landing reads signed by its signature, and
/// else by what the board serves at that very position, since no landing is kept out of git for
/// the word of its signature (TREE-RECORD-2054). Whoever asks holds the seal to the digest in
/// the landing's record.
///
/// # Errors
///
/// What fails of a read.
pub(crate) fn at_its_position(reader: &Reader<'_>, signatures: &Signatures<'_>, state: &str, at: u64, record: &str, owner: &str) -> Result<SealedFor, Refusal> {
    match landing_of(signatures, state)? {
        Ok(Some(landing)) => return Ok(named_by(&landing)),
        // Another act made the state, so no link was made with it.
        Ok(None) => return Ok(SealedFor::Nothing),
        Err(_) => {}
    }
    let first = format!("{record}.0.1.1");
    let keep = |_: &str, value: &LinkValue| value.typed_exactly(T_SEALED_FOR) && value.from.iter().any(|span| span.start == first) && value.at == Some(at);
    let links = reader.every_of(owner, Asked { from: Some(&first), ty: &[T_SEALED_FOR], ..Asked::default() }, keep)?;
    Ok(match links.as_slice() {
        [] => SealedFor::Nothing,
        [(link, value)] => match value.to.as_slice() {
            [seal] if seal.is_unit() => SealedFor::One(seal.start.clone()),
            _ => SealedFor::Unknown(format!("the link {link} does not name one version that was sealed")),
        },
        several => SealedFor::Unknown(two(several.len())),
    })
}

/// Finds the link by which a landing of `owner`'s says that it brought in the seal at
/// `version`. One of which it could not be determined whether a landing's signature covers it
/// is given too: whether the seal has landed is not known then.
///
/// **Cost.** A query, and the act of each such link of the owner's.
///
/// # Errors
///
/// What fails of a read.
pub(crate) fn recorded(reader: &Reader<'_>, version: &str, owner: &str) -> Result<Option<String>, Refusal> {
    let keep = |_: &str, value: &LinkValue| value.typed_exactly(T_SEALED_FOR) && value.to_exactly(version);
    let links = reader.every_of(owner, Asked { to: Some(version), ty: &[T_SEALED_FOR], ..Asked::default() }, keep)?;
    if links.is_empty() {
        return Ok(None);
    }
    let (board, token) = reader.under();
    let mut signatures = Signatures::new(board, token);
    if let Some(answered) = reader.answers() {
        signatures = signatures.in_one_reading(answered);
    }
    for (link, _) in links {
        let counts = match signatures.word_of(&link).map_err(Refusal::Halt)?.word {
            Word::Signed(signed) => matches!(&signed.covers, Covers::Landing { landing, .. } if landing.sealed().any(|one| one.address == link)),
            // No act's signature covers it, whatever it stands beside.
            Word::NotDeterminable(NotDeterminable { met: Met::NotOfTheLanding { .. } | Met::NotAmongTheSigned { .. }, .. }) => false,
            Word::NotDeterminable(_) => true,
            _ => false,
        };
        if counts {
            return Ok(Some(link));
        }
    }
    Ok(None)
}

/// Returns whether `seal` is a version of the page `edition`.
pub(crate) fn is_of(seal: &str, edition: &str) -> bool {
    document_of(seal).as_deref() == Some(edition)
}
