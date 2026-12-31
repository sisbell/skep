//! The owner's line past the check for secrets, written and taken back.
//!
//! The reading of the lines, and which of them counts, is [`crate::allow`]'s;
//! what is found in a draft or a file, for the owner to pick from, is
//! [`crate::allow::values`]'. This composition holds the two writes, each from
//! the owner's own signed session.
//!
//! **Where a line may be written** ([`Place::of`], PUB-3001). In the first
//! document of an account whose own lines count for it. An agent's account and
//! one that another account's keys open are told whose act it is instead, since a
//! line written there would be public for good and let nothing pass. A board that
//! nobody has claimed takes no such record, and neither does an older skep's; and an
//! account that nobody has written in yet has no first document
//! ([`Place::has_a_home`]). All are told before anything is written.
//!
//! **A line** ([`write()`]) is up to four writes, in this order:
//!
//! 1. a private draft for the key, where the account has none;
//! 2. the key in it, and nothing else (PUB-2918);
//! 3. the record, in the first document;
//! 4. the link that makes it a line.
//!
//! One key serves all of an account's lines. **A run that stopped is gone on with
//! by reading**: a key that stands is found, by a line that names it or else among
//! the account's own drafts, by the width and the form of what they hold; and a
//! record whose link is missing is linked and not written again, since the same
//! record signed twice is the same bytes. Where the stop left a draft made for the
//! key with nothing in it, nothing tells it from one a person has just made, so it
//! is left alone and named.
//!
//! **What a stop says stands is what stands** ([`Unfinished`]). A write whose answer
//! was lost is asked for once more under its own id, which writes nothing twice, and
//! is then read back. Where that read gives no answer either, it is said that nobody
//! knows, and never that nothing was written.
//!
//! The line names the latest one for the same value, taken back or not
//! (PUB-2917), and is done only once it is read back and counts (SIGNED-OPS-1607).
//!
//! **Taking a line back** ([`take_back`]) is one write: a retraction of its link,
//! in the same document. It asks nothing (PUB-3002). **What is taken back is what
//! counts for the value**: a newer line takes the place of an older one, whose
//! address its owner may still have, and to retract that one would stop nothing. So
//! an address leads to the line that counts for its value now, which is named; and
//! the value is said to be stopped only once the lines, read again, let it pass no
//! more. Two lines under two keys, as two runs at one moment make them, cannot be
//! told for one value's without the value: such a one is named too.
//!
//! No value, no fingerprint and no key stands in anything this module answers.

use std::cell::Cell;
use std::fmt;

use skep_address::Address;
use skep_identity::{entry_body_nullify, unit_span, BoardTerm, DocTerm, EntrySlot, LinkSlots};
use skep_registry::{defines_type, t_allow_line, AllowLine, Day, Hex64};

use super::attest_member;
use super::handshake::Session;
use super::registry_record::{allow_line_text, deposit_allow_line, signing_term, unlinked_atom};
use crate::address::{doc_1_of, document_of, parse_address, FIRST_ORDINARY_DOCUMENT};
use crate::allow::values::Value;
use crate::allow::{keys_at, whose, Key, Lines, Whose, KEY_WIDTH};
use crate::board::{acked_addr, acked_at, answers, frames, send_write, Answer, Board, Rejection, Token, T_RETRACTION};
use crate::ceremony::deposit::{closed_face, shape_face};
use crate::halt::{Face, Halt};
use crate::share::{issued, GrantState, Grantee};
use crate::sign::{fresh_bytes, Signer};

/// Where an account's lines are written, and whose they are.
#[derive(Debug, Clone)]
pub struct Place {
    whose: Whose,
}

/// Why an account writes no line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoPlace {
    /// Nobody has claimed the board, so it takes no such record.
    Unclaimed,
    /// The board does not know the record: an older skep runs it.
    Older,
    /// Another account's lines count for this one: its owner's.
    Anothers {
        /// The account asked for.
        account: String,
        /// The account whose lines count.
        owner: String,
    },
    /// What had to be read could not be.
    Halt(Halt),
}

impl From<Halt> for NoPlace {
    fn from(halt: Halt) -> NoPlace {
        NoPlace::Halt(halt)
    }
}

impl Place {
    /// Returns the place of `account`'s own lines.
    ///
    /// # Errors
    ///
    /// [`NoPlace`], in the order of its variants but the halt, which a read can
    /// answer at any.
    pub fn of(board: &Board, account: &str) -> Result<Place, NoPlace> {
        if board.board_term()?.is_none() && board.health()?.claimant().is_none() {
            return Err(NoPlace::Unclaimed);
        }
        // A board names every type it knows, for a guest too.
        let known = frames::find_links_ftt(&defines_type().to_string(), &t_allow_line().to_string());
        if board.guest_addrs(&known)?.is_empty() {
            return Err(NoPlace::Older);
        }
        match whose(board, account)? {
            Some(whose) if whose.account == account => Ok(Place { whose }),
            Some(whose) => Err(NoPlace::Anothers { account: account.to_string(), owner: whose.account }),
            None => Err(NoPlace::Unclaimed),
        }
    }

    /// Returns the account.
    pub fn account(&self) -> &str {
        &self.whose.account
    }

    /// Returns the document the lines stand in, the account's first.
    pub fn document(&self) -> String {
        doc_1_of(&self.whose.account)
    }

    /// Returns whether that document stands: nobody has written in the account yet
    /// where it does not, and what makes it is an act of its own.
    ///
    /// # Errors
    ///
    /// The read's.
    pub fn has_a_home(&self, board: &Board, token: &Token) -> Result<bool, Halt> {
        let v = asked(board, token, &frames::doc_metadata(&[&self.document()]), "reading the account's first document")?;
        match Rejection::of_one(&v) {
            Some(rejection) if rejection.key() == "doc_not_registered" => Ok(false),
            Some(rejection) => Err(rejection.refused_one(&v)),
            None => Ok(true),
        }
    }

    /// Reads who can read the draft that the key of its lines stands in, `draft`,
    /// or one of the account's that is yet to be made: whoever can may try guesses
    /// against each line, for good.
    ///
    /// # Errors
    ///
    /// The reads'.
    pub fn readers(&self, board: &Board, token: &Token, draft: Option<&str>) -> Result<Readers, Halt> {
        let of = draft.unwrap_or(self.account());
        let opens = |prefix: &str| of == prefix || of.starts_with(&format!("{prefix}."));
        let granted = issued(board, Some(token), self.account())?.into_iter().filter(|(grant, state)| *state == GrantState::Live && opens(&grant.prefix.to_string()));
        Ok(Readers { machine: board.health()?.body["auth"]["local_trust"].as_bool() == Some(true), granted: granted.map(|(grant, _)| grant.grantee).collect() })
    }

    /// Reads its lines, all of them.
    ///
    /// # Errors
    ///
    /// The reads': what is not known is no ground to write on.
    pub fn lines(&self, board: &Board, token: &Token) -> Result<Lines, Halt> {
        Lines::all_of(board, token, &self.whose)
    }

    /// Returns what a new line for `value` would say beside its fingerprint, so
    /// that its owner is told before it is written: the draft its key stands in,
    /// where there is one already, and the line it would replace.
    pub fn before(&self, lines: &Lines, value: &Value) -> Before {
        Before {
            key: lines.a_key().and_then(|(address, _)| document_of(&address.to_string())),
            replaces: value.whole().and_then(|whole| lines.latest(whole)).map(|line| line.link.clone()),
        }
    }
}

/// Who can read a private draft of an account's, beside the accounts above and
/// beneath it and whoever runs the board.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readers {
    /// Whether whatever runs on the board's machine can: the board trusts it.
    pub machine: bool,
    /// Those that a grant names.
    pub granted: Vec<Grantee>,
}

/// What a line would tell every reader, as far as it is known before it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Before {
    /// The private draft that holds the key; nothing where the act makes it.
    pub key: Option<String>,
    /// The line it would take the place of.
    pub replaces: Option<Address>,
}

/// What [`write()`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Written {
    /// A line was written, and it counts.
    Line {
        /// Its address.
        line: Address,
        /// The line it took the place of.
        replaces: Option<Address>,
        /// The private draft that its key stands in.
        key: String,
    },
    /// A line that says the same stands already, and nothing was written.
    Unchanged {
        /// Its address.
        line: Address,
    },
}

/// Why a line was not written, or not taken back, and what stands of the act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unfinished {
    /// What the act met.
    pub halt: Halt,
    /// What stands of it, a sentence each, and what to do.
    pub stands: Vec<String>,
    /// Whether something of it stands, or may: `false` says that the board holds
    /// nothing more than it did.
    pub wrote: bool,
}

impl fmt::Display for Unfinished {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.halt)?;
        self.stands.iter().try_for_each(|one| write!(f, "\n  {one}"))
    }
}

/// What is said of a run that ended with no line.
const NO_LINE: &str = "No line was written, so nothing is let pass by this. Run the same line again: it goes on from what stands.";

/// What is said of a run whose last write got no answer, and whose line is not found.
const LINE_NOT_KNOWN: &str = "Whether the line is written is not known: no answer says it. It is not found yet, which is no proof that it will not be. Run the same line again: it reads what stands, and writes no second one.";

impl Unfinished {
    /// Returns the stop of an act that wrote nothing.
    fn unwritten(halt: impl Into<Halt>) -> Unfinished {
        Unfinished { halt: halt.into(), stands: vec!["Nothing was written.".to_string()], wrote: false }
    }

    /// Returns the stop of an act of which `stands` stands, a sentence each; of one
    /// that wrote nothing where that is empty.
    fn after(halt: impl Into<Halt>, stands: impl IntoIterator<Item = String>) -> Unfinished {
        let stands: Vec<String> = stands.into_iter().collect();
        if stands.is_empty() { Unfinished::unwritten(halt) } else { Unfinished { halt: of_its_own(halt.into()), stands, wrote: true } }
    }
}

/// Returns `halt` without what its own step says was written: that is said of the
/// one step, and the act says it of all of them.
fn of_its_own(halt: Halt) -> Halt {
    let Halt::Halt(face) = halt else { return halt };
    let act = ["; nothing was written", "; nothing further was written"].iter().fold(face.act.clone(), |act, said| act.replace(said, ""));
    Halt::Halt(Face { act, ..face })
}

/// Writes the line by which the owner lets `value` pass, dead since
/// `dead_since` where they say so.
///
/// Where a line stands that lets it pass and says no less, nothing is written.
///
/// # Errors
///
/// [`Unfinished`], with what stands of the act, as it was read back after the write
/// that stopped it. A value whose end was not seen has no line.
pub fn write(board: &Board, session: &Session<'_>, signer: &dyn Signer, place: &Place, value: &Value, dead_since: Option<&Day>) -> Result<Written, Unfinished> {
    let token = session.token();
    let Some(whole) = value.whole() else {
        return Err(Unfinished::unwritten(Halt::face("no line can let this value pass", "a line is made over a whole value, and this one's end was not seen or it is longer than 1 MiB", "take it out, or leave the file out")));
    };
    let lines = place.lines(board, token).map_err(Unfinished::unwritten)?;
    if let Some(line) = lines.standing(whole) {
        if dead_since.is_none_or(|day| line.dead_since() == Some(day)) {
            return Ok(Written::Unchanged { line: line.link.clone() });
        }
    }
    let term = signing_term(board).map_err(Unfinished::unwritten)?;
    let run = crate::hex::encode(&fresh_bytes(8));
    let LinesKey { at, key, made } = key_of(board, token, place, &lines, &run)?;
    let draft = document_of(&at.to_string()).unwrap_or_default();
    let key_stands = || made.then(|| format!("The key of your lines stands in the private draft {draft}."));
    let stop = |halt: Halt| Unfinished::after(halt, key_stands().into_iter().flat_map(|key| [key, NO_LINE.to_string()]));
    let fingerprint = Hex64::new(crate::hex::encode(&key.fingerprint(whole))).expect("thirty-two bytes in hex");
    let replaces = lines.latest(whole).map(|line| line.link.clone());
    let line = AllowLine { fingerprint, key: at, dead_since: dead_since.cloned(), replaces: replaces.clone() };
    let home = place.document();
    // The record, where a stopped run left it with no link, or a new one.
    let text = allow_line_text(term, place.account(), &home, &line, signer).map_err(&stop)?;
    let left = unlinked_atom(board, token, &home, &text).map_err(&stop)?;
    let in_doubt = Cell::new(false);
    let deposited = deposit_allow_line(board, token, &home, &text, left.as_deref(), &format!("allow.{run}"), &in_doubt);
    // Done is what a reader finds, never what the write answered.
    let now = match place.lines(board, token) {
        Ok(now) => now,
        Err(unread) => {
            let (halt, said) = match deposited {
                Ok(link) => (unread, format!("The line {link} was written in {home}. Whether it counts could not be read back.")),
                Err(halt) => (halt, "Whether the line was written is not known: what stands could not be read back.".to_string()),
            };
            return Err(Unfinished::after(halt, key_stands().into_iter().chain([said, "Run the same line again: it reads what stands, and writes no second one.".to_string()])));
        }
    };
    if let Some(counts) = now.standing(whole).filter(|now| now.says == line) {
        return Ok(Written::Line { line: counts.link.clone(), replaces, key: draft });
    }
    if let Some(mine) = now.saying(&line).map(|mine| &mine.link) {
        return Err(counts_for_nothing(mine, &home, &now, whole));
    }
    let halt = match deposited {
        Err(halt) => halt,
        Ok(link) => Halt::face("the line does not read back as it was written", format!("the board gives something else at {link}"), "this is a fault in this client or the board"),
    };
    let record = match unlinked_atom(board, token, &home, &text) {
        Ok(None) => None,
        Ok(Some(_)) => Some(format!("The signed record of a line stands in your public document {home}, with no link that makes it a line.")),
        Err(_) => Some(format!("Whether the signed record of a line stands in your public document {home} is not known: it could not be read back.")),
    };
    let stands: Vec<String> = key_stands().into_iter().chain(record).collect();
    let end = if in_doubt.get() { Some(LINE_NOT_KNOWN) } else { (!stands.is_empty()).then_some(NO_LINE) }.map(str::to_string);
    Err(Unfinished::after(halt, stands.into_iter().chain(end)))
}

/// Returns the stop of an act whose line, `mine`, stands and lets nothing pass:
/// another run of the owner's wrote one for the same value first, or a key of
/// theirs is gone since.
fn counts_for_nothing(mine: &Address, home: &str, now: &Lines, whole: &[u8]) -> Unfinished {
    let (cause, act) = match now.latest(whole).map(|latest| &latest.link).filter(|latest| *latest != mine) {
        Some(other) => (format!("another line for the same value, {other}, was written at the same moment, and only the first counts"), "run the same line again: it reads which one stands"),
        None => ("the key that signed it opens the account no more, or the key it names does not read back".to_string(), "run the same line again with a key that opens the account"),
    };
    let passes = match now.standing(whole) {
        Some(other) => format!("The value is let pass by your line {}.", other.link),
        None => "Nothing is let pass by this.".to_string(),
    };
    Unfinished { halt: Halt::face(format!("the line {mine} was written and lets nothing pass"), cause, act), stands: vec![format!("The line {mine} stands in {home} and counts for nothing."), passes], wrote: true }
}

/// The key of an account's lines, and whether this run made it.
struct LinesKey {
    /// The address it was written at.
    at: Address,
    key: Key,
    made: bool,
}

/// Returns the key of the account's lines: the one a line names, one that a stopped
/// run left, or a new one.
fn key_of(board: &Board, token: &Token, place: &Place, lines: &Lines, run: &str) -> Result<LinesKey, Unfinished> {
    let stands = |(at, key): (Address, Key)| LinesKey { at, key, made: false };
    if let Some((at, key)) = lines.a_key() {
        return Ok(stands((at.clone(), key.clone())));
    }
    if let Some(found) = key_left(board, token, place.account()).map_err(Unfinished::unwritten)? {
        return Ok(stands(found));
    }
    let made = send_write(board, token, &frames::create_document(place.account(), false, Some(&format!("allow.{run}.draft"))));
    let may_stand = made.may_stand();
    // Nothing is read between the two writes, so that no lost read leaves the
    // draft empty: it is new, and its first text is typed against its making.
    let acknowledged = |v: serde_json::Value| Ok((acked(&v)?, acked_at(&v).ok_or_else(|| shape_face(&v))?));
    let (draft, as_of) = made.answer.and_then(|answer| verdict(answer, "making the draft for the key")).and_then(acknowledged).map_err(|halt| {
        let unknown = "Whether the private draft for the key of your lines was made is not known: the board's answer was lost. If it was, it is empty and tells nobody anything, and another run makes one of its own.";
        Unfinished::after(halt, may_stand.then_some([unknown, NO_LINE]).into_iter().flatten().map(str::to_string))
    })?;
    let stop = |halt: Halt, what: &str| Unfinished::after(halt, [format!("The private draft {draft} was made for the key of your lines{what}"), NO_LINE.to_string()]);
    let empty = |halt: Halt| stop(halt, ", and is empty. Another run makes its own.");
    let mut bytes = [0; 32];
    bytes.copy_from_slice(&fresh_bytes(32));
    let key = Key::of(bytes);
    let inserted = send_write(board, token, &frames::insert_text(&draft, 1, &key.text(), as_of, Some(&format!("allow.{run}.key"))));
    let in_doubt = inserted.is_in_doubt();
    let inserted = inserted.answer.and_then(|answer| verdict(answer, "writing the key")).and_then(|v| acked(&v));
    // The key as the board holds it is the one that a line may name, whatever
    // the write answered.
    let at = parse_address(inserted.as_deref().unwrap_or(&format!("{draft}.0.1.1"))).ok_or_else(|| empty(shape_face(&serde_json::Value::Null)))?;
    match keys_at(board, token, [&at]) {
        Ok(read) if read.get(&at) == Some(&key) => Ok(LinesKey { at, key, made: true }),
        Ok(_) => Err(match inserted {
            Err(halt) if in_doubt => stop(halt, ". Whether the key stands in it is not known: no answer says it, and it is not found there yet. Where it comes to stand, the next run takes it from there."),
            Err(halt) => empty(halt),
            Ok(_) => stop(Halt::face("the key does not read back as it was written", format!("the draft {draft} holds something else"), "this is a fault in this client or the board"), ", and does not hold it."),
        }),
        Err(unread) => Err(stop(inserted.err().unwrap_or(unread), ". Whether the key stands in it is not known: it could not be read back. Where it does, the next run takes it from there.")),
    }
}

/// Finds a key that a stopped run left: the only text of a private draft of the
/// account, in the form a key is written in.
///
/// # Errors
///
/// The reads'.
fn key_left(board: &Board, token: &Token, account: &str) -> Result<Option<(Address, Key)>, Halt> {
    let mut candidates = Vec::new();
    for from in (FIRST_ORDINARY_DOCUMENT..).step_by(frames::MAX_WIRE_LIST) {
        let documents: Vec<String> = (from..from + frames::MAX_WIRE_LIST as u64).map(|n| format!("{account}.0.{n}")).collect();
        let read = answers::metadata_answers(&documents, |frame| board.op_list(Some(token), frame)?.ok_or_else(|| closed_face("reading which drafts are yours")), answers::answer_too_large).map_err(|fault| match fault {
            crate::board::ListFault::Read(halt) => halt,
            crate::board::ListFault::Refused { rejection, answer, .. } => rejection.refused(&answer),
            crate::board::ListFault::Shape { answer, .. } => shape_face(&answer),
        })?;
        // An account's documents are numbered with no gap.
        let ends = read.last().is_none_or(|v| Rejection::of_one(v).is_some_and(|r| r.key() == "doc_not_registered"));
        let is_one = |v: &serde_json::Value| answers::sole_entry(v).and_then(answers::metadata).is_some_and(|meta| !meta.published && meta.own_count == Some(KEY_WIDTH));
        candidates.extend(documents.into_iter().zip(&read).filter(|(_, v)| is_one(v)).filter_map(|(document, _)| parse_address(&format!("{document}.0.1.1"))));
        if ends {
            break;
        }
    }
    Ok(keys_at(board, token, &candidates)?.into_iter().next())
}

/// Returns the document that a frame is answered with.
fn asked(board: &Board, token: &Token, frame: &serde_json::Value, during: &str) -> Result<serde_json::Value, Halt> {
    verdict(board.op(Some(token), frame)?, during)
}

/// Returns the document of an answer that is no refusal.
fn verdict(answer: Answer, during: &str) -> Result<serde_json::Value, Halt> {
    match answer {
        Answer::Closed => Err(closed_face(during)),
        Answer::Document(v) => match Rejection::of(&v) {
            Some(r) => Err(r.refused(&v)),
            None => Ok(v),
        },
    }
}

/// Returns the address that a write acknowledges.
fn acked(v: &serde_json::Value) -> Result<String, Halt> {
    acked_addr(v).map(str::to_string).ok_or_else(|| shape_face(v))
}

/// What leads to the line to take back.
#[derive(Debug, Clone, Copy)]
pub enum Named<'v> {
    /// The address of a line of the account's own ([`a_line_of`]).
    Line(&'v Address),
    /// The value itself, as it was found.
    Value(&'v Value),
}

/// What [`take_back`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenBack {
    /// The line that counted for the value, which stands no more.
    pub line: Address,
    /// Whether this run took it back; where not, it was taken back before and
    /// nothing was written.
    pub now: bool,
    /// Lines of theirs that let a value pass and are made under another key.
    /// Whether it is this value only the value would tell: nothing where it was at
    /// hand.
    pub unlike: Vec<Address>,
}

/// Why a line at an address is not one this account can take back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotALine {
    /// No owner's line stands at the address.
    None,
    /// It is another account's, whose act it is.
    Anothers {
        /// The account.
        owner: String,
    },
}

/// Returns whether `line` names an owner's line of `account`'s own.
///
/// # Errors
///
/// [`NotALine`] where it does not, and the read's halt.
pub fn a_line_of(board: &Board, token: &Token, account: &str, line: &Address) -> Result<Result<(), NotALine>, Halt> {
    let name = line.to_string();
    let v = asked(board, token, &frames::read_link(&[&name]), "reading the line")?;
    let value = answers::sole_entry(&v).and_then(answers::link_value).flatten();
    let home = document_of(&name);
    let owner = home.as_deref().and_then(|home| home.strip_suffix(".0.1")).map(str::to_string);
    Ok(match (value, owner) {
        (Some(value), Some(owner)) if value.typed_exactly(&t_allow_line().to_string()) => {
            if owner == account { Ok(()) } else { Err(NotALine::Anothers { owner }) }
        }
        _ => Err(NotALine::None),
    })
}

/// The line that counts for a value, as it was read.
struct Counting {
    line: Address,
    taken_back: bool,
    /// Whether it lets the value pass.
    passes: bool,
    unlike: Vec<Address>,
}

/// Returns the line that counts for what `named` leads to, among `lines`; nothing
/// where none was ever written for the value, or where what stands at the address
/// named reads as no line.
fn counting(lines: &Lines, named: Named<'_>) -> Option<Counting> {
    let of = |line: &crate::allow::Line, unlike| Counting { line: line.link.clone(), taken_back: line.taken_back, passes: !line.taken_back && line.signed && line.key.is_some(), unlike };
    match named {
        Named::Value(value) => value.whole().and_then(|whole| lines.latest(whole)).map(|line| of(line, Vec::new())),
        Named::Line(at) => lines.of_the_value_of(at).map(|same| of(same.latest, same.unlike)),
    }
}

/// Stops the value again that `named` leads to: takes back the line that counts for
/// it now, so that it lets nothing pass from then on, and no older one does either.
///
/// # Errors
///
/// [`Unfinished`], with what stands of the line and the words that go on from it: a
/// write whose answer was lost is asked for once more, and what it did is read back
/// before anything is said.
///
/// `undoes` is the line to type that takes back the line at an address, as it is given in
/// those words.
pub fn take_back(board: &Board, session: &Session<'_>, signer: &dyn Signer, place: &Place, named: Named<'_>, undoes: &dyn Fn(&Address) -> String) -> Result<TakenBack, Unfinished> {
    let token = session.token();
    // By the line's own address and no other words: the value may be gone from
    // what was named, and the same words would then find another one's line.
    let again = |line: &Address| format!("`{}` takes it back, and writes nothing where it is taken back already.", undoes(line));
    let unread = |halt: Halt| {
        let what = match named {
            Named::Line(line) => format!("Whether the line {line} stands could not be read. {}", again(line)),
            Named::Value(_) => "Whether the line that lets it pass stands could not be read. Run the same line again.".to_string(),
        };
        Unfinished { halt, stands: vec!["Nothing was written.".to_string(), what], wrote: false }
    };
    let lines = place.lines(board, token).map_err(unread)?;
    let Some(Counting { line, taken_back, passes, unlike }) = counting(&lines, named) else {
        return Err(Unfinished::unwritten(Halt::face("there is no line to take back", "what stands at that address reads as no line, and lets nothing pass", "nothing is to be done")));
    };
    if taken_back {
        return Ok(TakenBack { line, now: false, unlike });
    }
    let still = if passes { "was not taken back, and lets its value pass still" } else { "was not taken back; it lets nothing pass" };
    let stop = |halt: Halt| Unfinished { halt: of_its_own(halt), stands: vec![format!("The line {line} {still}. {}", again(&line))], wrote: false };
    let term = signing_term(board).map_err(stop)?;
    let frame = retraction(session, signer, term, &line).ok_or_else(|| stop(Halt::face("the retraction could not be composed", "an address of it did not parse", "this is this client's frame")))?;
    let sent = send_write(board, token, &frame);
    let in_doubt = sent.is_in_doubt();
    let sent = sent.answer.and_then(|answer| verdict(answer, "taking the line back"));
    let now = match place.lines(board, token) {
        Ok(now) => now,
        Err(unread) => {
            let (halt, said) = match sent {
                Ok(_) => (unread, format!("The board took the retraction of the line {line}, and it could not be read back.")),
                Err(halt) => (halt, format!("Whether the line {line} was taken back is not known: it could not be read back.")),
            };
            return Err(Unfinished { halt, stands: vec![format!("{said} {}", again(&line))], wrote: true });
        }
    };
    if now.at(&line).is_some_and(|line| !line.taken_back) {
        if let (true, Err(halt)) = (in_doubt, &sent) {
            let said = format!("Whether the line {line} is taken back is not known: no answer says it, and it stands as it did, which is no proof that it goes on standing. {}", again(&line));
            return Err(Unfinished { halt: of_its_own(halt.clone()), stands: vec![said], wrote: true });
        }
        return Err(stop(sent.err().unwrap_or_else(|| Halt::face("the line stands though the board took its retraction", "it does not read back as taken back", "this is a fault in this client or the board"))));
    }
    // One written since for the same value lets it pass all the same.
    match counting(&now, named).filter(|other| other.passes) {
        Some(other) => Err(Unfinished {
            halt: Halt::face(format!("the line {line} is taken back, and its value passes still"), format!("your line {} was written for the same value meanwhile", other.line), format!("`{}` takes that one back", undoes(&other.line))),
            stands: vec![format!("The line {line} is taken back. The line {} lets the same value pass.", other.line)],
            wrote: true,
        }),
        None => Ok(TakenBack { line, now: true, unlike }),
    }
}

/// Returns the frame that takes the line at `line` back, signed over `term`; nothing
/// where an address of it does not parse.
fn retraction(session: &Session<'_>, signer: &dyn Signer, term: BoardTerm, line: &Address) -> Option<serde_json::Value> {
    let home = doc_1_of(session.account());
    let (account, home_address, ty) = (parse_address(session.account())?, parse_address(&home)?, parse_address(T_RETRACTION)?);
    let (from, to, ty) = ([unit_span(&home_address)], [unit_span(line)], [unit_span(&ty)]);
    let body = entry_body_nullify(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) });
    let mut frame = frames::nullify(&home, &line.to_string(), Some(&format!("allow-undo.{}", crate::hex::encode(&fresh_bytes(8)))));
    frame["attest"] = attest_member(term, &account, DocTerm::One(&home_address), &body, signer);
    Some(frame)
}
