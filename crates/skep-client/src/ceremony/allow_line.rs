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
//! nobody has claimed takes no such record, and neither does an older skep's: both
//! are told before anything is written.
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
//! The line names the latest one for the same value, taken back or not
//! (PUB-2917), and is done only once it is read back and counts (SIGNED-OPS-1607).
//!
//! **Taking a line back** ([`take_back`]) is one write: a retraction of its link,
//! in the same document. It asks nothing (PUB-3002).
//!
//! No value, no fingerprint and no key stands in anything this module answers.

use std::fmt;

use skep_address::Address;
use skep_identity::{entry_body_nullify, unit_span, DocTerm, EntrySlot, LinkSlots};
use skep_registry::{defines_type, t_allow_line, AllowLine, Day, Hex64};

use super::attest_member;
use super::handshake::Session;
use super::registry_record::{allow_line_text, deposit_allow_line, unlinked_atom};
use crate::address::{doc_1_of, document_of, parse_address, FIRST_ORDINARY_DOCUMENT};
use crate::allow::values::Value;
use crate::allow::{keys_at, whose, Key, Lines, Whose, KEY_WIDTH};
use crate::board::{acked_addr, answers, frames, Answer, Board, Rejection, Token, T_RETRACTION};
use crate::ceremony::deposit::{closed_face, shape_face};
use crate::halt::Halt;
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
    /// What it wrote before that, a sentence each; nothing where it wrote
    /// nothing.
    pub stands: Vec<String>,
}

impl fmt::Display for Unfinished {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.halt)?;
        self.stands.iter().try_for_each(|one| write!(f, "\n  {one}"))
    }
}

/// What a run has written so far, for a stop to say.
#[derive(Default)]
struct Stands(Vec<String>);

impl Stands {
    fn stop(&self, halt: impl Into<Halt>) -> Unfinished {
        let mut stands = self.0.clone();
        if stands.is_empty() {
            stands.push("Nothing was written.".to_string());
        } else {
            stands.push("No line was written, so nothing is let pass by this. Run the same line again: it goes on from what stands.".to_string());
        }
        Unfinished { halt: halt.into(), stands }
    }
}

/// Writes the line by which the owner lets `value` pass, dead since
/// `dead_since` where they say so.
///
/// Where a line stands that lets it pass and says no less, nothing is written.
///
/// # Errors
///
/// [`Unfinished`], with what stands of the act: nothing where it stopped ahead of
/// its first write. A value whose end was not seen has no line. A write whose
/// answer was lost is read back before anything is said of it.
pub fn write(board: &Board, session: &Session<'_>, signer: &dyn Signer, place: &Place, value: &Value, dead_since: Option<&Day>) -> Result<Written, Unfinished> {
    let mut stands = Stands::default();
    let token = session.token();
    let Some(whole) = value.whole() else {
        return Err(stands.stop(Halt::face("no line can let this value pass", "a line is made over a whole value, and this one's end was not seen or it is longer than 1 MiB", "take it out, or leave the file out")));
    };
    let lines = place.lines(board, token).map_err(|halt| stands.stop(halt))?;
    if let Some(line) = lines.standing(whole) {
        if dead_since.is_none_or(|day| line.dead_since() == Some(day)) {
            return Ok(Written::Unchanged { line: line.link.clone() });
        }
    }
    let run = crate::hex::encode(&fresh_bytes(8));
    let (at, key) = key_of(board, token, place, &lines, &run, &mut stands)?;
    let fingerprint = Hex64::new(crate::hex::encode(&key.fingerprint(whole))).expect("thirty-two bytes in hex");
    let replaces = lines.latest(whole).map(|line| line.link.clone());
    let line = AllowLine { fingerprint, key: at.clone(), dead_since: dead_since.cloned(), replaces: replaces.clone() };
    let home = place.document();
    // The record, where a stopped run left it with no link, or a new one.
    let text = allow_line_text(board, place.account(), &home, &line, signer).map_err(|halt| stands.stop(halt))?;
    let left = unlinked_atom(board, token, &home, &text).map_err(|halt| stands.stop(halt))?;
    let deposited = deposit_allow_line(board, token, &home, &text, left.as_deref(), &format!("allow.{run}"));
    let halt = deposited.as_ref().err().cloned();
    // Done is what a reader finds, never what the write answered.
    let now = place.lines(board, token);
    let counts = now.as_ref().ok().and_then(|now| now.standing(whole)).filter(|now| now.says == line);
    if let Some(counts) = counts {
        let key = document_of(&at.to_string()).unwrap_or_default();
        return Ok(Written::Line { line: counts.link.clone(), replaces, key });
    }
    match (deposited, now) {
        (Ok(link), Ok(_)) => Err(Unfinished {
            halt: Halt::face(
                format!("the line {link} was written and lets nothing pass"),
                "another line for the same value was written at the same moment, and only one counts",
                "run the same line again: it reads which one stands",
            ),
            stands: vec![format!("The line {link} stands in {home} and counts for nothing.")],
        }),
        (Ok(link), Err(unread)) => Err(Unfinished { halt: unread, stands: vec![format!("The line {link} was written in {home}. Whether it counts could not be read back. Run the same line again: it reads what stands, and writes no second one.")] }),
        (Err(_), now) => {
            let halt = halt.expect("the deposit failed");
            let mut stop = stands.stop(halt);
            if now.is_err() {
                stop.stands = vec!["Whether the line was written is not known: the board does not answer. Run the same line again: it reads what stands, and writes no second one.".to_string()];
            }
            Err(stop)
        }
    }
}

/// Returns the key of the account's lines with the address it was written at: the
/// one a line names, one that a stopped run left, or a new one.
fn key_of(board: &Board, token: &Token, place: &Place, lines: &Lines, run: &str, stands: &mut Stands) -> Result<(Address, Key), Unfinished> {
    if let Some((address, key)) = lines.a_key() {
        return Ok((address.clone(), key.clone()));
    }
    if let Some(found) = key_left(board, token, place.account()).map_err(|halt| stands.stop(halt))? {
        return Ok(found);
    }
    let draft = acked(board, token, &frames::create_document(place.account(), false, Some(&format!("allow.{run}.draft"))), "making the draft for the key").map_err(|halt| stands.stop(halt))?;
    stands.0.push(format!("The private draft {draft} was made for the key of your lines, and holds nothing yet. Another run makes its own."));
    let mut bytes = [0; 32];
    bytes.copy_from_slice(&fresh_bytes(32));
    let key = Key::of(bytes);
    let v = asked(board, token, &frames::doc_metadata(&[&draft]), "reading that draft").map_err(|halt| stands.stop(halt))?;
    let as_of = answers::as_of(&v).unwrap_or_default();
    let inserted = acked(board, token, &frames::insert_text(&draft, 1, &key.text(), as_of, Some(&format!("allow.{run}.key"))), "writing the key");
    // The key as the board holds it is the one that a line may name, whatever
    // the write answered.
    let at = format!("{draft}.0.1.1");
    let address = parse_address(inserted.as_deref().unwrap_or(&at)).ok_or_else(|| stands.stop(shape_face(&serde_json::Value::Null)))?;
    match keys_at(board, token, [&address]).remove(&address) {
        Some(read) if read == key => {
            stands.0 = vec![format!("The key of your lines stands in the private draft {draft}.")];
            Ok((address, key))
        }
        _ => Err(stands.stop(inserted.err().unwrap_or_else(|| Halt::face("the key does not read back as it was written", format!("the draft {draft} holds something else"), "this is a fault in this client or the board")))),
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
    Ok(keys_at(board, token, &candidates).into_iter().next())
}

/// Returns the document that a frame is answered with.
fn asked(board: &Board, token: &Token, frame: &serde_json::Value, during: &str) -> Result<serde_json::Value, Halt> {
    match board.op(Some(token), frame)? {
        Answer::Closed => Err(closed_face(during)),
        Answer::Document(v) => match Rejection::of(&v) {
            Some(r) => Err(r.refused(&v)),
            None => Ok(v),
        },
    }
}

/// Returns the address that a write acknowledges.
fn acked(board: &Board, token: &Token, frame: &serde_json::Value, during: &str) -> Result<String, Halt> {
    let v = asked(board, token, frame, during)?;
    acked_addr(&v).map(str::to_string).ok_or_else(|| shape_face(&v))
}

/// What [`take_back`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TakenBack {
    /// The line was taken back.
    Now,
    /// It was taken back before, and nothing was written.
    Already,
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

/// Takes the owner's line at `line` back: it lets nothing pass from then on, and
/// no older one does either.
///
/// **Precondition.** `line` names a line of the session account's own
/// ([`a_line_of`]).
///
/// # Errors
///
/// [`Unfinished`]: a write whose answer was lost is read back first, so what it
/// says of the line is what stands.
pub fn take_back(board: &Board, session: &Session<'_>, signer: &dyn Signer, line: &Address) -> Result<TakenBack, Unfinished> {
    let token = session.token();
    // By the line's own address and no other words: the value may be gone from
    // what was named, and the same words would then find another one's line.
    let again = format!("`skep allow --undo {line}` takes it back, and writes nothing where it is taken back already.");
    let stop = |halt: Halt| Unfinished { halt, stands: vec![format!("The line {line} was not taken back, and lets its value pass still. {again}")] };
    let taken_back = || -> Result<bool, Halt> {
        let v = asked(board, token, &frames::read_link(&[&line.to_string()]), "reading the line")?;
        let value = answers::sole_entry(&v).and_then(answers::link_value).flatten().ok_or_else(|| shape_face(&v))?;
        Ok(value.retracted_at.is_some())
    };
    let unread = |halt: Halt| Unfinished { halt, stands: vec!["Nothing was written.".to_string(), format!("Whether the line {line} stands could not be read. {again}")] };
    if taken_back().map_err(unread)? {
        return Ok(TakenBack::Already);
    }
    let home = doc_1_of(session.account());
    let fault = || stop(Halt::face("the retraction could not be composed", "an address of it did not parse", "this is this client's frame"));
    let (Some(account), Some(home_address), Some(ty)) = (parse_address(session.account()), parse_address(&home), parse_address(T_RETRACTION)) else { return Err(fault()) };
    let Some(term) = board.board_term().map_err(stop)? else {
        return Err(stop(Halt::face("this board has no H.1 yet", "a retraction in a published document is signed over that record's pair", "retry once the board has written its head")));
    };
    let (from, to, ty) = ([unit_span(&home_address)], [unit_span(line)], [unit_span(&ty)]);
    let body = entry_body_nullify(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) });
    let mut frame = frames::nullify(&home, &line.to_string(), Some(&format!("allow-undo.{}", crate::hex::encode(&fresh_bytes(8)))));
    frame["attest"] = attest_member(term, &account, DocTerm::One(&home_address), &body, signer);
    let sent = asked(board, token, &frame, "taking the line back");
    match (sent, taken_back()) {
        (_, Ok(true)) => Ok(TakenBack::Now),
        (Err(halt), Ok(false)) => Err(stop(halt)),
        (Ok(v), Ok(false)) => Err(stop(shape_face(&v))),
        (Ok(_), Err(halt)) => Err(Unfinished { halt, stands: vec![format!("The board took the retraction of the line {line}, and it could not be read back. {again}")] }),
        (Err(halt), Err(_)) => Err(Unfinished { halt, stands: vec![format!("Whether the line {line} was taken back is not known: the board does not answer. {again}")] }),
    }
}
