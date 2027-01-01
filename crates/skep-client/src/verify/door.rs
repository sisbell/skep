//! The reads that a word rests on, each whole or said to be missing.
//!
//! Every read of the [`Reader`](super::reader::Reader) goes through [`Door`], under the
//! session that it was given, or as a guest. What a board answers is told in three:
//! the thing asked for; [`Stop::Met`], the board's own answer that it has none for this
//! reader, which becomes *not determinable here*; and [`Stop::Halt`], a request that
//! failed or an answer that is none, which is no word on anybody's act (SP-14).
//!
//! **Nothing here is without end.** Whoever runs a board can make a count up, so a read
//! of a page is held to the requests that so many places can take.
//!
//! **Nothing read is kept**, but within a go or a reading, whose [`Memo`] gives what was
//! answered first each time that the same is asked for again, a part of a list among them.
//! What failed is never kept.
//!
//! - *A go* ([`Door::keeps`]) asks about many things at once: it keeps each link, each row
//!   and each version's terms. None of them changes for good.
//! - *One reading* ([`Door::in_one_reading`]) keeps every answer, for as long as the door
//!   lives: what several things rest on costs one request, and a board that would answer a
//!   second time otherwise is never asked.

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::Hash;
use std::rc::Rc;
use std::sync::Arc;

use serde_json::Value;
use skep_identity::BoardTerm;

use super::places::Stretch;
use super::word::Met;
use crate::board::answered::Answered;
use crate::board::answers::{self, answer_too_large, ListFault, Metadata, Pass, MAX_IMAGE_ISPANS};
use crate::board::frames;
use crate::board::parts::{cut, positions, read_parts};
use crate::board::{guest_closed, off_the_wire, Answer, Board, ChangesAnswer, ChangesQuery, Health, LinkValue, Rejection, Token};
use crate::halt::{clipped, Halt};

/// The most pages of one version's places that are read: over four million runs.
const MOST_PAGES: u64 = 1024;

/// Why a read gave nothing to go by.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Stop {
    /// The board answered, and what was asked for is not to be had.
    Met(Met),
    /// The request failed, or its answer does not read.
    Halt(Halt),
}

impl From<Halt> for Stop {
    fn from(halt: Halt) -> Stop {
        Stop::Halt(halt)
    }
}

impl From<Met> for Stop {
    fn from(met: Met) -> Stop {
        Stop::Met(met)
    }
}

impl From<ListFault<Stop>> for Stop {
    fn from(fault: ListFault<Stop>) -> Stop {
        match fault {
            ListFault::Read(stop) => stop,
            ListFault::Refused { about, rejection, answer } => refused(&about, &rejection, &answer),
            ListFault::Shape { frame, answer } => unread(&frame, &answer),
        }
    }
}

/// Returns what a refusal of the board's comes to: a failed request where it says to
/// wait, and else its own word on `what`.
fn refused(what: &str, rejection: &Rejection, answer: &Value) -> Stop {
    if rejection.says_to_wait() {
        return Stop::Halt(rejection.refused(answer));
    }
    Stop::Met(Met::Refused { what: what.to_string(), code: rejection.key().to_string() })
}

fn unread(frame: &Value, answer: &Value) -> Stop {
    Stop::Halt(off_the_wire(frame["op"].as_str().unwrap_or("?"), clipped(&answer.to_string(), 200)))
}

fn too_large(stop: &Stop) -> bool {
    matches!(stop, Stop::Halt(halt) if answer_too_large(halt))
}

/// One word as a board serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Read {
    /// A letter: one byte.
    Byte(u8),
    /// A value of more bytes, or of none.
    Long(Arc<[u8]>),
    /// One that the board keeps from this reader.
    Withheld,
}

impl Read {
    fn of(value: Option<Vec<u8>>) -> Read {
        match value {
            None => Read::Withheld,
            Some(bytes) if bytes.len() == 1 => Read::Byte(bytes[0]),
            Some(bytes) => Read::Long(bytes.into()),
        }
    }

    /// Returns its bytes, `None` for one that is withheld.
    pub(super) fn bytes(&self) -> Option<&[u8]> {
        match self {
            Read::Byte(byte) => Some(std::slice::from_ref(byte)),
            Read::Long(bytes) => Some(bytes),
            Read::Withheld => None,
        }
    }
}

/// What a board answered in one go or one reading, each thing by what it was asked for.
#[derive(Default)]
struct Memo {
    metadata: Held<String, Result<Metadata, Met>>,
    links: Held<String, Option<LinkValue>>,
    found: Held<String, Vec<String>>,
    rows: Held<u64, Value>,
    images: Held<(String, u64, bool), Vec<Stretch>>,
    words: Held<(String, Spans), Vec<Read>>,
    values: Held<Vec<(String, u64)>, Values>,
    health: RefCell<Option<Rc<Health>>>,
    /// Every answer, by its request: shared with whoever else makes the same reading.
    /// `None` in a go, which keeps the links, the rows and the terms alone.
    answered: Option<Rc<Answered>>,
}

type Held<K, V> = RefCell<HashMap<K, V>>;

/// Places of a version, each row by its first and how many.
type Spans = Vec<(u64, u64)>;

/// The value at each of some addresses, `None` where nothing was ever written.
type Values = Vec<Option<Vec<u8>>>;

/// A board, and the session that it is asked under.
#[derive(Clone)]
pub(super) struct Door<'b> {
    pub(super) board: &'b Board,
    pub(super) token: Option<&'b Token>,
    /// What was answered in this go or this reading; `None` where each question is asked anew.
    memo: RefCell<Option<Rc<Memo>>>,
}

/// Returns what `memo` holds of `asked`, or asks by `ask` and keeps it there.
fn kept_or_asked<K: Eq + Hash, V: Clone>(memo: Option<Rc<Memo>>, of: impl Fn(&Memo) -> &Held<K, V>, asked: K, ask: impl FnOnce() -> Result<V, Stop>) -> Result<V, Stop> {
    let Some(memo) = memo else { return ask() };
    if let Some(held) = of(&memo).borrow().get(&asked) {
        return Ok(held.clone());
    }
    let answer = ask()?;
    of(&memo).borrow_mut().insert(asked, answer.clone());
    Ok(answer)
}

impl<'b> Door<'b> {
    /// Returns a door that asks the board each time.
    pub(super) fn new(board: &'b Board, token: Option<&'b Token>) -> Door<'b> {
        Door { board, token, memo: RefCell::new(None) }
    }

    /// Returns the same door for one reading, in which nothing is asked for twice, and
    /// nothing that `answered` holds.
    pub(super) fn in_one_reading(self, answered: Rc<Answered>) -> Door<'b> {
        Door { memo: RefCell::new(Some(Rc::new(Memo { answered: Some(answered), ..Memo::default() }))), ..self }
    }

    /// Has the links, the rows and the terms that are read from now on kept, or no more, and
    /// lets go of what was. A door of one reading keeps what it has.
    pub(super) fn keeps(&self, keeps: bool) {
        if !self.is_of_one_reading() {
            *self.memo.borrow_mut() = keeps.then(Rc::default);
        }
    }

    /// Returns what is kept in this go or this reading.
    fn kept(&self) -> Option<Rc<Memo>> {
        self.memo.borrow().clone()
    }

    /// Returns what is kept in this reading; `None` in a go.
    fn kept_whole(&self) -> Option<Rc<Memo>> {
        self.kept().filter(|memo| memo.answered.is_some())
    }

    /// Returns the answers of this reading, for another reader that makes it too.
    pub(super) fn answered(&self) -> Option<Rc<Answered>> {
        self.kept()?.answered.clone()
    }

    /// Returns what the board says of itself.
    pub(super) fn health(&self) -> Result<Rc<Health>, Stop> {
        let Some(memo) = self.kept_whole() else { return Ok(Rc::new(self.board.health()?)) };
        if let Some(held) = &*memo.health.borrow() {
            return Ok(held.clone());
        }
        let health = Rc::new(self.board.health()?);
        *memo.health.borrow_mut() = Some(health.clone());
        Ok(health)
    }

    /// Returns the same door, which asks the board each time.
    pub(super) fn anew(&self) -> Door<'b> {
        Door::new(self.board, self.token)
    }

    /// Returns whether it is of one reading.
    pub(super) fn is_of_one_reading(&self) -> bool {
        self.kept_whole().is_some()
    }

    /// Takes in links that the same reading was answered already, by another reader, and
    /// returns the first that leads otherwise than the board gave it here.
    #[cfg_attr(not(feature = "tree"), allow(dead_code))]
    pub(super) fn holds<'l>(&self, links: impl IntoIterator<Item = (&'l String, &'l LinkValue)>) -> Option<String> {
        let memo = self.kept_whole()?;
        let mut held = memo.links.borrow_mut();
        let mut otherwise = None;
        for (address, link) in links {
            match held.get(address) {
                None => drop(held.insert(address.clone(), Some(link.clone()))),
                Some(Some(own)) if (&own.from, &own.to, &own.ty) == (&link.from, &link.to, &link.ty) => {}
                Some(_) => drop(otherwise.get_or_insert_with(|| address.clone())),
            }
        }
        otherwise
    }

    /// Returns what was answered to `asked` in this reading, or asks by `ask` and keeps it.
    fn once<K: Eq + Hash, V: Clone>(&self, of: impl Fn(&Memo) -> &Held<K, V>, asked: K, ask: impl FnOnce() -> Result<V, Stop>) -> Result<V, Stop> {
        kept_or_asked(self.kept_whole(), of, asked, ask)
    }

    /// The same of a list of what a go keeps too, of which only what was not answered yet is
    /// asked for.
    fn each_once<V: Clone>(&self, of: impl Fn(&Memo) -> &Held<String, V>, asked: &[String], ask: impl FnOnce(&[String]) -> Result<Vec<V>, Stop>) -> Result<Vec<V>, Stop> {
        let Some(memo) = self.kept() else { return ask(asked) };
        let mut lacks: Vec<String> = asked.iter().filter(|one| !of(&memo).borrow().contains_key(*one)).cloned().collect();
        lacks.sort();
        lacks.dedup();
        if !lacks.is_empty() {
            let answers = ask(&lacks)?;
            of(&memo).borrow_mut().extend(lacks.into_iter().zip(answers));
        }
        let held = of(&memo).borrow();
        Ok(asked.iter().filter_map(|one| held.get(one).cloned()).collect())
    }

    fn closed(&self) -> Halt {
        match self.token {
            None => guest_closed(),
            Some(_) => Halt::face("the session has ended", "the board closed it while an act was read", "open a session again, and ask again"),
        }
    }

    /// Sends one read and returns the board's document, a refusal among them.
    fn ask(&self, frame: &Value) -> Result<Value, Stop> {
        match self.answered() {
            Some(answered) => answered.document(frame, || self.sends(frame)),
            None => self.sends(frame),
        }
    }

    fn sends(&self, frame: &Value) -> Result<Value, Stop> {
        match self.board.op(self.token, frame)? {
            Answer::Document(answer) => Ok(answer),
            Answer::Closed => Err(self.closed().into()),
        }
    }

    /// Returns the board's first record of itself, which every signature names.
    pub(super) fn term(&self) -> Result<BoardTerm, Stop> {
        match self.board.board_term() {
            Ok(Some(term)) => Ok(term),
            // A record that stands there and does not read is faced: it is as good as none.
            Err(halt @ Halt::Halt(_)) if halt != guest_closed() => Err(Met::NoFirstRecord.into()),
            Ok(None) => Err(Met::NoFirstRecord.into()),
            Err(halt) => Err(halt.into()),
        }
    }

    /// Returns the metadata of each of `addresses`, or the board's refusal of it.
    pub(super) fn metadata_of(&self, addresses: &[String]) -> Result<Vec<Result<Metadata, Stop>>, Stop> {
        let answers = self.each_once(|memo| &memo.metadata, addresses, |addresses| self.asks_metadata_of(addresses))?;
        Ok(answers.into_iter().map(|answer| answer.map_err(Stop::Met)).collect())
    }

    fn asks_metadata_of(&self, addresses: &[String]) -> Result<Vec<Result<Metadata, Met>>, Stop> {
        let entries = answers::metadata_answers(addresses, |frame| self.ask(frame), too_large)?;
        let mut out = Vec::with_capacity(entries.len());
        for (address, answer) in addresses.iter().zip(&entries) {
            out.push(match Rejection::of_one(answer) {
                Some(rejection) if rejection.key() == "doc_not_registered" => Err(Met::NothingThere(address.clone())),
                Some(rejection) => match refused(address, &rejection, answer) {
                    Stop::Halt(halt) => return Err(halt.into()),
                    Stop::Met(met) => Err(met),
                },
                None => Ok(answers::sole_entry(answer).and_then(answers::metadata).ok_or_else(|| Stop::Halt(off_the_wire("doc_metadata", format!("of {address}: {}", clipped(&answer.to_string(), 200)))))?),
            });
        }
        Ok(out)
    }

    /// Returns the metadata of `address`.
    pub(super) fn metadata(&self, address: &str) -> Result<Metadata, Stop> {
        self.metadata_of(&[address.to_string()])?.pop().unwrap_or_else(|| Err(Met::NothingThere(address.to_string()).into()))
    }

    /// Returns each of the links at `addresses`, `None` where none stands for this reader.
    pub(super) fn links(&self, addresses: &[String]) -> Result<Vec<Option<LinkValue>>, Stop> {
        if addresses.is_empty() {
            return Ok(Vec::new());
        }
        self.each_once(|memo| &memo.links, addresses, |addresses| Ok(answers::link_values(addresses, |frame| self.ask(frame), too_large)?))
    }

    /// Returns the addresses that a search answers; `about` names it in a refusal.
    pub(super) fn found(&self, frame: &Value, about: &str) -> Result<Vec<String>, Stop> {
        self.once(|memo| &memo.found, frame.to_string(), || self.asks_found(frame, about))
    }

    fn asks_found(&self, frame: &Value, about: &str) -> Result<Vec<String>, Stop> {
        let answer = self.ask(frame)?;
        if let Some(rejection) = Rejection::of(&answer) {
            return Err(refused(about, &rejection, &answer));
        }
        let found = answers::addrs(&answer).ok_or_else(|| unread(frame, &answer))?;
        Ok(found.into_iter().map(str::to_string).collect())
    }

    /// Returns the feed's row at `at`.
    pub(super) fn row(&self, at: u64) -> Result<Value, Stop> {
        kept_or_asked(self.kept(), |memo| &memo.rows, at, || self.asks_row(at))
    }

    fn asks_row(&self, at: u64) -> Result<Value, Stop> {
        let Some(since) = at.checked_sub(1) else { return Err(Met::NoRow(at).into()) };
        let query = ChangesQuery { since, limit: Some(1), ..ChangesQuery::default() };
        match self.board.changes(self.token, &query) {
            Ok(ChangesAnswer::Page(page)) => page.changes.into_iter().next().filter(|row| row["at"].as_u64() == Some(at)).ok_or_else(|| Met::NoRow(at).into()),
            Ok(ChangesAnswer::HistoryReclaimed { .. }) => Err(Met::NoRow(at).into()),
            Ok(ChangesAnswer::TooLarge { .. }) => Err(off_the_wire("`/changes`", "one row is past the page's budget").into()),
            Ok(ChangesAnswer::Closed) => Err(self.closed().into()),
            Err(Halt::Refused(refused)) if refused.code == "feed_rebuilding" => Err(Met::RowsBeingMade.into()),
            Err(halt) => Err(halt.into()),
        }
    }

    /// Returns the addresses at the first `count` places of `version`, in runs; with
    /// `own`, at those that the document held before its first version.
    ///
    /// They fill exactly so many places, or the answer is [`Met::TermsDisagree`].
    pub(super) fn image(&self, version: &str, count: u64, own: bool) -> Result<Vec<Stretch>, Stop> {
        if count == 0 {
            return Ok(Vec::new());
        }
        self.once(|memo| &memo.images, (version.to_string(), count, own), || self.asks_image(version, count, own))
    }

    fn asks_image(&self, version: &str, count: u64, own: bool) -> Result<Vec<Stretch>, Stop> {
        let disagree = || Stop::Met(Met::TermsDisagree(version.to_string()));
        let first = if own { frames::image_own(version, 1, count) } else { frames::image(version, 1, count) };
        // A page that is not the last is full, so a page set of more than this is none.
        let most = 2 + count / MAX_IMAGE_ISPANS as u64;
        let mut sent = 0;
        let pass = answers::image_pass(&first, |frame| {
            sent += 1;
            if sent > most {
                return Err(disagree());
            }
            if sent > MOST_PAGES {
                return Err(Met::TooMuch(version.to_string()).into());
            }
            self.ask(frame)
        })?;
        let answer = match pass {
            Pass::Answered(answer) => answer,
            Pass::Moved { refusal, .. } => return Err(unread(&first, &refusal)),
        };
        if let Some(rejection) = Rejection::of(&answer) {
            return Err(refused(version, &rejection, &answer));
        }
        let runs = answers::image_ispans(&answer, count).ok_or_else(|| unread(&first, &answer))?;
        let runs: Vec<Stretch> = runs.into_iter().filter(|run| run.width > 0).map(|run| Stretch { prefix: run.prefix, first: run.first, width: run.width, place: run.ordinal }).collect();
        if runs.iter().map(|run| run.width).sum::<u64>() != count {
            return Err(disagree());
        }
        Ok(runs)
    }

    /// Returns the words at `spans` of the places of `version`, each its first place and
    /// how many, one after another.
    pub(super) fn words(&self, version: &str, spans: &[(u64, u64)]) -> Result<Vec<Read>, Stop> {
        self.once(|memo| &memo.words, (version.to_string(), spans.to_vec()), || self.asks_words(version, spans))
    }

    fn asks_words(&self, version: &str, spans: &[(u64, u64)]) -> Result<Vec<Read>, Stop> {
        let widths: Vec<u64> = spans.iter().map(|span| span.1).collect();
        let mut out = Vec::new();
        read_parts(
            cut(&widths, |_| 0),
            |part| frames::retrieve_v_of(version, &part.iter().map(|s| (spans[s.span].0 + s.into, s.width)).collect::<Vec<_>>()),
            |_| version.to_string(),
            |frame| self.ask(frame),
            too_large,
            |part, answer| -> Result<bool, Stop> { Ok(answers::delivery_readable(answer, positions(part)).map(|values| out.extend(values.into_iter().map(Read::of))).is_some()) },
        )?;
        Ok(out)
    }

    /// Returns the values that stand at `runs` of addresses, whatever page shows them,
    /// `None` where nothing was ever written.
    pub(super) fn by_address(&self, runs: &[Stretch]) -> Result<Vec<Option<Vec<u8>>>, Stop> {
        let asked = runs.iter().map(|run| (run.address(), run.width)).collect();
        self.once(|memo| &memo.values, asked, || self.asks_by_address(runs))
    }

    fn asks_by_address(&self, runs: &[Stretch]) -> Result<Vec<Option<Vec<u8>>>, Stop> {
        let widths: Vec<u64> = runs.iter().map(|run| run.width).collect();
        let mut out = Vec::new();
        read_parts(
            cut(&widths, |_| frames::I_ITEM_ROOM as u64),
            |part| {
                let starts: Vec<(String, u64)> = part.iter().map(|s| (format!("{}.{}", runs[s.span].prefix, runs[s.span].first + s.into), s.width)).collect();
                frames::retrieve_i(&starts.iter().map(|(start, width)| (start.as_str(), *width)).collect::<Vec<_>>())
            },
            |s| runs[s.span].address(),
            |frame| self.ask(frame),
            too_large,
            |part, answer| -> Result<bool, Stop> {
                let values = answers::i_delivery_values(answer).filter(|values| values.len() as u64 == positions(part));
                Ok(values.map(|values| out.extend(values)).is_some())
            },
        )?;
        Ok(out)
    }

    /// Returns [`Door::by_address`]'s values as words.
    pub(super) fn words_by_address(&self, runs: &[Stretch]) -> Result<Vec<Read>, Stop> {
        Ok(self.by_address(runs)?.into_iter().map(Read::of).collect())
    }
}
