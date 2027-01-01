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
//! **Nothing read is kept**, but while many things are asked about in one go
//! ([`Door::keeps`]): then each link, each row and each version's terms are asked for
//! once. None of them changes for good, and a failed read is never kept.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;
use skep_identity::BoardTerm;

use super::places::Stretch;
use super::word::Met;
use crate::board::answers::{self, answer_too_large, ListFault, Metadata, Pass, MAX_IMAGE_ISPANS};
use crate::board::frames;
use crate::board::parts::{cut, positions, read_parts};
use crate::board::{guest_closed, off_the_wire, Answer, Board, ChangesAnswer, ChangesQuery, LinkValue, Rejection, Token};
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

/// A board, and the session that it is asked under.
pub(super) struct Door<'b> {
    pub(super) board: &'b Board,
    pub(super) token: Option<&'b Token>,
    /// What was read in this go, `None` between two.
    kept: RefCell<Option<Kept>>,
}

/// What was read in one go.
#[derive(Default)]
struct Kept {
    links: HashMap<String, Option<LinkValue>>,
    metadata: HashMap<String, Result<Metadata, Stop>>,
    rows: HashMap<u64, Value>,
}

impl<'b> Door<'b> {
    pub(super) fn new(board: &'b Board, token: Option<&'b Token>) -> Door<'b> {
        Door { board, token, kept: RefCell::new(None) }
    }

    /// Has what is read from now on kept, or no more, and lets go of what was.
    pub(super) fn keeps(&self, keeps: bool) {
        *self.kept.borrow_mut() = keeps.then(Kept::default);
    }

    fn with<T>(&self, read: impl FnOnce(&mut Kept) -> Option<T>) -> Option<T> {
        self.kept.borrow_mut().as_mut().and_then(read)
    }
}

impl Door<'_> {
    fn closed(&self) -> Halt {
        match self.token {
            None => guest_closed(),
            Some(_) => Halt::face("the session has ended", "the board closed it while an act was read", "open a session again, and ask again"),
        }
    }

    /// Sends one read and returns the board's document, a refusal among them.
    fn ask(&self, frame: &Value) -> Result<Value, Stop> {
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
        let held = |address: &String| self.with(|kept| kept.metadata.get(address).cloned());
        let (known, missing): (Vec<_>, Vec<String>) = (addresses.iter().map(held).collect(), addresses.iter().filter(|address| held(address).is_none()).cloned().collect());
        if missing.is_empty() && !addresses.is_empty() {
            return Ok(known.into_iter().flatten().collect());
        }
        let read = self.metadata_read(&missing)?;
        self.with(|kept| {
            kept.metadata.extend(missing.into_iter().zip(read.iter().cloned()));
            Some(())
        });
        let mut read = read.into_iter();
        Ok(known.into_iter().filter_map(|known| known.or_else(|| read.next())).collect())
    }

    fn metadata_read(&self, addresses: &[String]) -> Result<Vec<Result<Metadata, Stop>>, Stop> {
        let entries = answers::metadata_answers(addresses, |frame| self.ask(frame), too_large)?;
        let mut out = Vec::with_capacity(entries.len());
        for (address, answer) in addresses.iter().zip(&entries) {
            out.push(match Rejection::of_one(answer) {
                Some(rejection) if rejection.key() == "doc_not_registered" => Err(Met::NothingThere(address.clone()).into()),
                Some(rejection) => match refused(address, &rejection, answer) {
                    Stop::Halt(halt) => return Err(halt.into()),
                    met => Err(met),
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
        let held = |address: &String| self.with(|kept| kept.links.get(address).cloned());
        let (known, missing): (Vec<_>, Vec<String>) = (addresses.iter().map(held).collect(), addresses.iter().filter(|address| held(address).is_none()).cloned().collect());
        let read = if missing.is_empty() { Vec::new() } else { answers::link_values(&missing, |frame| self.ask(frame), too_large)? };
        self.with(|kept| {
            kept.links.extend(missing.into_iter().zip(read.iter().cloned()));
            Some(())
        });
        let mut read = read.into_iter();
        Ok(known.into_iter().filter_map(|known| known.or_else(|| read.next())).collect())
    }

    /// Returns the addresses that a search answers; `about` names it in a refusal.
    pub(super) fn found(&self, frame: &Value, about: &str) -> Result<Vec<String>, Stop> {
        let answer = self.ask(frame)?;
        if let Some(rejection) = Rejection::of(&answer) {
            return Err(refused(about, &rejection, &answer));
        }
        let found = answers::addrs(&answer).ok_or_else(|| unread(frame, &answer))?;
        Ok(found.into_iter().map(str::to_string).collect())
    }

    /// Returns the feed's row at `at`.
    pub(super) fn row(&self, at: u64) -> Result<Value, Stop> {
        if let Some(row) = self.with(|kept| kept.rows.get(&at).cloned()) {
            return Ok(row);
        }
        let row = self.row_read(at)?;
        self.with(|kept| kept.rows.insert(at, row.clone()));
        Ok(row)
    }

    fn row_read(&self, at: u64) -> Result<Value, Stop> {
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
