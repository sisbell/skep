//! How a run asks its board: each write, each read, and what an answer that did
//! not come says of what stands.
//!
//! **A busy board is asked again** a fixed few times, at every request, and so
//! is one that could not store a write (SOURCE-CLIENT-1387,
//! SOURCE-CLIENT-1640): for as long as the run lasts its board is held to that
//! ([`Board::patiently`](crate::board::Board::patiently)), so an answer of the
//! kind that comes here is the last one of them.
//!
//! **A write whose answer was lost is asked again once, under its `id`**, and
//! never in another way: a read that finds nothing is no proof that nothing
//! landed while the first request may still be on its way (CLIENT-2233). A
//! gateway's word that it got no answer is such a loss. A fault of the board's
//! own at a write is not asked over, since it may have written and forgotten
//! the `id`. Where no verdict comes the run ends, not knowing what the board
//! took.
//!
//! **A verdict after a loss is no verdict on the first asking**: what refuses
//! the second may be what the first one wrote. So a refusal there leaves it
//! unknown too, but for the three that a read settles: that a draft has moved;
//! that the words of a part are published already, with the version they went into
//! ([`TWINS`], TREE-RECORD-1400); and that another part stands where this one was
//! to.

use serde_json::Value;

use super::{refusal_of, Run, Stop};
use crate::board::frames::{T_PIECE, T_SNAPSHOT, T_TITLE, T_TREE_DESIGNATION};
use crate::board::{acked_addr, acked_at, off_the_wire, Answer as Answered, Rejection};
use crate::halt::{Halt, Refused, HALTED};

/// The refusals of a part that has met its own words, or those of another run of
/// the same import.
pub(super) const TWINS: [&str; 2] = ["already_published", "head_moved"];

/// What a write makes, by which an answer says what may stand where the board
/// gave no verdict on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Makes {
    /// A private page: the tree's own, or a draft.
    Page,
    /// The page of a published tree.
    PublicPage,
    /// A part of a published record, whose words it makes public.
    Part,
    /// The page of a file, with its name, onto words that are public.
    File,
    /// What stands in one: the record's words, or a file's.
    Words,
    /// The tree's place on the list of the account's trees.
    Listing,
    /// The label that ties the tree to its source.
    Title,
    /// The name of a file, or that it may be run.
    Name,
    /// A piece of the state.
    Piece,
    /// The state.
    State,
    /// The giving up.
    GivingUp,
}

impl Makes {
    /// Reads it off the write's frame.
    fn of(frame: &Value) -> Makes {
        match (frame["op"].as_str().unwrap_or_default(), frame["ty"]["addrs"][0].as_str().unwrap_or_default()) {
            ("create_new_document", _) if frame["published"] == true => Makes::PublicPage,
            ("create_new_document", _) => Makes::Page,
            ("publish", _) if frame["draft"].is_string() => Makes::Part,
            ("publish", _) => Makes::File,
            ("nullify", _) => Makes::GivingUp,
            ("make_link", T_TREE_DESIGNATION) => Makes::Listing,
            ("make_link", T_TITLE) => Makes::Title,
            ("make_link", T_PIECE) => Makes::Piece,
            ("make_link", T_SNAPSHOT) => Makes::State,
            ("make_link", _) => Makes::Name,
            _ => Makes::Words,
        }
    }
}

/// What one asking of a write came to, where that was no acknowledgment.
enum Missed {
    /// The board is busy, or could not store the write, as often as it was
    /// asked: nothing of it was taken.
    Busy(String),
    /// No answer came, or another's in the board's place: the board may have
    /// taken it.
    Lost(String),
    /// No connection stood to carry it: the board did not take it.
    NotSent(Halt),
    /// The board failed on it, and may have taken it all the same.
    Fault(String),
    /// The session has ended.
    Ended,
    /// The request was refused as a whole.
    Refused(Halt),
}

impl Run<'_> {
    /// Sends a write, and returns what the board acknowledged or refused.
    ///
    /// # Errors
    ///
    /// [`Stop::Interrupted`] where the run was, with nothing sent;
    /// [`Stop::Unknown`] where a request that may have reached the board has no
    /// verdict; [`Stop::Lost`] where none can have; [`Stop::Busy`];
    /// [`Stop::SessionEnded`].
    pub(super) fn ask(&mut self, frame: &Value) -> Result<Result<Value, Rejection>, Stop> {
        self.goes_on()?;
        let op = frame["op"].as_str().unwrap_or("write").to_string();
        // Why an asking of it that may have been taken has no verdict.
        let mut lost: Option<String> = None;
        let mut again = false;
        let unknown = |run: &mut Self, why: &str| {
            run.answer.wrote = true;
            Err(Stop::Unknown { why: format!("whether the board took a `{op}` is not known: {why}"), makes: Some(Makes::of(frame)) })
        };
        loop {
            let missed = match self.board.op(Some(self.token), frame) {
                Ok(Answered::Document(answer)) => match Rejection::of(&answer) {
                    None => {
                        self.answer.wrote = true;
                        return Ok(Ok(answer));
                    }
                    // It has refused nothing: the write may stand once it is started again.
                    Some(rejection) if rejection.code() == HALTED => return unknown(self, "the board has halted (`poisoned`): it takes no write until whoever runs it starts it again, and what it was sent before may stand then"),
                    Some(rejection) if rejection.says_to_wait() => Missed::Busy(refusal_of(&rejection)),
                    Some(rejection) => match &lost {
                        Some(why) if rejection.key() != "arrangement_moved" && !TWINS.contains(&rejection.key()) => return unknown(self, &format!("{why}; asked again, it refused it with {}", refusal_of(&rejection))),
                        _ => return Ok(Err(rejection)),
                    },
                },
                Ok(Answered::Closed) => Missed::Ended,
                Err(halt) => missed(halt),
            };
            match missed {
                Missed::Busy(why) => return lost.map_or_else(|| Err(Stop::Busy(format!("the board did not take a `{op}`: {why}"))), |lost| unknown(self, &lost)),
                Missed::Lost(why) if again => return unknown(self, lost.as_deref().unwrap_or(&why)),
                Missed::Lost(why) => (lost, again) = (Some(why), true),
                Missed::NotSent(halt) if again => return lost.map_or_else(|| Err(Stop::Lost(halt)), |lost| unknown(self, &lost)),
                Missed::NotSent(_) => again = true,
                Missed::Fault(why) => return unknown(self, &why),
                Missed::Ended => return lost.map_or_else(|| Err(Stop::SessionEnded), |lost| unknown(self, &lost)),
                Missed::Refused(halt) => return lost.map_or_else(|| Err(Stop::halt(halt)), |lost| unknown(self, &lost)),
            }
        }
    }

    /// Ends the run here where it was interrupted.
    ///
    /// # Errors
    ///
    /// [`Stop::Interrupted`].
    pub(super) fn goes_on(&self) -> Result<(), Stop> {
        if self.seat.interrupted() { Err(Stop::Interrupted) } else { Ok(()) }
    }

    /// Sends a write that the board has no reason to refuse.
    pub(super) fn write(&mut self, frame: &Value) -> Result<Value, Stop> {
        let op = frame["op"].as_str().unwrap_or("write").to_string();
        self.ask(frame)?.map_err(|rejection| Stop::Board(format!("the board refused a `{op}`: {}", refusal_of(&rejection))))
    }

    /// Sends a write that mints, and returns the address with the position.
    pub(super) fn mint(&mut self, frame: &Value) -> Result<(String, u64), Stop> {
        let answer = self.write(frame)?;
        acknowledged(frame, &answer)
    }

    /// Sends a read, and returns its document.
    pub(super) fn read(&self, frame: &Value) -> Result<Value, Stop> {
        match self.board.op(self.reads_by(), frame).map_err(Stop::halt)? {
            Answered::Document(answer) => match Rejection::of(&answer) {
                Some(rejection) => Err(Stop::Board(format!("the board refused a read: {}", refusal_of(&rejection)))),
                None => Ok(answer),
            },
            Answered::Closed => Err(Stop::SessionEnded),
        }
    }
}

/// Returns the address and the position that `answer` gives to the write `frame`.
///
/// # Errors
///
/// [`Stop::Unknown`] where it gives none: the write may have landed.
pub(super) fn acknowledged(frame: &Value, answer: &Value) -> Result<(String, u64), Stop> {
    match (acked_addr(answer), acked_at(answer)) {
        (Some(address), Some(at)) => Ok((address.to_string(), at)),
        _ => Err(Stop::Unknown { why: off_the_wire("write", "it names no address").in_a_line(), makes: Some(Makes::of(frame)) }),
    }
}

/// Returns what an asking of a write came to that gave no document.
fn missed(halt: Halt) -> Missed {
    match &halt {
        Halt::Dial(fault) if fault.reached() => Missed::Lost(fault.to_string()),
        Halt::Dial(_) => Missed::NotSent(halt),
        Halt::Refused(refused) if refused.is_busy() && refused.is_the_boards() => Missed::Busy(format!("`{}`", refused.token())),
        Halt::Refused(refused) if is_a_gateways(refused) => Missed::Lost(format!("in the place of its answer came a {} that is not its own", refused.status)),
        Halt::Refused(refused) if refused.status >= 500 => Missed::Fault(format!("it answered {} `{}`", refused.status, refused.token())),
        _ => Missed::Refused(halt),
    }
}

/// Returns whether an answer is a gateway's, which says that it got none.
fn is_a_gateways(refused: &Refused) -> bool {
    matches!(refused.status, 502..=504) && !refused.is_the_boards()
}
