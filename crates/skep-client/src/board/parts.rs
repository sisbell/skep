//! A content read made in parts.
//!
//! The board holds a delivery to two budgets, one in positions and one in
//! bytes, and refuses a read past either whole (wire.md §Rejection codes,
//! `too_many_items`); and the dialer reads no answer past its cap
//! ([`MAX_ANSWER_BYTES`]). No reader can size a read by bytes it has not
//! seen, so it asks, and where it is told the read is too large it asks for
//! less: [`read_parts`] is that one loop, for a read by position and a read
//! by identity alike, and this crate and the shell hold no other.
//!
//! **It asks for what fits.** A delivery's refusal says how many of the
//! positions asked its budget lets by (ENG-2472), so the next part is that
//! many and the rest follow. That is a hint (ENG-2473): it speaks for the one
//! budget the refusal met. None, or no fewer than were asked, says nothing,
//! and neither does an answer past the dialer's cap; the part is then read as
//! its halves. One position refused alone ends the read.
//!
//! **It holds no state.** The caller says how a part is dialed and what its
//! answer means: at which position of the board the parts are read, whether
//! they are of one state, and how their values join, are the caller's to
//! hold. [`cut`] says into which parts a read past the budget in positions is
//! cut before the first is asked; a reader that asks a read whole hands
//! [`read_parts`] the one part.

use serde_json::Value;

use super::answers::ListFault;
use super::frames::{self, MAX_DELIVERY_ITEMS, MAX_WIRE_LIST};
use super::Rejection;
use crate::dial::MAX_ANSWER_BYTES;

#[cfg(test)]
mod tests;

/// One stretch of a read made in parts: `width` positions of one of the
/// spans asked, from `into` positions into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stretch {
    /// The span's index among the spans asked.
    pub span: usize,
    /// How many of the span's positions come before the stretch.
    pub into: u64,
    /// How many positions the stretch holds.
    pub width: u64,
}

/// Returns how many positions `part` asks for.
pub fn positions(part: &[Stretch]) -> u64 {
    part.iter().map(|s| s.width).sum()
}

/// Cuts spans of `widths` positions into the parts they are read in, in
/// order.
///
/// A part holds at most [`MAX_DELIVERY_ITEMS`] positions and
/// [`MAX_WIRE_LIST`] stretches, and no more positions than an answer within
/// the dialer's cap has room for at `room(k)` bytes a position of span `k`; a
/// room of 0 bounds nothing. A span that does not fit goes on in the next
/// part. A part holds one position at least, whatever its room, and a span of
/// no positions is in none.
pub fn cut(widths: &[u64], room: impl Fn(usize) -> u64) -> Vec<Vec<Stretch>> {
    let budget = MAX_ANSWER_BYTES.saturating_sub(frames::I_DELIVERY_ENVELOPE) as u64;
    let (mut parts, mut part, mut held, mut bytes) = (Vec::new(), Vec::new(), 0u64, 0u64);
    for (span, &width) in widths.iter().enumerate() {
        let (room, mut into) = (room(span), 0u64);
        while into < width {
            let by_room = budget.saturating_sub(bytes).checked_div(room).unwrap_or(u64::MAX);
            let fits = (MAX_DELIVERY_ITEMS - held).min(by_room);
            if part.len() == MAX_WIRE_LIST || (fits == 0 && !part.is_empty()) {
                parts.push(std::mem::take(&mut part));
                (held, bytes) = (0, 0);
                continue;
            }
            let taken = fits.max(1).min(width - into);
            part.push(Stretch { span, into, width: taken });
            (held, bytes, into) = (held + taken, bytes.saturating_add(taken.saturating_mul(room)), into + taken);
        }
    }
    if !part.is_empty() {
        parts.push(part);
    }
    parts
}

/// Reads `parts` in order, each handed to `take` with its answer.
///
/// `frame` builds a part's request and `about` names a stretch in a refusal.
/// `read` dials one request and answers its document; `too_large` says which
/// of its errors is an answer past the dialer's cap
/// ([`answer_too_large`](super::answer_too_large) for a `Halt`). `take`
/// answers whether the answer is one to the part it was asked.
///
/// A part the board refuses `too_many_items` with a count of what fits is
/// read again as that many positions and then the rest. One refused with no
/// count that shrinks it, or whose answer passes the dialer's cap, is read
/// again as its two halves, the first half first: its stretches split, then
/// the one stretch's positions. Either ends at one position, whose refusal is
/// the read's. The parts asked are always in the order of the positions, so
/// `take` meets each position once and in order.
///
/// **Cost.** Every request refused leaves two parts that hold the positions
/// it asked, so a read of `n` positions makes `2n - 1` requests at most, and
/// where the board counts what fits by the budget it holds, one refused for
/// each part answered.
///
/// # Errors
///
/// `take`'s own; else the [`ListFault`] of the part that failed, as
/// [`read_list`](super::read_list) gives a list's.
pub fn read_parts<E, F: From<ListFault<E>>>(
    mut parts: Vec<Vec<Stretch>>,
    frame: impl Fn(&[Stretch]) -> Value,
    about: impl Fn(&Stretch) -> String,
    mut read: impl FnMut(&Value) -> Result<Value, E>,
    too_large: impl Fn(&E) -> bool,
    mut take: impl FnMut(&[Stretch], &Value) -> Result<bool, F>,
) -> Result<(), F> {
    parts.reverse();
    while let Some(part) = parts.pop() {
        let (asked, width) = (frame(&part), positions(&part));
        // The answer, or how many positions of a part too large to read whole
        // are asked next: `None` where nothing says.
        let answer = match read(&asked) {
            Err(error) if width > 1 && too_large(&error) => Err(None),
            Err(error) => return Err(ListFault::Read(error).into()),
            Ok(answer) => match Rejection::of(&answer) {
                Some(rejection) if rejection.key() == "too_many_items" && width > 1 => Err(rejection.site().fits.filter(|fits| (1..width).contains(fits))),
                Some(rejection) => return Err(ListFault::Refused { about: part.first().map(&about).unwrap_or_default(), rejection, answer }.into()),
                None => Ok(answer),
            },
        };
        match answer {
            Ok(answer) => {
                if !take(&part, &answer)? {
                    return Err(ListFault::Shape { frame: asked, answer }.into());
                }
            }
            Err(fits) => {
                let (head, tail) = fits.map_or_else(|| halves(&part), |fits| split(&part, fits));
                parts.push(tail);
                parts.push(head);
            }
        }
    }
    Ok(())
}

/// Returns the first `head` positions of a part of more, and the rest.
fn split(part: &[Stretch], head: u64) -> (Vec<Stretch>, Vec<Stretch>) {
    let (mut first, mut rest, mut left) = (Vec::new(), Vec::new(), head);
    for stretch in part {
        let taken = left.min(stretch.width);
        if taken > 0 {
            first.push(Stretch { width: taken, ..*stretch });
        }
        if taken < stretch.width {
            rest.push(Stretch { into: stretch.into + taken, width: stretch.width - taken, ..*stretch });
        }
        left -= taken;
    }
    (first, rest)
}

/// Returns the two halves of a part of more than one position.
fn halves(part: &[Stretch]) -> (Vec<Stretch>, Vec<Stretch>) {
    if let [one] = part {
        return split(part, one.width / 2);
    }
    let (head, tail) = part.split_at(part.len() / 2);
    (head.to_vec(), tail.to_vec())
}
