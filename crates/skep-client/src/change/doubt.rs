//! Why a file keeps a change from being whole, and what of its past is left.
//!
//! A draft that has changed since the position that the change's document gives for it
//! keeps the change from being whole ([`doubts`](super::doubts), CODE-ORGANIZATION-1125).
//! What gets on is not the same for each, so [`looks`] says of each which it is ([`Why`]):
//!
//! - *something was written in it*: an edit that was stopped, or one at work. The same
//!   line typed again finishes such an edit;
//! - *it was put back*: it stands, or stood at a write since, as the change had it or as
//!   at an earlier write of its own. No line of an edit finishes that;
//! - *its older text is gone*: the board keeps no state so old, so an edit that was
//!   stopped cannot be told by the text that it left;
//! - *it is gone itself*, as on a board that was put back to an older copy.
//!
//! **Told by the words' own addresses.** Two states of a draft are one where they arrange
//! the same words in the same order, whatever wrote them. So nothing is taken for put
//! back that only reads alike. An edit types new words, behind all that the staging draft
//! had when the change was whole; so a state that holds one of those is no earlier one,
//! and none is looked for. Else the draft's last [`MOST`] earlier writes are looked at.
//!
//! **An older text may be kept though its position is not.** A board drops its past from
//! the oldest on. Where the draft was first written in after the oldest state that is
//! kept, it stands in that state as the change had it ([`Look::kept_at`]).

use serde_json::Value;

use super::{doubts, Doubt, Kept};
use crate::board::{frames, paged_image, whole_image, AtAnswer, ChangesQuery, Rejection, Walked};
use crate::text::draft::WHOLE_CONTENT;
use crate::tree::read::{Reader, Refusal};

/// The writes that change what a draft holds, by the change feed's names for them.
pub(super) const WRITES: [&str; 8] = ["insert", "copy", "reinstate", "delete", "rearrange", "edit", "set_arrangement", "publish"];

/// What the change feed calls the making of a draft from a version.
const MADE: &str = "stage";

/// How many earlier writes of a draft are looked at for the state that it was put back
/// to, the newest first, and how many of those since.
pub const MOST: usize = 8;

/// What keeps a file from being counted as it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Something was written in its draft.
    Written,
    /// Its draft was put back.
    PutBack,
    /// The board no longer keeps its draft as the change had it.
    NotKept,
    /// The board has no such draft, or does not say when it changed.
    Gone,
}

/// A file in doubt, looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    /// The file, and when its draft last changed.
    pub doubt: Doubt,
    /// Why it is in doubt.
    pub why: Why,
    /// When its draft was last written, in milliseconds since 1970; `None` where the
    /// board does not say.
    pub written: Option<u64>,
    /// A position that the board keeps, at which the draft stood as the change has it.
    pub kept_at: Option<u64>,
    /// Whether the draft stands now as it did there.
    pub as_counted: bool,
}

/// Returns the files that keep the change `kept` from being whole, each looked at: none
/// where it is whole. `over` is the position of the state that the change is over.
///
/// Where the past of one was not read, as on a board that is busy, each is told as one
/// that was written in, and the refusal beside them: that a change is not whole is known
/// all the same, and whoever settles nothing goes on with that.
///
/// **Cost.** [`doubts`]'; and for each file in doubt a walk of the feed over its draft,
/// and its image now and at one earlier position; where nothing new stands in it, or it
/// was written more than once, [`MOST`] images more of each side at most.
///
/// # Errors
///
/// What fails of the read that says which files are in doubt. A past that is no longer
/// kept is no failure.
pub fn looks(reader: &Reader<'_>, kept: &Kept, over: Option<u64>) -> Result<(Vec<Look>, Option<Refusal>), Refusal> {
    let doubts = doubts(reader, kept)?;
    let looked: Result<Vec<Look>, Refusal> = doubts.iter().cloned().map(|doubt| look(reader, kept, over, doubt)).collect();
    let unseen = |doubt: Doubt| Look { why: if doubt.changed_at.is_some() { Why::Written } else { Why::Gone }, doubt, written: None, kept_at: None, as_counted: false };
    Ok(match looked {
        Ok(looks) => (looks, None),
        Err(refusal) => (doubts.into_iter().map(unseen).collect(), Some(refusal)),
    })
}

fn look(reader: &Reader<'_>, kept: &Kept, over: Option<u64>, doubt: Doubt) -> Result<Look, Refusal> {
    let own = &doubt.file;
    let Some(changed_at) = doubt.changed_at else { return Ok(Look { doubt, why: Why::Gone, written: None, kept_at: None, as_counted: false }) };
    let since = writes(reader, &own.draft, own.position)?;
    let written = since.iter().rev().find(|write| write.at == changed_at).and_then(|write| write.time);
    let mut kept_at = own.position;
    let mut counted = image(reader, &own.draft, Some(kept_at))?;
    if let Err(Some(floor)) = counted {
        // Nothing was written in it between the two.
        if floor > own.position && since.first().is_some_and(|first| first.at > floor) {
            kept_at = floor;
            counted = image(reader, &own.draft, Some(floor))?;
        }
    }
    let Ok(counted) = counted else { return Ok(Look { doubt, why: Why::NotKept, written, kept_at: None, as_counted: false }) };
    let mut states = Vec::new();
    for write in since.iter().filter(|write| write.at < changed_at).take(MOST) {
        states.extend(image(reader, &own.draft, Some(write.at))?.ok());
    }
    let as_counted = match image(reader, &own.draft, None)? {
        Ok(now) => {
            let same = now == counted;
            states.push(now);
            same
        }
        Err(_) => false,
    };
    let put_back = states.contains(&counted) || is_an_earlier(reader, kept, over, &doubt, kept_at, states)?;
    Ok(Look { why: if put_back { Why::PutBack } else { Why::Written }, doubt, written, kept_at: Some(kept_at), as_counted })
}

/// Returns whether one of `states` is how the draft of `doubt` stood after an earlier
/// write of its own.
fn is_an_earlier(reader: &Reader<'_>, kept: &Kept, over: Option<u64>, doubt: &Doubt, kept_at: u64, mut states: Vec<Spans>) -> Result<bool, Refusal> {
    let own = &doubt.file;
    if let Some((staging, typed)) = typed_by(reader, kept, kept_at)? {
        let words = format!("{staging}.0.1");
        states.retain(|state| !state.iter().any(|(prefix, first, width)| *prefix == words && first.saturating_add(*width) > typed.saturating_add(1)));
    }
    let Some(over) = over.filter(|_| !states.is_empty()) else { return Ok(false) };
    let before = writes(reader, &own.draft, over)?;
    for write in before.iter().rev().filter(|write| write.at < own.position).take(MOST) {
        if image(reader, &own.draft, Some(write.at))?.is_ok_and(|earlier| states.contains(&earlier)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns the staging draft of the change, and how many positions it had at `at`; `None`
/// where that is not told.
fn typed_by(reader: &Reader<'_>, kept: &Kept, at: u64) -> Result<Option<(String, u64)>, Refusal> {
    let Some(staging) = kept.document().title.document() else { return Ok(None) };
    let AtAnswer::Document(answer) = reader.op_at(at, &frames::doc_metadata(&[&staging]))? else { return Ok(None) };
    let count = crate::board::sole_entry(&answer).and_then(crate::board::answers::metadata).and_then(|meta| meta.own_count);
    Ok(count.map(|count| (staging, count)))
}

/// A write of a draft, as the change feed has it.
pub(super) struct Wrote {
    pub(super) at: u64,
    time: Option<u64>,
}

/// Reads the writes of `draft` past `since`, in their order: none where the feed does not
/// go back so far.
pub(super) fn writes(reader: &Reader<'_>, draft: &str, since: u64) -> Result<Vec<Wrote>, Refusal> {
    let mut wrote = Vec::new();
    let walked = reader.feed_after(&ChangesQuery { since, under: Some(draft), drafts: true, limit: None }, |row: &Value| {
        let is_one = row["op"].as_str().is_some_and(|op| op == MADE || WRITES.contains(&op));
        wrote.extend(row["at"].as_u64().filter(|_| is_one).map(|at| Wrote { at, time: row["time"].as_u64() }));
    })?;
    Ok(if matches!(walked, Walked::End { .. }) { wrote } else { Vec::new() })
}

/// The words of a draft by their addresses: each run's address but its last part, the
/// first of that, and how many.
pub(super) type Spans = Vec<(String, u64, u64)>;

/// Why an image did not come: the board's own refusal, or that the position is not kept,
/// with the oldest that is.
enum NoImage {
    NotKept(Option<u64>),
    Refused(Refusal),
}

/// Reads which words `draft` holds, now or as it stood at `at`; the inner error is that
/// the board keeps no such state, with the oldest that it keeps.
pub(super) fn image(reader: &Reader<'_>, draft: &str, at: Option<u64>) -> Result<Result<Spans, Option<u64>>, Refusal> {
    let read = paged_image(&frames::image(draft, 1, WHOLE_CONTENT), |frame, page_at| match at.or(page_at) {
        None => reader.op(frame).map_err(NoImage::Refused),
        Some(at) => match reader.op_at(at, frame).map_err(NoImage::Refused)? {
            AtAnswer::Document(answer) => Ok(answer),
            AtAnswer::HistoryReclaimed { floor } => Err(NoImage::NotKept(floor)),
            _ => Err(NoImage::NotKept(None)),
        },
    });
    let answer = match read {
        Ok(answer) => answer,
        Err(NoImage::NotKept(floor)) => return Ok(Err(floor)),
        Err(NoImage::Refused(refusal)) => return Err(refusal),
    };
    if let Some(rejection) = Rejection::of(&answer) {
        return Err(Refusal::of(&rejection, draft, &answer));
    }
    let image = whole_image(&answer).ok_or_else(|| Refusal::shape("image"))?;
    Ok(Ok(joined(image.ispans().iter().map(|span| (span.prefix.clone(), span.first, span.width)))))
}

/// Joins the runs that go on in one another: how many a state is cut into is no part of
/// what it holds.
fn joined(spans: impl Iterator<Item = (String, u64, u64)>) -> Spans {
    let mut out: Spans = Vec::new();
    for (prefix, first, width) in spans {
        match out.last_mut().filter(|last| last.0 == prefix && last.1.checked_add(last.2) == Some(first)) {
            Some(last) => last.2 += width,
            None => out.push((prefix, first, width)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::joined;

    /// A state is the same however its words are cut, and another where their order is.
    #[test]
    fn a_state_is_told_by_its_words_and_not_by_how_they_are_cut() {
        let of = |spans: &[(&str, u64, u64)]| joined(spans.iter().map(|(prefix, first, width)| (prefix.to_string(), *first, *width)));
        assert_eq!(of(&[("a", 1, 2), ("a", 3, 4), ("b", 7, 1)]), of(&[("a", 1, 6), ("b", 7, 1)]));
        assert_ne!(of(&[("a", 3, 4), ("a", 1, 2)]), of(&[("a", 1, 6)]));
        assert_ne!(of(&[("a", 1, 2), ("b", 3, 4)]), of(&[("a", 1, 6)]));
    }
}
