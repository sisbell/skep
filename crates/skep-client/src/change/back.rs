//! The way back from a move of a change, and what is said of a change that a move left
//! something out of.
//!
//! A move is one write of the change's document (CODE-ORGANIZATION-1138), so one line takes
//! all of it back: the `skep restore` of that document, to the position ahead of the write
//! and held to the write's own (SOURCE-CLIENT-1601). The older drafts stand as they were
//! left, so the change is then what it was.
//!
//! **Nothing in the document says that it was moved, nor when.** The board's own past tells
//! it: the document's last write was a move where it named another state right before
//! ([`way_back`]). So the way back can be given again by whoever has lost the answer that
//! gave it, for as long as the board keeps that state.
//!
//! **Closed by an edit** ([`Closed::Edited`]). An edit that the change counts is a write of
//! the document, and then the move is its last one no more. One that it does not count yet,
//! as where a line was stopped or a draft was edited by its own address, stands in a draft
//! alone. So each draft is held to its position too, here and once more by the line itself
//! ([`takes_back`]): the edit would else be out of the change with nobody told.
//!
//! **What a move left out** ([`LeftOut`]) keeps the change from being written out, moved
//! and sealed until it is settled (CODE-ORGANIZATION-1127), and no command of this build
//! settles it. Whoever is told of it is told that, and first of all the way back, while
//! that is open: an edit closes it.

use std::collections::BTreeMap;

use crate::board::{answers, frames, sole_entry, AtAnswer, Rejection};
use crate::tree::names::File as Named;
use crate::tree::read::{too_large, Found, Reader, Refusal};
use crate::tree::typed::Settings;
use crate::unsealed::values_of;

use super::document::{Document, Place};
use super::{doubts, read, Doubt, Kept, Unread};

/// Where a move of a change is taken back to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Back {
    /// A position ahead of the move, with no write of the change's document between.
    pub at: u64,
    /// The move's own.
    pub as_of: u64,
    /// The state that the change was over, and is over again then.
    pub state: String,
}

impl Back {
    /// Returns the line that takes the move of the change at `change` back.
    pub fn line(&self, change: &str, settings: &Settings) -> String {
        format!("skep restore {change} --at {} --as-of {}{}", self.at, self.as_of, settings.words())
    }
}

/// Finds the last position of the board's ahead of `at`: a commit takes several, and none
/// but its last is one that the board answers at. `None` where it keeps none so old.
fn ahead_of(reader: &Reader<'_>, address: &str, at: u64) -> Result<Option<u64>, Refusal> {
    let Some(before) = at.checked_sub(1) else { return Ok(None) };
    Ok(match reader.op_at(before, &frames::doc_metadata(&[address]))? {
        AtAnswer::Document(_) => Some(before),
        AtAnswer::NotAPosition { nearest } => nearest,
        _ => None,
    })
}

/// Why a move is not taken back by one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// The document's last write was no move, or a draft was written in since.
    Edited,
    /// The board does not keep the document as it stood before its last write.
    NotKept,
}

/// Reads the document of the change at `address` as it stood at the position `at`; `None`
/// where the board keeps no state so old, or what stood there is no such document.
///
/// # Errors
///
/// What fails of a read.
fn stood(reader: &Reader<'_>, address: &str, at: u64) -> Result<Option<Document>, Refusal> {
    let gone = || Refusal::NoDocument { address: address.to_string() };
    let past = |frame: &serde_json::Value| match reader.op_at(at, frame)? {
        AtAnswer::Document(answer) => match Rejection::of(&answer).or_else(|| Rejection::of_one(&answer)) {
            Some(rejection) if rejection.code() == "doc_not_registered" => Err(gone()),
            Some(rejection) => Err(Refusal::of(&rejection, address, &answer)),
            None => Ok(answer),
        },
        _ => Err(gone()),
    };
    let values = past(&frames::doc_metadata(&[address])).and_then(|answer| {
        let count = sole_entry(&answer).and_then(answers::metadata).and_then(|meta| meta.own_count).ok_or_else(|| Refusal::shape("doc_metadata"))?;
        values_of::<Refusal, Refusal>(address, count, past, too_large)
    });
    match values {
        Ok(values) => Ok(Document::of(&values).ok()),
        Err(Refusal::NoDocument { .. }) => Ok(None),
        Err(refusal) => Err(refusal),
    }
}

/// Returns when the document of the change `kept` was last written.
pub(super) fn written_at(reader: &Reader<'_>, kept: &Kept) -> Result<Option<u64>, Refusal> {
    let document = Named { path: String::new(), link: String::new(), document: kept.address.clone(), version: None, executable: None };
    Ok(reader.changed_at(&[&document])?.into_iter().next().flatten())
}

/// Finds the way back from the last move of the change `kept`: where that is the last write
/// of its document, and no draft of it was written in since.
///
/// **Cost.** One `doc_metadata` for the document, one for each 4,096 drafts, and three reads
/// of the document as it stood before.
///
/// # Errors
///
/// What fails of a read. That there is no way back is the inner error.
pub fn way_back(reader: &Reader<'_>, kept: &Kept) -> Result<Result<Back, Closed>, Refusal> {
    let Some(as_of) = written_at(reader, kept)? else { return Ok(Err(Closed::NotKept)) };
    if as_of > kept.as_of || !doubts(reader, kept)?.is_empty() {
        return Ok(Err(Closed::Edited));
    }
    let Some(at) = ahead_of(reader, &kept.address, as_of)? else { return Ok(Err(Closed::NotKept)) };
    Ok(match stood(reader, &kept.address, at)? {
        None => Err(Closed::NotKept),
        Some(before) if before.state == kept.document.state => Err(Closed::Edited),
        Some(before) => Ok(Back { at, as_of, state: before.state }),
    })
}

// ── the line itself ───────────────────────────────────────────────────────

/// A restore that would put a change over another state than the one that it is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakesBack {
    /// The change as it stands.
    pub kept: Kept,
    /// When its document was last written, where the board says it.
    pub written_at: Option<u64>,
    /// The state that it would be over.
    pub state: String,
    /// The drafts that were written in since the positions that the change counts: what
    /// they hold would be out of it.
    pub doubts: Vec<Doubt>,
}

/// Looks whether a restore of the document at `address` to the position `at` moves a change
/// to another state; `None` where it is no change's document, or stays over its state.
///
/// **Cost.** One `doc_metadata` and one read of the first position; and of a change's
/// document [`read`]'s, two reads of its past, and one `doc_metadata` for each 4,096 drafts.
///
/// # Errors
///
/// What fails of a read.
pub fn takes_back(reader: &Reader<'_>, address: &str, at: u64) -> Result<Option<TakesBack>, Refusal> {
    // A long draft is not read whole to learn that it is none.
    let first = reader.op(&frames::retrieve_v(address, 1, 1))?;
    let is_one = first["items"].as_array().and_then(|items| items.first()).and_then(|item| item["atom"].as_str()).is_some_and(|atom| atom.starts_with(&format!(r#"{{"type":"{}","#, super::document::TYPE)));
    if !is_one {
        return Ok(None);
    }
    let kept = match read(reader, address) {
        Ok(kept) => kept,
        Err(Unread::Unknown(_)) => return Ok(None),
        Err(Unread::Refused(refusal)) => return Err(refusal),
    };
    let Some(then) = stood(reader, address, at)?.filter(|then| then.state != kept.document.state) else { return Ok(None) };
    Ok(Some(TakesBack { written_at: written_at(reader, &kept)?, state: then.state, doubts: doubts(reader, &kept)?, kept }))
}

// ── what a move left out ──────────────────────────────────────────────────

/// What a move left out of a change, as whoever meets the change is told it.
#[derive(Debug, Clone, PartialEq)]
pub struct LeftOut {
    /// Each place, as the change's document names it.
    pub places: Vec<Place>,
    /// The state that the change was moved to.
    pub state: String,
    /// The way back, or why there is none; the outer error is that it was not read.
    pub back: Result<Result<Back, Closed>, Refusal>,
    /// The project's current state, where it is another by now.
    pub later: Option<String>,
}

impl LeftOut {
    /// Reads what is to be said of the change `kept`; `None` where nothing was left out of
    /// it. `later` is the project's current state, where that is another than the change's.
    ///
    /// **Cost.** Nothing where nothing was left out; else [`way_back`]'s.
    pub fn of(reader: &Reader<'_>, kept: &Kept, later: Option<&Found>) -> Option<LeftOut> {
        kept.has_left_out().then(|| LeftOut {
            places: kept.document.places.clone(),
            state: kept.document.state.clone(),
            back: way_back(reader, kept),
            later: later.map(|later| later.acted.snapshot.clone()),
        })
    }

    /// Returns how many places there are in each file, with the older draft that holds what
    /// was left out there: by the file's document.
    pub fn files(&self) -> BTreeMap<&str, (usize, &str)> {
        let mut files = BTreeMap::new();
        for place in &self.places {
            files.entry(place.file.as_str()).or_insert((0, place.draft.as_str())).0 += 1;
        }
        files
    }

    /// Returns the way back, where it is open.
    pub fn open(&self) -> Option<&Back> {
        self.back.as_ref().ok().and_then(|back| back.as_ref().ok())
    }

    /// Says all of it of the change at `change`: that it is not whole, and where; and then
    /// what gets on. `path_of` spells a file by its document, `moves` is the line that moves
    /// the change, and `settings` stand behind each line.
    pub fn said(&self, change: &str, path_of: impl Fn(&str) -> String, moves: &str, settings: &Settings) -> Vec<String> {
        let files = self.files();
        let places = |n: usize| if n == 1 { "1 place".to_string() } else { format!("{n} places") };
        let each: Vec<String> = files.iter().map(|(file, (count, _))| format!("{} ({})", path_of(file), places(*count))).collect();
        let held: Vec<String> = files.iter().map(|(file, (_, draft))| format!("{draft} holds {}", path_of(file))).collect();
        let what = format!(
            "The change {change} is NOT whole: as it was moved to the state {}, edits were left out of it at {}, in {}. There the file has the project's lines and not the change's, and no mark stands in it. What was left out stands in the older draft still, as private as before: {}.",
            self.state,
            places(self.places.len()),
            each.join(", "),
            held.join(", ")
        );
        const NONE: &str = "No command of this build settles such a place";
        const UNTIL: &str = "Until it is settled the change is neither written out, moved nor sealed.";
        let on = match (&self.back, &self.later) {
            (Ok(Ok(back)), None) => format!("{UNTIL} {NONE}, so one way on is left, and it is open only while nothing is edited in the change: `{}` takes the whole move back, and the change is then over {} again, with every edit.", back.line(change, settings), back.state),
            (Ok(Ok(back)), Some(later)) => format!("The project has come to another state once more, {later}. So first `{}`, which takes the whole move back, while nothing is edited in the change: it is then over {} again, with every edit. And then `{moves}`, which moves it to the newest state from there. {UNTIL} {NONE}.", back.line(change, settings), back.state),
            (Ok(Err(Closed::Edited)), _) => format!("{UNTIL} {NONE}, and the line that takes the move back is closed, since the change was written in after it. So in this build the change can be edited, compared and read, and no more. Nothing of it is lost."),
            (Ok(Err(Closed::NotKept)), _) => format!("{UNTIL} {NONE}, and the move cannot be taken back, since the board no longer keeps the change as it stood before it. So in this build the change can be edited, compared and read, and no more. Nothing of it is lost."),
            (Err(why), _) => format!("{UNTIL} {NONE}. Whether the move can still be taken back was not read ({why})."),
        };
        vec![what, on]
    }
}
