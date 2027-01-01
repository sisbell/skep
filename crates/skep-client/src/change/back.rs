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
//! **A word that was taken back closes nothing.** Where the document's last write put it
//! back to just what the move had made of it, as after a `change mend --keep` that was
//! taken back, the move is looked for behind that write, and the line takes back all of it.
//!
//! **Closed by an edit** ([`Closed::Edited`]). An edit that the change counts is a write of
//! the document, and then the move is its last one no more. One that it does not count yet,
//! as where a line was stopped or a draft was edited by its own address, stands in a draft
//! alone. So each draft is held to its position too, here and once more by the line itself
//! ([`takes_back`]): the edit would else be out of the change with nobody told.
//!
//! **What a move left out** ([`LeftOut`]), a place of a file or a file whole, keeps the change from being written out, moved
//! and sealed until it is settled (CODE-ORGANIZATION-1127). Whoever is told of it is told
//! that, with the line that shows each place and settles it. The way back is said beside
//! that, while it is open, for an edit closes it; and ahead of it where the project has
//! moved once more, since a place would else be settled over a state that is past
//! (CHANGE-SETS-1430).

use std::collections::BTreeMap;

use crate::board::{answers, frames, sole_entry, AtAnswer, Rejection};
use crate::tree::names::File as Named;
use crate::tree::read::{too_large, Found, Reader, Refusal};
use crate::tree::typed::Settings;
use crate::unsealed::values_of;

use super::document::{Document, Left, Place, What};
use super::doubt::{writes, MOST};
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
pub(super) fn ahead_of(reader: &Reader<'_>, address: &str, at: u64) -> Result<Option<u64>, Refusal> {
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
pub(super) fn stood(reader: &Reader<'_>, address: &str, at: u64) -> Result<Option<Document>, Refusal> {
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
/// of its document, or all that was written in it since is taken back, and no draft of it
/// was written in since.
///
/// **Cost.** One `doc_metadata` for the document, one for each 4,096 drafts, and three reads
/// of the document as it stood before. Of a change that a move left something out of, where
/// its document's last write was no move, a walk of the feed over the document, and six such
/// reads for each of its last [`MOST`] writes since a draft was written.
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
        Some(before) if before.state == kept.document.state => return behind(reader, kept, as_of),
        Some(before) => Ok(Back { at, as_of, state: before.state }),
    })
}

/// Finds the way back where the document's last write, at `as_of`, was no move: from the
/// move behind which it stood as it stands now.
fn behind(reader: &Reader<'_>, kept: &Kept, as_of: u64) -> Result<Result<Back, Closed>, Refusal> {
    if !kept.has_left_out() {
        return Ok(Err(Closed::Edited));
    }
    // An edit that the change counts stands ahead of the write that counts it, so a move
    // that this very document is of came behind them all.
    let since = kept.document.drafts().map(|file| file.position).max().unwrap_or_default();
    for write in writes(reader, &kept.address, since)?.iter().rev().filter(|write| write.at < as_of).take(MOST) {
        if stood(reader, &kept.address, write.at)?.as_ref() != Some(&kept.document) {
            continue;
        }
        let Some(at) = ahead_of(reader, &kept.address, write.at)? else { return Ok(Err(Closed::NotKept)) };
        if let Some(before) = stood(reader, &kept.address, at)?.filter(|before| before.state != kept.document.state) {
            return Ok(Ok(Back { at, as_of, state: before.state }));
        }
    }
    Ok(Err(Closed::Edited))
}

/// Finds the way back from the write of the document of `kept` that took out the files of
/// `documents`, or let go of the drafts among them, where that is its last one: the position
/// that it is put back to, and the write's own. `None` where anything was written in the
/// document since, or the board keeps it no more as it stood before.
///
/// **Cost.** One `doc_metadata` and three reads of the document as it stood.
///
/// # Errors
///
/// What fails of a read.
pub fn way_back_from_a_removal(reader: &Reader<'_>, kept: &Kept, documents: &[&str]) -> Result<Option<(u64, u64)>, Refusal> {
    let Some(as_of) = written_at(reader, kept)?.filter(|at| *at <= kept.as_of) else { return Ok(None) };
    let Some(at) = ahead_of(reader, &kept.address, as_of)? else { return Ok(None) };
    let Some(before) = stood(reader, &kept.address, at)?.filter(|before| before.state == kept.document.state) else { return Ok(None) };
    let is_out = |document: &Document, file: &str| document.removed.iter().any(|removed| removed.file == file);
    Ok(documents.iter().all(|file| is_out(&kept.document, file) && !is_out(&before, file)).then_some((at, as_of)))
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
    /// Each file that was left out whole, likewise.
    pub whole: Vec<Left>,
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
            whole: kept.document.left.clone(),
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

    /// Returns whether the way back comes first: the project has moved once more, and the
    /// move can still be taken back (CHANGE-SETS-1430).
    pub fn is_back_first(&self) -> bool {
        self.later.is_some() && self.open().is_some()
    }

    /// Says all of it of the change at `change`: that it is not whole, and where; and then
    /// what gets on. `path_of` spells a file by its document, `moves` is the line that moves
    /// the change, `mends` the one that shows and settles each place, `None` where that is
    /// the line that says this, and `settings` stand behind each line.
    pub fn said(&self, change: &str, path_of: impl Fn(&str) -> String, moves: &str, mends: Option<&str>, settings: &Settings) -> Vec<String> {
        let (files, mut what) = (self.files(), Vec::new());
        let places = |n: usize| if n == 1 { "1 place".to_string() } else { format!("{n} places") };
        let each: Vec<String> = files.iter().map(|(file, (count, _))| format!("{} ({})", path_of(file), places(*count))).collect();
        let held: Vec<String> = files.iter().map(|(file, (_, draft))| format!("{draft} holds {}", path_of(file))).collect();
        if !files.is_empty() {
            what.push(format!(
                "The change {change} is NOT whole: as it was moved to the state {}, edits were left out of it at {}, in {}. There the move gave the file the project's lines and not the change's, and no mark stands in it. What was left out it left in the older draft, as private as before: {}.",
                self.state,
                places(self.places.len()),
                each.join(", "),
                held.join(", ")
            ));
        }
        if !self.whole.is_empty() {
            let one = |left: &Left| {
                let (path, draft) = (path_of(left.key()), left.draft.as_deref().unwrap_or_default());
                match left.what {
                    What::Edited => format!("the edits of {path}, which the project has no more ({draft} holds them still, as private as before)"),
                    What::Added => format!("{path}, which the change brings in and for which the project has no room ({draft} holds it still, as private as before)"),
                    What::Removed => format!("the removal of {path}, which was edited since, so that the change has the file as the project has it"),
                }
            };
            let all = self.whole.iter().map(one).collect::<Vec<_>>().join("; ");
            what.push(if files.is_empty() { format!("The change {change} is NOT whole: as it was moved to the state {}, this was left out of it: {all}.", self.state) } else { format!("This was left out of it as well: {all}.") });
        }
        let (until, settles) = if self.whole.is_empty() {
            ("Until each place is settled", "shows each place with both its sides, and gives the line that settles it, once you have made the edit again in the file or mean to drop it")
        } else {
            ("Until all of it is settled", "shows each of these with both its sides, and gives the line that settles it")
        };
        let until = format!("{until} the change is neither written out, moved nor sealed.");
        let settles = mends.map(|line| format!(" `{line}` {settles}.")).unwrap_or_default();
        let on = match (&self.back, &self.later) {
            (Ok(Ok(back)), None) => format!("{until}{settles} Or, only while nothing is edited in the change: `{}` takes the whole move back, and the change is then over {} again, with every edit.", back.line(change, settings), back.state),
            (Ok(Ok(back)), Some(later)) => format!("The project has come to another state once more, {later}. So first `{}`, which takes the whole move back, while nothing is edited in the change: it is then over {} again, with every edit. And then `{moves}`, which moves it to the newest state from there. What is settled before that is settled over a state that is past. {until}{settles}", back.line(change, settings), back.state),
            (Ok(Err(Closed::Edited)), _) => format!("{until}{settles} And the line that takes the move back is closed, since the change was written in after it. Nothing of the change is lost.{}", self.moves_later(moves)),
            (Ok(Err(Closed::NotKept)), _) => format!("{until}{settles} The move cannot be taken back, since the board no longer keeps the change as it stood before it. Nothing of the change is lost.{}", self.moves_later(moves)),
            (Err(why), _) => format!("{until}{settles} Whether the move can still be taken back was not read ({why}).{}", self.moves_later(moves)),
        };
        what.push(on);
        what
    }

    /// Says by what the change gets to the state that the project has by now, where the move
    /// is not to be taken back.
    fn moves_later(&self, moves: &str) -> String {
        self.later.as_ref().map(|later| format!(" The project has come to another state once more, {later}: `{moves}` moves the change there once it is whole.")).unwrap_or_default()
    }
}
