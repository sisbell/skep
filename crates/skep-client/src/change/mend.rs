//! The word of a change's maker on a file that keeps the change from being whole.
//!
//! What a draft holds past the position that the change's document gives for it may be
//! the half of an edit, and only the maker can say (CODE-ORGANIZATION-1127). [`settle`]
//! takes their word on one file: that its draft stands as they mean it ([`How::Keep`],
//! SOURCE-CLIENT-1723), or that the file is to be made again from the state that the
//! change is over ([`How::Anew`]). Neither writes a word in a draft: the one gives the
//! file's entry the position of the draft's last write, and the other names a new draft
//! there. The old one stays where it is, private, with all that it holds. Where a move of
//! the change had made that one, the new one is made from it, and then set to what the
//! state has: so the board leads on from it to each draft that the change had before, and
//! those stay guarded ([`unsealed`](crate::unsealed)).
//!
//! **What a move left out of the file** is settled by [`How::Keep`] too: it has been made
//! again there, or is dropped, and the document names it no more (SOURCE-CLIENT-1723). The
//! places go by the same one write as the file's position. [`Settled::left_out`] has them,
//! for whoever gave the word is told what it dropped (CHANGE-SETS-1429); each other file's
//! stay as they stood, and so does each place at [`How::Anew`]. What a move left out of a
//! file whole ([`Left`]) is settled by [`How::Keep`] as well, by the address that it goes by:
//! the change then does nothing more of it, and the file is as the project has it, or is not
//! there. A draft is none to be looked at for it, since the document keeps what was left
//! out; so the word holds where the document named it at the position that it was given for.
//!
//! **A word holds for what its giver saw** (SOURCE-CLIENT-1225). It comes with the
//! position at which the draft was shown. Where the draft has changed since, nothing is
//! written. A write that comes in between the look at the draft and the entry is not
//! counted: the entry has the position that was looked at, so the change is then not
//! whole, and the file is shown again.
//!
//! **A file that the change brings in** is named by its draft
//! ([`Document::drafts`]), and is kept alone: the state beneath has no text to make it again
//! from.
//!
//! **No other file is settled.** The one entry is written, against what was read of the
//! document (CODE-ORGANIZATION-1126); where that has moved, all of it is read again.

use serde_json::Value;

use super::document::{Document, Fault, File, Left, Place};
use super::{acked_addr, acked_at, id, back, names, read, write, Kept, NotEntered, Unread, Unwritten, TRIES};
use crate::address::{document_of, own_document};
use crate::board::{answers, frames, paged_image, whole_image, Board, Token};
use crate::tree::read::{Reader, Refusal};

/// What the maker says of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How<'h> {
    /// Its draft stands as it is meant, and what a move left out of it is made again there
    /// or dropped.
    Keep,
    /// It is to be as the state beneath the change has it, with none of the change's
    /// edits.
    Anew {
        /// The state in which the file was looked for.
        state: &'h str,
        /// The version of it that the state holds.
        version: &'h str,
    },
}

/// A file that was settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    /// The file's entry as it was; `None` where the change has none of it, as of a file that
    /// a move left out whole.
    pub was: Option<File>,
    /// The entry as it is.
    pub is: Option<File>,
    /// The places that a move had left out of the file, and that the document names no more.
    pub left_out: Vec<Place>,
    /// What a move had left out of the file whole, and the document names no more.
    pub whole: Option<Left>,
    /// A position at which the change's document stood as it was before.
    pub before: u64,
    /// The position of the write.
    pub at: u64,
}

/// Why nothing was settled, or it is not known whether anything was.
#[derive(Debug, Clone, PartialEq)]
pub enum NotSettled {
    /// The change was not read, or holds something that this build does not know.
    Unread(Unread),
    /// The change edits no such file, nor did a move leave it out; or the change brings it in
    /// and it is to be made again.
    NotEdited,
    /// The draft has changed since the position that the word was given for; where the
    /// board says it, when.
    Changed(Option<u64>),
    /// Other runs wrote in the change first, as often as it was tried, or it is over
    /// another state by now.
    Moving,
    /// The document would be none that this build reads.
    Fault(Fault),
    /// A write was not made.
    Unwritten(Unwritten),
    /// No answer said whether the change's document was written: why.
    NotKnown(String),
}

impl From<Refusal> for NotSettled {
    fn from(refusal: Refusal) -> NotSettled {
        NotSettled::Unread(Unread::Refused(refusal))
    }
}

/// Settles the file whose document, or draft where the change brings it in, is `file` in the change at `change`, as `how` says and
/// for its draft as it stood at `as_of`; `None` where the change counts the draft as it
/// stands and, at [`How::Keep`], names nothing that a move left out of it: nothing is to be
/// written then.
///
/// **Cost.** The change's document and one `doc_metadata`, each time that it is tried; one
/// write, and at [`How::Anew`] two, or three where a move had made the draft.
///
/// # Errors
///
/// [`NotSettled`].
///
/// **Precondition.** `reader` reads under `token`, the change is of the account whose
/// session that is, and the board has come to `as_of`.
pub fn settle(board: &Board, token: &Token, reader: &Reader<'_>, change: &str, file: &str, as_of: u64, how: How<'_>) -> Result<Option<Settled>, NotSettled> {
    let mut lost = None;
    let made = tries(board, token, reader, change, file, as_of, how, &mut lost);
    // Whatever is met behind a write with no answer, it does not say that this one never
    // landed (CLIENT-2961).
    made.map_err(|no| lost.map_or(no, |(_, why)| NotSettled::NotKnown(why)))
}

/// Tries it as often as other runs write first. `lost` is the write of the change's
/// document whose answer was lost, and why, where no later look has found it.
#[allow(clippy::too_many_arguments)]
fn tries(board: &Board, token: &Token, reader: &Reader<'_>, change: &str, file: &str, as_of: u64, how: How<'_>, lost: &mut Option<(Settled, String)>) -> Result<Option<Settled>, NotSettled> {
    let mut spare: Option<(String, u64)> = None;
    for _ in 0..TRIES {
        let kept = read(reader, change).map_err(NotSettled::Unread)?;
        let own = kept.document().held(file);
        let whole = if how == How::Keep { kept.document().left_whole(file).cloned() } else { None };
        let left_out: Vec<Place> = if how == How::Keep { kept.document().places.iter().filter(|place| place.file == file).cloned().collect() } else { Vec::new() };
        if let Some((settled, _)) = lost.take_if(|(settled, _)| settled.is == own && left_out.is_empty() && whole.is_none()) {
            return Ok(Some(Settled { at: kept.as_of, ..settled }));
        }
        if let Some(whole) = whole.as_ref().filter(|_| kept.as_of > as_of) {
            // The document was read at a later position, and was shown at this one.
            let is_as_seen = back::written_at(reader, &kept)?.is_some_and(|at| at <= as_of) || back::stood(reader, change, as_of)?.is_some_and(|then| then.left.contains(whole));
            if !is_as_seen {
                return Err(NotSettled::Changed(None));
            }
        }
        let changed_at = own.as_ref().map(|own| changed_at(reader, own)).transpose()?.flatten();
        if let Some(own) = &own {
            if changed_at.is_some_and(|at| at <= own.position) && left_out.is_empty() && whole.is_none() {
                return Ok(None);
            }
            if changed_at.is_some_and(|at| at > as_of) {
                return Err(NotSettled::Changed(changed_at));
            }
        }
        let entry = match (&own, how) {
            (None, _) if whole.is_none() => return Err(NotSettled::NotEdited),
            (None, _) => None,
            (Some(own), how) => Some((own, how)),
        };
        let is = entry.map(|(own, how)| Ok(match how {
            How::Keep => File { position: changed_at.ok_or(NotSettled::Changed(None))?.max(own.position), ..own.clone() },
            // The state has nothing of a file that the change brings in.
            How::Anew { .. } if own.file == own.draft => return Err(NotSettled::NotEdited),
            How::Anew { state, version } => {
                if kept.document().state != state {
                    return Err(NotSettled::Moving);
                }
                let (draft, position) = match spare.take() {
                    Some(made) => made,
                    None => made_of(board, token, reader, version, &own.draft)?,
                };
                spare = Some((draft.clone(), position));
                File { draft, position, ..own.clone() }
            }
        })).transpose()?;
        let settled = |at: u64| Settled { was: own.clone(), is: is.clone(), left_out: left_out.clone(), whole: whole.clone(), before: kept.as_of, at };
        let entered = match &is {
            Some(is) if left_out.is_empty() && whole.is_none() => kept.enter(board, token, std::slice::from_ref(is)),
            _ => {
                let mut next: Document = kept.document().clone();
                next.places.retain(|place| place.file != file);
                next.left.retain(|left| left.key() != file);
                next.files.iter_mut().filter(|own| own.file == file).for_each(|own| own.clone_from(is.as_ref().unwrap_or(&own.clone())));
                kept.replaced_by(board, token, next)
            }
        };
        match entered {
            Ok(Kept { as_of, .. }) => return Ok(Some(settled(as_of))),
            Err(NotEntered::Moved) => {}
            Err(NotEntered::Fault(fault)) => return Err(NotSettled::Fault(fault)),
            Err(NotEntered::Unwritten(Unwritten::Unknown(why))) => *lost = Some((settled(kept.as_of), why)),
            Err(NotEntered::Unwritten(why)) => return Err(NotSettled::Unwritten(why)),
        }
    }
    Err(NotSettled::Moving)
}

/// Reads when the draft of `own` last changed.
fn changed_at(reader: &Reader<'_>, own: &File) -> Result<Option<u64>, Refusal> {
    let draft = names::File { path: String::new(), link: String::new(), document: own.draft.clone(), version: None, executable: None };
    Ok(reader.changed_at(&[&draft])?.into_iter().next().flatten())
}

/// Makes a private draft of `version`, which keeps each word of it by reference, in the
/// place of `older`: made from that one where a move made it, and else from the version.
fn made_of(board: &Board, token: &Token, reader: &Reader<'_>, version: &str, older: &str) -> Result<(String, u64), NotSettled> {
    let unread = |what: &str| NotSettled::Unwritten(Unwritten::Unknown(format!("its answer names no {what}")));
    let stage = |from: &str| {
        let answer = write(board, token, &frames::stage(from, Some(&id()))).map_err(NotSettled::Unwritten)?;
        acked_addr(&answer).map(str::to_string).zip(acked_at(&answer)).ok_or_else(|| unread("address"))
    };
    let Some(holds) = made_by_a_move(reader, older)? else { return stage(version) };
    let words = whole_image(&paged_image(&frames::image(version, 1, u64::MAX), |frame, _| reader.op(frame))?).ok_or_else(|| Refusal::shape("image"))?;
    let (draft, at) = stage(older)?;
    let ispans: Vec<Value> = words.ispans().iter().map(|ispan| {
        let start = format!("{}.{}", ispan.prefix, ispan.first);
        frames::shot_ispan(&document_of(&start).unwrap_or_default(), &start, ispan.width)
    }).collect();
    let changes = if holds == 0 && ispans.is_empty() { Vec::new() } else { vec![frames::placed(1, holds, &ispans)] };
    let answer = write(board, token, &frames::set_arrangement(&draft, &changes, at, None, Some((version, words.extent())), None, Some(&id()))).map_err(NotSettled::Unwritten)?;
    Ok((draft, acked_at(&answer).ok_or_else(|| unread("position"))?))
}

/// Returns how many positions the draft at `draft` holds, where it was made from another
/// draft, as a move makes one; `None` where it was made from a version, or is gone.
fn made_by_a_move(reader: &Reader<'_>, draft: &str) -> Result<Option<u64>, Refusal> {
    let Some(entry) = reader.metadata(draft)? else { return Ok(None) };
    // A version is no document's own address.
    let is_a_draft = entry["source"].as_str().is_some_and(|source| own_document(source).as_deref() == Some(source));
    Ok(answers::metadata(&entry).and_then(|meta| meta.own_count).filter(|_| is_a_draft))
}
