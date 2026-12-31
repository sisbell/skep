//! The word of a change's maker on a file that keeps the change from being whole.
//!
//! What a draft holds past the position that the change's document gives for it may be
//! the half of an edit, and only the maker can say (CODE-ORGANIZATION-1127). [`settle`]
//! takes their word on one file: that its draft stands as they mean it ([`How::Keep`],
//! SOURCE-CLIENT-1723), or that the file is to be made again from the state that the
//! change is over ([`How::Anew`]). Neither writes a word in a draft: the one gives the
//! file's entry the position of the draft's last write, and the other names a new draft
//! there. The old one stays where it is, private, with all that it holds.
//!
//! **A word holds for what its giver saw** (SOURCE-CLIENT-1225). It comes with the
//! position at which the draft was shown. Where the draft has changed since, nothing is
//! written. A write that comes in between the look at the draft and the entry is not
//! counted: the entry has the position that was looked at, so the change is then not
//! whole, and the file is shown again.
//!
//! **No other file is settled.** The one entry is written, against what was read of the
//! document (CODE-ORGANIZATION-1126); where that has moved, all of it is read again.

use super::document::{Fault, File};
use super::{acked_addr, acked_at, id, names, read, write, Kept, NotEntered, Unread, Unwritten, TRIES};
use crate::board::{frames, Board, Token};
use crate::tree::read::{Reader, Refusal};

/// What the maker says of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How<'h> {
    /// Its draft stands as it is meant.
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
    /// The file's entry as it was.
    pub was: File,
    /// The entry as it is.
    pub is: File,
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
    /// The change edits no such file.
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

/// Settles the file whose document is `file` in the change at `change`, as `how` says and
/// for its draft as it stood at `as_of`; `None` where the change counts the draft as it
/// stands, and nothing is to be written.
///
/// **Cost.** The change's document and one `doc_metadata`, each time that it is tried; one
/// write, and at [`How::Anew`] two.
///
/// # Errors
///
/// [`NotSettled`].
///
/// **Precondition.** `reader` reads under `token`, the change is of the account whose
/// session that is, and the board has come to `as_of`.
pub fn settle(board: &Board, token: &Token, reader: &Reader<'_>, change: &str, file: &str, as_of: u64, how: How<'_>) -> Result<Option<Settled>, NotSettled> {
    let mut spare: Option<(String, u64)> = None;
    // The write whose answer was lost, and why.
    let mut lost: Option<(Settled, String)> = None;
    for _ in 0..TRIES {
        let kept = read(reader, change).map_err(NotSettled::Unread)?;
        let own = kept.document().files.iter().find(|own| own.file == file).cloned().ok_or(NotSettled::NotEdited)?;
        if let Some((settled, _)) = lost.take_if(|(settled, _)| settled.is == own) {
            return Ok(Some(Settled { at: kept.as_of, ..settled }));
        }
        let changed_at = changed_at(reader, &own)?;
        if changed_at.is_some_and(|at| at <= own.position) {
            return Ok(None);
        }
        if changed_at.is_some_and(|at| at > as_of) {
            return Err(NotSettled::Changed(changed_at));
        }
        let is = match how {
            How::Keep => File { position: changed_at.ok_or(NotSettled::Changed(None))?, ..own.clone() },
            How::Anew { state, version } => {
                if kept.document().state != state {
                    return Err(NotSettled::Moving);
                }
                let (draft, position) = match spare.take() {
                    Some(made) => made,
                    None => made_of(board, token, version)?,
                };
                spare = Some((draft.clone(), position));
                File { draft, position, ..own.clone() }
            }
        };
        let settled = |at: u64| Settled { was: own.clone(), is: is.clone(), before: kept.as_of, at };
        match kept.enter(board, token, std::slice::from_ref(&is)) {
            Ok(Kept { as_of, .. }) => return Ok(Some(settled(as_of))),
            Err(NotEntered::Moved) => {}
            Err(NotEntered::Fault(fault)) => return Err(NotSettled::Fault(fault)),
            Err(NotEntered::Unwritten(Unwritten::Unknown(why))) => lost = Some((settled(kept.as_of), why)),
            Err(NotEntered::Unwritten(why)) => return Err(NotSettled::Unwritten(why)),
        }
    }
    Err(lost.map_or(NotSettled::Moving, |(_, why)| NotSettled::NotKnown(why)))
}

/// Reads when the draft of `own` last changed.
fn changed_at(reader: &Reader<'_>, own: &File) -> Result<Option<u64>, Refusal> {
    let draft = names::File { path: String::new(), link: String::new(), document: own.draft.clone(), version: None, executable: None };
    Ok(reader.changed_at(&[&draft])?.into_iter().next().flatten())
}

/// Makes a private draft of `version`, which keeps each word of it by reference.
fn made_of(board: &Board, token: &Token, version: &str) -> Result<(String, u64), NotSettled> {
    let answer = write(board, token, &frames::stage(version, Some(&id()))).map_err(NotSettled::Unwritten)?;
    acked_addr(&answer).map(str::to_string).zip(acked_at(&answer)).ok_or_else(|| NotSettled::Unwritten(Unwritten::Unknown("its answer names no address".to_string())))
}
