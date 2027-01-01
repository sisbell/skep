//! Whether a change is whole: that every draft its document names stands as the
//! document has it, and that it names nothing which a move left out
//! (CODE-ORGANIZATION-1125).
//!
//! A change of many files is many drafts, and its document is written last. So a
//! draft that has changed since the position that the document gives for it holds an
//! edit that was stopped, or that is still at work, and a part of the change would
//! read as the whole. Whoever writes a change out, or runs it, asks [`whole`] first;
//! and, once it has read the drafts, [`Kept::since`] whether they and the document
//! still stand as they did (TREE-RECORD-1885).
//!
//! **An edit that ended meanwhile is no stopped one.** A draft and the document are two
//! writes, and an edit may make both between two reads here. So where the document has
//! changed since it was read, all of it is read again, a few times over.

use super::document::File;
use super::{read, title_of, Kept, NoTitle, Unread};
use crate::tree::names::File as Named;
use crate::tree::read::{Reader, Refusal};

/// How often a change is read before it is told as one that goes on changing.
const TRIES: usize = 5;

/// What of a change has moved since its document was read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Since {
    /// Whether the document has.
    pub document: bool,
    /// The files whose drafts have changed since the position that the document gives
    /// for each, or are gone: one that the change brings in by its draft.
    pub files: Vec<File>,
    /// Whether the document, as it was read, names a place that a move left out.
    pub has_left_out: bool,
}

impl Since {
    /// Returns whether nothing has, nor was anything left out: the change is whole, and as
    /// it was read.
    pub fn is_nothing(&self) -> bool {
        !self.document && self.files.is_empty() && !self.has_left_out
    }
}

/// Why a change is not written out.
#[derive(Debug, Clone, PartialEq)]
pub enum NotWhole {
    /// It was not read.
    Unread(Unread),
    /// The drafts of these files have changed since the positions that its document
    /// gives.
    Moved(Box<Kept>, Vec<File>),
    /// A move left something out of it, which is not settled.
    LeftOut(Box<Kept>),
    /// Its document went on changing while it was read.
    Moving,
}

/// Reads the change whose document is at `address`, and asks that it is whole.
///
/// **Cost.** [`read`]'s, and one `doc_metadata` for each 4,096 of its drafts; all of it
/// again, five times at most, where the document changed meanwhile.
///
/// # Errors
///
/// [`NotWhole`].
pub fn whole(reader: &Reader<'_>, address: &str) -> Result<Kept, NotWhole> {
    for _ in 0..TRIES {
        let kept = read(reader, address).map_err(NotWhole::Unread)?;
        let since = kept.since(reader).map_err(|refusal| NotWhole::Unread(refusal.into()))?;
        if since.is_nothing() {
            return Ok(kept);
        }
        if !since.document && since.has_left_out {
            return Err(NotWhole::LeftOut(Box::new(kept)));
        }
        if !since.document {
            return Err(NotWhole::Moved(Box::new(kept), since.files));
        }
    }
    Err(NotWhole::Moving)
}

impl Kept {
    /// Asks what of the change has moved since its document was read.
    ///
    /// **Cost.** One `doc_metadata` for each 4,096 of its drafts, the document asked
    /// with the first of them.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub fn since(&self, reader: &Reader<'_>) -> Result<Since, Refusal> {
        let draft = |address: &str| Named { path: String::new(), link: String::new(), document: address.to_string(), version: None, executable: None };
        let files: Vec<File> = self.document.drafts().collect();
        let asked: Vec<Named> = std::iter::once(draft(&self.address)).chain(files.iter().map(|file| draft(&file.draft))).collect();
        let changed = reader.changed_at(&asked.iter().collect::<Vec<_>>())?;
        let moved = |at: &Option<u64>, position: u64| at.is_none_or(|at| at > position);
        let (own, drafts) = changed.split_first().ok_or_else(|| Refusal::shape("doc_metadata"))?;
        Ok(Since {
            document: moved(own, self.as_of),
            has_left_out: self.has_left_out(),
            files: files.into_iter().zip(drafts).filter(|(file, at)| moved(at, file.position)).map(|(file, _)| file).collect(),
        })
    }

    /// Reads the change's title, or tells where the board holds none.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub fn title(&self, reader: &Reader<'_>) -> Result<Result<Vec<u8>, NoTitle>, Refusal> {
        let title = &self.document.title;
        title_of(reader, &title.document().unwrap_or_default(), title)
    }
}
