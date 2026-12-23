//! A file's bytes at a state.
//!
//! A file is a version of its document, and its bytes are the first X
//! positions of what the version arranges. X is not the version's own count:
//! a deposit made into a published document's head after the version was
//! minted is arranged past them, and is no part of the file (TREE-1079). It is
//! reckoned from the terms of the publication that minted the version, all of
//! them in one `doc_metadata` answer. In a private tree the file is its
//! document, whole, as it stands when it is read (TREE-1278).

use std::fmt;

use serde_json::Value;

use crate::board::answers::{self, Stretches};
use crate::board::frames;
use crate::board::parts::{cut, positions, read_parts};
use crate::tree::names::{Entry, File};

use super::{too_large, Acted, Found, Reader, Refusal};

/// Why a file's length cannot be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentFault {
    /// The board gives no terms for the version: no publication minted it, or
    /// one did before the board kept them (TREE-1083).
    NoTerms,
    /// The stretches of the publication do not all read.
    Unread,
    /// The terms give a length below zero, or past any count.
    NoCount,
}

impl fmt::Display for ExtentFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ExtentFault::NoTerms => "the board keeps no terms of the publication that made it",
            ExtentFault::Unread => "the stretches its publication changed do not all read",
            ExtentFault::NoCount => "the terms of its publication give no length",
        })
    }
}

/// A file's bytes, with what they are the bytes of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileBytes<'f> {
    /// What the answer acted on. In a private tree it says that the state pins
    /// nothing: the bytes are the document's as they were read.
    pub acted: &'f Acted,
    /// The file.
    pub file: &'f File,
    /// The address read: the version, or in a private tree the document.
    pub address: &'f str,
    /// The bytes.
    pub bytes: Vec<u8>,
}

impl Reader<'_> {
    /// Reads the bytes of the file at `path` in the state `found`.
    ///
    /// `most` is the most the caller takes, in positions and in bytes: how
    /// long a file is was its writer's to say, and nothing past it is read.
    ///
    /// **Cost.** One `doc_metadata`, and one `retrieve_v` for each 131,072
    /// positions (TREE-1081). A part the board refuses for its size is asked
    /// again for what the refusal says fits, and one whose answer passes the
    /// dialer's cap as its halves ([`read_parts`]). An empty file costs no
    /// `retrieve_v` (TREE-1082).
    ///
    /// # Errors
    ///
    /// [`Refusal::NoPath`] and [`Refusal::NotAFile`] for the path, before a
    /// read; [`Refusal::NoExtent`]; [`Refusal::TooLong`];
    /// [`Refusal::WithheldRun`] where any run of the file is not the reader's
    /// to read, no part of it being handed back; what fails of a read.
    pub fn bytes<'f>(&self, found: &'f Found, path: &str, most: u64) -> Result<FileBytes<'f>, Refusal> {
        let acted = &found.acted;
        let file = match found.at(path)?.entry {
            Entry::File(file) => file,
            Entry::Symlink(_) => return Err(Refusal::NotAFile { snapshot: acted.snapshot.clone(), path: path.to_string() }),
        };
        let address = file.version.as_deref().unwrap_or(&file.document);
        let entry = self.metadata(address)?.ok_or_else(|| Refusal::NoDocument { address: address.to_string() })?;
        let extent = match file.version {
            Some(_) => extent(&entry),
            None => answers::metadata(&entry).and_then(|meta| meta.own_count).ok_or(ExtentFault::NoTerms),
        };
        let extent = extent.map_err(|fault| Refusal::NoExtent { address: address.to_string(), fault })?;
        Ok(FileBytes { acted, file, address, bytes: self.arranged(address, extent, most)? })
    }

    /// Reads positions 1 to `extent` of `address`, in parts.
    fn arranged(&self, address: &str, extent: u64, most: u64) -> Result<Vec<u8>, Refusal> {
        let too_long = |extent: u64| Refusal::TooLong { address: address.to_string(), extent, most };
        // Held before the read is cut: the length is a stranger's to write.
        if extent > most {
            return Err(too_long(extent));
        }
        let mut bytes = Vec::new();
        read_parts(
            cut(&[extent], |_| 0),
            |part| frames::retrieve_v(address, part[0].into + 1, positions(part)),
            |_| address.to_string(),
            |frame| self.op(frame),
            too_large,
            |part, answer| {
                if let Some(origin) = answers::withheld_origin(answer) {
                    return Err(Refusal::WithheldRun { address: address.to_string(), origin: origin.to_string() });
                }
                let Some(values) = answers::delivery_values(answer).filter(|values| values.len() as u64 == positions(part)) else { return Ok(false) };
                values.iter().for_each(|value| bytes.extend_from_slice(value));
                // One position may hold a value of many bytes.
                if bytes.len() as u64 > most {
                    return Err(too_long(extent));
                }
                Ok(true)
            },
        )?;
        Ok(bytes)
    }
}

/// Returns how many positions of a version are the file's, `entry` its
/// `doc_metadata` (TREE-1079).
///
/// It is what the version's publication placed where that named no stretches
/// of its base; else what it took of the base, with what each stretch placed
/// added and what it replaced taken away. The version's own count is never
/// asked: it may hold a later deposit too.
///
/// # Errors
///
/// [`ExtentFault`], whole: a length reckoned from part of the terms would be
/// a wrong one that says nothing (SP-14).
pub(super) fn extent(entry: &Value) -> Result<u64, ExtentFault> {
    let meta = answers::metadata(entry).ok_or(ExtentFault::NoTerms)?;
    let placed = meta.placed.ok_or(ExtentFault::NoTerms)?;
    match answers::shot_stretches(entry) {
        Stretches::Unnamed => Ok(placed),
        Stretches::Unread => Err(ExtentFault::Unread),
        Stretches::Whole(stretches) => {
            let base = i128::from(meta.base_extent.ok_or(ExtentFault::NoTerms)?);
            let changed: i128 = stretches.iter().map(|(_, width, placed)| i128::from(*placed) - i128::from(*width)).sum();
            u64::try_from(base + changed).map_err(|_| ExtentFault::NoCount)
        }
    }
}
