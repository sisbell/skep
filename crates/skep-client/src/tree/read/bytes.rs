//! A file's bytes at a state.
//!
//! A file is a version of its document, and its bytes are the first X
//! positions of what the version arranges. X is not the version's own count:
//! a deposit made into a published document's head after the version was
//! minted is arranged past them, and is no part of the file (TREE-RECORD-1306).
//! It is reckoned from the terms of the publication that minted the version,
//! all of them in one `doc_metadata` answer. In a private tree the file is its
//! document, whole, as it stands when it is read (TREE-RECORD-1755).
//!
//! **A file the board keeps whole.** A picture, or any other file that is not
//! text, stands in its version as one position, a cell: about a hundred bytes
//! that give the file's hash and its size. The board answers a cell as it
//! answers any value, so each value longer than one byte is asked what it is
//! (`skep_cell::classify`, the write door's own test). A cell alone is the
//! file it names, fetched and held to its size and its hash (TREE-RECORD-1314,
//! TREE-RECORD-1315); its own bytes are never given for the file. A cell beside
//! anything else, a blind document's cell, and a value that names a media kind
//! under no schema this build reads are each refused by name, and nothing of
//! the version is read as the file (TREE-RECORD-1316, MEDIA-1093).
//!
//! **What a stored file costs** past a text of one position: one `image`,
//! which gives the cell's permanent address, and the one fetch at it. In a
//! private tree the cell and that address are two reads of a draft, so an edit
//! between them may give another file's address: what comes then does not match
//! the cell, and is refused.

use std::fmt;

use serde_json::Value;
use skep_address::Address;
use skep_cell::{classify, Cell, CellRefusal, Class};

use crate::address::parse_address;
use crate::board::answers::{self, Stretches};
use crate::board::parts::{cut, positions, read_parts};
use crate::board::{frames, Rejection};
use crate::media::fetch::{FetchFault, Fetcher};
use crate::tree::names::{Entry, File};

use super::{too_large, Acted, Found, Reader, Refusal};

/// Why a file's length cannot be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentFault {
    /// The board gives no terms for the version: no publication minted it, or
    /// one did before the board kept them (TREE-RECORD-1311).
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

/// The cell a file is kept by, with what it is the cell of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCell<'f> {
    /// What the answer acted on, as [`FileBytes::acted`].
    pub acted: &'f Acted,
    /// The file.
    pub file: &'f File,
    /// The address read: the version, or in a private tree the document.
    pub address: &'f str,
    /// The file's hash and size, where the board keeps it whole.
    ///
    /// `None` where its bytes are what its version arranges.
    pub cell: Option<Cell>,
}

/// What the positions of a version hold.
enum Held {
    /// The file's bytes.
    Bytes(Vec<u8>),
    /// The cell of the file, alone.
    Cell(Cell),
}

impl Reader<'_> {
    /// Reads the bytes of the file at `path` in the state `found`.
    ///
    /// `most` is the most the caller takes, in positions and in bytes: how
    /// long a file is was its writer's to say, and nothing past it is read. Of
    /// a file the board keeps whole it is held to the size its cell states,
    /// before anything is fetched, and never to the length of the cell.
    ///
    /// **Cost.** One `doc_metadata`, and one `retrieve_v` for each 131,072
    /// positions (TREE-RECORD-1308). A part the board refuses for its size is
    /// asked again for what the refusal says fits, and one whose answer passes
    /// the dialer's cap as its halves ([`read_parts`]). An empty file costs no
    /// `retrieve_v` (TREE-RECORD-1310). A file the board keeps whole costs one
    /// `image` and one fetch more.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoPath`] and [`Refusal::NotAFile`] for the path, before a
    /// read; [`Refusal::NoExtent`]; [`Refusal::TooLong`];
    /// [`Refusal::WithheldRun`] where any run of the file is not the reader's
    /// to read, no part of it being handed back; what fails of a read. Of a
    /// file the board keeps whole, [`Refusal::StoredTooLong`] before a fetch,
    /// and [`Refusal::Stored`] where the fetch gives no file; and
    /// [`Refusal::CellNotAlone`], [`Refusal::BlindCell`] and
    /// [`Refusal::UnknownCell`] for a version that is no file a reader gives.
    pub fn bytes<'f>(&self, found: &'f Found, path: &str, most: u64) -> Result<FileBytes<'f>, Refusal> {
        let (file, address, extent) = self.extent_of(found, path)?;
        let bytes = match self.arranged(address, extent, most)? {
            Held::Bytes(bytes) => bytes,
            Held::Cell(cell) => self.stored(address, &cell, most)?,
        };
        Ok(FileBytes { acted: &found.acted, file, address, bytes })
    }

    /// Reads the cell of the file at `path` in the state `found`.
    ///
    /// Nothing is fetched.
    ///
    /// The cell is `None` for a file whose bytes its version arranges. A
    /// version of any count of positions but one is such a file or no file,
    /// and is not read to tell which: [`Reader::bytes`] refuses the second.
    ///
    /// **Cost.** One `doc_metadata`, and one `retrieve_v` of one position
    /// where the version holds one.
    ///
    /// # Errors
    ///
    /// As [`Reader::bytes`], but for what comes of a bound or of a fetch.
    pub fn cell<'f>(&self, found: &'f Found, path: &str) -> Result<FileCell<'f>, Refusal> {
        let (file, address, extent) = self.extent_of(found, path)?;
        let cell = match extent {
            1 => match self.arranged(address, extent, u64::MAX)? {
                Held::Cell(cell) => Some(cell),
                Held::Bytes(_) => None,
            },
            _ => None,
        };
        Ok(FileCell { acted: &found.acted, file, address, cell })
    }

    /// Returns the file at `path`, and how many positions are its own.
    ///
    /// Between the two is the address its bytes are read at.
    fn extent_of<'f>(&self, found: &'f Found, path: &str) -> Result<(&'f File, &'f str, u64), Refusal> {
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
        Ok((file, address, extent))
    }

    /// Fetches the file that `cell` names, the one position of `address`.
    fn stored(&self, address: &str, cell: &Cell, most: u64) -> Result<Vec<u8>, Refusal> {
        if cell.size > most {
            return Err(Refusal::StoredTooLong { address: address.to_string(), size: cell.size, most });
        }
        let at = self.only_position(address)?;
        let mut bytes = Vec::new();
        match Fetcher::new(self.board, self.token).fetch(&at, cell, &mut bytes) {
            Ok(()) => Ok(bytes),
            Err(FetchFault::Halt(halt)) => Err(Refusal::Halt(halt)),
            Err(FetchFault::SessionEnded) => Err(Refusal::SessionEnded),
            Err(fault) => Err(Refusal::Stored { address: address.to_string(), fault: Box::new(fault) }),
        }
    }

    /// Returns the permanent address of the first value `address` arranges.
    pub(super) fn only_position(&self, address: &str) -> Result<Address, Refusal> {
        let answer = self.op(&frames::image(address, 1, 1))?;
        if let Some(rejection) = Rejection::of(&answer) {
            return Err(Refusal::of(&rejection, address, &answer));
        }
        match answers::image_ispans(&answer, 1).as_deref() {
            Some([ispan]) if ispan.width == 1 => parse_address(&format!("{}.{}", ispan.prefix, ispan.first)),
            _ => None,
        }
        .ok_or_else(|| Refusal::shape("image"))
    }

    /// Reads positions 1 to `extent` of `address`, in parts.
    ///
    /// A cell among them is told from a file's bytes.
    fn arranged(&self, address: &str, extent: u64, most: u64) -> Result<Held, Refusal> {
        let too_long = |extent: u64| Refusal::TooLong { address: address.to_string(), extent, most };
        // Held before the read is cut: the length is a stranger's to write.
        if extent > most {
            return Err(too_long(extent));
        }
        let (mut bytes, mut cell) = (Vec::new(), None);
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
                for value in values {
                    // A text's values are a byte each, and one byte names no
                    // kind.
                    let class = if value.len() > 1 { classify(&value) } else { Class::None(CellRefusal::NotTheKind) };
                    match class {
                        Class::None(_) => bytes.extend_from_slice(&value),
                        Class::Picture(Ok(named)) if extent == 1 => cell = Some(named),
                        Class::Picture(Ok(_)) => return Err(Refusal::CellNotAlone { address: address.to_string() }),
                        Class::Blind(Ok(_)) => return Err(Refusal::BlindCell { address: address.to_string() }),
                        Class::Picture(Err(_)) | Class::Blind(Err(_)) => return Err(Refusal::UnknownCell { address: address.to_string() }),
                    }
                }
                // One position may hold a value of many bytes.
                if bytes.len() as u64 > most {
                    return Err(too_long(extent));
                }
                Ok(true)
            },
        )?;
        Ok(cell.map_or(Held::Bytes(bytes), Held::Cell))
    }
}

/// Returns how many positions of a version are the file's, `entry` its
/// `doc_metadata` (TREE-RECORD-1306).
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
pub(in crate::tree) fn extent(entry: &Value) -> Result<u64, ExtentFault> {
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
