//! Many files' bytes at a state, each answered by itself.
//!
//! A state of some thousand files is read by lists and by parts, several files
//! to a request, and never one request a file. What does not come is told of
//! its own file: a file that holds a stretch its reader may not read, or fewer
//! positions than its version has, is answered with each such stretch
//! (TREE-RECORD-1572, TREE-RECORD-1797), and the files beside it are answered
//! whole. An item of a kind this build does not know is read past, and the file
//! that holds it is told apart from one that came short (TREE-RECORD-1573).
//!
//! **A private tree's files are drafts**, which may change between two parts of
//! a read. So each is asked when its text last changed before its first part
//! and after its last, and one that moved is read again (TREE-RECORD-1570); one
//! that goes on moving is refused. A published version never changes, and is
//! asked once.
//!
//! **A file the board keeps whole is not fetched here.** Its cell and the
//! cell's own address are answered, by which the caller fetches it into
//! whatever it writes.

use std::collections::BTreeSet;
use std::ops::Range;

use serde_json::{json, Value};
use skep_address::Address;
use skep_cell::{classify, Cell, CellRefusal, Class};

use super::{bytes, too_large, ExtentFault, Reader, Refusal};
use crate::board::answers::{self, counted, Counted, Metadata};
use crate::board::frames::{self, MAX_DELIVERY_ITEMS, MAX_WIRE_LIST};
use crate::board::parts::{cut, positions, read_parts, Stretch};
use crate::board::{read_list, Rejection};
use crate::tree::names::File;
use crate::tree::source::class::is_text;

/// The positions of the files read between two looks at when they changed.
///
/// It is four deliveries: enough that small files share their requests, and
/// little enough that a draft being written is seldom met in the middle.
const AT_ONCE: u64 = 4 * MAX_DELIVERY_ITEMS;

/// How many times one draft is read before it is refused as one that goes on
/// changing.
const TRIES: usize = 5;

/// What a file at a state came to.
#[derive(Debug, Clone, PartialEq)]
pub enum FileRead {
    /// Its bytes, whole.
    Whole(Vec<u8>),
    /// The cell of a file the board keeps whole, with the cell's own permanent
    /// address, at which it is fetched.
    Stored {
        /// Its hash and its size.
        cell: Cell,
        /// Where the cell stands.
        at: Address,
    },
    /// It did not come whole, and these are the stretches that lack.
    Short(Vec<Short>),
    /// Nothing but items of these kinds keeps it from coming whole, and this
    /// build does not know them.
    Unknown(Vec<String>),
    /// It is no file a reader gives, for this cause of its own.
    Refused(Refusal),
}

/// A file read, with when its text last changed.
#[derive(Debug, Clone, PartialEq)]
pub struct Came {
    /// The position its text last changed at, where it is a draft; `None` for
    /// a version, which never changes.
    pub at: Option<u64>,
    /// What came.
    pub read: FileRead,
}

/// Why a file that was read gives no text, whole.
#[derive(Debug, Clone, PartialEq)]
pub enum NoText {
    /// It is no text, by the test an import classes one by.
    Binary {
        /// Its size in bytes.
        size: u64,
        /// Whether the board keeps it whole, as a stored file.
        is_stored: bool,
    },
    /// A part of it is words of this document, which is not the reader's to read.
    Withheld {
        /// The document.
        origin: String,
    },
    /// The board did not give all of it.
    Short,
    /// It holds items of these kinds, which this build does not know.
    Unknown(Vec<String>),
    /// It is no file a reader gives.
    Refused(Refusal),
}

impl FileRead {
    /// Returns the bytes of a text that came whole.
    ///
    /// # Errors
    ///
    /// What came in its place. Nothing of the file is handed back then, since a
    /// part would pass for the whole.
    pub fn text(self) -> Result<Vec<u8>, NoText> {
        match self {
            FileRead::Whole(bytes) if is_text(&bytes) => Ok(bytes),
            FileRead::Whole(bytes) => Err(NoText::Binary { size: bytes.len() as u64, is_stored: false }),
            FileRead::Stored { cell, .. } => Err(NoText::Binary { size: cell.size, is_stored: true }),
            FileRead::Short(short) => {
                let origin = short.into_iter().find_map(|short| if let Lacks::Withheld { origin } = short.lacks { Some(origin) } else { None });
                Err(origin.map_or(NoText::Short, |origin| NoText::Withheld { origin }))
            }
            FileRead::Unknown(kinds) => Err(NoText::Unknown(kinds)),
            FileRead::Refused(refusal) => Err(NoText::Refused(refusal)),
        }
    }
}

/// The text at an address that was asked for by itself, in no state.
#[derive(Debug, Clone, PartialEq)]
pub struct TextAt {
    /// The document.
    pub document: String,
    /// The version that was read, of a published document; `None` of a draft,
    /// and of a published document that has none yet.
    pub version: Option<String>,
    /// Whether the document is published.
    pub published: bool,
    /// What came.
    pub came: Came,
}

/// A stretch of a file that did not come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Short {
    /// The file's positions it covers, counted from 1.
    pub positions: Range<u64>,
    /// What stands there in the place of its bytes.
    pub lacks: Lacks,
}

/// Why a stretch did not come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lacks {
    /// Its words are of this document, which is not the reader's to read.
    Withheld {
        /// The document.
        origin: String,
    },
    /// An item of this kind stands there, which holds no value.
    NoValue {
        /// The kind.
        kind: String,
    },
    /// The board answered fewer positions than it was asked.
    Nothing,
}

/// One file as its items arrive.
#[derive(Default)]
struct Gathered {
    /// How many of its positions have been met.
    met: u64,
    bytes: Vec<u8>,
    cell: Option<Cell>,
    short: Vec<Short>,
    unknown: Vec<String>,
    refused: Option<Refusal>,
}

impl Gathered {
    /// Takes what stands at the next `width` positions as lacking.
    fn lacks(&mut self, width: u64, lacks: Lacks) {
        let from = self.met + 1;
        self.met += width;
        match self.short.last_mut() {
            Some(last) if last.lacks == lacks && last.positions.end == from => last.positions.end += width,
            _ => self.short.push(Short { positions: from..from + width, lacks }),
        }
    }

    /// Takes the one value at the next position, `alone` where the file holds
    /// no other.
    fn value(&mut self, value: Vec<u8>, address: &str, alone: bool) {
        self.met += 1;
        // One byte names no kind.
        let class = if value.len() > 1 { classify(&value) } else { Class::None(CellRefusal::NotTheKind) };
        let address = || address.to_string();
        let refusal = match class {
            Class::None(_) => return self.bytes.extend(value),
            Class::Picture(Ok(named)) if alone => return self.cell = Some(named),
            Class::Picture(Ok(_)) => Refusal::CellNotAlone { address: address() },
            Class::Blind(Ok(_)) => Refusal::BlindCell { address: address() },
            Class::Picture(Err(_)) | Class::Blind(Err(_)) => Refusal::UnknownCell { address: address() },
        };
        self.refused.get_or_insert(refusal);
    }
}

impl Reader<'_> {
    /// Reads each of `files`, files of one state of this reader's board, and
    /// hands each to `take` with its place in the list, in the list's order
    /// but for a draft that had to be read again.
    ///
    /// `most` is the most of one file the caller takes, in positions and in
    /// bytes, but for a file the board keeps whole, whose size its cell states
    /// for the caller to judge. One file is held in memory at a time beside the
    /// answers of [`AT_ONCE`] positions.
    ///
    /// **Cost.** One `doc_metadata` for each 4,096 files or 524,288 positions,
    /// whichever comes first, and in a private tree a second after them; one
    /// `retrieve_v` for each 131,072 positions, whichever files they are of; and
    /// one `image` for each file the board keeps whole. An empty file costs no
    /// `retrieve_v` (TREE-RECORD-1310). Where an answer holds fewer positions
    /// than were asked, each of its files is read again alone.
    ///
    /// # Errors
    ///
    /// What fails of a read, and whatever `take` gives. A file that does not
    /// come whole is no error: it is answered as what it came to.
    pub fn each_file<E: From<Refusal>>(&self, files: &[&File], most: u64, mut take: impl FnMut(usize, Came) -> Result<(), E>) -> Result<(), E> {
        let addresses: Vec<&str> = files.iter().map(|file| address_of(file)).collect();
        for list in 0..files.len().div_ceil(MAX_WIRE_LIST) {
            let first = list * MAX_WIRE_LIST;
            let listed = &addresses[first..addresses.len().min(first + MAX_WIRE_LIST)];
            let described = self.described(listed)?;
            // Cut where their positions pass what is read at once.
            let (mut from, mut held) = (0, 0u64);
            for k in 0..=listed.len() {
                let width = described.get(k).map_or(0, |entry| extent(files[first + k], entry).unwrap_or(0));
                if k == listed.len() || (k > from && held.saturating_add(width) > AT_ONCE) {
                    let which: Vec<usize> = (first + from..first + k).collect();
                    // The first look serves the first of them.
                    let looked = if from == 0 { Some(described[..k].to_vec()) } else { None };
                    self.settled(files, &which, looked, most, &mut take)?;
                    (from, held) = (k, 0);
                }
                held = held.saturating_add(width);
            }
        }
        Ok(())
    }

    /// Reads the text at `address`, a document's or a version's, with no state
    /// looked for.
    ///
    /// A published document's own address stands for its newest version, and
    /// the answer names that one. A draft is read as it stands, all of it as it
    /// was at one moment, as [`Reader::each_file`] reads one.
    ///
    /// **Cost.** One `doc_metadata`, and [`Reader::each_file`]'s for one file.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoDocument`] where nothing stands there;
    /// [`Refusal::Withheld`] where it is not the reader's to read; what fails of
    /// a read. A text that does not come whole is no error: it is answered as
    /// what it came to.
    pub fn text_at(&self, address: &str, most: u64) -> Result<TextAt, Refusal> {
        let entry = self.metadata(address)?.ok_or_else(|| Refusal::NoDocument { address: address.to_string() })?;
        let meta = answers::metadata(&entry).ok_or_else(|| Refusal::shape("doc_metadata"))?;
        let document = meta.doc.unwrap_or_else(|| address.to_string());
        let version = match meta.published {
            true if document == address => meta.head,
            true => Some(address.to_string()),
            false => None,
        };
        let file = File { path: String::new(), link: String::new(), document: address.to_string(), version, executable: None };
        let mut read = None;
        self.each_file(&[&file], most, |_, came| {
            read = Some(came);
            Ok::<(), Refusal>(())
        })?;
        let came = read.ok_or_else(|| Refusal::shape("doc_metadata"))?;
        Ok(TextAt { document, version: file.version, published: meta.published, came })
    }

    /// Returns whether a document or a version stands at `address`.
    ///
    /// **Cost.** One `doc_metadata`.
    ///
    /// # Errors
    ///
    /// What fails of a read; [`Refusal::Withheld`] for one that is not the
    /// reader's to read.
    pub fn stands(&self, address: &str) -> Result<bool, Refusal> {
        Ok(self.metadata(address)?.is_some())
    }

    /// Returns when the text of each of `files`, drafts of a private tree, last
    /// changed: `None` where the board does not say.
    ///
    /// **Cost.** One `doc_metadata` for each 4,096 files.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub fn changed_at(&self, files: &[&File]) -> Result<Vec<Option<u64>>, Refusal> {
        let addresses: Vec<&str> = files.iter().map(|file| address_of(file)).collect();
        Ok(self.described(&addresses)?.iter().map(|entry| entry.as_ref().and_then(|(meta, _)| moved_at(meta))).collect())
    }

    /// Reads the files at `which`, the drafts among them until none moved
    /// between the look before and the look after.
    fn settled<E: From<Refusal>>(&self, files: &[&File], which: &[usize], looked: Option<Vec<Described>>, most: u64, take: &mut impl FnMut(usize, Came) -> Result<(), E>) -> Result<(), E> {
        let mut which = which.to_vec();
        let mut before = match looked {
            Some(looked) => looked,
            // A draft is looked at right ahead of its own read.
            None => self.described(&which.iter().map(|k| address_of(files[*k])).collect::<Vec<_>>())?,
        };
        for tried in 1.. {
            let read = self.read_once(files, &which, &before, most)?;
            let drafts: Vec<&str> = which.iter().filter(|k| files[**k].version.is_none()).map(|k| address_of(files[*k])).collect();
            let mut after = self.described(&drafts)?.into_iter();
            let (mut moved, mut now) = (Vec::new(), Vec::new());
            for ((k, read), before) in which.iter().zip(read).zip(&before) {
                if files[*k].version.is_some() {
                    take(*k, Came { at: None, read })?;
                    continue;
                }
                let after = after.next().flatten();
                let at = |described: &Described| described.as_ref().and_then(|(meta, _)| moved_at(meta));
                if at(before).is_some() && at(before) == at(&after) {
                    take(*k, Came { at: at(before), read })?;
                } else if tried == TRIES {
                    take(*k, Came { at: None, read: FileRead::Refused(Refusal::Moving { address: address_of(files[*k]).to_string() }) })?;
                } else {
                    moved.push(*k);
                    now.push(after);
                }
            }
            if moved.is_empty() {
                break;
            }
            (which, before) = (moved, now);
        }
        Ok(())
    }

    /// Reads the files at `which` once, each as `described`.
    fn read_once(&self, files: &[&File], which: &[usize], described: &[Described], most: u64) -> Result<Vec<FileRead>, Refusal> {
        let mut gathered: Vec<Gathered> = which.iter().map(|_| Gathered::default()).collect();
        let mut widths = vec![0u64; which.len()];
        for (place, (k, entry)) in which.iter().zip(described).enumerate() {
            let address = || address_of(files[*k]).to_string();
            match extent(files[*k], entry) {
                Ok(extent) if extent > most => gathered[place].refused = Some(Refusal::TooLong { address: address(), extent, most }),
                Ok(extent) => widths[place] = extent,
                Err(fault) => gathered[place].refused = Some(Refusal::NoExtent { address: address(), fault }),
            }
        }
        let of = |place: usize| address_of(files[which[place]]);
        let mut doubtful = BTreeSet::new();
        let reads = |widths: &[u64], gathered: &mut [Gathered], doubtful: &mut BTreeSet<usize>| read_parts(
            cut(widths, |_| 0),
            |part| json!({"op": "retrieve_v", "specs": part.iter().map(|at| json!({"doc": of(at.span), "span": frames::v_span(at.into + 1, at.width)})).collect::<Vec<Value>>()}),
            |at| of(at.span).to_string(),
            |frame| self.op(frame),
            too_large,
            |part, answer| Ok::<_, Refusal>(taken(part, answer, widths, gathered, doubtful, of)),
        );
        reads(&widths, &mut gathered, &mut doubtful)?;
        // An answer over many files that falls short does not say which of them
        // it is short of: each is asked alone, and answers for itself.
        for place in std::mem::take(&mut doubtful) {
            let mut alone = vec![0; widths.len()];
            alone[place] = widths[place];
            gathered[place] = Gathered::default();
            reads(&alone, &mut gathered, &mut doubtful)?;
        }

        let mut read = Vec::with_capacity(gathered.len());
        for (place, file) in gathered.into_iter().enumerate() {
            let address = of(place);
            read.push(match file {
                Gathered { refused: Some(refused), .. } => FileRead::Refused(refused),
                Gathered { short, .. } if !short.is_empty() => FileRead::Short(short),
                Gathered { unknown, .. } if !unknown.is_empty() => FileRead::Unknown(unknown),
                Gathered { cell: Some(cell), .. } => FileRead::Stored { cell, at: self.only_position(address)? },
                // One position may hold a value of many bytes.
                Gathered { bytes, .. } if bytes.len() as u64 > most => FileRead::Refused(Refusal::TooLong { address: address.to_string(), extent: widths[place], most }),
                Gathered { bytes, .. } => FileRead::Whole(bytes),
            });
        }
        Ok(read)
    }

    /// Reads how the board describes each of `addresses`, by lists: `None`
    /// where it holds no document there.
    fn described(&self, addresses: &[&str]) -> Result<Vec<Described>, Refusal> {
        let mut described: Vec<Described> = addresses.iter().map(|_| None).collect();
        let mut refused = None;
        read_list(addresses, frames::doc_metadata, |frame| self.list(frame), too_large, |index, entry, _| {
            if let Some(rejection) = Rejection::of_entry(entry, "doc_metadata") {
                if rejection.code() != "doc_not_registered" {
                    refused.get_or_insert_with(|| Refusal::of(&rejection, addresses[index], entry));
                }
                return true;
            }
            described[index] = answers::metadata(entry).map(|meta| (meta, bytes::extent(entry)));
            described[index].is_some()
        })?;
        refused.map_or(Ok(described), Err)
    }
}

/// What the board says of one address: its terms, and how many positions of a
/// version are the file's.
type Described = Option<(Metadata, Result<u64, ExtentFault>)>;

/// Returns the address a file is read at: its version, or, of a draft, its
/// document.
fn address_of(file: &File) -> &str {
    file.version.as_deref().unwrap_or(&file.document)
}

/// Returns how many positions are the file's own.
fn extent(file: &File, described: &Described) -> Result<u64, ExtentFault> {
    let (meta, extent) = described.as_ref().ok_or(ExtentFault::NoTerms)?;
    if file.version.is_some() { *extent } else { meta.own_count.ok_or(ExtentFault::NoTerms) }
}

/// Returns when a draft's text last changed: its mint, where nothing was put
/// in it since.
fn moved_at(meta: &Metadata) -> Option<u64> {
    match meta.arranged_at {
        answers::ArrangedAt::At(at) => Some(at),
        answers::ArrangedAt::Unarranged => meta.at,
        answers::ArrangedAt::Unserved => None,
    }
}

/// Hands the items of a part's answer to the files they are of; `false` where
/// the answer cannot be counted, or holds more than was asked. Where it holds
/// fewer, and the part is of many files, those are put in `doubtful` and handed
/// nothing.
fn taken<'a>(part: &[Stretch], answer: &Value, widths: &[u64], gathered: &mut [Gathered], doubtful: &mut BTreeSet<usize>, of: impl Fn(usize) -> &'a str) -> bool {
    let Some(items) = counted(answer) else { return false };
    let asked = positions(part);
    let mut came = 0u64;
    for item in &items {
        let width = match item {
            Counted::Bytes(bytes) => bytes.len() as u64,
            Counted::Value(_) => 1,
            Counted::Withheld { width, .. } | Counted::NoValue { width, .. } | Counted::Unknown { width, .. } => *width,
        };
        came = came.saturating_add(width);
    }
    if came > asked {
        return false;
    }
    if came < asked && part.len() > 1 {
        doubtful.extend(part.iter().map(|at| at.span));
        return true;
    }
    // A run of bytes may go on from one file into the next.
    let mut stretches = part.iter().map(|at| (at.span, at.width));
    let mut now = stretches.next();
    let mut each = |mut width: u64, gathered: &mut [Gathered], put: &mut dyn FnMut(&mut Gathered, usize, u64)| {
        while width > 0 {
            let Some((span, left)) = &mut now else { return };
            let here = width.min(*left);
            put(&mut gathered[*span], *span, here);
            (*left, width) = (*left - here, width - here);
            if *left == 0 {
                now = stretches.next();
            }
        }
    };
    for item in items {
        match item {
            Counted::Bytes(bytes) => {
                let mut rest = &bytes[..];
                each(bytes.len() as u64, gathered, &mut |file, _, here| {
                    let (head, tail) = rest.split_at(here as usize);
                    file.bytes.extend_from_slice(head);
                    file.met += here;
                    rest = tail;
                });
            }
            Counted::Value(value) => {
                let mut value = Some(value);
                each(1, gathered, &mut |file, span, _| file.value(value.take().unwrap_or_default(), of(span), widths[span] == 1));
            }
            Counted::Withheld { origin, width } => each(width, gathered, &mut |file, _, here| file.lacks(here, Lacks::Withheld { origin: origin.to_string() })),
            Counted::NoValue { kind, width } => each(width, gathered, &mut |file, _, here| file.lacks(here, Lacks::NoValue { kind: kind.to_string() })),
            Counted::Unknown { kind, width } => each(width, gathered, &mut |file, _, here| {
                file.met += here;
                if !file.unknown.iter().any(|met| met == kind) {
                    file.unknown.push(kind.to_string());
                }
            }),
        }
    }
    each(asked - came, gathered, &mut |file, _, here| file.lacks(here, Lacks::Nothing));
    true
}
