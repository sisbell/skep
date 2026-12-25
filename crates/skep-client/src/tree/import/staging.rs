//! The staging draft: the list of what the plan took, and the record's words.
//!
//! **One draft holds every word of an import** (TREE-RECORD-1364,
//! TREE-RECORD-1752). Its positions are, in order: for a folder the list
//! ([`list_of`]), an atom or a few; the record's statement, one atom; and the
//! record's other words as [`editions`](crate::tree::plan::editions) lays them
//! out, a byte a position, with a cell at one position in the place of each
//! file that went by the upload.
//!
//! **The list is no part of the record** (TREE-RECORD-1377, TREE-RECORD-1025).
//! It stands ahead of the statement, and the snapshot leads from the statement
//! on. It gives each file by its path, its mode and git's id of its bytes, by
//! which a stopped import that goes on, and a second look, tell without a
//! second copy of anything whether the folder is as it was. A commit needs
//! none: its id names every file of it.
//!
//! **Every write is typed against what stands** (TREE-RECORD-1374,
//! TREE-RECORD-1376, TREE-RECORD-1379). An insert names the state of the draft
//! it was composed over. Where the board says the draft has moved, it is read
//! again: what came is held to the words that were to go there, value by value,
//! and is passed over where it is the same, so that two runs that fill one
//! draft leave one record; where it is another, the run stops. A run that goes
//! on after a stop meets its own words in just that way.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::uploads::{uploaded, Again};
use super::{refusal_of, Next, Run, Stop, SESSION_ENDED};
use crate::board::answers::{self, answer_too_large, delivery_values, ImageIspan, ListFault};
use crate::board::frames::{self, Content as Piece};
use crate::board::parts::{cut, positions, read_parts, Stretch};
use crate::board::{acked_at, off_the_wire, Answer};
use crate::halt::Halt;
use crate::publication::StoredIspan;
use crate::tree::plan::editions::PathWords;
use crate::tree::plan::Plan;
use crate::tree::read::Refusal;
use crate::tree::source::{Content, Entry};

/// The most values one insert holds (wire.md §Arrangement, `insert`).
const MOST_VALUES: u64 = 262_144;

/// The most bytes of an insert's values, as its request spells them: a body's
/// bound, less what stands beside them.
const MOST_BYTES: usize = 8 * 1024 * 1024 - 4096;

/// The most bytes of one atom of the list.
const LIST_BYTES: usize = 1 << 20;

/// How often in a row a draft may move with none of the words that were to go
/// there in it.
const TRIES: u32 = 8;

// ── the list of what the plan took ────────────────────────────────────────

/// The `type` of the list's atoms.
const LIST: &str = "source_took";

/// What stands at each path: git's mode, and git's id of the bytes.
pub(super) type Took = BTreeMap<String, (String, String)>;

/// Returns what `entries` are, as a list holds them.
pub(super) fn took<'e>(entries: impl IntoIterator<Item = &'e Entry>) -> Took {
    entries.into_iter().map(|entry| (entry.path.clone(), (format!("{:o}", entry.mode()), entry.id.clone()))).collect()
}

/// Writes a list as the atoms that hold it, one at the least.
pub(super) fn list_of(took: &Took) -> Vec<String> {
    let mut parts: Vec<Vec<String>> = vec![Vec::new()];
    let mut bytes = 0;
    for (path, (mode, id)) in took {
        let row = json!([path, mode, id]).to_string();
        if bytes > 0 && bytes + row.len() > LIST_BYTES {
            parts.push(Vec::new());
            bytes = 0;
        }
        bytes += row.len() + 1;
        if let Some(part) = parts.last_mut() {
            part.push(row);
        }
    }
    let of = parts.len();
    // The number of parts stands in each, so that the first says where the
    // record begins.
    parts.iter().enumerate().map(|(k, rows)| format!("{{\"type\":\"{LIST}\",\"part\":{},\"of\":{of},\"files\":[{}]}}", k + 1, rows.join(","))).collect()
}

/// Reads one atom of a list: how many there are, and its own rows.
pub(super) fn part_of(value: &[u8], part: u64) -> Option<(u64, Took)> {
    let value: Value = serde_json::from_slice(value).ok()?;
    if value["type"] != LIST || value["part"] != part {
        return None;
    }
    let row = |row: &Value| match row.as_array()?.as_slice() {
        [path, mode, id] => Some((path.as_str()?.to_string(), (mode.as_str()?.to_string(), id.as_str()?.to_string()))),
        _ => None,
    };
    Some((value["of"].as_u64().filter(|of| *of >= part)?, value["files"].as_array()?.iter().map(row).collect::<Option<Took>>()?))
}

// ── the draft ─────────────────────────────────────────────────────────────

/// A staging draft, as this run last knew it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Draft {
    /// Its address.
    pub address: String,
    /// How many positions it holds.
    pub stands: u64,
    /// The position its arrangement last changed at.
    pub as_of: u64,
}

/// What stands at the head of a staging draft.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Opening {
    /// The list of what the plan took; `None` where the draft has none.
    pub took: Option<Took>,
    /// How many positions the list takes: the statement stands after them.
    pub ahead: u64,
    /// The statement's words, where it stands.
    pub statement: Option<String>,
}

/// Values on their way into a draft, gathered to as many as one insert takes.
struct Gathered {
    /// How many positions of the draft stand before them.
    at: u64,
    values: Vec<Own>,
    count: u64,
    bytes: usize,
}

/// One stretch of values.
enum Own {
    Bytes(Vec<u8>),
    Atom(String),
}

impl Own {
    fn count(&self) -> u64 {
        match self {
            Own::Bytes(bytes) => bytes.len() as u64,
            Own::Atom(_) => 1,
        }
    }
}

impl Gathered {
    fn at(at: u64) -> Gathered {
        Gathered { at, values: Vec::new(), count: 0, bytes: 0 }
    }

    /// Returns what they are as an insert's values, less the first `past`.
    fn pieces(&self, mut past: u64) -> Vec<Piece<'_>> {
        let mut pieces = Vec::new();
        for value in &self.values {
            let skip = past.min(value.count());
            past -= skip;
            match value {
                Own::Atom(atom) if skip == 0 => pieces.push(Piece::Atom(atom)),
                Own::Bytes(bytes) if skip < bytes.len() as u64 => {
                    let bytes = &bytes[skip as usize..];
                    pieces.push(std::str::from_utf8(bytes).map_or(Piece::Bytes(bytes), Piece::Text));
                }
                _ => {}
            }
        }
        pieces
    }

    /// Returns whether the first of them are `values`.
    fn begins_with(&self, values: &[Vec<u8>]) -> bool {
        let mut own = self.values.iter().flat_map(|value| -> Box<dyn Iterator<Item = &[u8]>> {
            match value {
                Own::Bytes(bytes) => Box::new(bytes.chunks(1)),
                Own::Atom(atom) => Box::new(std::iter::once(atom.as_bytes())),
            }
        });
        values.iter().all(|value| own.next() == Some(&value[..]))
    }
}

/// What a request spells `text` in, quoted.
fn spelled(text: &str) -> usize {
    Value::from(text).to_string().len()
}

impl Run<'_> {
    /// Returns the draft at `address` as it now stands.
    pub(super) fn draft(&self, address: &str) -> Result<Draft, Stop> {
        let entry = self.reader().metadata(address)?.ok_or_else(|| Stop::Failed(format!("the draft {address} is not on the board")))?;
        let shape = || Stop::from(Refusal::shape("doc_metadata"));
        let meta = answers::metadata(&entry).ok_or_else(shape)?;
        let as_of = meta.arranged_at.position().or(meta.at).ok_or_else(shape)?;
        Ok(Draft { address: address.to_string(), stands: meta.own_count.ok_or_else(shape)?, as_of })
    }

    /// Reads the values that stand at `width` positions of `document` after
    /// its first `past`.
    pub(super) fn values(&self, document: &str, past: u64, width: u64) -> Result<Vec<Vec<u8>>, Stop> {
        let mut values = Vec::new();
        self.each_value(&[(document, past, width)], |_, value| values.push(value))?;
        Ok(values)
    }

    /// Reads the values that stand at many stretches, each `width` positions
    /// of a document after its first `past`, and hands each to `take` with the
    /// place of its stretch.
    ///
    /// They are read of the documents, by position, as any reader reads one.
    pub(super) fn each_value(&self, stretches: &[(&str, u64, u64)], mut take: impl FnMut(usize, Vec<u8>)) -> Result<(), Stop> {
        let widths: Vec<u64> = stretches.iter().map(|(_, _, width)| *width).collect();
        let frame = |part: &[Stretch]| {
            let specs: Vec<Value> = part.iter().map(|at| json!({"doc": stretches[at.span].0, "span": frames::v_span(stretches[at.span].1 + at.into + 1, at.width)})).collect();
            json!({"op": "retrieve_v", "specs": specs})
        };
        let about = |at: &Stretch| stretches[at.span].0.to_string();
        let read = |frame: &Value| match self.board.op(Some(self.token), frame).map_err(Gone::Halt)? {
            Answer::Document(answer) => Ok(answer),
            Answer::Closed => Err(Gone::Closed),
        };
        let taken = |part: &[Stretch], answer: &Value| -> Result<bool, Stop> {
            let Some(values) = delivery_values(answer).filter(|values| values.len() as u64 == positions(part)) else { return Ok(false) };
            let mut values = values.into_iter();
            for at in part {
                values.by_ref().take(at.width as usize).for_each(|value| take(at.span, value));
            }
            Ok(true)
        };
        read_parts(cut(&widths, |_| 0), frame, about, read, |gone: &Gone| matches!(gone, Gone::Halt(halt) if answer_too_large(halt)), taken)
    }

    /// Reads what stands at the head of the staging draft `address`.
    ///
    /// A list that does not read whole is `None`, with the statement `None`
    /// too: where the record begins is then not known.
    pub(super) fn opening(&self, address: &str) -> Result<Opening, Stop> {
        let stands = self.draft(address)?.stands;
        let mut opening = Opening::default();
        let mut took = Took::new();
        while opening.ahead < stands {
            let value = self.values(address, opening.ahead, 1)?.pop().unwrap_or_default();
            match part_of(&value, opening.ahead + 1) {
                Some((of, rows)) => {
                    took.extend(rows);
                    opening.ahead += 1;
                    if opening.ahead == of {
                        opening.took = Some(std::mem::take(&mut took));
                    }
                }
                None if opening.ahead == 0 || opening.took.is_some() => {
                    opening.statement = String::from_utf8(value).ok().filter(|text| text.starts_with('{'));
                    break;
                }
                None => break,
            }
        }
        Ok(opening)
    }

    /// Puts what was gathered into the draft, but for what stands there
    /// already, and gathers on from its end.
    ///
    /// # Errors
    ///
    /// [`Stop::Failed`] where the draft holds other values there.
    fn put(&mut self, draft: &mut Draft, gathered: &mut Gathered) -> Result<(), Stop> {
        let end = gathered.at + gathered.count;
        let (mut held, mut tries) = (gathered.at, 0);
        while held < end {
            if draft.stands < held {
                return Err(moved(draft));
            }
            let there = draft.stands.min(end);
            if there > held {
                // Judged from the first of them: what was judged before is
                // read again only where the draft moved since.
                if !gathered.begins_with(&self.values(&draft.address, gathered.at, there - gathered.at)?) {
                    return Err(moved(draft));
                }
                (held, tries) = (there, 0);
            }
            if held == end {
                break;
            }
            let id = self.id();
            let frame = frames::insert_values(&draft.address, held + 1, &gathered.pieces(held - gathered.at), draft.as_of, Some(&id));
            match self.ask(&frame)? {
                Ok(answer) => {
                    draft.as_of = acked_at(&answer).ok_or_else(|| Stop::Lost(off_the_wire("insert", "it names no position")))?;
                    draft.stands = end;
                    held = end;
                }
                Err(rejection) if rejection.key() == "arrangement_moved" && tries < TRIES => {
                    tries += 1;
                    *draft = self.draft(&draft.address)?;
                }
                Err(rejection) => return Err(Stop::Board(format!("the board refused words of the record: {}", refusal_of(&rejection)))),
            }
        }
        *gathered = Gathered::at(end);
        Ok(())
    }

    fn gather_atom(&mut self, draft: &mut Draft, gathered: &mut Gathered, atom: String) -> Result<(), Stop> {
        let bytes = spelled(&atom) + 16;
        if gathered.count > 0 && (gathered.count == MOST_VALUES || gathered.bytes + bytes > MOST_BYTES) {
            self.put(draft, gathered)?;
        }
        gathered.values.push(Own::Atom(atom));
        gathered.count += 1;
        gathered.bytes += bytes;
        Ok(())
    }

    fn gather_bytes(&mut self, draft: &mut Draft, gathered: &mut Gathered, mut bytes: &[u8]) -> Result<(), Stop> {
        while !bytes.is_empty() {
            // Six bytes is the most that a request spells one value in.
            let room = (MOST_VALUES - gathered.count).min((MOST_BYTES.saturating_sub(gathered.bytes + 16) / 6) as u64) as usize;
            if room < 4 && room < bytes.len() {
                self.put(draft, gathered)?;
                continue;
            }
            let mut cut = room.min(bytes.len());
            if cut < bytes.len() {
                // Inside no character, so that each part is a text where the
                // whole is.
                cut -= (0..3).take_while(|back| bytes[cut - back] & 0xc0 == 0x80).count();
            }
            let (now, rest) = bytes.split_at(cut);
            match gathered.values.last_mut() {
                Some(Own::Bytes(open)) => open.extend_from_slice(now),
                _ => gathered.values.push(Own::Bytes(now.to_vec())),
            }
            gathered.count += now.len() as u64;
            gathered.bytes += 6 * now.len() + 16;
            bytes = rest;
        }
        Ok(())
    }

    /// Stages the list of what the plan took, where there is one, the
    /// statement and the label, and returns how many positions stand ahead of
    /// the statement.
    ///
    /// The statement and the label go by one insert, so that the label's words
    /// follow the statement's address: it is found by that, while the tree has
    /// no snapshot.
    pub(super) fn stage_opening(&mut self, draft: &mut Draft, list: &[String], statement: &str, label: &[u8]) -> Result<u64, Stop> {
        let mut gathered = Gathered::at(0);
        for atom in list {
            self.gather_atom(draft, &mut gathered, atom.clone())?;
        }
        self.put(draft, &mut gathered)?;
        self.gather_atom(draft, &mut gathered, statement.to_string())?;
        self.gather_bytes(draft, &mut gathered, &[label, b"\n"].concat())?;
        self.put(draft, &mut gathered)?;
        Ok(list.len() as u64)
    }

    /// Stages the rest of the record's words: the paths, the symlinks'
    /// targets, and each file's own, or its cell.
    ///
    /// What stands there from an earlier run is read, held to the source, and
    /// left.
    pub(super) fn stage_words(&mut self, draft: &mut Draft, ahead: u64, plan: &Plan) -> Result<(), Stop> {
        let entries = &plan.source.entries;
        let mut gathered = Gathered::at(ahead + plan.words.label.end + 1);
        for (entry, words) in entries.iter().zip(&plan.words.entries) {
            if matches!(words.path, PathWords::Here(_)) {
                self.gather_bytes(draft, &mut gathered, format!("{}\n", entry.path).as_bytes())?;
            }
        }
        for entry in entries {
            if let Content::Symlink { target } = &entry.content {
                self.gather_bytes(draft, &mut gathered, &[target, &b"\n"[..]].concat())?;
            }
        }
        let texts: Vec<usize> = (0..entries.len()).filter(|k| matches!(entries[*k].content, Content::File { upload: false, .. }) && entries[*k].size() > 0).collect();
        let mut next = 0;
        let mut cells = |run: &mut Self, draft: &mut Draft, gathered: &mut Gathered, to: usize| -> Result<(), Stop> {
            for entry in &entries[std::mem::replace(&mut next, to)..to] {
                if let Some(cell) = uploaded(entry) {
                    run.gather_atom(draft, gathered, skep_cell::encode(cell))?;
                }
            }
            Ok(())
        };
        Again::of(&plan.source).each(&texts, |k, bytes| {
            cells(self, draft, &mut gathered, k)?;
            self.gather_bytes(draft, &mut gathered, &bytes)?;
            self.placed(draft, ahead, plan);
            Ok(())
        })?;
        cells(self, draft, &mut gathered, entries.len())?;
        self.put(draft, &mut gathered)?;
        self.placed(draft, ahead, plan);
        if draft.stands != ahead + plan.words.positions {
            return Err(moved(draft));
        }
        Ok(())
    }

    /// Takes out of the answer each file whose cell stands in the draft.
    fn placed(&mut self, draft: &Draft, ahead: u64, plan: &Plan) {
        let entries = &plan.source.entries;
        self.answer.sent.retain(|sent| {
            let at = entries.binary_search_by(|entry| entry.path.as_str().cmp(&sent.path));
            at.map_or(true, |k| ahead + plan.words.entries[k].content.end > draft.stands)
        });
    }

    /// Returns the ispans that `document` arranges `held` positions by, in its
    /// order.
    pub(super) fn arranged(&self, document: &str, held: u64) -> Result<Stood, Stop> {
        if held == 0 {
            return Ok(Stood::default());
        }
        let answer = match answers::whole_image_read(self.board, Some(self.token), &frames::image(document, 1, held)).map_err(Stop::halt)? {
            Answer::Document(answer) => answer,
            Answer::Closed => return Err(Stop::Failed(SESSION_ENDED.to_string())),
        };
        if let Some(rejection) = crate::board::Rejection::of(&answer) {
            return Err(Stop::Board(format!("the board did not say how {document} is arranged: {}", refusal_of(&rejection))));
        }
        let image = answers::whole_image(&answer).ok_or_else(|| Stop::Lost(off_the_wire("image", "it does not read whole")))?;
        Ok(Stood { spans: joined(image.ispans()) })
    }
}

/// Why a read gave no document.
enum Gone {
    Halt(Halt),
    Closed,
}

/// A stretch of the draft that was not read back.
impl From<ListFault<Gone>> for Stop {
    fn from(fault: ListFault<Gone>) -> Stop {
        match fault {
            ListFault::Read(Gone::Halt(halt)) => Stop::halt(halt),
            ListFault::Read(Gone::Closed) => Stop::Failed(SESSION_ENDED.to_string()),
            ListFault::Refused { about, rejection, .. } => Stop::Board(format!("the board did not read {about} back: {}", refusal_of(&rejection))),
            ListFault::Shape { .. } => Stop::Lost(off_the_wire("retrieve_v", "it is not the values that were asked for")),
        }
    }
}

/// Returns the stop of a draft that holds other words than this import's:
/// they can be taken out by nobody, so no run can go on with it.
fn moved(draft: &Draft) -> Stop {
    Stop::before(format!("The staging draft {} holds other words than this import's, so another write went into it. No import can go on with it.", draft.address), Next::Abandon { tree: None })
}

// ── where the words stand ─────────────────────────────────────────────────

/// Where the words of a document stand, by address, in its order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Stood {
    /// No two that follow each other could be one.
    pub spans: Vec<StoredIspan>,
}

/// Joins ispans that go on from one another: how the board cuts them says
/// nothing.
fn joined(ispans: &[ImageIspan]) -> Vec<StoredIspan> {
    let mut spans: Vec<StoredIspan> = Vec::new();
    for ImageIspan { prefix, first, width, .. } in ispans {
        match spans.last_mut() {
            Some(last) if last.chain == *prefix && last.reach() == *first => last.width += width,
            _ => spans.push(StoredIspan { chain: prefix.clone(), first: *first, width: *width }),
        }
    }
    spans
}

impl Stood {
    /// Returns the addresses of `width` positions after the first `past`.
    pub(super) fn of(&self, mut past: u64, mut width: u64) -> Vec<StoredIspan> {
        let mut spans = Vec::new();
        for span in &self.spans {
            if width == 0 {
                break;
            }
            let skip = past.min(span.width);
            past -= skip;
            let taken = (span.width - skip).min(width);
            if taken > 0 {
                spans.push(StoredIspan { chain: span.chain.clone(), first: span.first + skip, width: taken });
                width -= taken;
            }
        }
        spans
    }

    /// Returns them less the first `ahead` positions.
    pub(super) fn after(&self, ahead: u64) -> Stood {
        Stood { spans: self.of(ahead, u64::MAX) }
    }

    /// Returns every address, in order.
    pub(super) fn all(&self) -> &[StoredIspan] {
        &self.spans
    }
}
