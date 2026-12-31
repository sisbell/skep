//! A draft's text as an edit and a comparison read it, and the one write.
//!
//! The board changes a document by position, and a caller changes a text by
//! its words. What stands between the two is here, once for whoever embeds
//! this crate: the shell, whose calls are the agents' tools, and the `skep`
//! command. The module [`edit`](super::edit) plans an edit over it, and
//! [`compare`](super::compare) a comparison.
//!
//! **The calls** ([`Calls`]). The caller sends the frames and reads the
//! change feed, by whatever session, retry and door it has; its own refusal
//! goes through this module unread but for what [`Fault`] asks of it.
//!
//! **The text** ([`Text`]). The draft's content subspace is read whole, in
//! parts by the one reader of them ([`read_parts`]): each asks the delivery
//! budget's positions, and one the board refuses for its size, or answers past
//! what the client reads, is asked again as fewer. An atom is no text, so no
//! part asks an atom's bytes (`content`): the board gives each by its length,
//! a mark that weighs the same however long the atom is. What is read is
//! mapped: each maximal run of per-byte values is a *stretch* of text, its
//! bytes as the board holds them (a run that is not UTF-8 arrives as hex and is
//! text all the same, so a part boundary that cut a character costs nothing),
//! and every other value — an atom, a withheld ispan, a kind this crate does
//! not know, each with its width — is a *gap*: it takes positions and is no
//! text. A text byte's content ordinal is its stretch's first ordinal plus its
//! offset in the stretch, so a gap before it moves it by the gap's positions,
//! never by its bytes.
//!
//! **The find** ([`Text::find`]). The old text is sought in the stretches
//! alone, overlapping matches counted: it must stand exactly once. Where no
//! stretch holds it and the text read past its gaps would, the edit is refused,
//! naming the gap: an atom is no text.
//!
//! **The write** ([`send_edit`]). An edit is one frame, the board's `edit`
//! (wire.md §Arrangement), typed against the first read's position (`as_of`),
//! in one commit. It lands whole or the board refuses it, and no state stands
//! between its removal and its insert. The frame carries an `id` drawn fresh
//! for the call.
//!
//! **A lost answer.** A write whose answer is lost may have landed. It is asked
//! again once, the same frame under the same `id`: the board's memo answers a
//! frame it applied with its acknowledgment, and a frame it never met lands
//! now. Where that answer is lost too, or the frame is refused as typed against
//! an older state — the memo gone at a restart or never written, and the draft
//! moved, by the frame's own commit or by another's — the change feed settles
//! it: the draft's rows past `as_of` are read, and where the first is an `edit`
//! under the caller's own key it is the frame's own commit, since a frame typed
//! against `as_of` lands only as the first change of the draft past it. Any
//! other first row, no row, a caller holding no key and a feed read that does
//! not answer leave it unsettled: the answer is `answer_lost`, no verdict on
//! the edit.
//!
//! **The answers** ([`Answer`]) are one JSON object each, keyed by `outcome`.
//! A refusal that the edit or the board decided is data; a read that the board
//! answered in a form this crate does not read, and a lost answer that no read
//! settled, are errors.

use serde_json::{json, Value};

use super::{shared, MAX_DRAFT_POSITIONS};
use crate::board::parts::{self, cut, positions, read_parts};
use crate::board::{frames, sole_entry, ListFault, Rejection};
use crate::dial::DialError;
use crate::halt::{Halt, Refused, HALTED};
use crate::hex;

/// The most bytes of new text one edit inserts, every change of it counted.
///
/// It is the board's cap on the values one `edit` mints, a byte of text being
/// one value: an edit whose new bytes pass it is refused before any write,
/// where the board would refuse the frame.
pub const MAX_NEW_BYTES: usize = 1 << 18;

/// The window of a read over a document's whole content.
///
/// The board clips a region to the arrangement, so one read over it answers
/// every ispan the document arranges, whatever its extent.
pub(crate) const WHOLE_CONTENT: u64 = u64::MAX;

/// The calls that an edit or a comparison makes.
pub trait Calls {
    /// What a call that is not carried out comes to.
    type Refusal: Fault;

    /// Sends one frame, a read or a write, and returns the board's answer.
    ///
    /// A read as of a position is `{"at": <position>, "frame": <frame>}`.
    ///
    /// # Errors
    ///
    /// The board's verdict, or why none came.
    fn op(&self, frame: Value) -> Result<Value, Self::Refusal>;

    /// Reads the first row of the change feed under the draft `doc` past the
    /// position `since`, as the one entry of `entries`.
    ///
    /// # Errors
    ///
    /// Why the row did not come.
    fn changes(&self, doc: &str, since: u64) -> Result<Value, Self::Refusal>;

    /// Returns the fingerprint of the key that the calls are made under, as a
    /// feed row names its writer's (`key`); `None` where they are under none.
    fn key(&self) -> Option<String>;

    /// Returns an `id` for a frame, which no other of the caller's bears.
    fn id(&self) -> String {
        crate::hex::encode(&crate::sign::fresh_bytes(12))
    }
}

/// What is asked of a caller's own refusal.
pub trait Fault: From<Halt> {
    /// Returns the board's refusal, where it is one.
    fn refused(&self) -> Option<&Refused>;

    /// Returns the transport's fault, where it is one.
    fn undialed(&self) -> Option<&DialError>;

    /// Returns whether the write that met it may have landed all the same.
    fn may_have_landed(&self) -> bool;

    /// Returns its name, the `cause` of an answer that carries it.
    fn cause(&self) -> String;

    /// Returns it as an answer carries it.
    fn document(&self) -> Value;
}

/// The refusal of a caller that has none of its own.
impl Fault for Halt {
    fn refused(&self) -> Option<&Refused> {
        if let Halt::Refused(refused) = self { Some(refused) } else { None }
    }

    fn undialed(&self) -> Option<&DialError> {
        if let Halt::Dial(fault) = self { Some(fault) } else { None }
    }

    /// It may where an answer was lost once the request had left; where the
    /// board failed on the request, or stopped its writes with it under way;
    /// and where a gateway answered in the board's place.
    fn may_have_landed(&self) -> bool {
        match self {
            Halt::Dial(fault) => fault.reached(),
            Halt::Refused(refused) => refused.is_halted() || (refused.status >= 500 && !(refused.is_busy() && refused.is_the_boards())),
            Halt::Halt(_) | Halt::Blocked(_) => false,
        }
    }

    fn cause(&self) -> String {
        match self {
            Halt::Dial(_) => "unreachable".to_string(),
            Halt::Refused(refused) => refused.code.clone(),
            Halt::Blocked(_) => "prefix_blocked".to_string(),
            Halt::Halt(_) => "halt".to_string(),
        }
    }

    fn document(&self) -> Value {
        json!({"name": self.cause(), "said": self.in_a_line()})
    }
}

/// The member every error answer carries, `true`.
///
/// An answer is an error where the caller could not get the board's verdict
/// on a write, where the board answered a read in a form this crate does
/// not read, and where an edit's answer was lost and no read settled it; no
/// data answer carries it.
pub const ERROR: &str = "error";

/// An edit's answer: one JSON object, and whether it is an error.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// The answer, keyed by `outcome`.
    pub value: Value,
    /// Whether the answer is an error ([`ERROR`]).
    pub is_error: bool,
}

impl Answer {
    /// Returns an answer that is data.
    pub fn data(value: Value) -> Answer {
        Answer { value, is_error: false }
    }

    /// Returns an answer that is an error.
    pub fn error(value: Value) -> Answer {
        Answer { value, is_error: true }
    }

    /// Returns the answer as one document: the object, [`ERROR`] set
    /// in it where the answer is an error.
    pub fn into_value(self) -> Value {
        let Answer { mut value, is_error } = self;
        if let (true, Some(members)) = (is_error, value.as_object_mut()) {
            members.insert(ERROR.to_string(), Value::Bool(true));
        }
        value
    }
}

/// A stretch of text: per-byte values with no other value between them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stretch {
    /// Where its bytes begin in the text.
    pub at: usize,
    /// How many bytes it holds, a position each.
    pub len: usize,
    /// The content ordinal of its first byte.
    pub ordinal: u64,
}

/// A value that is no text, and the positions it takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    /// The content ordinal of its first position.
    pub ordinal: u64,
    /// What it is, as its delivery item names it: `atom`, `withheld`, `ref`,
    /// or a kind this crate does not know.
    pub kind: String,
}

/// A draft's content as an edit reads it: its text, and where each byte stands.
///
/// The text is the bytes of every per-byte value in arrangement order; the
/// stretches say which runs of them are contiguous and at which ordinals,
/// and the gaps what stands between two stretches. Its invariant, kept by
/// [`Text::push`] and `Tiles::copy`, the two ways one is built, and
/// by [`Text::splice`], the one way it changes: the stretches tile `bytes`
/// in order, none empty, and no two are adjacent in position — a part
/// boundary that split one ispan leaves one stretch.
#[derive(Debug, Clone, Default)]
pub struct Text {
    /// The bytes of every per-byte value, in arrangement order.
    pub bytes: Vec<u8>,
    /// The stretches, in order.
    pub stretches: Vec<Stretch>,
    /// The gaps, in order.
    pub gaps: Vec<Gap>,
    /// How many content positions have been read.
    positions: u64,
    /// Whether the value read last was per-byte text.
    open: bool,
}

/// Where the old text stands in a draft's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Exactly once: the content ordinal of its first byte.
    Once(u64),
    /// In no stretch, and across no gap.
    Nowhere,
    /// In no stretch, and once or more across a value that is no text.
    Across {
        /// The ordinal of the first value the match would take in.
        ordinal: u64,
        /// What that value is.
        kind: String,
    },
    /// In more than one place: how many.
    Many(u64),
}

/// A delivery item this crate cannot count the positions of.
///
/// It is a kind it does not know that carries no `width` it reads: every
/// ordinal past it would be a guess, so the edit is not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uncounted {
    /// The item's kind, as the delivery names it.
    pub kind: String,
}

impl Text {
    /// Returns how many content positions the text was read over.
    pub fn positions(&self) -> u64 {
        self.positions
    }

    /// Reads one delivery item into the text, at the next position.
    ///
    /// A `content` or `hex` item is per-byte text and joins the stretch
    /// before it where no gap lies between; an `atom`, an `atom_hex`, a
    /// `long_value` — an atom given by its length — and a `ref` are one
    /// position, a `withheld` ispan and a kind this crate does not know the
    /// `width` they carry (wire.md §Value encodings: a client counts
    /// positions past a kind it does not render). An atom is `atom` in
    /// whichever of its three forms it came.
    ///
    /// # Errors
    ///
    /// [`Uncounted`] where the item is no object of one member, a text
    /// item's value is no string or no hex, or a gap's width does not read.
    pub fn push(&mut self, item: &Value) -> Result<(), Uncounted> {
        let uncounted = |kind: &str| Uncounted { kind: kind.to_string() };
        let Some((kind, value)) = item.as_object().filter(|members| members.len() == 1).and_then(|members| members.iter().next()) else {
            return Err(uncounted("item"));
        };
        match kind.as_str() {
            "content" => self.text(value.as_str().ok_or_else(|| uncounted(kind))?.as_bytes()),
            "hex" => self.text(&value.as_str().and_then(hex::decode).ok_or_else(|| uncounted(kind))?),
            "atom" | "atom_hex" | "long_value" => self.gap(1, "atom"),
            "ref" => self.gap(1, kind),
            _ => self.gap(natural(&value["width"]).filter(|width| *width > 0).ok_or_else(|| uncounted(kind))?, kind),
        }
        Ok(())
    }

    /// Appends per-byte text at the next position.
    pub fn text(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        match self.stretches.last_mut().filter(|_| self.open) {
            Some(last) => last.len += bytes.len(),
            None => self.stretches.push(Stretch { at: self.bytes.len(), len: bytes.len(), ordinal: self.positions.saturating_add(1) }),
        }
        self.bytes.extend_from_slice(bytes);
        self.positions = self.positions.saturating_add(bytes.len() as u64);
        self.open = true;
    }

    /// Appends a value that is no text, `width` positions wide.
    pub fn gap(&mut self, width: u64, kind: &str) {
        self.gaps.push(Gap { ordinal: self.positions.saturating_add(1), kind: kind.to_string() });
        self.positions = self.positions.saturating_add(width);
        self.open = false;
    }

    /// Returns where `old` stands in the text.
    ///
    /// Every place `old`'s bytes stand in the text read past its gaps is
    /// judged, overlapping places among them: one within a stretch is a
    /// match, and one that runs past a stretch's end is no match — the
    /// value there is no text — and is told only where no stretch holds
    /// one. `old` is not empty.
    pub fn find(&self, old: &[u8]) -> Found {
        let (mut within, mut first, mut across) = (0u64, None, None);
        let mut stretches = self.stretches.iter().peekable();
        each_occurrence(&self.bytes, old, |at| {
            // The occurrences ascend, so the stretch holding each is reached
            // by stepping forward; the stretches tile the bytes.
            while stretches.peek().is_some_and(|stretch| stretch.at + stretch.len <= at) {
                stretches.next();
            }
            let Some(stretch) = stretches.peek() else { return };
            if at + old.len() <= stretch.at + stretch.len {
                within += 1;
                first.get_or_insert(stretch.ordinal.saturating_add((at - stretch.at) as u64));
            } else {
                across.get_or_insert(stretch.ordinal.saturating_add(stretch.len as u64));
            }
        });
        match (within, first, across) {
            (1, Some(ordinal), _) => Found::Once(ordinal),
            (0, _, None) => Found::Nowhere,
            (0, _, Some(ordinal)) => {
                let kind = self.gaps.iter().find(|gap| gap.ordinal == ordinal).map_or_else(|| "atom".to_string(), |gap| gap.kind.clone());
                Found::Across { ordinal, kind }
            }
            (many, _, _) => Found::Many(many),
        }
    }

    /// Returns the ordinals at which `words` stand in one stretch, the first
    /// `most` of them.
    pub fn places(&self, words: &[u8], most: usize) -> Vec<u64> {
        let mut places = Vec::new();
        each_occurrence(&self.bytes, words, |at| {
            let k = self.stretches.partition_point(|stretch| stretch.at + stretch.len <= at);
            if let Some(stretch) = self.stretches.get(k).filter(|stretch| places.len() < most && at + words.len() <= stretch.at + stretch.len) {
                places.push(stretch.ordinal + (at - stretch.at) as u64);
            }
        });
        places
    }

    /// Returns the first ordinal from `first` to `last` at which `words` stand in
    /// one stretch. `words` that are none stand nowhere.
    pub fn first_within(&self, words: &[u8], first: u64, last: u64) -> Option<u64> {
        let past = last.saturating_add(words.len() as u64);
        self.stretches.iter().find_map(|stretch| {
            let (from, to) = (first.max(stretch.ordinal), past.min(stretch.ordinal + stretch.len as u64));
            let bytes = if from < to { self.bytes_at(from, to) } else { &[] };
            let mut found = None;
            each_occurrence(bytes, words, |at| {
                found.get_or_insert(from + at as u64);
            });
            found
        })
    }

    /// Returns whether the two hold the same bytes and the same gaps, each at
    /// the same position.
    pub fn reads_as(&self, other: &Text) -> bool {
        (&self.bytes, &self.stretches, &self.gaps, self.positions) == (&other.bytes, &other.stretches, &other.gaps, other.positions)
    }

    /// Replaces the `removed` bytes from the ordinal `found` with `new`.
    ///
    /// The text then reads as the draft will once an edit made there lands:
    /// every byte and every gap past the place moves by the difference, and
    /// a stretch the edit leaves no byte of is a stretch no longer.
    ///
    /// **Precondition.** The `removed` bytes stand in one stretch from
    /// `found`, as a [`Found::Once`] of them says; where no stretch holds
    /// them the text is left as it is.
    pub fn splice(&mut self, found: u64, removed: usize, new: &[u8]) {
        let holds = |stretch: &Stretch| stretch.ordinal <= found && (found - stretch.ordinal).saturating_add(removed as u64) <= stretch.len as u64;
        let Some(k) = self.stretches.iter().position(holds) else { return };
        let at = self.stretches[k].at + (found - self.stretches[k].ordinal) as usize;
        self.bytes.splice(at..at + removed, new.iter().copied());
        self.stretches[k].len = self.stretches[k].len - removed + new.len();
        let moved = |n: u64| n - removed as u64 + new.len() as u64;
        for stretch in &mut self.stretches[k + 1..] {
            stretch.at = stretch.at - removed + new.len();
            stretch.ordinal = moved(stretch.ordinal);
        }
        for gap in self.gaps.iter_mut().filter(|gap| gap.ordinal > found) {
            gap.ordinal = moved(gap.ordinal);
        }
        self.positions = moved(self.positions);
        if self.stretches[k].len == 0 {
            self.stretches.remove(k);
            // A text that ended in the stretch ends in what stood before it.
            self.open &= k < self.stretches.len();
        }
    }

    /// Returns the bytes of text at the positions `from` up to `to`.
    ///
    /// They are the bytes of the one stretch that holds every one of the
    /// positions, and none where no stretch does — a position a value that
    /// is no text takes among them, or one past the text.
    pub fn bytes_at(&self, from: u64, to: u64) -> &[u8] {
        let held = self.stretches.iter().find(|stretch| stretch.ordinal <= from && to <= stretch.ordinal + stretch.len as u64 && from <= to);
        held.and_then(|stretch| self.bytes.get(stretch.at + (from - stretch.ordinal) as usize..stretch.at + (to - stretch.ordinal) as usize)).unwrap_or_default()
    }

    /// Returns the text as a `rearrange` about `cuts` leaves the draft.
    ///
    /// Each region ispans from its cut up to the next: three cuts exchange the
    /// two regions between them, and four the two outer regions around the
    /// middle one, which stays between them (wire.md §Arrangement); every
    /// position outside the cuts stands where it stood. Each byte and each
    /// value that is no text goes with its region, a value a cut falls
    /// inside told in two parts, and the text is built a region at a time as
    /// a read builds one, so two ispans of text a move brings side by side are
    /// one stretch.
    ///
    /// **Precondition.** `cuts` are three or four positions, strictly
    /// ascending, from 1 to one past the text's last, as the board admits
    /// them; for any other count the text returned is this one.
    pub fn rearranged(&self, cuts: &[u64]) -> Text {
        let end = self.positions.saturating_add(1);
        let regions = match *cuts {
            [a, b, c] => vec![(1, a), (b, c), (a, b), (c, end)],
            [a, b, c, d] => vec![(1, a), (c, d), (b, c), (a, b), (d, end)],
            _ => vec![(1, end)],
        };
        let tiles = Tiles::of(self);
        let mut text = Text::default();
        for (from, to) in regions {
            tiles.copy(from, to, &mut text);
        }
        text
    }
}

/// One ispan of a text's positions: a stretch of text, or a value that is none.
#[derive(Debug, Clone, Copy)]
pub(super) enum Tile<'t> {
    /// A stretch of text.
    Stretch(&'t Stretch),
    /// A value that is no text.
    Gap(&'t Gap),
}

/// A text's positions as ispans in order, to tell stretches of it again.
///
/// Each ispan stands from its first position up to the next one's: a value
/// that is no text takes the positions up to the ispan after it.
pub(super) struct Tiles<'t> {
    /// The text.
    text: &'t Text,
    /// The ispans, each with its first position, ascending.
    tiles: Vec<(u64, Tile<'t>)>,
}

impl<'t> Tiles<'t> {
    /// Returns the ispans of `text`, in position order.
    pub fn of(text: &'t Text) -> Tiles<'t> {
        let mut tiles: Vec<(u64, Tile<'t>)> = text.stretches.iter().map(|stretch| (stretch.ordinal, Tile::Stretch(stretch))).chain(text.gaps.iter().map(|gap| (gap.ordinal, Tile::Gap(gap)))).collect();
        tiles.sort_unstable_by_key(|(ordinal, _)| *ordinal);
        Tiles { text, tiles }
    }

    /// Appends the positions `from` up to `to` of the text onto `onto`.
    ///
    /// Each byte and each value that is no text goes as it stands, a value
    /// an edge falls inside told by the positions inside the edges, and
    /// `onto` is built as a read builds a text, so two ispans of text set side
    /// by side are one stretch. Positions the text does not hold are none.
    pub fn copy(&self, from: u64, to: u64, onto: &mut Text) {
        let end = self.text.positions.saturating_add(1);
        let holding = self.tiles.partition_point(|(ordinal, _)| *ordinal <= from).saturating_sub(1);
        for (k, (ordinal, tile)) in self.tiles.iter().enumerate().skip(holding).take_while(|(_, (ordinal, _))| *ordinal < to) {
            let past = self.tiles.get(k + 1).map_or(end, |(next, _)| *next);
            let (low, high) = (from.max(*ordinal), to.min(past));
            if low >= high {
                continue;
            }
            match tile {
                Tile::Gap(gap) => onto.gap(high - low, &gap.kind),
                Tile::Stretch(stretch) => {
                    let at = |position: u64| stretch.at + (position - stretch.ordinal) as usize;
                    onto.text(self.text.bytes.get(at(low)..at(high)).unwrap_or_default());
                }
            }
        }
    }
}

/// Calls `found` with every place `needle` stands in `hay`, ascending.
///
/// Overlapping places are each found. The scan is Knuth, Morris and Pratt's,
/// linear in the two lengths whatever the bytes repeat; an empty `needle`
/// stands nowhere.
fn each_occurrence(hay: &[u8], needle: &[u8], mut found: impl FnMut(usize)) {
    if needle.is_empty() || hay.len() < needle.len() {
        return;
    }
    // `fail[i]`: the longest proper prefix of `needle[..=i]` that ends it.
    let mut fail = vec![0usize; needle.len()];
    let mut k = 0;
    for i in 1..needle.len() {
        while k > 0 && needle[i] != needle[k] {
            k = fail[k - 1];
        }
        if needle[i] == needle[k] {
            k += 1;
        }
        fail[i] = k;
    }
    let mut k = 0;
    for (i, byte) in hay.iter().enumerate() {
        while k > 0 && *byte != needle[k] {
            k = fail[k - 1];
        }
        if *byte == needle[k] {
            k += 1;
        }
        if k == needle.len() {
            found(i + 1 - k);
            k = fail[k - 1];
        }
    }
}

/// One edit, placed: where its change begins, what it removes and inserts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit<'a> {
    /// The content ordinal of the first byte removed, or the one the new
    /// bytes are inserted before where none is.
    pub ordinal: u64,
    /// How many bytes are removed, a position each.
    pub removed: u64,
    /// The bytes inserted in their place.
    pub inserted: &'a str,
}

impl<'a> Edit<'a> {
    /// Returns the edit that makes `old`, standing at `found`, read `new`.
    ///
    /// It is `old` and `new` less what they share at either end
    /// ([`shared`]): where the two are the same text it removes and inserts
    /// nothing.
    pub fn of(found: u64, old: &str, new: &'a str) -> Edit<'a> {
        let (lead, tail) = shared(old, new);
        Edit { ordinal: found.saturating_add(lead as u64), removed: (old.len() - lead - tail) as u64, inserted: &new[lead..new.len() - tail] }
    }
}

/// Returns how many content positions a `span_set` answer arranges.
///
/// The answer is `retrieve_doc_v_span_set`'s: the count is the width of its
/// span at the content subspace's first position, `1.1`, and 0 where it
/// names none. `None` for an answer that is no span set, or a width that
/// does not read.
pub fn content_extent(set: &Value) -> Option<u64> {
    let spans = set["set"].as_array()?;
    match spans.iter().find(|span| span["start"] == "1.1") {
        Some(span) => span["width"].as_str()?.rsplit('.').next()?.parse().ok(),
        None => Some(0),
    }
}

/// Returns the answer of an edit that was refused: nothing was written.
pub fn refused(doc: &str, cause: &str, detail: Value) -> Answer {
    let mut value = json!({"outcome": "refused", "cause": cause, "doc": doc});
    if let (Some(members), Value::Object(detail)) = (value.as_object_mut(), detail) {
        members.extend(detail);
    }
    Answer::data(value)
}

/// Returns the answer of a call a write of which did not land.
///
/// Nothing of the write stands and no line of it is held. With the board's
/// verdict on the write the answer is data, its cause the verdict's code;
/// without one the caller could not get the write to the board, the cause
/// is the caller's, and the answer is an error.
pub fn refused_write(doc: &str, cause: &str, verdict: Option<Value>) -> Answer {
    match verdict {
        Some(verdict) => {
            let code = verdict["code"].as_str().unwrap_or(cause).to_string();
            refused(doc, &code, json!({"refusal": verdict}))
        }
        None => Answer::error(json!({"outcome": "refused", "cause": cause, "doc": doc})),
    }
}

/// Returns the answer where the board's answer to a read is none this
/// crate reads, an error.
///
/// Nothing was written. An answer that cannot be read is never taken for
/// a draft, an empty one or a text that holds no match (SP-14).
pub fn unread(doc: &str, op: &str) -> Answer {
    Answer::error(json!({"outcome": "refused", "cause": "unread", "doc": doc, "op": op}))
}

/// A draft's text as read, and the position the read was made at.
pub struct Read {
    /// The text.
    pub text: Text,
    /// The `as_of` of the first read, which the edit's first write is typed
    /// against.
    pub as_of: u64,
}

/// Why a text read in parts came to none.
pub(super) enum Unfinished<R> {
    /// The answer to a part is no delivery of the positions asked.
    Unread,
    /// An item of it is one whose positions cannot be counted.
    Uncounted(Uncounted),
    /// The board's or the caller's refusal of a part.
    Refused(R),
}

impl<R> Unfinished<R> {
    /// Returns the answer of the call on `doc` whose reads were `op`s.
    ///
    /// # Errors
    ///
    /// The refusal of a part, which is the call's.
    pub(super) fn answer(self, doc: &str, op: &str) -> Result<Answer, R> {
        match self {
            Unfinished::Unread => Ok(unread(doc, op)),
            Unfinished::Uncounted(Uncounted { kind }) => Ok(refused(doc, "unknown_item", json!({"kind": kind}))),
            Unfinished::Refused(refusal) => Err(refusal),
        }
    }
}

impl<R> From<Uncounted> for Unfinished<R> {
    fn from(uncounted: Uncounted) -> Unfinished<R> {
        Unfinished::Uncounted(uncounted)
    }
}

impl<R: Fault> From<ListFault<R>> for Unfinished<R> {
    fn from(fault: ListFault<R>) -> Unfinished<R> {
        match fault {
            ListFault::Read(refusal) => Unfinished::Refused(refusal),
            ListFault::Refused { rejection, answer, .. } => Unfinished::Refused(rejection.refused(&answer).into()),
            ListFault::Shape { .. } => Unfinished::Unread,
        }
    }
}

/// Sends one part of a content read, a `retrieve_v` or a `retrieve_i`,
/// asking the bytes of no atom.
///
/// A text is per-byte values alone, so an atom's bytes would be read to be
/// dropped; asked for none, the board gives each by its length and weighs it
/// so. The board's refusal of the part for its size is handed back as the
/// document it is, which the reader in parts goes on from.
///
/// # Errors
///
/// The caller's refusal, every other verdict of the board's among them.
pub(super) fn content<C: Calls>(calls: &C, frame: &Value) -> Result<Value, C::Refusal> {
    match calls.op(frames::with_longest_value(frame.clone(), 0)) {
        Err(refusal) => match refusal.refused().filter(|refused| refused.status == 200 && refused.code == "too_many_items") {
            Some(refused) => Ok(refused.body.clone()),
            None => Err(refusal),
        },
        answered => answered,
    }
}

/// Returns whether `refusal` is an answer longer than the client reads.
pub(super) fn answer_too_long(refusal: &impl Fault) -> bool {
    matches!(refusal.undialed(), Some(DialError::TooLarge { .. }))
}

/// Reads a draft's content as text, in parts (the module doc's *The text*).
///
/// The extent is read first, and its `as_of` is the position every write is
/// typed against: a change to the draft's arrangement after it — between
/// two of the parts' reads, or after the last — refuses the first write.
///
/// # Errors
///
/// The inner error is the edit's own answer, nothing written: `too_large`
/// for a draft past [`MAX_DRAFT_POSITIONS`], `unknown_item` for a delivery
/// item whose positions cannot be counted, `arrangement_moved` where the
/// parts hold other than the positions the extent named — the draft changed
/// between the reads — and `unread` for an answer that is no extent and no
/// delivery. The outer one is the board's or the caller's refusal of a read,
/// a part's for its size only where the part is one position.
pub fn read<C: Calls>(calls: &C, doc: &str) -> Result<Result<Read, Answer>, C::Refusal> {
    let set = calls.op(frames::span_set(doc))?;
    let (Some(as_of), Some(extent)) = (set["as_of"].as_u64(), content_extent(&set)) else {
        return Ok(Err(unread(doc, "retrieve_doc_v_span_set")));
    };
    if extent > MAX_DRAFT_POSITIONS {
        return Ok(Err(refused(doc, "too_large", json!({"what": "draft", "positions": extent.to_string(), "cap": MAX_DRAFT_POSITIONS.to_string()}))));
    }
    let mut text = Text::default();
    // The one span asked is cut into parts of one stretch each.
    let first = |part: &[parts::Stretch]| part.first().map_or(0, |stretch| stretch.into);
    let read = read_parts(
        cut(&[extent], |_| 0),
        |part| frames::retrieve_v(doc, first(part) + 1, positions(part)),
        |_| doc.to_string(),
        |frame| content(calls, frame),
        answer_too_long,
        |_, delivery| {
            let Some(items) = delivery["items"].as_array() else { return Ok(false) };
            for item in items {
                text.push(item)?;
            }
            Ok::<bool, Unfinished<C::Refusal>>(true)
        },
    );
    if let Err(unfinished) = read {
        return unfinished.answer(doc, "retrieve_v").map(Err);
    }
    if text.positions() != extent {
        return Ok(Err(refused(doc, "arrangement_moved", json!({"as_of": as_of}))));
    }
    Ok(Ok(Read { text, as_of }))
}

/// Reads the draft `doc`'s text for an edit of it.
///
/// The document is asked first whether it is published, and a published
/// one is refused before any of its text is read (`read`).
///
/// # Errors
///
/// The inner error is the edit's own answer, nothing written: `published`,
/// `unread` naming `doc_metadata` for an answer that says neither, and
/// `read`'s. The outer one is the board's or the caller's refusal of a
/// read — the document's refusal in its entry's place among them, the
/// board's refusal of one document.
pub fn read_draft<C: Calls>(calls: &C, doc: &str) -> Result<Result<Read, Answer>, C::Refusal> {
    let answer = calls.op(frames::doc_metadata(&[doc]))?;
    if let Some(r) = Rejection::of_one(&answer) {
        return Err(r.refused_one(&answer).into());
    }
    let metadata = sole_entry(&answer).cloned().unwrap_or(answer);
    match metadata["published"].as_bool() {
        Some(false) => read(calls, doc),
        Some(true) => Ok(Err(refused(doc, "published", json!({"published": metadata["doc"]})))),
        None => Ok(Err(unread(doc, "doc_metadata"))),
    }
}

/// What became of a call's one `edit` frame.
#[derive(Debug)]
pub enum Landing<R> {
    /// The board acknowledged it.
    Acked(Value),
    /// Its answer was lost, and the draft's first row past the position it
    /// was typed against is an `edit` under the caller's own key: it landed
    /// there, what its acknowledgment named unread.
    Found {
        /// The row's position.
        at: u64,
        /// The refusal that lost the answer.
        lost: R,
    },
    /// The board refused it, nothing written: its verdict.
    Refused(Value),
    /// Its answer was lost and no read settled whether it landed: the
    /// refusal that lost it.
    Lost(R),
}

/// Returns the board's verdict where `refusal` is one: a `rejected`
/// document, a judgment of the frame that wrote nothing.
fn verdict(refusal: &impl Fault) -> Option<&Value> {
    refusal.refused().filter(|refused| refused.status == 200).map(|refused| &refused.body)
}

/// Sends a call's one write: `changes` of the draft `doc` in one `edit`
/// frame typed against `as_of`, and settles a lost answer.
///
/// It is the module doc's *The write* and *A lost answer*: the frame goes
/// out under an `id` drawn fresh for the call; an answer
/// that leaves the write possibly landed (`may_have_landed`) has the same
/// frame asked again once; and where that settles nothing — its answer lost
/// too, the board halted, the frame refused as typed against an older state, or the caller
/// refusing to send it — the draft's first row past `as_of` is read off the
/// change feed, an `edit` under the caller's own key being the frame's own
/// commit.
///
/// # Errors
///
/// The caller's refusal of the first ask where it is no verdict of the
/// board's and left nothing landed: the caller's own, or the board's of
/// another status.
pub fn send_edit<C: Calls>(calls: &C, doc: &str, changes: &[Value], as_of: u64) -> Result<Landing<C::Refusal>, C::Refusal> {
    let id = calls.id();
    let frame = frames::edit(doc, changes, as_of, Some(&id));
    let lost = match calls.op(frame.clone()) {
        Ok(ack) => return Ok(Landing::Acked(ack)),
        Err(refusal) if refusal.may_have_landed() => refusal,
        Err(refusal) => return verdict(&refusal).cloned().map(Landing::Refused).ok_or(refusal),
    };
    // Asked again once, the same frame under the same id: the memo's
    // acknowledgment where the board applied it, a first landing where the
    // board never met it.
    let again = match calls.op(frame) {
        Ok(ack) => return Ok(Landing::Acked(ack)),
        Err(refusal) => refusal,
    };
    // A verdict on the re-ask is the frame's — the first ask landed nothing
    // the board would not have refused it for — but one: typed against an
    // older state, the draft moved, perhaps by the frame's own commit. And a
    // board that has halted has given none.
    if let Some(verdict) = verdict(&again).filter(|verdict| verdict["code"] != "arrangement_moved" && verdict["code"] != HALTED) {
        return Ok(Landing::Refused(verdict.clone()));
    }
    Ok(match own_commit(calls, doc, as_of) {
        Some(at) => Landing::Found { at, lost },
        None => Landing::Lost(lost),
    })
}

/// Returns the position the call's own `edit` of `doc`, typed against
/// `as_of`, landed at, where the change feed says it did.
///
/// A frame typed against `as_of` lands only as the first change of the
/// draft past it, so the draft's first row past `as_of` is read: an `edit`
/// whose `key` is the session's own is the frame's commit. Any other first
/// row, no row, a caller holding no key, a row naming no position and a
/// read that is refused say nothing, and none is answered.
fn own_commit<C: Calls>(calls: &C, doc: &str, as_of: u64) -> Option<u64> {
    let own = calls.key()?;
    let page = calls.changes(doc, as_of).ok()?;
    let first = page["entries"].as_array()?.first()?;
    (first["op"] == "edit" && first["key"].as_str() == Some(own.as_str())).then(|| first["at"].as_u64()).flatten()
}

/// Returns the answer of an edit whose answer was lost and which no read
/// settled, an error.
///
/// It is no verdict on the edit, which may have landed: `as_of` is the
/// position its one frame was typed against, the one position a re-send of
/// that frame cannot land twice at, and `lost` the refusal that lost the
/// answer.
pub fn answer_lost(doc: &str, as_of: u64, lost: &impl Fault) -> Answer {
    Answer::error(json!({"outcome": "answer_lost", "doc": doc, "as_of": as_of, "cause": lost.cause(), "refusal": lost.document()}))
}

/// Returns the count that `v` spells, as a decimal string or as a number; none
/// for anything else.
fn natural(v: &Value) -> Option<u64> {
    v.as_str().map_or_else(|| v.as_u64(), |text| text.parse().ok())
}

#[cfg(test)]
pub(super) mod tests;
