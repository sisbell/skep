//! The wire's read answers, decoded (wire.md §The response envelope).
//!
//! The module is the read-side counterpart of [`frames`](super::frames),
//! each answer shape this crate reads spelled once — a discovery's `addrs`,
//! the two list answers' entries ([`list_entries`], and [`sole_entry`] for
//! a list of one), a `read_link` entry's slots (the first starts, and whole
//! as spans with the
//! link's age, [`LinkValue`], with the two tests of where a stored slot
//! lies, [`LinkValue::to_at_or_under`] and [`LinkValue::typed_at_or_under`],
//! and [`ToFilter`] over the first), a `delivery`'s first value, a
//! `span_set`'s content extent and an `ispans` answer's I-map, the count by
//! home's `homes`, the line read's `line_numbers` ([`line_numbers`]), the
//! retracted-links read's `links` window, a windowed
//! link read's `page` ([`link_page`]) and an `edition_claims`
//! answer's rows, a draft's merge marker off a `doc_metadata` entry for an
//! embedder ([`merge_marker`], the merge bridge lane), and behind `search`
//! and `merge` a `delivery`'s typed items, its values and the origin of its
//! first `withheld` item, a `doc_metadata` entry's terms, a `universal_grants`
//! answer's rows, a head member's pair, a `compare` answer's pairs, a
//! `claims` answer's rows and an answer's `as_of`. Pure functions of a
//! document the caller already
//! holds: the dial stays the caller's — under its token or as a guest — and
//! with it what the death signal means. One answer comes in several
//! documents, an image past the board's ispan budget, and the module reads
//! it whole through a dial its caller hands in ([`paged_image`], with
//! [`whole_image_read`] over a [`Board`]'s own two): the pages followed,
//! begun again where the board refuses a moved draft's, and past
//! [`PAGE_RESTARTS`] read at one position. The ack and refusal readers
//! (`acked_at`, `acked_addr`, [`Rejection`](super::Rejection)) and the
//! registry reads' decoding stay at `board`'s root, where `Board` itself
//! and the suites read them, and a caller reads an envelope member such as
//! `as_of` in place.

// Every reader but `first_atom` — the board term's — is in the acting half;
// the feature-free build decodes the board term alone.
#![cfg_attr(not(feature = "acting"), allow(dead_code))]

use serde_json::{json, Value};
use skep_address::{subtree_of, Nat, Span, Tumbler};

use super::{frames, Answer, AtAnswer, Board, Rejection, Token};
use crate::address::parse_address;
use crate::halt::{Halt, Refused};

/// Returns a discovery's addresses — the `addrs` answer — in the order served.
///
/// A discovery is `find_links_*`, `find_docs_containing` or `show_origin`;
/// the answer is none where the document is no such answer.
pub(crate) fn addrs(v: &Value) -> Vec<&str> {
    v["addrs"].as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}

/// Returns a list answer's entries, in the request's order (wire.md §The
/// response envelope): a `link_value` answer's `links`, a `doc_metadata`
/// answer's `docs`.
///
/// It is the one reader that tells the two list answers by their `resp`, so
/// every reader of an entry — [`link_value`], [`merge_marker`], `metadata`,
/// `published` and the slot readers — is handed one of these and checks no
/// `resp` of its own. `None` for a document that is no such answer, a
/// rejection of the whole request among them, or whose list is no array.
pub fn list_entries(v: &Value) -> Option<&[Value]> {
    let member = match v["resp"].as_str()? {
        "link_value" => "links",
        "doc_metadata" => "docs",
        _ => return None,
    };
    v[member].as_array().map(Vec::as_slice)
}

/// Returns the one entry of a list answer of one: what a read of the one
/// address answers — its link and the link's age, its metadata, or the
/// refusal that document's read answers, in its place
/// ([`Rejection::of_one`](super::Rejection::of_one)).
///
/// `None` where the document is no list answer ([`list_entries`]) or carries
/// other than one entry.
pub fn sole_entry(v: &Value) -> Option<&Value> {
    match list_entries(v)? {
        [one] => Some(one),
        _ => None,
    }
}

/// Returns the load refusal a list answer of one gives its one address in
/// that address's place, read at a past position: `history_busy`, or
/// `history_reclaimed` with its `floor` (wire.md §Reading history).
///
/// It is that position's refusal as a read of the one address met it, the
/// answer [`Board::op_at`] gives such a list; `None` for every other
/// document and entry.
pub(crate) fn sole_load_refusal(v: &Value) -> Option<AtAnswer> {
    let entry = sole_entry(v)?;
    match entry["code"].as_str()? {
        "history_busy" => Some(AtAnswer::Busy),
        "history_reclaimed" => Some(AtAnswer::HistoryReclaimed { floor: entry["floor"].as_u64() }),
        _ => None,
    }
}

/// Returns the first address a `read_link` entry's from slot names.
///
/// It is a credential link's record atom (AUTH-2.113).
pub(crate) fn link_from(v: &Value) -> Option<&str> {
    slot_start(v, 0)
}

/// Returns the first address a `read_link` entry's to slot names.
///
/// It is a credential link's subject, a supersession claim's new link.
pub(crate) fn link_to(v: &Value) -> Option<&str> {
    slot_start(v, 1)
}

/// Returns the first span's start in slot `index` of a `read_link` entry.
///
/// The slots are served in their read-back order: from, to, type.
fn slot_start(v: &Value, index: usize) -> Option<&str> {
    v["link"]["slots"].get(index)?.get(0)?["start"].as_str()
}

/// Returns the start of every span of a `read_link` entry's slot at `index`.
///
/// The entry is one of a `link_value` answer's ([`list_entries`]). The
/// read-back order is 0 from, 1 to, 2 type; the starts come in the order
/// served — empty for an empty slot, the any-principal grant's `to`
/// (PUB-5.8) — and `None` where the entry holds no link: `link: null`, the
/// absent address's answer (wire.md §The read predicate), or no link at
/// all. A grant reader needs the whole slot, where `link_to` answers one
/// address: a `to` naming two is a record of neither kind (PUB-5.15).
pub(crate) fn link_slot_starts(v: &Value, index: usize) -> Option<Vec<&str>> {
    let slots = v["link"]["slots"].as_array()?;
    Some(slots.get(index)?.as_array()?.iter().filter_map(|s| s["start"].as_str()).collect())
}

/// One span of a `read_link` answer's slot, as stored (wire.md §Value
/// encodings).
///
/// It is the span's `start` and `width` in their dotted spelling, kept
/// verbatim: [`LinkSpan::count`] reads a width that is one count at the
/// start's depth — a content I-span's, a unit span's — and [`LinkSpan::is_unit`]
/// whether it is the unit span at `start`, the address form's spelling of
/// one address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LinkSpan {
    /// The span's start, a dotted address.
    pub start: String,
    /// The span's width, a dotted displacement.
    pub width: String,
}

impl LinkSpan {
    /// Returns the width as a count where it is zeros then one natural at
    /// the start's depth — `0.0.0.0.0.0.0.5` under an eight-component start —
    /// and `None` for any other shape.
    pub fn count(&self) -> Option<u64> {
        let (starts, widths): (Vec<&str>, Vec<&str>) = (self.start.split('.').collect(), self.width.split('.').collect());
        if starts.len() != widths.len() || widths.len() < 2 {
            return None;
        }
        if widths[..widths.len() - 1].iter().any(|c| *c != "0") {
            return None;
        }
        natural(widths[widths.len() - 1])
    }

    /// Returns whether the span is the unit span at `start`.
    pub fn is_unit(&self) -> bool {
        self.count() == Some(1)
    }
}

/// A `read_link` answer's value: the three slots as spans, and the link's age
/// (wire.md §The response envelope, `link_value`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkValue {
    /// The `from` slot, in the order served.
    pub from: Vec<LinkSpan>,
    /// The `to` slot.
    pub to: Vec<LinkSpan>,
    /// The type slot.
    pub ty: Vec<LinkSpan>,
    /// The position of the commit that minted the link; `None` where the
    /// board serves `null` — a link a build before the position map minted.
    pub at: Option<u64>,
}

impl LinkValue {
    /// Returns the type slot's first address — the type a one-span slot
    /// names, which every exact-type test this crate makes reads.
    pub fn type_address(&self) -> Option<&str> {
        self.ty.first().map(|s| s.start.as_str())
    }

    /// Returns whether the stored type slot is EXACTLY the unit span at `ty`.
    ///
    /// It is the reader's own exact test (the link-sets design's wire-lane
    /// decision 9): the wire matches a type slot by overlap, so a query over
    /// a subtype answers its parent's links too, and a row is kept only
    /// where its stored slot is the one address.
    pub fn typed_exactly(&self, ty: &str) -> bool {
        self.ty.len() == 1 && self.ty[0].start == ty && self.ty[0].is_unit()
    }

    /// Returns whether the stored type slot is one span at or under `ty`.
    ///
    /// The wire matches a type slot by overlap, so a search by a type
    /// answers its subtypes' links, which lie under it, and also a link whose
    /// type slot only contains it — one typed by the registry document, or
    /// by the node. A row is kept only where its stored slot is one span
    /// inside `ty`'s subtree, by [`to_at_or_under`](Self::to_at_or_under)'s
    /// test of a span: the type asked, or types under it. A slot of two
    /// spans names more than a type and fails, as does a pair that is no
    /// span and a `ty` that is no address.
    pub fn typed_at_or_under(&self, ty: &str) -> bool {
        self.ty.len() == 1 && subtree_ends(ty).is_some_and(|sub| lies_within(&self.ty[0], &sub))
    }

    /// Returns whether some span of the stored `to` lies at or under `addr`.
    ///
    /// A span lies at or under an address where it is inside that address's
    /// subtree: with `sub` the subtree's span (`skep_address::subtree_of`),
    /// `sub.start() <= span.start()` and `span.reach() <= sub.reach()`. The
    /// wire matches a `to` by overlap, so a search for an address also
    /// answers a link whose stored `to` only contains it — one naming the
    /// whole account, or the node — and this is the reader's own test of the
    /// stored slot (the mailbox design §5): the mail search's of a mailbox,
    /// the thread search's of a letter (§6). Every span of the slot is
    /// asked, so a `to` naming many addresses passes for each of them. It is
    /// never a prefix test of a span's start: a span that starts at `addr`
    /// and runs on past its subtree lies outside it. A pair that is no span
    /// — a start that is no address, a width that is no displacement the
    /// start admits — is passed over, and an `addr` that is no address
    /// answers false.
    pub fn to_at_or_under(&self, addr: &str) -> bool {
        subtree_ends(addr).is_some_and(|sub| self.to.iter().any(|span| lies_within(span, &sub)))
    }
}

/// Returns the two ends of an address's subtree: its span's start and reach.
///
/// `None` where `addr` is no address.
fn subtree_ends(addr: &str) -> Option<(Tumbler, Tumbler)> {
    let sub = subtree_of(parse_address(addr)?.tumbler());
    Some((sub.start().clone(), sub.reach()))
}

/// Returns whether a stored span lies inside the subtree `(start, reach)`.
///
/// The span's start is read as an address, as `parse_address` reads one,
/// its width as a displacement of dotted naturals, and the two as
/// `skep_address`'s `Span`. A pair that is no span — a start that is no
/// address, a width off its spelling, a zero width, a width acting deeper
/// than the start — answers false.
fn lies_within(span: &LinkSpan, (start, reach): &(Tumbler, Tumbler)) -> bool {
    let stored = || {
        let width = span.width.split('.').map(|c| natural(c).map(Nat::from)).collect::<Option<Vec<Nat>>>()?;
        Span::new(parse_address(&span.start)?.tumbler().clone(), Tumbler::new(width).ok()?).ok()
    };
    stored().is_some_and(|s| start <= s.start() && s.reach() <= *reach)
}

/// Which links of a `to` search a reader keeps.
///
/// The wire matches a `to` by overlap, so a search for an address answers
/// the links whose stored `to` lies at or under it and those whose stored
/// `to` only contains it. The filter is a value its caller passes and a
/// reading of a link's stored slot: it writes nothing, and a link it leaves
/// out can always be asked for, by [`ToFilter::Overlapping`] (the mailbox
/// design §5, §10). It reads the `to` slot alone; a reader holding a row to
/// a type asks [`LinkValue::typed_at_or_under`] beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ToFilter {
    /// Keeps a link where some span of its stored `to` lies at or under the
    /// address asked ([`LinkValue::to_at_or_under`]).
    #[default]
    AtOrUnder,
    /// Keeps every link the board answered, one whose stored `to` only
    /// contains the address among them.
    Overlapping,
}

impl ToFilter {
    /// Returns whether the filter keeps `link`, read for `addr`.
    ///
    /// `link` is one the board answered a search for `addr` with, so
    /// [`ToFilter::Overlapping`] keeps it untested.
    pub fn keeps(self, link: &LinkValue, addr: &str) -> bool {
        match self {
            ToFilter::AtOrUnder => link.to_at_or_under(addr),
            ToFilter::Overlapping => true,
        }
    }
}

/// Decodes one entry of a `read_link` answer ([`list_entries`]):
/// `Some(None)` for `link: null`, the absent address's answer (wire.md §The
/// read predicate), `Some(Some(value))` for a link, `None` for an entry
/// whose slots do not read as three lists of spans.
pub fn link_value(v: &Value) -> Option<Option<LinkValue>> {
    if v["link"].is_null() {
        return Some(None);
    }
    let slots = v["link"]["slots"].as_array()?;
    if slots.len() != 3 {
        return None;
    }
    let slot = |index: usize| -> Option<Vec<LinkSpan>> {
        slots[index]
            .as_array()?
            .iter()
            .map(|s| Some(LinkSpan { start: s["start"].as_str()?.to_string(), width: s["width"].as_str()?.to_string() }))
            .collect()
    };
    Some(Some(LinkValue { from: slot(0)?, to: slot(1)?, ty: slot(2)?, at: v["at"].as_u64() }))
}

/// The board's price of a publication: a `publish_cost` answer (wire.md
/// §The response envelope).
///
/// The first six figures are the terms of the price the board refuses a
/// `publish` on ahead of its lock, each as the board counted it, and
/// `read_budget` and `byte_budget` the two budgets it holds them to. The
/// seventh, `units`, is the shot's re-insert as the store would stage it,
/// with the two budgets the store itself refuses a shot past
/// (`too_many_values`): `unit_budget` for the units and `position_budget`
/// for the distinct positions the draft-native ispans name, which the board
/// does not answer and a reader counts off its own request. They are read
/// here and summed nowhere but in [`PublishCost::reads`], the one total the
/// answer leaves to its reader; no budget is known to this library but by
/// this answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishCost {
    /// The caller's link-holding homes.
    pub homes: u64,
    /// The `links`, `originals`, `read_with` and `supersede` entries.
    pub entries: u64,
    /// The re-window's steps.
    pub rewindow: u64,
    /// The twin fence's stabs, one per re-inserted ispan.
    pub fence: u64,
    /// The ispans placed by reference, one lookup of the shot's existence
    /// walk each: every ispan the shot does not re-insert.
    pub by_reference: u64,
    /// The bytes the commit would stage.
    pub staged_bytes: u64,
    /// The units the shot's re-insert would be staged as: an atom, or a
    /// whole run of single bytes, each two records — as far as the board
    /// counted them (wire.md, the `publish_cost` entry: nothing past the
    /// positions' budget, one past the units' budget, and what stands ahead
    /// of a position holding no value).
    pub units: u64,
    /// The budget the reads are held to.
    pub read_budget: u64,
    /// The budget the staged bytes are held to.
    pub byte_budget: u64,
    /// The budget the store holds the units to.
    pub unit_budget: u64,
    /// The budget the store holds the distinct positions a shot's
    /// draft-native ispans name to.
    pub position_budget: u64,
}

impl PublishCost {
    /// Returns the in-lock reads:
    /// `homes × entries + rewindow + fence + by_reference`, saturating —
    /// the total the board holds to `read_budget`.
    pub fn reads(&self) -> u64 {
        self.homes
            .saturating_mul(self.entries)
            .saturating_add(self.rewindow)
            .saturating_add(self.fence)
            .saturating_add(self.by_reference)
    }
}

/// Decodes a `publish_cost` answer; `None` for a document that is no
/// `publish_cost` answer or lacks one of its eleven figures as a
/// non-negative integer.
pub fn publish_cost(v: &Value) -> Option<PublishCost> {
    if v["resp"].as_str() != Some("publish_cost") {
        return None;
    }
    let figure = |member: &str| v[member].as_u64();
    Some(PublishCost {
        homes: figure("homes")?,
        entries: figure("entries")?,
        rewindow: figure("rewindow")?,
        fence: figure("fence")?,
        by_reference: figure("by_reference")?,
        staged_bytes: figure("staged_bytes")?,
        units: figure("units")?,
        read_budget: figure("read_budget")?,
        byte_budget: figure("byte_budget")?,
        unit_budget: figure("unit_budget")?,
        position_budget: figure("position_budget")?,
    })
}

/// One row of a `count_v_by_home` answer (wire.md §The response envelope,
/// `homes`): a home and how many of its distinct active links touch the
/// region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeCount {
    /// The home: a document or a version member.
    pub home: String,
    /// Its distinct active links touching the region.
    pub n: u64,
}

/// Decodes a `homes` answer: the rows in the order served and `exhausted`.
///
/// `None` for a document that is no such answer, or a row missing a member.
pub fn homes(v: &Value) -> Option<(Vec<HomeCount>, bool)> {
    if v["resp"].as_str() != Some("homes") {
        return None;
    }
    let rows = v["homes"].as_array()?.iter().map(|r| Some(HomeCount { home: r["home"].as_str()?.to_string(), n: r["n"].as_u64()? })).collect::<Option<Vec<_>>>()?;
    Some((rows, v["exhausted"].as_bool()?))
}

/// One number of a `line_numbers` answer, with its flag.
///
/// `masked` is true where an ispan the reader may not read lies at or before
/// what `number` numbers — anywhere in the document, for the line count —
/// and the board counted no line break of it (wire.md §Content & provenance
/// reads): a flagged number is the reader's own count, never a name another
/// reader shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flagged {
    /// The number answered.
    pub number: u64,
    /// Whether a withheld ispan lies at or before what `number` numbers.
    pub masked: bool,
}

/// A `line_numbers` answer (wire.md §The response envelope, `line_numbers`).
///
/// The two lists answer the request's entry for entry, in request order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineNumbers {
    /// The line each position asked lies on, counted from one.
    pub positions: Vec<Flagged>,
    /// The content ordinal each line asked starts at.
    ///
    /// `None` where the board served `null`: the number names no line.
    pub lines: Vec<Option<Flagged>>,
    /// The document's line count.
    pub count: Flagged,
}

/// Decodes a `line_numbers` answer.
///
/// `None` for a document that is no such answer, an item missing a member, a
/// number that is no natural within `u64`, or a start outside the content
/// subspace.
pub fn line_numbers(v: &Value) -> Option<LineNumbers> {
    if v["resp"].as_str() != Some("line_numbers") {
        return None;
    }
    let flagged = |item: &Value, number: &Value| Some(Flagged { number: natural(number.as_str()?)?, masked: item["masked"].as_bool()? });
    let start = |item: &Value| {
        let at = &item["start"];
        (at["subspace"].as_str() == Some("1")).then(|| flagged(item, &at["ordinal"])).flatten()
    };
    let positions = v["positions"].as_array()?.iter().map(|item| flagged(item, &item["line"]));
    let lines = v["lines"].as_array()?.iter().map(|item| if item.is_null() { Some(None) } else { start(item).map(Some) });
    Some(LineNumbers { positions: positions.collect::<Option<_>>()?, lines: lines.collect::<Option<_>>()?, count: flagged(&v["count"], &v["count"]["n"])? })
}

/// One row of a `find_links_v_history` answer (wire.md §The response
/// envelope, `links`): the link, the position that minted it and the
/// position of its earliest retraction, `None` where the board serves
/// `null` — active, or before the position map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRow {
    /// The link.
    pub a: String,
    /// The position of the commit that minted it.
    pub at: Option<u64>,
    /// The position of its earliest retraction; `None` where active.
    pub retracted_at: Option<u64>,
}

/// One window of the retracted-links read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History {
    /// The rows, in ascending address order past the cursor.
    pub links: Vec<HistoryRow>,
    /// The continuation cursor.
    pub next: Option<String>,
    /// Whether the window is terminal.
    pub exhausted: bool,
}

/// Decodes a `links` answer — the retracted-links read's window.
///
/// `None` for a document that is no such answer, or a row missing its link.
pub fn history(v: &Value) -> Option<History> {
    if v["resp"].as_str() != Some("links") {
        return None;
    }
    let links = v["links"]
        .as_array()?
        .iter()
        .map(|r| Some(HistoryRow { a: r["a"].as_str()?.to_string(), at: r["at"].as_u64(), retracted_at: r["retracted_at"].as_u64() }))
        .collect::<Option<Vec<_>>>()?;
    Some(History { links, next: v["next"].as_str().map(str::to_string), exhausted: v["exhausted"].as_bool()? })
}

/// One page of a windowed link read (wire.md §The response envelope, `page`).
///
/// It is the `window` of a `window_ftt` answer, its members under the
/// wire's names. A read is drained by asking each next page past this one's
/// `next`, until a page answers `exhausted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPage {
    /// The links, in ascending address order strictly past the cursor.
    pub batch: Vec<String>,
    /// The cursor the next page is asked past.
    ///
    /// It is the batch's last address, or, where the batch is empty, the
    /// cursor this page was asked past: `None` at the start of a read.
    pub next: Option<String>,
    /// Whether the window is terminal: it holds fewer links than were asked.
    pub exhausted: bool,
}

/// Decodes a `page` answer — one window of a windowed link read.
///
/// `None` for a document that is no such answer, a batch entry that is no
/// address's text, or a window without its `exhausted`. `next` is the
/// answer's own member and never read off the batch: an empty window past a
/// cursor carries that cursor, and one at the start carries none.
pub fn link_page(v: &Value) -> Option<LinkPage> {
    if v["resp"].as_str() != Some("page") {
        return None;
    }
    let window = &v["window"];
    let batch = window["batch"].as_array()?.iter().map(|a| a.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()?;
    Some(LinkPage { batch, next: window["next"].as_str().map(str::to_string), exhausted: window["exhausted"].as_bool()? })
}

/// One row of an `edition_claims` answer (wire.md §The response envelope):
/// a claim of the edition class, its home the edition, the endset its `to`
/// denotes and whether the home has retracted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditionClaim {
    /// The claim link's address.
    pub claim: String,
    /// The edition the claim is homed in.
    pub home: String,
    /// The endset the claim's `to` denotes.
    pub to: Vec<LinkSpan>,
    /// `false` where the home has retracted it.
    pub active: bool,
}

/// Decodes an `edition_claims` answer's rows in the order served.
///
/// Empty for a document that is no such answer; a row missing a member is
/// dropped, save `active`, which an absent member leaves true.
pub fn edition_claims(v: &Value) -> Vec<EditionClaim> {
    if v["resp"].as_str() != Some("edition_claims") {
        return Vec::new();
    }
    v["claims"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let to = row["to"].as_array()?.iter().map(|s| Some(LinkSpan { start: s["start"].as_str()?.to_string(), width: s["width"].as_str()?.to_string() })).collect::<Option<Vec<_>>>()?;
            Some(EditionClaim { claim: row["claim"].as_str()?.to_string(), home: row["home"].as_str()?.to_string(), to, active: row["active"].as_bool().unwrap_or(true) })
        })
        .collect()
}

/// Returns a `delivery`'s first item as the one composite value a record is.
///
/// The value (wire.md §Content values) is an `atom` item's text, or an
/// `atom_hex` item's bytes. `None` for any other item — a `content` or
/// `hex` item is a run of per-byte values and never a record's text, a
/// `ref` a link position, a `withheld` item a value the reader may not read
/// — and for a document that is no delivery, holds no item, or whose
/// `atom_hex` does not decode.
pub(crate) fn first_atom(v: &Value) -> Option<Vec<u8>> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    let item = v["items"].as_array()?.first()?;
    if let Some(text) = item["atom"].as_str() {
        return Some(text.as_bytes().to_vec());
    }
    crate::hex::decode(item["atom_hex"].as_str()?)
}

/// One item of a `delivery`, as the wire types it (wire.md §Value encodings).
///
/// It comes before the search index's own typing: a `content` item's bytes
/// or a `hex` run's, an `atom`/`atom_hex` at one position, a `withheld` ispan
/// at its width with its origin, and an item kind this crate does not know,
/// kept at the width it carries by the wire's forward rule.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Delivered {
    /// One `content` item's UTF-8 bytes, or a `hex` run's bytes.
    ///
    /// The bytes are one per position.
    Text(Vec<u8>),
    /// An `atom` or `atom_hex`: one position, a composite value.
    Atom,
    /// A `withheld` ispan: `width` positions, the origin document's address.
    Withheld { origin: String, width: u64 },
    /// A kind this crate does not know, at the width it carries.
    ///
    /// The width is 1 where it carries none.
    Unknown { width: u64 },
}

/// Returns a `delivery`'s items in order with its `as_of`.
///
/// It is the feed consumer's read of a document's content (wire.md §The
/// response envelope), each item typed as [`Delivered`]; `None` for a
/// document that is no delivery or carries no `as_of`, or one whose `hex`
/// run or `withheld` item does not parse.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
pub(crate) fn delivery(v: &Value) -> Option<(Vec<Delivered>, u64)> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    let as_of = v["as_of"].as_u64()?;
    let mut items = Vec::new();
    for item in v["items"].as_array()? {
        let typed = if let Some(text) = item["content"].as_str() {
            Delivered::Text(text.as_bytes().to_vec())
        } else if let Some(hex) = item["hex"].as_str() {
            Delivered::Text(crate::hex::decode(hex)?)
        } else if item.get("atom").is_some() || item.get("atom_hex").is_some() {
            Delivered::Atom
        } else if let Some(w) = item.get("withheld") {
            let width = w["width"].as_str().and_then(|w| w.parse().ok())?;
            Delivered::Withheld { origin: w["origin"].as_str()?.to_string(), width }
        } else {
            let width = item["width"].as_str().and_then(|w| w.parse().ok()).unwrap_or(1);
            Delivered::Unknown { width }
        };
        items.push(typed);
    }
    Some((items, as_of))
}

/// Returns a `doc_metadata` entry's `published` bit (wire.md §Namespace).
///
/// The entry is one of a `doc_metadata` answer's ([`list_entries`]). `None`
/// for an entry without the bit — a refused document's among them.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
pub(crate) fn published(v: &Value) -> Option<bool> {
    v["published"].as_bool()
}

/// Returns a `universal_grants` answer's rows (wire.md §Grants).
///
/// Each covered prefix comes with the issuers who granted it, in the order
/// served; empty for a guest and for a document that is no such answer.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
pub(crate) fn universal_rows(v: &Value) -> Vec<(&str, Vec<&str>)> {
    v["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let prefix = row["prefix"].as_str()?;
            let issuers = row["issuers"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            Some((prefix, issuers))
        })
        .collect()
}

/// Returns the `(position, chain)` pair a `skep-head` record names.
///
/// It is read off the delivery of a head member's first atom (wire.md §The
/// other endpoints) — the pair an `H.k` names, re-read byte-equal at the
/// resume (`search.md` §5.4); `None` where the delivery holds no such
/// record.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
pub(crate) fn head_pair(v: &Value) -> Option<(u64, [u8; 32])> {
    let bytes = first_atom(v)?;
    let rec: Value = serde_json::from_slice(&bytes).ok()?;
    if rec["type"].as_str() != Some("skep-head") {
        return None;
    }
    Some((rec["position"].as_u64()?, rec["chain"].as_str().and_then(crate::hex::decode32)?))
}

/// One pair of a `compare` answer (wire.md §The response envelope).
///
/// It is a shared ispan of `width` positions at content ordinal `u1` in `d1`
/// and `u2` in `d2` — the jump's landing rule reads these (`search.md`
/// §3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Correspondence {
    /// The first operand's document.
    pub d1: String,
    /// The second operand's document.
    pub d2: String,
    /// The ispan's first content ordinal in `d1`.
    pub u1: u64,
    /// The ispan's first content ordinal in `d2`.
    pub u2: u64,
    /// The ispan's positions.
    pub width: u64,
}

/// Returns a `compare` answer's pairs, in the order served.
///
/// Each is over the content subspace; `None` for a document that is no such
/// answer, or one whose pair names another subspace or does not parse — the
/// landing rule reads a whole answer or none.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
pub(crate) fn compare_pairs(v: &Value) -> Option<Vec<Correspondence>> {
    if v["resp"].as_str() != Some("compare") {
        return None;
    }
    let ordinal = |p: &Value| -> Option<u64> {
        (p["subspace"].as_str() == Some("1")).then(|| p["ordinal"].as_str()?.parse().ok()).flatten()
    };
    v["pairs"]
        .as_array()?
        .iter()
        .map(|pair| {
            Some(Correspondence {
                d1: pair["d1"].as_str()?.to_string(),
                d2: pair["d2"].as_str()?.to_string(),
                u1: ordinal(&pair["u1"])?,
                u2: ordinal(&pair["u2"])?,
                width: pair["width"].as_str()?.parse().ok()?,
            })
        })
        .collect()
}

/// Returns a `delivery`'s items as the value at each position, in order.
///
/// The values follow wire.md §Value encodings: a `content` item's bytes one
/// per position, a `hex` run's likewise, an `atom` or `atom_hex` item the
/// one composite value at its position — the values a `publish` body
/// spells, and the value rule compares, one item a position. `None` for a
/// document that is no delivery, and for an item that is no value a caller
/// can spell: a `withheld` ispan, whose origin [`withheld_origin`] answers, a
/// `ref`, a hex that does not decode, a kind this crate does not know.
#[cfg_attr(not(feature = "merge"), allow(dead_code))]
pub(crate) fn delivery_values(v: &Value) -> Option<Vec<Vec<u8>>> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    let mut out = Vec::new();
    for item in v["items"].as_array()? {
        if let Some(text) = item["content"].as_str() {
            out.extend(text.bytes().map(|b| vec![b]));
        } else if let Some(hex) = item["hex"].as_str() {
            out.extend(crate::hex::decode(hex)?.into_iter().map(|b| vec![b]));
        } else if let Some(text) = item["atom"].as_str() {
            out.push(text.as_bytes().to_vec());
        } else if let Some(hex) = item["atom_hex"].as_str() {
            out.push(crate::hex::decode(hex)?);
        } else {
            return None;
        }
    }
    Some(out)
}

/// Returns an `i_delivery`'s items as the value at each position, in order.
///
/// The answer is `retrieve_i`'s, the read by identity: one item a position,
/// never coalesced (wire.md §The response envelope, `i_delivery`), each
/// value spelled as [`delivery_values`] spells one — a `content` or `hex`
/// item one byte, an `atom` or `atom_hex` item the one composite value —
/// and `None` in its place where the item's value is `null`, a position the
/// document never minted or a link position. `None` for a document that is
/// no `i_delivery`, and for an item that spells no one value: a per-byte
/// item of another length than one byte, a hex that does not decode, a kind
/// this crate does not know.
#[cfg_attr(not(feature = "merge"), allow(dead_code))]
pub(crate) fn i_delivery_values(v: &Value) -> Option<Vec<Option<Vec<u8>>>> {
    if v["resp"].as_str() != Some("i_delivery") {
        return None;
    }
    let mut out = Vec::new();
    for item in v["items"].as_array()? {
        let value = item.get("value")?;
        if value.is_null() {
            out.push(None);
            continue;
        }
        let one = if let Some(text) = value["content"].as_str() {
            Some(text.as_bytes().to_vec()).filter(|b| b.len() == 1)?
        } else if let Some(hex) = value["hex"].as_str() {
            Some(crate::hex::decode(hex)?).filter(|b| b.len() == 1)?
        } else if let Some(text) = value["atom"].as_str() {
            text.as_bytes().to_vec()
        } else {
            crate::hex::decode(value["atom_hex"].as_str()?)?
        };
        out.push(Some(one));
    }
    Some(out)
}

/// Returns a `delivery`'s atoms with the positions its items cover.
///
/// Each atom is the `atom` or `atom_hex` item's offset among those
/// positions, from 0, with its bytes; a `content` item's and a `hex` run's
/// bytes are counted, one position each, and kept nowhere (wire.md §Value
/// encodings). `None` where [`delivery_values`] answers `None`.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn delivery_atoms(v: &Value) -> Option<(u64, Vec<(u64, Vec<u8>)>)> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    let (mut covered, mut atoms) = (0u64, Vec::new());
    for item in v["items"].as_array()? {
        if let Some(text) = item["content"].as_str() {
            covered += text.len() as u64;
        } else if let Some(hex) = item["hex"].as_str() {
            covered += crate::hex::decode(hex)?.len() as u64;
        } else if let Some(text) = item["atom"].as_str() {
            atoms.push((covered, text.as_bytes().to_vec()));
            covered += 1;
        } else if let Some(hex) = item["atom_hex"].as_str() {
            atoms.push((covered, crate::hex::decode(hex)?));
            covered += 1;
        } else {
            return None;
        }
    }
    Some((covered, atoms))
}

/// Returns the origin of a `delivery`'s first `withheld` item.
///
/// The item is an ispan the reader may not read inside a document it may,
/// masked at the ispan's own position (wire.md §Value encodings; §The read
/// predicate: "a delivery masks per ispan"), and its origin is the document
/// the ispan was minted under. `None` for a document that is no delivery, or
/// one that holds no such item.
#[cfg_attr(not(feature = "merge"), allow(dead_code))]
pub(crate) fn withheld_origin(v: &Value) -> Option<&str> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    v["items"].as_array()?.iter().find_map(|item| item.get("withheld")?["origin"].as_str())
}

/// A `doc_metadata` answer's terms (wire.md §The response envelope).
///
/// They are the publication bit, the owner account, the shot terms a
/// member carries — `placed`, the positions the client's ispans cover,
/// `base_extent`, and `shot_base`, the base the shot recorded (skep #1111)
/// — `source`, the address a `version`- or `stage`-minted document was born
/// sharing (the member or bare document its snapshot took), with
/// `source_copied`, the count of it the copy took, a staged draft's
/// recorded base — `base`, the member or bare document its next publication
/// lands after, and `base_copied`, the extent the copy took of it (the
/// staging act, B3-S10) — the merge marker beside the base, `merge` — each
/// `None` where the address carries none — `own_count`, the address named's
/// own content count, and `arranged_at`, the position its text last changed
/// at.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Metadata {
    pub(crate) published: bool,
    pub(crate) owner: String,
    pub(crate) placed: Option<u64>,
    pub(crate) base_extent: Option<u64>,
    /// The base recorded for the shot that minted the address named.
    ///
    /// It is the member or memberless document the request named, which a
    /// daughter's address does not always name; `None` in the birth shape
    /// and where no shot minted the address.
    pub(crate) shot_base: Option<String>,
    /// The stretches of that base the shot's ispans replaced, each
    /// `(start, width, placed)`: `width` positions of the base from `start`
    /// on replaced by `placed` positions of the shot's own (wire.md §The
    /// response envelope, `doc_metadata`'s `stretches`). Empty where the
    /// board serves `null`: no shot minted the address, or its shot named
    /// its whole arrangement, whose `placed` positions lead the member. An
    /// entry that does not read ends the list there.
    pub(crate) stretches: Vec<(u64, u64, u64)>,
    /// How many shots that named a stretch list stand between the address
    /// named and the nearest base none minted (`doc_metadata`'s
    /// `chain_depth`): 0 for a member of a shot that named none; `None`
    /// where no shot minted the address, and at a board that serves none.
    pub(crate) chain_depth: Option<u64>,
    pub(crate) source: Option<String>,
    /// Beside `source`, the count of it the copy took at the mint.
    ///
    /// It stays fixed however the source has grown since; `None` exactly
    /// where `source` is.
    pub(crate) source_copied: Option<u64>,
    /// The draft base the board records for the address named: the member
    /// or bare document its next publication lands after, moved by each
    /// publication the draft renders and by each `set_arrangement` naming a
    /// base to record; `None` where the board records none.
    pub(crate) base: Option<String>,
    /// Beside `base`, the extent the draft's copy took of it.
    pub(crate) base_copied: Option<u64>,
    /// The merge the draft carries, the marker beside its base (wire.md
    /// §The response envelope, `doc_metadata`'s `merge`): set by a
    /// `set_arrangement` that names a base and a merge — stamped at its
    /// commit, or put back as it stood where the merge names its position —
    /// cleared by one naming a base and no merge and by the `publish` that
    /// moves the base; `None` where the draft carries none.
    pub(crate) merge: Option<MergeMarker>,
    /// The content count of the address named's own arrangement, never
    /// floated (wire.md §The response envelope, `doc_metadata`'s
    /// `own_count`): for a bare published document whose chain has a
    /// member, the count of the arrangement it held before its first
    /// version, which a draft begun before version 1 was copied from;
    /// `None` where the answer carries no such count, a board that serves
    /// none.
    pub(crate) own_count: Option<u64>,
    /// The position of the commit that minted the address named — a version
    /// member its own mint (wire.md §The response envelope, `doc_metadata`,
    /// "the age of the address named"); `None` where the board serves
    /// `null`, an address a build before the position map minted.
    pub(crate) at: Option<u64>,
    /// The position the address named's text last changed at.
    ///
    /// It is `doc_metadata`'s `arranged_at` (wire.md §The response
    /// envelope): the text a reader of the address named reads, the
    /// member's three forms kept apart.
    pub(crate) arranged_at: ArrangedAt,
}

/// A `doc_metadata` answer's `arranged_at`, as the board served it.
///
/// It is wire.md §The response envelope's member. The member absent and the
/// member `null` are two answers: a merge's fence holds a side unchanged by
/// its `arranged_at`, so an answer that carries none tells it nothing (the
/// `merge::reads` module's doc).
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArrangedAt {
    /// No such member: an older board, which keeps no such position.
    Unserved,
    /// `null`: a document never arranged since its mint, or one minted
    /// before the board kept the position.
    Unarranged,
    /// The position the text last changed at.
    At(u64),
}

impl ArrangedAt {
    /// Returns the position served, `None` where none is.
    #[cfg_attr(not(feature = "merge"), allow(dead_code))]
    pub(crate) fn position(self) -> Option<u64> {
        match self {
            ArrangedAt::At(q) => Some(q),
            ArrangedAt::Unserved | ArrangedAt::Unarranged => None,
        }
    }

    /// Returns the form `doc_metadata`'s `arranged_at` member spells.
    ///
    /// A member that is neither `null` nor a number reads as unserved.
    fn of(member: Option<&Value>) -> ArrangedAt {
        match member {
            Some(Value::Null) => ArrangedAt::Unarranged,
            Some(q) => q.as_u64().map_or(ArrangedAt::Unserved, ArrangedAt::At),
            None => ArrangedAt::Unserved,
        }
    }
}

/// The merge marker a draft carries (wire.md §The response envelope,
/// `doc_metadata`'s `merge`; the landing lane's R2).
///
/// It is the merge's sides by address, possibly empty — a daughter of the
/// trunk's chain, or a private draft at the draft-side form — the version
/// the merge was composed on and that version's content count as read at
/// the compose — what the base beside it records — and the position of the
/// commit that stamped the marker on the document. The board records it at
/// a `set_arrangement` naming a base and a merge, copies it to a draft
/// staged from the marked one — its `at` that stage's, the copy's own mint,
/// which marks no landing in the copy — puts one back as it stood, its `at`
/// kept, at a `set_arrangement` whose merge names that position (a
/// withdrawal's undo, the undo of a landing made over it; skep #870, #964),
/// and clears it at the draft's own `publish` and at a `set_arrangement`
/// naming a base and no merge (the withdrawal, an undo of a landing over no
/// marker). An embedder reads it off a `doc_metadata` entry through
/// [`merge_marker`]: the editor's shell, for the supersession claim its
/// publication carries and the re-open of a merge the draft already carries
/// (the merge bridge lane).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeMarker {
    /// The merge's sides by address, possibly empty.
    pub sides: Vec<String>,
    /// The trunk member the merge was composed on.
    pub head: String,
    /// The head's content count as read at the compose; `None` where the
    /// board serves none.
    pub head_copied: Option<u64>,
    /// The position of the commit that stamped the marker on the draft — a
    /// landing's, or the stage's that copied it — which a marker put back
    /// keeps; `None` where the board serves none.
    pub at: Option<u64>,
}

/// Returns the merge marker a `doc_metadata` entry carries.
///
/// The entry is one of a `doc_metadata` answer's ([`list_entries`]). It is
/// `None` for an entry that is no document's metadata — one without its
/// `published` bit, a refused document's among them; `Some(None)` where the
/// draft carries no marker, `merge` null or absent, or an object naming no
/// head; else `Some(Some(marker))`. The public read of the marker (the
/// merge bridge lane): the dial is the caller's, under its token or as a
/// guest, as every reader of this module leaves it.
pub fn merge_marker(v: &Value) -> Option<Option<MergeMarker>> {
    v["published"].as_bool()?;
    Some(marker_of(v))
}

/// Returns the marker a `doc_metadata` answer's `merge` member spells.
///
/// A feed row's `merge` reads alike, with no `head_copied` and an `at` only
/// where its write put a marker back (wire.md §The change feed). `None`
/// where the member is no object naming its head.
pub(crate) fn marker_of(v: &Value) -> Option<MergeMarker> {
    let m = v["merge"].as_object()?;
    Some(MergeMarker {
        sides: m.get("sides")?.as_array()?.iter().filter_map(|s| s.as_str().map(str::to_string)).collect(),
        head: m.get("head")?.as_str()?.to_string(),
        head_copied: m.get("head_copied").and_then(Value::as_str).and_then(natural),
        at: m.get("at").and_then(Value::as_u64),
    })
}

/// Decodes one entry of a `doc_metadata` answer ([`list_entries`]).
///
/// `None` for an entry without its owner or its `published` bit — a refused
/// document's among them. A `source`, a `shot_base` or a `base` that is
/// neither a string nor absent reads as absent: the merge checks the address
/// it names itself. A `merge` that is no object naming its head reads as
/// absent too ([`merge_marker`]).
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn metadata(v: &Value) -> Option<Metadata> {
    let count = |member: &str| v[member].as_str().and_then(natural);
    Some(Metadata {
        published: v["published"].as_bool()?,
        owner: v["owner"].as_str()?.to_string(),
        placed: count("placed"),
        base_extent: count("base_extent"),
        shot_base: v["shot_base"].as_str().map(str::to_string),
        stretches: v["stretches"]
            .as_array()
            .map(|list| {
                let term = |entry: &Value, member: &str| entry[member].as_str().and_then(natural);
                list.iter()
                    .map_while(|entry| Some((term(entry, "start")?, term(entry, "width")?, term(entry, "placed")?)))
                    .collect()
            })
            .unwrap_or_default(),
        chain_depth: v["chain_depth"].as_u64(),
        source: v["source"].as_str().map(str::to_string),
        source_copied: count("source_copied"),
        base: v["base"].as_str().map(str::to_string),
        base_copied: count("base_copied"),
        merge: marker_of(v),
        own_count: count("own_count"),
        at: v["at"].as_u64(),
        arranged_at: ArrangedAt::of(v.get("arranged_at")),
    })
}

/// One claim of an `in_claims` or `out_claims` answer.
///
/// It holds the claim's address, its `old`, its `new`, its home and whether
/// it is active (wire.md §The response envelope, `claims`).
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claim {
    pub(crate) claim: String,
    pub(crate) old: String,
    pub(crate) new: String,
    pub(crate) home: String,
    pub(crate) active: bool,
}

/// Returns a `claims` answer's rows in the order served.
///
/// Empty for a document that is no such answer, a row missing a member
/// dropped — save `active`, which an absent member leaves true.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn claims(v: &Value) -> Vec<Claim> {
    if v["resp"].as_str() != Some("claims") {
        return Vec::new();
    }
    v["claims"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            Some(Claim {
                claim: row["claim"].as_str()?.to_string(),
                old: row["old"].as_str()?.to_string(),
                new: row["new"].as_str()?.to_string(),
                home: row["home"].as_str()?.to_string(),
                active: row["active"].as_bool().unwrap_or(true),
            })
        })
        .collect()
}

/// Returns an answer's `as_of` (wire.md §The response envelope).
///
/// It is `None` where the document carries none.
#[cfg_attr(not(feature = "merge"), allow(dead_code))]
pub(crate) fn as_of(v: &Value) -> Option<u64> {
    v["as_of"].as_u64()
}

/// Returns how many content positions a `span_set` answer arranges.
///
/// The answer is `retrieve_doc_v_span_set`'s; the count is the width of its
/// span at the content subspace's first position, `1.1` — and 0 where no
/// content stands.
pub(crate) fn content_extent(v: &Value) -> u64 {
    v["set"]
        .as_array()
        .and_then(|s| s.iter().find(|x| x["start"].as_str() == Some("1.1")))
        .and_then(|s| s["width"].as_str()?.rsplit('.').next()?.parse().ok())
        .unwrap_or(0)
}

/// The most ispans one `image` answer carries — M8's ispan budget.
///
/// The budget is `MAX_IMAGE_ISPANS`: an image of more ispans is answered a page
/// of this many, under `image_page`, and where the rest begins
/// (wire.md §The response envelope). It is the board's one number for the
/// ispans a region resolves, so it is also the most ispans a region read's
/// spans may resolve before the board refuses the read `image_too_large`
/// (wire.md §Rejection codes): the publication cuts a region into parts by
/// it (`publication::RegionBound::BOARD`). The number alone is mirrored
/// here — the board's, stated in wire.md, and derived nowhere in this
/// crate — as the delivery budget is beside the feed consumer; a whole
/// image, read in pages, holds as many ispans as its document does.
pub(crate) const MAX_IMAGE_ISPANS: usize = 1 << 12;

/// How many times a paged read begins again at the head.
///
/// A page set is one state's: the board refuses the continuation of a draft
/// written since its page was read (`page_moved`), and the reader begins
/// again from its first page. Past this many restarts it stops reading at
/// the head and reads every page as of its last first page's `as_of`,
/// through `/op-at`, where a state does not move ([`in_one_state`]).
///
/// The form is a count because the two reads cost by different things. A
/// restart re-reads the live image: 13 ms for the 16 pages of a draft of
/// 65,536 ispans, measured in process. The read at a position costs one
/// reconstruction, by the position's distance above its base and not by the
/// draft: 29 ms a commit above a base the board holds and 10.6 s a
/// checkpoint cadence above it, measured the same way over a world of three
/// documents — a board's is larger — and it holds one of the board's two
/// reconstruction permits for as long. So the position read is from twice
/// to eight hundred times a restart and never the cheaper, and a reader
/// leaves the head only where restarts stop helping: a draft that moves
/// under this many readings in a row, each a few round trips long, is being
/// written faster than it can be read, and no further restart is likelier
/// to land. Three keeps what an unlucky reader loses first to four live
/// readings, tens of milliseconds, a small part of the reconstruction that
/// follows.
pub const PAGE_RESTARTS: u32 = 3;

/// One ispan of an `image` answer.
///
/// It holds `width` content I-addresses from `first` — each the ispan's
/// `prefix` and one ordinal — arranged from V-ordinal `ordinal` on, in
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageIspan {
    /// The I-addresses' components before their last.
    pub prefix: String,
    /// The first I-address's last component.
    pub first: u64,
    /// The I-addresses the ispan holds.
    pub width: u64,
    /// The V-ordinal the ispan's first I-address is arranged at.
    pub ordinal: u64,
}

/// Returns an `image` answer's I-map over content ordinals `1 ..= extent`.
///
/// The map is the answer's ispans in V order — AUTH-2.114's I→V inversion, the
/// deposit's read-back and the admitted read alike; [`ordinal_of`] answers
/// an I-address's V-ordinal off it. `None` for a document that is no `ispans`
/// answer — a short page among them, `image_page`, which carries no `ispans`
/// and is never read as the image it begins — an ispan that does not parse, an
/// ispan whose last I-address passes the range, or widths that arrange more
/// positions than the extent asked: one unreadable ispan would shift every
/// ordinal after it onto another position's bytes, so the map is whole or
/// absent, and its size is the ispans' whatever widths the board names. It
/// holds as many ispans as the answer does: one the board gave whole, at
/// most its ispan budget, or an image [`paged_image`] read in pages, as many
/// as its document arranges. Both readers reach a record's bytes through
/// the arrangement and never by identity (`retrieve_i`): an atom a later
/// edit un-arranged must fail the read-back (AUTH-2.115).
pub(crate) fn image_ispans(v: &Value, extent: u64) -> Option<Vec<ImageIspan>> {
    if v["resp"].as_str() != Some("ispans") {
        return None;
    }
    let ispans = v["ispans"].as_array()?;
    let mut arranged: u64 = 0;
    let mut out = Vec::with_capacity(ispans.len());
    for ispan in ispans {
        let (prefix, last) = ispan["i_start"].as_str()?.rsplit_once('.')?;
        let first = natural(last)?;
        let width = natural(ispan["width"].as_str()?)?;
        // The ispan's last I-address, `first + width - 1`, within the range.
        first.checked_add(width.saturating_sub(1))?;
        let ordinal = arranged.checked_add(1)?;
        arranged = arranged.checked_add(width).filter(|a| *a <= extent)?;
        out.push(ImageIspan { prefix: prefix.to_string(), first, width, ordinal });
    }
    Some(out)
}

/// A document's whole image: every ispan it arranges, in V order.
///
/// Its invariant, kept by `Image::tiled`, the one constructor of every image
/// but the empty one — [`whole_image`] decodes a board's answer through it,
/// and `history::mapped_image` maps an image through it: the ispans tile the
/// content positions from 1 with no gap — each ispan's `ordinal` one past the
/// positions before it — none holds no address, the last I-address of each
/// lies within `u64`, and the positions together are [`Image::extent`],
/// below `u64::MAX`, so the position one past an ispan's last is a `u64` too.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Image {
    /// The ispans, in V order.
    ispans: Vec<ImageIspan>,
    /// How many content positions they arrange.
    extent: u64,
}

impl Image {
    /// Returns the image of `pieces`, in V order, each an ispan's I-address
    /// prefix, its first I-address's last component and its width.
    ///
    /// Each ispan's `ordinal` is the image's own, one past the positions
    /// before it from 1, so no caller names one. `None` where a piece holds
    /// no address, where a piece's last I-address passes `u64`, or where the
    /// positions together reach `u64::MAX`: the type's invariant, held here.
    pub(crate) fn tiled(pieces: impl IntoIterator<Item = (String, u64, u64)>) -> Option<Image> {
        let (mut ispans, mut extent) = (Vec::new(), 0u64);
        for (prefix, first, width) in pieces {
            first.checked_add(width.checked_sub(1)?)?;
            // `extent` stays below `u64::MAX`, so the next ordinal is a `u64`.
            let ordinal = extent + 1;
            extent = extent.checked_add(width).filter(|extent| *extent < u64::MAX)?;
            ispans.push(ImageIspan { prefix, first, width, ordinal });
        }
        Some(Image { ispans, extent })
    }

    /// Returns the ispans, in V order.
    pub fn ispans(&self) -> &[ImageIspan] {
        &self.ispans
    }

    /// Returns how many content positions the document arranges.
    pub fn extent(&self) -> u64 {
        self.extent
    }
}

/// Decodes an `image` answer read over a document's whole content.
///
/// The answer is of an `image` whose region reaches from the first content
/// ordinal past every position the document arranges, which the board clips
/// to the arrangement; its ispans come in V order, an ispan the document places
/// twice standing twice (wire.md §The response envelope, `ispans`). `None` for
/// a document that is no `ispans` answer — a short page, `image_page`, among
/// them — an ispan that does not parse, or ispans whose I-addresses pass `u64`
/// or whose positions reach `u64::MAX`: the image is whole or absent, never
/// a part read as the whole (SP-14). An image past the board's ispan budget
/// is read whole by [`paged_image`], whose answer this decodes.
pub fn whole_image(v: &Value) -> Option<Image> {
    let ispans = image_ispans(v, u64::MAX - 1)?;
    Image::tiled(
        ispans.into_iter().filter(|ispan| ispan.width > 0).map(|ispan| (ispan.prefix, ispan.first, ispan.width)),
    )
}

/// One pass over an image's pages: what its frames answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Pass {
    /// The read's answer.
    ///
    /// It is the image whole as one document of `resp` `ispans` — the board's
    /// own where the image fit one answer, else the pages' ispans in order
    /// under `ispans` with the first page's `as_of` — or, where a frame answered neither a
    /// page nor an image, that frame's document as the board gave it: a
    /// rejection, or a shape this client does not read. The caller reads
    /// it as it reads any `image` answer.
    Answered(Value),
    /// A continuation was refused `page_moved`: the draft changed.
    ///
    /// The pages read are of a state the draft has left and are no image.
    Moved {
        /// The board's rejection, whole.
        refusal: Value,
        /// The first page's `as_of`, where it carried one.
        as_of: Option<u64>,
    },
}

/// Reads one pass over the pages of the `image` frame `first`.
///
/// `send` dials one frame and answers its document. The first frame's
/// answer is the read's where it is no short page. A short page —
/// `resp` `image_page`, at most the ispan budget of ispans under `ispans`,
/// and `next` naming where the rest begins — is followed: the continuation
/// ([`frames::image_continued`]) sends `next` back whole, until a frame
/// answers the last page, whose `resp` is `ispans`. The pages' ispans then
/// stand in order in one document of `resp` `ispans`, each whole, no page
/// having cut an ispan; its
/// `as_of` is the first page's, the position the read began at.
///
/// A page that is not the wire's — no ispan or more than the budget, a
/// go-on naming no ordinal inside the span past where the page began, a
/// first frame of more than one span — ends the pass with that page's
/// document for its answer, which no reader takes for an image: a part is
/// never read as the whole (SP-14).
///
/// # Errors
///
/// `send`'s, as they stand.
pub fn image_pass<E>(first: &Value, mut send: impl FnMut(&Value) -> Result<Value, E>) -> Result<Pass, E> {
    let mut answer = send(first)?;
    if answer["resp"].as_str() != Some("image_page") {
        return Ok(Pass::Answered(answer));
    }
    let as_of = answer["as_of"].as_u64();
    let (mut frame, mut ispans) = (first.clone(), Vec::new());
    loop {
        let page = answer["ispans"].as_array().filter(|page| (1..=MAX_IMAGE_ISPANS).contains(&page.len()));
        let next = page.and_then(|_| frames::image_continued(&frame, &answer["next"]));
        let (Some(page), Some(next)) = (page, next) else { return Ok(Pass::Answered(answer)) };
        ispans.extend(page.iter().cloned());
        frame = next;
        answer = send(&frame)?;
        match answer["resp"].as_str() {
            Some("image_page") => {}
            Some("ispans") => {
                let Some(last) = answer["ispans"].as_array() else { return Ok(Pass::Answered(answer)) };
                ispans.extend(last.iter().cloned());
                return Ok(Pass::Answered(json!({"resp": "ispans", "ispans": ispans, "as_of": as_of})));
            }
            _ if Rejection::of(&answer).is_some_and(|r| r.key() == "page_moved") => {
                return Ok(Pass::Moved { refusal: answer, as_of });
            }
            _ => return Ok(Pass::Answered(answer)),
        }
    }
}

/// Runs `pass` until its pages are one state's, and answers them.
///
/// `pass(None)` reads where the reader reads — the head, or the position
/// its act names — and `pass(Some(at))` reads every frame as of `at`,
/// through `/op-at`. A pass refused `page_moved` is begun again, at most
/// [`PAGE_RESTARTS`] times; past them the read is made once more as of the
/// last pass's first page, a position the draft stood at and can no longer
/// move under, and that state is answered whole. The one loop every paged
/// read runs, whatever it reads beside its pages: a pass that reads an
/// extent before its image reads both again, and at the position reads
/// both there.
///
/// Where the last pass's first page named no position, or the pass at the
/// position is itself refused, the answer is the board's `page_moved`
/// rejection, for the caller to refuse as it refuses any.
///
/// # Errors
///
/// `pass`'s, as they stand.
pub fn in_one_state<E>(mut pass: impl FnMut(Option<u64>) -> Result<Pass, E>) -> Result<Value, E> {
    let mut restarts = 0;
    loop {
        match pass(None)? {
            Pass::Answered(answer) => return Ok(answer),
            Pass::Moved { .. } if restarts < PAGE_RESTARTS => restarts += 1,
            Pass::Moved { refusal, as_of: None } => return Ok(refusal),
            Pass::Moved { as_of: Some(at), .. } => {
                return Ok(match pass(Some(at))? {
                    Pass::Answered(answer) => answer,
                    Pass::Moved { refusal, .. } => refusal,
                });
            }
        }
    }
}

/// Reads the image the frame `first` asks for whole, as one state.
///
/// `first` is an `image` frame of one span ([`frames::image`],
/// [`frames::image_own`]); `send(frame, at)` dials one frame, at the head
/// where `at` is `None` and as of the position otherwise. An image within
/// the board's ispan budget is one frame and its answer; one past it is
/// ⌈ispans ÷ 4,096⌉ frames, each answered ([`image_pass`]), begun again where
/// the board refuses a moved draft's continuation and past
/// [`PAGE_RESTARTS`] read at one position ([`in_one_state`]).
///
/// The answer is the read's one document ([`Pass::Answered`]): an `ispans`
/// document holding the whole image, which `image_ispans` and [`whole_image`]
/// decode, or the board's own where it answered no image.
///
/// # Errors
///
/// `send`'s, as they stand.
pub fn paged_image<E>(first: &Value, mut send: impl FnMut(&Value, Option<u64>) -> Result<Value, E>) -> Result<Value, E> {
    in_one_state(|at| image_pass(first, |frame| send(frame, at)))
}

/// Reads an image whole over `board` under `token`: [`Board::op`]'s answer.
///
/// It is [`paged_image`] with the board's own two dials, `op` at the head
/// and `op_at` at a position, and answers as `op` does: the document — the
/// whole image, or the board's own answer where it gave no image — or the
/// death signal, at whichever frame it rode.
///
/// # Errors
///
/// [`Board::op`]'s and [`Board::op_at`]'s; and where the read went to a
/// position and the board refused it there — every reconstruction permit
/// in use, the position reclaimed, past the head or inside a commit — the
/// transport's refusal, [`Halt::Refused`], under the board's own name for
/// it.
pub fn whole_image_read(board: &Board, token: Option<&Token>, first: &Value) -> Result<Answer, Halt> {
    /// Why a frame gave no document: the death signal, or a halt.
    enum Stop {
        Closed,
        Halt(Halt),
    }
    let read = paged_image(first, |frame, at| match at {
        None => match board.op(token, frame).map_err(Stop::Halt)? {
            Answer::Document(v) => Ok(v),
            Answer::Closed => Err(Stop::Closed),
        },
        Some(at) => match at_document(board.op_at(token, at, frame).map_err(Stop::Halt)?) {
            Ok(Some(v)) => Ok(v),
            Ok(None) => Err(Stop::Closed),
            Err(refused) => Err(Stop::Halt(Halt::Refused(refused))),
        },
    });
    match read {
        Ok(v) => Ok(Answer::Document(v)),
        Err(Stop::Closed) => Ok(Answer::Closed),
        Err(Stop::Halt(halt)) => Err(halt),
    }
}

/// Returns the document a read at a position answered, `None` for the
/// death signal.
///
/// # Errors
///
/// The board's refusal of the position, under its own name and status and
/// with the member it carries (wire.md §Reading history): `503
/// history_busy`, `410 history_reclaimed` with `floor`, `400 beyond_head`
/// with `head`, `400 not_a_position` with `nearest`.
pub(crate) fn at_document(answer: AtAnswer) -> Result<Option<Value>, Refused> {
    let refused = |status: u16, error: &str, member: &str, value: Option<u64>| {
        let mut body = json!({"error": error});
        if let Some(value) = value {
            body[member] = json!(value);
        }
        Refused { status, code: error.to_string(), detail: None, op: None, body }
    };
    match answer {
        AtAnswer::Document(v) => Ok(Some(v)),
        AtAnswer::Closed => Ok(None),
        AtAnswer::Busy => Err(refused(503, "history_busy", "", None)),
        AtAnswer::HistoryReclaimed { floor } => Err(refused(410, "history_reclaimed", "floor", floor)),
        AtAnswer::BeyondHead { head } => Err(refused(400, "beyond_head", "head", head)),
        AtAnswer::NotAPosition { nearest } => Err(refused(400, "not_a_position", "nearest", nearest)),
    }
}

/// Returns the V-ordinal `atom` is arranged at among `ispans`, in V order.
///
/// The first ispan holding it answers; `None` where no ispan does.
pub(crate) fn ordinal_of(ispans: &[ImageIspan], atom: &str) -> Option<u64> {
    let (prefix, last) = atom.rsplit_once('.')?;
    let n = natural(last)?;
    ispans.iter()
        .find(|r| r.prefix == prefix && r.first <= n && n - r.first < r.width)
        .and_then(|r| r.ordinal.checked_add(n - r.first))
}

/// Parses a natural in its one spelling.
///
/// The spelling is decimal digits, no sign, no leading zero. The value must
/// lie within `u64`; any other text is `None`.
fn natural(text: &str) -> Option<u64> {
    let canonical = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

/// A board's `image` answered in pages, for this crate's unit tests.
///
/// One document's ispans served as the wire serves them — the page that fits
/// under `image_page` with its go-on, a continuation from the go-on's
/// place, a moved draft's continuation refused — so a suite pins what a
/// reader sends, page by page, with no daemon.
#[cfg(test)]
pub(crate) mod paging {
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::Mutex;

    use serde_json::{json, Value};

    use super::MAX_IMAGE_ISPANS;

    /// One `image` frame a [`Paged`] board served: the position it was read
    /// at, `None` the head; its span's first ordinal and width; and whether
    /// it carried a go-on.
    pub(crate) type Served = (Option<u64>, u64, u64, bool);

    /// A document of many ispans, read through `image`.
    pub(crate) struct Paged {
        /// The document.
        pub(crate) doc: String,
        /// Its ispans in V order, each its first I-address and its width.
        pub(crate) ispans: Vec<(String, u64)>,
        /// The position the next read at the head is answered at.
        head: AtomicU64,
        /// The continuations at the head yet to be refused `page_moved`.
        moved: AtomicU32,
        /// Every `image` frame served, in order.
        served: Mutex<Vec<Served>>,
    }

    impl Paged {
        /// Returns `doc` holding `count` ispans of one position each, none
        /// I-adjacent to the next, its head at position 100.
        pub(crate) fn of(doc: &str, count: u64) -> Paged {
            let ispans = (1..=count).map(|k| (format!("{doc}.0.1.{}", 2 * k), 1)).collect();
            Paged { doc: doc.to_string(), ispans, head: AtomicU64::new(100), moved: AtomicU32::new(0), served: Mutex::new(Vec::new()) }
        }

        /// Refuses the next `continuations` continuations at the head
        /// `page_moved`, as a draft written between two pages does.
        pub(crate) fn moving(self, continuations: u32) -> Paged {
            self.moved.store(continuations, Ordering::Relaxed);
            self
        }

        /// Returns the ispans as an `ispans` answer's would be.
        pub(crate) fn wire_ispans(&self) -> Vec<Value> {
            self.ispans.iter().map(|(i_start, width)| json!({"i_start": i_start, "width": width.to_string()})).collect()
        }

        /// Returns every `image` frame served so far, in order.
        pub(crate) fn served(&self) -> Vec<Served> {
            self.served.lock().expect("no poisoning").clone()
        }

        /// Answers the `image` frame `frame`, at the head or as of `at`.
        ///
        /// Each answer at the head stands one position past the last; one
        /// as of `at` stands at `at`.
        pub(crate) fn answer(&self, frame: &Value, at: Option<u64>) -> Value {
            let part = |member: &str, prefix: &str| -> u64 { frame["region"][0][member].as_str().and_then(|s| s.strip_prefix(prefix)).and_then(|n| n.parse().ok()).expect("a content span") };
            let (from, width) = (part("start", "1."), part("width", "0."));
            let continued = !frame["cur"].is_null();
            self.served.lock().expect("no poisoning").push((at, from, width, continued));
            let as_of = at.unwrap_or_else(|| self.head.fetch_add(1, Ordering::Relaxed));
            let refused = continued && at.is_none() && self.moved.try_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(1)).is_ok();
            if refused {
                return json!({"resp": "rejected", "code": "page_moved", "disposition": "permanent", "op": "image", "site": {"addr": self.doc}});
            }
            if continued {
                assert_eq!(frame["cur"]["at"], from.to_string(), "a continuation begins where its go-on says: {frame}");
                assert_eq!(frame["cur"]["surface"], self.doc, "and sends the go-on back whole: {frame}");
            }
            // The ispans the span resolves: each ispan one V-position wide here
            // or wider, clipped to the span's positions.
            let (mut v, mut resolved) = (1u64, Vec::new());
            for (i_start, ispan_width) in &self.ispans {
                let (lo, hi) = (v.max(from), (v + ispan_width).min(from.saturating_add(width)));
                if lo < hi {
                    let (prefix, first) = i_start.rsplit_once('.').expect("an I-address");
                    let first: u64 = first.parse().expect("an ordinal");
                    resolved.push((lo, hi - lo, json!({"i_start": format!("{prefix}.{}", first + (lo - v)), "width": (hi - lo).to_string()})));
                }
                v += ispan_width;
            }
            if resolved.len() <= MAX_IMAGE_ISPANS {
                let ispans: Vec<Value> = resolved.into_iter().map(|(_, _, ispan)| ispan).collect();
                return json!({"resp": "ispans", "as_of": as_of, "ispans": ispans});
            }
            resolved.truncate(MAX_IMAGE_ISPANS);
            let reach = resolved.last().map_or(from, |(lo, w, _)| lo + w);
            let page: Vec<Value> = resolved.into_iter().map(|(_, _, ispan)| ispan).collect();
            json!({"resp": "image_page", "as_of": as_of, "ispans": page, "next": {"at": reach.to_string(), "surface": self.doc, "arranged_at": 7}})
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// wire.md's own example answers, decoded.
    ///
    /// They are the `addrs` of a discovery, the slots of a `read_link`
    /// entry, the extent of a `span_set`; and, each the line under its
    /// `<!-- wire: response … -->` marker in §The response envelope, the
    /// `link_value` example's entry with its age and the null form, the
    /// `homes` example, the `links` window, the `page` window, the
    /// `edition_claims` row, the `doc_metadata` example entry's `at`, and
    /// the `line_numbers` example with its masked twin.
    #[test]
    fn the_reads_decode_the_wires_own_examples() {
        assert_eq!(addrs(&json!({"addrs":["1.0.1.0.1.0.2.1"],"as_of":9,"resp":"addrs"})), ["1.0.1.0.1.0.2.1"]);
        assert!(addrs(&json!({"as_of":9,"n":2,"resp":"count"})).is_empty());
        let link = json!({"as_of":9,"links":[{"at":null,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]},"time":null,"time_from":null}],"resp":"link_value"});
        let entry = sole_entry(&link).expect("a list of one");
        assert_eq!((link_from(entry), link_to(entry)), (Some("1.0.1.0.1.0.1.1"), Some("1.0.1.0.64.0.1.1")));
        assert_eq!(link_to(&json!({"at":null,"link":null,"time":null,"time_from":null})), None);
        assert_eq!(content_extent(&json!({"as_of":9,"resp":"span_set","set":[{"start":"1.1","width":"0.5"}]})), 5);
        assert_eq!(content_extent(&json!({"as_of":9,"resp":"span_set","set":[]})), 0);
        // `<!-- wire: response link_value -->`: the three slots as spans with the age.
        let aged = json!({"as_of":9,"links":[{"at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]},"time":1786838400047u64,"time_from":"feed"}],"resp":"link_value"});
        let value = link_value(sole_entry(&aged).expect("a list of one")).expect("a link_value entry").expect("a link");
        assert_eq!((value.from.len(), value.to.len(), value.ty.len(), value.at), (1, 1, 1, Some(7)));
        assert_eq!((value.from[0].count(), value.to[0].count(), value.ty[0].is_unit()), (Some(5), Some(6), true));
        assert_eq!(value.type_address(), Some("1.0.1.0.65.0.1.1"));
        assert!(value.typed_exactly("1.0.1.0.65.0.1.1") && !value.typed_exactly("1.0.1.0.65.0.1"));
        // `<!-- wire: response link_value_null -->`: the absent address's answer.
        assert_eq!(link_value(&json!({"at":null,"link":null,"time":null,"time_from":null})), Some(None));
        assert_eq!(list_entries(&json!({"as_of":9,"n":2,"resp":"count"})), None, "no list answer");
        // `<!-- wire: response homes -->`.
        let (rows, exhausted) = homes(&json!({"as_of":9,"exhausted":true,"homes":[{"home":"1.0.1.0.1","n":2},{"home":"1.0.1.0.64","n":1}],"resp":"homes"})).expect("a homes answer");
        assert_eq!((rows, exhausted), (vec![HomeCount { home: "1.0.1.0.1".into(), n: 2 }, HomeCount { home: "1.0.1.0.64".into(), n: 1 }], true));
        // `<!-- wire: response links -->`: an active link beside one retracted at 8.
        let window = history(&json!({"as_of":9,"exhausted":false,"links":[{"a":"1.0.1.0.1.0.2.1","at":5,"retracted_at":null},{"a":"1.0.1.0.1.0.2.2","at":6,"retracted_at":8}],"next":"1.0.1.0.1.0.2.2","resp":"links"})).expect("a links answer");
        assert_eq!(window.links, vec![HistoryRow { a: "1.0.1.0.1.0.2.1".into(), at: Some(5), retracted_at: None }, HistoryRow { a: "1.0.1.0.1.0.2.2".into(), at: Some(6), retracted_at: Some(8) }]);
        assert_eq!((window.next.as_deref(), window.exhausted), (Some("1.0.1.0.1.0.2.2"), false));
        // `<!-- wire: response page -->`; an empty window keeps its cursor.
        let page = link_page(&json!({"as_of":9,"resp":"page","window":{"batch":["1.0.1.0.1.0.2.1"],"exhausted":true,"next":"1.0.1.0.1.0.2.1"}})).expect("a page answer");
        assert_eq!(page, LinkPage { batch: vec!["1.0.1.0.1.0.2.1".into()], next: Some("1.0.1.0.1.0.2.1".into()), exhausted: true });
        let paged = |window: Value| link_page(&json!({"as_of":9,"resp":"page","window":window}));
        assert_eq!(paged(json!({"batch":[],"exhausted":true,"next":null})), Some(LinkPage { batch: Vec::new(), next: None, exhausted: true }), "an empty window at the start");
        assert_eq!(paged(json!({"batch":[],"exhausted":true,"next":"1.0.1.0.1.0.2.9"})).and_then(|p| p.next).as_deref(), Some("1.0.1.0.1.0.2.9"), "an empty window past a cursor");
        assert_eq!(paged(json!({"batch":["1.0.1.0.1.0.2.1"],"exhausted":false,"next":null})).map(|p| p.next), Some(None), "`next` is the answer's own member");
        assert_eq!((paged(json!({"batch":[],"next":null})), link_page(&json!({"as_of":9,"n":2,"resp":"count"}))), (None, None), "no `exhausted`; no page answer");
        // `<!-- wire: response edition_claims -->`.
        let claims = edition_claims(&json!({"as_of":9,"claims":[{"active":true,"claim":"1.0.1.0.67.0.2.1","home":"1.0.1.0.67","to":[{"start":"1.0.1.0.1","width":"0.0.0.0.1"}]}],"resp":"edition_claims"}));
        assert_eq!(claims, vec![EditionClaim { claim: "1.0.1.0.67.0.2.1".into(), home: "1.0.1.0.67".into(), to: vec![LinkSpan { start: "1.0.1.0.1".into(), width: "0.0.0.0.1".into() }], active: true }]);
        assert!(claims[0].to[0].is_unit(), "a unit span at the document");
        // `<!-- wire: response doc_metadata -->`: the member's own mint at 7,
        // its shot made against the memberless document.
        let answer = json!({"as_of":9,"docs":[{"arranged_at":7,"at":7,"base":null,"base_copied":null,"base_extent":"3","birth":"1.0.1.0.1.1","birth_extent":"5","doc":"1.0.1.0.1","merge":null,"own_count":"5","owner":"1.0.1","placed":"5","published":true,"shot_base":"1.0.1.0.1","source":null,"source_copied":null,"time":1786838400047u64,"time_from":"feed"}],"resp":"doc_metadata"});
        let meta = metadata(sole_entry(&answer).expect("a list of one")).expect("a doc_metadata entry");
        assert_eq!((meta.at, meta.placed, meta.base_extent, meta.published, meta.owner.as_str()), (Some(7), Some(5), Some(3), true, "1.0.1"));
        assert_eq!(meta.arranged_at, ArrangedAt::At(7), "the shot's own arrangement");
        assert_eq!(meta.shot_base.as_deref(), Some("1.0.1.0.1"), "the shot's recorded base");
        assert_eq!(meta.own_count, Some(5), "the member's own count");
        assert_eq!(
            (meta.base, meta.base_copied, meta.source, meta.source_copied),
            (None, None, None, None),
            "a member records no base"
        );
        // `<!-- wire: response doc_metadata_unborn -->`: a staged draft, its
        // base the member copied and `base_copied` what the copy took, its
        // `source_copied` the same five.
        let staged = metadata(&json!({"arranged_at":8,"at":8,"base":"1.0.1.0.1.1","base_copied":"5","base_extent":null,"birth":null,"birth_extent":null,"doc":"1.0.1.0.64","merge":null,"own_count":"5","owner":"1.0.1","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","time":1786838400052u64,"time_from":"anchor"})).expect("a doc_metadata entry");
        assert_eq!((staged.base.as_deref(), staged.base_copied, staged.source.as_deref(), staged.placed), (Some("1.0.1.0.1.1"), Some(5), Some("1.0.1.0.1.1"), None));
        assert_eq!((staged.source_copied, staged.shot_base), (Some(5), None), "the copy's count; no shot minted it");
        assert_eq!(staged.arranged_at, ArrangedAt::At(8), "arranged last by the stage that minted it");
        // `<!-- wire: response doc_metadata_fork -->`: a fork minted before
        // the position map, its `arranged_at` `null`; an older board's
        // entry, carrying no such member, is another answer, though
        // neither serves a position (the mutant that reads the two alike
        // lets a merge's fence pass over a board that keeps no position).
        let mut fork = json!({"arranged_at":null,"at":null,"base":null,"base_copied":null,"base_extent":null,"birth":null,"birth_extent":null,"doc":"1.0.2.0.1","merge":null,"own_count":"5","owner":"1.0.2","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","time":null,"time_from":null});
        let never = metadata(&fork).expect("a doc_metadata entry").arranged_at;
        assert_eq!((never, never.position()), (ArrangedAt::Unarranged, None), "never arranged since its mint");
        fork.as_object_mut().expect("an object").remove("arranged_at");
        let unserved = metadata(&fork).expect("a doc_metadata entry").arranged_at;
        assert_eq!((unserved, unserved.position()), (ArrangedAt::Unserved, None), "no member served");
        // An entry without `own_count` — a board that serves no such count —
        // reads it as `None`, and everything else as before.
        let mut older = json!({"at":8,"base":"1.0.1.0.1.1","base_copied":"5","base_extent":null,"birth":null,"birth_extent":null,"doc":"1.0.1.0.64","merge":null,"own_count":"5","owner":"1.0.1","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","time":1786838400052u64,"time_from":"anchor"});
        let served = metadata(&older).expect("a doc_metadata entry");
        older.as_object_mut().expect("an object").remove("own_count");
        let older = metadata(&older).expect("a doc_metadata entry without the member");
        assert_eq!(older.own_count, None, "no count served");
        assert_eq!(
            Metadata { own_count: Some(5), ..older },
            served,
            "the member is the only difference"
        );
        // `<!-- wire: response line_numbers -->` and `line_numbers_masked`:
        // a line, a start beside a line that names none, the count.
        let numbered = |masked: bool| json!({"as_of":9,"count":{"masked":masked,"n":"2"},"lines":[{"masked":masked,"start":{"ordinal":"3","subspace":"1"}},null],"positions":[{"line":"2","masked":masked}],"resp":"line_numbers"});
        for masked in [false, true] {
            let numbers = line_numbers(&numbered(masked)).expect("a line_numbers answer");
            assert_eq!(numbers, LineNumbers { positions: vec![Flagged { number: 2, masked }], lines: vec![Some(Flagged { number: 3, masked }), None], count: Flagged { number: 2, masked } });
        }
        assert_eq!(line_numbers(&json!({"as_of":9,"n":2,"resp":"count"})), None, "no line_numbers answer");
        let mut in_links = numbered(false);
        in_links["lines"][0]["start"]["subspace"] = json!("2");
        assert_eq!(line_numbers(&in_links), None, "a start outside the content subspace is no line's");
        let mut unflagged = numbered(false);
        unflagged["count"].as_object_mut().expect("the count").remove("masked");
        assert_eq!(line_numbers(&unflagged), None, "a number without its flag");
    }

    /// A record's value is a delivery's composite item, `atom` or `atom_hex`.
    ///
    /// It is never a run of per-byte values, whatever it spells.
    #[test]
    fn the_first_atom_is_a_composite_value_and_never_an_ispan() {
        assert_eq!(first_atom(&json!({"as_of":9,"items":[{"content":"hi"},{"atom":"chunk"}],"resp":"delivery"})), None, "a run is first");
        assert_eq!(first_atom(&json!({"as_of":9,"items":[{"atom":"chunk"}],"resp":"delivery"})).as_deref(), Some(&b"chunk"[..]));
        assert_eq!(first_atom(&json!({"as_of":9,"items":[{"atom_hex":"00ff"}],"resp":"delivery"})).as_deref(), Some(&[0x00, 0xff][..]));
        assert_eq!(first_atom(&json!({"as_of":9,"items":[{"ref":"1.0.1.0.1.0.2.1"}],"resp":"delivery"})), None);
        assert_eq!(first_atom(&json!({"code":"withheld","op":"retrieve_v","resp":"rejected"})), None);
    }

    /// A delivery's atoms are its composite items at their offsets.
    ///
    /// An ispan's bytes count one position each and are kept nowhere; a
    /// `withheld` ispan or a `ref` spells no atom list, as it spells no values.
    #[test]
    fn a_deliverys_atoms_are_its_composite_items_at_their_offsets() {
        let items = json!({"as_of":9,"items":[{"content":"hi"},{"atom":"chunk"},{"hex":"00ff"},{"atom_hex":"01"}],"resp":"delivery"});
        assert_eq!(delivery_atoms(&items), Some((6, vec![(2, b"chunk".to_vec()), (5, vec![0x01])])));
        assert_eq!(delivery_atoms(&json!({"as_of":9,"items":[{"content":"plain"}],"resp":"delivery"})), Some((5, vec![])));
        assert_eq!(delivery_atoms(&json!({"as_of":9,"items":[{"ref":"1.0.1.0.1.0.2.1"}],"resp":"delivery"})), None);
        assert_eq!(delivery_atoms(&json!({"code":"withheld","op":"retrieve_v","resp":"rejected"})), None);
    }

    /// A `withheld` item spells no value, and its origin is read off it.
    ///
    /// The examples are wire.md's own, `<!-- wire: response
    /// delivery_withheld -->` and `<!-- wire: response delivery -->`: a
    /// `ref` spells no value either, and names no origin, nor does a
    /// `withheld` rejection, which is no delivery.
    #[test]
    fn a_withheld_item_spells_no_value_and_names_its_origin() {
        let masked = json!({"as_of":9,"items":[{"content":"a"},{"withheld":{"origin":"1.0.1.0.64","width":"3"}}],"resp":"delivery"});
        assert_eq!((delivery_values(&masked), withheld_origin(&masked)), (None, Some("1.0.1.0.64")));
        let with_ref = json!({"as_of":9,"items":[{"content":"hello"},{"ref":"1.0.1.0.1.0.2.1"}],"resp":"delivery"});
        assert_eq!((delivery_values(&with_ref), withheld_origin(&with_ref)), (None, None));
        assert_eq!(withheld_origin(&json!({"code":"withheld","op":"retrieve_v","resp":"rejected","site":{"addr":"1.0.1.0.64"}})), None);
        let readable = json!({"as_of":9,"items":[{"content":"hi"},{"atom":"chunk"}],"resp":"delivery"});
        assert_eq!(delivery_values(&readable).map(|v| v.len()), Some(3), "two bytes and one atom");
        assert_eq!(withheld_origin(&readable), None);
    }

    /// The `ispans` example maps its five I-positions to ordinals 1–5.
    ///
    /// A second ispan continues the count; one ispan that does not parse leaves
    /// no map, never a shifted one.
    #[test]
    fn the_i_map_is_whole_or_absent() {
        let one = json!({"as_of":9,"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"5"}]});
        let ispans = image_ispans(&one, 5).expect("a whole map");
        assert_eq!((ordinal_of(&ispans, "1.0.1.0.1.0.1.1"), ordinal_of(&ispans, "1.0.1.0.1.0.1.5")), (Some(1), Some(5)));
        assert_eq!((ordinal_of(&ispans, "1.0.1.0.1.0.1.6"), ordinal_of(&ispans, "1.0.1.0.1.0.2.1")), (None, None));
        let two = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.4","width":"1"},{"i_start":"1.0.1.0.1.0.1.9","width":"2"}]});
        let ispans = image_ispans(&two, 3).expect("a whole map");
        let ordinals: Vec<Option<u64>> = ["1.0.1.0.1.0.1.4", "1.0.1.0.1.0.1.9", "1.0.1.0.1.0.1.10", "1.0.1.0.1.0.1.5"].iter().map(|a| ordinal_of(&ispans, a)).collect();
        assert_eq!(ordinals, [Some(1), Some(2), Some(3), None]);
        let broken = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"x"},{"i_start":"1.0.1.0.1.0.1.9","width":"1"}]});
        assert_eq!(image_ispans(&broken, 5), None);
        assert_eq!(image_ispans(&json!({"resp":"ispans","ispans":[]}), 5), Some(Vec::new()));
    }

    /// The map's size is its ispans' and never the widths' a board names.
    ///
    /// An ispan past the extent asked, an ispan whose last I-address passes the
    /// range, a short page and a refusal each answer no map, an ispan as wide
    /// as the range answers its ordinal at once, and an image of more ispans
    /// than one answer carries, read in pages, answers every one.
    #[test]
    fn the_i_map_is_bounded_by_its_ispans_and_the_extent_asked() {
        let wide = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"18446744073709551615"}]});
        assert_eq!(image_ispans(&wide, 5), None, "an ispan past the extent asked");
        let ispans = image_ispans(&wide, u64::MAX).expect("one ispan");
        assert_eq!(ispans.len(), 1);
        assert_eq!(ordinal_of(&ispans, "1.0.1.0.1.0.1.3"), Some(3));
        let top = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.18446744073709551615","width":"2"}]});
        assert_eq!(image_ispans(&top, 5), None, "the ispan's last I-address past the range");
        let many: Vec<Value> = (1..=MAX_IMAGE_ISPANS as u64 + 1).map(|k| json!({"i_start": format!("1.0.1.0.1.0.1.{}", 2 * k), "width": "1"})).collect();
        let whole = image_ispans(&json!({"resp":"ispans","ispans":many.clone()}), u64::MAX).expect("a whole image, as its pages answered it");
        assert_eq!((whole.len(), whole[MAX_IMAGE_ISPANS].ordinal), (MAX_IMAGE_ISPANS + 1, MAX_IMAGE_ISPANS as u64 + 1), "past one answer's ispans");
        let next = json!({"arranged_at": 7, "at": "4097", "surface": "1.0.1.0.1"});
        let page = json!({"resp":"image_page","as_of":9,"ispans":many[..MAX_IMAGE_ISPANS],"next":next});
        assert_eq!(image_ispans(&page, u64::MAX), None, "a short page is no image, never its first ispans as the whole");
        assert_eq!(image_ispans(&json!({"code":"image_too_large","op":"image","resp":"rejected"}), 5), None);
        let padded = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.01","width":"1"}]});
        assert_eq!(image_ispans(&padded, 5), None, "a component off its one spelling");
    }

    /// A link whose `to` and type slots hold the unit span at each address.
    fn link(to: &[&str], ty: &[&str]) -> LinkValue {
        let unit = |a: &&str| LinkSpan { start: a.to_string(), width: format!("{}1", "0.".repeat(a.split('.').count() - 1)) };
        LinkValue { from: Vec::new(), to: to.iter().map(unit).collect(), ty: ty.iter().map(unit).collect(), at: None }
    }

    /// The default keeps a link only where its `to` is at or under the address.
    ///
    /// One whose `to` only contains the address is left out, and kept when
    /// asked for; a span that runs on past the subtree, or no span, is outside.
    #[test]
    fn a_link_is_kept_by_default_only_where_its_to_lies_at_or_under_the_address() {
        let mailbox = "1.0.5.0.2";
        let spanned = |start: &str, width: &str| LinkValue { to: vec![LinkSpan { start: start.into(), width: width.into() }], ..link(&[], &[]) };
        assert_eq!(ToFilter::default(), ToFilter::AtOrUnder);
        assert!([mailbox, "1.0.5.0.2.0.2.1", "1.0.5.0.2.1"].iter().all(|at| ToFilter::default().keeps(&link(&[at], &[]), mailbox)), "the mailbox, a link in it and a member of it");
        for around in ["1.0.5", "1"] {
            assert!(!ToFilter::default().keeps(&link(&[around], &[]), mailbox), "{around} only contains the mailbox");
            assert!(ToFilter::Overlapping.keeps(&link(&[around], &[]), mailbox), "{around} is kept when asked for");
        }
        assert!(!spanned(mailbox, "0.0.0.0.2").to_at_or_under(mailbox), "a span from the mailbox that runs on past its subtree");
        for outside in ["1.0.5.0.1", "1.0.5.0.64", "1.0.5.0.200", "1.0.6.0.2", "1.0.5.1.0.2"] {
            assert!(!link(&[outside], &[]).to_at_or_under(mailbox), "{outside} lies outside the mailbox");
        }
        for (start, width) in [(mailbox, "0.0.0.0.0"), (mailbox, "0.0.0.0.0.0.1"), (mailbox, "0.0.0.0.01"), (mailbox, "x"), ("1..5", "0.0.1"), ("", "")] {
            assert!(!spanned(start, width).to_at_or_under(mailbox), "{start:?} with {width:?} is no span");
        }
        assert!(!link(&[mailbox], &[]).to_at_or_under("1.x") && !link(&[], &[]).to_at_or_under(mailbox), "no address; an empty `to`");
    }

    /// A `to` naming many addresses lies at or under each of them and no other.
    #[test]
    fn a_to_naming_many_addresses_lies_at_or_under_each_and_no_other() {
        let three = ["1.0.5.0.2", "1.0.6.0.2", "1.0.7.0.2"];
        let many = link(&three, &[]);
        assert!(three.iter().all(|mailbox| many.to_at_or_under(mailbox)), "each of the three mailboxes");
        assert!(!many.to_at_or_under("1.0.8.0.2"), "a fourth, which the slot does not name");
        let passage = LinkSpan { start: "1.0.6.0.64.0.1.3".into(), width: "0.0.0.0.0.0.0.4".into() };
        let reply = LinkValue { to: vec![passage, many.to[0].clone()], ..link(&[], &[]) };
        assert!(reply.to_at_or_under("1.0.5.0.2") && reply.to_at_or_under("1.0.6.0.64"), "a reply's `to`: the mailbox, and the letter a passage of which it answers");
        assert!(!reply.to_at_or_under("1.0.6.0.2") && !reply.to_at_or_under("1.0.6.0.65"), "another mailbox; another letter");
    }

    /// A type slot lies at or under a type only as one span inside its subtree.
    #[test]
    fn a_type_slot_lies_at_or_under_a_type_only_as_one_span_inside_its_subtree() {
        let (mail, urgent) = (crate::board::frames::T_MAIL, "1.1.0.1.0.1.0.3.15.1");
        let typed = |ty: &[&str]| link(&[], ty).typed_at_or_under(mail);
        assert!(typed(&[mail]) && typed(&[urgent]), "`mail`, and `urgent` under it");
        assert!(!typed(&[crate::board::frames::REGISTRY_DOCUMENT]) && !typed(&["1"]), "the registry document and the node only contain it");
        assert!(!typed(&[mail, urgent]) && !typed(&[]) && !link(&[], &[mail]).typed_at_or_under("1.x"), "two spans; none; a type that is no address");
    }
}
