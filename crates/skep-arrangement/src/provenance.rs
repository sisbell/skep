//! The append-only content-provenance relation R (§A/§9).
//!
//! It records what each document has ever contained — the spans appended
//! for it, and the ispan-list a snapshot named for it — and holds the
//! historical reads that answer off the two.

use std::cmp::Ordering;
use std::fmt;

use serde::ser::{SerializeMap, SerializeSeq, SerializeStruct};
use serde::{Deserialize, Serialize, Serializer};
use skep_address::{classify_spans, ordinal, validate, Address, Nat, Span, SpanRel, SpanSet, Tumbler};

use crate::decode::{element_by_element, entry_by_entry};
use crate::ispan::Ispan;
use crate::ispan_list::origins::Origins;
use crate::ispan_list::place::{Handle, Held, Lent, Place, Words};
use crate::ispan_list::table::{Decoded, Keyed, Refused, Root, Writer};
use crate::ispan_list::{IspanList, IspanView, IspansRead};

/// R, keyed by placing document: every content span a document ever contained.
///
/// The spans are kept in placement order (ASN-0047 P2: a pair `(a, d)`
/// records that `d` contained the I-address `a`, and no transition removes
/// one).
///
/// **Append-only is the card**, and it is structural: this type offers
/// [`append`](Provenance::append), [`named`](Provenance::named) and reads,
/// and no way to drop or rewrite a
/// pair. That absence is why a deleted address keeps its provenance without
/// any op having to promise it, and why R is non-recomputable from the
/// current arrangement — a deletion contracts the arrangement and leaves R
/// standing, so SHOWDELETIONS has something to subtract from. Recovered by
/// replay like the arrangement itself, never rebuilt.
///
/// **Two parts**, per placing document. `appended` holds a span for each
/// ispan a placement or an edit put into the document, in placement order.
/// `named` holds, for a document a snapshot minted, the ispan-list it was
/// born sharing as that list stood at the mint — one handle on the tree
/// its source held then, so naming costs the fold no ispan, and the list is
/// kept as it stood however the document or its source move afterwards.
/// What a document ever contained is the two together
/// ([`ever_contained`](Provenance::ever_contained)): the named list's ispans
/// and then the spans appended since. A member a shot minted holds neither
/// for its mint: its arrangement never contracts, so the reads on
/// [`M5State`](crate::M5State) take R↾member off the arrangement itself.
///
/// **A recorded span is held as the place its ispan was.** The span of a
/// placed ispan is that ispan again — one origin, one first ordinal, one width
/// — so R keeps it as the fold made it for the list: the place
/// (`ispan_list::place`), three words, its origin named by its handle in the
/// slice's table of origins, the table the lists read by. An ispan that fits
/// no place — a number past a machine word — is recorded as its whole span,
/// in a short list of whole spans the document keeps beside its places,
/// with a marker standing in the place's stead ([`Recorded`]). So R is
/// read, like a list, beside the table of the state that holds it, and
/// builds a span only where a read answers one.
///
/// **Span shape**, and there are two doors that keep it: every span the fold
/// records is an [`Ispan::iextent`] — level-uniform and element-level.
/// [`append`](Provenance::append) takes the ispans a fold placed and records
/// each as it is held, so no caller can record a span of another shape. A
/// place cannot be other than an ispan's extent — it is an origin, an ordinal
/// and a width — so the decode door has no shape to re-check of one and
/// holds it to the place's own invariants instead (`Words::admitted`); a
/// whole span beside the places is still read through T12 and still held
/// to the level-uniformity clause. The reads
/// rest on that: it is what makes
/// [`M5State::deletions`](crate::M5State::deletions)' per-class
/// `difference_sets` infallible, M1's set ops gating on level-uniformity as
/// well as on length — and a `.expect` on a public read is not a thing to
/// leave standing on checkpoint integrity when the type can hold it instead.
///
/// Two maps, each keyed by the placing document's `Address` — which orders
/// and serializes as its bare tumbler, and re-validates on the way back in.
///
/// **Two written forms.** A rendering of the slice by its ispan sequences
/// writes R with every span whole and each named list as its ispans in
/// V-order ([`in_whole`](Provenance::in_whole)): the appended spans' map and
/// then the named lists', no handle in either. A checkpoint writes the
/// other ([`rooted`](Provenance::rooted)): the appended spans as they stand
/// — each document's places with the handles they hold, its whole spans
/// beside them — and each
/// named list the id of its root in the slice's node table, so a named
/// list is written once with whatever arrangement still shares its nodes —
/// and written at all, a named list being reached from R alone once its
/// source has moved on.
///
/// **Equality is content's** ([`same`](Provenance::same)): two relations
/// are equal where each document's recorded spans are the same spans in the
/// same order and its named list the same ispan sequence, whichever tables
/// number their origins. The type carries no `PartialEq`, a handle being
/// readable only beside its table.
#[derive(Clone, Default)]
pub(crate) struct Provenance {
    appended: im::OrdMap<Address, Recorded>,
    named: im::OrdMap<Address, IspanList>,
}

/// One recorded span as a document's vector holds it: three words.
///
/// A place's three words where the span's ispan fits one — the handle, the
/// first ordinal, the width — and a *marker* where it does not: a width of
/// 0, which no place has, with the ordinal's word the index of the span
/// among the document's whole spans and the handle's word 0. Plain data,
/// so a document's vector appends and shares as a vector of words does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename = "Place")]
struct Mark {
    origin: Handle,
    ord: u64,
    width: u64,
}

impl Mark {
    /// Returns the mark of a span held as `place`.
    fn of(place: Place) -> Mark {
        Mark { origin: place.origin(), ord: place.ord(), width: place.width() }
    }

    /// Returns the marker of the whole span at `index` of its document's.
    fn whole(index: usize) -> Mark {
        Mark { origin: 0, ord: index as u64, width: 0 }
    }

    /// Returns the span's place, `None` for a marker.
    fn place(&self) -> Option<Place> {
        Place::admitted(self.origin, self.ord, self.width)
    }
}

/// One document's appended spans: a span for each ispan a placement or an
/// edit put into it, in placement order, never merged.
///
/// `spans` holds one entry a placed ispan, in order: the ispan's place, or a
/// marker where the ispan fits none. `whole` holds the spans the markers
/// stand for, in the same order, so the `k`-th marker of `spans` names
/// `whole[k]` — which is every entry's reading, and what the decode door
/// holds a body to. A document none of whose ispans passes a machine word
/// holds no whole span.
///
/// Its written form is the two vectors as they stand: what a checkpoint
/// writes for a document.
#[derive(Clone, Default, Serialize)]
#[serde(rename = "Recorded")]
struct Recorded {
    spans: im::Vector<Mark>,
    whole: im::Vector<Span>,
}

impl Recorded {
    /// Returns the spans with one more: the span of an ispan the fold placed,
    /// as the list holds the ispan.
    fn push(&mut self, placed: &Held) {
        match placed {
            Held::Place(place) => self.spans.push_back(Mark::of(*place)),
            Held::Whole(ispan) => {
                self.spans.push_back(Mark::whole(self.whole.len()));
                self.whole.push_back(ispan.iextent());
            }
        }
    }

    /// Returns each recorded span in placement order: a place, or a whole
    /// span lent.
    fn each(&self) -> impl Iterator<Item = Either<'_>> + '_ {
        self.spans.iter().map(|mark| {
            read();
            match mark.place() {
                Some(place) => Either::Place(place),
                // The marker's index is within the vector for every
                // relation a fold or a door built; one past it reads as no
                // span.
                None => self.whole.get(mark.ord as usize).map_or(Either::Lost, Either::Whole),
            }
        })
    }

    /// Returns whether `other` holds this document's very vectors: one
    /// sequence of spans, held twice.
    ///
    /// A pointer test, reading no span. A vector reaches two relations
    /// only by being handed from a state to the states made from it, whose
    /// tables hold every handle the first one's did under the same numbers
    /// — a table is added to and never renumbered (`ispan_list::origins`) —
    /// so the same words mean the same spans in both, whether or not the
    /// two tables are one value. `false` says only that the two are not
    /// known to be one: a short vector is held inside its handle and has
    /// no pointer to compare.
    fn shared_with(&self, other: &Recorded) -> bool {
        self.spans.ptr_eq(&other.spans) && ((self.whole.is_empty() && other.whole.is_empty()) || self.whole.ptr_eq(&other.whole))
    }
}

#[cfg(test)]
thread_local! {
    /// How many recorded spans this thread has read out of a document's
    /// vector: the tests' count of what a comparison or a read of R reads.
    pub(crate) static READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Notes one recorded span read, for the tests' count.
#[inline]
fn read() {
    #[cfg(test)]
    READ.with(|count| count.set(count.get() + 1));
}

/// One recorded span, read: its place, or its whole span lent.
enum Either<'r> {
    Place(Place),
    Whole(&'r Span),
    /// A marker naming no whole span: no fold and no door leaves one.
    Lost,
}

impl Either<'_> {
    /// Returns the span, built from its place or cloned.
    fn span(&self, origins: &Origins) -> Option<Span> {
        match self {
            Either::Place(place) => Some(IspanView::of(Lent::Place(*place), origins).iextent()),
            Either::Whole(span) => Some((*span).clone()),
            Either::Lost => None,
        }
    }
}

/// R as a rendering by ispan sequences writes it, and as it prints: every
/// recorded span whole and each named list its ispans in V-order.
///
/// It writes a struct of the two maps, `appended` a sequence of whole
/// spans a document and `named` an ispan sequence a document, with no handle
/// in either, so the rendering is a function of what R records and not of
/// how a table numbers its origins.
pub(crate) struct InWhole<'l> {
    relation: &'l Provenance,
    origins: &'l Origins,
}

impl Serialize for InWhole<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Appended<'l>(&'l InWhole<'l>);
        impl Serialize for Appended<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut map = serializer.serialize_map(Some(self.0.relation.appended.len()))?;
                for (doc, recorded) in &self.0.relation.appended {
                    map.serialize_entry(doc, &Spans(recorded, self.0.origins))?;
                }
                map.end()
            }
        }
        struct Spans<'l>(&'l Recorded, &'l Origins);
        impl Serialize for Spans<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut spans = serializer.serialize_seq(Some(self.0.spans.len()))?;
                for span in self.0.each().filter_map(|span| span.span(self.1)) {
                    spans.serialize_element(&span)?;
                }
                spans.end()
            }
        }
        struct Named<'l>(&'l InWhole<'l>);
        impl Serialize for Named<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut map = serializer.serialize_map(Some(self.0.relation.named.len()))?;
                for (doc, list) in &self.0.relation.named {
                    map.serialize_entry(doc, &list.in_order(self.0.origins))?;
                }
                map.end()
            }
        }
        let mut relation = serializer.serialize_struct("Provenance", 2)?;
        relation.serialize_field("appended", &Appended(self))?;
        relation.serialize_field("named", &Named(self))?;
        relation.end()
    }
}

/// Formats R as its whole spans and its named lists' ispans.
impl fmt::Debug for InWhole<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Appended<'l>(&'l InWhole<'l>);
        impl fmt::Debug for Appended<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let spans = |recorded: &Recorded| recorded.each().filter_map(|span| span.span(self.0.origins)).collect::<Vec<Span>>();
                f.debug_map().entries(self.0.relation.appended.iter().map(|(doc, recorded)| (doc, spans(recorded)))).finish()
            }
        }
        struct Named<'l>(&'l InWhole<'l>);
        impl fmt::Debug for Named<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_map().entries(self.0.relation.named.iter().map(|(doc, list)| (doc, list.in_order(self.0.origins)))).finish()
            }
        }
        f.debug_struct("Provenance").field("appended", &Appended(self)).field("named", &Named(self)).finish()
    }
}

/// R as a rendering by ispan sequences presents it, read back: the
/// deserialization mint path of [`InWhole`]'s form.
///
/// The map is decoded entry by entry ([`entry_by_entry`]) and each
/// document's spans element by element ([`EverContainedShadow`]) — each key
/// re-entering `validate` and each span re-entering T12 through their own
/// shadows, and no count the body declares, the map's or a document's,
/// sizing a reservation — and each named list ispan by ispan, through `Ispan`'s
/// own door. Nothing here is placed yet: the slice that decodes the form
/// places the spans and the lists in its table
/// ([`Provenance::placed`]), which is where the span-shape clause is held.
#[derive(Deserialize)]
#[serde(rename = "Provenance")]
pub(crate) struct ProvenanceShadow {
    #[serde(deserialize_with = "entry_by_entry")]
    appended: im::OrdMap<Address, EverContainedShadow>,
    #[serde(deserialize_with = "entry_by_entry")]
    named: im::OrdMap<Address, IspansRead>,
}

/// R in the table form, as a checkpoint writes it.
///
/// The appended spans' map as it stands — each document's places and its
/// whole spans ([`Recorded`]) — then the named lists' map with
/// each list the [`Root`] the slice's node table answered for it.
#[derive(Serialize)]
#[serde(rename = "Provenance")]
pub(crate) struct Rooted<'l> {
    appended: &'l im::OrdMap<Address, Recorded>,
    named: Keyed<'l, Address, IspanList, Root>,
}

/// R in the table form, as the decode door reads it: [`Rooted`]'s shadow.
///
/// Both maps are decoded entry by entry and each document's two vectors
/// element by element; a recorded span is read as its three words and
/// nothing more, and the named lists are ids, until
/// [`resolved`](RootedShadow::resolved) holds the words to the origins and
/// takes the lists off the table.
#[derive(Deserialize)]
#[serde(rename = "Provenance")]
pub(crate) struct RootedShadow {
    #[serde(deserialize_with = "entry_by_entry")]
    appended: im::OrdMap<Address, RecordedShadow>,
    #[serde(deserialize_with = "entry_by_entry")]
    named: im::OrdMap<Address, Root>,
}

/// One document's appended spans as the decode door reads them:
/// [`Recorded`]'s shadow, its places three words each, unchecked.
#[derive(Clone, Deserialize)]
#[serde(rename = "Recorded")]
struct RecordedShadow {
    #[serde(deserialize_with = "element_by_element")]
    spans: im::Vector<Words>,
    #[serde(deserialize_with = "element_by_element")]
    whole: im::Vector<Span>,
}

impl RecordedShadow {
    /// Returns the document's spans, each held to `origins`: the door of
    /// a document's recorded spans.
    ///
    /// One pass over what the body carries, building nothing but the
    /// vector it answers.
    ///
    /// # Errors
    ///
    /// For a place, `Words::admitted`'s refusals. For a marker — a width of
    /// 0 — [`Refused::MarkerAstray`] where its handle word is not 0 or its
    /// index is not the count of markers before it, and at the end where
    /// the document holds a whole span no marker names: a fold's markers
    /// name its whole spans each once, in order. For a whole span, the
    /// span-shape clause, in [`Provenance`]'s words, and
    /// [`Refused::SpanFitsAPlace`] where it is the extent of an ispan that
    /// fits a place, which a fold records as the place.
    fn admitted(self, origins: &Origins) -> Result<Recorded, String> {
        let mut spans = im::Vector::new();
        let mut markers = 0u64;
        for words in self.spans {
            let (origin, ord, width) = words.read();
            if width == 0 {
                if origin != 0 || ord != markers {
                    return Err(Refused::MarkerAstray.to_string());
                }
                markers += 1;
                spans.push_back(Mark { origin, ord, width });
            } else {
                spans.push_back(Mark::of(words.admitted(origins).map_err(|refused| refused.to_string())?));
            }
        }
        if markers != self.whole.len() as u64 {
            return Err(Refused::MarkerAstray.to_string());
        }
        for span in &self.whole {
            if !span.is_level_uniform() {
                return Err(NOT_LEVEL_UNIFORM.to_owned());
            }
            if ispan_of(span).is_some_and(|ispan| fits(&ispan)) {
                return Err(Refused::SpanFitsAPlace.to_string());
            }
        }
        Ok(Recorded { spans, whole: self.whole })
    }
}

/// What the span-shape clause says of a span that breaks it.
const NOT_LEVEL_UNIFORM: &str = "provenance: every recorded span is an ispan I-extent (level-uniform)";

/// Returns the ispan `span` is the I-extent of, where it is one.
///
/// `None` for a span no [`Ispan::iextent`] answers: a start that is no full
/// element position, or a width that moves another component than the
/// last.
fn ispan_of(span: &Span) -> Option<Ispan> {
    let start = validate(span.start().clone()).ok()?;
    let width = span.width();
    if width.len() != span.start().len() || width.iter().rev().skip(1).any(|component| *component != Nat::default()) {
        return None;
    }
    let ispan = Ispan::new(start, ordinal(width).clone()).ok()?;
    (ispan.iextent() == *span).then_some(ispan)
}

/// Returns whether `ispan`'s two numbers fit a place, whatever its origin.
fn fits(ispan: &Ispan) -> bool {
    Place::fitting(0, ordinal(ispan.i_start.tumbler()), &ispan.width).is_some()
}

impl RootedShadow {
    /// Returns the relation decoded, its recorded spans held to `origins`
    /// and its named lists taken off `table`.
    ///
    /// # Errors
    ///
    /// The refusals of a document's recorded spans
    /// (`RecordedShadow::admitted`), and the table's own refusal of a root
    /// (`Decoded::list`).
    pub(crate) fn resolved<E: serde::de::Error>(self, table: &mut Decoded, origins: &Origins) -> Result<Provenance, E> {
        let mut appended = im::OrdMap::new();
        for (doc, recorded) in self.appended {
            appended.insert(doc, recorded.admitted(origins).map_err(E::custom)?);
        }
        let mut named = im::OrdMap::new();
        for (doc, root) in self.named {
            named.insert(doc, table.list(root).map_err(E::custom)?);
        }
        Ok(Provenance { appended, named })
    }
}

/// One document's R↾doc as [`ProvenanceShadow`] decodes it.
///
/// Its recorded spans are read element by element ([`element_by_element`]),
/// so a span count the body does not carry is refused where the
/// input runs out rather than reserved for. A carrier and nothing else.
#[derive(Clone, Deserialize)]
struct EverContainedShadow(#[serde(deserialize_with = "element_by_element")] im::Vector<Span>);

/// A coverage's spans as endpoint pairs, each reach derived once.
///
/// What the R⁻¹ candidates are found by: a recorded span or an ispan is a
/// candidate where it is not `Separated` from some span of the coverage
/// under M1's `classify_spans` — the two neither overlapping nor touching,
/// `max start > min reach` in the tumbler order, total for any pair. The
/// test is asked here of an ispan by its origin's components and its two
/// ordinals, read as sequences against a cover's endpoints, so a place is
/// compared without its span being built.
pub(crate) struct Covers<'c> {
    /// Each cover's start, lent, and its reach, derived.
    ends: Vec<(&'c Tumbler, Tumbler)>,
    coverage: &'c SpanSet,
}

impl<'c> Covers<'c> {
    /// Returns `coverage`'s spans with their reaches derived.
    pub(crate) fn of(coverage: &'c SpanSet) -> Covers<'c> {
        Covers { ends: coverage.iter().map(|cover| (cover.start(), cover.reach())).collect(), coverage }
    }

    /// Returns whether the ispan of `origin` over the ordinals
    /// `[first, reach)` is not `Separated` from some cover.
    ///
    /// The ispan's start is `origin·first` and its reach `origin·reach`, and
    /// the two spans touch or overlap exactly where each starts at or
    /// before the other's reach.
    fn touch(&self, origin: &[Nat], first: &Nat, reach: &Nat) -> bool {
        let against = |last: &Nat, bound: &Tumbler| origin.iter().chain([last]).cmp(bound.iter());
        self.ends.iter().any(|(start, end)| *start <= end && against(first, end) != Ordering::Greater && against(reach, start) != Ordering::Less)
    }

    /// Returns whether `ispan` is not `Separated` from some cover.
    pub(crate) fn touch_ispan(&self, ispan: &IspanView<'_>) -> bool {
        self.touch(ispan.origin(), &ispan.ord(), &ispan.reach_ord())
    }

    /// Returns whether the whole span `placed` is not `Separated` from
    /// some cover.
    fn touch_span(&self, placed: &Span) -> bool {
        touches(placed, self.coverage)
    }
}

impl Provenance {
    /// Returns R in the table form, each named list taken as a root of
    /// `table`.
    ///
    /// The lists are taken in address order, the order the form writes
    /// them, so the table's walk meets them in the order the bytes name
    /// them.
    pub(crate) fn rooted<'l>(&'l self, table: &mut Writer<'l>) -> Rooted<'l> {
        Rooted { appended: &self.appended, named: Keyed::of(&self.named, |list| table.root(list)) }
    }

    /// Returns R beside `origins`, the table its places are read by: R
    /// with every span whole, to write in a rendering by ispan sequences or
    /// to print.
    pub(crate) fn in_whole<'l>(&'l self, origins: &'l Origins) -> InWhole<'l> {
        InWhole { relation: self, origins }
    }

    /// Returns the relation a rendering by ispan sequences presented, placed
    /// in `origins`, with the table that placing left.
    ///
    /// The decode door of [`InWhole`]'s form. Each document's spans are
    /// taken in order, and then each named list's ispans: a span that is an
    /// ispan's extent is placed as that ispan is
    /// (`Origins::placing`, which adds its origin where the table does not
    /// hold it), so it is held as a fold holds it — a place where it fits —
    /// and any other span is kept whole beside the places. A named list is
    /// built from its ispans, merged as they are placed
    /// (`IspanList::placed_in_order`).
    ///
    /// # Errors
    ///
    /// Names the span-shape clause where a recorded span is not
    /// level-uniform.
    pub(crate) fn placed(shadow: ProvenanceShadow, origins: Origins) -> Result<(Origins, Provenance), &'static str> {
        let mut origins = origins;
        let mut appended = im::OrdMap::new();
        for (doc, EverContainedShadow(spans)) in shadow.appended {
            let mut recorded = Recorded::default();
            for span in spans {
                if !span.is_level_uniform() {
                    return Err(NOT_LEVEL_UNIFORM);
                }
                match ispan_of(&span) {
                    Some(ispan) => {
                        let (table, placed) = origins.placing([&ispan]);
                        origins = table;
                        placed.iter().for_each(|held| recorded.push(held));
                    }
                    None => {
                        recorded.spans.push_back(Mark::whole(recorded.whole.len()));
                        recorded.whole.push_back(span);
                    }
                }
            }
            appended.insert(doc, recorded);
        }
        let mut named = im::OrdMap::new();
        for (doc, IspansRead(ispans)) in shadow.named {
            let (table, placed) = origins.placing(&ispans);
            origins = table;
            named.insert(doc, IspanList::placed_in_order(&origins, placed));
        }
        Ok((origins, Provenance { appended, named }))
    }

    /// Returns whether this relation, read by `mine`, and `other`, read by
    /// `theirs`, record the same: R's equality.
    ///
    /// The same documents, each with the same recorded spans in the same
    /// order and the same named list ([`IspanList::same_ispans`]). Blind to the
    /// tables' numbering: two places are compared as they stand where the
    /// two tables are one value, and through their origins where not.
    ///
    /// **What is held twice is not read.** One map held by both relations
    /// is one map, by identity; under two maps, a document whose vectors
    /// both hold is equal on a pointer test (`Recorded::shared_with`), as
    /// a named list held by both is. So two states either side of records
    /// that recorded nothing read no span, and two either side of a
    /// placement read the spans of the document it placed into and of no
    /// other — the documents are still met one by one, a comparison each.
    pub(crate) fn same(&self, mine: &Origins, other: &Provenance, theirs: &Origins) -> bool {
        let one_table = mine.same_as(theirs);
        let one_origin = |x: Handle, y: Handle| {
            if one_table {
                return x == y;
            }
            let (x, y) = (mine.origin(x), theirs.origin(y));
            std::ptr::eq(x, y) || x == y
        };
        let spans = |a: &Recorded, b: &Recorded| {
            a.shared_with(b)
                || (a.spans.len() == b.spans.len()
                    && a.each().zip(b.each()).all(|pair| match pair {
                        (Either::Place(x), Either::Place(y)) => x.ord() == y.ord() && x.width() == y.width() && one_origin(x.origin(), y.origin()),
                        (Either::Whole(x), Either::Whole(y)) => x == y,
                        (x, y) => x.span(mine).is_some_and(|x| Some(x) == y.span(theirs)),
                    }))
        };
        let appended = self.appended.ptr_eq(&other.appended)
            || (self.appended.len() == other.appended.len() && self.appended.iter().zip(other.appended.iter()).all(|((doc, a), (other_doc, b))| doc == other_doc && spans(a, b)));
        appended
            && (self.named.ptr_eq(&other.named)
                || (self.named.len() == other.named.len() && self.named.iter().zip(other.named.iter()).all(|((doc, a), (other_doc, b))| doc == other_doc && a.same_ispans(mine, b, theirs))))
    }

    /// Returns R with the spans of `placed` appended to R↾doc.
    ///
    /// It is persistent — the receiver is untouched. Called from the placing
    /// folds, co-located with the arrangement update they pair with, so one
    /// new state carries both halves of J1★. The only mutator, and it only
    /// ever lengthens a document's sequence: one span a placed ispan, in the
    /// order placed, two ispans that the list merges recorded apart.
    ///
    /// Takes the ispans as the fold placed them for the list
    /// (`Origins::placing`), the very values its splice is handed: a place
    /// is recorded as it stands, three words copied, and an ispan held whole
    /// as its I-extent. So no origin is looked up here and nothing is
    /// built for an ispan that fits, and the lift is the one this type admits,
    /// which makes the span-shape invariant above true at the mutator
    /// instead of owed by each caller.
    #[must_use = "append returns the extended relation; R is persistent and the receiver is untouched"]
    pub(crate) fn append(&self, doc: &Address, placed: &[Held]) -> Provenance {
        let mut recorded = self.appended.get(doc).cloned().unwrap_or_default();
        placed.iter().for_each(|held| recorded.push(held));
        Provenance { appended: self.appended.update(doc.clone(), recorded), named: self.named.clone() }
    }

    /// Returns R with `list` named as what `doc` contained at its mint.
    ///
    /// It is the snapshot's record: the ispan-list `doc` was born sharing, as
    /// it stood — handed over as one more handle on the tree its source
    /// holds, so nothing is read and no span is built — in place of a span
    /// an ispan. Persistent, as [`append`](Provenance::append) is. A document
    /// is minted once, so its list is named once; naming one again replaces
    /// the list, which no fold arm does.
    #[must_use = "named returns the extended relation; R is persistent and the receiver is untouched"]
    pub(crate) fn named(&self, doc: &Address, list: IspanList) -> Provenance {
        Provenance { appended: self.appended.clone(), named: self.named.update(doc.clone(), list) }
    }

    /// Returns R↾doc as this relation holds it: the iextent cover of the
    /// list a snapshot named for `doc`, then of the spans appended for it.
    ///
    /// That is every content span it was born holding or placed since,
    /// whether or not the arrangement still holds it, in that order — the
    /// named list's ispans in V-order, then the appended spans in placement
    /// order — and the `deletions` operand (Conflicts #8). Raw and possibly
    /// mixed-length; it never crosses a module seam. Nothing of a member a
    /// shot minted is here for its mint: the reads on
    /// [`M5State`](crate::M5State) add its arrangement. Each span is built
    /// here, from its place and its origin read by `origins`, or cloned
    /// where it is held whole.
    pub(crate) fn ever_contained(&self, doc: &Address, origins: &Origins) -> SpanSet {
        let named = self.named.get(doc).into_iter().flat_map(|list| list.iter(origins)).map(|ispan| ispan.iextent());
        let appended = self.appended.get(doc).into_iter().flat_map(Recorded::each).filter_map(|span| span.span(origins));
        named.chain(appended).collect()
    }

    /// Returns how many spans [`ever_contained`](Provenance::ever_contained)
    /// yields for `doc`.
    ///
    /// That is one per ispan of the list a snapshot named for it and one per
    /// ispan it has placed since, whether or not the arrangement still holds
    /// it. Two map lookups, reading no span; absent ⇒ 0.
    pub(crate) fn recorded_span_count(&self, doc: &Address) -> usize {
        self.named.get(doc).map_or(0, IspanList::ispan_count) + self.appended.get(doc).map_or(0, |recorded| recorded.spans.len())
    }

    /// Returns whether `doc` has any entry in R at all.
    ///
    /// An entry is an appended span or a named list. It distinguishes absent
    /// from empty, which the reads deliberately do not
    /// (both answer ⟨⟩) — the empty-source fork's "no redundant entry" claim
    /// is about the maps, so the test that pins it needs a way to ask.
    #[cfg(test)]
    pub(crate) fn is_recorded(&self, doc: &Address) -> bool {
        self.appended.contains_key(doc) || self.named.contains_key(doc)
    }

    /// Returns the list a snapshot named for `doc`, where one did.
    ///
    /// For the tests that hold a named list to the tree it shares.
    #[cfg(test)]
    pub(crate) fn named_list(&self, doc: &Address) -> Option<&IspanList> {
        self.named.get(doc)
    }

    /// Returns every list a snapshot named, in address order.
    ///
    /// For the tests that count the nodes a slice's lists hold between them.
    #[cfg(test)]
    pub(crate) fn named_lists(&self) -> impl Iterator<Item = &IspanList> + '_ {
        self.named.values()
    }

    /// Returns how many spans are appended for `doc`, its named list apart.
    ///
    /// For the tests that pin what a record appends and what it only names.
    #[cfg(test)]
    pub(crate) fn appended_span_count(&self, doc: &Address) -> usize {
        self.appended.get(doc).map_or(0, |recorded| recorded.spans.len())
    }

    /// Returns how many of `doc`'s appended spans are held whole, beside
    /// its places.
    ///
    /// For the tests that pin where an ispan past a machine word is recorded.
    #[cfg(test)]
    pub(crate) fn whole_span_count(&self, doc: &Address) -> usize {
        self.appended.get(doc).map_or(0, |recorded| recorded.whole.len())
    }

    /// Returns what the relation records, whole and owned: each document's
    /// appended spans in placement order, and each named list's ispans.
    ///
    /// For the tests that compare what two states record, whichever tables
    /// number their origins.
    #[cfg(test)]
    pub(crate) fn listed(&self, origins: &Origins) -> Listed {
        Listed {
            appended: self.appended.iter().map(|(doc, recorded)| (doc.clone(), recorded.each().filter_map(|span| span.span(origins)).collect())).collect(),
            named: self.named.iter().map(|(doc, list)| (doc.clone(), list.iter(origins).map(|ispan| ispan.to_ispan()).collect())).collect(),
        }
    }

    /// Returns the documents with a recorded span not `Separated` from
    /// `coverage`, in tumbler order, each once.
    ///
    /// A document's recorded spans are the ispans of its named list and the
    /// spans appended for it. A span counts where it is not `Separated`
    /// from some span of `coverage` ([`Covers`]),
    /// under M1's total, length-gate-free `classify_spans` — so a mixed-length
    /// coverage is answered without the level-class discipline. v1 scans the
    /// maps (Open decision #3: an index over R would live here, R's owner, not
    /// in the query that composes on it); each `OrdMap` walk is in tumbler
    /// order, a document found in the named lists and again among the
    /// appended spans is kept once, and a key is already the placing
    /// document's `Address`, so the answer is assembled rather than
    /// reconstructed.
    ///
    /// **Cost**, since nothing here bounds it: at most one comparison
    /// per (recorded span × coverage span) over the whole relation — a
    /// document's walk stops at its first match — the coverage's endpoints
    /// derived once a call, and a span held as a place compared on its
    /// origin's components and its two ordinals, no span built; and R only
    /// ever grows (P2). A named list is
    /// walked once for each document it is named for, whichever documents
    /// share its nodes.
    /// [`M5State::docs_ever_containing`](crate::M5State::docs_ever_containing)
    /// states what this answer means to a caller, and who owns that bound.
    pub(crate) fn docs_ever_containing(&self, covers: &Covers<'_>, origins: &Origins) -> std::collections::BTreeSet<Address> {
        let by_name = self
            .named
            .iter()
            .filter(|(_, list)| list.iter(origins).any(|ispan| covers.touch_ispan(&ispan)))
            .map(|(doc, _)| doc.clone());
        let touched = |span: Either<'_>| match span {
            Either::Place(place) => covers.touch(origins.origin(place.origin()), &Nat::from(place.ord()), &Nat::from(place.reach())),
            Either::Whole(span) => covers.touch_span(span),
            Either::Lost => false,
        };
        let by_span = self
            .appended
            .iter()
            .filter(|(_, recorded)| recorded.each().any(touched))
            .map(|(doc, _)| doc.clone());
        by_name.chain(by_span).collect()
    }
}

/// What a relation records, whole and owned ([`Provenance::listed`]): a
/// value a test compares two relations by.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Listed {
    /// Each document's appended spans, in placement order.
    pub(crate) appended: Vec<(Address, Vec<Span>)>,
    /// Each document's named list, as its ispans in V-order.
    pub(crate) named: Vec<(Address, Vec<Ispan>)>,
}

/// Returns whether `placed` is not `Separated` from some span of `coverage`.
///
/// The test the R⁻¹ candidates are found by, asked of a whole span: M1's
/// `classify_spans`, total for any pair, so overlap and adjacency both
/// count. [`Covers`] asks the same of an ispan without its span.
pub(crate) fn touches(placed: &Span, coverage: &SpanSet) -> bool {
    coverage.iter().any(|cover| classify_spans(placed, cover) != SpanRel::Separated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{ca, doc1, doc2, ispan, t, vdoc};

    /// `ispans` placed in `origins` and their spans appended for `doc`: the
    /// two halves of a placing fold that touch R.
    fn appended(p: &Provenance, origins: &Origins, doc: &Address, ispans: &[Ispan]) -> (Provenance, Origins) {
        let (origins, placed) = origins.placing(ispans);
        (p.append(doc, &placed), origins)
    }

    /// R read from `bytes`, a rendering by ispan sequences, and placed in a
    /// table of its own.
    fn read(bytes: &[u8]) -> Result<(Origins, Provenance), String> {
        let shadow: ProvenanceShadow = bincode::deserialize(bytes).map_err(|refused| refused.to_string())?;
        Provenance::placed(shadow, Origins::default()).map_err(str::to_owned)
    }

    #[test]
    fn appending_accumulates_and_never_shortens() {
        // §9/P2: a second append for the same document extends the sequence —
        // there is no path that shortens it, which is what SHOWDELETIONS and
        // the historical candidate read both rest on.
        let (first, second, other) = (ispan(&ca(1), 2), ispan(&ca(5), 1), ispan(&ca(1), 1));
        let p = Provenance::default();
        assert!(!p.is_recorded(&doc1()));
        let (p, origins) = appended(&p, &Origins::default(), &doc1(), std::slice::from_ref(&first));
        let (p, origins) = appended(&p, &origins, &doc1(), std::slice::from_ref(&second));
        assert!(p.is_recorded(&doc1()));
        assert_eq!(p.ever_contained(&doc1(), &origins).len(), 2);
        // The recorded spans are the ispans' own I-extents — the shape the reads
        // rest on, established by the mutator rather than by these callers —
        // each held as the place its ispan was, and none whole.
        let recorded: Vec<_> = p.ever_contained(&doc1(), &origins).iter().cloned().collect();
        assert_eq!(recorded, vec![first.iextent(), second.iextent()]);
        assert_eq!((p.appended_span_count(&doc1()), p.whole_span_count(&doc1())), (2, 0));
        // A different document keeps its own R↾doc; the historical read walks
        // both in Tumbler order.
        let (p, origins) = appended(&p, &origins, &doc2(), std::slice::from_ref(&other));
        let cov = SpanSet::singleton(other.iextent());
        assert_eq!(p.docs_ever_containing(&Covers::of(&cov), &origins).into_iter().collect::<Vec<_>>(), vec![doc1(), doc2()]);
        // A document that has placed nothing is absent, and reads empty.
        assert!(!p.is_recorded(&vdoc()));
        assert!(p.ever_contained(&vdoc(), &origins).is_empty());
    }

    #[test]
    fn decoding_the_relation_re_establishes_the_span_shape_the_reads_rest_on() {
        // §9: the span-shape clause is what makes `M5State::deletions`'
        // per-class `difference_sets` infallible — M1's set ops gate on
        // level-uniformity as well as on length — so the decode path holds it
        // as the mutator does. A span that is not level-uniform, which no
        // `Ispan::iextent` is, is a decode failure M2 reports as corruption, not
        // a value that panics a public read on the next SHOWDELETIONS.
        //
        // The bytes are a rendering by ispan sequences: every span whole and
        // each named list its ispans, which is the form the door reads back.
        #[derive(Serialize)]
        struct Wire {
            appended: im::OrdMap<Address, im::Vector<Span>>,
            named: im::OrdMap<Address, Vec<Ispan>>,
        }
        let wire = |spans: Vec<Span>| {
            bincode::serialize(&Wire {
                appended: im::OrdMap::unit(doc1(), spans.into_iter().collect::<im::Vector<Span>>()),
                named: im::OrdMap::new(),
            })
            .expect("the form encodes")
        };
        // T12-valid (action point 1 ≤ #start 8) and not level-uniform — the
        // shape `iextent` cannot make and `difference_sets` faults on.
        let skew = Span::new(ca(1).tumbler().clone(), t(&[1])).expect("T12");
        assert!(!skew.is_level_uniform());
        assert!(read(&wire(vec![skew])).is_err(), "a span no ispan I-extent could produce is not provenance");
        // A well-formed relation writes exactly those bytes, and reads back
        // as itself: its span a place again, in a table of the reader's own.
        let placed = ispan(&ca(1), 2);
        let (good, origins) = appended(&Provenance::default(), &Origins::default(), &doc1(), std::slice::from_ref(&placed));
        let bytes = bincode::serialize(&good.in_whole(&origins)).expect("the relation encodes");
        assert_eq!(bytes, wire(vec![placed.iextent()]));
        let (read_by, back) = read(&bytes).expect("an ispan I-extent decodes");
        assert!(back.same(&read_by, &good, &origins));
        assert_eq!((back.appended_span_count(&doc1()), back.whole_span_count(&doc1())), (1, 0), "held as its place");
        // A named list rides behind the appended spans as its ispans, and is
        // placed and merged as it is read: two I-adjacent ispans a rendering
        // presents apart come back as one.
        let (named_by, held) = origins.placing(&[ispan(&ca(1), 2), ispan(&ca(5), 1)]);
        let named = good.named(&doc2(), IspanList::placed_in_order(&named_by, held));
        let bytes = bincode::serialize(&named.in_whole(&named_by)).expect("the relation encodes");
        let (read_by, back) = read(&bytes).expect("it decodes");
        assert!(back.same(&read_by, &named, &named_by));
        assert_eq!(named.recorded_span_count(&doc2()), 2);
        assert_eq!(named.recorded_span_count(&doc1()), 1);
        let apart = bincode::serialize(&Wire {
            appended: im::OrdMap::new(),
            named: im::OrdMap::unit(doc2(), vec![ispan(&ca(1), 2), ispan(&ca(3), 1)]),
        })
        .expect("the form encodes");
        let (_, merged) = read(&apart).expect("it decodes");
        assert_eq!(merged.recorded_span_count(&doc2()), 1, "the list's maximal merge is re-established");
    }
}
