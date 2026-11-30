//! M7's readable carrier types (§Core data model): endsets, links and `enc`.
//!
//! [`Endset`] is the verbatim span decomposition, [`Link`] a positional
//! sequence of endsets and [`enc`] the canonical address-set encoding. Their
//! type identity — the class every type, dedup and fence question compares —
//! is `class.rs`'s.
//!
//! **What a value holds.** An endset's spans and a link's slots each stand
//! in one shared block of exactly their length — the block's two counts and
//! the elements, no room kept for more — and an endset of no span holds no
//! block at all. A clone of either shares the block and copies nothing,
//! which is what lets the store's map copy the path to a deposit without
//! copying the links beside it, and lets every link of one type hold one
//! type endset. Each is written as the sequence it is, its length and then
//! its elements (`sequence`): a shared block never reaches a byte.

use std::fmt;
use std::sync::Arc;

use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use skep_address::decode::one_by_one;
use skep_address::{subtree_of, Address, Span, SpanSet, Tumbler};

/// Writes a shared block as the sequence it holds: its length, then each
/// element.
///
/// It is the written form of an endset's spans and of a link's slots, the
/// bytes any sequence of the same elements writes.
///
/// # Errors
///
/// Answers the serializer's own refusal of the length or of an element.
fn sequence<T, S>(held: &Arc<[T]>, serializer: S) -> Result<S::Ok, S::Error>
where
    T: Serialize,
    S: Serializer,
{
    let mut written = serializer.serialize_seq(Some(held.len()))?;
    for element in held.iter() {
        written.serialize_element(element)?;
    }
    written.end()
}

/// Reads an endset's spans into a block of exactly their length.
///
/// The decode's own door to [`held`], so a decoded endset holds what a built
/// one does: one block for its spans, and none where it has no span. The
/// spans are read one at a time (`skep_address::decode::one_by_one`), each
/// through M1's own door, with room reserved from the count the bytes
/// declare for a few spans and no further: a count the body does not carry
/// runs out of input and is refused, having asked the heap for that
/// constant and the spans that arrived.
///
/// # Errors
///
/// Answers the deserializer's refusal of a sequence of spans, including
/// where the input runs out before the count its bytes declare.
fn held_spans<'de, D>(deserializer: D) -> Result<Arc<[Span]>, D::Error>
where
    D: Deserializer<'de>,
{
    one_by_one::<D, Span>(deserializer).map(held)
}

/// Returns `spans` held in one block of exactly their length.
///
/// No span, no block: the empty sequence is the one every empty endset
/// shares, which asks the heap for nothing.
fn held(spans: Vec<Span>) -> Arc<[Span]> {
    if spans.is_empty() {
        Arc::default()
    } else {
        Arc::from(spans)
    }
}

/// An M7-owned endset: a readable finite span sequence, held verbatim.
///
/// What it holds is the as-created decomposition (observable via raw
/// read-back — ML2/RL1). Not M1's `SpanSet`, which is read-opaque to M7.
/// Coverage is a query-time projection ([`Endset::covers`]); the sequence is
/// read through [`Endset::spans`]/[`Endset::addrs`] and folds to a `SpanSet`
/// only at an M1-call boundary — the crate-internal whole-endset fold
/// FOLLOWLINK's read and [`coverage_class`](crate::coverage_class)'s
/// content-extent partition perform.
///
/// Derived `PartialEq`/`Eq`/`Hash` are structural (decomposition- and
/// span-order-sensitive) — serde/container plumbing only, never link or type
/// identity (§Core data model structural-derives contract): link identity is
/// the store address (L11b), type/dedup identity is
/// [`coverage_class`](crate::coverage_class). They are value identity — same
/// spans, same order — which is the right relation for deduplicating stored
/// endset values; they are not type identity, so nothing that means a type
/// (a registration, a type index, a catalog key) may key on them.
///
/// A span collection: `Default` is `⟨⟩`, `FromIterator<Span>` is the same
/// verbatim construction [`Endset::from_spans`] performs, so a span pipeline
/// `.collect()`s here, and `IntoIterator` walks the decomposition in both
/// forms — borrowed ([`Spans`], what [`Endset::spans`] lends) and owned
/// ([`IntoSpans`], each span handed over as a copy of its own).
///
/// The spans stand in one shared block of exactly their length, and `⟨⟩`
/// holds none. `Clone` shares the block: a copy of an endset costs no span
/// and no `Tumbler` copy, so a caller that wants the endset again clones it
/// rather than collecting its spans anew.
///
/// `Extend` is the one collection trait deliberately absent: it is a
/// `&mut self` mutator, and an endset is verbatim at rest (ML2/RL1) — the
/// decomposition a write deposited is the decomposition a read gets back.
/// Growing one means building the new sequence and constructing from it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endset(
    #[serde(serialize_with = "sequence", deserialize_with = "held_spans")] Arc<[Span]>,
);

impl FromIterator<Span> for Endset {
    fn from_iter<I: IntoIterator<Item = Span>>(spans: I) -> Endset {
        Endset::from_spans(spans)
    }
}

impl Endset {
    /// Returns `⟨⟩`, the empty endset.
    ///
    /// It is distinct from any zero-width span, which M1's span constructor
    /// rejects outright. It holds no block and asks the heap for none.
    pub fn empty() -> Endset {
        Endset(Arc::default())
    }

    /// Builds an endset from `spans`, verbatim.
    ///
    /// The spans are stored exactly as given, never normalized at rest
    /// (ML2/RL1): M1's canonical form is a query-time key
    /// ([`coverage_class`](crate::coverage_class)), never the stored shape.
    /// MAKELINK and M10 content successors build here.
    ///
    /// The spans are moved into one block of exactly their length, and none
    /// where there is no span. A sequence that states its length exactly — a
    /// `Vec`, an array, a slice's clones — is moved there directly; any
    /// other is gathered first and then moved.
    pub fn from_spans(spans: impl IntoIterator<Item = Span>) -> Endset {
        let mut spans = spans.into_iter().peekable();
        if spans.peek().is_none() {
            return Endset::empty();
        }
        Endset(spans.collect())
    }

    /// Returns the readable decomposition.
    ///
    /// L5 reads an endset by membership, not position — this iterator is a
    /// representation view, not a positional contract. The same walk
    /// `&Endset` yields.
    pub fn spans(&self) -> Spans<'_> {
        Spans(self.0.iter())
    }

    /// Returns the number of spans in the stored sequence.
    ///
    /// It counts the decomposition, so a repeated span counts twice — the
    /// count the per-slot budget [`MAX_SLOT_SPANS`](crate::MAX_SLOT_SPANS)
    /// holds, the spans a slot keeps. ASN-0126's `|e|`, which the managed
    /// surface's [`Shape`](crate::Shape) gate counts, is the cardinality of
    /// the set of spans and counts a repeat once. The two agree exactly on a
    /// duplicate-free decomposition: every [`enc`]-built endset is one unless
    /// the caller names an address twice, and an `iextent`-built one (M5's
    /// construction) is one unless its resolution meets one I-extent twice —
    /// two specs naming one span, or content transcluded twice into what they
    /// name.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the endset is `⟨⟩`.
    ///
    /// The `e₃ ≠ ∅` write-boundary check (L3/ML6) reads this.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns whether some span of the endset contains `t`.
    ///
    /// That is `t ∈ coverage(e)`: `∃ s ∈ spans : s.contains(t)` — total over
    /// all of carrier T (the membership projection ASN-0086's pattern domain
    /// rides). Coverage, the coarser of the module's two matching regimes:
    /// every tumbler a span reaches, not just the addresses it denotes. The
    /// finer one — AD denotation, `x ∈ addrs(e)` — is [`Endset::addrs`].
    pub fn covers(&self, t: &Tumbler) -> bool {
        self.0.iter().any(|s| s.contains(t))
    }

    /// Returns the addresses the endset denotes (AD readback).
    ///
    /// Denotation, the finer regime: the start of each unit-depth span (a
    /// span `s` with `s == subtree_of(s.start())`); non-unit spans contribute
    /// nothing. `enc(X).addrs() = X`.
    pub fn addrs(&self) -> impl Iterator<Item = &Tumbler> {
        self.0.iter().filter(|s| is_unit_depth(s)).map(|s| s.start())
    }

    /// Returns whether every span is unit-depth — the address-denoting test.
    ///
    /// Vacuously true for `⟨⟩`. Selects
    /// [`coverage_class`](crate::coverage_class)'s exact denoted branch, and
    /// is verbatim the admission rule of the managed surface's `ty`
    /// (`NonAddressDenotingType`), so a caller can ask before it is refused.
    /// Strictly stronger than [`Endset::is_level_uniform`], which is what
    /// [`coverage_class`](crate::coverage_class) itself requires.
    pub fn is_address_denoting(&self) -> bool {
        self.spans().all(is_unit_depth)
    }

    /// Returns whether every span is level-uniform (`#start = #width`).
    ///
    /// That is exactly [`coverage_class`](crate::coverage_class)'s
    /// precondition, and the test a caller applies to an endset of its own
    /// making. Implied by [`Endset::is_address_denoting`] (a unit-depth span
    /// is its own start's subtree, so start and width share a length) and
    /// strictly weaker than it: a content endset of M5 `Run::iextent`s passes
    /// this, fails that wherever a run is wider than one position, and is a
    /// legal `coverage_class` input.
    pub fn is_level_uniform(&self) -> bool {
        self.spans().all(Span::is_level_uniform)
    }

    /// Returns the one address the endset denotes, if it denotes exactly one.
    ///
    /// It is the "unit-depth single-addr" slot test (ASN-0125 Df-DISC(ii)
    /// schema; the BH3 `target_of` single-address-G rule): every span
    /// unit-depth and exactly one distinct denoted address. A pure question
    /// about this endset, so it sits beside the module's other projections.
    ///
    /// This is what the `[K_sup]` sole-writer fences establish of every stored
    /// claim, and the test a reader of one applies to read its endpoints back
    /// — never [`Shape`](crate::Shape), whose span-count conformance is a gate
    /// on the managed surface and says nothing about denotation. Strictly
    /// stronger than `addrs().next()`, which takes the first unit-depth start
    /// where this refuses a slot naming several distinct addresses; the two
    /// agree on every claim the fences admit.
    pub fn single_denoted(&self) -> Option<&Tumbler> {
        if !self.is_address_denoting() {
            return None;
        }
        let mut denoted = self.addrs();
        let first = denoted.next()?;
        if denoted.any(|t| t != first) {
            return None;
        }
        Some(first)
    }

    /// Returns whether `self` and `other` hold one block: the same spans in
    /// the same storage, never merely equal ones.
    ///
    /// Crate-internal: the store's fold asks it, to leave a link whose type
    /// slot already is the held copy as it stands.
    pub(crate) fn same_block(&self, other: &Endset) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Returns the endset folded whole into a `SpanSet` — the one such fold.
    ///
    /// Crate-internal: concatenation, order-preserving, exactly M1's
    /// singleton+union, where an endset meets M1's set algebra — FOLLOWLINK's
    /// (F1/F3) read and [`coverage_class`](crate::coverage_class)'s partition
    /// of a content extent.
    pub(crate) fn to_spanset(&self) -> SpanSet {
        self.0.iter().cloned().collect()
    }
}

/// The borrowed component spans of an [`Endset`], in stored order.
///
/// They are what [`Endset::spans`] lends and what `&Endset` yields. Opaque,
/// so the storage decision stays M7's: the sequence is what a caller walks,
/// and the container it is walked out of is the endset's own business.
///
/// Opacity hides the *container*, never the walk's capabilities: the reverse
/// walk, the exact length and the fused guarantee are forwarded below, so a
/// reader of a slot need not collect it to size it or to read it from the
/// end, and `Clone` hands a second cursor at the same place, which copies no
/// span.
#[derive(Clone)]
#[must_use = "iterators are lazy and do nothing unless consumed"]
pub struct Spans<'a>(std::slice::Iter<'a, Span>);

impl<'a> Iterator for Spans<'a> {
    type Item = &'a Span;
    fn next(&mut self) -> Option<&'a Span> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<'a> DoubleEndedIterator for Spans<'a> {
    fn next_back(&mut self) -> Option<&'a Span> {
        self.0.next_back()
    }
}

impl ExactSizeIterator for Spans<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
}

impl std::iter::FusedIterator for Spans<'_> {}

/// Prints the cursor, not the spans.
///
/// The endset it came from is `Debug` already, and shows them.
impl fmt::Debug for Spans<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spans").finish_non_exhaustive()
    }
}

impl<'a> IntoIterator for &'a Endset {
    type Item = &'a Span;
    type IntoIter = Spans<'a>;
    fn into_iter(self) -> Spans<'a> {
        self.spans()
    }
}

/// The owned component spans of an [`Endset`], in stored order.
///
/// Each is handed over as a copy of its own — its start and its width, two
/// `Tumbler` copies a span — because an endset's block may be shared with
/// another holder, which keeps the spans it has. So `Endset::from_spans(e)`
/// and `enc(x).into_iter()` cost those copies for every span walked, and a
/// caller that wants the endset itself keeps or clones it, which costs none.
/// Carries the same reverse walk, exact length and fused guarantee as
/// [`Spans`], and `Clone`, a second cursor over the same block.
#[derive(Clone)]
#[must_use = "iterators are lazy and do nothing unless consumed"]
pub struct IntoSpans {
    /// The endset's block, held for the walk.
    spans: Arc<[Span]>,
    /// The position of the next span from the front.
    front: usize,
    /// One past the position of the next span from the back.
    back: usize,
}

impl Iterator for IntoSpans {
    type Item = Span;
    fn next(&mut self) -> Option<Span> {
        if self.front == self.back {
            return None;
        }
        let span = self.spans[self.front].clone();
        self.front += 1;
        Some(span)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.back - self.front;
        (left, Some(left))
    }
}

impl DoubleEndedIterator for IntoSpans {
    fn next_back(&mut self) -> Option<Span> {
        if self.front == self.back {
            return None;
        }
        self.back -= 1;
        Some(self.spans[self.back].clone())
    }
}

impl ExactSizeIterator for IntoSpans {
    fn len(&self) -> usize {
        self.back - self.front
    }
}

impl std::iter::FusedIterator for IntoSpans {}

/// Prints the cursor, not the spans — as for [`Spans`].
impl fmt::Debug for IntoSpans {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntoSpans").finish_non_exhaustive()
    }
}

impl IntoIterator for Endset {
    type Item = Span;
    type IntoIter = IntoSpans;
    fn into_iter(self) -> IntoSpans {
        IntoSpans {
            front: 0,
            back: self.0.len(),
            spans: self.0,
        }
    }
}

/// Returns whether a span is unit-depth (address-denoting).
///
/// A span is unit-depth iff it is exactly its own start's subtree span:
/// `s == subtree_of(s.start())` (§Core data model).
fn is_unit_depth(s: &Span) -> bool {
    *s == subtree_of(s.start())
}

/// A link value: a positional sequence of at least three endsets.
///
/// Its arity is `slots.len() ≥ 3` (ASN-0043 L3 *capacity*; every creation op
/// realizes exactly 3 — the arity-3 store, §Core data model). Positional
/// accessors (L6: slot index is a primitive), and one whole-value walk,
/// [`Link::slots`]. Derived `Eq` is structural, never link-value identity —
/// identity is the store address (L11b).
///
/// The slots stand in one shared block of exactly the link's arity, so a
/// `Clone` shares it and copies no endset: the store's map clones the links
/// of every node a deposit's path copies, and each such clone is a count
/// moved, never a block asked for.
///
/// Serde: a **symmetric shadow pair** — the derived `Serialize` emits the one
/// named `slots` field, as the sequence it is, and `Deserialize` reads that
/// same shape back through a private shadow into [`Link::new`], so the arity
/// floor holds at the trust boundary too. Load-bearing: [`crate::LinkState`]
/// rides M2 checkpoints, and the positional accessors index slots 0–2
/// directly, so a sub-arity value smuggled in through a decoded checkpoint
/// would fault inside the replay fold rather than at the boundary that
/// admitted it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "LinkShadow")]
pub struct Link {
    #[serde(serialize_with = "sequence")]
    slots: Arc<[Endset]>,
}

/// The deserialization shadow: the one `slots` field.
///
/// Its shape is the one the derived `Serialize` writes: a sequence of
/// endsets, read here as the sequence it is — one endset at a time
/// (`skep_address::decode::one_by_one`), room reserved from the count the
/// bytes declare for a few endsets and no further — and moved into the
/// link's own block by [`Link::new`].
#[derive(Deserialize)]
struct LinkShadow {
    #[serde(deserialize_with = "one_by_one")]
    slots: Vec<Endset>,
}

/// The deserialization mint path, routed through [`Link::new`].
///
/// # Errors
///
/// Refuses a shadow of fewer than three slots, so no decoded checkpoint can
/// smuggle in a link below the L3 arity floor.
impl TryFrom<LinkShadow> for Link {
    type Error = &'static str;
    fn try_from(shadow: LinkShadow) -> Result<Link, &'static str> {
        Link::new(shadow.slots).ok_or("link value has arity < 3 (the L3 capacity floor)")
    }
}

impl Link {
    /// Builds the standard triple `[e₁, e₂, e₃]`.
    ///
    /// It is the one shape every creation op realizes (the arity-3 store,
    /// §Core data model). Infallible, so a write path states the shape instead
    /// of discharging an arity `Option` that cannot be `None`; [`Link::new`]
    /// covers the general L3 capacity case.
    pub fn triple(from: Endset, to: Endset, ty: Endset) -> Link {
        Link {
            slots: Arc::new([from, to, ty]),
        }
    }

    /// Builds a link of arity ≥ 3 — the general L3-capacity constructor.
    ///
    /// `None ⇔ arity < 3` — the type floor only. `e₃ ≠ ∅` (L3) is a
    /// write-boundary check (`emit_core`'s gate / MAKELINK's ML6), not the
    /// type's (Conflicts §3).
    pub fn new(slots: impl IntoIterator<Item = Endset>) -> Option<Link> {
        let slots: Arc<[Endset]> = slots.into_iter().collect();
        if slots.len() < 3 {
            None
        } else {
            Some(Link { slots })
        }
    }

    /// Returns the arity, `|L| ≥ 3`.
    pub fn arity(&self) -> usize {
        self.slots.len()
    }

    /// Returns the slot sequence, in order.
    ///
    /// It is a representation view, not a positional contract: [`Link::slot`]
    /// stays the 1-based primitive (L6), and this is for the reads that are
    /// about the whole value rather than about a position in it.
    /// [`Endset::spans`] is its counterpart one level down. A caller that
    /// walks every slot asks here instead of indexing over `1..=arity()` and
    /// then discharging an `Option` the bound has already made `Some`.
    pub fn slots(&self) -> impl Iterator<Item = &Endset> {
        self.slots.iter()
    }

    /// Looks up a 1-based slot: `None` iff `slot < 1 ∨ slot > arity`.
    ///
    /// That is FOLLOWLINK's post-lookup arity bound.
    pub fn slot(&self, slot: usize) -> Option<&Endset> {
        if (1..=self.slots.len()).contains(&slot) {
            self.slots.get(slot - 1)
        } else {
            None
        }
    }

    /// Returns `e₁` (`FROM` = 1).
    pub fn from_slot(&self) -> &Endset {
        &self.slots[0]
    }

    /// Returns `e₂` (`TO` = 2).
    pub fn to_slot(&self) -> &Endset {
        &self.slots[1]
    }

    /// Returns `e₃` (`TYPE` = 3).
    pub fn type_slot(&self) -> &Endset {
        &self.slots[2]
    }

    /// Makes the type slot hold `held`'s block in place of its own.
    ///
    /// Crate-internal: the store's fold calls it with the one copy it holds
    /// of this link's type endset, so every link of one type endset shares
    /// one block of spans. The value does not move — `held` equals the slot
    /// it replaces, span for span. A link that alone holds its slots takes
    /// the block where they stand; one whose slots another holder shares —
    /// a deposit's record — takes a block of slots of its own, the other
    /// endsets shared into it.
    ///
    /// # Panics
    ///
    /// Panics in a debug build where `held` is not equal to the type slot.
    pub(crate) fn hold_type(&mut self, held: &Endset) {
        debug_assert_eq!(self.type_slot(), held, "the held copy is the type slot's own value");
        if self.type_slot().same_block(held) {
            return;
        }
        match Arc::get_mut(&mut self.slots) {
            Some(slots) => slots[2] = held.clone(),
            None => {
                self.slots = self
                    .slots
                    .iter()
                    .enumerate()
                    .map(|(position, slot)| if position == 2 { held } else { slot }.clone())
                    .collect();
            }
        }
    }
}

/// Encodes an address set canonically (AD): one unit-depth span per address.
///
/// The encoding is `⟨subtree_of(x) : x ∈ X⟩`, in `X`'s order and one span per
/// element, a sequence map rather than a set, so a repeated address is a
/// repeated span — stored as given, and counted once by the managed shape
/// gate, which counts a slot's spans as a set. It is exactly what the managed
/// surface (Emit_K/Nullify/assert_sup/claims) emits, with
/// `enc(X).addrs() = X`. "Canonical" in AD's sense — the standard encoding
/// of a name — and not in M1's: the spans are never normalized, so
/// `enc([doc, elem])` keeps a span inside another. Takes anything that
/// yields addresses by reference, so a slice, a `Vec` and a one-address
/// array `[addr]` all read the same at the call.
pub fn enc<'a>(addrs: impl IntoIterator<Item = &'a Address>) -> Endset {
    Endset::from_spans(addrs.into_iter().map(|a| subtree_of(a.tumbler())))
}
