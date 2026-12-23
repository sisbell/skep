//! §Public interface — the request and result value types, under the stated
//! derive policy (the marshaling seam M10 codes against).
//!
//! Every M6-owned request/result type here is a plain all-`pub`-field value
//! carrying **`Clone + Debug + PartialEq + Eq`**, plus `Serialize` wherever
//! its leaves carry it. The REQUEST types add `Hash` — [`Spec`],
//! [`RegionSpec`], [`CompareRegion`], and the paged COMPARE's go-ons
//! ([`OperandGoOn`], [`CompareGoOn`]), which a continuation hands in — as
//! M5's `VSpec` — the same shape one seam over — does, and for the reason the
//! fault vocabularies give: a consumer keying by a request cannot supply the
//! impl (both the trait and the type are foreign to it), and a caller
//! collapsing COMPARE's redundant repeated windows before sending is one. The
//! result types do not: no consumer keys by an answer, and [`DeliveryItem`]
//! could not follow (M4's `Val` has no `Hash`), so deriving on some answers
//! and not others would read as accident. Two departures from the plain
//! derive, each for a reason its own leaf gives:
//!
//! * [`DeliveryItem`]'s `Debug` is hand-written, because its address leaves'
//!   derived `Debug` spells every field out: the item renders a link address
//!   in M1's dotted decimal and a masked ispan as its origin and width, and a
//!   content item as its value's byte LENGTH, as `Val`'s own `Debug` does —
//!   never a payload byte. So every caller that wants to log, `expect` or
//!   `assert_eq!` a delivery reads it in one line.
//! * [`CorrPair`]/[`CompareReport`], and [`ComparePage`] with them, have no
//!   `Serialize`, because M5's `VPos` has none; a go-on has none because its
//!   place is a `Nat`. They are destructure-and-marshal values M10 writes out
//!   **field-by-field** — every leaf serializes individually, an address as
//!   itself and a `Nat`, `VPos`'s `pub` fields among them, in M1's written
//!   form of a natural (`skep_address::written::Natural`): ℕ has no serde of
//!   its own, so a natural is serialized only where its spelling is named,
//!   as [`DeliveryItem`]'s withheld width names it. [`LineNumbers`] has none
//!   for the same reason: a line's start is a `VPos`, and a [`Flagged`]
//!   number is a `Nat`.
//!
//! NOTHING here derives `Deserialize`, and that one is M6's own decision
//! rather than a leaf's: M10 constructs requests through M1's validating front
//! doors (`validate`, `Span::new`/`from_endpoints`), so an untrusted address
//! reaches M6 only as a value some M1 constructor has already admitted.
//!
//! [`Delivery`] and [`CompareReport`] are COLLECTIONS, and behave like std's:
//! `len`/`is_empty`/`iter`/`as_slice`, `IntoIterator` owned and borrowed,
//! `FromIterator`, and `Default` for the empty answer each genuinely returns.
//! A consumer iterates an answer without naming its representation, which the
//! orphan rule would otherwise forbid it from arranging for itself.
//! Not `Extend`: these are answers produced whole, never grown in place, and
//! the narrower promise is the honest one.

use std::fmt;
use std::sync::Arc;

use serde::Serialize;
use skep_address::{Address, Nat, Span};
use skep_arrangement::VPos;
use skep_content::Val;
use skep_kernel::Seq;

/// One document + one ordinal-level V-span of depth ≥ 2 — RETRIEVEV's
/// ordered, single-span idiom (ASN-0115: the spec-set is the ORDERED
/// `&[Spec]`; per-spec order is denotational, R5). Depth-COMPATIBILITY
/// (`#start == 2`) is consulting-state, not well-formedness, so a deeper
/// start is an admissible spec that resolves to ⟨⟩. The SET-shaped
/// operations (COMPARE, FINDDOCSCONTAINING) use [`RegionSpec`] instead.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Spec {
    pub doc: Address,
    pub span: Span,
}

/// One document + a finite set of V-spans — one `(d, S)` of the spec-set the
/// two SET-shaped operations take: COMPARE (content only; the `(dᵢ, Sᵢ)` of
/// ASN-0122's spec-set `ρ`) and FINDDOCSCONTAINING (the `(d_j, W_j)` of
/// ASN-0124's **vspec-set** `Q`, whose `W_j` is a **V-region** — FD-CONVEX is
/// why it is multi-span: a single span's convex denotation cannot name
/// scattered fragments exactly). Both take `&[RegionSpec]`, and COMPARE also
/// takes each region beside the arrangement it reads ([`CompareRegion`]).
///
/// "Region" is two corpus words, and this type sits under both. ASN-0124 FD-Q
/// calls the pair `(d_j, W_j)` itself a document-scoped V-REGION, so the
/// `region` a fault coordinate carries, and "region j" wherever this crate
/// goes through a request, count the `RegionSpec`s themselves. ASN-0122's
/// REGION `R_Σ(ρ)` is the instance set a whole spec-set denotes once each span
/// is clipped against its document's current arrangement — the union of its
/// regions' clipped parts, the thing COMPARE's report is confined to (X12 R1),
/// and the thing an empty resolution yields none of. This crate names that one
/// only as the OPERAND's region, or by its symbol.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct RegionSpec {
    pub doc: Address,
    pub spans: Vec<Span>,
}

/// One region of a COMPARE operand, with the arrangement its spans read.
///
/// `region` is the `(dᵢ, Sᵢ)` a [`RegionSpec`] names, and `own` picks the
/// arrangement its spans resolve against. Unset, the reading surface of
/// `region.doc`, as every region of [`Query::compare`] reads (crate doc,
/// *Which arrangement an operation answers from*). Set, the arrangement of the
/// address named itself. The two part at exactly a bare published document
/// whose chain has a member: the unset flag reads the trunk head (PUB-2.53),
/// the set flag the arrangement the document held before its first version —
/// frozen since that version's mint, a published document refusing every
/// in-place edit and a declared deposit landing on the head (PUB-2.66). That
/// arrangement is what a draft begun before version 1 was copied from, and
/// what a shot naming the bare document as its base reads its extent against.
/// Everywhere else the address named is its own reading surface, and the flag
/// changes nothing.
///
/// The flag rides each region, so one operand can read a base region as named
/// beside regions that float. `From<RegionSpec>` builds the unset form.
///
/// [`Query::compare`]: crate::Query::compare
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct CompareRegion {
    pub region: RegionSpec,
    pub own: bool,
}

/// Converts a region into the COMPARE region that reads its reading surface.
impl From<RegionSpec> for CompareRegion {
    fn from(region: RegionSpec) -> CompareRegion {
        CompareRegion { region, own: false }
    }
}

/// An item of a delivery. A DELIVERED ispan gives one `Content` item per atom
/// position and one `Bytes` item per maximal run of single-byte positions
/// (ASN-0115 R3 exactness, held position for position: the wire's one
/// renderer feeds a `Bytes` item byte by byte into the same per-byte run a
/// one-byte `Content` item joins, and the delivery budget admits an ispan's
/// WIDTH in positions): a content position delivers its stored value (an
/// `Arc` clone — cheap, never a byte copy) or, inside a stretch, its ispan's
/// bytes (one allocation per piece); a link position delivers the
/// address-as-reference and never reads M4.
///
/// The WITHHELD arm (PUB round 2, lane 3.3, §4; PUB-6.41) is the one item
/// that stands for an ISPAN rather than a position: an ispan the reading principal
/// may not read is emitted AT ITS OWN POSITION rather than dropped — one item
/// per masked ISPAN, carrying the origin DOCUMENT and the ispan's width. It MUST
/// NOT coalesce (PUB-6.58): two non-contiguous masked ispans, one origin or
/// not, are two items, never one of the summed width. The consult is per-ispan
/// against the ispan's ORIGIN document (M1's `document_of` of the ispan's
/// I-start, which block uniformity makes the origin of every position in it);
/// an unregistered origin — RES-162's unheld origin — takes this arm
/// directly, the predicate being contracted to registered documents
/// (PUB-6.37). The extent forms (`doc_vspan`/`doc_vspanset`) are EXCLUDED —
/// they deliver no positions.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub enum DeliveryItem {
    Content(Val),
    Ref(Address),
    /// A masked ispan (PUB-6.41): `origin` is the ispan's origin DOCUMENT and
    /// `width` the number of positions withheld, emitted at the ispan's own
    /// position.
    Withheld {
        origin: Address,
        #[serde(serialize_with = "skep_address::written::natural::serialize")]
        width: Nat,
    },
    /// A maximal run of consecutive single-byte positions, as one item: the
    /// bytes of one piece of a stored stretch, in V-order, `bytes[k]` the
    /// value at the piece's first position plus `k`. The one renderer feeds
    /// it byte by byte into the per-byte run a one-byte `Content` item joins,
    /// so the wire item is the same whichever form delivered it; a reader
    /// that counts positions sums its length. `Debug` renders its byte count,
    /// never a byte.
    Bytes(Arc<[u8]>),
    /// One position's composite value, given by its length in bytes: the
    /// value is longer than the longest the request wants (ENG-2475's mark).
    ///
    /// It never stands for a single-byte position, whose value is one of a
    /// run and comes whole whatever the request wants.
    LongValue {
        /// The value's length, in bytes.
        bytes: u64,
    },
}

/// Weighs a delivery as it is built, for the caller that answers it.
///
/// M6 counts a delivery in positions and holds no measure of its bytes: what
/// an item costs to send, and the most an answer may cost, are the caller's
/// (ENG-2471). The weigher is asked of each item before the delivery keeps
/// it, in delivery order, and counts the items it lets in. The first item it
/// refuses ends the delivery ([`RetrieveError::TooManyItems`]).
///
/// [`RetrieveError::TooManyItems`]: crate::RetrieveError::TooManyItems
pub type Weigher<'a> = dyn FnMut(&DeliveryItem) -> Result<(), Overweight> + 'a;

/// A [`Weigher`]'s refusal of an item: the budget, and what of the item fits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overweight {
    /// The budget the item would pass, by the weigher's own measure.
    pub budget: u64,
    /// How many of the item's positions, from its first, the budget still
    /// lets in: 0 for an item of one position.
    pub fits: u64,
}

/// Renders a content item by its value's BYTE LENGTH, as `Val`'s own `Debug`
/// does — never a payload byte — a byte-run item by its length the same way,
/// and a link item by its address in M1's dotted decimal, where a derive
/// would spell the address out field by field. Shape: `Content(n bytes)` /
/// `Ref(c₁.….c_#t)` / `Withheld(origin, width wide)` / `Bytes(n bytes)` /
/// `LongValue(n bytes)`.
impl fmt::Debug for DeliveryItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeliveryItem::Content(v) => write!(f, "Content({} bytes)", v.len()),
            DeliveryItem::Ref(a) => write!(f, "Ref({a})"),
            DeliveryItem::Withheld { origin, width } => {
                write!(f, "Withheld({origin}, {width} wide)")
            }
            DeliveryItem::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            DeliveryItem::LongValue { bytes } => write!(f, "LongValue({bytes} bytes)"),
        }
    }
}

/// RETRIEVEV's result: per-spec concatenation in submitted order,
/// ascending-V within each spec, no merge, no dedup, no global sort
/// (ASN-0115 R3/R5/R8); one `Content` item per delivered atom position, one
/// `Bytes` item per maximal run of delivered single-byte positions and one
/// item per withheld ispan, as [`Delivery::len`] counts, an atom longer than
/// the request wants given by its length. `Default` is the
/// empty delivery, which is the exact answer to an empty spec-set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Delivery(pub Vec<DeliveryItem>);

impl Delivery {
    /// The delivery's items — delivered and withheld alike — in delivery
    /// order.
    pub fn as_slice(&self) -> &[DeliveryItem] {
        &self.0
    }

    /// How many ITEMS the delivery carries — one per atom position of each
    /// delivered ispan, one per maximal ispan of its single-byte positions
    /// ([`DeliveryItem::Bytes`], standing for every position of the ispan), and
    /// one per withheld ispan, however many positions it spans. Fewer than the
    /// positions delivered wherever a byte-run item stands for several (R3's
    /// one-per-position exactness holds at the wire's renderer, which expands
    /// it, and in the delivery budget, which admits positions).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the delivery carries no item at all: an empty spec-set, or one
    /// whose spans all resolved empty (R6). NOT "nothing was delivered": a
    /// delivery whose every ispan is masked delivers nothing and is not empty,
    /// carrying one [`DeliveryItem::Withheld`] per masked ispan.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Borrowed items in delivery order — what iterating `&Delivery` yields.
    pub fn iter(&self) -> std::slice::Iter<'_, DeliveryItem> {
        self.0.iter()
    }
}

impl IntoIterator for Delivery {
    type Item = DeliveryItem;
    type IntoIter = std::vec::IntoIter<DeliveryItem>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a Delivery {
    type Item = &'a DeliveryItem;
    type IntoIter = std::slice::Iter<'a, DeliveryItem>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// Collect AS GIVEN: the order a delivery is collected in IS its delivery
/// order (R5/R8 — no merge, no dedup, no sort).
impl FromIterator<DeliveryItem> for Delivery {
    fn from_iter<I: IntoIterator<Item = DeliveryItem>>(it: I) -> Delivery {
        Delivery(it.into_iter().collect())
    }
}

/// SHOWDELETIONS' result (ASN-0075): each half is the deduped,
/// Tumbler-ordered set of I-addresses deleted-from-one document yet
/// current-in-the-other — the existing I-addresses themselves (D-IDENT),
/// never copies, T1-orderable (D-ORD). Both halves are CONTENT I-addresses:
/// the two predicates are defined over `dom(C)` alone, so no link address can
/// appear in either (D-SUBSP). `Default` is the two-empty-halves answer two
/// registered-empty documents genuinely yield.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Deletions {
    /// `DeletedFromAWithB` — `DELETED(a, d_a) ∧ CURRENT(a, d_b)`.
    pub deleted_from_a_with_b: Vec<Address>,
    /// `DeletedFromBWithA` — `DELETED(a, d_b) ∧ CURRENT(a, d_a)`.
    pub deleted_from_b_with_a: Vec<Address>,
}

/// One COMPARE correspondence (ASN-0122): the two feet resolve to one shared
/// I-address SEQUENCE of `width` positions (X10(c); in this per-overlap
/// report, always one ispan) — slot 1 drawn from operand ρ₁, slot 2 from ρ₂
/// (X12). NOT `Serialize` (derive policy above): it carries M5's `VPos`,
/// which is not, so M10 marshals this field-by-field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorrPair {
    pub d1: Address,
    pub u1: VPos,
    pub d2: Address,
    pub u2: VPos,
    /// How many consecutive positions the two feet share — at least ONE in
    /// every reported pair, since a correspondence is emitted only for a
    /// non-empty I-overlap. So expanding a pair into its `width` position
    /// pairs (X10) is a faithful re-reading of the report: no pair vanishes
    /// under the expansion.
    pub width: Nat,
}

/// COMPARE's result: ASN-0122's report `Γ` — a LIST of correspondence pairs
/// whose denotation `⟦Γ⟧` is the correspondence relation, complete and sound
/// (X12 R1–R2) in one deterministic presentation (R3; finer-than-maximal —
/// R4's canonical form is not required). NOT `Serialize` — see [`CorrPair`].
/// `Default` is the empty report two operands whose regions share no address
/// yield.
///
/// `PartialEq` IS EQUALITY OF THE LISTING, which is strictly finer than X12's
/// report *equivalence* (`⟦Γ₁⟧ = ⟦Γ₂⟧`). Conformance is denotational and
/// "representation granularity is free", so two conforming reports of one
/// comparison may compare unequal — splitting a pair into two abutting pairs
/// changes the listing and nothing reported. A consumer comparing reports
/// ACROSS implementations, or across a licensed presentation change (R4),
/// compares denotations rather than listings; `==` answers the narrower
/// question of whether two reports are the same list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompareReport(pub Vec<CorrPair>);

impl CompareReport {
    /// The reported correspondences, in presentation order.
    pub fn as_slice(&self) -> &[CorrPair] {
        &self.0
    }

    /// How many correspondences were reported.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the two operands' regions share no address at all.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Borrowed correspondences in presentation order — what iterating
    /// `&CompareReport` yields.
    pub fn iter(&self) -> std::slice::Iter<'_, CorrPair> {
        self.0.iter()
    }
}

impl IntoIterator for CompareReport {
    type Item = CorrPair;
    type IntoIter = std::vec::IntoIter<CorrPair>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a CompareReport {
    type Item = &'a CorrPair;
    type IntoIter = std::slice::Iter<'a, CorrPair>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// Collect AS GIVEN — the presentation order is [`Query::compare`]'s to fix
/// (X12 R3), not this constructor's to impose.
///
/// [`Query::compare`]: crate::Query::compare
impl FromIterator<CorrPair> for CompareReport {
    fn from_iter<I: IntoIterator<Item = CorrPair>>(it: I) -> CompareReport {
        CompareReport(it.into_iter().collect())
    }
}

/// Where one operand of a paged COMPARE goes on, and the state its pages
/// are of ([`Query::compare_page`]).
///
/// It is the go-on every paged read hands back (M8's `GoOn`: the next page's
/// first ordinal, the arrangement read there, and a position that says the
/// state has not moved), its three members restated for an operand, which is
/// a list of regions over several documents where an image's region is
/// spans of one. M6 names no M8 type, so the shape is restated here and the
/// two cards name each other; M10 marshals both as one wire object.
///
/// A plain record: its fields are public and independent, and the relations
/// below are postconditions of the read that returns one.
///
/// [`Query::compare_page`]: crate::Query::compare_page
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperandGoOn {
    /// The place in the operand the next page begins at.
    ///
    /// The operand's places are the positions its spans name, end to end in
    /// its own order — its regions as submitted, each region's spans in
    /// order — counted from 1, a span naming its `count` positions whatever
    /// its document arranges of them. So one number names a region, a span
    /// of it and an ordinal in that span, and a continuation sends the
    /// operand as first sent, cut nowhere. A page ends at a block's reach,
    /// never inside one, so this is the place of the first block not read.
    pub at: Nat,
    /// The arrangement read at that place: the reading surface of the
    /// region it falls in, or the address that region names where its flag
    /// is set.
    pub surface: Address,
    /// The latest `arranged_at` among the arrangements the operand's
    /// regions read, as the page read them.
    ///
    /// `None` where none of them has one. For an operand of one region it
    /// is that arrangement's own, as an image's go-on carries; for one of
    /// several it is the operand's state in one position: a write to any of
    /// its arrangements, and a landing that moves any region's readers to a
    /// new member, carries a position past every one before it.
    pub arranged_at: Option<Seq>,
}

/// Where a paged COMPARE goes on: one go-on an operand.
///
/// A short page hands it back as its `next`, and the continuation hands it
/// in whole beside both operands as first sent. `rho1` names where the page
/// of the first operand the next call joins begins — the same page, while
/// the second operand has pages left against it, or the one after — and
/// `rho2` where the second's begins: its next page, or its first place
/// again at each new page of the first.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CompareGoOn {
    pub rho1: OperandGoOn,
    pub rho2: OperandGoOn,
}

/// One page of a COMPARE ([`Query::compare_page`]): a plain record.
///
/// [`Query::compare_page`]: crate::Query::compare_page
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComparePage {
    /// The correspondences between the call's page of each operand, in the
    /// one presentation.
    ///
    /// The pages' reports together are the whole report
    /// ([`CompareReport::of_pages`]).
    pub rep: CompareReport,
    /// Where the rest begins, or `None` where the page ends the report.
    ///
    /// It is the one way a caller tells a short page from the whole: `Some`
    /// exactly where an operand resolves a block past the pages joined so
    /// far, and both operands resolve a block at all.
    pub next: Option<CompareGoOn>,
}

/// One number the line read answers, with its flag.
///
/// `masked` is true when an ispan withheld from the reader lies at or before
/// what `number` numbers: at or before the position asked, at or before the
/// position a line starts at, and anywhere in the document for the line
/// count. A withheld ispan counts no line break, so a flagged number is the
/// reader's own count, the one a walk of the delivery it is served would
/// reach, and may differ from another reader's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Flagged<T> {
    /// The number answered.
    pub number: T,
    /// Whether a withheld ispan lies at or before what `number` numbers.
    pub masked: bool,
}

/// The line read's result: lines, line starts and the line count.
///
/// Numbers only, no value. `positions` and `lines` answer the request's two
/// lists entry for entry, in request order, a repeated entry answered each
/// time it is asked.
///
/// **The rule.** A line break is a content position whose value is the
/// single byte `0x0A`, as M4 counts one: a byte of a stretch or a one-byte
/// value, never `\r`, never U+2028, and never an atom, whatever its bytes.
/// Line 1 starts at position 1, and line `N` one position past line break
/// `N − 1`. Text after the last line break is a line, and a document ending
/// in a line break has no empty last line. An empty document has no line.
///
/// No `Serialize`, the module doc says why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineNumbers {
    /// The line each listed position lies on, counted from one.
    ///
    /// A position inside a withheld ispan is on the line that ispan starts on.
    /// The position one past the document's end is on the line an insert
    /// there would begin or extend: the last line, or the one after it where
    /// the document ends in a line break, and line 1 of an empty document.
    pub positions: Vec<Flagged<Nat>>,
    /// The position each listed line starts at.
    ///
    /// `None` where the number names no line of the document: zero, and any
    /// number past `count`.
    pub lines: Vec<Option<Flagged<VPos>>>,
    /// How many lines the document holds.
    ///
    /// Its line breaks, and one more where it is non-empty and its last
    /// position is not a line break.
    pub count: Flagged<Nat>,
}
