//! The `Ispan` value: one contiguous I-extent placed in an arrangement (§A).
//!
//! It holds the ispan's own position arithmetic and the one admissible
//! Ispan→Span lift ([`Ispan::iextent`]).
//!
//! The arithmetic divides by whether a caller can get the question wrong.
//! [`Ispan::addrs`], [`Ispan::into_addrs`] and [`Ispan::reach`] take no offset, so
//! they are total and published; [`Ispan::tumbler_at`] is private to this
//! module and [`Ispan::addr_at`] and [`Ispan::offsets_covered_by`] (with the
//! [`OffsetRange`] it answers in) are crate-private, the first two carrying a
//! `k ≤ width` precondition nothing can report and the third an operand the
//! level-class discipline governs.

use std::borrow::Borrow;
use std::error::Error;
use std::fmt;

use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};
use skep_address::{intersect, ordinal, shift, validate, Address, Nat, Span, Tumbler};

/// One arrangement ispan: `width` consecutive I-addresses starting at `i_start`.
///
/// It occupies implicit consecutive V-ordinals (§Core data model —
/// V-positions are never stored; an ispan's V-start is a prefix sum, which is
/// what makes D-SEQ★/D-CTG★/D-MIN★ hold by construction).
///
/// **Standing invariants**: every `Ispan` has `width ≥ 1` and an `i_start` that
/// is a full element position — `doc·0·subspace·ordinal`, an element field of
/// exactly two components — so its last component is the ordinal. That
/// second clause is the one the position arithmetic stands on, and element
/// level alone does not supply it: T4b admits element fields of any length
/// ≥ 1, so a subspace base `doc·0·subspace` is element-level too, and
/// advancing its last component walks the subspace id rather than an
/// ordinal (M1's TA7a hazard, stated on `shift`). `Ispan::admits_start` is the
/// predicate; both invariants hold for every `Ispan` in the process, not
/// merely for every one this crate minted.
///
/// Fields are crate-private: a foreign crate can neither build an `Ispan` by
/// struct literal nor mutate one it holds — including an owned `Ispan` that
/// `resolve` returns or that a caller clones out of `content_ispans` or
/// `link_ispans` — so ispans are read-only across every seam (M6/M7/M8 read via
/// the [`i_start`](Ispan::i_start)/[`width`](Ispan::width) accessors).
/// [`Ispan::new`] is the sole foreign constructor, and it is also the
/// deserialization path: a decoded Ispan re-enters it through the serde shadow
/// below, so a journalled [`ContentPlace`](crate::M5Rec::ContentPlace) cannot
/// carry an Ispan the constructor would refuse, and a journalled
/// [`LinkSeat`](crate::M5Rec::LinkSeat) — which carries a bare `Address` and
/// so re-enters T4 alone — is minted through it by the fold. That is what
/// justifies the `.expect`s in the ispan's own position arithmetic — they rest
/// on the type, not on M2's checkpoint integrity.
///
/// The seal as a foreign crate meets it, a twin and two refusals: the twin
/// builds an ispan through the door and reads it back, and each refusal below
/// it is the twin with one act changed — a struct literal in place of the
/// door, then a field written, its binding made `mut` for the write. A bare
/// `compile_fail` is satisfied by any compile error, so the twin is what
/// keeps each refusal a statement about the fields' privacy: were the
/// surrounding code to stop compiling for another reason, the twin turns
/// red. (The error codes are checked on nightly only.)
///
/// ```
/// use skep_address::{validate, Nat, Tumbler};
/// use skep_arrangement::Ispan;
/// let comps = [1u32, 0, 1, 0, 1, 0, 1, 1].map(Nat::from);
/// let start = validate(Tumbler::new(comps).unwrap()).unwrap();
/// let ispan = Ispan::new(start.clone(), Nat::from(2u32)).unwrap();
/// assert_eq!((ispan.i_start(), ispan.width()), (&start, &Nat::from(2u32)));
/// ```
/// ```compile_fail,E0451
/// use skep_address::{validate, Nat, Tumbler};
/// use skep_arrangement::Ispan;
/// let comps = [1u32, 0, 1, 0, 1, 0, 1, 1].map(Nat::from);
/// let start = validate(Tumbler::new(comps).unwrap()).unwrap();
/// let ispan = Ispan { i_start: start.clone(), width: Nat::from(2u32) };
/// assert_eq!((ispan.i_start(), ispan.width()), (&start, &Nat::from(2u32)));
/// ```
/// ```compile_fail,E0616
/// use skep_address::{validate, Nat, Tumbler};
/// use skep_arrangement::Ispan;
/// let comps = [1u32, 0, 1, 0, 1, 0, 1, 1].map(Nat::from);
/// let start = validate(Tumbler::new(comps).unwrap()).unwrap();
/// let mut ispan = Ispan::new(start.clone(), Nat::from(2u32)).unwrap();
/// ispan.width = Nat::from(0u32);
/// assert_eq!((ispan.i_start(), ispan.width()), (&start, &Nat::from(2u32)));
/// ```
///
/// `Hash` agrees with `Eq`: an ispan is its start and its width, so a set or map
/// keyed on ispans keys on exactly that pair, and no caller spells a proxy key
/// that could drop half of it. There is no `Ord`. An ispan's place in an
/// arrangement is its V-order, which the value does not carry; an I-order
/// derived from the fields would let `ispans.sort()` compile on the V-ordered
/// sequences `resolve` returns and `content_ispans` lends, once collected, and
/// scramble them.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "IspanShadow")]
pub struct Ispan {
    // Crate-visible so the ispan-list, the ispan union and J0's two allocation
    // steps (`ops::allocate_for_placement` and
    // `ops::allocate_stretch_for_placement`) build runs, and the ispan-list
    // widens them, without the checked door; `Ispan::admits_start` lists those
    // sites and what each keeps (ARCHITECTURE.md §The arrangement, "One door
    // for an ispan").
    pub(crate) i_start: Address,
    #[serde(with = "skep_address::written::natural")]
    pub(crate) width: Nat,
}

/// Why [`Ispan::new`] refused: the clause of the standing invariant broken.
///
/// One variant per clause, as M1's `T12Clause` and `ElemError` name theirs.
/// Which answers when both clauses are broken is [`Ispan::new`]'s to state, and
/// it does (`ZeroWidth`); declaration order carries no contract, as in every
/// error type of this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IspanError {
    /// `width == 0`: an ispan holds at least one position.
    ZeroWidth,
    /// `i_start` is not a full element position `doc·0·subspace·ordinal`.
    ///
    /// That is an element field of exactly two components, the shape the
    /// ispan's ordinal arithmetic stands on.
    NotAnElementPosition,
}

impl fmt::Display for IspanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IspanError::ZeroWidth => "ispan: width must be ≥ 1",
            IspanError::NotAnElementPosition => {
                "ispan: i_start is not a full element position (doc·0·subspace·ordinal)"
            }
        })
    }
}
impl Error for IspanError {}

/// The deserialization mint path: the serde `try_from` shadow.
///
/// M1's `Address`/`Span`/`Tumbler` each carry one too. An ispan is decoded
/// field-by-field, then re-entered through [`Ispan::new`], so a `width = 0` or
/// a start that is not a full element position in a journal or a checkpoint
/// is a decode failure M2 reports as corruption — naming the clause, the
/// constructor's own [`IspanError`] being the failure — rather than a value the
/// next fold to touch it trips on: a zero width panics [`Ispan::iextent`], and
/// a start that is not a full element position has its last component
/// advanced as an ordinal when it is not one.
///
/// It reads exactly what an `Ispan` writes: the same two fields in the same
/// order, the start as M1 writes an address and the width in M1's written
/// form of a natural (`skep_address::written`), and `Serialize` is derived
/// on `Ispan` itself, so the shadow costs the encoding nothing. The width is
/// built as it is read, so a decoded ispan holds what a built one holds.
#[derive(Deserialize)]
struct IspanShadow {
    i_start: Address,
    #[serde(with = "skep_address::written::natural")]
    width: Nat,
}

impl TryFrom<IspanShadow> for Ispan {
    type Error = IspanError;
    fn try_from(s: IspanShadow) -> Result<Ispan, IspanError> {
        Ispan::new(s.i_start, s.width)
    }
}

/// A nonempty half-open range `[lo, hi)` of one ispan's own offsets.
///
/// Its offsets are the positions of that ispan which some span covers, within
/// `[0, width]`. It is the answer [`Ispan::offsets_covered_by`] gives, given a
/// name because it is one thing: the two bounds never travel apart, and the
/// quantity the I→V read actually wants from them is
/// [`width`](OffsetRange::width), which the range derives rather than its
/// reader.
///
/// **Nonempty is the invariant**, and it is why `width` is total: `lo < hi`
/// always, "covers none" being `None` rather than an empty range. The fields
/// are private to this module and [`Ispan::offsets_covered_by`] is the only
/// producer outside this module's tests, so no reader can forge a range the
/// subtraction would underflow on — both of that method's branches establish
/// the strict inequality, the intersect branch from `start < reach` on the
/// intersection it found and the boundary-search branch from its explicit
/// `k_lo < k_hi` test.
///
/// Named fields, not a tuple: both bounds are `Nat`, so a positional
/// destructuring would put them back within swapping distance of each other —
/// the reason [`VPos`](crate::VPos) and the span reader's `OrdinalVSpan`
/// carry theirs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OffsetRange {
    /// The first covered offset.
    lo: Nat,
    /// One past the last covered offset.
    hi: Nat,
}

impl OffsetRange {
    /// Returns the offset where the covered range opens.
    ///
    /// It is the ispan offset whose V-position is the first the covering span
    /// reaches.
    pub(crate) fn lo(&self) -> &Nat {
        &self.lo
    }

    /// Returns how many of the ispan's positions the range covers, `hi − lo`.
    ///
    /// It is the count a V-range is built from, derived here rather than at
    /// the read that needs it, and ≥ 1 by the standing nonemptiness invariant.
    pub(crate) fn width(&self) -> Nat {
        &self.hi - &self.lo
    }
}

/// Returns the walk both address iterators share: offsets `[0, width)`.
///
/// It walks in I-order, which is V-order, over an ispan held by reference or by
/// value: `Borrow<Ispan>` admits both, so one body serves the borrowing form
/// ([`Ispan::addrs`]) and the taking form ([`Ispan::into_addrs`]), and neither
/// clones the ispan to reach it.
fn addrs_of<R: Borrow<Ispan>>(ispan: R) -> impl Iterator<Item = Address> {
    let mut k = Nat::zero();
    std::iter::from_fn(move || {
        let ispan = ispan.borrow();
        (k < ispan.width).then(|| {
            let a = ispan.addr_at(&k);
            k = &k + &Nat::one();
            a
        })
    })
}

impl Ispan {
    /// Returns whether `a` may start an ispan: a full element position.
    ///
    /// A full element position is `doc·0·subspace·ordinal`. This is the one
    /// definition of what the position arithmetic below requires of a start,
    /// so [`Ispan::new`] and the link seat's shape check (`stage_seat_link`)
    /// ask one question rather than each spelling a clause.
    ///
    /// The element field must be exactly two components. `Some` alone —
    /// element level, `zeros(a) = 3` — is not enough: T4b admits element
    /// fields of any length ≥ 1, so a one-component field is a subspace base
    /// whose last component is the subspace id, and a longer one is a
    /// subdivision T7 leaves open whose last component is not an ordinal
    /// either. In both cases the ordinal advance of
    /// [`tumbler_at`](Ispan::tumbler_at) would move something that is not an
    /// ordinal.
    ///
    /// **The crate's own sites** build or widen an `Ispan` without [`Ispan::new`],
    /// each keeping both invariants by its own argument; a new site joins this
    /// list, or the invariants are re-examined. The propagating sites build by
    /// struct literal from a start that already is a full element position —
    /// another ispan's start, an in-crate ordinal shift of one, which keeps
    /// the element field's two components, or the origin and the ordinal of
    /// a place a list holds, an origin being a full element position less
    /// its ordinal and a place's ordinal and width each 1 or more
    /// (`ispan_list/place.rs`, whose `address_at` is the one site that builds
    /// an address from an origin). They are: the ispan a place stands for
    /// (`Lent::to_ispan`, where a walk's view, a rendering by ispan sequences or
    /// a cut of a leaf wants it owned); the ispan-list's one part, of a whole
    /// ispan (`part_of`) or of a place (`ispan_part`) — either piece of an ispan a
    /// cut of the tree builder's `keep` falls inside, and the clip under
    /// every range walk: `resolve`, the address form read at the member;
    /// two touching ispans joined past a machine word (`joined`: the left
    /// one's start, the two positive widths summed); and an ispan union's
    /// merged pieces (`UnionPiece::to_ispan`). The originating sites
    /// establish it at their own door, and they are J0's two allocation steps,
    /// which the shot's re-insert shares with INSERT:
    /// `allocate_for_placement`, the per-atom step, places what
    /// `M3State::mint_content` returns, and `allocate_stretch_for_placement`,
    /// the per-byte-run step, places the range `M3State::mint_content_range`
    /// opens — `doc·0·s_C·ordinal` by construction, as wide as the bytes it
    /// writes, and no caller flushes an empty ispan. The `LinkSeat` fold
    /// originates an ispan too but is no site of this list: it mints through
    /// [`Ispan::new`], since a replayed record's `Address` re-enters only M1's
    /// `validate` and T4-validity does not imply a full element position. One
    /// site widens a built ispan: `extend_or_push_ispan`, a positive width added
    /// to a positive width, the start untouched.
    pub(crate) fn admits_start(a: &Address) -> bool {
        a.element_field().is_some_and(|e| e.len() == 2)
    }

    /// Builds an ispan through the checked constructor, the one door.
    ///
    /// Every Ispan that is not built by M5's own emission sites walks through
    /// here, an external producer and a decoded journal or checkpoint alike —
    /// the serde `try_from` shadow routes deserialization into this function.
    ///
    /// Field privacy then closes the mutate-after-obtain path: a foreign
    /// holder cannot later set `width = 0` or swap `i_start` on any Ispan it
    /// obtained, owned or borrowed.
    ///
    /// # Errors
    ///
    /// Refuses with the clause broken: [`IspanError::ZeroWidth`] when
    /// `width == 0`, whatever the start, else
    /// [`IspanError::NotAnElementPosition`] when `i_start` is not a full element
    /// position `doc·0·subspace·ordinal`.
    pub fn new(i_start: Address, width: Nat) -> Result<Ispan, IspanError> {
        if width.is_zero() {
            return Err(IspanError::ZeroWidth);
        }
        if !Ispan::admits_start(&i_start) {
            return Err(IspanError::NotAnElementPosition);
        }
        Ok(Ispan { i_start, width })
    }

    /// Returns `i_start`, the ispan's first I-address.
    ///
    /// With [`width`](Ispan::width), this is the only foreign field access.
    pub fn i_start(&self) -> &Address {
        &self.i_start
    }

    /// Returns the ispan's width, ≥ 1 by the standing invariant.
    pub fn width(&self) -> &Nat {
        &self.width
    }

    /// Returns the tumbler at offset `k`: `i_start` advanced by `k` ordinals.
    ///
    /// Offsets `k ∈ [0, width)` are the ispan's own positions; `k = width` is
    /// its exclusive reach.
    ///
    /// **Precondition.** `k ≤ width` — the caller's obligation, and one
    /// nothing can report. Past the reach the shift still yields a well-formed
    /// tumbler, which [`addr_at`](Ispan::addr_at) still validates: an address
    /// outside this ispan, indistinguishable from one it holds.
    ///
    /// This is the one place the raw `shift` is applied to an ispan, and the one
    /// place the safety argument is made: the standing full-element-position
    /// invariant ([`admits_start`](Ispan::admits_start) — an element field of
    /// exactly two components, so the last component is the ordinal) puts
    /// every such shift inside M1's stated safe window, never the TA7a
    /// text→link mis-shift of a subspace base. Every other position question
    /// in the crate — [`addr_at`](Ispan::addr_at), [`reach`](Ispan::reach),
    /// [`iextent`](Ispan::iextent), the ispan-list's I-adjacency test — is asked
    /// of the ispan through one of those, so the argument is discharged once.
    ///
    /// Private to this module, for the sake of that same precondition: an
    /// offset is a thing a caller can get wrong, and the ispan's own arithmetic
    /// — [`addr_at`](Ispan::addr_at), [`reach`](Ispan::reach) and the boundary
    /// search — is its only caller outside this module's tests. A consumer
    /// wanting the positions asks [`addrs`](Ispan::addrs) or
    /// [`into_addrs`](Ispan::into_addrs); one wanting the exclusive end asks
    /// [`reach`](Ispan::reach), which takes no offset at all. Every published
    /// question about an ispan is therefore total.
    ///
    /// # Panics
    ///
    /// Panics in a debug build where `k > width`, because a value is the
    /// wrong answer to a broken precondition.
    fn tumbler_at(&self, k: &Nat) -> Tumbler {
        debug_assert!(
            *k <= self.width,
            "ispan offset past the reach: k ≤ width is the caller's obligation"
        );
        shift(self.i_start.tumbler(), k)
    }

    /// Returns the `Address` at offset `k`, re-validated.
    ///
    /// It is the ispan's start advanced by `k` ordinals. Ordinal-shifting a
    /// valid element I-start preserves T4-validity, so the `.expect` flags an
    /// internal-invariant violation, never a domain case.
    ///
    /// **Precondition.** `k ≤ width`, as the shift requires.
    ///
    /// Crate-private for the precondition it inherits, and for the reason
    /// [`tumbler_at`](Ispan::tumbler_at) states: past the reach this answers
    /// with a T4-valid element address outside the ispan, which no caller could
    /// tell from one the ispan holds and no release build stops on.
    ///
    /// # Panics
    ///
    /// Panics in a debug build where `k > width`, at the shift's check.
    pub(crate) fn addr_at(&self, k: &Nat) -> Address {
        validate(self.tumbler_at(k))
            .expect("ordinal shift of a valid element I-start is T4-valid by construction")
    }

    /// Returns the tumbler one I-step past the ispan's last position.
    ///
    /// It is the exclusive end of the ispan's I-extent, `i_start` advanced by
    /// `width`: the half-open upper bound every question about where an ispan
    /// *ends* wants. [`iextent`](Ispan::iextent) is `[i_start, reach)`, and two
    /// ispans are I-adjacent exactly when the right one starts where the left
    /// one reaches.
    ///
    /// **No precondition**, which is the point of publishing it: there is no
    /// offset to get wrong, so a consumer asking for an ispan's end cannot ask
    /// for something else by miscounting. `Tumbler` rather than `Address`
    /// because the reach is a bound and not a position — it names the first
    /// address the ispan does not hold, which the ispan has no claim about.
    pub fn reach(&self) -> Tumbler {
        self.tumbler_at(&self.width)
    }

    /// Returns the ispan's addresses: offsets `[0, width)`, in I-order.
    ///
    /// I-order is also V-order (an ispan occupies consecutive V-ordinals). The
    /// sequence an ispan denotes, asked of the ispan, so a consumer that needs the
    /// positions rather than the I-extent does not count them itself. For a
    /// caller holding the ispan by value, [`into_addrs`](Ispan::into_addrs).
    ///
    /// Yields owned addresses because an ispan stores none: it stores a start and
    /// a width, and each position is the start advanced by an offset.
    /// That is why this is an inherent method and not `IntoIterator for &Ispan`,
    /// where a caller would rightly expect borrowed items. It is likewise not
    /// an `ExactSizeIterator`: `width` is a `Nat`, so a `len() -> usize` would
    /// be a lie at the top of its range.
    pub fn addrs(&self) -> impl Iterator<Item = Address> + '_ {
        addrs_of(self)
    }

    /// Returns the ispan's addresses, taking the ispan.
    ///
    /// They are the same sequence [`addrs`](Ispan::addrs) yields, for a caller
    /// that owns the ispan rather than keeping it. That is the shape `resolve`
    /// hands back — `Vec<Ispan>`, runs it clipped and so owns — and a consumer
    /// flat-mapping those ispans to addresses holds each ispan only for as long as
    /// it walks it, where the borrowing form cannot outlive the vector it
    /// consumes.
    ///
    /// The two are one body, `addrs_of`, generic over `Borrow<Ispan>` —
    /// instantiated with `Ispan` here and `&Ispan` there — so neither form clones
    /// the ispan to walk it. Owned items and no `ExactSizeIterator`, for the
    /// reasons stated on [`addrs`](Ispan::addrs).
    pub fn into_addrs(self) -> impl Iterator<Item = Address> {
        addrs_of(self)
    }

    /// Returns the ispan's I-extent: the one admissible Ispan→Span lift.
    ///
    /// It is the level-uniform, element-level I-extent `[i_start, reach)` —
    /// the ispan's own two endpoints, its start and its [`reach`](Ispan::reach).
    /// Centralized (public) so no consumer re-derives it and none writes the
    /// malformed `Span(i_start, [0, width])` — an element-level start against
    /// a depth-2 width gives `#start ≠ #width`, faulting every downstream
    /// `intersect`/`difference`/`normalize` with `LevelMismatch`.
    ///
    /// Total given the two standing invariants: `width ≥ 1` makes the reach
    /// advance (`start < reach`, TS4) and the shift is length-preserving
    /// (`#start = #reach`), so `from_endpoints` cannot fault.
    ///
    /// **Mixed-length hazard**: iextents of ispans whose origin documents sit at
    /// different depths (a trunk and one of its members, or documents of
    /// accounts at different depths) have different endpoint lengths, so any
    /// SpanSet aggregating them is outside the domain of M1's length-gated set
    /// ops — `intersect`, `difference_sets`, `normalize` and `canonical_key`
    /// each fault `LevelMismatch` on mixed operands. A consumer that applies
    /// those ops to iextents it aggregates must partition by endpoint length,
    /// operate within each class, and combine the per-class results, as M7's
    /// slot endsets do: in particular a coverage-class dedup key is one
    /// `canonical_key` per level class, never one over the raw aggregate. One
    /// that hands its aggregate to total reads instead, as M6's region images
    /// go to `docs_ever_containing` and `arranges_any`, owes no partition of
    /// its own. A level class is set by an origin's depth, not by which
    /// document it is: two sibling documents are two origins in one class, so
    /// partitioning by length is not partitioning by origin, and one class can
    /// hold many origins.
    pub fn iextent(&self) -> Span {
        Span::from_endpoints(self.i_start.tumbler().clone(), &self.reach())
            .expect("width ≥ 1 ⇒ start < reach ∧ #start = #reach ⇒ from_endpoints cannot fault")
    }

    /// Returns the [`OffsetRange`] of this ispan's positions that `span` covers.
    ///
    /// It answers `None` when `span` covers none — the I→V question asked of
    /// the ispan that owns the arithmetic (§2 project).
    ///
    /// Two branches, one answer. A span that is level-uniform at the ispan's own
    /// endpoint length is intersected with M1 (`intersect`, both operands
    /// inside one level class); the intersection lies within the ispan's
    /// I-extent, so both endpoints share the ispan's prefix and the offsets are
    /// last-component differences. Any other span — a different length, or the
    /// same length but non-uniform, either of which `intersect` would fault on
    /// — takes the total membership boundary search: the ispan's addresses are
    /// contiguous and a span is order-convex, so the covered subset is one
    /// contiguous offset range. Total either way.
    ///
    /// The boundary search costs `2⌈log₂(width + 1)⌉` steps over this ispan's
    /// own width, each a `Nat` halving and an ordinal shift at that width's
    /// magnitude. That is bounded by stored state when `self` is a resident
    /// ispan — [`project`](crate::M5State::project) asks each of a document's
    /// ispans about a caller's coverage — which is why no caller asks it of a
    /// client's ispan, whose width the client chose: the publish shot's
    /// carried-ispan test answers whether a client's ispan is arranged from a
    /// merged union of the base's ispans
    /// ([`IspanUnion::covers`](crate::ispan_union::IspanUnion::covers)), searching no
    /// width at all.
    ///
    /// It is the sole producer of an `OffsetRange` outside this module's
    /// tests, which is what makes that type's nonemptiness structural: an
    /// intersection satisfies `start < reach` (TS4), and the search branch
    /// tests `k_lo < k_hi` before answering at all.
    pub(crate) fn offsets_covered_by(&self, span: &Span) -> Option<OffsetRange> {
        let addr_len = self.i_start.tumbler().len();
        if span.is_level_uniform() && span.start().len() == addr_len {
            let intersection = intersect(&self.iextent(), span)
                .expect("both operands level-uniform at one length — gate passes")?;
            // Each endpoint here is of the ispan's own length and lies within
            // its I-extent — the ispan's start, and the two ends of an
            // intersection M1 takes within one level class — so it shares the
            // start's `doc·0·subspace` and differs only in its last component,
            // M1's `ordinal`: the element ordinal the offsets are differences
            // of.
            let start_ordinal = ordinal(self.i_start.tumbler());
            let reach = intersection.reach();
            Some(OffsetRange {
                lo: ordinal(intersection.start()) - start_ordinal,
                hi: ordinal(&reach) - start_ordinal,
            })
        } else {
            let k_lo = self.lower_bound(span.start());
            let k_hi = self.lower_bound(&span.reach());
            (k_lo < k_hi).then_some(OffsetRange { lo: k_lo, hi: k_hi })
        }
    }

    /// Returns the least offset `k ∈ [0, width]` with `tumbler_at(k) ≥ bound`.
    ///
    /// It answers `width` where no such offset exists, `bound` lying past the
    /// reach. The test is monotone in `k` (TS1 strict order), so binary search
    /// applies; total across lengths, because `Tumbler`'s order is defined
    /// over all of the carrier.
    fn lower_bound(&self, bound: &Tumbler) -> Nat {
        let mut lo = Nat::zero();
        let mut hi = self.width.clone();
        let two = Nat::from(2u32);
        while lo < hi {
            let mid = (&lo + &hi) / &two;
            if self.tumbler_at(&mid) >= *bound {
                hi = mid;
            } else {
                lo = &mid + &Nat::one();
            }
        }
        lo
    }
}

#[cfg(test)]
mod tests;
