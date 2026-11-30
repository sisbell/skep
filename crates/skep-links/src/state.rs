//! The engine-plug slice (§A/§1): the store, its one delta and its fold.
//!
//! [`LinkState`] holds the authoritative append-only links map + the
//! recomputable hints (the type registry is a compiled format constant, not
//! carried state); [`LinkRec`] is the one journal delta,
//! [`LinkState::apply_link`] the pure fold, and
//! [`LinkState::rebuild_derived`] the load-time rebuild.
//!
//! Beneath it, `state/reads.rs` holds the read surface (§E/§F/§G),
//! `state/spanfilade.rs` the coverage index `stab` answers from (§6), and
//! `state/stored.rs` the form the map holds a link in — its two ends as
//! places on that index's axes — with the views a reader of a stored link
//! takes. They are this file's children so that the map, the hints and their
//! edges stay private to the slice: the rest of the crate asks it the four
//! questions the write surface needs — residence, the claim schema, the next
//! link address and the dedup incumbent — and no other file reaches the map.

use std::collections::BTreeSet;
use std::sync::Arc;

use im::{HashMap, OrdMap, OrdSet};
use serde::{Deserialize, Serialize};
use skep_address::{
    document_of, elem_addr, link_subspace, validate, Address, ElemPos, Nat, Tumbler,
};

use crate::class::{coverage_class, CoverageClass};
use crate::dedup::DedupKey;
use crate::endset::{Endset, Link};
use crate::registry::{registry, ShippedType};

// The read surface over this slice — the raw reads, the typed observers and
// the discovery primitives — as this file's child, so that the map and the
// hints stay private to the slice.
mod reads;
// The spanfilade, the per-slot coverage index the fold files every span into
// and `stab` answers from, as this file's child beside the reads that ask it.
mod spanfilade;
// The form the map holds a link in — its `FROM` and `TO` as places on the
// spanfilade's axes, or whole — the bytes that form writes, and the views a
// reader of a stored link takes: `LinkView`, `EndView`, `SpanView`, and
// `HeldEnd`, a stored end by value.
mod stored;

pub use reads::{CurrentMember, Pattern, Tip, Tuple, View};
pub use spanfilade::Touch;
#[cfg(feature = "test-hooks")]
pub use stored::HeldForm;
pub use stored::{EndView, HeldEnd, LinkView, SpanView};
use spanfilade::{FilingScratch, Spanfilade};
use stored::{Held, Stored};

// The 1-based standard slot numerals (ASN-0043 L6: slot index is a
// primitive). M7 owns them — it is the store whose `Link` is a positional
// sequence — and they are named here, beside the hints that index each slot,
// so the read surface beneath can ask which slot the typed slices cover; the
// crate root re-exports them for everyone who indexes a slot, M8's region
// and descriptor queries included. The subspace numerals `s_C` and `s_L` are
// M1's, named there as `content_subspace`/`link_subspace`.

/// `FROM` = 1 — the slot holding `e₁` ([`Link::from_slot`]).
pub const FROM: usize = 1;

/// `TO` = 2 — the slot holding `e₂` ([`Link::to_slot`]).
pub const TO: usize = 2;

/// `TYPE` = 3 — the slot holding `e₃` ([`Link::type_slot`]), the one slot
/// the typed slices index.
pub const TYPE: usize = 3;

/// A link's own address as the slice holds it: one allocation.
///
/// The map's key and every hint that names the link share it — the link's
/// entry in its typed slice, the records under a retraction root, a dedup
/// class, a supersession edge's claim, and each filing of the span index —
/// so a link's address is held once however many structures name it.
/// [`LinkState::apply_link`] makes it for a deposit and the map's decode for
/// a key it reads; the fold hands it on and copies no tumbler. It compares,
/// orders and looks up as the tumbler it holds, so the map's order and every
/// read by address are the tumbler's own, and it is written as that tumbler:
/// the pointer never reaches a byte.
type LinkKey = Arc<Tumbler>;

/// The map's written form: each link's address and its link, in address
/// order — the bytes a map of tumblers to links writes, whatever form the
/// map holds a link in.
mod keyed {
    use std::fmt;
    use std::sync::Arc;

    use im::OrdMap;
    use serde::de::{MapAccess, Visitor};
    use serde::ser::SerializeMap;
    use serde::{Deserializer, Serializer};
    use skep_address::Tumbler;

    use super::stored::{Scratch, Stored};
    use super::LinkKey;
    use crate::endset::Link;

    /// Writes the map as its entry count, then each address and its link.
    ///
    /// An address is written as the tumbler it holds, and a stored link as
    /// the [`Link`] it stands for, byte for byte: an end held as places
    /// writes each span's start and width spelled whole, so the bytes are a
    /// function of the links deposited and never of how the map holds them.
    /// The one buffer a place's parts are gathered into is made here, for
    /// the whole map.
    ///
    /// # Errors
    ///
    /// Answers the serializer's own refusal of the count or of an entry.
    pub(super) fn serialize<S>(links: &OrdMap<LinkKey, Stored>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let scratch = Scratch::default();
        let mut written = serializer.serialize_map(Some(links.len()))?;
        for (addr, value) in links.iter() {
            written.serialize_entry::<Tumbler, _>(addr, &value.written(&scratch))?;
        }
        written.end()
    }

    /// Reads the map back, each address into one allocation of its own and
    /// each link held whole.
    ///
    /// An entry is inserted as it is read, so a body naming one address
    /// twice keeps the later entry, and nothing is reserved from the count
    /// the bytes declare: a count the body does not carry runs out of input
    /// and is refused. Each value is read as a [`Link`], through that
    /// type's own door, and held with every slot whole. Nothing is shared
    /// here and no place is made: the type endsets a decoded map holds are
    /// each link's own, and its ends whole, until
    /// [`LinkState::rebuild_derived`](super::LinkState::rebuild_derived)
    /// folds them.
    ///
    /// # Errors
    ///
    /// Answers the deserializer's refusal of a map of tumblers to links, a
    /// link below the arity floor among them.
    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<OrdMap<LinkKey, Stored>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Entries;

        impl<'de> Visitor<'de> for Entries {
            type Value = OrdMap<LinkKey, Stored>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of link addresses to links")
            }

            fn visit_map<A>(self, mut entries: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut links = OrdMap::new();
                while let Some((addr, value)) = entries.next_entry::<Tumbler, Link>()? {
                    links.insert(Arc::new(addr), Stored::whole(&value));
                }
                Ok(links)
            }
        }

        deserializer.deserialize_map(Entries)
    }
}

/// The one authoritative delta.
///
/// Every write — MAKELINK link, Emit_K tuple, retraction tuple, supersession
/// claim, editlink successor, pdef/pd_stable classifier — is a deposit of an
/// immutable link at a fresh address. There is no update, no delete, no
/// tombstone record (L12/R2/R3).
///
/// The variant is `#[non_exhaustive]`, so no foreign crate can build a
/// `LinkRec` by struct literal: `emit_core` is the only constructor, and the
/// journal is the boundary that keeps it so. That is what puts
/// [`LinkState::apply_link`]'s totality domain — a fresh, T4-valid,
/// element-level address carrying an arity-3 all-level-uniform value — inside
/// this crate's reach, where the deposit gate and the ops that reach it
/// discharge every clause of it. The engine only `From`-lifts an
/// already-built value and folds it; the match in [`LinkState::apply_link`]
/// is in M7's own crate, so it destructures freely.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum LinkRec {
    /// A deposit of the link `value` at the fresh address `addr`.
    #[non_exhaustive]
    Deposit { addr: Tumbler, value: Link },
}

/// One supersession edge out of `old`: the claimed successor and its claim.
///
/// The claim is the `[K_sup]` claim asserting it (ASN-0125's `new(e)` and
/// `addr(e)`). It is the claim's activity that makes the edge operative
/// (Df-SUCC), never the endpoint's, which is why the claim address is
/// carried rather than discarded once the edge is built.
///
/// Two addresses of different kinds, so they are named — `claim` the claim
/// link's own address, the one allocation the map keys it by ([`LinkKey`]):
/// `Ord` derives in field order, making the set's iteration the
/// claimed-successor order. `succs` takes its output order from the ordered
/// set of successors it collects, not from this one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SupEdge {
    new: Tumbler,
    claim: LinkKey,
}

/// The clause of the `[K_sup]` claim schema (Df-DISC(ii)) a value fails.
///
/// It is the verdict [`LinkState::check_sup_schema`] answers, declared in the
/// order it asks. Each writer of a claim translates it into its own
/// vocabulary, so the schema is stated once and refused in as many ways as
/// there are writers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupSchemaFault {
    /// F or G is not a unit-depth single denoted address.
    NotSingleDenoted,
    /// F or G names a link that is not resident.
    NotResident,
    /// F and G name the same link — irreflexivity.
    Reflexive,
}

/// The recomputable hints — pure functions of `links` (+ `registry`).
///
/// They are maintained incrementally by [`LinkState::apply_link`] and
/// re-seeded by [`LinkState::rebuild_derived`]. The journal (via M2) is
/// truth; lose any hint and replay rebuilds it, never wrong.
///
/// A set that names a link holds the link's one shared address
/// ([`LinkKey`]), the map's own key, so a hint costs a pointer for each
/// link it names and no copy of its address. The addresses a link names —
/// a retraction's root, a claim's endpoints — are read out of its slots and
/// held by value.
#[derive(Debug, Clone, Default)]
struct Hints {
    /// Typed slices `L_K` (Observe / type-match, L8) — audit.
    ///
    /// Active is derived at query time as `audit ∖ nullified`.
    type_slices: HashMap<CoverageClass, OrdSet<LinkKey>>,
    /// Resident retraction roots — the tombstone set (active = audit ∖ this).
    ///
    /// Monotone (R3/R6a). Membership is exact (`contains`), never
    /// prefix-closed: a root tombstones the one address it denotes and
    /// nothing beneath it. BH1's filter roots are the prefix-closed ones
    /// ([`crate::LinkState::is_filtered`]), and the two regimes must not be
    /// read across.
    nullified: OrdSet<Tumbler>,
    /// Retraction root → the addresses of the `[R]` records that retracted
    /// it (the link-sets design §7, lane 7; the owner's ruling B (1),
    /// 2026-10-28) — the record beside the tombstone, so a read can answer
    /// WHICH record retracted a link and not only that one did.
    ///
    /// Folded at the same site as `nullified`, from the same `[R]` tuple: a
    /// second home's retraction of one target adds a second address under
    /// the one root; a retraction of a retraction roots the RETRACTION and
    /// adds nothing under the target. Keyed and valued by store keys, as
    /// [`Hints::sup_fwd`] is, and rebuilt from `links` alone: the set form
    /// is order-free, so a live fold and a rebuild agree whatever order the
    /// retractions landed in. Which of a root's retractions came FIRST is
    /// not a fact of this slice — the position map is M3's — and a reader
    /// after the earliest asks M3 of each address here.
    retractions: HashMap<Tumbler, OrdSet<LinkKey>>,
    /// I0-class → addrs (audit; active-filtered at the check).
    ///
    /// Registered idem⊤ classes only (I1).
    dedup: HashMap<DedupKey, OrdSet<LinkKey>>,
    /// BH2 adjacency: `old` → its [`SupEdge`] set; `[K_sup]` only in v1 (§5).
    sup_fwd: HashMap<Tumbler, OrdSet<SupEdge>>,
    /// `f_d^Σ` — home document → its chain-frontier index.
    ///
    /// Equal to M3's frontier by construction (Conflicts §7). The next
    /// emission lands at `chain_d(f_d^Σ)`, and BH4 age is measured back from
    /// it.
    home_frontier: HashMap<Tumbler, u64>,
    /// Every distinct type endset a stored link carries, held once.
    ///
    /// It is storage, never type identity: the index finds an endset equal
    /// by value — the same spans in the same order — and the fold makes
    /// every link of that value hold the one copy found here, so a store
    /// holds one block of spans for each distinct type endset and not one a
    /// link. A hash finds the candidate and the endsets are compared in
    /// full; two endsets of one [`CoverageClass`] that differ in a span or
    /// in their order are two entries. Nothing that means a type keys on
    /// it — that is `type_slices`, by class.
    ///
    /// Only the fold adds to it ([`fold_hints`]), an entry for the first
    /// link of each value in the order it folds; no read, no decode and no
    /// check before a deposit looks it up or adds to it. The map is
    /// append-only, so an entry is held for good: the index grows by one
    /// entry for each distinct type endset value a committed deposit
    /// carried, and never shrinks. Which link's copy is the held one follows
    /// the fold's order — a deposit's on a live board, the map's address
    /// order at a rebuild — and shows in no read, the copies being equal.
    held_types: HashMap<Endset, ()>,
    /// The spanfilade (§6): every span of every slot, filed under its link
    /// and the link's home, with the directory of homes beside it.
    ///
    /// `stab` answers from it rather than from a walk of `links`, home by
    /// home: the directory names the homes a query could meet, and the
    /// per-home stab reads one home's filings. It covers the audit slice,
    /// and a read applies its view to the answer.
    spanfilade: Spanfilade,
}

/// M7's slice of the engine's `WorldState`.
///
/// Reached via [`crate::HasLinks::links`].
///
/// The authoritative state is one map. The type registry it is read under is
/// not state at all — the five reserved classes are compiled format
/// constants (`ReservedAddrs::format`), so there is no sealed configuration
/// to carry, checkpoint, or re-validate. Identity is the key, never the
/// value: the store is never content-addressed on the endset (NonInjectivity
/// L11b).
///
/// Four invariants hold of `links`, each at a named gate:
///
/// * **Freshness** — every deposit lands at a key not already present, which
///   is what makes the map append-only with immutable values and so makes
///   Permanence (L12/R2), append-only audit (R3), retraction stability (R6a)
///   and lock-free MVCC reads free. Gate: [`LinkState::apply_link`], the one
///   insertion point, discharged by M3's `mint_link`.
/// * **Arity exactly 3** — every stored value has three slots, so the
///   `FROM`/`TO`/`TYPE` accessors and the discovery primitives' slot indexes
///   are total (ASN-0086's `|Σ.L| = 3`); the [`Link`] type itself holds only
///   the L3 capacity floor of ≥ 3. Gate: `emit_core`'s backstop, ahead of the
///   mint.
/// * **Every slot level-uniform** — so [`coverage_class`] is total on every
///   stored slot, at deposit and at every replay. Gates: `emit`'s
///   address-denoting check on `ty` and `enc` on the rest; `editlink`'s
///   all-slot check on a caller-supplied successor; M5's `Ispan::iextent` by
///   construction for a resolved slot.
/// * **Every key T4-valid and element-level** — so `home(addr)` exists for
///   the frontier fold and every index key lifts to an `Address`. Gate: the
///   hint fold's two `expect`s, which fail-stop rather than fold a corrupt
///   address.
///
/// The deserialization path constructs a `LinkState` without passing those
/// gates: it establishes the L3 floor (through [`Link`]'s serde door),
/// fail-stops at the rebuild fold on a key that is not a T4-valid
/// element-level address or a slot the fold classifies that is not
/// level-uniform, and takes the rest on checkpoint integrity.
///
/// **What the map shares.** A link's address is one allocation
/// (`LinkKey`): the key here, and the same block in every hint that names
/// the link. A link's type slot holds the one copy the hints keep of its
/// type endset (`held_types`), so the map holds one block of spans for each
/// distinct type endset, however many links carry it. And a link's `FROM`
/// and `TO` are held as places (`state/stored.rs`): each span the pointer
/// to its axis that the span index holds once a slot, and two machine
/// words, where the span is a sibling run whose numbers fit; an end holding
/// any other span is held whole. All three are storage alone: the map
/// orders, looks up and is written by the tumbler and by the link's own
/// value, a read answers the value a deposit carried, and a rebuild shares
/// as a deposit does.
///
/// `hints` is `#[serde(skip)]` recomputable state — a pure function of
/// `links`, which is the whole of the Lampson spine's claim: on deserialize
/// serde seeds it empty and [`LinkState::rebuild_derived`] recomputes it from
/// the decoded map before replay. Load-bearing, because M2 recovers from the
/// deserialized checkpoint whenever one exists, replay's `apply_link` folds
/// read the hints they maintain, and the reads answer from them: over an
/// unrebuilt slice `stab` matches nothing, every typed slice reads as absent
/// and the active view equals the audit one. The type registry the fold reads
/// alongside them is not carried here at all: it is the module's compiled
/// format constant, [`crate::registry()`], so there is nothing per-slice to
/// seed, to checkpoint, or to re-validate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkState {
    /// The authoritative map: append-only, immutable values.
    ///
    /// Keyed by each link's one shared address ([`LinkKey`]), each value the
    /// link in the store's own form (`Stored`), and written as a map of
    /// tumblers to links (`keyed`).
    #[serde(with = "keyed")]
    links: OrdMap<LinkKey, Stored>,
    /// The recomputable hints, rebuilt from `links` under the format registry.
    #[serde(skip)]
    hints: Hints,
}

impl LinkState {
    /// Returns the genesis slice: `links = ∅`, read under the format registry.
    pub fn genesis() -> LinkState {
        LinkState {
            links: OrdMap::new(),
            hints: Hints::default(),
        }
    }

    /// Applies one record — the pure, total, deterministic M2 fold (§1).
    ///
    /// It inserts `addr ↦ value` into `links` and folds every hint
    /// incrementally. Reads only `LinkState` + M1 arithmetic + the module's
    /// format registry — which is a compiled constant, identical on every
    /// board, so reading it costs the fold's purity nothing. Applied exactly
    /// once per committed record (M2 guarantees this — deliberately not coded
    /// idempotent).
    ///
    /// The address is copied once, into the one allocation the map's key and
    /// every hint share (`LinkKey`). The value stored is the record's link
    /// in the store's own form, which the fold makes as it files the link's
    /// spans: the record is filed first and stored after, because a place
    /// takes the pointer its filing holds. Its type slot is the held copy of
    /// that type endset where the store holds one, and the record's own
    /// where it does not; each of its two ends is the places its spans were
    /// filed as, or — where a span is no place — the record's own endset,
    /// shared.
    ///
    /// Filing the value into the spanfilade is a few `O(log n)` ordered-set
    /// inserts per stored span, and a directory lookup — an insert too at the
    /// home's first filing in a block or at a node — paid here: on a live
    /// write, inside the transaction and so under M2's applier lock. The
    /// lookup of the type endset beside it is one hash of that endset's
    /// spans and one comparison of them, where the fold already classifies
    /// the same endset.
    ///
    /// Totality domain over `addr`, all three clauses owed by M3's `mint_link`
    /// and held by every record M7's own paths stage: `addr` is T4-valid, is
    /// element-level, and is fresh (`addr ∉ dom(links)`) — the mint allocates
    /// on the home's link frontier and never re-issues, and M2 replays each
    /// committed record exactly once.
    ///
    /// Totality domain over `value`, two further clauses, owed by `emit_core`
    /// and the ops that reach it: arity exactly 3, and every slot
    /// level-uniform. This is the store's one insertion point, so they are
    /// the same two value invariants [`LinkState`] states, met here or not at
    /// all — and they take different channels on violation. A non-level-uniform
    /// slot the fold classifies fail-stops, as Panics below states. An arity
    /// other than 3 is admitted silently, the [`Link`] type holding only the
    /// L3 floor of ≥ 3, and makes ASN-0086's `|Σ.L| = 3` false for that stored
    /// value — which is why `emit_core` asserts it ahead of every mint rather
    /// than leaving it to the type.
    ///
    /// # Panics
    ///
    /// Panics on a record whose `addr` breaks a clause of its totality
    /// domain — corruption, not a live error path (the M3 fold's precedent).
    /// The first two clauses fail-stop on the hint fold's `expect`s.
    /// Freshness is asserted here because it is the one that would fail
    /// silently: the insert would replace an immutable value, leaving its
    /// address in the displaced value's type slice, double-counting the home
    /// frontier and voiding Permanence — none of it observable at the fold
    /// that admitted it.
    ///
    /// A non-level-uniform type slot fail-stops inside the fold, where
    /// [`coverage_class`] aborts naming its precondition, and so does a
    /// non-level-uniform F or G under a registered idem⊤ class, whose dedup
    /// key classifies all three slots; under any other class the fold never
    /// classifies F or G, and such a slot passes it.
    #[must_use = "apply_link returns the folded state; it does not modify the receiver"]
    pub fn apply_link(&self, r: &LinkRec) -> LinkState {
        match r {
            LinkRec::Deposit { addr, value } => {
                let mut next = self.clone();
                // The link's one allocation of its address, and the value
                // as the store holds it, which the fold answers once it has
                // filed the record: its ends over the axes that filing
                // holds, its type slot the store's held copy.
                let key: LinkKey = Arc::new(addr.clone());
                let held = fold_hints(&mut next.hints, &key, LinkView::from(value), &mut FilingScratch::default());
                let displaced = next.links.insert(key, Stored::of(held));
                assert!(
                    displaced.is_none(),
                    "apply_link: a Deposit must land at a fresh address (M3's mint never \
                     re-issues); replacing an immutable value voids Permanence (L12/R2)"
                );
                next
            }
        }
    }

    /// Recomputes every hint from the deserialized `links` map, in one pass.
    ///
    /// It runs once at load, before replay (M2's `rebuild_derived` slot),
    /// under the module's format registry. Required because `hints` is
    /// `#[serde(skip)]` — M2's default identity would leave it empty, and
    /// replay's `apply_link` folds maintain exactly these hints. The pass
    /// files every stored span into the spanfilade, a few `O(log n)` inserts
    /// apiece and the directory's lookup beside them, so an open pays for
    /// the index and its directory once per span.
    ///
    /// It shares as a deposit does. Each hint takes the map's own key, the
    /// one allocation the decode made for the address; each link's type
    /// slot is re-pointed at the one held copy of its value, so an opened
    /// board holds a type endset once where the decoded map held one a
    /// link; and each end the decode held whole is made the places its
    /// spans are filed as, over the axes this pass's index holds, so an
    /// opened board holds each end in the form a deposit would have left
    /// it. The pass reaches each link through the map by its key, one
    /// `O(log n)` lookup apiece: over a map no other state holds, a link is
    /// re-pointed where it stands, its whole ends given back as its places
    /// are made; over a map another state still shares, each node is copied
    /// as its first link is reached, and a link whose stored form already
    /// is what the pass comes to — its ends places over axes the pass's
    /// index took from them — is left as it stands.
    ///
    /// # Panics
    ///
    /// Panics where the decoded map breaks what the fold assumes: a key that
    /// is not a T4-valid element-level address, or a slot the fold classifies
    /// that is not level-uniform — the fail-stops [`LinkState::apply_link`]
    /// names.
    #[must_use = "rebuild_derived returns the rebuilt state; dropping it keeps the empty hints"]
    pub fn rebuild_derived(self) -> LinkState {
        let mut links = self.links;
        let mut hints = Hints::default();
        // The keys first, each the map's own allocation shared, so the map
        // can then be reached link by link and each value re-pointed where
        // it stands.
        let keys: Vec<LinkKey> = links.keys().cloned().collect();
        let mut scratch = FilingScratch::default();
        for addr in keys {
            let value = links
                .get_mut(&*addr)
                .expect("a key of the map names its value");
            let held = fold_hints(&mut hints, &addr, value.view(), &mut scratch);
            value.hold(held);
        }
        LinkState { links, hints }
    }

    /// Returns whether `t` is resident: `t ∈ dom(links)`.
    ///
    /// Crate-internal; the public forms are `readlink`/`is_active`.
    pub(crate) fn resident(&self, t: &Tumbler) -> bool {
        self.links.contains_key(t)
    }

    /// Returns whether `t` is tombstoned — a retraction root.
    ///
    /// The one statement of the rule every active view applies — active =
    /// audit ∖ this — monotone (R3/R6a). Exact membership, never a prefix
    /// test: a root tombstones the one address it denotes, so nothing beneath
    /// a nullified document or account is nullified by it. The public form
    /// is `is_nullified`.
    fn nullified(&self, t: &Tumbler) -> bool {
        self.hints.nullified.contains(t)
    }

    /// Checks a value against the `[K_sup]` claim schema (Df-DISC(ii)) in
    /// its LINK form.
    ///
    /// The schema: F and G each a unit-depth single denoted address, both
    /// resident links, the two distinct. The schema's second form, admitted
    /// since the merge bridge lane (brief A; skep #805), names VERSION
    /// MEMBERS: F a registered member of a published document's chain and
    /// G the member the same commit mints under that chain — the claim a
    /// publication's `supersede` entry deposits, and that form's one writer
    /// — which this check does not ask; the publication's plan holds it
    /// (`plan_deposits`, THE VALIDATION's (6)), as `editlink`'s own claim
    /// is held by construction below.
    ///
    /// The one statement of the invariant every stored claim holds, and the
    /// whole reason `assert_sup`/`editlink` are the sole `[K_sup]` writers
    /// of the link form: the supersession adjacency, the walk family and
    /// M8's lineage reads all take it as fact — the adjacency and the walks
    /// read the endpoints as tumblers and never as keys of the map, so a
    /// member endpoint walks as a link endpoint does. Both writers ask it
    /// and translate the verdict into their own vocabulary — `assert_sup`
    /// into its two typed rejections, `editlink`'s DC guard into one — and
    /// `editlink`'s own claim meets it by construction rather than by
    /// asking: built by
    /// [`supersession_claim`](crate::supersession_claim), one address a side;
    /// F the original, checked resident against the base;
    /// G the successor minted a line earlier in the same transaction —
    /// resident in the working world, and distinct from every link resident
    /// before it, the original included.
    ///
    /// # Errors
    ///
    /// Answers the first clause the value fails, asked in this order —
    /// denotation first, because residence and irreflexivity are questions
    /// about the addresses F and G denote, then residence before
    /// irreflexivity, the precedence `assert_sup` publishes:
    /// `NotSingleDenoted` where F or G is not a unit-depth single denoted
    /// address, `NotResident` where either names a link that is not
    /// resident, and `Reflexive` where the two name the same link.
    pub(crate) fn check_sup_schema(&self, value: &Link) -> Result<(), SupSchemaFault> {
        let (Some(f), Some(g)) = (
            value.from_slot().single_denoted(),
            value.to_slot().single_denoted(),
        ) else {
            return Err(SupSchemaFault::NotSingleDenoted);
        };
        if !self.resident(f) || !self.resident(g) {
            return Err(SupSchemaFault::NotResident);
        }
        if f == g {
            return Err(SupSchemaFault::Reflexive);
        }
        Ok(())
    }

    /// Returns `f_d^Σ`, the home's chain-frontier hint.
    ///
    /// It is 0 for a home holding no links yet. The one reading of it:
    /// `next_link_address` answers the address at ordinal `1 + this`, BH4
    /// `age` counts back from it.
    fn home_frontier(&self, home: &Address) -> u64 {
        self.hints
            .home_frontier
            .get(home.tumbler())
            .copied()
            .unwrap_or(0)
    }

    /// Returns the link an index key names.
    ///
    /// Every key in `type_slices`/`dedup`, and every key `stab` or `stab_in`
    /// returns, is a key of `links` — [`fold_hints`] indexes there only the
    /// address it is inserting. `sup_fwd`'s endpoints are NOT keys of this
    /// map by any rule: a claim of the schema's member form names two
    /// version members, so the walks read an endpoint as a tumbler and never
    /// through here. `readlink` is the fallible form, for an address a
    /// caller supplies.
    ///
    /// # Panics
    ///
    /// Panics if `t` is not a key of `links`: absence is corruption rather
    /// than a miss, and fail-stops here instead of reading downstream as an
    /// empty answer.
    fn link_at(&self, t: &Tumbler) -> &Stored {
        self.links
            .get(t)
            .expect("an index key names a resident link: the fold indexes only what it inserts")
    }

    /// Returns the address `mint_link(home)` would mint next.
    ///
    /// It is `home · 0 · s_L · (1 + f_d^Σ)`, assembled off M7's own frontier
    /// and equal to M3's by construction (FrontierUnification; Conflicts §7 —
    /// no upward M3 read). An absent frontier gives ordinal 1, the first
    /// emission itself. The shape is what makes a home's links one key range
    /// of `links` in T1 order, which the read surface's `homes_under` and
    /// `homed_in` answer a home-constrained query from without an index of
    /// their own.
    ///
    /// THE TWO PINS (the link-sets design §5.7's M3 and W7 (3)): within one
    /// commit a home's link ordinals rise in the order the commit mints
    /// them — each mint reads the frontier the mint before it moved — and
    /// ACROSS COMMITS they rise with commit position: the frontier is folded
    /// state, moved by every committed mint and by nothing else, so a later
    /// commit's links in a home take ordinals above every ordinal an earlier
    /// commit minted there, and `minted_at` rises with the ordinal. A
    /// commit's deposits in a home are therefore one contiguous run of its
    /// ordinals, which a reader fences by position with `O(log n)` reads of
    /// the ordinals' `minted_at`. `tests/it/publication.rs` holds both.
    ///
    /// # Panics
    ///
    /// Panics if `home` is not a document address. `home` is a registered
    /// Document, which is what makes the assembly total (§4).
    pub(crate) fn next_link_address(&self, home: &Address) -> Address {
        let ordinal = 1 + self.home_frontier(home);
        elem_addr(ElemPos {
            doc: home.clone(),
            subspace: link_subspace(),
            ordinal: Nat::from(ordinal),
        })
        .expect("P0 discharged: home is a Document; s_L ≥ 1; ordinal ≥ 1 (§4)")
    }

    /// Returns the dedup incumbent of an I0 class visible to the caller.
    ///
    /// It is the active-view incumbent (§3 step 2; PUB-6.25): the audit
    /// matches filtered by `∉ nullified` and by `readable_home(home(addr))`,
    /// T1-least first — the earliest readable incumbent, never merely the
    /// earliest. Reading the active view (I2) is what gives resurrection — a
    /// nullified tuple is invisible here, so re-emitting lands fresh — and
    /// reading it through the caller's visibility class is what keeps a dedup
    /// hit from acking an address the caller could not learn by any read
    /// (PUB-6.26).
    ///
    /// The filter is applied at link-home identity: `home(addr)` is
    /// `document_of`, address arithmetic on the index key, no read. The
    /// predicate itself is the caller's — M7 learns nothing about principals;
    /// it asks "may this caller read this document" of a closure the caller
    /// threaded in, over the world the caller is writing.
    ///
    /// # Panics
    ///
    /// Panics if an index key is not T4-valid or has no home document. Every
    /// key here is both T4-valid and element-level (the fold's two
    /// `expect`s), so the lift succeeds and the home exists.
    pub(crate) fn active_incumbent(
        &self,
        key: &DedupKey,
        readable_home: impl Fn(&Address) -> bool,
    ) -> Option<Address> {
        self.hints
            .dedup
            .get(key)?
            .iter()
            .filter(|t| !self.nullified(t))
            .map(|t| lift(t))
            .find(|addr| {
                let home = document_of(addr)
                    .expect("every stored link key is element-level, so its home Document exists");
                readable_home(&home)
            })
    }
}

/// Lifts an index key from `Tumbler` to `Address`.
///
/// It is the boundary lift, applied wherever a store key leaves the store:
/// every §F tuple address, every §G result and every dedup incumbent passes
/// through here, so no reader — inside the crate or out — restates the
/// mint's guarantee to lift a key of its own. It sits beside
/// [`LinkState::link_at`] because both are facts about the keys of one map.
///
/// Borrows, because an index key belongs to the store and the read only looks
/// at it — the ownership counterpart of the read surface's `lift_denoted`,
/// whose argument the read produced and is about to drop.
///
/// # Panics
///
/// Panics if `t` is not T4-valid. On a key of `links` the lift is
/// infallible, M3's mint having made every key valid.
fn lift(t: &Tumbler) -> Address {
    validate(t.clone()).expect("every stored link key is T4-valid by M3's mint")
}

/// Folds one deposit into `hints`.
///
/// It is the incremental hint fold shared by [`LinkState::apply_link`] (per
/// record) and [`LinkState::rebuild_derived`] (whole-map pass) — one
/// function so the recovered hints are exactly the live-maintained ones
/// (M2's consistency obligation).
///
/// It folds in place. `apply_link` folds into the copy of the prior hints its
/// new state carries, still shared with the prior state, so each set it
/// touches copies the path to the node it inserts at — the price of a
/// persistent fold. The rebuild holds the only copy of the hints it builds,
/// so its inserts land in place and an open pays each filing once.
///
/// It is the one place the slice shares storage, and it answers the link
/// as the map is to hold it. `addr` is the link's one allocation of its
/// address, and every set that names the link takes that allocation, never
/// a copy. `value` is the link folded — a deposit's record at a live fold,
/// the stored link itself at a rebuild — read through a view, so both are
/// folded by this one function. The slots answered are the link's own
/// value, span for span: the type slot the held copy of that type endset
/// where one is held, and the link's own where none is — the one place
/// `held_types` grows, in the order the fold meets the links; and each end
/// as the filing of its spans made it, places over the span index's axes or
/// whole — the one place an axis is added. `scratch` is the filing's
/// working room.
///
/// Class recognition and every write-path guard evaluate the same pure
/// [`coverage_class`] — the shipped classes this fold recognizes are that
/// function's own verdicts, fixed once at `TypeRegistry::build`. No second
/// classifier exists anywhere in M7 (class coherence, §Core data model). The
/// registry it recognizes them through is the module's compiled constant, so
/// the folded hints are a function of `(hints, addr, value)` alone: the same
/// three arguments give the same hints on every board.
///
/// # Panics
///
/// Panics if `addr` is not a T4-valid element-level address (the two
/// `expect`s mark the totality domain), or if a slot it classifies is not
/// level-uniform: the type slot always, and all three where the class is
/// registered idem⊤. An address already present does not stop it: that is
/// [`LinkState::apply_link`]'s to assert, of the insert it makes after.
fn fold_hints(out: &mut Hints, addr: &LinkKey, value: LinkView<'_>, scratch: &mut FilingScratch) -> Held {
    let registry = registry();

    // held_types — one stored copy of each distinct type endset. A link
    // whose type endset equals a held one takes the held copy and lets its
    // own go; a link of a value not yet held makes its own the held one. A
    // hash finds the candidate and the lookup compares the endsets in full,
    // so a held copy is taken for the same spans in the same order and
    // never for an equal class.
    let ty = match out.held_types.get_key_value(value.type_slot()) {
        Some((held, ())) => held.clone(),
        None => {
            let own = value.type_slot().clone();
            out.held_types.insert(own.clone(), ());
            own
        }
    };
    let class = coverage_class(&ty);

    // type_slices — `L_K` per coverage class (L8).
    out.type_slices
        .entry(class.clone())
        .or_default()
        .insert(Arc::clone(addr));

    // nullified — the replay-critical [R] fold, pinned off the surface
    // discipline (§1): insert every denoted to-root (zero roots ⇒ no insert,
    // several ⇒ all inserted; a non-unit-depth [R] to-span contributes no
    // root). Every v1 surface path yields exactly one root, but the fold
    // never invents behavior. A root tombstones the one address it denotes:
    // the set is read by exact membership, so inserting a document address
    // here would tombstone that document and no link under it.
    if class == *registry.shipped_class(ShippedType::Retraction) {
        for root in value.to_slot().addrs() {
            out.nullified.insert(root.clone());
            // retractions — the record beside the tombstone: this `[R]`
            // tuple's own address under the root it retracts, so the set
            // under a root grows by one per distinct retraction of it and a
            // retraction of a retraction files under the retraction alone.
            out.retractions
                .entry(root)
                .or_default()
                .insert(Arc::clone(addr));
        }
    }

    // dedup — registered idem⊤ classes only (§1), by the registry's one
    // statement of that predicate, which is also what decides whether a
    // deposit takes M2's I0 section — so what the fold indexes and what the
    // lock serializes cannot come apart. An unregistered or idem⊥ class
    // skips the key entirely (no dedup check ever reads it). Keyed by
    // class, never by the surface a deposit arrived through, so a MAKELINK
    // deposit whose resolved type class is a registered idem⊤ one is indexed
    // here too (possibly with extent-classed from/to). That deposit takes no
    // lock section — the open surface takes no dedup lock (Conflicts §1) —
    // but the key is a live entry: an `emit` whose whole I0 triple matches
    // it hits that link as the incumbent, having applied to it none of the
    // managed surface's shape or dedup discipline.
    if registry.is_idempotent(&class) {
        out.dedup
            .entry(DedupKey::of_slots(&value.from_slot(), &value.to_slot(), &ty))
            .or_default()
            .insert(Arc::clone(addr));
    }

    // sup_fwd — one SupEdge out of each denoted old, for a [K_sup]-classed
    // tuple; both endpoints via addrs() (§5). Distinct endpoints, because the
    // schema admits repeats: Df-DISC(ii) demands one distinct denoted address
    // a side, so a slot may name it any number of times, and a repeated span
    // cannot add an edge — it can only multiply the work of adding one, at
    // every deposit and at every replay. Deduplicating first makes the
    // schema-conformant case the 1 × 1 it is.
    if class == *registry.shipped_class(ShippedType::Supersedes) {
        let olds: BTreeSet<Tumbler> = value.from_slot().addrs().collect();
        let news: BTreeSet<Tumbler> = value.to_slot().addrs().collect();
        for old in olds {
            let edges = out.sup_fwd.entry(old).or_default();
            for new in &news {
                edges.insert(SupEdge {
                    new: new.clone(),
                    claim: Arc::clone(addr),
                });
            }
        }
    }

    // home_frontier — keyed by home(addr) (Conflicts §7). The expects mark the
    // totality domain: every staged addr is M3-minted, T4-valid, element-level.
    let home = document_of(
        &validate((**addr).clone()).expect("LinkRec addrs are M3-minted T4-valid link addresses"),
    )
    .expect("link addresses are element-level, so their home Document exists");
    *out.home_frontier.entry(home.tumbler().clone()).or_insert(0) += 1;

    // spanfilade — every span of every slot, filed under this link and its
    // home (§6), so `stab` answers from the index rather than from a walk of
    // `links`, and home by home. The filing answers the link's two ends as
    // the map is to hold them: a place takes the axis its filing holds, so
    // the link is filed before it is stored.
    let (from, to) = out.spanfilade.file(addr, home.tumbler(), value, scratch);
    Held::new(from, to, ty, value.wider())
}

// ── the slice's parts, lent to a suite ────────────────────────────────────
//
// The slice's test seam: every item below compiles only under the
// `test-hooks` feature, which this crate's own suites turn on and no shipped
// build does. Each only looks at what the fold built, or takes a slice its
// caller alone holds apart; none adds to a structure the fold keeps.

/// TEST SEAM: one structure of a slice taken apart, for a suite to weigh
/// and give back.
///
/// It is the structure's name, the slot position its index stands at —
/// 1-based, and 0 for a structure that is no one slot's — and the structure
/// itself.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub type StorePart = (&'static str, usize, Box<dyn std::any::Any>);

impl LinkState {
    /// TEST SEAM: lends `visit` every copy the slice holds of a link's own
    /// address.
    ///
    /// Each comes with the name of the structure holding it: the map's key,
    /// the link's entry in its typed slice, in the records under a
    /// retraction root, in a dedup class and as a supersession edge's claim,
    /// and the link each filing of the span index carries. A suite counts
    /// them, and tells one allocation from two by where a lent address
    /// stands. The addresses a link names — a retraction's root, a claim's
    /// endpoints — are not a link's own and are not lent. Read-only: nothing
    /// is added to any structure.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn each_held_address(&self, visit: &mut dyn FnMut(&'static str, &Tumbler)) {
        for addr in self.links.keys() {
            visit("links", addr);
        }
        for slice in self.hints.type_slices.values() {
            for addr in slice.iter() {
                visit("type_slices", addr);
            }
        }
        for records in self.hints.retractions.values() {
            for addr in records.iter() {
                visit("retractions", addr);
            }
        }
        for addrs in self.hints.dedup.values() {
            for addr in addrs.iter() {
                visit("dedup", addr);
            }
        }
        for edges in self.hints.sup_fwd.values() {
            for edge in edges.iter() {
                visit("sup_fwd", &edge.claim);
            }
        }
        self.hints.spanfilade.each_link(&mut |addr| visit("spanfilade", addr));
    }

    /// TEST SEAM: lends `visit` every type endset the slice holds for its
    /// links to share, the entries of the index the fold adds to.
    ///
    /// A suite counts them, and tells the held copy from a link's own by
    /// where its spans stand. Read-only: nothing is added.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn each_held_type(&self, visit: &mut dyn FnMut(&Endset)) {
        for held in self.hints.held_types.keys() {
            visit(held);
        }
    }

    /// TEST SEAM: lends `visit` every axis the span index holds, each with
    /// the 1-based slot whose index holds it and its components where they
    /// stand in that index.
    ///
    /// A suite counts them, and tells the index's own allocation from an
    /// equal copy by where the lent components stand. Read-only: no axis is
    /// added.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn each_held_axis(&self, visit: &mut dyn FnMut(usize, &[Nat])) {
        self.hints.spanfilade.each_axis(visit);
    }

    /// TEST SEAM: lends a suite the inline sizes of the slice's private
    /// types, each by name: what `size_of` answers for it.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn sizes() -> Vec<(&'static str, usize)> {
        let mut sizes = vec![
            ("LinkState", std::mem::size_of::<LinkState>()),
            ("Hints", std::mem::size_of::<Hints>()),
            ("LinkKey", std::mem::size_of::<LinkKey>()),
        ];
        Spanfilade::sizes(&mut sizes);
        stored::sizes(&mut sizes);
        sizes
    }

    /// TEST SEAM: lends `visit` each stored link's `FROM` and `TO` as the
    /// map holds them: the link's address, the slot — [`FROM`] or [`TO`] —
    /// and the end's form.
    ///
    /// A suite counts the ends held as places and the ends held whole, and
    /// tells a place's axis from an equal copy of the span index's by where
    /// its components stand. Read-only: nothing is added.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn each_held_end(&self, visit: &mut dyn FnMut(&Tumbler, usize, HeldForm<'_>)) {
        for (addr, stored) in self.links.iter() {
            visit(addr, FROM, stored.from().form());
            visit(addr, TO, stored.to().form());
        }
    }

    /// TEST SEAM: takes the slice apart, the map, then each hint set, then
    /// the span index part by part.
    ///
    /// A suite that holds the only copy of a slice drops the parts in turn
    /// and reads what each gives back. The map comes first, so what it
    /// shares with a hint is given back by the hint.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn into_parts(self) -> Vec<StorePart> {
        let LinkState { links, hints } = self;
        let Hints {
            type_slices,
            nullified,
            retractions,
            dedup,
            sup_fwd,
            home_frontier,
            held_types,
            spanfilade,
        } = hints;
        let mut parts: Vec<StorePart> = vec![
            ("links", 0, Box::new(links)),
            ("type_slices", 0, Box::new(type_slices)),
            ("nullified", 0, Box::new(nullified)),
            ("retractions", 0, Box::new(retractions)),
            ("dedup", 0, Box::new(dedup)),
            ("sup_fwd", 0, Box::new(sup_fwd)),
            ("home_frontier", 0, Box::new(home_frontier)),
            ("held_types", 0, Box::new(held_types)),
        ];
        spanfilade.into_parts(&mut parts);
        parts
    }
}

#[cfg(test)]
mod tests {
    use skep_address::Nat;

    use super::*;
    use crate::endset::{enc, Endset};

    /// Returns doc1's content element `k`.
    fn ca(k: u32) -> Address {
        addr(&[1, 0, 1, 0, 1, 0, 1, k])
    }

    /// Returns doc1's link element `k` — where a deposit lands.
    fn la(k: u32) -> Address {
        addr(&[1, 0, 1, 0, 1, 0, 2, k])
    }

    fn addr(comps: &[u32]) -> Address {
        validate(Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty"))
            .expect("T4-valid")
    }

    #[test]
    #[should_panic(expected = "fresh address")]
    fn apply_link_refuses_a_second_deposit_at_one_address() {
        // Freshness is the one clause of the fold's address domain whose
        // violation would be silent — the insert would replace an immutable
        // value, leaving its address in the displaced value's type slice,
        // double-counting the home frontier and voiding Permanence, none of
        // it observable at the fold that admitted it. Unconstructible through
        // the kernel (M3's mint never re-issues and M2 replays each record
        // once) and unbuildable by struct literal outside this crate (the
        // `Deposit` variant is `#[non_exhaustive]`), which is why the assert
        // is its only witness and why the witness lives here.
        let state = LinkState::genesis();
        let rec = LinkRec::Deposit {
            addr: la(1).tumbler().clone(),
            value: Link::triple(enc([&ca(1)]), enc([&ca(2)]), enc([&ca(9)])),
        };
        let once = state.apply_link(&rec);
        let _twice = once.apply_link(&rec); // corruption, not a live error path
    }

    #[test]
    fn the_claim_schema_answers_the_first_clause_a_value_fails() {
        // The verdict both `[K_sup]` writers translate. `assert_sup` can only
        // ever meet two of its clauses and `editlink` folds all three into one
        // rejection, so neither op's surface shows which clause a value fails
        // or the order they are asked in; this is where both are watched.
        let deposit = |at: Address, k: u32| LinkRec::Deposit {
            addr: at.tumbler().clone(),
            value: Link::triple(enc([&ca(k)]), Endset::empty(), enc([&ca(9)])),
        };
        let state = LinkState::genesis()
            .apply_link(&deposit(la(1), 1))
            .apply_link(&deposit(la(2), 2));
        let sup = registry().reserved_type(ShippedType::Supersedes).clone();
        let check = |f: &[&Address], g: &[&Address]| {
            state.check_sup_schema(&Link::triple(
                enc(f.iter().copied()),
                enc(g.iter().copied()),
                sup.clone(),
            ))
        };

        assert_eq!(check(&[&la(1)], &[&la(2)]), Ok(()));
        // One distinct address a side, however many times a slot names it.
        assert_eq!(check(&[&la(1), &la(1)], &[&la(2)]), Ok(()));
        // Each clause on its own.
        assert_eq!(
            check(&[&la(1), &la(2)], &[&la(2)]),
            Err(SupSchemaFault::NotSingleDenoted)
        );
        assert_eq!(
            check(&[&la(1)], &[&la(9)]),
            Err(SupSchemaFault::NotResident)
        );
        assert_eq!(
            check(&[&la(9)], &[&la(1)]),
            Err(SupSchemaFault::NotResident)
        );
        assert_eq!(check(&[&la(1)], &[&la(1)]), Err(SupSchemaFault::Reflexive));
        // The order, on values failing two clauses at once: a ghost named on
        // both sides is non-resident before it is reflexive — the precedence
        // `assert_sup` publishes — and a two-ghost F is not one denoted
        // address before any of its addresses is asked for residence.
        assert_eq!(
            check(&[&la(9)], &[&la(9)]),
            Err(SupSchemaFault::NotResident)
        );
        assert_eq!(
            check(&[&la(8), &la(9)], &[&la(9)]),
            Err(SupSchemaFault::NotSingleDenoted)
        );
    }
}
