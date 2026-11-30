//! The vector-backed ispan-list, kept as the tests' oracle.
//!
//! It is the list as an `im::Vector<Ispan>` holds it: every mutator a rebuild
//! of the whole list through a `Vec<Ispan>` and one full coalescing pass,
//! every locate a prefix-sum walk from the first ispan, the decode door a
//! coalesce of the decoded ispans. Its bodies are the ones the crate's list
//! had before it became a counted tree, kept line for line and private to
//! this file down to the merge test, so nothing the tree's code changes can
//! move an answer here: the tree is held equal to it, operation by
//! operation (`ispan_list/tests.rs`). Only [`Splice`] is the crate's own, the
//! value both lists are asked to make.

#![allow(dead_code)]

use std::fmt;

use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};
use skep_address::{Address, Nat, SpanSet};

use super::Splice;
use crate::decode::element_by_element;
use crate::ispan::Ispan;
use crate::ispan_union::IspanUnion;

/// Returns whether the ispan at `right_start` is I-adjacent to `left` (ASN-0058).
///
/// I-adjacency: the right ispan starts exactly where the left ispan
/// [`reaches`](Ispan::reach), so their I-extents abut with no address between.
///
/// **The whole residual merge test.** ASN-0058's merge condition (M7) is a
/// conjunction — two blocks may merge iff they are both V-adjacent
/// (`v₂ = v₁ + w₁`) and I-adjacent — and the first conjunct is discharged by
/// the representation: consecutive entries of an implicit-position ispan-list
/// occupy consecutive V-ordinals, so every neighbouring pair this guard is
/// asked about is already V-adjacent (`b₁.v_reach() == b₂.v_start`, in
/// [`Block`]'s terms; §1 — the same representation choice that makes
/// D-SEQ★/D-CTG★/D-MIN★ hold). I-adjacency is therefore all that
/// remains to test — and it is also the safe half: `a₂ = a₁ + w₁` implies
/// same origin (M16a — the reach changes only the last component, so the two
/// starts share every component before it, their document prefix included)
/// and excludes shared-I-extent (M14a), so no ispan merges across an origin
/// seam (M16), whatever the two origins' depths, and none collapses a
/// transclusion (M14). Across level classes the test is vacuously false as
/// well — the reach is length-preserving — but that is a consequence of the
/// prefix rule, not the reason for it: two sibling documents share a length
/// and are kept apart by their prefixes alone. **Never coalesce on value**
/// (S4).
///
/// Asked of the left ispan rather than computed here: the ordinal advance and
/// its TA7a safety argument belong to [`Ispan`], which states them once.
fn i_adjacent(left: &Ispan, right_start: &Address) -> bool {
    left.reach() == *right_start.tumbler()
}

/// Accumulates `ispan` into `ispans`: the placing ops' ispan accumulator (§1).
///
/// It widens the last ispan iff I-adjacent, else pushes. This is the one place
/// a placement's ispans are accumulated, so the merge condition is applied by
/// the element that owns it and no caller decides for itself that two
/// addresses belong to one ispan — an address that is not I-adjacent to the
/// open ispan opens a new one, rather than widening an ispan over the addresses
/// between them.
///
/// Ispans of two different origins never coalesce, whatever their depths. The
/// reach moves only an ispan's last component, so an ispan is I-adjacent only to
/// one that shares every other component with it — the same document's same
/// subspace (ASN-0058 M16a: element addresses extend the document prefix).
/// Two sibling documents are two origins in one level class, and it is that
/// prefix test, not a difference in length, that keeps their ispans apart, as
/// it keeps a trunk's ispans apart from its member's. That preserves the origin
/// multiset (ASN-0118 CP11) and transclusion independence (CP4/M14).
fn extend_or_push_ispan(ispans: &mut Vec<Ispan>, ispan: Ispan) {
    if let Some(last) = ispans.last_mut() {
        if i_adjacent(last, &ispan.i_start) {
            last.width = &last.width + &ispan.width;
            return;
        }
    }
    ispans.push(ispan);
}

/// Returns `ispans` maximally merged (§1, Open decision #8 default).
///
/// It is the eager coalesce: one pass accumulating through
/// [`extend_or_push_ispan`], so the merge condition is applied by the one
/// element that owns it. Behaviorally identical to seam-only coalescing
/// given the inductive invariant (the resident list is always maximally
/// merged, so only touched seams can newly merge); a full pass cannot miss a
/// seam. The resident form is then the unique maximally-merged decomposition
/// (ASN-0058 M12), so queries read ispan structure directly.
fn coalesced(ispans: Vec<Ispan>) -> im::Vector<Ispan> {
    let mut out: Vec<Ispan> = Vec::with_capacity(ispans.len());
    for ispan in ispans {
        extend_or_push_ispan(&mut out, ispan);
    }
    out.into_iter().collect()
}

/// Splits an ispan sequence at the ordinal boundary before `ord`.
///
/// The prefix covers ordinals `[1, ord)`, the suffix `[ord, total]`. The
/// append boundary `ord = total + 1` — INSERT/COPY's `J = N + 1` and the
/// link-seat append `n_L(d) + 1` — returns (all, empty), so a splice
/// concatenates at the tail (§1). `ord ≤ 1` returns (empty, all) — the
/// defensive clamp under which a split at 0 and at 1 coincide (ASN-0119
/// tile-by-placement note). An interior `ord` splits the boundary ispan
/// `Ispan(a, w) → Ispan(a, kept), Ispan(a ⊕ kept, w − kept)` via
/// [`Ispan::addr_at`](crate::Ispan::addr_at).
///
/// Over an iterator, not a `IspanList`: the ops that split more than once
/// (contract, transpose) split a `Vec<Ispan>` an earlier split produced, and a
/// splitter that demanded a `IspanList` would make each of them rebuild one.
/// The V-positions it judges each ispan at are the blocks' ([`blocks_of`]), so
/// it sums no width for itself.
fn split_ispans<'a>(ispans: impl Iterator<Item = &'a Ispan>, ord: &Nat) -> (Vec<Ispan>, Vec<Ispan>) {
    if *ord <= Nat::one() {
        return (Vec::new(), ispans.cloned().collect());
    }
    let mut left: Vec<Ispan> = Vec::new();
    let mut blocks = blocks_of(ispans);
    while let Some(block) = blocks.next() {
        if *ord == block.v_start {
            // Boundary before this block.
            let mut right: Vec<Ispan> = vec![block.ispan.clone()];
            right.extend(blocks.map(|b| b.ispan.clone()));
            return (left, right);
        }
        if *ord < block.v_reach() {
            // Interior: keep `ord − v_start` elements on the left
            // (1 ≤ kept ≤ width − 1 here).
            let kept = ord - &block.v_start;
            let right_first = Ispan {
                i_start: block.ispan.addr_at(&kept),
                width: &block.ispan.width - &kept,
            };
            left.push(Ispan {
                i_start: block.ispan.i_start.clone(),
                width: kept,
            });
            let mut right: Vec<Ispan> = vec![right_first];
            right.extend(blocks.map(|b| b.ispan.clone()));
            return (left, right);
        }
        left.push(block.ispan.clone());
    }
    (left, Vec::new()) // ord ≥ total + 1: the append boundary
}

/// Returns the part of `ispan` that holds its offsets `[from, to)`.
///
/// `ispan` whole where the range is the ispan, cloned; else the clipped ispan, its
/// start shifted by `from` ([`Ispan::addr_at`]).
///
/// **Precondition.** `from < to ≤ ispan.width`: the part holds a position, and
/// none past the ispan.
fn part_of(ispan: &Ispan, from: &Nat, to: &Nat) -> Ispan {
    if from.is_zero() && *to == ispan.width {
        return ispan.clone();
    }
    Ispan {
        i_start: ispan.addr_at(from),
        width: to - from,
    }
}

/// The per-subspace ispan-list (§Core data model).
///
/// All mutators are persistent (`&self → IspanList`); the `im::Vector` backing
/// keeps clones O(1) (VERSION's structural fork share) while the v1 surgery
/// below is Vec-based O(#ispans).
///
/// **Maximal merge is the invariant**: the resident form is the unique
/// maximally-merged decomposition (ASN-0058 M12), so
/// [`content_ispans`](crate::M5State::content_ispans) and
/// [`link_ispans`](crate::M5State::link_ispans) publish canonical ispan structure
/// and `resolve` serves it. Two doors keep it. Every mutator here rebuilds
/// through [`coalesced`] — or, the one-walk [`spliced`](IspanList::spliced),
/// through the accumulator `coalesced` is a pass of — and the serde shadow
/// below establishes it on the decode path — a checkpoint carries these
/// lists whole, so without that door a recovered list could hold two
/// I-adjacent ispans and every read publishing canonicality would answer off
/// it, silently and across restarts.
///
/// The decode door repairs rather than refuses, which is what distinguishes
/// it from [`Ispan`]'s and `Provenance`'s: a non-merged list denotes exactly the
/// right V→I map, and `coalesced` is total, idempotent and
/// denotation-preserving, so establishing the invariant is what a constructor
/// is for. Refusing would turn a fully recoverable store into a dead one for
/// no gain. The reads therefore rest on the type, not on M2's checksum.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "IspanListShadow")]
pub(super) struct IspanList(im::Vector<Ispan>);

/// The deserialization mint path: the serde shadow, with `from`.
///
/// [`Ispan`] and `Provenance` each carry one too; this one takes `from` rather
/// than `try_from` because the conversion is total. The decoded ispans re-enter
/// [`coalesced`], so the maximal-merge invariant holds for every `IspanList` in
/// the process rather than for every one the folds built.
///
/// It reads exactly what a `IspanList` writes — the same newtype over the same
/// vector, which bincode encodes as its inner value — and `Serialize` is
/// derived on `IspanList` itself, so the shadow costs the encoding nothing. The
/// vector is read ispan by ispan ([`element_by_element`]), each ispan through
/// `Ispan`'s own door, so no count a checkpoint body declares sizes a
/// reservation.
#[derive(Deserialize)]
struct IspanListShadow(#[serde(deserialize_with = "element_by_element")] im::Vector<Ispan>);

impl From<IspanListShadow> for IspanList {
    fn from(s: IspanListShadow) -> IspanList {
        IspanList(coalesced(s.0.into_iter().collect()))
    }
}

/// Borrowed ispans of one subspace's ispan-list, in V-order.
///
/// They are what [`M5State::content_ispans`](crate::M5State::content_ispans) and
/// [`link_ispans`](crate::M5State::link_ispans) lend. Opaque, as M1's `Spans` is,
/// so the `im::Vector` backing (Open decision #1) stays this module's own.
///
/// Opacity hides the container, never the walk's capabilities, which are
/// forwarded below: the exact length is `#ispans`, answered without reading an
/// ispan, and the reverse walk and the fused guarantee come with it. `Clone` is
/// withheld for the reason M1 states on `Spans`: `im`'s vector iterator is not
/// cloneable, so a caller wanting two cursors asks the arrangement for two.
#[must_use = "iterators are lazy and do nothing unless consumed"]
pub(super) struct Ispans<'a>(<&'a im::Vector<Ispan> as IntoIterator>::IntoIter);

impl<'a> Iterator for Ispans<'a> {
    type Item = &'a Ispan;
    fn next(&mut self) -> Option<&'a Ispan> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<'a> DoubleEndedIterator for Ispans<'a> {
    fn next_back(&mut self) -> Option<&'a Ispan> {
        self.0.next_back()
    }
}

impl ExactSizeIterator for Ispans<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
}

impl std::iter::FusedIterator for Ispans<'_> {}

/// Formats the cursor, not the ispans.
///
/// The backing's iterator is neither `Clone` nor `Debug`, so there is no way
/// to show what is left without spending it, and the arrangement it was lent
/// from is `Debug` already.
impl fmt::Debug for Ispans<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ispans").finish_non_exhaustive()
    }
}

/// A mapping block (ASN-0058): one stored ispan at its V-position in the list.
///
/// It is the atomic unit of V→I correspondence, `(v, a, w)`. The list stores
/// the ispan `(a, w)` alone; the V-start is the prefix sum of the widths before
/// it (§1), so a block is a view the walk builds and never a stored value —
/// which is what keeps D-SEQ★/D-CTG★/D-MIN★ free. ASN-0058's merge condition
/// is stated on blocks — V-adjacent, `b₁.v_reach() == b₂.v_start`, and
/// I-adjacent — and the walk hands back consecutive blocks, which is how
/// [`i_adjacent`] discharges the first conjunct by construction.
///
/// M6's COMPARE builds a block of its own at its side of the seam — the ispan
/// as M5 handed it over and where its first position sits in V-space, beside
/// its document and its reach — under the same corpus name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Block<'a> {
    /// The block's first V-ordinal — the prefix sum + 1.
    pub(super) v_start: Nat,
    /// The stored ispan: its I-start and width.
    pub(super) ispan: &'a Ispan,
}

impl Block<'_> {
    /// Returns the first V-ordinal past the block, `v_start + width`.
    ///
    /// It is the V-side twin of [`Ispan::reach`]; what `locate`'s bound, the
    /// clip and the splitter's interior test each ask.
    fn v_reach(&self) -> Nat {
        &self.v_start + &self.ispan.width
    }
}

/// Returns the mapping blocks of an ispan sequence held any way.
///
/// Each ispan stands at the running prefix sum + 1, so the list's own ispans and
/// a `Vec<Ispan>` a split produced walk alike. This is the one prefix-sum walk:
/// [`IspanList::iter_blocks`] is this over the list, and [`split_ispans`] asks it
/// rather than summing widths for itself.
fn blocks_of<'a>(ispans: impl Iterator<Item = &'a Ispan>) -> impl Iterator<Item = Block<'a>> {
    let mut v_start = Nat::one();
    ispans.map(move |ispan| {
        let block = Block {
            v_start: v_start.clone(),
            ispan,
        };
        v_start = &v_start + &ispan.width;
        block
    })
}

/// The forward cursor of one walk of an ispan-list: the ispan in hand, at its
/// V-start.
///
/// It is what [`IspanList::arranges_each`] judges every site on. The cursor
/// reads the list's ispans in V-order and never moves back, so the ispans it
/// has read are the walk's whole cost however many positions it is asked.
struct Cursor<'l> {
    /// The ispans the walk has not read yet.
    ispans: Ispans<'l>,
    /// The ispan in hand and the ordinal it stands at: none before the first
    /// ispan is read.
    hand: Option<(&'l Ispan, Nat)>,
    /// The ordinal the next ispan read stands at: the one prefix sum.
    next: Nat,
}

impl<'l> Cursor<'l> {
    /// Moves forward to the ispan holding `ord` and returns it with `ord`'s
    /// offset in it.
    ///
    /// `None` where the list ends before `ord`, and where the cursor
    /// already stands past it. `steps` is charged one for every ispan read.
    fn seek(&mut self, ord: &Nat, steps: &mut impl FnMut(u64)) -> Option<(&'l Ispan, Nat)> {
        loop {
            if let Some((ispan, v_start)) = &self.hand {
                if ord < v_start {
                    return None;
                }
                if *ord < v_start + &ispan.width {
                    return Some((*ispan, ord - v_start));
                }
            }
            let ispan = self.ispans.next()?;
            steps(1);
            let v_reach = &self.next + &ispan.width;
            let v_start = std::mem::replace(&mut self.next, v_reach);
            self.hand = Some((ispan, v_start));
        }
    }
}

impl IspanList {
    /// Returns `n(d)` for this subspace: the total arranged width.
    pub(super) fn total_width(&self) -> Nat {
        self.total_width_stepped(&mut |_| {})
    }

    /// Returns [`total_width`](IspanList::total_width), its walk counted.
    ///
    /// The sum visits every ispan, and `steps` is charged one for each: the
    /// form a caller under M2's applier lock asks, so a test can hold the
    /// call to one walk of the list however many positions it then judges
    /// against the count.
    pub(super) fn total_width_stepped(&self, steps: &mut impl FnMut(u64)) -> Nat {
        self.0
            .iter()
            .map(|ispan| {
                steps(1);
                ispan.width()
            })
            .sum()
    }

    /// Returns `#ispans`, how many ispans the list holds.
    ///
    /// It is the fragmentation every `O(#ispans)` walk and splice here is priced
    /// in. O(1): the backing vector knows its own length.
    pub(super) fn ispan_count(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the list holds no ispans, and so no positions.
    ///
    /// Every ispan has `width ≥ 1`. O(1), where `total_width().is_zero()` sums
    /// every width to learn the same bit.
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the ispan holding ordinal `ord`, lent, and `ord`'s offset in it.
    ///
    /// The offset is 0-based; `None` when `ord` is 0 or past the last arranged
    /// ordinal (§1 locate). The ispan itself rather than its index, so a caller
    /// holds what it asked for and never re-fetches it by a coordinate this
    /// walk already resolved. Answered off
    /// [`iter_blocks`](IspanList::iter_blocks): the one prefix-sum walk, which
    /// hands each ispan back at its V-start.
    pub(super) fn locate(&self, ord: &Nat) -> Option<(&Ispan, Nat)> {
        if ord.is_zero() {
            return None; // ordinal 0 lies before every ispan; the offset would underflow
        }
        self.iter_blocks()
            .find(|block| *ord < block.v_reach())
            .map(|block| (block.ispan, ord - &block.v_start))
    }

    /// Returns `M(d)(p)` for this subspace: the I-address at ordinal `ord`.
    ///
    /// It answers `None` when `ord` is unarranged (§2 point).
    pub(super) fn point(&self, ord: &Nat) -> Option<Address> {
        let (ispan, off) = self.locate(ord)?;
        Some(ispan.addr_at(&off))
    }

    /// Returns whether this list holds `a`, inside some ispan's I-extent (§8).
    ///
    /// It is the I-side twin of [`locate`](IspanList::locate)/
    /// [`point`](IspanList::point), which answer the same membership question
    /// from the V-side: an address interior to a coalesced ispan counts, ispans
    /// being contiguous I-extents rather than enumerated addresses. CL-UNIQ
    /// asks this of a document's link list.
    pub(super) fn holds(&self, a: &Address) -> bool {
        self.0.iter().any(|r| r.iextent().contains(a.tumbler()))
    }

    /// Returns whether this list holds every address of `ispan`.
    ///
    /// It is [`holds`](IspanList::holds) asked of a whole I-extent:
    /// [`IspanUnion::covers`] over the union of this list's ispans, asked of one
    /// ispan. The composition the carried-ispan laws are pinned on; the publish
    /// shot builds the union at most once, at the first ispan its source gate
    /// must judge, and asks it of each ispan the gate judges (`admit`, in
    /// `ops/publish.rs`).
    pub(super) fn covers(&self, ispan: &Ispan) -> bool {
        IspanUnion::of(self.0.iter()).covers(ispan)
    }

    /// Splits this list's ispans at the boundary before `ord`: [`split_ispans`].
    fn split_at(&self, ord: &Nat) -> (Vec<Ispan>, Vec<Ispan>) {
        split_ispans(self.0.iter(), ord)
    }

    /// Returns the list with `new_ispans` spliced in at `ord` (§1).
    ///
    /// It splits, inserts, concatenates and coalesces. The suffix's implicit
    /// positions shift by `+Σ width(new_ispans)` — the uniform forward shift,
    /// for free. Takes the ispans by value, as `Vec::extend` does: the placing
    /// fold hands over clones of the record it borrows, and
    /// [`append`](IspanList::append) hands over the one ispan it owns.
    #[must_use = "splice_in returns the new ispan-list; it does not modify the receiver"]
    pub(super) fn splice_in(&self, ord: &Nat, new_ispans: impl IntoIterator<Item = Ispan>) -> IspanList {
        let (mut acc, right) = self.split_at(ord);
        acc.extend(new_ispans);
        acc.extend(right);
        IspanList(coalesced(acc))
    }

    /// Returns the list with `ispan` added after everything it already holds.
    ///
    /// That is the append boundary `total + 1`, which [`split_ispans`] names,
    /// the content ops reach through `admits_content_boundary`, and the link
    /// seat targets (§8's `n_L(d) + 1`). Where the end lies is this list's
    /// knowledge, so a caller meaning "after everything" says that rather than
    /// computing it. Coalesces with the last ispan when I-adjacent, as any
    /// splice does.
    #[must_use = "append returns the new ispan-list; it does not modify the receiver"]
    pub(super) fn append(&self, ispan: Ispan) -> IspanList {
        self.splice_in(&(self.total_width() + Nat::one()), [ispan])
    }

    /// Returns the list with ordinals `[from, from + width)` removed (§1).
    ///
    /// It splits at `from` and `from + width`, drops the middle and
    /// concatenates prefix + suffix. Suffix positions shift left for free; the
    /// gap closes by construction (ASN-0117 P2).
    #[must_use = "remove_range returns the new ispan-list; it does not modify the receiver"]
    pub(super) fn remove_range(&self, from: &Nat, width: &Nat) -> IspanList {
        let (mut left, rest) = self.split_at(from);
        // The removed range is rest-relative ordinals [1, width].
        let (_dropped, right) = split_ispans(rest.iter(), &(width + &Nat::one()));
        left.extend(right);
        IspanList(coalesced(left))
    }

    /// Returns the list with every change of `changes` made, in one walk (§1).
    ///
    /// Each change removes its `width` positions from its `at` on and places
    /// its `ispans` where they stood ([`Splice`]). The changes name ordinals of
    /// this list as it stands, so the answer is what
    /// [`remove_range`](IspanList::remove_range) and
    /// [`splice_in`](IspanList::splice_in) leave when each change is made by
    /// the two in turn from the last change down — the order in which no
    /// change moves the positions of one still to make — but for one pass
    /// over the ispans where that costs two rebuilds of the whole list a
    /// change. The suffix past each site shifts for free, as a splice's and
    /// a removal's does.
    ///
    /// **One walk.** The list's ispans are read once, in V-order. An ispan no
    /// change touches is carried over whole; the ispan a site falls in is cut
    /// at the site, and the ispan a removal ends in at its reach. Each piece
    /// goes through the one accumulator ([`extend_or_push_ispan`]), so every
    /// seam the changes make is tested as it is made — the kept ispan before a
    /// site against the first ispan placed there, the last placed against the
    /// ispan kept after, and the two sides of a removal that places nothing —
    /// and the answer is maximally merged (M12) with no pass of its own.
    /// Nothing of the receiver is shared: the answer is a fresh vector.
    ///
    /// `steps` is charged one for every ispan of the list the walk reads, one
    /// for every change it makes and one for every ispan it places: `#ispans +
    /// #changes + Σ #ispans placed` in all, whatever the changes hold.
    ///
    /// **Precondition.** `changes` are ascending and apart — each `at` at or
    /// past `at + width` of the change before it — the first `at` is at
    /// least 1, and the last change's `at + width` is at most `n + 1`. Two
    /// changes may touch, and two placements may name one ordinal, the
    /// earlier's ispans then standing before the later's. The body that
    /// stages the record judges all of it
    /// ([`Vstream::edit`](crate::Vstream::edit), by its changes' shapes;
    /// [`stage_substitute`](crate::stage_substitute), whose places it holds
    /// apart before the record is built).
    /// Outside it the walk is total all the same, as the fold's panic-free
    /// promise requires ([`apply_m5`](crate::M5State::apply_m5)): a change
    /// whose site the walk has passed is made where the walk stands, one
    /// whose site lies past the list is made at its end, and a removal
    /// running past the end removes what is there.
    #[must_use = "spliced returns the new ispan-list; it does not modify the receiver"]
    pub(super) fn spliced(&self, changes: &[Splice], steps: &mut impl FnMut(u64)) -> IspanList {
        let placed: usize = changes.iter().map(|change| change.ispans.len()).sum();
        let mut out: Vec<Ispan> = Vec::with_capacity(self.0.len() + placed + changes.len());
        let mut pending = changes.iter().peekable();
        // Positions of the removal in hand the walk has still to pass over.
        let mut removing = Nat::zero();
        // The ordinal the ispan in hand stands at: the one prefix sum.
        let mut v_start = Nat::one();
        for ispan in self.0.iter() {
            steps(1);
            let v_reach = &v_start + &ispan.width;
            // No removal reaches into this ispan and no site falls in it: the
            // ispan is carried over as it stands.
            if removing.is_zero() && pending.peek().is_none_or(|change| change.at >= v_reach) {
                extend_or_push_ispan(&mut out, ispan.clone());
                v_start = v_reach;
                continue;
            }
            // The first ordinal of the ispan the walk has not yet passed.
            let mut here = v_start.clone();
            while here < v_reach {
                if !removing.is_zero() {
                    let passed = std::cmp::min(removing.clone(), &v_reach - &here);
                    here += &passed;
                    removing -= passed;
                    continue;
                }
                match pending.peek().copied() {
                    Some(change) if change.at <= here => {
                        steps(1 + change.ispans.len() as u64);
                        for placed in &change.ispans {
                            extend_or_push_ispan(&mut out, placed.clone());
                        }
                        removing = change.width.clone();
                        pending.next();
                    }
                    next => {
                        // Kept up to the next site in this ispan, or its end.
                        let stop = match next {
                            Some(change) if change.at < v_reach => change.at.clone(),
                            _ => v_reach.clone(),
                        };
                        let kept = part_of(ispan, &(&here - &v_start), &(&stop - &v_start));
                        extend_or_push_ispan(&mut out, kept);
                        here = stop;
                    }
                }
            }
            v_start = v_reach;
        }
        // The changes at the append boundary, and any past it.
        for change in pending {
            steps(1 + change.ispans.len() as u64);
            for placed in &change.ispans {
                extend_or_push_ispan(&mut out, placed.clone());
            }
        }
        IspanList(out.into_iter().collect())
    }

    /// Returns, for each site of `sites`, whether the list arranges exactly
    /// the site's ispans over the positions that open at its ordinal — every
    /// site answered in one walk (§1).
    ///
    /// A site is an ordinal and the ispans asked of it, in order. It is held
    /// where the positions from the ordinal on, as many as the ispans are
    /// wide together, are arranged, and map to the ispans' addresses in the
    /// ispans' order and to nothing else: the check by identity, by
    /// membership at the place alone. Ispan boundaries decide nothing — two
    /// I-adjacent ispans asked where the list holds one ispan, and one ispan asked
    /// where an edit left the list two, answer alike — so each side's
    /// addresses are compared stretch by stretch, a stretch ending where
    /// either side's ispan does. A site asking no ispan is not held: no piece
    /// is no arrangement. Neither is one that opens at ordinal 0, or reaches
    /// past the last arranged position.
    ///
    /// **One walk.** The list's ispans are read once, in V-order, on one
    /// cursor that only moves forward: it reads on to the ispan a site opens
    /// in, compares the site's ispans there, and stands where the comparison
    /// ended for the next site. A site judged from the head of the list —
    /// the prefix-sum walk [`locate`](IspanList::locate) and the clip make a
    /// call — costs the ispans left of it, so that way a list of sites costs
    /// ispans × sites; here the walk stops with the last site, and reads no
    /// ispan past it.
    ///
    /// `steps` is charged one for every ispan of the list the walk reads, one
    /// for every site and one for every ispan of a site it compares: at most
    /// `#ispans + #sites + Σ #ispans asked`, whatever the sites hold.
    ///
    /// **Precondition.** `sites` are ascending and apart — each ordinal at
    /// or past the reach of the site before it. Outside it the walk is
    /// total all the same: a site the cursor has passed is answered not
    /// held, whatever the list arranges there.
    pub(super) fn arranges_each<'r, S>(
        &self,
        sites: impl IntoIterator<Item = (&'r Nat, S)>,
        steps: &mut impl FnMut(u64),
    ) -> Vec<bool>
    where
        S: IntoIterator<Item = &'r Ispan>,
    {
        let mut cursor = Cursor { ispans: self.iter(), hand: None, next: Nat::one() };
        let mut held = Vec::new();
        for (at, asked) in sites {
            steps(1);
            // The next position of the site still to compare.
            let mut here = at.clone();
            let mut any = false;
            let mut same = true;
            'site: for piece in asked {
                steps(1);
                any = true;
                // How many of the piece's positions are compared already.
                let mut done = Nat::zero();
                while done < piece.width {
                    let Some((ispan, offset)) = cursor.seek(&here, steps) else {
                        same = false;
                        break 'site;
                    };
                    if ispan.addr_at(&offset) != piece.addr_at(&done) {
                        same = false;
                        break 'site;
                    }
                    let stretch = std::cmp::min(&ispan.width - &offset, &piece.width - &done);
                    here += &stretch;
                    done += stretch;
                }
            }
            held.push(any && same);
        }
        held
    }

    /// Returns the list transposed at the cuts' ordinals (§1; ASN-0119).
    ///
    /// The transpose is cut-determined and value-blind: split at each of the
    /// cut sequence's ordinals `ord(cⱼ)` and **tile by placement** —
    /// `[exterior-left][β][μ?][α][exterior-right]` — never offset arithmetic,
    /// so the bijection is structural (no swap-α offset bug, ASN-0084 Q14).
    /// 3 ordinals: pivot (α = [c₀,c₁), β = [c₁,c₂) exchange). 4: swap
    /// (α = [c₀,c₁), μ = [c₁,c₂), β = [c₂,c₃); outer two exchange, middle
    /// stays).
    ///
    /// Pivot and swap are one computation. Splitting off the exterior-right
    /// first and then descending through the remaining ordinals peels the
    /// interior regions off right-to-left — β, then μ where there is one, then
    /// α — so emitting them in the order they were peeled is the exchange,
    /// whatever the region count.
    ///
    /// **The 3|4 clause is the op's obligation**, discharged at staging by
    /// [`Vstream::rearrange`](crate::Vstream::rearrange)'s `BadCutCount`, and
    /// it is not re-asked here. The tiling is total for any vector instead:
    /// with fewer than three ordinals there is no interior region to move and
    /// the list comes back unchanged, and with more the peel runs to the end.
    /// That totality is what [`apply_m5`](crate::M5State::apply_m5)'s
    /// panic-free promise requires of this method, a corrupt cut vector being
    /// something the replay path must tile rather than stop on.
    #[must_use = "reorder returns the new ispan-list; it does not modify the receiver"]
    pub(super) fn reorder(&self, cut_ordinals: &[Nat]) -> IspanList {
        let Some((last, remaining)) = cut_ordinals.split_last() else {
            return self.clone();
        };
        // Descending splits on the prefix keep absolute coordinates.
        let (mut prefix, exterior_right) = self.split_at(last);
        let mut regions: Vec<Vec<Ispan>> = Vec::with_capacity(remaining.len());
        for cut in remaining.iter().rev() {
            let (left, region) = split_ispans(prefix.iter(), cut);
            regions.push(region);
            prefix = left;
        }
        let mut out = prefix; // what lies left of the first cut
        for region in regions {
            out.extend(region);
        }
        out.extend(exterior_right);
        IspanList(coalesced(out))
    }

    /// Returns the ispans covering ordinals `[lo, hi_excl)`, boundaries clipped.
    ///
    /// With no bound given the range is `[lo, total]`. The ispans are yielded
    /// lazily: nothing outside the range is cloned, and a consumer that stops
    /// early stops the walk with it (`take_while` short-circuits). This is the
    /// one clip, which the range walk and the suffix walk both ask, so the
    /// boundary arithmetic and its proof are written once.
    ///
    /// **What this costs**, since a resolution's caller is a per-spec loop —
    /// COPY's, M7's slot endsets, M6's RETRIEVEV — and a request's spec count
    /// multiplies whatever one call costs. Pulling the whole range is
    /// `Θ(#ispans left of lo) + Θ(#ispans in the range)`: the prefix-sum walk has
    /// to reach `lo`, two `Nat` additions, a `Nat` clone and up to two
    /// comparisons per ispan it passes over, so resolving the last position of
    /// an n-ispan list costs n steps however narrow the answer. That term is the
    /// `im::Vector<Ispan>` backing's (Open decision #1); what laziness removes is
    /// the other term, the materialization of ispans a bounded consumer will
    /// never look at. The first term is charged by the loops that run it
    /// inside a write, each spec at its source's whole ispan count: COPY's
    /// against a step budget of its own, M7's
    /// slots against its own.
    ///
    /// **Precondition.** `lo < hi_excl` when bounded. Every emitted ispan then
    /// has `width ≥ 1` and a start that is a full element position: an ispan
    /// reaching the push has `lo < v_reach` and, when bounded,
    /// `v_start < hi_excl`; `v_start < v_reach` because an ispan's width is at
    /// least one; so `first < past`, and the start is
    /// [`Ispan::addr_at`](crate::Ispan::addr_at) of an offset inside the ispan — an
    /// ordinal shift that keeps the element field's two components. Both `Nat`
    /// subtractions are therefore over ordered operands and cannot underflow.
    /// An ispan the range keeps whole is cloned rather than rebuilt: no shift and
    /// no validation for an ispan the clip does not touch, which is every
    /// interior ispan of a wide range and every ispan but the first of a suffix.
    ///
    /// # Panics
    ///
    /// Panics where the precondition is broken with `hi_excl < lo` and an ispan
    /// spans both: `past − first` underflows.
    fn clipped_ispans(&self, lo: Nat, hi_excl: Option<Nat>) -> impl Iterator<Item = Ispan> + '_ {
        let stop = hi_excl.clone();
        self.iter_blocks()
            .take_while(move |block| stop.as_ref().is_none_or(|hi| &block.v_start < hi))
            .filter_map(move |block| {
                let v_reach = block.v_reach(); // the first ordinal past this block
                if v_reach <= lo {
                    return None;
                }
                let first = std::cmp::max(&block.v_start, &lo); // this block's first kept ordinal
                // One past its last: the bound, or the block's own reach when
                // the walk has no bound.
                let past = hi_excl.as_ref().map_or(&v_reach, |hi| std::cmp::min(&v_reach, hi));
                if first == &block.v_start && past == &v_reach {
                    return Some(block.ispan.clone()); // kept whole
                }
                Some(Ispan {
                    i_start: block.ispan.addr_at(&(first - &block.v_start)),
                    width: past - first,
                })
            })
    }

    /// Returns the ispans covering ordinals `[ord, ord + count)`.
    ///
    /// They are clipped to the arranged range — accept-and-intersect:
    /// out-of-range is silently dropped (ASN-0118). V-ordered by
    /// construction, and lazy: the clipping happens as ispans are pulled, so a
    /// consumer with a budget of its own holds that budget rather than the
    /// whole resolution, whose size is the source document's fragmentation and
    /// not the asking request's choice.
    /// [`M5State::resolve`](crate::M5State::resolve) is where the collecting
    /// form lives, at the level that has consumers wanting a vector.
    ///
    /// The upper clip needs no `total_width`: no ispan reaches past `total + 1`,
    /// so clipping each ispan at `hi_excl` already drops everything beyond the
    /// arrangement, and asking for the total would be a second walk of the
    /// whole list to learn a bound the walk enforces anyway.
    pub(super) fn iter_resolve_range(&self, ord: &Nat, count: &Nat) -> impl Iterator<Item = Ispan> + '_ {
        let lo = std::cmp::max(ord.clone(), Nat::one());
        let hi_excl = ord + count;
        // An empty range names no position, and it is excluded here rather
        // than clipped to nothing below: an ispan straddling `hi_excl ≤ lo` would
        // otherwise clip to `past − first = hi_excl − lo`, which underflows
        // where `hi_excl < lo` and is a zero-width ispan where the two are equal.
        (lo < hi_excl)
            .then_some((lo, hi_excl))
            .into_iter()
            .flat_map(move |(lo, hi_excl)| self.clipped_ispans(lo, Some(hi_excl)))
    }

    /// Returns the ispans covering ordinals `[max(ord, 1), total]`.
    ///
    /// That is everything from the boundary before `ord` to the arranged end,
    /// V-ordered, the boundary ispan clipped as
    /// [`iter_resolve_range`](IspanList::iter_resolve_range) clips it and every
    /// later ispan yielded whole. The suffix twin of that range walk, for a
    /// caller that means "everything past a boundary": the list ends where its
    /// ispans end, so no upper bound is named and no total is summed to find one
    /// — asking the range walk for `total_width()` positions would walk the
    /// whole list once to learn a bound the walk then never needs. Lazy as the
    /// range walk is, so a consumer with a budget of its own stops the walk at
    /// it; an `ord` past the arranged end yields nothing, and so does a list
    /// holding nothing. The same clip as the range walk's, asked without a
    /// bound. No read of the slice asks it — a shot's member is built from
    /// its base's list whole, so nothing walks a base's tail — and it stands
    /// for this module's tests, which hold the unbounded clip to the bounded
    /// one.
    pub(super) fn iter_resolve_from(&self, ord: &Nat) -> impl Iterator<Item = Ispan> + '_ {
        self.clipped_ispans(std::cmp::max(ord.clone(), Nat::one()), None)
    }

    /// Returns the mapping blocks in V-order (§1's `iter_ispans`).
    ///
    /// It is [`blocks_of`] over the list's own ispans, each stored ispan at its
    /// implicit V-start, which `locate`, the clip and `project` each ask
    /// rather than summing widths for themselves.
    pub(super) fn iter_blocks(&self) -> impl Iterator<Item = Block<'_>> + '_ {
        blocks_of(self.0.iter())
    }

    /// Returns the canonical ispan decomposition, lent (maximally merged — M12).
    ///
    /// It is V-ordered: the ispans alone, borrowed from the list rather than
    /// cloned out of it. [`iter_blocks`](IspanList::iter_blocks) is the form
    /// that also reports each ispan's implicit V-start — the blocks.
    pub(super) fn iter(&self) -> Ispans<'_> {
        Ispans(self.0.iter())
    }

    /// Returns the same decomposition collected.
    ///
    /// It is for this module's tests to compare against a literal sequence.
    pub(super) fn ispans(&self) -> Vec<Ispan> {
        self.0.iter().cloned().collect()
    }

    /// Returns the I-image as a SpanSet: `⋃ r.iextent()`.
    ///
    /// It is a union (concatenation) only, total, not normalized, possibly
    /// mixed-length across transcluded origins (§2). M5-internal consumers
    /// apply the level-class discipline.
    pub(super) fn image(&self) -> SpanSet {
        self.0.iter().map(Ispan::iextent).collect()
    }
}
