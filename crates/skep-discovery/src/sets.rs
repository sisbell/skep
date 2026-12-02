//! §Internal design — the pieces every link-set read shares, as M7's link
//! sets are built and walked here: the v1 slot list a per-slot read is exact
//! over, the lift of arrangement ispans to the query endset M7's homes-first
//! reads take, the union of many ispans' I-extents one link is tested
//! against ([`ExtentUnion`]), one candidate home's probes at every v1 slot
//! and the disjunction over slots that is ASN-0127's `findlinks`, and the
//! two windowing combinators — the window over homes that pages a family's
//! candidate homes in address order, paying for `n` and the homes it passes,
//! each home asked its page past the cursor and no more, and the same walk
//! read out as links' values, a page bounded by rows, by spans and by its
//! caller's budget. All pure over borrowed state;
//! nothing here snapshots (callers thread ONE snapshot per operation).
//!
//! A home's share of a selection index comes back from M7 in one of two
//! shapes, and a read walks either by reference, cloning only the addresses
//! it hands back. The descriptor family's whole per-home answers are M7's
//! `OrdSet`s, walked with `iter`, `range` and `contains`: `im` 15's consuming
//! iterator is not a move — it copies every node it passes and clones every
//! value it yields, so `into_iter` over a set a read only looks at copies the
//! set, and `im`'s `intersection` and `relative_complement` walk their
//! ARGUMENT that way, so a large set belongs on the `contains` side of a
//! filter, never on the walked side. The region family's whole per-home
//! answers are M7's `(link, slot)` pairs in a `Vec`, read once through
//! [`distinct`], which moves each address out; no set is built per slot or
//! per home, so a home that holds no hit on the query costs the parts of the
//! stab that named it and nothing else. A page of either family is neither:
//! it is the keys M7 found past the cursor, the page's own and no more,
//! lifted as they are answered.

use std::cmp::Ordering;
use std::collections::HashSet;

use skep_address::{ordinal, Address, Nat, Tumbler};
use skep_arrangement::{Ispan, IspanView};
use skep_links::{Endset, LinkState, FROM, TO, TYPE};
use skep_namespace::M3State;

use crate::budget::{MAX_ANSWER_SPANS, MAX_PAGE_ROWS};
use crate::home::{home_admitted, home_behind};
use crate::types::{Cursor, LinkValuePage, LinkValueRow, Window};

/// The slots a v1 link has: every v1 link-creation path deposits an arity-3
/// link, so a disjunction over these three is exact over ALL slots and a
/// per-home read of the three misses nothing. Nothing in M8 can check that —
/// M7's per-home stabs are per-slot and M8 owns no index — so it is stated
/// once, here, and every homes-first region read reaches the store through
/// this list.
pub(crate) const V1_SLOTS: [usize; 3] = [FROM, TO, TYPE];

/// Lifts arrangement ispans to M7's query endset: each DISTINCT ispan's I-extent,
/// whose coverage holds the ispan's addresses and every address extending one
/// of them (the crate header's one shape).
///
/// The lift reads the ispans as a SET, keyed on the ispan itself — its start and
/// its width, which is what a view's `Eq` and `Hash` compare, as `Ispan`'s do,
/// whichever arrangement lent it — one probe per
/// ispan: an image answers every placement (`image_on`), so an ispan the surface
/// places twice, or two region spans resolve, comes twice and lifts once,
/// and the directory is stepped and a home probed once for it. The set is a
/// cost rule and never a correctness one: M7 names each candidate home once
/// and answers each `(link, slot)` pair once whatever a query repeats, so
/// every link answer would stand without it.
///
/// Every homes-first region-shaped query reaches the spanfilade through
/// this reading of its I-extents. The query aggregates iextents across
/// origin documents and is therefore MIXED-LENGTH by construction; no
/// partition by level class is owed because its only consumer is M7's
/// `classify_spans` overlap, which is gate-free. Empty `ispans` lift to the
/// empty endset, for which M7 names no candidate home, so an empty image
/// costs no probe.
///
/// The ispans are passed as a SEQUENCE rather than a slice, because that is all
/// the lift reads: a caller whose ispans are already contiguous passes the
/// `&Vec<Ispan>` it holds, and one whose ispans come from two arrangements —
/// the preview's surviving content beside `d`'s link ispans — chains M5's loan
/// on rather than copying it into a vector to be read once. Each ispan is
/// taken as a view ([`IspanView`]): M5's walk lends views, and an ispan the
/// caller owns is viewed as it is taken, so the two are one sequence and
/// neither is built or cloned to be read.
pub(crate) fn extents<'r, V: Into<IspanView<'r>>>(ispans: impl IntoIterator<Item = V>) -> Endset {
    let mut seen: HashSet<IspanView<'r>> = HashSet::new();
    Endset::from_spans(
        ispans.into_iter()
            .map(Into::into)
            .filter(|ispan| seen.insert(*ispan))
            .map(|ispan| ispan.iextent()),
    )
}

/// The union of a set of ispans' I-extents, merged: every address some
/// ispan of the set holds and every address extending one, as intervals of
/// the tumbler order.
///
/// It is what one link's spans are tested against where a read asks whether
/// the link touches any of many ispans — the delete preview's kept side —
/// in place of a stab of M7's index with each of them: built once, of the
/// document's ispans, and then one search a span, whatever the set holds.
///
/// **The pieces.** Within each content chain, ispans that overlap or abut
/// are joined into one piece, so the pieces are disjoint, lie in tumbler
/// order by their starts, and so by their reaches too. Ispans share an
/// address only within one chain, and one chain's starts lie together in the
/// tumbler order — a start strictly between two positions of a chain is of
/// that chain, since an ispan's element field is two components and never
/// more — which is what lets one pass over the sorted ispans join them and
/// one search find the only piece a span can meet.
///
/// **The test is M7's overlap** — ProperOverlap, Containment or Equal, never
/// Adjacent — between the span and some ispan's I-extent: over non-empty
/// spans that is each starting before the other reaches, pure tumbler
/// order, total across lengths, so a span of any length is tested without
/// fault — a link-address span, a document's whole subtree, one strictly
/// beneath an arranged address — and a piece standing for several joined
/// ispans answers as their extents do together, a union of intervals of a
/// total order being met exactly where one of them is.
///
/// **Held**: the set's ispans, each once and owned, sorted, and a piece of
/// two words and a reach apiece beside them; nothing is built to test a
/// span.
pub(crate) struct ExtentUnion {
    /// The set's ispans, sorted by start.
    ispans: Vec<Ispan>,
    /// Each piece: the index of the ispan that opens it, and the ordinal
    /// one past its last address — of that ispan's chain, at or past its
    /// own reach.
    pieces: Vec<(usize, Nat)>,
}

impl ExtentUnion {
    /// Returns the union of `ispans`' I-extents.
    ///
    /// The ispans are sorted by start — `O(n log n)` address comparisons —
    /// and then each is joined to the piece before it where it is of that
    /// piece's chain and opens at or before the piece's reach, and opens a
    /// piece of its own otherwise.
    pub(crate) fn of(mut ispans: Vec<Ispan>) -> ExtentUnion {
        ispans.sort_unstable_by(|a, b| a.i_start().cmp(b.i_start()));
        let mut pieces: Vec<(usize, Nat)> = Vec::new();
        for (index, ispan) in ispans.iter().enumerate() {
            let first = ordinal(ispan.i_start().tumbler());
            let reach = first + ispan.width();
            if let Some((opened, piece_reach)) = pieces.last_mut() {
                if ispans[*opened].i_start().leading() == ispan.i_start().leading() && first <= piece_reach {
                    if reach > *piece_reach {
                        *piece_reach = reach;
                    }
                    continue;
                }
            }
            pieces.push((index, reach));
        }
        ExtentUnion { ispans, pieces }
    }

    /// Returns how many pieces the union holds.
    pub(crate) fn pieces(&self) -> usize {
        self.pieces.len()
    }

    /// Returns whether the span `[start, reach)` overlaps the I-extent of
    /// some ispan of the set.
    ///
    /// One binary search: the pieces' reaches ascend, so the first piece
    /// reaching past `start` is the only one the span can meet, and it does
    /// exactly where that piece starts below `reach`.
    pub(crate) fn touches(&self, start: &Tumbler, reach: &Tumbler) -> bool {
        let at = self.pieces.partition_point(|(opened, piece_reach)| {
            // The piece's reach, its chain's components and then the
            // ordinal, at or below the span's start.
            self.ispans[*opened].i_start().leading().iter().chain([piece_reach]).cmp(start.iter()) != Ordering::Greater
        });
        self.pieces.get(at).is_some_and(|(opened, _)| self.ispans[*opened].i_start().tumbler() < reach)
    }
}

/// One candidate home's probes at every v1 slot: `(slot, query)` pairs, slot
/// `i` of [`V1_SLOTS`] at pair `first + i` of the walk the home's touch came
/// from — what M7's `stab_in_slots` takes, which stabs the home at each slot
/// over the spans whose directory ranges named it there, at the parts of the
/// stab those ranges stand for. A slot whose query named the home by no span
/// costs the home's stab nothing.
pub(crate) fn probes(first: usize) -> impl Iterator<Item = (usize, usize)> {
    V1_SLOTS
        .into_iter()
        .enumerate()
        .map(move |(i, slot)| (slot, first + i))
}

/// The disjunctive ASN-0127 `findlinks(I)` core: OR across a v1 link's slots
/// (M7 has no slot-collapsed primitive), over one home's `(link, slot)`
/// pairs as M7's `stab_in_slots` answers them — in address order, a link
/// once per slot it touches at — read out as the distinct links in that
/// order. A link touching at two slots follows itself, so the repeat is the
/// adjacent one; each address then moves out of the pairs once, cloned by
/// nothing.
pub(crate) fn distinct(mut pairs: Vec<(Address, usize)>) -> impl Iterator<Item = Address> {
    pairs.dedup_by(|later, earlier| later.0 == earlier.0);
    pairs.into_iter().map(|(address, _)| address)
}

/// THE WINDOW OVER HOMES (ASN-0108), driving both `window_v` and
/// `window_ftt`: a stateless key-cut over admitted homes in address order,
/// paying for `n` links and the homes it passes.
///
/// `homes` yields the candidate homes in address order — a `Touch`, or a
/// home the home slot or the store names — `home` reads the address off one
/// and `page` reads a home's own answer past a cursor: its first links in
/// address order strictly past the cursor, no more than the count it is
/// asked for, which the walk asks of the homes it admits alone. A home
/// behind the cursor ([`home_behind`]) is passed unasked and unread; the
/// cursor's own home is cut strictly past the cursor, and every later home
/// is taken from its first link — each handed the cursor, which sorts
/// before all its links — until `n` links are in hand — so resume is a
/// key-cut and never a lookup of the cursor (W8), no continuously-matching
/// link is duplicated or skipped (W4/W5), `n` is clamped to ≥ 1 (W9),
/// `exhausted = batch.len() < n` and `next` is the ≺-max of the batch, else
/// the cursor unchanged. A home the reader refuses is passed before the
/// slice and never counted against `n` (PUB-6.14).
///
/// WHAT A PAGE COSTS is `page`'s to keep: a home read no further than the
/// links asked of it costs the window its page, whatever the home holds,
/// and one whose whole answer is built before it is cut costs the home.
/// Both families hand it a `page` of the first kind: the keys M7 found past
/// the cursor, lifted.
pub(crate) fn window_pages<H>(
    homes: impl Iterator<Item = H>,
    home: impl Fn(&H) -> &Address,
    page: impl Fn(H, Option<&Address>, usize) -> Vec<Address>,
    readable: &dyn Fn(&Address) -> bool,
    cur: Cursor,
    n: usize,
) -> Window {
    let n = n.max(1);
    let mut batch: Vec<Address> = Vec::new();
    for candidate in homes {
        if cur.as_ref().is_some_and(|c| home_behind(home(&candidate), c)) {
            continue; // every link of it sorts at or before the cursor
        }
        if !home_admitted(readable, home(&candidate)) {
            continue;
        }
        batch.extend(page(candidate, cur.as_ref(), n - batch.len()));
        if batch.len() >= n {
            break;
        }
    }
    let exhausted = batch.len() < n;
    let next = batch.last().cloned().or(cur);
    Window {
        batch,
        next,
        exhausted,
    }
}

/// THE VALUES PAGE OVER HOMES: [`window_pages`]' walk read out as the links'
/// values, driving both families' pages of values.
///
/// `homes`, `home`, `readable` and `cur` are [`window_pages`]', and the walk
/// is its walk — a home behind the cursor passed unasked and unread, the
/// home rule asked of each home it reaches once, AHEAD of that home's links
/// and of every budget below, the cursor's own home cut strictly past the
/// cursor — with `keys` reading a home's own answer past a cursor as the
/// keys M7 found, the first in address order and no more than the count it
/// is asked. Each key is then lifted, read (`readlink`, on `l`) and dated
/// (`minted_at`, on `m3`) into a row, in order, so a row is what a read of
/// the link by its address answers at this state.
///
/// THREE BOUNDS END A PAGE, each before the row that would pass it:
///
/// * ROWS. `n` is held between 1 and [`MAX_PAGE_ROWS`] BEFORE the walk
///   begins, and the homes are asked for no more keys than are still owed:
///   the bound bounds the walk and its lifts, never only what is cut after
///   them. A page that fills it is not exhausted.
/// * SPANS. The spans the rows carry, summed, are held to
///   [`MAX_ANSWER_SPANS`], counted off each stored link before its value is
///   built: the row that would pass it is not built, and the page ends
///   before it. The first row of a page is always inside it.
/// * THE CALLER'S. `fits` is asked of each row once it is built, in order,
///   and the first row it refuses ends the page before it — the caller's
///   own budget for what a page may weigh, which this crate cannot judge:
///   it holds no spelling of an answer. `fits` is asked of no row of a home
///   the reader may not read, and of none past the row it refused.
///
/// A page a bound ended says `exhausted = false`, and its `next` is its
/// last row, so the next page begins with the row the bound stopped at:
/// none is dropped and none repeated. A page no bound ended is exhausted
/// exactly where the walk ran out of links short of its `n`
/// ([`LinkValuePage`] states the page's promises). Where `fits` refuses the
/// row a page would carry FIRST, the page has no row, its cursor is
/// unchanged and `exhausted` is false: the caller's budget admits no page
/// at that cursor, and what it answers its reader then is its own to say.
#[allow(clippy::too_many_arguments)]
pub(crate) fn value_pages<'l, H>(
    l: &'l LinkState,
    m3: &M3State,
    homes: impl Iterator<Item = H>,
    home: impl Fn(&H) -> &Address,
    keys: impl Fn(H, Option<&Address>, usize) -> Vec<&'l Tumbler>,
    readable: &dyn Fn(&Address) -> bool,
    cur: Cursor,
    n: usize,
    fits: &mut dyn FnMut(&LinkValueRow) -> bool,
) -> LinkValuePage {
    let n = n.clamp(1, MAX_PAGE_ROWS);
    let mut rows: Vec<LinkValueRow> = Vec::new();
    let (mut spans, mut ended) = (0usize, false);
    'homes: for candidate in homes {
        if cur.as_ref().is_some_and(|c| home_behind(home(&candidate), c)) {
            continue; // every link of it sorts at or before the cursor
        }
        if !home_admitted(readable, home(&candidate)) {
            continue;
        }
        for a in LinkState::lifted(keys(candidate, cur.as_ref(), n - rows.len())) {
            let view = l.readlink(&a).expect("a key the store answered names a resident link");
            let carried: usize = view.slots().map(|end| end.len()).sum();
            if !rows.is_empty() && spans + carried > MAX_ANSWER_SPANS {
                ended = true;
                break 'homes;
            }
            let row = LinkValueRow { at: m3.minted_at(&a), link: view.to_link(), a };
            if !fits(&row) {
                ended = true;
                break 'homes;
            }
            spans += carried;
            rows.push(row);
        }
        if rows.len() >= n {
            break;
        }
    }
    let exhausted = !ended && rows.len() < n;
    let next = rows.last().map(|row| row.a.clone()).or(cur);
    LinkValuePage { links: rows, next, exhausted }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skep_address::{classify_spans, subtree_of, validate, Span, SpanRel};

    fn t(comps: &[u32]) -> Tumbler {
        Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty")
    }

    fn ispan(start: &[u32], width: u32) -> Ispan {
        Ispan::new(validate(t(start)).expect("T4-valid"), Nat::from(width)).expect("a well-formed ispan")
    }

    /// `count` positions from `start`, counted at its last component.
    fn wide(start: &[u32], count: u32) -> Span {
        let mut width = vec![0; start.len()];
        *width.last_mut().expect("nonempty") = count;
        Span::new(t(start), t(&width)).expect("a width at the last component is T12-valid")
    }

    /// The union answers, for a span of any length, exactly whether the
    /// span overlaps some ispan's I-extent by M1's classification — Proper
    /// overlap, containment or equality, never adjacency: over ispans of
    /// three content chains and a link chain, of two lengths, that overlap,
    /// abut, repeat and stand apart, and spans above them, beside them,
    /// inside them and strictly beneath one address. The ispans merge into
    /// fewer pieces than they are, and the answer does not move.
    #[test]
    fn the_union_touches_a_span_exactly_where_some_ispans_extent_overlaps_it() {
        let ispans = vec![
            ispan(&[1, 0, 1, 0, 1, 0, 1, 5], 3),  // doc1 content 5..7
            ispan(&[1, 0, 1, 0, 1, 0, 1, 8], 2),  // abuts it: 8..9
            ispan(&[1, 0, 1, 0, 1, 0, 1, 6], 1),  // inside the first
            ispan(&[1, 0, 1, 0, 1, 0, 1, 20], 4), // apart: 20..23
            ispan(&[1, 0, 1, 0, 1, 0, 1, 22], 5), // overlaps it: 22..26
            ispan(&[1, 0, 1, 0, 1, 0, 1, 5], 3),  // the first again
            ispan(&[1, 0, 1, 0, 1, 0, 2, 3], 2),  // doc1's link chain
            ispan(&[1, 0, 1, 0, 64, 0, 1, 1], 2), // another document
            ispan(&[1, 0, 1, 0, 64, 1, 0, 1, 7], 3), // a member's chain, nine components
        ];
        let union = ExtentUnion::of(ispans.clone());
        assert_eq!(union.pieces(), 5, "the first three and the repeat join, and the two that overlap");
        let mut spans = vec![
            subtree_of(&t(&[1])),
            subtree_of(&t(&[1, 0, 1])),
            subtree_of(&t(&[1, 0, 1, 0, 1])),
            subtree_of(&t(&[1, 0, 1, 0, 64])),
            subtree_of(&t(&[1, 0, 1, 0, 64, 1])),
            subtree_of(&t(&[1, 0, 1, 0, 65])),
            subtree_of(&t(&[1, 0, 1, 0, 1, 0, 2])),
            subtree_of(&t(&[1, 0, 1, 0, 1, 0, 1, 6, 4])), // strictly beneath an arranged address
            subtree_of(&t(&[1, 0, 1, 0, 1, 0, 1, 12, 4])), // beneath one no ispan holds
            wide(&[0], 1),
            wide(&[2], 1),
        ];
        for chain in [&[1, 0, 1, 0, 1, 0, 1][..], &[1, 0, 1, 0, 1, 0, 2], &[1, 0, 1, 0, 64, 0, 1], &[1, 0, 1, 0, 64, 1, 0, 1]] {
            for start in 1..=28u32 {
                for width in [1u32, 2, 5] {
                    let mut at = chain.to_vec();
                    at.push(start);
                    spans.push(wide(&at, width));
                }
            }
        }
        let (mut touched, mut untouched) = (0, 0);
        for span in &spans {
            let want = ispans.iter().any(|ispan| {
                matches!(classify_spans(span, &ispan.iextent()), SpanRel::ProperOverlap | SpanRel::Containment | SpanRel::Equal)
            });
            assert_eq!(union.touches(span.start(), &span.reach()), want, "{span:?}");
            if want {
                touched += 1;
            } else {
                untouched += 1;
            }
        }
        assert!(touched > 50 && untouched > 50, "the grid meets both answers: {touched} touched, {untouched} not");
        let nothing = ExtentUnion::of(Vec::new());
        assert_eq!(nothing.pieces(), 0);
        assert!(spans.iter().all(|span| !nothing.touches(span.start(), &span.reach())), "an empty union touches nothing");
    }
}
