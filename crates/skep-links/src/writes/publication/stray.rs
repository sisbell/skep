//! THE STRAY PLACES (the link-sets design §5.7, "AND THE STRAY PLACES WITH
//! THEM"; §5.5, the counterpart first): a kept place beside an ispan of
//! published identity no pairing holds — the document's own, or another
//! document's — an ispan the client re-composed by reference to a
//! correspondence record's `to` where the draft still arranges that
//! record's `from`: the record's draft words left there by an act the
//! editor's mapping does not reach, a second device's undo made before it
//! learned the records, an agent's raw `reinstate`, or another draft's
//! words the draft holds by transclusion that an earlier shot of that draft
//! published — and the record read that turns the ispan back into the draft
//! words it stands for, piece by piece, for the re-window to check and
//! replace.
//!
//! [`record_pieces`] is the read: the correspondence records the caller may
//! read whose stored `to` covers the ispan, wherever homed — the re-windowed
//! draft's, an `also` draft's, a granted draft's — one stab of the TO slot
//! across every home, the twin fence's read turned around and widened, each
//! hit kept where the caller's visibility class admits the record's home
//! (`readable_hits`, the stab and its one filter, which the publication's
//! price counts a stray's pieces by too — [`readable_record_count`] — so
//! what is priced is what the commit may read and no record beyond it)
//! and by the stored type slot's exact test, each cut to the overlap and
//! mapped onto the same piece of its `from` (the two slots are of one
//! width, so an offset into one is the offset into the other), the pieces
//! in the ispan's order. They must tile the ispan whole: a gap, or no record
//! the caller may read at all, re-windows nothing and refuses the
//! publication with the entry (`StrayPlaceUnrecorded`). The arithmetic over
//! the slots is [`pieces_of`], a pure function over span pairs, so the
//! tiling rule is held without a world — and records of several homes tile
//! as one home's do.

use std::cmp::{max, min};

use skep_address::{document_of, ordinal, shift, validate, Address, Nat, Tumbler};
use skep_arrangement::Ispan;

use super::{correspondence_type, is_correspondence_class};
use crate::endset::{enc, Endset};
use crate::state::{EndView, SpanView, View, TO, TYPE};
use crate::writes::Visibility;
use crate::LinkWorld;

/// One piece of a stray ispan: the draft words a record names (`from`) and
/// the published identity the entry carries for them (`to`), of one width.
///
/// The re-window checks the draft arranges `from` at the piece's offset from
/// the kept place and replaces it there by `to` — the shape of a
/// draft-native entry's pairing piece, read off a record instead of minted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Piece {
    /// The draft-native words, at the draft's own addresses.
    pub from: Ispan,
    /// The published identity they became, at the edition's addresses.
    pub to: Ispan,
}

/// Returns the pieces of `ispan`, an ispan of published identity, as the
/// correspondence records the caller may read whose `to` covers it name
/// them, wherever homed — in `ispan`'s order, tiling it whole — or `None`
/// where the records the caller may read do not cover it.
///
/// One stab of the TO slot by `ispan`'s I-span across every home, on the
/// active view ([`match_links`] by the TO and TYPE slots, the driver the
/// slot with the fewer homes), each hit kept where `readable` admits the
/// record's home — the home read off the hit's address by
/// [`document_of`], the link element's document, as the store reads a
/// link's home — and by the stored type slot's exact test
/// ([`is_correspondence_class`]: a link typed the parent `counterpart` is
/// an ordinary link and no record), then read as its two slots; the
/// arithmetic is [`pieces_of`]'s, and records of several homes tile as one
/// home's do. A record the caller may not read is never used: the read is
/// bounded by the shot's own visibility class. Costs `O(log n)` plus the
/// hits, the records of every home overlapping the ispan — never any draft's
/// history.
///
/// [`match_links`]: crate::LinkState::match_links
pub(super) fn record_pieces<W: LinkWorld>(world: &W, readable: &Visibility<'_, W>, ispan: &Ispan) -> Option<Vec<Piece>> {
    let links = world.links();
    let hits = readable_hits(world, readable, ispan);
    let records: Vec<(SpanView<'_>, SpanView<'_>)> = hits
        .iter()
        .filter_map(|hit| links.readlink(hit))
        .filter(|record| is_correspondence_class(record.type_slot()))
        .filter_map(|record| Some((one_span(record.from_slot())?, one_span(record.to_slot())?)))
        .collect();
    pieces_of(ispan, records)
}

/// Returns the hits of the stray read's one stab that the caller may read:
/// the active links whose stored `to` overlaps `ispan`'s I-span under the
/// correspondence type's slot, wherever homed, each kept where `readable`
/// admits its home — the home read off the hit's address by
/// [`document_of`], the link element's document.
///
/// The stab and its visibility filter, in one place: [`record_pieces`]
/// reads these hits and no other, and the price counts them
/// ([`readable_record_count`]), so a record homed in a document the caller
/// may not read is neither used nor counted, and nothing the caller is
/// answered turns on it.
fn readable_hits<W: LinkWorld>(world: &W, readable: &Visibility<'_, W>, ispan: &Ispan) -> Vec<Address> {
    let ty = enc([correspondence_type()]);
    let span = Endset::from_spans([ispan.iextent()]);
    world
        .links()
        .match_links(&[(TO, &span), (TYPE, &ty)], View::Active)
        .into_iter()
        .filter(|hit| document_of(hit).is_some_and(|home| readable(world, &home)))
        .collect()
}

/// Returns how many records the stray read of `ispan` may read at the
/// caller's visibility class: the hits [`record_pieces`] goes on to read,
/// counted and not read.
///
/// It is the price's bound on the pieces a stray ispan can be cut into — at
/// or above them, since the read keeps a hit only by the exact type test
/// and a piece only where the record overlaps the ispan on its chain — taken
/// at the class the commit reads at, so the figure a caller is answered
/// counts no record of a document it may not read.
pub(super) fn readable_record_count<W: LinkWorld>(world: &W, readable: &Visibility<'_, W>, ispan: &Ispan) -> u64 {
    readable_hits(world, readable, ispan).len() as u64
}

/// Returns the one span of a record's slot, or `None` for a slot that is
/// not exactly one span — which no record the publication wrote carries.
fn one_span(slot: EndView<'_>) -> Option<SpanView<'_>> {
    let mut spans = slot.spans();
    let span = spans.next()?;
    spans.next().is_none().then_some(span)
}

/// Returns the pieces of `ispan` the record slots `records` — each a `(from,
/// to)` pair of one width — cut it into, in `ispan`'s order, where they tile it
/// whole; `None` otherwise.
///
/// A record counts where its `to` lies on `ispan`'s content chain and
/// overlaps `ispan`'s extent; the overlap is the piece's `to`, and the same
/// offsets into the record's `from` are the piece's `from`. The pieces are
/// ordered by their start within the ispan and must open at the ispan's start,
/// each at the previous one's reach, the last reaching the ispan's reach: a
/// gap, an overlap between two records, a record whose two slots differ in
/// width, or no record at all answers `None`. Pure arithmetic over the
/// spans and the ispan; reads nothing. Each record's two spans are views — a
/// stored record's, or a span a caller owns — and their starts and reaches
/// are taken once apiece.
pub(super) fn pieces_of<'s>(
    ispan: &Ispan,
    records: impl IntoIterator<Item = (SpanView<'s>, SpanView<'s>)>,
) -> Option<Vec<Piece>> {
    let start = ispan.i_start().tumbler();
    let lo = ordinal(start).clone();
    let hi = &lo + ispan.width();
    let mut pieces: Vec<(Nat, Piece)> = Vec::new();
    for (from, to) in records {
        let (from_start, to_start) = (from.start(), to.start());
        if !same_chain(&to_start, start) {
            continue;
        }
        let (to_lo, to_hi) = (ordinal(&to_start).clone(), ordinal(&to.reach()).clone());
        let from_width = ordinal(&from.reach()) - ordinal(&from_start);
        if from_width != &to_hi - &to_lo {
            continue; // not a record's shape: the two slots are of one width
        }
        let (piece_lo, piece_hi) = (max(lo.clone(), to_lo.clone()), min(hi.clone(), to_hi));
        if piece_lo >= piece_hi {
            continue;
        }
        let (offset, width) = (&piece_lo - &to_lo, &piece_hi - &piece_lo);
        let piece = Piece {
            from: Ispan::new(validate(shift(&from_start, &offset)).ok()?, width.clone()).ok()?,
            to: Ispan::new(validate(shift(&to_start, &offset)).ok()?, width).ok()?,
        };
        pieces.push((piece_lo, piece));
    }
    pieces.sort_by(|a, b| a.0.cmp(&b.0));
    let mut next = lo;
    for (at, piece) in &pieces {
        if *at != next {
            return None;
        }
        next = at + piece.to.width();
    }
    (next == hi).then(|| pieces.into_iter().map(|(_, piece)| piece).collect())
}

/// Returns whether two tumblers lie on one content chain: one length, and
/// every component but the last equal.
fn same_chain(a: &Tumbler, b: &Tumbler) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).take(a.len() - 1).all(|(x, y)| x == y)
}

#[cfg(test)]
mod tests {
    use skep_address::{Address, Span};

    use super::*;

    fn t(comps: &[u32]) -> Tumbler {
        Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty")
    }

    /// The edition's content element `k`.
    fn pca(k: u32) -> Address {
        validate(t(&[1, 0, 1, 0, 65, 0, 1, k])).expect("valid")
    }

    /// The draft's content element `k`.
    fn ca(k: u32) -> Address {
        validate(t(&[1, 0, 1, 0, 1, 0, 1, k])).expect("valid")
    }

    fn ispan(start: &Address, width: u32) -> Ispan {
        Ispan::new(start.clone(), Nat::from(width)).expect("an ispan")
    }

    /// A record's two slots: `from` the draft's `width` positions from
    /// `from_k`, `to` the edition's from `to_k`.
    fn record(from_k: u32, to_k: u32, width: u32) -> (Span, Span) {
        (ispan(&ca(from_k), width).iextent(), ispan(&pca(to_k), width).iextent())
    }

    fn pieces(ispan: &Ispan, records: &[(Span, Span)]) -> Option<Vec<(Ispan, Ispan)>> {
        pieces_of(ispan, records.iter().map(|(f, t)| (SpanView::from(f), SpanView::from(t))))
            .map(|ps| ps.into_iter().map(|p| (p.from, p.to)).collect())
    }

    /// THE TILING: an ispan inside one record is one piece at the record's
    /// offset; an ispan across two adjoining records is two pieces in the
    /// ispan's order, whichever order the records come in; an ispan equal to a
    /// record is the record.
    #[test]
    fn an_ispan_is_cut_into_the_records_pieces_in_its_order() {
        let (bc, de) = (record(2, 1, 2), record(4, 3, 2));
        assert_eq!(pieces(&ispan(&pca(1), 2), &[bc.clone()]), Some(vec![(ispan(&ca(2), 2), ispan(&pca(1), 2))]), "the record whole");
        assert_eq!(pieces(&ispan(&pca(2), 1), &[bc.clone()]), Some(vec![(ispan(&ca(3), 1), ispan(&pca(2), 1))]), "a piece at offset 1");
        let across = Some(vec![(ispan(&ca(2), 2), ispan(&pca(1), 2)), (ispan(&ca(4), 2), ispan(&pca(3), 2))]);
        assert_eq!(pieces(&ispan(&pca(1), 4), &[bc.clone(), de.clone()]), across, "across two records");
        assert_eq!(pieces(&ispan(&pca(1), 4), &[de.clone(), bc.clone()]), across, "in the ispan's order, not the records'");
        assert_eq!(pieces(&ispan(&pca(2), 2), &[de, bc]), Some(vec![(ispan(&ca(3), 1), ispan(&pca(2), 1)), (ispan(&ca(4), 1), ispan(&pca(3), 1))]), "a piece of each");
    }

    /// NOT COVERED WHOLE: no record, a gap between records, an ispan reaching
    /// past the records, two records overlapping on the ispan, a record on
    /// another chain, and a record whose slots differ in width each answer
    /// `None`.
    #[test]
    fn an_ispan_the_records_do_not_tile_whole_has_no_pieces() {
        let (bc, de) = (record(2, 1, 2), record(4, 3, 2));
        let (gapped, past) = (record(5, 4, 1), record(2, 1, 1));
        assert_eq!(pieces(&ispan(&pca(1), 2), &[]), None, "no record");
        assert_eq!(pieces(&ispan(&pca(1), 4), &[bc.clone(), gapped]), None, "a gap at pca(3)");
        assert_eq!(pieces(&ispan(&pca(1), 5), &[bc.clone(), de.clone()]), None, "reaching past the records");
        assert_eq!(pieces(&ispan(&pca(1), 2), &[bc.clone(), past]), None, "two records over one position");
        let elsewhere = (ispan(&ca(2), 2).iextent(), ispan(&validate(t(&[1, 0, 1, 0, 66, 0, 1, 1])).expect("valid"), 2).iextent());
        assert_eq!(pieces(&ispan(&pca(1), 2), &[elsewhere]), None, "another chain's identity");
        let skewed = (ispan(&ca(2), 3).iextent(), ispan(&pca(1), 2).iextent());
        assert_eq!(pieces(&ispan(&pca(1), 2), &[skewed]), None, "slots of two widths");
    }
}
