//! The substitution's in-crate claims, in the world the landing's suite
//! assembles (`ops/set_arrangement/tests.rs`: M3, M4 and M5 under the real
//! kernel, its fold counting itself): the one pass leaves a draft exactly as
//! replacing its places one piece at a time does — the ispan-list, R↾doc span
//! for span, the arranged-at position — on every shape a publication hands
//! in, and refuses what that refuses, at the same entry; the entry that
//! answers is the earliest in the order given, never the lowest by place;
//! the gate answers ahead of every entry; an ispan put in is judged as
//! REINSTATE judges one; the places are one record whatever they hold; and
//! the check reads the draft's list at its places alone, however many ispans
//! the draft holds.

use std::sync::Arc;

use skep_address::{shift, Span};
use skep_content::{stage_stretch, ContentStore};
use skep_kernel::{Kernel, Seq};
use skep_namespace::M3State;

use super::super::set_arrangement::tests::{Folds, LandWorld, P1};
use super::*;
use crate::error::{DeleteError, ReinstateError, SubstituteError as E};
use crate::ops::{stage_delete_at, stage_reinstate_at, AsOf};
use crate::shot::ShotIspan;
use crate::state::M5State;
use crate::testutil::{a, ca, doc1, doc2, la, mem_kernel_of, n, nth_doc, pca, pdoc, ispan, seeded_m3, vp};
use crate::vspace::ordinal_vspan;

/// Returns doc2's content element at `ordinal`.
fn ca2(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(2), 0, 1, ordinal])
}

/// A world whose edition `pdoc` stores `stored` one-byte values at its
/// first addresses and arranges them, and whose other documents arrange the
/// ispans given, each list built by one fold.
fn world(drafts: &[(Address, Vec<Ispan>)], stored: u32) -> Kernel<LandWorld> {
    let stretch = stage_stretch(&ContentStore::default(), pca(1), Arc::from(vec![b'p'; stored as usize])).expect("stored once");
    let content = ContentStore::default().apply_stretch(&stretch);
    let mut m5 = M5State::genesis().apply_m5(Seq(0), &M5Rec::ContentPlace { doc: pdoc(), at: n(1), ispans: vec![ispan(&pca(1), stored)] });
    for (doc, ispans) in drafts {
        m5 = m5.apply_m5(Seq(0), &M5Rec::ContentPlace { doc: doc.clone(), at: n(1), ispans: ispans.clone() });
    }
    mem_kernel_of(LandWorld { m3: seeded_m3(), content, m5 })
}

fn piece(from: Ispan, to: Ispan) -> Replacement {
    Replacement { from, to }
}

fn entry(index: usize, at: u32, pieces: Vec<Replacement>) -> Substitution {
    Substitution { index, at: vp(1, at), pieces: Some(pieces) }
}

/// Whether `doc` arranges exactly `pieces`, in sequence, over the positions
/// that open at `at`, each place resolved from the head of the list: the
/// check the re-window made before the one pass, kept here to judge it by.
fn arranged_at<'r>(m5: &M5State, doc: &Address, at: &VPos, pieces: impl IntoIterator<Item = &'r Ispan>) -> bool {
    let pieces: Vec<&Ispan> = pieces.into_iter().collect();
    let width: Nat = pieces.iter().map(|piece| piece.width().clone()).sum();
    let Some(span) = ordinal_vspan(at.clone(), width) else { return false };
    let zero = n(0);
    let (mut k, mut offset) = (0usize, zero.clone());
    for resolved in m5.iter_resolve(doc, &span) {
        let mut cursor = resolved.i_start().tumbler().clone();
        let mut left = resolved.width().clone();
        while left > zero {
            let Some(piece) = pieces.get(k) else { return false };
            if shift(piece.i_start().tumbler(), &offset) != cursor {
                return false;
            }
            let room = piece.width() - &offset;
            let step = if left < room { left.clone() } else { room };
            cursor = shift(&cursor, &step);
            offset += &step;
            left -= &step;
            if offset == *piece.width() {
                k += 1;
                offset = zero.clone();
            }
        }
    }
    k == pieces.len()
}

/// The places replaced one piece at a time, as the re-window staged them
/// before the one pass: per entry in the order given its place, its pieces
/// and the check against the working world; then per piece the `to` ispan
/// placed at its offset and the `from` ispan removed behind it, two records.
/// A refusal is spelled as the one pass spells that verdict.
fn piece_by_piece(stg: &mut Staging<LandWorld>, doc: &Address, entries: &[Substitution]) -> Result<(), E> {
    let placing = |e: ReinstateError, index: usize| match e {
        ReinstateError::DocNotRegistered => E::DocNotRegistered,
        ReinstateError::NotOwner(doc) => E::NotOwner(doc),
        ReinstateError::PublishedTarget => E::PublishedTarget,
        ReinstateError::BadIspan => E::BadIspan { index },
        ReinstateError::SourceNotRegistered => E::SourceNotRegistered { index },
        ReinstateError::DanglingSource => E::DanglingSource { index },
        other => panic!("the check rules out {other:?}"),
    };
    for entry in entries {
        let index = entry.index;
        if !entry.at.is_content() {
            return Err(E::NotContentSubspace { index });
        }
        let Some(pieces) = &entry.pieces else { return Err(E::Unrecorded { index }) };
        if !arranged_at(stg.working().m5(), doc, &entry.at, pieces.iter().map(|piece| &piece.from)) {
            return Err(E::Moved { index });
        }
        let mut offset = n(0);
        for piece in pieces {
            let at = VPos::content(&entry.at.ordinal + &offset);
            // The stated origin is the document the ispan's own start settles,
            // so the statement never disagrees with it.
            let origin = ispan_origin_document(&piece.to).unwrap_or_else(pdoc);
            let fresh = ShotIspan { origin, ispan: piece.to.clone() };
            stage_reinstate_at(stg, P1, doc, at.clone(), &[fresh], AsOf::Unchecked).map_err(|e| placing(e, index))?;
            let moved = VPos::content(&at.ordinal + piece.to.width());
            if !arranged_at(stg.working().m5(), doc, &moved, [&piece.from]) {
                return Err(E::Moved { index });
            }
            stage_delete_at(stg, P1, doc, moved, piece.from.width().clone(), AsOf::Unchecked).map_err(|e: DeleteError| panic!("the placement rules out {e:?}"))?;
            offset += piece.from.width();
        }
    }
    Ok(())
}

/// What a path left of one document: its ispan-list, R↾doc span for span in
/// the order appended, and whether its arranged-at position is the commit's.
#[derive(Debug, Clone, PartialEq)]
struct Left {
    list: Vec<Ispan>,
    spans: Vec<Span>,
    moved_at_the_commit: bool,
}

/// `doc`'s content ispans, V-ordered and owned, off one snapshot.
fn ispans_of(k: &Kernel<LandWorld>, doc: &Address) -> Vec<Ispan> {
    k.snapshot().world().m5().content_ispans(doc).map(|ispan| ispan.to_ispan()).collect()
}

fn spans_of(k: &Kernel<LandWorld>, doc: &Address) -> Vec<Span> {
    let s = k.snapshot();
    let m5 = s.world().m5();
    m5.provenance.ever_contained(doc, &m5.origins).iter().cloned().collect()
}

/// Runs `calls` — each a document and the entries substituted in it — in
/// one transaction, by the one pass where `one_pass` and one piece at a
/// time where not, over a fresh `world`: what each document was left as, or
/// the refusal, which has committed nothing.
fn landed(world: &dyn Fn() -> Kernel<LandWorld>, calls: &[(Address, Vec<Substitution>)], one_pass: bool) -> Result<Vec<Left>, E> {
    let k = world();
    let before = k.current_seq();
    let lists_before: Vec<Vec<Ispan>> = calls.iter().map(|(doc, _)| ispans_of(&k, doc)).collect();
    let keys: Vec<_> = {
        let mut keys: Vec<_> = calls.iter().map(|(doc, _)| M3State::content_lock_key(doc)).collect();
        keys.sort();
        keys.dedup();
        keys
    };
    let outcome = k.transact(&keys, |stg| {
        for (doc, entries) in calls {
            if one_pass {
                stage_substitute(stg, P1, doc, entries, &mut |_| {})?;
            } else {
                piece_by_piece(stg, doc, entries)?;
            }
        }
        Ok::<(), E>(())
    });
    match outcome {
        Ok(((), seq)) => Ok(calls
            .iter()
            .map(|(doc, _)| {
                let s = k.snapshot();
                let m5 = s.world().m5();
                Left { list: ispans_of(&k, doc), spans: spans_of(&k, doc), moved_at_the_commit: m5.arranged_at(doc) == Some(seq) }
            })
            .collect()),
        Err(refused) => {
            assert_eq!(k.current_seq(), before, "a refusal commits nothing");
            for ((doc, _), list) in calls.iter().zip(&lists_before) {
                assert_eq!(&ispans_of(&k, doc), list, "a refusal leaves the draft as it stood");
            }
            Err(crate::testutil::rejected(Err::<(), _>(refused)))
        }
    }
}

/// Whether two span lists hold the same spans, each as often, in any order.
fn same_spans(one: &[Span], other: &[Span]) -> bool {
    let mut rest: Vec<&Span> = other.iter().collect();
    one.len() == other.len() && one.iter().all(|span| rest.iter().position(|held| *held == span).map(|at| rest.swap_remove(at)).is_some())
}

/// Lands `calls` both ways and holds the one pass to the other: the
/// ispan-list exactly, R↾doc the same spans — in the same order where
/// `in_place_order`, the entries standing in the order of their places —
/// and the arranged-at position the commit's own on both. Returns what the
/// one pass left, beside what the other left.
fn both(world: &dyn Fn() -> Kernel<LandWorld>, calls: &[(Address, Vec<Substitution>)], in_place_order: bool) -> (Vec<Left>, Vec<Left>) {
    let one = landed(world, calls, true).expect("the one pass lands");
    let other = landed(world, calls, false).expect("piece by piece lands");
    for (k, (one, other)) in one.iter().zip(&other).enumerate() {
        assert_eq!(one.list, other.list, "document {k}: the ispan-list, exactly");
        assert!(same_spans(&one.spans, &other.spans), "document {k}: R gains the same spans: {:?} against {:?}", one.spans, other.spans);
        if in_place_order {
            assert_eq!(one.spans, other.spans, "document {k}: and in the same order");
        }
        assert!(one.moved_at_the_commit && other.moved_at_the_commit, "document {k}: arranged-at is the commit's position");
    }
    (one, other)
}

/// Holds both ways to one refusal.
fn both_refuse(world: &dyn Fn() -> Kernel<LandWorld>, calls: &[(Address, Vec<Substitution>)], refusal: E) {
    assert_eq!(landed(world, calls, true), Err(refusal.clone()), "the one pass");
    assert_eq!(landed(world, calls, false), Err(refusal), "piece by piece");
}

fn list_of(left: &Left) -> Vec<Ispan> {
    left.list.clone()
}

/// ONE PASS LEAVES WHAT PIECE BY PIECE LEAVES. On each shape a publication
/// hands in: an ispan the draft holds twice, re-windowed at the named place
/// and left standing at the other; a place inside an ispan; an ispan of several
/// pieces whose published ispans are I-adjacent, which the list holds as one
/// ispan and R as a span a piece; a place holding another draft's words,
/// re-windowed through two records' pieces; two drafts, each re-windowed at
/// its own place by the same pieces; and two lists naming one document,
/// the one ispan at each of the two places the draft holds it.
#[test]
fn one_pass_leaves_the_draft_as_piece_by_piece_does() {
    // An ispan held twice, the second occurrence named.
    let twice = || world(&[(doc1(), vec![ispan(&ca(1), 2), ispan(&ca(5), 1), ispan(&ca(1), 2)])], 8);
    let (one, _) = both(&twice, &[(doc1(), vec![entry(0, 4, vec![piece(ispan(&ca(1), 2), ispan(&pca(1), 2))])])], true);
    assert_eq!(list_of(&one[0]), vec![ispan(&ca(1), 2), ispan(&ca(5), 1), ispan(&pca(1), 2)], "the named place alone");

    // A place inside an ispan.
    let inside = || world(&[(doc1(), vec![ispan(&ca(1), 5)])], 8);
    let (one, _) = both(&inside, &[(doc1(), vec![entry(0, 2, vec![piece(ispan(&ca(2), 2), ispan(&pca(1), 2))])])], true);
    assert_eq!(list_of(&one[0]), vec![ispan(&ca(1), 1), ispan(&pca(1), 2), ispan(&ca(4), 2)]);

    // An ispan of two pieces whose published ispans are I-adjacent: one ispan of
    // the list, two spans of R.
    let pieces = || world(&[(doc1(), vec![ispan(&ca(1), 1), ispan(&ca(7), 2), ispan(&ca(3), 1)])], 8);
    let before = spans_of(&pieces(), &doc1()).len();
    let adjacent = vec![piece(ispan(&ca(7), 1), ispan(&pca(1), 1)), piece(ispan(&ca(8), 1), ispan(&pca(2), 1))];
    let (one, other) = both(&pieces, &[(doc1(), vec![entry(0, 2, adjacent)])], true);
    assert_eq!(list_of(&one[0]), vec![ispan(&ca(1), 1), ispan(&pca(1), 2), ispan(&ca(3), 1)], "the list holds the two as one ispan");
    assert_eq!(one[0].spans[before..], [ispan(&pca(1), 1).iextent(), ispan(&pca(2), 1).iextent()], "R gains a span a piece");
    assert_eq!(other[0].spans.len(), before + 2);

    // Another draft's words held by transclusion, through two records.
    let stray = || world(&[(doc1(), vec![ispan(&ca(1), 1), ispan(&ca2(1), 3)])], 8);
    let recorded = vec![piece(ispan(&ca2(1), 2), ispan(&pca(1), 2)), piece(ispan(&ca2(3), 1), ispan(&pca(5), 1))];
    let (one, _) = both(&stray, &[(doc1(), vec![entry(0, 2, recorded)])], true);
    assert_eq!(list_of(&one[0]), vec![ispan(&ca(1), 1), ispan(&pca(1), 2), ispan(&pca(5), 1)]);

    // Two drafts, each at its own place of the same pieces.
    let family = || world(&[(doc1(), vec![ispan(&ca(1), 1), ispan(&ca2(1), 2)]), (doc2(), vec![ispan(&ca2(1), 2), ispan(&ca2(9), 1)])], 8);
    let same = |at: u32| vec![entry(0, at, vec![piece(ispan(&ca2(1), 2), ispan(&pca(1), 2))])];
    let (one, _) = both(&family, &[(doc1(), same(2)), (doc2(), same(1))], true);
    assert_eq!(list_of(&one[0]), vec![ispan(&ca(1), 1), ispan(&pca(1), 2)]);
    assert_eq!(list_of(&one[1]), vec![ispan(&pca(1), 2), ispan(&ca2(9), 1)]);

    // Two lists naming one document: one entry at each place.
    let lists = vec![entry(0, 1, vec![piece(ispan(&ca(1), 2), ispan(&pca(1), 2))]), entry(0, 4, vec![piece(ispan(&ca(1), 2), ispan(&pca(1), 2))])];
    let (one, _) = both(&twice, &[(doc1(), lists)], true);
    assert_eq!(list_of(&one[0]), vec![ispan(&pca(1), 2), ispan(&ca(5), 1), ispan(&pca(1), 2)]);
}

/// THE ORDER OF R's SPANS. Where the entries do not stand in the order of
/// their places, both ways leave one ispan-list and R the same spans; the one
/// pass appends them by place, as its record lists its changes, and piece
/// by piece appends them in the order given.
#[test]
fn the_spans_are_appended_by_place_where_piece_by_piece_appends_them_in_the_order_given() {
    let draft = || world(&[(doc1(), vec![ispan(&ca(1), 2), ispan(&ca(5), 2)])], 8);
    let before = spans_of(&draft(), &doc1()).len();
    let entries = vec![entry(0, 3, vec![piece(ispan(&ca(5), 2), ispan(&pca(1), 2))]), entry(1, 1, vec![piece(ispan(&ca(1), 2), ispan(&pca(3), 2))])];
    let (one, other) = both(&draft, &[(doc1(), entries)], false);
    assert_eq!(list_of(&one[0]), vec![ispan(&pca(3), 2), ispan(&pca(1), 2)]);
    let (first, second) = (ispan(&pca(1), 2).iextent(), ispan(&pca(3), 2).iextent());
    assert_eq!(one[0].spans[before..], [second.clone(), first.clone()], "the one pass: by place");
    assert_eq!(other[0].spans[before..], [first, second], "piece by piece: in the order given");
}

/// REFUSED ALIKE. Two places that overlap refuse the later entry; a place
/// the draft does not hold its ispans at, an entry with no pieces and a place
/// outside the content subspace each refuse their entry — by the one pass
/// as piece by piece, with nothing committed.
#[test]
fn a_refused_entry_is_refused_alike_by_one_pass_and_piece_by_piece() {
    let draft = || world(&[(doc1(), vec![ispan(&ca(1), 4)])], 8);
    let at = |index: usize, at: u32, from: u32, to: u32| entry(index, at, vec![piece(ispan(&ca(from), 2), ispan(&pca(to), 2))]);
    // Two places that overlap: positions 1–2 and 2–3.
    both_refuse(&draft, &[(doc1(), vec![at(0, 1, 1, 1), at(1, 2, 2, 5)])], E::Moved { index: 1 });
    // The draft holds other ispans at the place; the place reaches past the
    // draft's end; the place is ordinal 0.
    both_refuse(&draft, &[(doc1(), vec![at(4, 2, 1, 1)])], E::Moved { index: 4 });
    both_refuse(&draft, &[(doc1(), vec![at(4, 4, 4, 1)])], E::Moved { index: 4 });
    both_refuse(&draft, &[(doc1(), vec![at(4, 0, 1, 1)])], E::Moved { index: 4 });
    // No piece is no arrangement.
    both_refuse(&draft, &[(doc1(), vec![entry(2, 1, vec![])])], E::Moved { index: 2 });
    both_refuse(&draft, &[(doc1(), vec![Substitution { index: 3, at: vp(1, 1), pieces: None }])], E::Unrecorded { index: 3 });
    both_refuse(&draft, &[(doc1(), vec![Substitution { index: 5, at: vp(2, 1), pieces: None }])], E::NotContentSubspace { index: 5 });
}

/// THE EARLIEST ENTRY ANSWERS. A first entry the draft does not hold at its
/// place answers `Moved` naming it, whatever stands after it and wherever:
/// an entry with no pieces at a lower place, an entry overlapping its
/// place, and a second moved entry at a lower place, which the walk meets
/// first.
#[test]
fn the_earliest_entry_in_the_order_given_answers_never_the_lowest_place() {
    let draft = || world(&[(doc1(), vec![ispan(&ca(1), 8)])], 8);
    // The first entry asks position 5 for an ispan the draft holds at 1.
    let moved_first = || entry(0, 5, vec![piece(ispan(&ca(1), 2), ispan(&pca(1), 2))]);
    let unrecorded = Substitution { index: 1, at: vp(1, 1), pieces: None };
    both_refuse(&draft, &[(doc1(), vec![moved_first(), unrecorded])], E::Moved { index: 0 });
    let overlapping = entry(1, 6, vec![piece(ispan(&ca(6), 2), ispan(&pca(3), 2))]);
    both_refuse(&draft, &[(doc1(), vec![moved_first(), overlapping])], E::Moved { index: 0 });
    let moved_lower = entry(1, 1, vec![piece(ispan(&ca(3), 2), ispan(&pca(3), 2))]);
    both_refuse(&draft, &[(doc1(), vec![moved_first(), moved_lower])], E::Moved { index: 0 });
    // And an entry that holds, ahead of one that does not, leaves the later
    // one to answer.
    let holds = entry(0, 7, vec![piece(ispan(&ca(7), 2), ispan(&pca(1), 2))]);
    let moved_later = entry(1, 1, vec![piece(ispan(&ca(3), 2), ispan(&pca(3), 2))]);
    both_refuse(&draft, &[(doc1(), vec![holds, moved_later])], E::Moved { index: 1 });
}

/// THE GATE FIRST. A published document answers `PublishedTarget` whatever
/// its entries hold, a moved one among them; a document the caller does not
/// own and one never registered answer theirs. Piece by piece met the gate
/// at its first placement, behind the first entry's check, and so answered
/// the moved entry: the one refusal the two ways tell apart.
#[test]
fn the_gate_answers_ahead_of_every_entry() {
    let editions = || world(&[], 8);
    let moved = vec![entry(0, 5, vec![piece(ispan(&pca(1), 2), ispan(&pca(3), 2))])];
    assert_eq!(landed(&editions, &[(pdoc(), moved.clone())], true), Err(E::PublishedTarget), "the gate, ahead of the entry");
    assert_eq!(landed(&editions, &[(pdoc(), moved.clone())], false), Err(E::Moved { index: 0 }), "piece by piece: the entry's check came first");
    let held = vec![entry(0, 1, vec![piece(ispan(&pca(1), 2), ispan(&pca(3), 2))])];
    both_refuse(&editions, &[(pdoc(), held)], E::PublishedTarget);
    // Another principal's draft, and an address no mint made.
    let foreign = a(&[1, 0, 2, 0, 1]);
    let k = world(&[], 8);
    let refused = k.transact(&[M3State::content_lock_key(&foreign)], |stg| stage_substitute(stg, P1, &foreign, &moved, &mut |_| {}));
    assert_eq!(crate::testutil::rejected(refused), E::DocNotRegistered);
    let k = mem_kernel_of(LandWorld {
        m3: seeded_m3().apply_m3(Seq(0), &skep_namespace::M3Rec::allocate(foreign.clone(), false)),
        content: ContentStore::default(),
        m5: M5State::genesis(),
    });
    let refused = k.transact(&[M3State::content_lock_key(&foreign)], |stg| stage_substitute(stg, P1, &foreign, &moved, &mut |_| {}));
    assert_eq!(crate::testutil::rejected(refused), E::NotOwner(foreign));
}

/// An ISPAN PUT IN IS JUDGED AS REINSTATE JUDGES ONE: a start that is no
/// content element, a document no mint made, an address holding no value —
/// each behind its own entry's check and ahead of every later entry's, by
/// the one pass as piece by piece.
#[test]
fn an_ispan_put_in_is_judged_behind_its_entrys_check_and_ahead_of_the_next_entry() {
    let draft = || world(&[(doc1(), vec![ispan(&ca(1), 8)])], 4);
    let putting = |index: usize, at: u32, to: Ispan| entry(index, at, vec![piece(ispan(&ca(at), 1), to)]);
    both_refuse(&draft, &[(doc1(), vec![putting(0, 1, ispan(&la(1), 1))])], E::BadIspan { index: 0 });
    let unminted = a(&[1, 0, 1, 0, nth_doc(9), 0, 1, 1]);
    both_refuse(&draft, &[(doc1(), vec![putting(0, 1, ispan(&unminted, 1))])], E::SourceNotRegistered { index: 0 });
    both_refuse(&draft, &[(doc1(), vec![putting(0, 1, ispan(&pca(5), 1))])], E::DanglingSource { index: 0 });
    // A dangling ispan of the first entry, ahead of a moved second entry —
    // and behind a moved first one.
    let moved = |index: usize| entry(index, 3, vec![piece(ispan(&ca(7), 1), ispan(&pca(1), 1))]);
    both_refuse(&draft, &[(doc1(), vec![putting(0, 1, ispan(&pca(5), 1)), moved(1)])], E::DanglingSource { index: 0 });
    both_refuse(&draft, &[(doc1(), vec![moved(0), putting(1, 1, ispan(&pca(5), 1))])], E::Moved { index: 0 });
}

/// ONE RECORD, WHATEVER THE PLACES HOLD. `pieces` pieces over as many
/// places stage one record, where piece by piece stages two a piece; the
/// draft's list is rebuilt once for it, and once more at the seal where the
/// transaction holds a second record. No entry stages nothing.
#[test]
fn the_places_are_one_record_whatever_they_hold() {
    const ISPANS: u32 = 4_167;
    let fragmented = || world(&[(doc1(), (0..ISPANS).map(|j| ispan(&ca(1 + 4 * j), 3)).collect()), (doc2(), vec![ispan(&ca2(1), 3)])], 3 * ISPANS);
    // Entry `j` replaces the whole of ispan `j`, three positions.
    let entries = |pieces: u32| -> Vec<Substitution> { (0..pieces).map(|j| entry(j as usize, 3 * j + 1, vec![piece(ispan(&ca(1 + 4 * j), 3), ispan(&pca(3 * j + 1), 3))])).collect() };
    for pieces in [1u32, 16, 1_613] {
        let k = fragmented();
        let (before, _) = (k.current_seq(), Folds::take());
        k.transact(&[M3State::content_lock_key(&doc1())], |stg| stage_substitute(stg, P1, &doc1(), &entries(pieces), &mut |_| {})).expect("the places land");
        assert_eq!(k.current_seq().0 - before.0, 1, "{pieces} pieces: one record");
        assert_eq!(Folds::take(), (1, 1), "{pieces} pieces: the list rebuilt once, at the push");
        // The published ispans are I-adjacent place to place: one ispan.
        assert_eq!(k.snapshot().world().m5().content_ispan_count(&doc1()), (ISPANS - pieces + 1) as usize);

        // Beside a second draft's record: two records, each folded again at
        // the seal, so each draft's list is rebuilt twice.
        let k = fragmented();
        let (before, _) = (k.current_seq(), Folds::take());
        let other = vec![entry(0, 1, vec![piece(ispan(&ca2(1), 3), ispan(&pca(1), 3))])];
        let mut keys = vec![M3State::content_lock_key(&doc1()), M3State::content_lock_key(&doc2())];
        keys.sort();
        k.transact(&keys, |stg| {
            stage_substitute(stg, P1, &doc1(), &entries(pieces), &mut |_| {})?;
            stage_substitute(stg, P1, &doc2(), &other, &mut |_| {})
        })
        .expect("both drafts land");
        assert_eq!(k.current_seq().0 - before.0, 2, "{pieces} pieces: a record a draft");
        assert_eq!(Folds::take(), (4, 4), "{pieces} pieces: each record folded at its push and at the seal");

        // Piece by piece: two records a piece.
        let k = fragmented();
        let before = k.current_seq();
        k.transact(&[M3State::content_lock_key(&doc1())], |stg| piece_by_piece(stg, &doc1(), &entries(pieces.min(16)))).expect("piece by piece lands");
        assert_eq!(k.current_seq().0 - before.0, 2 * u64::from(pieces.min(16)));
    }
    let k = fragmented();
    let before = k.current_seq();
    k.transact(&[M3State::content_lock_key(&doc1())], |stg| stage_substitute(stg, P1, &doc1(), &[], &mut |_| {})).expect("no entry is no refusal");
    assert_eq!(k.current_seq(), before, "no entry stages nothing");
}

/// The check, counted. `entries` places spread over a draft of 65,536
/// ispans, two pieces each: the body's own steps are each entry judged, the
/// check's descent to each place and its comparison there, and each piece
/// probed — within the card's bound, which the draft's ispan count does not
/// enter, and held as the count grows, so a place checked by a walk from
/// the head of the list stops the call at once.
#[test]
fn the_check_descends_to_each_place_and_reads_no_ispan_between_them() {
    const ISPANS: u32 = 65_536;
    for entries in [1u32, 16, 256, 4_096] {
        let k = world(&[(doc1(), (0..ISPANS).map(|j| ispan(&ca(1 + 4 * j), 3)).collect())], 3 * entries);
        let height = k.snapshot().world().m5().content_list(&doc1()).height() as u64;
        // Entry `j` replaces the whole of ispan `at_ispan(j)`, as a piece of one
        // position and a piece of two.
        let at_ispan = |j: u32| ((2 * u64::from(j) + 1) * u64::from(ISPANS) / (2 * u64::from(entries))) as u32;
        let asked: Vec<Substitution> = (0..entries)
            .map(|j| {
                let (from, to) = (1 + 4 * at_ispan(j), 1 + 3 * j);
                entry(j as usize, 3 * at_ispan(j) + 1, vec![piece(ispan(&ca(from), 1), ispan(&pca(to), 1)), piece(ispan(&ca(from + 1), 2), ispan(&pca(to + 1), 2))])
            })
            .collect();
        let pieces = 2 * entries;
        let budget = u64::from(entries) * (2 * (height + 1) + 21) + 4 * u64::from(pieces);
        let mut own = 0u64;
        k.transact(&[M3State::content_lock_key(&doc1())], |stg| {
            stage_substitute(stg, P1, &doc1(), &asked, &mut |steps| {
                own += steps;
                assert!(own <= budget, "{entries} entries: the body's own steps passed {budget}");
            })
        })
        .expect("the places land");
        assert!(own >= u64::from(entries + pieces), "a check that charges nothing proves nothing");
        if entries <= 256 {
            assert!(own < u64::from(ISPANS) / 4, "{entries} entries: {own} steps follow the draft's 65,536 ispans");
        }
        assert_eq!(k.snapshot().world().m5().content_ispan_count(&doc1()), ISPANS as usize, "an ispan replaced by one ispan");
    }
}

/// What one substitution took, counted, beside what a price charges for it.
struct Taken {
    /// The height of the draft's tree as the substitution found it.
    height: usize,
    /// The body's own steps: `stage_substitute`'s count.
    check: u64,
    /// One fold of the record: the splice's steps, and a span to R a piece.
    fold: u64,
    /// The bound a price charges ([`M5State::substitution_steps`]).
    bound: usize,
    /// The walk of the draft: its ispans and the pieces.
    walk: usize,
    /// The bound as it was first drawn, off the entries and the pieces
    /// alone: `entries × (14 × levels + 183) + 12 × levels + 162 + 8 × pieces`.
    first_bound: usize,
}

impl Taken {
    /// The steps in all, as a world that answers the seal itself takes
    /// them: the check, and the record's one fold, at the push.
    fn steps(&self) -> u64 {
        self.check + self.fold
    }

    /// The term a price charged before the bound stood alone: the lesser
    /// of the walk and the first bound.
    fn first_term(&self) -> usize {
        self.walk.min(self.first_bound)
    }
}

/// A draft's content list, V-ordered: each ispan with the position it opens
/// at.
fn placed(m5: &M5State, doc: &Address) -> Vec<(u32, Ispan)> {
    let mut at = 1u32;
    m5.content_ispans(doc)
        .map(|held| {
            let ispan = held.to_ispan();
            let opens = at;
            at += u32::try_from(ispan.width()).expect("a small ispan");
            (opens, ispan)
        })
        .collect()
}

/// The places of `entries` as a price reads them off a request: where each
/// opens, how many positions it holds and its pieces.
fn stated(entries: &[Substitution]) -> Vec<(Nat, Nat, usize)> {
    entries
        .iter()
        .map(|entry| {
            let pieces = entry.pieces.as_deref().unwrap_or_default();
            (entry.at.ordinal.clone(), pieces.iter().map(|piece| piece.from.width()).sum(), pieces.len())
        })
        .collect()
}

/// What `m5` charges a substitution of `entries` into doc1.
fn charged(m5: &M5State, entries: &[Substitution]) -> usize {
    m5.substitution_steps(&doc1(), stated(entries).iter().map(|(at, width, pieces)| (at, width, *pieces)))
}

/// Substitutes `entries` into doc1 of `k`'s world and counts what it takes.
///
/// The check is counted by the body's own `steps` and a fold by the splice
/// the record's fold makes of the draft's list as it stood, with a step for
/// each span R takes; a substitution that is refused stages no record, and
/// is counted no fold. `entries` are ascending by place.
fn taken_of(k: &Kernel<LandWorld>, entries: &[Substitution]) -> (Taken, Result<(), E>) {
    let before = k.snapshot();
    let m5 = before.world().m5();
    let pieces: usize = entries.iter().map(|entry| entry.pieces.as_ref().map_or(0, Vec::len)).sum();
    let levels = m5.content_list(&doc1()).height() + 1;
    let (height, bound, walk) = (levels - 1, charged(m5, entries), m5.content_ispan_count(&doc1()) + pieces);
    let first_bound = if entries.is_empty() { 0 } else { entries.len() * (14 * levels + 183) + 12 * levels + 162 + 8 * pieces };
    let mut check = 0u64;
    let staged = k.transact(&[M3State::content_lock_key(&doc1())], |stg| stage_substitute(stg, P1, &doc1(), entries, &mut |steps| check += steps));
    let mut fold = 0u64;
    if staged.is_ok() {
        let changes: Vec<Splice> = entries
            .iter()
            .map(|entry| {
                let pieces = entry.pieces.as_deref().unwrap_or_default();
                Splice { at: entry.at.ordinal.clone(), width: pieces.iter().map(|piece| piece.from.width()).sum(), ispans: pieces.iter().map(|piece| piece.to.clone()).collect() }
            })
            .collect();
        fold = pieces as u64;
        let (origins, _, spliced) = m5.content_edited(&doc1(), &changes, &mut |steps| fold += steps);
        assert!(k.snapshot().world().m5().content_ispans(&doc1()).eq(spliced.iter(&origins)), "the fold counted is the fold the record's push made");
    }
    let refused = staged.map(|_| ()).map_err(|refused| match refused {
        skep_kernel::TxnError::Rejected(refused) => refused,
        other => panic!("the kernel refused the transaction: {other:?}"),
    });
    (Taken { height, check, fold, bound, walk, first_bound }, refused)
}

/// Substitutes the whole of each ispan of `at_ispans` in a draft of `ispans`
/// ispans, a piece a place, and counts what it takes.
///
/// The draft's ispans are three positions wide and no two I-adjacent, its
/// list built by one fold, so every leaf of it but the last is full.
/// `at_ispans` ascend.
fn taken(ispans: u32, at_ispans: &[u32]) -> Taken {
    let k = world(&[(doc1(), (0..ispans).map(|j| ispan(&ca(1 + 4 * j), 3)).collect())], 3 * at_ispans.len() as u32);
    let entries: Vec<Substitution> = at_ispans.iter().enumerate().map(|(j, at_ispan)| entry(j, 3 * at_ispan + 1, vec![piece(ispan(&ca(1 + 4 * at_ispan), 3), ispan(&pca(1 + 3 * j as u32), 3))])).collect();
    let (taken, landed) = taken_of(&k, &entries);
    landed.expect("the places land");
    taken
}

/// THE BOUND A PRICE CHARGES holds what a substitution takes, and stands
/// close to it. Over one place in drafts of 1, 4,096 and 65,536 ispans,
/// sixteen places in 4,167 ispans, 1,613 places in 4,167 ispans and a place an
/// ispan at 4,096 and at 21,845 ispans, the steps taken — the check as the body
/// counts it, and the record's one fold, at its push, the splice's steps
/// and a span to R a piece, which is what a world that answers the seal
/// itself takes — are within `M5State::substitution_steps`, and in every
/// draft of more than one leaf the bound is within four times them. A draft
/// of one leaf is charged as a full leaf, whatever it holds: its one place
/// 60 steps, within twice what a place at the end of sixteen ispans takes.
/// Beside each stand the walk and the bound as it was first drawn, whose
/// lesser a price charged before: under the steps taken in a draft of one
/// ispan and wherever the places are many beside the ispans, and thirteen
/// times them for one place in a long draft.
#[test]
fn the_steps_a_substitution_takes_are_within_the_bound_a_price_charges() {
    /// The most the bound may stand above the steps taken, in a draft of
    /// more than one leaf.
    const WITHIN: u64 = 4;
    let ispan_for_ispan = |ispans: u32| (0..ispans).collect::<Vec<u32>>();
    let cases: [(u32, Vec<u32>); 7] = [
        (1, vec![0]),
        (4_096, vec![2_048]),
        (65_536, vec![32_768]),
        (4_167, (0..16).map(|j| 260 * j + 7).collect()),
        (4_167, (0..1_613).map(|j| 2 * j + 1).collect()),
        (4_096, ispan_for_ispan(4_096)),
        (21_845, ispan_for_ispan(21_845)),
    ];
    let took: Vec<Taken> = cases.iter().map(|(ispans, places)| taken(*ispans, places)).collect();
    for (taken, (ispans, places)) in took.iter().zip(&cases) {
        let places = places.len();
        assert!(taken.steps() <= taken.bound as u64, "{ispans} ispans, {places} places: {} steps taken, past the {} charged", taken.steps(), taken.bound);
        if taken.height > 0 {
            assert!(taken.bound as u64 <= WITHIN * taken.steps(), "{ispans} ispans, {places} places: {} charged, past {WITHIN} times the {} steps taken", taken.bound, taken.steps());
        }
    }
    // The steps taken, the bound, and the term as it was: each case's
    // figures, the height of its draft's tree before them.
    assert_eq!(
        took.iter().map(|taken| (taken.height, taken.steps(), taken.bound, taken.first_term())).collect::<Vec<_>>(),
        [(0, 9, 60, 2), (2, 31, 108, 431), (3, 33, 115, 457), (3, 767, 1_512, 4_162), (3, 51_606, 150_261, 5_780), (2, 33_041, 111_763, 8_192), (3, 176_219, 639_747, 43_690)],
        "the height, the steps taken, the bound charged and the term as it was"
    );
    // The term as it was: under the steps taken in a draft of one ispan and
    // wherever the places are many beside the ispans, and thirteen times
    // them for one place in a long draft.
    for under in [0, 4, 5, 6] {
        assert!((took[under].first_term() as u64) < took[under].steps(), "case {under}: the term as it was, {}, under the {} steps taken", took[under].first_term(), took[under].steps());
    }
    assert!(took[1].first_term() as u64 > 13 * took[1].steps() && took[2].first_term() as u64 > 13 * took[2].steps(), "one place in a long draft, as it was charged");
    // One leaf: the bound is a full leaf's, and a full leaf's last ispan is
    // within twice of it.
    let full = taken(16, &[15]);
    assert_eq!((full.height, full.bound), (0, 60), "a leaf of sixteen ispans is charged as a leaf of one");
    assert!(full.steps() <= 60 && 60 <= 2 * full.steps(), "the last ispan of a full leaf: {} steps taken", full.steps());
    // The bound moves with the tree's levels alone: one place in a draft of
    // 65,536 ispans is charged seven steps more than in one of 4,096 — two
    // of the descent and five of the one fold's kept stretches.
    assert_eq!(took[2].bound - took[1].bound, 7);
    // No entry stages nothing, and is charged nothing.
    let k = world(&[(doc1(), (0..64).map(|j| ispan(&ca(1 + 4 * j), 3)).collect())], 1);
    let (none, landed) = taken_of(&k, &[]);
    assert_eq!((landed, none.check, none.bound), (Ok(()), 0, 0), "no entry: no step taken and none charged");
}

/// What the bound charges the commit that lands alone, with no figure for
/// one that refuses: the check and the record's one fold over `entries` in a
/// list of `levels` levels, as `M5State::substitution_steps`' card states
/// them — the figure a refusal's steps are set against, to show the shapes
/// reach refusals only the refusing commit's own figure holds.
fn landing_alone(levels: usize, entries: &[Substitution]) -> usize {
    let places = stated(entries);
    let (count, pieces) = (places.len(), places.iter().map(|(_, _, held)| held).sum::<usize>());
    let apart = places.iter().enumerate().filter(|(k, (at, _, _))| *k == 0 || &places[k - 1].0 + &places[k - 1].1 != *at).count();
    let stretches = if levels == 1 { 17 * (apart + 1) } else { (apart - 1) * (4 * levels + 46) + 5 * levels + 63 };
    2 * count + 3 * pieces + pieces.div_ceil(7) + apart * (2 * levels + 15) + count + 2 * pieces + stretches
}

/// A sequence of numbers that is the same on every run: a seed stepped by
/// xorshift, for the shapes of the bound's cell.
struct Seeded(u64);

impl Seeded {
    /// The next number below `bound`.
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// A world as [`world`] builds it, doc1 arranging `ispans`: in one fold, so
/// its leaves are full, or — handed a seed — appended a few ispans at a time,
/// so they fill unevenly.
fn world_arranging(ispans: &[Ispan], stored: u32, piecewise: Option<&mut Seeded>) -> Kernel<LandWorld> {
    let Some(seed) = piecewise else { return world(&[(doc1(), ispans.to_vec())], stored) };
    let k = world(&[], stored);
    let mut m5 = k.snapshot().world().m5().clone();
    let (mut at, mut held) = (1u32, 0usize);
    while held < ispans.len() {
        let chunk = &ispans[held..ispans.len().min(held + 1 + seed.below(40) as usize)];
        m5 = m5.apply_m5(Seq(0), &M5Rec::ContentPlace { doc: doc1(), at: n(at), ispans: chunk.to_vec() });
        at += chunk.iter().map(|ispan| u32::try_from(ispan.width()).expect("a small ispan")).sum::<u32>();
        held += chunk.len();
    }
    let content = k.snapshot().world().content.clone();
    mem_kernel_of(LandWorld { m3: seeded_m3(), content, m5 })
}

/// THE BOUND HOLDS OVER PLACES OF EVERY SHAPE, LANDED OR REFUSED. Seeded
/// substitutions into drafts of one ispan to nine thousand, their lists built
/// in one fold or a few ispans at a time: places of one position to two
/// hundred, opening and ending inside an ispan or on its edge, touching, a few
/// positions apart or far apart, a piece for each ispan a place covers, or
/// a run of whole ispans, a place and a piece each; the
/// ispans put in joining one another, joining nothing, or — in a draft whose
/// own words stand between published ones — joining the ispans kept on both
/// sides, so the list closes shorter than it stood. And each shape again
/// with a place in three made to name words the draft does not arrange
/// there, at its first piece or a later one, so the substitution refuses
/// after its check; and again with every place made to, so each is reached
/// by a descent of its own and no fold follows. The steps taken — the
/// check, and the record's one fold where the places land — are never past
/// `M5State::substitution_steps`, and the commits that refuse at every
/// place come nearer it than any that lands, where their places touch.
#[test]
fn the_bound_holds_what_a_substitution_takes_over_places_of_every_shape() {
    let mut seed = Seeded(0x9e37_79b9_7f4a_7c15);
    let (mut landed, mut refused, mut touching, mut healed, mut past_a_landing) = (0u32, 0u32, 0u32, 0u32, 0u32);
    // The nearest the steps taken came to the bound, in hundredths, in a
    // draft of one leaf and in a deeper one.
    let mut nearest = [0u64; 2];
    for ispans in [1u32, 3, 8, 16, 17, 40, 130, 256, 300, 1_000, 2_500, 4_200, 9_000] {
        let rounds = if ispans >= 4_000 { 24 } else if ispans >= 1_000 { 60 } else { 160 };
        for _ in 0..rounds {
            let piecewise = seed.below(3) > 0;
            let heals = seed.below(3) == 0;
            // One shape in four of the rest: a run of whole ispans, a place
            // and a piece each, every place opening where the one before it
            // ends.
            let whole = !heals && seed.below(4) == 0;
            // The draft: own words throughout, or own words between ispans of
            // published ones the places' ispans join.
            let own = |j: u32| ispan(&ca(1 + 4 * j), 3);
            let draft: Vec<Ispan> = (0..ispans).map(|j| if heals && j % 2 == 0 { ispan(&pca(6 * (j / 2) + 1), 3) } else { own(j) }).collect();
            let mut entries: Vec<Substitution> = Vec::new();
            let mut stored = 3 * ispans + 12;
            if heals {
                // Whole own ispans, each put in as the published words between
                // its two neighbours.
                let density = 1 + seed.below(99);
                for j in (1..ispans).step_by(2).filter(|_| seed.below(100) < density) {
                    entries.push(entry(entries.len(), 3 * j + 1, vec![piece(own(j), ispan(&pca(6 * (j / 2) + 4), 3))]));
                }
            } else if whole {
                let joined = seed.below(2) == 0;
                let first = seed.below(u64::from(ispans)) as u32;
                let count = 1 + seed.below(u64::from(ispans - first)) as u32;
                let mut fresh = 1u32;
                for j in first..first + count {
                    entries.push(entry(entries.len(), 3 * j + 1, vec![piece(own(j), ispan(&pca(fresh), 3))]));
                    fresh += 3 + u32::from(!joined);
                }
                stored = fresh + 4;
            } else {
                let (lengths, gaps, joined) = (seed.below(5), seed.below(5), seed.below(2) == 0);
                let (mut at, mut fresh) = (1 + seed.below(8) as u32, 1u32);
                while at <= 3 * ispans {
                    let length = match lengths {
                        0 => 1 + seed.below(3),
                        1 => 1 + seed.below(60),
                        2 => 3,
                        3 => 40 + seed.below(30),
                        _ => 1 + seed.below(200),
                    } as u32;
                    let reach = (at + length).min(3 * ispans + 1);
                    // A piece for each ispan the place covers, whole or in part.
                    let mut pieces = Vec::new();
                    let mut position = at;
                    while position < reach {
                        let (j, offset) = ((position - 1) / 3, (position - 1) % 3);
                        let width = reach.min(3 * j + 4) - position;
                        pieces.push(piece(ispan(&ca(1 + 4 * j + offset), width), ispan(&pca(fresh), width)));
                        fresh += width + u32::from(!joined);
                        position += width;
                    }
                    entries.push(entry(entries.len(), at, pieces));
                    at = reach
                        + match gaps {
                            0 => 0,
                            1 => seed.below(4),
                            2 => 1 + seed.below(50),
                            3 => 30 + seed.below(40),
                            _ => 1 + seed.below(2_000),
                        } as u32;
                    if seed.below(80) == 0 {
                        break;
                    }
                }
                stored = fresh + 4;
            }
            if entries.is_empty() {
                continue;
            }
            // The places as asked; then with a place in three made to name
            // words the draft does not arrange there — doc2's, at one of its
            // pieces; then with every place made to, as one piece of doc2's
            // words over all its positions, which holds nowhere: the walk is
            // left standing at each place's start, and finds the next by a
            // descent however many ispans the place lies over.
            for moved in [0u64, 3, 1] {
                let mut asked = entries.clone();
                for entry in &mut asked {
                    let pieces = entry.pieces.as_mut().expect("pieces");
                    if moved == 3 && seed.below(3) == 0 {
                        let at = seed.below(pieces.len() as u64) as usize;
                        pieces[at].from = ispan(&ca2(1), u32::try_from(pieces[at].from.width()).expect("a small ispan"));
                    } else if moved == 1 {
                        let width = u32::try_from(&pieces.iter().map(|piece| piece.from.width()).sum::<Nat>()).expect("a small place");
                        *pieces = vec![piece(ispan(&ca2(1), width), ispan(pieces[0].to.i_start(), width))];
                    }
                }
                let k = world_arranging(&draft, stored, piecewise.then_some(&mut seed));
                let before = placed(k.snapshot().world().m5(), &doc1());
                let (taken, answer) = taken_of(&k, &asked);
                assert!(taken.steps() <= taken.bound as u64, "{ispans} ispans, {} places, one in {moved} moved: {} steps taken ({} the check), past the {} charged, at height {}: {asked:?}", asked.len(), taken.steps(), taken.check, taken.bound, taken.height);
                let near = &mut nearest[usize::from(taken.height > 0)];
                *near = (*near).max(100 * taken.steps() / taken.bound as u64);
                // A commit that refuses at every place takes more than the
                // bound charges one that lands, where its places are many
                // and touch: the refusing commit's own figure holds it.
                past_a_landing += u32::from(answer.is_err() && taken.steps() > landing_alone(taken.height + 1, &asked) as u64);
                match answer {
                    Ok(()) => {
                        landed += 1;
                        touching += u32::from(asked.windows(2).any(|pair| stated(pair).first().is_some_and(|(at, width, _)| at + width == pair[1].at.ordinal)));
                        healed += u32::from(heals && placed(k.snapshot().world().m5(), &doc1()).len() < before.len());
                    }
                    Err(E::Moved { .. }) => {
                        refused += 1;
                        assert_eq!(placed(k.snapshot().world().m5(), &doc1()), before, "a refusal leaves the draft as it stood");
                    }
                    Err(other) => panic!("{ispans} ispans: {other:?}"),
                }
            }
        }
    }
    assert!(landed > 1_000 && refused > 500 && touching > 200 && healed > 200, "the shapes reach every case: {landed} landed, {refused} refused, {touching} with places that touch, {healed} that left the list shorter");
    assert!(past_a_landing > 12, "the shapes reach refusals that take more than a landing is charged, which the refusing commit's figure alone holds: {past_a_landing}");
    assert!(nearest[0] >= 80 && nearest[1] >= 90, "the shapes come near the bound: {nearest:?} hundredths of it, in one leaf and past one");
}

/// A COMMIT THAT REFUSES TAKES MORE THAN ONE THAT LANDS, and the bound holds
/// both. A draft of 4,096 ispans a position wide, every leaf full; 255 places
/// of sixteen positions, each opening where the one before it ends and at
/// the last ispan of a leaf, each naming words the draft does not arrange. No
/// place holds, so each is reached by a descent of its own — the three
/// levels and the leaf's sixteen ispans — where places that hold are reached
/// by a step: twenty-two steps a place, nearly three times what a place of
/// a publication placed ispan for ispan takes with its one fold, and no
/// record is staged. The bound charges the greater: here the commit that
/// refuses.
#[test]
fn a_refused_substitution_takes_a_descent_a_place_and_is_within_the_bound() {
    let k = world(&[(doc1(), (0..4_096).map(|j| ispan(&ca(1 + 2 * j), 1)).collect())], 16);
    let entries: Vec<Substitution> = (0..255).map(|j| entry(j as usize, 16 * j + 16, vec![piece(ispan(&ca2(1), 16), ispan(&pca(1), 16))])).collect();
    let (refusal, answer) = taken_of(&k, &entries);
    assert_eq!(answer, Err(E::Moved { index: 0 }), "the first place is the earliest that does not hold");
    assert_eq!((refusal.height, refusal.check, refusal.fold), (2, 255 * 22, 0), "a step an entry, a place and a piece, three nodes and sixteen ispans: nothing folded");
    assert_eq!(refusal.bound, 255 * 24 + 3 * 255 + 73, "the commit that refuses: a descent a place, and an ispan more where a place holds in part");
    assert!(refusal.steps() <= refusal.bound as u64 && 10 * refusal.steps() >= 8 * refusal.bound as u64, "{} steps taken against {} charged", refusal.steps(), refusal.bound);
    // The same number of places landing, ispan for ispan, is charged the same
    // and takes under two fifths of the steps.
    let landing = taken(4_096, &(0..255).collect::<Vec<u32>>());
    assert_eq!((landing.steps(), landing.bound), (2_095, refusal.bound), "landed: about eight steps a place, charged as the refusal is");
}

/// A PIECE OF TWO WIDTHS moves what stands after its place by the
/// difference, the places being positions of the draft as it stood: the
/// second place is found where it was, and its ispans land behind the wider
/// ispan put in at the first.
#[test]
fn a_piece_whose_two_ispans_differ_in_width_moves_the_positions_after_it() {
    let k = world(&[(doc1(), vec![ispan(&ca(1), 6)])], 8);
    let entries = vec![entry(0, 1, vec![piece(ispan(&ca(1), 2), ispan(&pca(1), 3))]), entry(1, 5, vec![piece(ispan(&ca(5), 2), ispan(&pca(6), 1))])];
    k.transact(&[M3State::content_lock_key(&doc1())], |stg| stage_substitute(stg, P1, &doc1(), &entries, &mut |_| {})).expect("the places land");
    let left: Vec<Ispan> = k.snapshot().world().m5().content_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect();
    assert_eq!(left, vec![ispan(&pca(1), 3), ispan(&ca(3), 2), ispan(&pca(6), 1)]);
}

/// THE ONE INPUT THE TWO WAYS TELL APART. A later entry whose ispans to find
/// are the ispans an earlier entry puts in, at the same place: made one at a
/// time the second finds the first's replacement standing and replaces it
/// in turn; the one pass judges every place against the draft as it stood,
/// and refuses the later entry for overlapping the earlier.
#[test]
fn a_later_entry_asking_for_what_an_earlier_one_put_in_is_refused_where_piece_by_piece_chains() {
    let draft = || world(&[(doc1(), vec![ispan(&ca2(1), 2)])], 8);
    let chained = vec![entry(0, 1, vec![piece(ispan(&ca2(1), 2), ispan(&pca(1), 2))]), entry(1, 1, vec![piece(ispan(&pca(1), 2), ispan(&pca(3), 2))])];
    assert_eq!(landed(&draft, &[(doc1(), chained.clone())], true), Err(E::Moved { index: 1 }));
    let made = landed(&draft, &[(doc1(), chained)], false).expect("piece by piece lands both");
    assert_eq!(list_of(&made[0]), vec![ispan(&pca(3), 2)]);
}
