//! A window answered as its links' values: each row what a read of the link
//! by its address answers the same reader at the same state, the rows a
//! prefix of the plain window's batch; nothing of a home the reader may not
//! read in any member, and nothing of it read; and the three bounds that
//! end a page before the row that would pass them — the rows, the spans and
//! the caller's own budget — with the cursor on the last row carried.

use std::cell::{Cell, RefCell};

use crate::common;
use crate::heap::settled_heap_bytes;

use common::*;
use skep_address::{document_of, Address, Span};
use skep_discovery::{
    window_ftt_on, window_ftt_values_on, window_v_on, window_v_values_on, Cursor, FourSet, LinkValuePage, LinkValueRow,
    SlotSpec, Window, MAX_ANSWER_SPANS, MAX_PAGE_ROWS,
};
use skep_kernel::{Kernel, Snapshot};
use skep_links::{enc, HasLinks, LinkWriter};
use skep_namespace::HasM3;

/// The region every link of these worlds touches: doc1's first position.
fn region() -> Vec<Span> {
    vec![vspan(1, 1, 1)]
}

/// The descriptor every link of these worlds satisfies: `from` doc1's first
/// position.
fn from_the_position() -> FourSet {
    FourSet { from: SlotSpec::Spans(enc([&ca(1)])), ..FourSet::any() }
}

/// The two windows over one world, each as its plain page and as its page
/// of values under a caller's budget.
#[allow(clippy::type_complexity)]
fn windows() -> [(
    &'static str,
    fn(&Snapshot<World>, Cursor, usize, &dyn Fn(&Address) -> bool) -> Window,
    fn(&Snapshot<World>, Cursor, usize, &dyn Fn(&Address) -> bool, &mut dyn FnMut(&LinkValueRow) -> bool) -> LinkValuePage,
); 2] {
    fn plain_v(snap: &Snapshot<World>, cur: Cursor, n: usize, readable: &dyn Fn(&Address) -> bool) -> Window {
        window_v_on(snap, &doc1(), &region(), cur, n, readable).expect("window_v")
    }
    fn values_v(snap: &Snapshot<World>, cur: Cursor, n: usize, readable: &dyn Fn(&Address) -> bool, fits: &mut dyn FnMut(&LinkValueRow) -> bool) -> LinkValuePage {
        window_v_values_on(snap, &doc1(), &region(), cur, n, readable, fits).expect("window_v with values")
    }
    fn plain_ftt(snap: &Snapshot<World>, cur: Cursor, n: usize, readable: &dyn Fn(&Address) -> bool) -> Window {
        window_ftt_on(snap, &from_the_position(), cur, n, readable)
    }
    fn values_ftt(snap: &Snapshot<World>, cur: Cursor, n: usize, readable: &dyn Fn(&Address) -> bool, fits: &mut dyn FnMut(&LinkValueRow) -> bool) -> LinkValuePage {
        window_ftt_values_on(snap, &from_the_position(), cur, n, readable, fits)
    }
    [("window_v", plain_v, values_v), ("window_ftt", plain_ftt, values_ftt)]
}

/// What a read of the link at `a` by its address answers a reader of its
/// home at `snap`: its stored value whole, and the position that minted it.
fn read_by_address(snap: &Snapshot<World>, a: &Address) -> LinkValueRow {
    let link = snap.world().links().readlink(a).expect("a window's link is a resident link").to_link();
    LinkValueRow { a: a.clone(), at: snap.world().m3().minted_at(a), link }
}

/// A world of three homes with links on doc1's first position: doc1's own
/// four, three of doc2's, and two of the third document's — every one
/// touching the region and satisfying the descriptor, of one span a slot or
/// of several.
fn three_homes() -> Kernel<World> {
    let k = kernel_with_documents(3);
    seed_content(&k, &doc(1), 3);
    let store = LinkWriter::new(&k, &EVERYONE);
    for i in 0..4 {
        link(&store, &doc(1), &wide_from(i, 1 + i), &[ca(100 + i)]);
    }
    for i in 0..3 {
        link(&store, &doc(2), &wide_from(10 + i, 3), &[ca(200 + i), ca(300 + i)]);
    }
    for i in 0..2 {
        link(&store, &doc(3), &[ca(1)], &[ca(400 + i)]);
    }
    k
}

/// A PAGE OF VALUES IS A READ OF EACH LINK BY ITS ADDRESS, by the same reader
/// at the same state: over both windows, every cursor and every `n` from
/// one to past the answer, under a reader of every home and under one who
/// may not read the second, the rows are — slot for slot and position for
/// position — what a read of each address of the plain window's batch
/// answers, in its order; the cursor and the terminal signal are the plain
/// page's; and the caller's budget is asked of each row once, in order.
#[test]
fn a_page_of_values_is_a_read_of_each_link_of_the_plain_page_by_its_address() {
    let k = three_homes();
    let snap = k.snapshot();
    let cannot_read_the_second = |home: &Address| *home != doc(2);
    for (window, plain, values) in windows() {
        for (reader, readable) in [("every home", &every_home as &dyn Fn(&Address) -> bool), ("not the second", &cannot_read_the_second)] {
            let whole = plain(&snap, None, 64, readable).batch;
            assert_eq!(whole.len(), if reader == "every home" { 9 } else { 6 }, "{window}, {reader}: the links on the position");
            let cursors: Vec<Cursor> = std::iter::once(None).chain(whole.iter().cloned().map(Some)).chain([Some(doc(1)), Some(doc(2)), Some(doc_la(2, 2)), Some(doc_la(3, 99))]).collect();
            for cur in cursors {
                for n in 0..=whole.len() + 1 {
                    let asked = RefCell::new(Vec::new());
                    let page = values(&snap, cur.clone(), n, readable, &mut |row| {
                        asked.borrow_mut().push(row.a.clone());
                        true
                    });
                    let want = plain(&snap, cur.clone(), n, readable);
                    let rows: Vec<LinkValueRow> = want.batch.iter().map(|a| read_by_address(&snap, a)).collect();
                    assert_eq!(page.links, rows, "{window}, {reader}: the page of {n} past {cur:?}");
                    assert_eq!((page.next, page.exhausted), (want.next, want.exhausted), "{window}, {reader}: the page of {n} past {cur:?}");
                    assert_eq!(asked.into_inner(), want.batch, "{window}, {reader}: the budget is asked of each row once, in order");
                }
            }
        }
    }
}

/// A PAGE TELLS NOTHING OF A HOME ITS READER MAY NOT READ, and reads nothing
/// of it. Two worlds differ only by the links a hidden home holds on the
/// position — a home that sorts FIRST, so every page begins past it, holding
/// links of more spans between them than a whole page may carry. A reader
/// who may not read that home is answered the same page by both — the rows,
/// the cursor and the terminal signal — at every cursor, one inside the
/// hidden home's own links among them; the caller's budget is asked of no
/// row of the hidden home; the predicate is asked of it once; and the read
/// asks the heap for what it asks where the home holds nothing.
#[test]
fn a_page_of_values_tells_and_reads_nothing_of_a_home_its_reader_may_not_read() {
    let build = |hidden_links: u32| {
        let k = kernel_with_documents(3);
        seed_content(&k, &doc(1), 3);
        let store = LinkWriter::new(&k, &EVERYONE);
        for i in 0..3 {
            link(&store, &doc(2), &wide_from(100 + i, 2), &[ca(200 + i)]);
        }
        link(&store, &doc(3), &[ca(1)], &[ca(400)]);
        // The hidden home is the first document: its links sort ahead of
        // every link the reader may read, and are minted after them, so the
        // two worlds' readable links stand at the same positions.
        for i in 0..hidden_links {
            link(&store, &doc(1), &wide_from(i, 4_096), &[ca(100 + i)]);
        }
        k
    };
    // Seventeen links of 4,097 spans: past the span budget by themselves.
    let (bare, hiding) = (build(0), build(17));
    assert!(17 * 4_097 > MAX_ANSWER_SPANS, "the hidden links alone are past a page's spans");
    let cannot_read_the_first = |home: &Address| *home != doc(1);
    for (window, _, values) in windows() {
        for cur in [None, Some(doc(1)), Some(doc_la(1, 5)), Some(doc_la(1, 17)), Some(doc_la(2, 1)), Some(doc_la(2, 3)), Some(doc_la(3, 1))] {
            for n in [1usize, 2, 64] {
                let page = |k: &Kernel<World>| {
                    let snap = k.snapshot();
                    let (asked, weighed) = (Asked::default(), RefCell::new(Vec::new()));
                    let page = values(&snap, cur.clone(), n, &asked.recording(cannot_read_the_first), &mut |row| {
                        weighed.borrow_mut().push(document_of(&row.a).expect("a link's home"));
                        true
                    });
                    (page, asked.take(), weighed.into_inner())
                };
                let ((seen, _, _), (hidden, asked, weighed)) = (page(&bare), page(&hiding));
                assert_eq!(hidden, seen, "{window}: the page of {n} past {cur:?} is the page of a board where the hidden home holds nothing");
                assert!(weighed.iter().all(|home| *home != doc(1)), "{window}: no row of the hidden home is built or weighed: {weighed:?}");
                assert!(asked.iter().filter(|home| **home == doc(1)).count() <= 1, "{window}: the predicate is asked of the hidden home at most once: {asked:?}");
                let cost = |k: &Kernel<World>| {
                    let snap = k.snapshot();
                    settled_heap_bytes(|| values(&snap, cur.clone(), n, &cannot_read_the_first, &mut |_| true).links.len()).1
                };
                // The descriptor's walk names its candidate homes off the
                // index, the region's off the image's extents: the hidden
                // home is a candidate of both, stepped and never stabbed, so
                // the read asks what it asks on the board without its links
                // and a step's worth more.
                let (without, with) = (cost(&bare), cost(&hiding));
                assert!(with <= without + 4_096, "{window}: the page of {n} past {cur:?} asks {with} B where the hidden home holds seventeen wide links, {without} B where it holds none");
            }
        }
    }
}

/// A PAGE PAST A BOUND ENDS BEFORE THE ROW THAT WOULD PASS IT, and the next
/// page begins with that row. Under the caller's budget — here one that
/// admits two rows a page, and one that refuses the fourth link wherever it
/// falls — and under the span budget, over links of 4,096 spans in each of
/// two slots, a page a bound ended says it is not exhausted, carries the
/// rows before the bound whole, never a clipped slot, and names the last of
/// them as its cursor; a pass of such pages reads every link once, in order,
/// and ends. And the row bound bounds the walk: a page asked a million rows
/// over a home of more than a page's rows builds a page's rows and no more.
#[test]
fn a_page_of_values_ends_before_the_row_that_would_pass_a_bound() {
    // The caller's budget.
    let k = three_homes();
    let snap = k.snapshot();
    for (window, plain, values) in windows() {
        let whole: Vec<LinkValueRow> = plain(&snap, None, 64, &every_home).batch.iter().map(|a| read_by_address(&snap, a)).collect();
        // Two rows a page.
        let (mut cur, mut read, mut pages): (Cursor, Vec<LinkValueRow>, usize) = (None, Vec::new(), 0);
        loop {
            let admitted = Cell::new(0);
            let page = values(&snap, cur.clone(), 64, &every_home, &mut |_| {
                admitted.set(admitted.get() + 1);
                admitted.get() <= 2
            });
            pages += 1;
            assert!(pages <= 9, "{window}: the pass ends");
            let last = read.len() + page.links.len() == whole.len();
            assert_eq!(page.links.len(), if last { whole.len() - read.len() } else { 2 }, "{window}: the rows before the bound");
            assert_eq!(page.next, page.links.last().map(|row| row.a.clone()), "{window}: the cursor is the last row carried");
            read.extend(page.links);
            if page.exhausted {
                break;
            }
            assert!(!last || whole.len() % 2 == 0, "{window}: a page the bound ended is not exhausted, and one it did not end is");
            cur = page.next;
        }
        assert_eq!(read, whole, "{window}: every link once, in order, each whole");
        assert_eq!(pages, whole.len().div_ceil(2), "{window}: two rows a page");
        // The fourth link refused wherever it falls: the page that would
        // begin with it carries no row and is not exhausted, its cursor
        // unchanged — the caller's to refuse.
        let fourth = whole[3].a.clone();
        let refusing = |cur: Cursor| values(&snap, cur, 64, &every_home, &mut |row| row.a != fourth);
        let first = refusing(None);
        assert_eq!((first.links.as_slice(), first.next.as_ref(), first.exhausted), (&whole[..3], Some(&whole[2].a), false), "{window}: the page ends before the row refused");
        let stuck = refusing(first.next.clone());
        assert_eq!((stuck.links.len(), stuck.next, stuck.exhausted), (0, first.next, false), "{window}: the page that would begin with the row refused");
    }

    // The span budget: links of 4,096 spans in each of two slots and one in
    // the third, 8,193 spans a link — eight of them are past the budget.
    let wide = kernel_with_documents(2);
    seed_content(&wide, &doc(1), 3);
    let store = LinkWriter::new(&wide, &EVERYONE);
    let to: Vec<Address> = (0..4_096).map(|j| ca(900_000 + j)).collect();
    let links: Vec<Address> = (0..10).map(|i| link(&store, &doc(1), &wide_from(i, 4_096), &to)).collect();
    assert!(7 * 8_193 <= MAX_ANSWER_SPANS && 8 * 8_193 > MAX_ANSWER_SPANS, "seven such links are a page's spans, and eight are past them");
    let snap = wide.snapshot();
    for (window, _, values) in windows() {
        let first = values(&snap, None, 64, &every_home, &mut |_| true);
        assert_eq!((first.links.len(), first.next.as_ref(), first.exhausted), (7, Some(&links[6]), false), "{window}: the page ends before the eighth link");
        for (row, a) in first.links.iter().zip(&links) {
            assert_eq!(*row, read_by_address(&snap, a), "{window}: every row whole, no slot clipped");
        }
        let second = values(&snap, first.next, 64, &every_home, &mut |_| true);
        assert_eq!((second.links.len(), second.links.first().map(|row| &row.a), second.exhausted), (3, Some(&links[7]), true), "{window}: the next page begins with the row the bound stopped at, and ends the pass");
    }

    // The row bound: a home of more links than a page's rows.
    let many = kernel_with_documents(2);
    seed_content(&many, &doc(1), 3);
    let store = LinkWriter::new(&many, &EVERYONE);
    let home_of = MAX_PAGE_ROWS as u32 + 904;
    for i in 0..home_of {
        link(&store, &doc(1), &[ca(1)], &[ca(1_000 + i)]);
    }
    let snap = many.snapshot();
    for (window, plain, values) in windows() {
        let built = Cell::new(0usize);
        let page = values(&snap, None, 1_000_000, &every_home, &mut |_| {
            built.set(built.get() + 1);
            true
        });
        assert_eq!((page.links.len(), built.get(), page.exhausted), (MAX_PAGE_ROWS, MAX_PAGE_ROWS, false), "{window}: a page asked a million rows builds a page's rows and no more");
        assert_eq!(page.links.iter().map(|row| row.a.clone()).collect::<Vec<_>>(), plain(&snap, None, 1_000_000, &every_home).batch[..MAX_PAGE_ROWS], "{window}: a prefix of the plain window's batch");
        let rest = values(&snap, page.next, 1_000_000, &every_home, &mut |_| true);
        assert_eq!((rest.links.len(), rest.exhausted), (904, true), "{window}: the next page holds the rest and ends the pass");
    }
}
