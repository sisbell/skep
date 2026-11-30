//! What the slice keeps live, counted: the test binary's global allocator is
//! the system's, keeping for each thread the bytes it holds — every block
//! asked for, less every block given back — the most it has held since
//! the count was last marked, and how many blocks it has asked for with
//! their bytes. A claim about what a version keeps then
//! becomes a number a regression moves at once, where a wall-clock bound
//! would flake. It counts the sizes asked for, never the allocator's own
//! rounding, and each thread counts alone, so a cell measures on its own
//! thread while the suite's other cells allocate on theirs.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use skep_address::written::Natural;
use skep_address::{Address, Nat, Tumbler};
use skep_arrangement::{Caller, Change, Edit, HasM5, M5Rec, M5State, Placed, Ispan, Shot, Vstream};
use skep_kernel::Seq;
use skep_kernel::Kernel;
use skep_namespace::PrincipalId;
use tempfile::tempdir;

use crate::common::*;

thread_local! {
    // `const`-initialized, and a `Cell<i64>` needs no destructor, so each
    // slot is a plain thread-local with no lazy initializer and no
    // destructor to register: the allocator can touch it without reentering
    // itself.
    static LIVE: Cell<i64> = const { Cell::new(0) };
    static MOST: Cell<i64> = const { Cell::new(0) };
    // What this thread has asked of the heap: how many blocks, and their
    // bytes.
    static REQUESTS: Cell<u64> = const { Cell::new(0) };
    static ASKED: Cell<u64> = const { Cell::new(0) };
}

/// Counts one block asked for. Wrapping, as [`moved`] is.
fn requested(bytes: usize) {
    REQUESTS.with(|requests| requests.set(requests.get().wrapping_add(1)));
    ASKED.with(|asked| asked.set(asked.get().wrapping_add(bytes as u64)));
}

/// Wrapping, so the count can never panic inside the allocator, which must
/// not unwind.
fn moved(by: i64) {
    LIVE.with(|live| {
        let now = live.get().wrapping_add(by);
        live.set(now);
        MOST.with(|most| most.set(most.get().max(now)));
    });
}

/// `System`, counting.
struct CountingSystem;

// SAFETY: every method forwards its own arguments to `System` unchanged; the
// one addition, two thread-local cells written, neither allocates nor
// unwinds.
unsafe impl GlobalAlloc for CountingSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let block = unsafe { System.alloc(layout) };
        if !block.is_null() {
            requested(layout.size());
            moved(layout.size() as i64);
        }
        block
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let block = unsafe { System.alloc_zeroed(layout) };
        if !block.is_null() {
            requested(layout.size());
            moved(layout.size() as i64);
        }
        block
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let block = unsafe { System.realloc(ptr, layout, new_size) };
        if !block.is_null() {
            requested(new_size);
            moved(new_size as i64 - layout.size() as i64);
        }
        block
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
        moved(-(layout.size() as i64));
    }
}

#[global_allocator]
static COUNTING_SYSTEM: CountingSystem = CountingSystem;

/// The bytes this thread holds live.
pub(crate) fn live() -> i64 {
    LIVE.with(Cell::get)
}

/// Runs `f` and returns its value beside the bytes it left live on this
/// thread: what it asked for and did not give back.
pub(crate) fn kept<T>(f: impl FnOnce() -> T) -> (T, i64) {
    let before = live();
    let value = f();
    (value, live() - before)
}

/// Runs `f` and returns its value beside the most bytes this thread held
/// during it above what it held at the start.
pub(crate) fn most_above<T>(f: impl FnOnce() -> T) -> (T, i64) {
    let before = live();
    MOST.with(|most| most.set(before));
    let value = f();
    (value, MOST.with(Cell::get) - before)
}

/// Runs `f` and returns its value beside what it asked of the heap on this
/// thread: how many blocks — every request, fresh, zeroed or resized — and
/// their bytes.
pub(crate) fn asked<T>(f: impl FnOnce() -> T) -> (T, u64, u64) {
    let (requests, bytes) = (REQUESTS.with(Cell::get), ASKED.with(Cell::get));
    let value = f();
    (value, REQUESTS.with(Cell::get).wrapping_sub(requests), ASKED.with(Cell::get).wrapping_sub(bytes))
}

/// How many ispans the member under the cell holds.
const ISPANS: u32 = 65_536;

/// The principal that owns the fork the cell edits, and the one that
/// versions it.
const EDITOR: PrincipalId = PrincipalId(2);
const KEEPER: PrincipalId = PrincipalId(3);

/// One edit of `changes` changes spread over `doc`'s `ISPANS` positions, each
/// replacing one position with one fresh value.
fn spread(changes: u32) -> Edit {
    let changes = (0..u64::from(changes))
        .map(|j| {
            let at = ((2 * j + 1) * u64::from(ISPANS) / (2 * u64::from(changes))) as u32 + 1;
            Change { at: vp(1, at), width: n(1), placed: Placed::Values(vec![val(b"y")]) }
        })
        .collect();
    Edit { changes, head: None, base: None, merge: None }
}

/// Edits `doc` by `edit` and keeps a version of what the edit left.
fn edit_and_keep(k: &Kernel<World>, doc: &Address, edit: Edit) {
    let vs = Vstream::new(k);
    vs.edit(Caller::Principal(EDITOR), doc, edit, now(k)).expect("the edit lands");
    vs.version(KEEPER, doc, Some(false)).expect("a version of the edited document");
}

/// The slice's checkpoint form, in bytes.
fn slice_bytes(k: &Kernel<World>) -> usize {
    bincode::serialize(k.snapshot().world().m5()).expect("the slice serializes").len()
}

/// The origins the slice's checkpoint form leads with, in the order
/// written: their count, then each as M1 writes a component sequence.
fn origins_written(k: &Kernel<World>) -> Vec<Tumbler> {
    use bincode::Options;
    use serde::Deserialize;
    let bytes = bincode::serialize(k.snapshot().world().m5()).expect("the slice serializes");
    let options = bincode::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes();
    let mut body = bincode::Deserializer::from_slice(&bytes, options);
    let count = u64::deserialize(&mut body).expect("the origins' count");
    (0..count).map(|_| Tumbler::deserialize(&mut body).expect("an origin's components")).collect()
}

/// A version keeps what its change made, never a list of its own.
///
/// A member of 65,536 ispans is forked, and the fork edited twenty times, a
/// version kept after each edit: ten edits of one change, then ten of 256
/// changes spread over the list. Every version holds the list as its edit
/// left it, and the fork's next edit leaves that list standing. What each
/// round adds to the bytes held live is counted, and a round of one change
/// must add less than a hundredth of what the member's list holds, and
/// one of 256 changes less than a tenth: a round that kept a whole list of
/// its own adds as much as the member did. A round of one change adds
/// about 2.4 kB — the nodes on its change's path, a leaf of places and the
/// inner nodes above it; the place its placed ispan appends to R; and the
/// version's own entries, the larger half, which no list holds — against
/// the member's 1.9 MB.
///
/// **An ispan of the member keeps under forty bytes**: its place in a leaf,
/// twenty-four, and its share of the leaf's and the tree's nodes — 29.7 in
/// all on this board, where an ispan held whole keeps some 250.
///
/// Then the board is checkpointed, twice with a round between, closed, and
/// opened again: the opened board holds what the board held before its
/// first checkpoint, to within a twentieth — the lists sharing as they
/// shared, and no number decoded holding more than one built — and its
/// origins are the origins the board held, entry for entry as a checkpoint
/// writes them.
///
/// The figures are printed, the bounds alone asserted: the bytes an ispan of
/// the member's list holds, what each round adds, the slice's checkpoint
/// form after each ten rounds, the most a checkpoint's encode holds above
/// the live store — the first, which no earlier checkpoint sizes, and a
/// second, sized by the first — and what the board holds before its
/// checkpoints and after the open.
#[test]
fn a_version_keeps_what_its_change_made_and_not_a_list_of_its_own() {
    let dir = tempdir().expect("tempdir");
    let before_the_board = live();
    let k = Kernel::<World>::open(cfg_fsync(dir.path()), genesis()).expect("open");
    let vs = Vstream::new(&k);
    // The edition's own values, and a first member windowing every second
    // one: `ISPANS` ispans, no two I-adjacent, and no span of R beside them.
    let values = (0..2 * ISPANS + 8).map(|_| val(b"x")).collect();
    vs.insert(P1, &pdoc(), vp(1, 1), values, declared(), now(&k)).expect("the edition's values");
    let birth = Shot {
        base: None,
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: (1..=ISPANS).map(|i| shot_ispan(&pdoc(), &pca(2 * i), 1)).collect(),
        stretches: Vec::new(),
    };
    let ((member, _), member_bytes) =
        kept(|| vs.publish(P1, &pdoc(), &birth, &readable_by(PrincipalId(1))).expect("the birth shot"));
    assert_eq!(k.snapshot().world().m5().content_ispan_count(&member), ISPANS as usize);
    // The request's own ispans are the test's, not the board's.
    drop(birth);
    let ((fork, _), fork_bytes) = kept(|| vs.version(EDITOR, &member, Some(false)).expect("the fork"));
    eprintln!(
        "heap: the member's {ISPANS} ispans keep {member_bytes} B live, {:.1} B an ispan; its fork adds {fork_bytes} B",
        member_bytes as f64 / f64::from(ISPANS)
    );
    // Every figure is taken before the bound is judged, so an ispan that
    // fails the bound still says them all.
    let (mut one_change_rounds, mut many_change_rounds) = (Vec::new(), Vec::new());
    for changes in [1u32, 256] {
        let mut added = Vec::new();
        for _ in 0..10 {
            let ((), round) = kept(|| edit_and_keep(&k, &fork, spread(changes)));
            added.push(round);
        }
        eprintln!("heap: ten rounds of {changes} change(s), a version kept after each, add {added:?} B");
        eprintln!("heap: the slice's checkpoint form is then {} B", slice_bytes(&k));
        if changes == 1 {
            one_change_rounds = added;
        } else {
            many_change_rounds = added;
        }
    }
    // What the board holds, every round folded and no checkpoint taken.
    let held_before = live() - before_the_board;
    let origins_before = origins_written(&k);
    eprintln!("heap: the slice's origins are written in {} B", origins_before.len());
    // The checkpoint's encode, through the kernel's own write: the first,
    // which no earlier checkpoint sizes, and a second after one more round,
    // sized by the first.
    for which in ["first", "second"] {
        let (at, peak) = most_above(|| k.checkpoint().expect("checkpoint"));
        let header = k.checkpoint_header(at).expect("the checkpoint just written");
        eprintln!("heap: the {which} checkpoint's file is {} B; its encode held {peak} B above the live store", header.len);
        edit_and_keep(&k, &fork, spread(1));
    }
    // The board closed, and opened from its second checkpoint and the one
    // round after it.
    drop(k);
    let (reopened, held_after) = kept(|| Kernel::<World>::open(cfg_fsync(dir.path()), genesis()).expect("reopen"));
    eprintln!("heap: the board held {held_before} B before its first checkpoint and holds {held_after} B opened again, two rounds on");
    assert_eq!(reopened.snapshot().world().m5().content_ispan_count(&member), ISPANS as usize);
    assert!(
        member_bytes < 40 * i64::from(ISPANS),
        "an ispan of the member keeps {:.1} B, past 40: the leaves hold their ispans whole",
        member_bytes as f64 / f64::from(ISPANS)
    );
    for (changes, rounds, bound) in [(1, &one_change_rounds, member_bytes / 100), (256, &many_change_rounds, member_bytes / 10)] {
        for round in rounds {
            assert!(
                *round < bound,
                "a round of {changes} change(s) added {round} B, past {bound} B against the member's {member_bytes} B: \
                 the version kept a list of its own"
            );
        }
    }
    assert!(
        held_after < held_before + held_before / 20,
        "the opened board holds {held_after} B where the board before its checkpoints held {held_before} B"
    );
    // The rounds after the first checkpoint minted no origin — each edits
    // the fork with values of its own chain — so the opened board's
    // origins are the ones written before it, byte for byte.
    assert_eq!(origins_written(&reopened), origins_before, "the opened board's origins are the board's, entry for entry");
}

/// A walk of a list's ispans asks the allocator for nothing.
///
/// A member of 65,536 ispans is walked forward, backward and from both ends
/// at once, each ispan lent as a view read for its width and compared with
/// the view before it. The most the thread holds above what it held at the
/// walk's start is counted: nothing, where a walk that built each ispan it
/// lent would hold an ispan's two numbers at every step. The walk's own state
/// is on the stack, and a view is a borrow of the list's place and of its
/// origins. An address's leading components are lent the same way, out of
/// the address's own storage.
#[test]
fn a_walk_of_a_lists_ispans_from_either_end_allocates_nothing() {
    let k = mem_kernel();
    let vs = Vstream::new(&k);
    let values = (0..2 * ISPANS + 8).map(|_| val(b"x")).collect();
    vs.insert(P1, &pdoc(), vp(1, 1), values, declared(), now(&k)).expect("the edition's values");
    let birth = Shot {
        base: None,
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: (1..=ISPANS).map(|i| shot_ispan(&pdoc(), &pca(2 * i), 1)).collect(),
        stretches: Vec::new(),
    };
    let (member, _) = vs.publish(P1, &pdoc(), &birth, &readable_by(PrincipalId(1))).expect("the birth shot");
    let s = k.snapshot();
    let m5 = s.world().m5();
    assert_eq!(m5.content_ispan_count(&member), ISPANS as usize);
    // What one step reads of a view: its width's one word, and whether it
    // is the ispan the step before lent.
    let word = |width: Nat| width.iter_u64_digits().next().unwrap_or(0);
    let (forward, most) = most_above(|| {
        let mut walk = m5.content_ispans(&member);
        let (mut count, mut width, mut repeats, mut last) = (0u64, 0u64, 0u64, None);
        while let Some(view) = walk.next() {
            assert_eq!(walk.len() as u64, u64::from(ISPANS) - count - 1, "the walk knows what is left");
            count += 1;
            width += word(view.width());
            repeats += u64::from(last == Some(view));
            last = Some(view);
        }
        (count, width, repeats)
    });
    assert_eq!((forward, most), ((u64::from(ISPANS), u64::from(ISPANS), 0), 0), "a forward walk of {ISPANS} ispans held {most} B");
    let (backward, most) = most_above(|| m5.content_ispans(&member).rev().fold((0u64, 0u64), |(count, width), view| (count + 1, width + word(view.width()))));
    assert_eq!((backward, most), ((u64::from(ISPANS), u64::from(ISPANS)), 0), "a backward walk of {ISPANS} ispans held {most} B");
    let (met, most) = most_above(|| {
        let mut walk = m5.content_ispans(&member);
        let mut met = 0u64;
        while let (Some(front), Some(back)) = (walk.next(), walk.next_back()) {
            met += 1 + u64::from(front != back);
        }
        met
    });
    assert_eq!((met, most), (u64::from(ISPANS), 0), "a walk from both ends held {most} B");
    // The lend: an address's leading components, out of its own storage.
    let start = pca(77);
    let (lent, most) = most_above(|| start.leading().len());
    assert_eq!((lent, most), (start.tumbler().len() - 1, 0), "the lend held {most} B");
}

/// The record of a placement of `ispans` at the head of `doc`'s content,
/// decoded from its bytes as the journal decodes one: no foreign crate
/// builds an `M5Rec`, and the fold takes any record's ispans.
fn placement(doc: &Address, ispans: Vec<Ispan>) -> M5Rec {
    let bytes = bincode::serialize(&(0u32, doc, Natural(&n(1)), ispans)).expect("the record's fields encode");
    bincode::deserialize(&bytes).expect("a placement's record decodes")
}

/// A new origin costs a path of the origins, never a copy of them, and a
/// clone of the slice costs nothing.
///
/// Three slices are folded, holding 256, 4,096 and 65,536 origins: one
/// placement of an ispan of each of that many documents' content. Onto each,
/// with the slice still held, a record placing one ispan is folded twice:
/// once an ispan of an origin the slice holds, once an ispan of an origin it
/// does not. Each fold keeps the new list's path, the span it records and
/// the maps' entries; the second keeps besides them the origin itself and
/// the nodes of the origins' two structures on the way to it. The
/// difference is what one new origin costs, counted in bytes: 8.2 kB at
/// 256 origins, 11.4 kB at 4,096 and 13.5 kB at 65,536 — one node of the
/// index more for each sixty-four times the origins — and so under
/// [`MINT_BOUND`] at every size, and at 65,536 within [`TWO_NODES`] of the
/// figure at 256, where a fold that copied the origins to add one would
/// keep sixteen bytes an origin held and its index besides, megabytes at
/// 65,536. A clone of the slice — what a snapshot, a past world's base and
/// a transaction's working world each take — keeps nothing at any size: it
/// is a reference more to each structure the slice holds, the origins
/// among them.
///
/// Printed beside them, and judged nowhere: what the origins themselves
/// keep live at each size, taken as what a slice of that many ispans of as
/// many origins keeps more than a slice of as many ispans of one.
#[test]
fn a_new_origin_costs_a_path_of_the_origins_and_a_clone_of_the_slice_nothing() {
    /// What a record placing one ispan of a new origin may keep more than
    /// one placing an ispan of a held origin: the origin's seven components,
    /// one chunk of the origins' sequence and the nodes above it, and one
    /// node a level of their index.
    const MINT_BOUND: i64 = 20 * 1024;
    /// What 256 times the origins may add to that: two levels of the
    /// index, a node each.
    const TWO_NODES: i64 = 8 * 1024;
    let content_of = |doc: u32, ordinal: u32| Ispan::new(a(&[1, 0, 2, 0, doc, 0, 1, ordinal]), n(1)).expect("an ispan");
    let target = doc1();
    let mut figures = Vec::new();
    for origins in [256u32, 4_096, 65_536] {
        let (state, of_many) = kept(|| M5State::genesis().apply_m5(Seq(1), &placement(&doc2(), (1..=origins).map(|doc| content_of(doc, 1)).collect())));
        assert_eq!(state.content_ispan_count(&doc2()), origins as usize, "the premise: an ispan of each of {origins} origins");
        // As many ispans of one origin, no two adjacent: the same list and
        // the same spans, and one origin where the other slice holds one an
        // ispan. What the two keep apart is what the origins keep.
        let (of_one, kept_of_one) = kept(|| M5State::genesis().apply_m5(Seq(1), &placement(&doc2(), (1..=origins).map(|k| content_of(1, 2 * k)).collect())));
        assert_eq!(of_one.content_ispan_count(&doc2()), origins as usize);
        eprintln!(
            "heap: {origins} origins keep {} B live beside the ispans that name them, {:.1} B an origin; their section is written in {} B",
            of_many - kept_of_one,
            (of_many - kept_of_one) as f64 / f64::from(origins - 1),
            8 + 80 * u64::from(origins)
        );
        drop(of_one);
        let (held, of_a_held_origin) = kept(|| state.apply_m5(Seq(2), &placement(&target, vec![content_of(origins / 2, 9)])));
        let (minted, of_a_new_origin) = kept(|| state.apply_m5(Seq(2), &placement(&target, vec![content_of(origins + 1, 9)])));
        let (cloned, of_a_clone) = kept(|| state.clone());
        assert!(held.content_ispan_count(&target) == 1 && minted.content_ispan_count(&target) == 1 && cloned == state);
        figures.push((origins, of_a_held_origin, of_a_new_origin, of_a_clone));
        drop((held, minted, cloned));
    }
    for (origins, held, minted, cloned) in &figures {
        eprintln!("heap: at {origins} origins a placement of a held origin keeps {held} B, of a new origin {minted} B: {} B the origin; a clone of the slice keeps {cloned} B", minted - held);
    }
    for (origins, held, minted, cloned) in &figures {
        let mint = minted - held;
        assert!(mint > 0 && mint < MINT_BOUND, "at {origins} origins a new origin kept {mint} B, past {MINT_BOUND} B: the origins were copied to add one");
        assert_eq!(*cloned, 0, "at {origins} origins a clone of the slice kept {cloned} B");
    }
    let mint = |at: usize| figures[at].2 - figures[at].1;
    assert!(mint(2) < mint(0) + TWO_NODES, "a new origin kept {} B at 65,536 origins and {} B at 256: what it costs grew with what the origins hold", mint(2), mint(0));
}
