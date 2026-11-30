//! The test binary's global allocator — the system's, counting what each
//! thread asks of the heap — so a test measures one call's heap cost on its
//! own thread while the suite's other tests use the heap on theirs. A cost
//! claim then becomes a number a regression changes at once, where a
//! wall-clock bound would flake and a slow test would pass.
//!
//! It keeps three counts a thread, each of the sizes asked for and never of
//! the allocator's own rounding. The bytes asked for ([`heap_bytes`]): M1's
//! `Nat` keeps a one-digit value inline, so copying a tumbler is one heap
//! block at any depth, and only that block's size tells a
//! fifty-thousand-component copy from a three-component one. The module's
//! one test holds the counter to exactly that. The blocks beside the bytes
//! ([`asked`]), and while a cell asks for it each block by its size
//! ([`sized`]): a copied address is one block of its components' size, so a
//! count of the blocks of that size is a count of the addresses a call
//! copied. And the bytes held live ([`kept`]): every block asked for less
//! every block given back, so what a slice gains by an entry is what the
//! thread holds more of once the slice it grew from is given back. "Heap"
//! and "block" throughout: allocation in this crate is an address minted on
//! a chain, and is `allocation.rs`'s.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    // `const`-initialized, and a `Cell<u64>` needs no destructor, so the
    // counter is a plain thread-local with no lazy initializer and no
    // destructor to register: the allocator can touch it without reentering
    // itself.
    static HEAP_BYTES: Cell<u64> = const { Cell::new(0) };
    static HEAP_BLOCKS: Cell<u64> = const { Cell::new(0) };
    static LIVE: Cell<i64> = const { Cell::new(0) };
    static SIZING: Cell<bool> = const { Cell::new(false) };
    static ASKED: [Cell<u32>; SIZED + 1] = const { [const { Cell::new(0) }; SIZED + 1] };
}

/// Blocks of up to this many bytes are counted a size apiece while a cell
/// asks for it ([`sized`]); a larger block is counted at this size.
const SIZED: usize = 4096;

/// Counts one block asked for.
///
/// Wrapping, so the count can never panic inside the allocator, which must
/// not unwind.
fn count(bytes: usize) {
    HEAP_BYTES.with(|n| n.set(n.get().wrapping_add(bytes as u64)));
    HEAP_BLOCKS.with(|n| n.set(n.get().wrapping_add(1)));
    LIVE.with(|n| n.set(n.get().wrapping_add(bytes as i64)));
    if SIZING.with(Cell::get) {
        ASKED.with(|table| {
            let slot = &table[bytes.min(SIZED)];
            slot.set(slot.get().wrapping_add(1));
        });
    }
}

/// Counts one block given back.
fn given(bytes: usize) {
    LIVE.with(|n| n.set(n.get().wrapping_sub(bytes as i64)));
}

/// `System`, counting.
struct CountingSystem;

// SAFETY: every method forwards its own arguments to `System` unchanged; the
// one addition, a handful of thread-local cells read and written, neither
// touches the heap nor unwinds.
unsafe impl GlobalAlloc for CountingSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // A resize is its old block given back and its new one asked for.
        given(layout.size());
        count(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        given(layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING_SYSTEM: CountingSystem = CountingSystem;

/// Run `f` and return its value beside the heap bytes it asked for on this
/// thread — the size of every block it requested, fresh, zeroed or resized.
pub fn heap_bytes<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let before = HEAP_BYTES.with(Cell::get);
    let value = f();
    (value, HEAP_BYTES.with(Cell::get).wrapping_sub(before))
}

/// Run `f` and return its value beside what it asked of the heap on this
/// thread: how many blocks — every request, fresh, zeroed or resized — and
/// their bytes.
pub fn asked<T>(f: impl FnOnce() -> T) -> (T, u64, u64) {
    let (blocks, bytes) = (HEAP_BLOCKS.with(Cell::get), HEAP_BYTES.with(Cell::get));
    let value = f();
    (
        value,
        HEAP_BLOCKS.with(Cell::get).wrapping_sub(blocks),
        HEAP_BYTES.with(Cell::get).wrapping_sub(bytes),
    )
}

/// Run `f` and return its value beside the blocks it asked for on this
/// thread, each size with how many blocks of it, ascending by size; a block
/// past [`SIZED`] bytes is counted at that size.
pub fn sized<T>(f: impl FnOnce() -> T) -> (T, Vec<(usize, u64)>) {
    ASKED.with(|table| table.iter().for_each(|slot| slot.set(0)));
    SIZING.with(|on| on.set(true));
    let value = f();
    SIZING.with(|on| on.set(false));
    let by_size = ASKED.with(|table| {
        table
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.get() > 0)
            .map(|(size, slot)| (size, u64::from(slot.get())))
            .collect()
    });
    (value, by_size)
}

/// Run `f` and return its value beside the bytes it left live on this
/// thread: what it asked for and did not give back, less what it gave back
/// of blocks asked for before it ran.
pub fn kept<T>(f: impl FnOnce() -> T) -> (T, i64) {
    let before = LIVE.with(Cell::get);
    let value = f();
    (value, LIVE.with(Cell::get) - before)
}

/// The instrument's own claim, which every cost test in this binary stands
/// on: a copy shows, and a deep copy shows as MORE than a shallow one. The
/// cost tests assert that two calls ask the heap for EQUAL bytes — an
/// equality a counter that counted nothing would satisfy at every depth, as
/// would one that counted blocks rather than bytes, since a tumbler copy is
/// one block at any depth. Either would turn every cost test green for the
/// wrong reason; this is what goes red instead.
#[test]
fn the_counter_sees_a_copy_and_tells_its_depth() {
    let address = |len: usize| {
        let mut comps = vec![1u32, 0];
        comps.extend(std::iter::repeat_n(1u32, len - 2));
        crate::common::a(&comps)
    };
    let (shallow, deep) = (address(3), address(1_000));
    let (_, shallow_bytes) = heap_bytes(|| shallow.clone());
    let (_, deep_bytes) = heap_bytes(|| deep.clone());
    assert!(shallow_bytes > 0, "the counter saw no copy at all");
    assert!(
        deep_bytes > shallow_bytes,
        "the counter cannot tell a 1000-component copy ({deep_bytes} bytes) from a 3-component one ({shallow_bytes})"
    );
}
