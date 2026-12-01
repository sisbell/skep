//! The test binary's global allocator — the system's, counting the heap bytes
//! each thread asks for — so a test measures one call's heap cost on its own
//! thread while the suite's other tests allocate on theirs. A cost claim then
//! becomes a number a regression changes at once, where a wall-clock bound
//! would flake and a slow test would pass. It counts BYTES, not allocations:
//! M1's `Nat` keeps a one-digit value inline, so copying a tumbler is one
//! allocation at any depth, and only that allocation's size tells a long copy
//! from a short one.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    // `const`-initialized, and a `Cell<u64>` needs no destructor, so the slot
    // is a plain thread-local with no lazy initializer and no destructor to
    // register: the allocator can touch it without reentering itself.
    static HEAP_BYTES: Cell<u64> = const { Cell::new(0) };
    // The bytes this thread holds — asked for and not yet given back — and
    // the most it has held since the last reset, for a call's peak.
    static LIVE_BYTES: Cell<i64> = const { Cell::new(0) };
    static PEAK_BYTES: Cell<i64> = const { Cell::new(0) };
}

/// Wrapping, so the count can never panic inside the allocator, which must
/// not unwind.
fn count(bytes: usize) {
    HEAP_BYTES.with(|n| n.set(n.get().wrapping_add(bytes as u64)));
    held(bytes as i64);
}

/// Moves the bytes this thread holds by `bytes`, and its peak up to them.
/// Wrapping, as [`count`] is: a block freed on another thread than the one
/// that asked for it moves this thread's figure below what it asked.
fn held(bytes: i64) {
    let live = LIVE_BYTES.with(|n| {
        n.set(n.get().wrapping_add(bytes));
        n.get()
    });
    PEAK_BYTES.with(|n| n.set(n.get().max(live)));
}

/// `System`, counting.
struct CountingSystem;

// SAFETY: every method forwards its own arguments to `System` unchanged; the
// one addition, a thread-local wrapping add, neither allocates nor unwinds.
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
        count(new_size);
        held(-(layout.size() as i64));
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        held(-(layout.size() as i64));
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

/// [`heap_bytes`] of `f`'s SECOND run: `f` runs once unmeasured and then once
/// measured, so nothing its first run sets up — a lazy static, a thread-local
/// key — is counted against the call. Two such numbers taken of one read over
/// two worlds differ by the work the read does differently in them, and by
/// nothing else.
pub fn settled_heap_bytes<T>(f: impl Fn() -> T) -> (T, u64) {
    let _ = f();
    heap_bytes(f)
}

/// Run `f` and return its value beside the heap bytes it asked for on this
/// thread and the most it held at once above what the thread held when it
/// began: a read that builds a set and cuts a page from it asks for the set
/// and holds it at its peak, where one that reads its page alone does
/// neither.
pub fn heap_asked_and_peak<T>(f: impl FnOnce() -> T) -> (T, u64, u64) {
    let (asked, live) = (HEAP_BYTES.with(Cell::get), LIVE_BYTES.with(Cell::get));
    PEAK_BYTES.with(|n| n.set(live));
    let value = f();
    let peak = PEAK_BYTES.with(Cell::get).wrapping_sub(live).max(0) as u64;
    (value, HEAP_BYTES.with(Cell::get).wrapping_sub(asked), peak)
}
