//! The test binary's global allocator — the system's, counting on each
//! thread what that thread asks for — so a test measures one call's heap cost
//! on its own thread while the suite's other tests allocate on theirs. A cost
//! claim then becomes a number a regression changes at once, where a
//! wall-clock bound would flake and a slow test would pass.
//!
//! It keeps three counts a thread, each of the sizes asked for and never of
//! the allocator's own rounding. The bytes asked for ([`heap_bytes`]): M1's
//! `Nat` keeps a one-digit value inline, so copying a tumbler is one
//! allocation at any depth, and only that allocation's size tells a long copy
//! from a short one. The bytes held live ([`live`], [`kept`]): every block
//! asked for less every block given back, so what a structure keeps is what
//! dropping it gives back. And, while a cell asks for it ([`blocks`]), every
//! block by its size — asked for and given back apart — so a container that
//! reserves room shows as the one block it asks for, at the size it asks.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// Blocks of up to this many bytes are counted a size apiece.
///
/// The few sizes past it are kept by name ([`WIDE_SIZES`] of them) and the
/// rest as one count and one sum.
const SIZED: usize = 8192;

/// How many distinct sizes past [`SIZED`] are counted apiece.
const WIDE_SIZES: usize = 64;

thread_local! {
    // `const`-initialized, and a `Cell` of an integer needs no destructor, so
    // each slot is a plain thread-local with no lazy initializer and no
    // destructor to register: the allocator can touch it without reentering
    // itself.
    static HEAP_BYTES: Cell<u64> = const { Cell::new(0) };
    static HEAP_BLOCKS: Cell<u64> = const { Cell::new(0) };
    static LIVE: Cell<i64> = const { Cell::new(0) };
    static SIZING: Cell<bool> = const { Cell::new(false) };
    static ASKED: [Cell<u32>; SIZED + 1] = const { [const { Cell::new(0) }; SIZED + 1] };
    static GIVEN: [Cell<u32>; SIZED + 1] = const { [const { Cell::new(0) }; SIZED + 1] };
    // Past `SIZED`: each distinct size met, with the blocks asked for and
    // given back at it; then the blocks and bytes of the sizes met after the
    // table filled, asked for and given back.
    static WIDE: [Cell<(usize, u32, u32)>; WIDE_SIZES] = const { [const { Cell::new((0, 0, 0)) }; WIDE_SIZES] };
    static REST: Cell<(u64, u64, u64, u64)> = const { Cell::new((0, 0, 0, 0)) };
}

/// Counts one block asked for.
///
/// Wrapping, so the count can never panic inside the allocator, which must
/// not unwind.
fn asked(bytes: usize) {
    HEAP_BYTES.with(|n| n.set(n.get().wrapping_add(bytes as u64)));
    HEAP_BLOCKS.with(|n| n.set(n.get().wrapping_add(1)));
    LIVE.with(|n| n.set(n.get().wrapping_add(bytes as i64)));
    if SIZING.with(Cell::get) {
        sized(bytes, true);
    }
}

/// Counts one block given back.
fn given(bytes: usize) {
    LIVE.with(|n| n.set(n.get().wrapping_sub(bytes as i64)));
    if SIZING.with(Cell::get) {
        sized(bytes, false);
    }
}

/// Counts one block by its size, asked for or given back.
fn sized(bytes: usize, asking: bool) {
    if bytes <= SIZED {
        let table = if asking { &ASKED } else { &GIVEN };
        table.with(|t| t[bytes].set(t[bytes].get().wrapping_add(1)));
        return;
    }
    let held = WIDE.with(|wide| {
        for slot in wide {
            let (size, asks, gives) = slot.get();
            if size == bytes || size == 0 {
                slot.set(if asking { (bytes, asks.wrapping_add(1), gives) } else { (bytes, asks, gives.wrapping_add(1)) });
                return true;
            }
        }
        false
    });
    if !held {
        REST.with(|rest| {
            let (asks, asked_bytes, gives, given_bytes) = rest.get();
            rest.set(if asking {
                (asks.wrapping_add(1), asked_bytes.wrapping_add(bytes as u64), gives, given_bytes)
            } else {
                (asks, asked_bytes, gives.wrapping_add(1), given_bytes.wrapping_add(bytes as u64))
            });
        });
    }
}

/// `System`, counting.
struct CountingSystem;

// SAFETY: every method forwards its own arguments to `System` unchanged; the
// one addition, a handful of thread-local cells read and written, neither
// allocates nor unwinds.
unsafe impl GlobalAlloc for CountingSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let block = unsafe { System.alloc(layout) };
        if !block.is_null() {
            asked(layout.size());
        }
        block
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let block = unsafe { System.alloc_zeroed(layout) };
        if !block.is_null() {
            asked(layout.size());
        }
        block
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let block = unsafe { System.realloc(ptr, layout, new_size) };
        if !block.is_null() {
            // A resize is its old block given back and its new one asked for.
            given(layout.size());
            asked(new_size);
        }
        block
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
        given(layout.size());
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
/// their bytes. A count of every request, whatever its size, where
/// [`blocks`] names each size apiece and holds no more than a table's worth.
pub fn requested<T>(f: impl FnOnce() -> T) -> (T, u64, u64) {
    let (blocks, bytes) = (HEAP_BLOCKS.with(Cell::get), HEAP_BYTES.with(Cell::get));
    let value = f();
    (value, HEAP_BLOCKS.with(Cell::get).wrapping_sub(blocks), HEAP_BYTES.with(Cell::get).wrapping_sub(bytes))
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

/// The bytes this thread holds live: every block it asked for, less every
/// block it gave back. A block one thread asks for and another gives back
/// counts against each, so a cell reads it of work done on its own thread.
pub fn live() -> i64 {
    LIVE.with(Cell::get)
}

/// Run `f` and return its value beside the bytes it left live on this
/// thread: what it asked for and did not give back.
pub fn kept<T>(f: impl FnOnce() -> T) -> (T, i64) {
    let before = live();
    let value = f();
    (value, live() - before)
}

/// Give `value` back and return the bytes that freed on this thread — what
/// `value` alone was holding, the value's own inline bytes apart.
pub fn freed_by_dropping<T>(value: T) -> i64 {
    let before = live();
    drop(value);
    before - live()
}

/// The blocks one call asked for and gave back, by size.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Blocks {
    /// Each size asked for with how many blocks of it, ascending by size.
    pub asked: Vec<(usize, u64)>,
    /// Each size given back with how many blocks of it, ascending by size.
    pub given: Vec<(usize, u64)>,
}

impl Blocks {
    /// How many blocks were asked for.
    pub fn asked_blocks(&self) -> u64 {
        self.asked.iter().map(|&(_, blocks)| blocks).sum()
    }

    /// The bytes asked for, over every block.
    pub fn asked_bytes(&self) -> u64 {
        self.asked.iter().map(|&(size, blocks)| size as u64 * blocks).sum()
    }

    /// The blocks asked for as `size×count` terms, ascending by size.
    pub fn asked_text(&self) -> String {
        terms(&self.asked)
    }

    /// The blocks given back as `size×count` terms, ascending by size.
    pub fn given_text(&self) -> String {
        terms(&self.given)
    }
}

/// `size×count` for each term, or `none`.
fn terms(sizes: &[(usize, u64)]) -> String {
    if sizes.is_empty() {
        return "none".to_string();
    }
    sizes.iter().map(|(size, blocks)| format!("{size}×{blocks}")).collect::<Vec<_>>().join(" ")
}

/// Run `f` and return its value beside every block it asked for and gave
/// back on this thread, by size. The table is read after the count is turned
/// off, so the read's own blocks are not in it.
///
/// # Panics
///
/// Panics where `f` asks for blocks of more distinct sizes past the table's
/// bound than it names apiece: a figure that lumped them would read as exact.
pub fn blocks<T>(f: impl FnOnce() -> T) -> (T, Blocks) {
    ASKED.with(|table| table.iter().for_each(|slot| slot.set(0)));
    GIVEN.with(|table| table.iter().for_each(|slot| slot.set(0)));
    WIDE.with(|wide| wide.iter().for_each(|slot| slot.set((0, 0, 0))));
    REST.with(|rest| rest.set((0, 0, 0, 0)));
    SIZING.with(|on| on.set(true));
    let value = f();
    SIZING.with(|on| on.set(false));
    let read = |table: &'static std::thread::LocalKey<[Cell<u32>; SIZED + 1]>| -> Vec<(usize, u64)> {
        table.with(|t| {
            t.iter().enumerate().filter(|(_, slot)| slot.get() > 0).map(|(size, slot)| (size, u64::from(slot.get()))).collect()
        })
    };
    let (mut asked, mut given) = (read(&ASKED), read(&GIVEN));
    let mut wide: Vec<(usize, u32, u32)> = WIDE.with(|wide| wide.iter().map(Cell::get).filter(|&(size, _, _)| size > 0).collect());
    wide.sort_unstable();
    for (size, asks, gives) in wide {
        if asks > 0 {
            asked.push((size, u64::from(asks)));
        }
        if gives > 0 {
            given.push((size, u64::from(gives)));
        }
    }
    let rest = REST.with(Cell::get);
    assert_eq!(rest, (0, 0, 0, 0), "more than {WIDE_SIZES} distinct sizes past {SIZED} bytes: the table names no more apiece");
    (value, Blocks { asked, given })
}
