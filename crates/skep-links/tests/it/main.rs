//! The crate's one integration-test target: every suite below is a module of
//! this binary, not a target of its own, so the gate links these tests once
//! instead of once per file. Nothing but module declarations belongs here.
//!
//! The kernel-backed suites are cut by the part of the surface each
//! exercises: one module per op family — `makelink`, `emit`, `nullify`, and
//! `supersession` for the `[K_sup]` op pair and the graph it builds — one per
//! gate that crosses them — `dedup` at the caller's visibility class,
//! `ownership`, the sole-writer `fences`, the per-slot `budget` — the
//! publish shot's one commit with its correspondence records in
//! `publication` — and
//! `attested` for the commit marker, `recovery` for the hints a checkpoint
//! must rebuild, the typed reads in `reads`, the §G primitives in
//! `discovery`, and in `spanfilade` the coverage index `stab` answers from —
//! that it answers what a scan of the store would, and pays nothing for a link
//! it cannot match. Beside them, `carrier` holds the carrier-type, registry
//! and rejection contracts that need no kernel, `common` the assembled test
//! world every suite shares and every kernel the suites open over it, `heap`
//! the binary's allocator, which counts on each thread the heap bytes it
//! asks for, the bytes it holds live and, where a cell asks, every block by
//! its size, so a cost claim is a number, `store_form` the store's form held
//! by those counts — the blocks a link's slots and an endset's spans ask
//! for, the bytes a link is written as, what a clone and a deposit ask, one
//! allocation for a link's address and one stored copy for a type endset —
//! `places` the form the map holds a link's two ends in, held to the links
//! deposited — every read against the whole links' own answers, each stored
//! end's places against the span index's axes, built and opened, and the
//! bytes a store writes against the whole links' — `measure` the same
//! figures printed for a board of each shape, every cell of it ignored and
//! run by name, and `tidy` the module map `src/lib.rs` declares — that
//! every file of this tree and of `src/` is declared, each module naming
//! only the modules above it, that `emit_core` alone mints a link, and that
//! the slice's test seam compiles only under its feature.

mod common;
mod heap;

mod attested;
mod budget;
mod carrier;
mod dedup;
mod discovery;
mod emit;
mod fences;
mod makelink;
mod measure;
mod nullify;
mod ownership;
mod places;
mod publication;
mod reads;
mod recovery;
mod spanfilade;
mod store_form;
mod supersession;
mod tidy;
