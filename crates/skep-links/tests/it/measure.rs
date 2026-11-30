//! What the link store keeps live and writes, measured through a kernel:
//! the bytes its map and each hint set give back when dropped, the blocks a
//! link's slots and an endset's spans ask for, how many copies of a link's
//! address and of a type endset it holds, what a clone and a deposit ask of
//! the heap, and the bytes of a board's journal and first checkpoint.
//!
//! Every cell here is `#[ignore]`d and asserts no figure: each is printed,
//! one `measure:` line a row, for a reader to set beside another build's.
//! One cell takes times, `startup` — an open from a board's checkpoint and
//! a replay of its journal — and a time is a fact of the machine it was
//! taken on, printed and never judged; every other figure is a count. The
//! cells are run by name, one thread, in the release profile:
//!
//! ```text
//! SKEP_MEASURE_BOARDS=P:1000,P:10000,P:50000,T:1000,T:10000,T:50000,K:10000,S:10000,N:10000 \
//! SKEP_MEASURE_STORES=1000,10000,50000 SKEP_MEASURE_KEEP=/tmp/kept SKEP_MEASURE_REPEATS=5 \
//!     cargo test --release -p skep-links --test it measure:: -- --ignored --nocapture --test-threads=1
//! ```
//!
//! A run that names no board measures the two smallest and one store of a
//! thousand links, which is what the gate's run of the ignored partition
//! does: the cells then only show that they still build their boards and
//! read them, and a run that names no repeats takes each time once. Where
//! `SKEP_MEASURE_KEEP` names a directory, each board's first
//! checkpoint and the `links` section of it are kept there, for a byte
//! comparison with another build's. The bytes are the counting allocator's
//! (`heap`), each thread's own, so a cell's figures are its own whatever runs
//! beside it.
//!
//! A board is a number of documents of 256 bytes each and a number of links
//! homed in the first, every link of one of five shapes ([`Shape`]). The
//! boards' links are named here as values too ([`board_links`]), so a suite
//! that holds a figure by count folds a board's links without a kernel; the
//! cells that hold those figures hold the two to one `links` section.

use std::any::Any;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bincode::Options;
use skep_address::{Address, Span, Tumbler};
use skep_arrangement::{AsOf, Deposit, M5State, Vstream};
use skep_content::{ContentStore, Val};
use skep_kernel::{
    BurnedSeqPolicy, CheckpointPolicy, Durability, Kernel, KernelConfig, Reclaim, SaltSource, WorldState,
};
use skep_links::{enc, Caller, Endset, HasLinks, HeldForm, Link, LinkRec, LinkState, Pattern, SlotArg, View, FROM};
use tempfile::tempdir;

use crate::common::*;
use crate::heap::{blocks, freed_by_dropping, kept, requested, Blocks};

// ───────────────────────────── the boards ─────────────────────────────

/// The shape of every link on a board.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    /// A passage link: `from` 16 positions of a document's text, `to` one
    /// document, typed one of eight ways.
    P,
    /// A link of one path: `from` 40 positions, `to` one document, one type.
    N,
    /// A link of many targets: `from` empty, `to` 64 documents, one type.
    K,
    /// A link naming links: `from` 80 positions, `to` the 16 links written
    /// just before it, one type.
    S,
    /// Commits of eighteen links: sixteen of an empty `from` and thirteen
    /// documents, one of [`Shape::N`]'s shape, and one of 80 positions
    /// naming the sixteen; three types.
    T,
}

impl Shape {
    /// The shape `letter` names.
    fn named(letter: &str) -> Shape {
        match letter {
            "P" => Shape::P,
            "N" => Shape::N,
            "K" => Shape::K,
            "S" => Shape::S,
            "T" => Shape::T,
            other => panic!("no shape {other:?}: one of P, N, K, S, T"),
        }
    }
}

/// The documents a board of `links` links holds.
pub(crate) fn documents_for(links: u32) -> u32 {
    match links {
        1_000 => 100,
        10_000 => 4_300,
        50_000 => 19_000,
        other => (other / 10).max(64),
    }
}

/// A type address of ten components under the format's ghost document,
/// used as a number only: no registration names it.
fn deep_type(rest: [u32; 2]) -> Address {
    a(&[1, 1, 0, 1, 0, 1, 0, 3, rest[0], rest[1]])
}

/// The genesis world of a board of `documents` documents.
pub(crate) fn board_world(documents: u32) -> World {
    World {
        m3: many_documents(documents),
        content: ContentStore::default(),
        m5: M5State::genesis(),
        links: LinkState::genesis(),
    }
}

/// Writes `document`'s 256 bytes: every byte value once, from `a` up and
/// around, as one insert.
fn seed(k: &Kernel<World>, document: &Address) {
    let values: Vec<Val> = (0..=255u8).map(|i| Val::new(vec![b'a'.wrapping_add(i)])).collect();
    Vstream::new(k)
        .insert(Caller::System, document, vp(1, 1), values, Deposit::Undeclared, AsOf::Typed(k.current_seq()))
        .expect("a document's text is inserted");
}

/// Writes a board: `documents` documents of 256 bytes, then `links` links of
/// `shape`, every one homed in the first document. Answers the links
/// written, which for [`Shape::T`] is the whole commits of eighteen that fit.
pub(crate) fn write_board(k: &Kernel<World>, shape: Shape, links: u32, documents: u32) -> u64 {
    for d in 1..=documents {
        seed(k, &doc(d));
    }
    let w = writer(k);
    let deposit = |from: SlotArg, to: SlotArg, ty: &Address| -> Address {
        w.makelink(P1, &doc1(), from, to, SlotArg::Addrs(vec![ty.clone()])).expect("an open-surface deposit").0
    };
    let d = u64::from(documents);
    let cited = |k: u64| doc(1 + (k % d) as u32);
    let next = |k: u64| doc(1 + ((k + 1) % d) as u32);
    let text = |k: u64, positions: u32| SlotArg::Resolve(vec![spec(&cited(k), 1, 1, positions)]);
    let mut written = 0u64;
    match shape {
        Shape::P => {
            for i in 0..u64::from(links) {
                deposit(text(i, 16), SlotArg::Addrs(vec![next(i)]), &unregistered_ta(1 + (i % 8) as u32));
                written += 1;
            }
        }
        Shape::N => {
            let ty = deep_type([27, 1]);
            for i in 0..u64::from(links) {
                deposit(text(i, 40), SlotArg::Addrs(vec![next(i)]), &ty);
                written += 1;
            }
        }
        Shape::K => {
            let ty = deep_type([31, 2]);
            for i in 0..u64::from(links) {
                let to: Vec<Address> = (0..64u64).map(|j| doc(1 + ((64 * i + j) % d) as u32)).collect();
                deposit(SlotArg::Addrs(vec![]), SlotArg::Addrs(to), &ty);
                written += 1;
            }
        }
        Shape::S => {
            let ty = deep_type([31, 1]);
            let mut recent: Vec<Address> = Vec::new();
            for i in 0..u64::from(links) {
                let to = recent[recent.len().saturating_sub(16)..].to_vec();
                recent.push(deposit(text(i, 80), SlotArg::Addrs(to), &ty));
                written += 1;
            }
        }
        Shape::T => {
            let (piece, path, snapshot) = (deep_type([31, 2]), deep_type([27, 1]), deep_type([31, 1]));
            let mut named = 0u64;
            for _ in 0..u64::from(links) / 18 {
                let mut pieces = Vec::with_capacity(16);
                for _ in 0..16 {
                    let to: Vec<Address> = (0..13)
                        .map(|_| {
                            named += 1;
                            doc(1 + ((named - 1) % d) as u32)
                        })
                        .collect();
                    pieces.push(deposit(SlotArg::Addrs(vec![]), SlotArg::Addrs(to), &piece));
                    written += 1;
                }
                deposit(text(written, 40), SlotArg::Addrs(vec![next(written)]), &path);
                written += 1;
                deposit(text(written, 80), SlotArg::Addrs(pieces), &snapshot);
                written += 1;
            }
        }
    }
    written
}

/// The first `positions` positions of `document`'s text, as the one span a
/// link's slot holds for them: the document's content elements `1` up to,
/// and not including, `1 + positions`.
fn text_span(document: &Address, positions: u32) -> Span {
    let element = |ordinal: u32| {
        let mut components: Vec<u32> =
            document.tumbler().iter().map(|c| u32::try_from(c).expect("a small component")).collect();
        components.extend([0, 1, ordinal]);
        a(&components)
    };
    Span::from_endpoints(element(1).tumbler().clone(), element(1 + positions).tumbler()).expect("a document's leading text")
}

/// The links [`write_board`] deposits, as values: each link's address and
/// the link the store holds there, in the order they are written.
///
/// It names what the kernel's writes come to — a slot of text resolved to
/// its one span, a slot of addresses encoded — so a suite can fold a
/// board's links without a kernel, and the board cells hold the two to one
/// `links` section.
pub(crate) fn board_links(shape: Shape, links: u32, documents: u32) -> Vec<(Address, Link)> {
    let d = u64::from(documents);
    let cited = |k: u64| doc(1 + (k % d) as u32);
    let next = |k: u64| doc(1 + ((k + 1) % d) as u32);
    let text = |k: u64, positions: u32| Endset::from_spans([text_span(&cited(k), positions)]);
    let one = |ty: &Address| enc([ty]);
    let mut out: Vec<(Address, Link)> = Vec::with_capacity(links as usize);
    let mut deposit = |from: Endset, to: Endset, ty: Endset| -> Address {
        let at = la(u32::try_from(out.len()).expect("a board's links fit a word") + 1);
        out.push((at.clone(), Link::triple(from, to, ty)));
        at
    };
    match shape {
        Shape::P => {
            for i in 0..u64::from(links) {
                deposit(text(i, 16), one(&next(i)), one(&unregistered_ta(1 + (i % 8) as u32)));
            }
        }
        Shape::N => {
            let ty = one(&deep_type([27, 1]));
            for i in 0..u64::from(links) {
                deposit(text(i, 40), one(&next(i)), ty.clone());
            }
        }
        Shape::K => {
            let ty = one(&deep_type([31, 2]));
            for i in 0..u64::from(links) {
                let to: Vec<Address> = (0..64u64).map(|j| doc(1 + ((64 * i + j) % d) as u32)).collect();
                deposit(Endset::empty(), enc(&to), ty.clone());
            }
        }
        Shape::S => {
            let ty = one(&deep_type([31, 1]));
            let mut recent: Vec<Address> = Vec::new();
            for i in 0..u64::from(links) {
                let to = enc(&recent[recent.len().saturating_sub(16)..]);
                recent.push(deposit(text(i, 80), to, ty.clone()));
            }
        }
        Shape::T => {
            let (piece, path, snapshot) = (one(&deep_type([31, 2])), one(&deep_type([27, 1])), one(&deep_type([31, 1])));
            let (mut named, mut written) = (0u64, 0u64);
            for _ in 0..u64::from(links) / 18 {
                let mut pieces = Vec::with_capacity(16);
                for _ in 0..16 {
                    let to: Vec<Address> = (0..13)
                        .map(|_| {
                            named += 1;
                            doc(1 + ((named - 1) % d) as u32)
                        })
                        .collect();
                    pieces.push(deposit(Endset::empty(), enc(&to), piece.clone()));
                    written += 1;
                }
                deposit(text(written, 40), one(&next(written)), path.clone());
                written += 1;
                deposit(text(written, 80), enc(&pieces), snapshot.clone());
                written += 1;
            }
        }
    }
    out
}

/// The slice a fold of `links` leaves: each deposited in turn, from genesis.
pub(crate) fn folded(links: &[(Address, Link)]) -> LinkState {
    links.iter().fold(LinkState::genesis(), |state, (at, value)| state.apply_link(&deposit_record(at, value)))
}

/// The codec a checkpoint's body and a journal's records are written under,
/// spelled as the kernel spells it.
pub(crate) fn codec() -> impl Options + Copy {
    bincode::DefaultOptions::new().with_fixint_encoding().with_little_endian().with_no_limit().reject_trailing_bytes()
}

/// The `links` section of a checkpoint's body: the slice as the codec
/// writes it.
pub(crate) fn links_section(links: &LinkState) -> Vec<u8> {
    codec().serialize(links).expect("the slice encodes")
}

/// FNV-1a over `bytes`, 64 bits: a digest a reader can set beside another
/// build's.
pub(crate) fn digest(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3))
}

/// A journaled kernel's configuration over `dir`, checkpointing only when
/// asked.
pub(crate) fn journaled_at(dir: &Path) -> KernelConfig {
    KernelConfig {
        durability: Durability::Fsync {
            journal_path: dir.to_path_buf(),
            retain_checkpoints: 1,
            reclaim: Reclaim::BelowOldestRetained,
            burned_seq: BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        },
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    }
}

/// The files of `dir` whose names start with `prefix`, with their lengths.
fn files_named(dir: &Path, prefix: &str) -> Vec<(PathBuf, u64)> {
    let mut found: Vec<(PathBuf, u64)> = std::fs::read_dir(dir)
        .expect("the board's directory lists")
        .map(|entry| entry.expect("an entry"))
        .filter(|entry| entry.file_name().to_str().is_some_and(|name| name.starts_with(prefix) && !name.ends_with(".tmp")))
        .map(|entry| (entry.path(), entry.metadata().expect("a length").len()))
        .collect();
    found.sort();
    found
}

// ───────────────────────────── the rows ─────────────────────────────

/// One printed row: a cell's figures as `key=value` terms.
struct Row(String);

impl Row {
    fn of(what: &str) -> Row {
        Row(format!("measure: {what}:"))
    }
    fn n(mut self, key: &str, value: impl std::fmt::Display) -> Row {
        self.0.push_str(&format!(" {key}={value}"));
        self
    }
    fn say(self) {
        eprintln!("{}", self.0);
    }
}

/// `SKEP_MEASURE_<name>`, split at commas; `default` where it is unset.
fn named(name: &str, default: &str) -> Vec<String> {
    std::env::var(format!("SKEP_MEASURE_{name}"))
        .unwrap_or_else(|_| default.to_string())
        .split(',')
        .map(str::trim)
        .filter(|term| !term.is_empty())
        .map(str::to_string)
        .collect()
}

// ───────────────────────────── one store, measured ─────────────────────────────

/// One slot's axes as the span index holds them: how many, their distinct
/// values, and the distinct places they stand.
type AxesOfASlot = (u64, HashSet<Vec<String>>, HashSet<usize>);

/// What a store of links holds, counted and then dropped part by part.
///
/// The world is the only holder of its slices when it is handed over, so
/// what each part gives back is what it alone was holding as the parts are
/// dropped in turn, the map first.
fn measure_store(world: World, board: &str, arm: &str) {
    let World { m3, content, m5, links } = world;
    drop((content, m5));
    let addresses: Vec<Address> = links.match_links(&[], View::Audit).into_iter().collect();
    let held = addresses.len() as u64;
    let per = |bytes: i64| format!("{:.1}", bytes as f64 / held.max(1) as f64);

    // The store reads back: one digest over every link's address and spans.
    let mut read_back = Vec::new();
    let mut spans = 0u64;
    let mut by_count: [BTreeMap<usize, u64>; 3] = Default::default();
    for at in &addresses {
        let link = links.readlink(at).expect("a matched address reads");
        read_back.extend_from_slice(at.to_string().as_bytes());
        for (slot, endset) in link.slots().enumerate() {
            read_back.push(b'|');
            *by_count[slot.min(2)].entry(endset.len()).or_insert(0) += 1;
            for span in endset.spans() {
                spans += 1;
                read_back.extend_from_slice(format!("{}+{},", span.start(), span.width()).as_bytes());
            }
        }
    }
    let counts = |slot: usize| by_count[slot].iter().map(|(spans, endsets)| format!("{spans}:{endsets}")).collect::<Vec<_>>().join("/");
    Row::of(&format!("{board} {arm} store"))
        .n("links", held)
        .n("spans", spans)
        .n("from_endsets_by_spans", counts(0))
        .n("to_endsets_by_spans", counts(1))
        .n("type_endsets_by_spans", counts(2))
        .n("read_back_digest", format!("{:016x}", digest(&read_back)))
        .say();
    drop(read_back);

    // A link's address: every copy the slice holds, by the structure holding
    // it, and how many allocations they are.
    let link_set: HashSet<&Tumbler> = addresses.iter().map(Address::tumbler).collect();
    let mut holders: BTreeMap<&'static str, (u64, HashSet<usize>)> = BTreeMap::new();
    let mut every: HashSet<usize> = HashSet::new();
    links.each_held_address(&mut |holder, address| {
        assert!(link_set.contains(address), "{holder} holds {address}, which is no link of the store");
        let at = std::ptr::from_ref(address) as usize;
        let (entries, distinct) = holders.entry(holder).or_default();
        *entries += 1;
        distinct.insert(at);
        every.insert(at);
    });
    let in_m3 = addresses.iter().filter(|at| m3.minted_at(at).is_some()).count() as u64;
    let mut row = Row::of(&format!("{board} {arm} address")).n("links", held);
    for (holder, (entries, distinct)) in &holders {
        row = row.n(&format!("{holder}.entries"), entries).n(&format!("{holder}.allocations"), distinct.len());
    }
    let one = addresses.first().map(|at| at.tumbler().clone());
    let (copy, shared_copy) = one.as_ref().map_or((0, 0), |t| (kept(|| t.clone()).1, kept(|| Arc::new(t.clone())).1));
    let apart = every.len() as i64 - held as i64;
    row.n("allocations", every.len())
        .n("allocations_a_link", format!("{:.2}", every.len() as f64 / held.max(1) as f64))
        .n("position_map_entries", in_m3)
        .n("copies_a_link_with_the_position_map", format!("{:.2}", (every.len() as u64 + in_m3) as f64 / held.max(1) as f64))
        .n("a_copy_bytes", copy)
        .n("a_shared_copy_bytes", shared_copy)
        .n("allocations_past_one_a_link", apart)
        .say();
    drop((holders, every, link_set));

    // The type endsets: how many the links hold, how many distinct values,
    // how many distinct storages, and what the repeats hold.
    let mut values: HashMap<&Endset, i64> = HashMap::new();
    let mut storages: HashMap<usize, i64> = HashMap::new();
    let mut held_bytes = 0i64;
    for at in &addresses {
        let ty = links.readlink(at).expect("a matched address reads").type_slot();
        let copy = *values.entry(ty).or_insert_with(|| kept(|| Endset::from_spans(ty.spans().cloned())).1);
        held_bytes += copy;
        if let Some(first) = ty.spans().next() {
            storages.insert(std::ptr::from_ref(first) as usize, copy);
        }
    }
    let stored: i64 = storages.values().sum();
    let copies: Vec<String> = {
        let mut sizes: Vec<i64> = values.values().copied().collect();
        sizes.sort_unstable();
        sizes.dedup();
        sizes.iter().map(i64::to_string).collect()
    };
    Row::of(&format!("{board} {arm} type-endsets"))
        .n("held", held)
        .n("distinct_by_value", values.len())
        .n("distinct_by_storage", storages.len())
        .n("a_copy_bytes", copies.join("/"))
        .n("bytes_if_each_link_held_its_own", held_bytes)
        .n("bytes_in_the_distinct_storages", stored)
        .n("repeated_bytes", stored - values.values().sum::<i64>())
        .say();
    drop((values, storages));

    // The axes the span index holds: how many, how many distinct by value,
    // and how many distinct allocations, a slot at a time.
    let mut axes: BTreeMap<usize, AxesOfASlot> = BTreeMap::new();
    links.each_held_axis(&mut |slot, axis| {
        let (held, values, places) = axes.entry(slot).or_default();
        *held += 1;
        values.insert(axis.iter().map(ToString::to_string).collect());
        places.insert(axis.as_ptr() as usize);
    });
    let mut row = Row::of(&format!("{board} {arm} axes"));
    for (slot, (held, values, places)) in &axes {
        row = row
            .n(&format!("slot{slot}.held"), held)
            .n(&format!("slot{slot}.distinct_by_value"), values.len())
            .n(&format!("slot{slot}.distinct_by_pointer"), places.len());
    }
    row.n("held", axes.values().map(|(held, _, _)| held).sum::<u64>()).say();

    // The stored ends: how many the map holds as places and how many whole,
    // the spans of each, and where the places' axes stand — each at an
    // allocation its slot's index holds, or apart from it.
    let (mut placed, mut whole, mut empty) = ([0u64; 2], [0u64; 2], 0u64);
    let mut stand: HashSet<usize> = HashSet::new();
    let mut apart = 0u64;
    links.each_held_end(&mut |_, slot, form| match form {
        HeldForm::Places(places) => {
            placed = [placed[0] + 1, placed[1] + places.len() as u64];
            empty += u64::from(places.is_empty());
            for (axis, _, _) in places {
                let at = axis.as_ptr() as usize;
                stand.insert(at);
                apart += u64::from(!axes.get(&slot).is_some_and(|(_, _, held)| held.contains(&at)));
            }
        }
        HeldForm::Whole(endset) => whole = [whole[0] + 1, whole[1] + endset.len() as u64],
    });
    Row::of(&format!("{board} {arm} ends"))
        .n("held_as_places", placed[0])
        .n("of_them_of_no_span", empty)
        .n("places", placed[1])
        .n("held_whole", whole[0])
        .n("whole_spans", whole[1])
        .n("place_axes_distinct_by_pointer", stand.len())
        .n("places_on_an_axis_the_index_does_not_hold", apart)
        .say();
    drop((axes, stand));
    drop(addresses);
    drop(m3);

    // The DROPs: the map, then each hint set, in the order the slice hands
    // its parts over.
    let parts: Vec<(&'static str, usize, Box<dyn Any>)> = links.into_parts();
    let mut by_set: BTreeMap<&'static str, i64> = BTreeMap::new();
    let mut order: Vec<&'static str> = Vec::new();
    for (name, _slot, part) in parts {
        let boxed = std::mem::size_of_val(&*part) as i64;
        let freed = freed_by_dropping(part) - boxed;
        if !by_set.contains_key(name) {
            order.push(name);
        }
        *by_set.entry(name).or_insert(0) += freed;
    }
    let map = by_set.get("links").copied().unwrap_or(0);
    let hints: i64 = by_set.iter().filter(|(name, _)| **name != "links").map(|(_, freed)| *freed).sum();
    Row::of(&format!("{board} {arm} drop"))
        .n("links", held)
        .n("map_bytes", map)
        .n("map_a_link", per(map))
        .n("hints_bytes", hints)
        .n("hints_a_link", per(hints))
        .n("both_a_link", per(map + hints))
        .say();
    let mut row = Row::of(&format!("{board} {arm} drop-by-set-a-link"));
    for name in order {
        row = row.n(name, per(by_set[name]));
    }
    row.say();
}

/// One board, written through a journaled kernel, measured as the live fold
/// left it and again as an open makes it from its first checkpoint.
fn measure_board(shape: Shape, links: u32, name: &str, keep: Option<&Path>) {
    let documents = documents_for(links);
    let dir = tempdir().expect("a directory for the board");
    let k = Kernel::<World>::open(journaled_at(dir.path()), board_world(documents)).expect("the board opens");
    let written = write_board(&k, shape, links, documents);
    let segments = files_named(dir.path(), "seg-");
    let journal: u64 = segments.iter().map(|(_, bytes)| bytes).sum();
    // The journal as it stands before the checkpoint, which reclaims its
    // closed segments: every segment's bytes, in order.
    let journaled: Vec<u8> = segments.iter().flat_map(|(segment, _)| std::fs::read(segment).expect("a segment reads")).collect();
    assert_eq!(journaled.len() as u64, journal, "the segments read are the journal");
    let at = k.checkpoint().expect("the board's first checkpoint");
    let checkpoints = files_named(dir.path(), "checkpoint.");
    assert_eq!(checkpoints.len(), 1, "one checkpoint stands after the first");
    let file = std::fs::read(&checkpoints[0].0).expect("the checkpoint reads");
    let snap = k.snapshot();
    let section = links_section(snap.world().links());
    assert!(file.ends_with(&section), "the checkpoint's body ends with the links section as the codec writes it");
    Row::of(&format!("{name} written"))
        .n("links", written)
        .n("documents", documents)
        .n("journal_segments", segments.len())
        .n("journal_bytes", journal)
        .n("journal_digest", format!("{:016x}", digest(&journaled)))
        .n("checkpoint_at", at.0)
        .n("checkpoint_bytes", file.len())
        .n("checkpoint_digest", format!("{:016x}", digest(&file)))
        .n("links_section_bytes", section.len())
        .n("links_section_digest", format!("{:016x}", digest(&section)))
        .say();
    if let Some(keep) = keep {
        std::fs::create_dir_all(keep).expect("the directory to keep the boards' bytes in");
        std::fs::write(keep.join(format!("{name}.checkpoint")), &file).expect("the checkpoint is kept");
        std::fs::write(keep.join(format!("{name}.links-section")), &section).expect("the links section is kept");
        std::fs::write(keep.join(format!("{name}.journal")), &journaled).expect("the journal is kept");
    }
    drop((file, section, journaled));
    // BUILT: the world the only holder of its slices.
    let world: World = snap.world().clone();
    drop(snap);
    drop(k);
    measure_store(world, name, "BUILT");
    // OPENED: the kernel's own open over the directory, from the checkpoint.
    let k = Kernel::<World>::open(journaled_at(dir.path()), board_world(documents)).expect("the board opens again");
    let snap = k.snapshot();
    assert_eq!(k.current_seq(), at, "the open stands at the checkpoint");
    let world: World = snap.world().clone();
    drop(snap);
    drop(k);
    measure_store(world, name, "OPENED");
}

/// The boards named, each BUILT and OPENED: the map's and each hint set's
/// bytes a link, the copies of a link's address, the type endsets, and the
/// journal's and the checkpoint's bytes.
#[test]
#[ignore = "a measurement, run by name"]
fn boards() {
    let keep = std::env::var_os("SKEP_MEASURE_KEEP").map(PathBuf::from);
    for board in named("BOARDS", "P:1000,T:1000") {
        let (shape, links) = board.split_once(':').unwrap_or_else(|| panic!("a board is SHAPE:LINKS, not {board:?}"));
        let links: u32 = links.parse().unwrap_or_else(|_| panic!("a board's links are a number, not {links:?}"));
        measure_board(Shape::named(shape), links, &format!("L-{shape}-{links}"), keep.as_deref());
    }
}

// ───────────────────────────── the written forms ─────────────────────────────

/// A journal's frames, told apart: its headers, its commit markers and each
/// kind of record, and every record's own bytes.
struct Frames {
    /// The frames met, and so the frame headers: twelve bytes each.
    frames: u64,
    /// The commit markers met, and their payloads' bytes.
    markers: (u64, u64),
    /// Each record kind's records and their payloads' bytes: the record's
    /// own bytes and what the frame wraps round them.
    kinds: BTreeMap<u32, (u64, u64)>,
    /// Every record's own bytes, in journal order.
    records: Vec<Vec<u8>>,
}

/// The bytes of a frame's header: its sync word, its length and its
/// checksum.
const FRAME_HEADER: usize = 12;

/// What a record's frame wraps round the record's own bytes: the payload's
/// kind, the record's position, its transaction and its length.
const RECORD_WRAP: usize = 28;

/// The bytes of a checkpoint's header, ahead of its body.
const CHECKPOINT_HEADER: usize = 88;

/// The name of the record kind the world's record writes as `index`.
fn kind_name(index: u32) -> &'static str {
    ["Namespace", "Content", "Arrangement", "Links", "ContentStretch"].get(index as usize).copied().unwrap_or("another")
}

/// Reads the journal `segments` hold, frame by frame.
fn frames_of(segments: &[(PathBuf, u64)]) -> Frames {
    let word = |bytes: &[u8]| u32::from_le_bytes(bytes[..4].try_into().expect("four bytes"));
    let mut frames = Frames { frames: 0, markers: (0, 0), kinds: BTreeMap::new(), records: Vec::new() };
    for (segment, _) in segments {
        let bytes = std::fs::read(segment).expect("a segment reads");
        let mut at = 0;
        while at < bytes.len() {
            let payload = word(&bytes[at + 4..]) as usize;
            let (from, to) = (at + FRAME_HEADER, at + FRAME_HEADER + payload);
            frames.frames += 1;
            if word(&bytes[from..]) == 0 {
                let record = &bytes[from + RECORD_WRAP..to];
                let kind = frames.kinds.entry(word(record)).or_insert((0, 0));
                *kind = (kind.0 + 1, kind.1 + payload as u64);
                frames.records.push(record.to_vec());
            } else {
                frames.markers = (frames.markers.0 + 1, frames.markers.1 + payload as u64);
            }
            at = to;
        }
    }
    frames
}

/// A board of `shape` written into `dir`: its journal's segments as they
/// stood before the first checkpoint, each copied into `journal` and named
/// there, since the checkpoint reclaims the closed ones from `dir`; then
/// that checkpoint's position and its file.
fn board_in(dir: &Path, journal: &Path, shape: Shape, links: u32) -> (u64, Vec<(PathBuf, u64)>, skep_kernel::Seq, Vec<u8>) {
    let documents = documents_for(links);
    let k = Kernel::<World>::open(journaled_at(dir), board_world(documents)).expect("the board opens");
    let written = write_board(&k, shape, links, documents);
    let segments: Vec<(PathBuf, u64)> = files_named(dir, "seg-")
        .into_iter()
        .map(|(segment, bytes)| {
            let copy = journal.join(segment.file_name().expect("a segment's name"));
            std::fs::copy(&segment, &copy).expect("a segment copies");
            (copy, bytes)
        })
        .collect();
    let at = k.checkpoint().expect("the board's first checkpoint");
    let checkpoints = files_named(dir, "checkpoint.");
    assert_eq!(checkpoints.len(), 1, "one checkpoint stands after the first");
    let file = std::fs::read(&checkpoints[0].0).expect("the checkpoint reads");
    (written, segments, at, file)
}

/// The boards `SKEP_MEASURE_BOARDS` names, each as a shape and its links.
fn named_boards() -> Vec<(Shape, u32, String)> {
    named("BOARDS", "P:1000,T:1000")
        .into_iter()
        .map(|board| {
            let (shape, links) = board.split_once(':').unwrap_or_else(|| panic!("a board is SHAPE:LINKS, not {board:?}"));
            let links: u32 = links.parse().unwrap_or_else(|_| panic!("a board's links are a number, not {links:?}"));
            (Shape::named(shape), links, format!("L-{shape}-{links}"))
        })
        .collect()
}

/// Says a board as it is written and as a decode reads it: the journal's
/// bytes by frame header, commit marker and record kind; the first
/// checkpoint's bytes by section; and what one decode of that checkpoint's
/// body and one decode of every record read and ask of the heap.
fn say_written_forms(name: &str, written: u64, segments: &[(PathBuf, u64)], file: &[u8]) {
    {
        // The journal, as it stood before the checkpoint.
        let journal: u64 = segments.iter().map(|(_, bytes)| bytes).sum();
        let frames = frames_of(segments);
        let record_payloads: u64 = frames.kinds.values().map(|(_, bytes)| bytes).sum();
        assert_eq!(frames.frames * FRAME_HEADER as u64 + frames.markers.1 + record_payloads, journal, "the frames are the journal");
        let mut row = Row::of(&format!("{name} journal"))
            .n("links", written)
            .n("bytes", journal)
            .n("frame_headers", frames.frames * FRAME_HEADER as u64)
            .n("commit_markers", frames.markers.1)
            .n("commits", frames.markers.0);
        for (kind, (records, bytes)) in &frames.kinds {
            row = row.n(&format!("{}.records", kind_name(*kind)), records).n(&format!("{}.bytes", kind_name(*kind)), bytes);
        }
        row.say();
        // The checkpoint, by section: the world's four slices in order.
        let body = &file[CHECKPOINT_HEADER..];
        let world: World = codec().deserialize(body).expect("the body decodes");
        let size = |section: bincode::Result<u64>| section.expect("a section's size");
        let (namespace, content, arrangement, links_section) = (
            size(codec().serialized_size(&world.m3)),
            size(codec().serialized_size(&world.content)),
            size(codec().serialized_size(&world.m5)),
            size(codec().serialized_size(&world.links)),
        );
        assert_eq!(namespace + content + arrangement + links_section, body.len() as u64, "the sections are the body");
        Row::of(&format!("{name} checkpoint"))
            .n("file", file.len())
            .n("body", body.len())
            .n("namespace", namespace)
            .n("content", content)
            .n("arrangement", arrangement)
            .n("links", links_section)
            .say();
        drop(world);
        // One decode of the body, and one of every record.
        let (world, requests, asked) = requested(|| codec().deserialize::<World>(body).expect("the body decodes"));
        Row::of(&format!("{name} decode of the checkpoint body"))
            .n("bytes_read", body.len())
            .n("heap_requests", requests)
            .n("heap_bytes_asked", asked)
            .say();
        drop(world);
        let read: u64 = frames.records.iter().map(|record| record.len() as u64).sum();
        let (decoded, requests, asked) =
            requested(|| frames.records.iter().fold(0usize, |decoded, record| {
                drop(codec().deserialize::<Record>(record).expect("a record decodes"));
                decoded + 1
            }));
        Row::of(&format!("{name} decode of every record"))
            .n("records", decoded)
            .n("bytes_read", read)
            .n("heap_requests", requests)
            .n("heap_bytes_asked", asked)
            .say();
    }
}

/// The boards named, each as it is written and as a decode reads it
/// ([`say_written_forms`]).
#[test]
#[ignore = "a measurement, run by name"]
fn written_forms() {
    for (shape, links, name) in named_boards() {
        let (dir, journal) = (tempdir().expect("a directory for the board"), tempdir().expect("a directory for its journal alone"));
        let (written, segments, _, file) = board_in(dir.path(), journal.path(), shape, links);
        say_written_forms(&name, written, &segments, &file);
    }
}

// ───────────────────────────── the start-up times ─────────────────────────────

/// How many times each timed figure is taken: `SKEP_MEASURE_REPEATS`, and
/// once where it is unset.
fn repeats() -> usize {
    std::env::var("SKEP_MEASURE_REPEATS").ok().and_then(|said| said.parse().ok()).filter(|&n| n >= 1).unwrap_or(1)
}

/// The median, the least and the most of `times`.
fn spread_of(mut times: Vec<Duration>) -> (Duration, Duration, Duration) {
    times.sort();
    (times[times.len() / 2], times[0], times[times.len() - 1])
}

/// Runs `f` once unmeasured and then [`repeats`] times, and says the time
/// each took: every repeat, the median, the least and the most.
fn timed<T>(what: &str, mut f: impl FnMut() -> T) {
    drop(f());
    let times: Vec<Duration> = (0..repeats())
        .map(|_| {
            let start = Instant::now();
            let value = f();
            let took = start.elapsed();
            drop(value);
            took
        })
        .collect();
    let each: Vec<String> = times.iter().map(|took| format!("{took:?}")).collect();
    let (median, least, most) = spread_of(times);
    eprintln!("measure: {what}: median {median:?} (min {least:?}, max {most:?}; {} taken after one unmeasured: {})", repeats(), each.join(" "));
}

/// The boards named, each opened and each replayed, timed, after its
/// written forms are said ([`say_written_forms`]): one board built serves
/// both.
///
/// The open is the kernel's own over the board's directory, from its first
/// checkpoint: the file read, its body decoded, the derived state rebuilt.
/// Beside it, the body's decode alone and the rebuild alone, off the same
/// file. The replay is the kernel's open over the board's journal as it
/// stood before that checkpoint, with no checkpoint to read: every record
/// decoded and folded from the genesis world. A time is a fact of the
/// machine it was taken on, printed and never judged.
#[test]
#[ignore = "a measurement: times printed, nothing judged"]
fn startup() {
    for (shape, links, name) in named_boards() {
        let documents = documents_for(links);
        let (dir, journal) = (tempdir().expect("a directory for the board"), tempdir().expect("a directory for its journal alone"));
        let (written, segments, at, file) = board_in(dir.path(), journal.path(), shape, links);
        say_written_forms(&name, written, &segments, &file);
        let body = &file[CHECKPOINT_HEADER..];
        timed(&format!("{name} an open from the first checkpoint"), || {
            let k = Kernel::<World>::open(journaled_at(dir.path()), board_world(documents)).expect("the board opens again");
            assert_eq!(k.current_seq(), at, "the open stands at the checkpoint");
            k
        });
        timed(&format!("{name} the checkpoint body's decode alone"), || codec().deserialize::<World>(body).expect("the body decodes"));
        let decoded: World = codec().deserialize(body).expect("the body decodes");
        timed(&format!("{name} the derived state's rebuild alone"), || decoded.clone().rebuild_derived().expect("the world rebuilds"));
        drop(decoded);
        timed(&format!("{name} a replay from genesis, no checkpoint read"), || {
            let k = Kernel::<World>::open(journaled_at(journal.path()), board_world(documents)).expect("the journal replays");
            assert_eq!(k.current_seq(), at, "the replay stands where the checkpoint was taken");
            k
        });
    }
}

// ───────────────────────────── the units ─────────────────────────────

/// `spans` spans, each a document's own unit span.
pub(crate) fn document_spans(spans: usize) -> Vec<Span> {
    (0..spans).map(|i| skep_address::subtree_of(doc(i as u32 + 2).tumbler())).collect()
}

/// A passage link's three endsets: 16 positions of doc1's text, one
/// document, one type of eight components.
pub(crate) fn passage_slots() -> (Endset, Endset, Endset) {
    (Endset::from_spans([iext(1, 17)]), enc([&doc(2)]), enc([&unregistered_ta(1)]))
}

/// One block row: what building a value asked for, what it holds of that
/// (`holds` elements of `each` bytes), and so what it reserves.
fn block_row(what: &str, sized: &Blocks, holds: usize, each: usize) {
    let held = (holds * each) as u64;
    let asked = sized.asked_bytes();
    Row::of(&format!("blocks {what}"))
        .n("asked", sized.asked_text())
        .n("asked_blocks", sized.asked_blocks())
        .n("asked_bytes", asked)
        .n("given_back", sized.given_text())
        .n("held_bytes", held)
        .n("reserved_and_headers", asked as i64 - held as i64)
        .say();
}

/// The sizes of the carrier types, and the blocks a link's slots and an
/// endset's spans ask for.
#[test]
#[ignore = "a measurement, run by name"]
fn sizes_and_blocks() {
    Row::of("size_of")
        .n("Span", std::mem::size_of::<Span>())
        .n("Endset", std::mem::size_of::<Endset>())
        .n("Link", std::mem::size_of::<Link>())
        .n("Spans", std::mem::size_of::<skep_links::Spans<'_>>())
        .n("IntoSpans", std::mem::size_of::<skep_links::IntoSpans>())
        .n("Tumbler", std::mem::size_of::<Tumbler>())
        .n("Address", std::mem::size_of::<Address>())
        .say();
    let mut row = Row::of("size_of, the slice's own types");
    for (name, size) in LinkState::sizes() {
        row = row.n(&name.replace(' ', "_"), size);
    }
    row.say();
    let endset = std::mem::size_of::<Endset>();
    let span = std::mem::size_of::<Span>();
    let (from, to, ty) = passage_slots();
    let (link, sized) = blocks(move || Link::triple(from, to, ty));
    block_row("Link::triple", &sized, 3, endset);
    drop(link);
    for arity in [4usize, 5] {
        let slots: Vec<Endset> = (0..arity).map(|i| enc([&doc(i as u32 + 2)])).collect();
        let (link, sized) = blocks(move || Link::new(slots).expect("arity past the floor"));
        block_row(&format!("Link::new({arity} slots)"), &sized, arity, endset);
        drop(link);
    }
    for count in [0usize, 1, 2, 13, 16, 64, 4096] {
        let spans = document_spans(count);
        let (built, sized) = blocks(move || Endset::from_spans(spans));
        block_row(&format!("Endset::from_spans({count} spans, a Vec moved in)"), &sized, count, span);
        drop(built);
    }
    let (empty, sized) = blocks(Endset::empty);
    block_row("Endset::empty", &sized, 0, span);
    drop(empty);
}

// ───────────────────────────── the clones ─────────────────────────────

/// One counted row: the blocks a call asked for.
fn asked_row(what: &str, sized: &Blocks) {
    Row::of(what).n("asked_bytes", sized.asked_bytes()).n("asked_blocks", sized.asked_blocks()).n("asked", sized.asked_text()).say();
}

/// A deposit record of `value` at `at`, read through the record's own
/// decode: no foreign crate builds one by literal.
pub(crate) fn deposit_record(at: &Address, value: &Link) -> LinkRec {
    let bytes = bincode::serialize(&(0u32, at.tumbler(), value)).expect("the record's parts serialize");
    bincode::deserialize(&bytes).expect("a deposit record decodes")
}

/// What a clone of a link, an endset and a span asks, and what a deposit, a
/// snapshot, a refused staging, an open's rebuild and the typed reads ask of
/// stores of links.
#[test]
#[ignore = "a measurement, run by name"]
fn clones() {
    // The units, by shape.
    let (from, to, ty) = passage_slots();
    let passage = Link::triple(from.clone(), to.clone(), ty.clone());
    asked_row("clone Link (a passage link: 1 + 1 + 1 spans)", &blocks(|| passage.clone()).1);
    let many = Link::triple(Endset::empty(), Endset::from_spans(document_spans(13)), ty.clone());
    asked_row("clone Link (0 + 13 + 1 spans)", &blocks(|| many.clone()).1);
    for count in [0usize, 1, 2, 13, 64] {
        let endset = Endset::from_spans(document_spans(count));
        asked_row(&format!("clone Endset ({count} spans)"), &blocks(|| endset.clone()).1);
        asked_row(
            &format!("an equal Endset built from its spans' clones ({count} spans)"),
            &blocks(|| Endset::from_spans(endset.spans().cloned())).1,
        );
        asked_row(&format!("an Endset re-collected through its owned walk ({count} spans)"), &blocks(move || Endset::from_spans(endset)).1);
    }
    let span = iext(1, 17);
    asked_row("clone Span (8 + 8 components)", &blocks(|| span.clone()).1);
    let deep = |link: &Link| Link::new(link.slots().map(|e| Endset::from_spans(e.spans().cloned()))).expect("arity kept");
    asked_row("a copy of a passage link's every slot and span", &blocks(|| deep(&passage)).1);
    asked_row("a copy of a 0 + 13 + 1 link's every slot and span", &blocks(|| deep(&many)).1);

    for store in named("STORES", "1000") {
        let links: u32 = store.parse().unwrap_or_else(|_| panic!("a store's links are a number, not {store:?}"));
        let documents = documents_for(links);
        let k = kernel_over(board_world(documents));
        write_board(&k, Shape::P, links, documents);
        let at = |what: &str| format!("store of {links}: {what}");
        // The whole write, through the kernel.
        let w = writer(&k);
        let write = || {
            w.makelink(
                P1,
                &doc1(),
                SlotArg::Resolve(vec![spec(&doc(2), 1, 1, 16)]),
                SlotArg::Addrs(vec![doc(3)]),
                SlotArg::Addrs(vec![unregistered_ta(1)]),
            )
            .expect("a deposit")
        };
        write(); // the first write of a process pays its lazies
        asked_row(&at("one makelink through the kernel"), &blocks(write).1);
        let snap = k.snapshot();
        let state = snap.world().links();
        // The fold alone, at a fresh address.
        let fresh = a(&[1, 0, 1, 0, 1, 0, 2, links + 1_000]);
        let record = deposit_record(&fresh, &passage);
        let genesis = LinkState::genesis();
        asked_row(&at("apply_link on an empty store"), &blocks(|| genesis.apply_link(&record)).1);
        let (folded, sized) = blocks(|| state.apply_link(&record));
        asked_row(&at("apply_link (the fold: the map's insert and every hint)"), &sized);
        drop(folded);
        // The map alone: the store decoded and not rebuilt, so its hints
        // are empty and the fold's share is an empty store's.
        let bytes = bincode::serialize(state).expect("the slice serializes");
        let (decoded, sized) = blocks(|| bincode::deserialize::<LinkState>(&bytes).expect("the slice deserializes"));
        Row::of(&at("decode")).n("asked_bytes", sized.asked_bytes()).n("asked_blocks", sized.asked_blocks()).say();
        let (folded, sized) = blocks(|| decoded.apply_link(&record));
        asked_row(&at("apply_link over the decoded map alone (its hints empty)"), &sized);
        drop(folded);
        // The open's rebuild.
        let ((rebuilt, kept_by_rebuild), sized) = blocks(|| kept(|| decoded.rebuild_derived()));
        Row::of(&at("rebuild_derived"))
            .n("asked_bytes", sized.asked_bytes())
            .n("asked_blocks", sized.asked_blocks())
            .n("kept_bytes", kept_by_rebuild)
            .n("asked_a_link", format!("{:.1}", sized.asked_bytes() as f64 / f64::from(links)))
            .say();
        drop(rebuilt);
        // A snapshot, a clone of the world, a clone of the slice.
        asked_row(&at("a snapshot"), &blocks(|| k.snapshot()).1);
        asked_row(&at("a clone of the world"), &blocks(|| snap.world().clone()).1);
        asked_row(&at("a clone of the slice"), &blocks(|| state.clone()).1);
        // A staging that is refused: the fold runs and its world is dropped.
        let staged = Record::Links(deposit_record(&fresh, &passage));
        let (refused, sized) = blocks(|| {
            k.transact(&[], |staging| {
                staging.push(staged);
                Err::<(), &str>("refused")
            })
        });
        assert!(refused.is_err());
        asked_row(&at("a staging of one deposit, refused"), &sized);
        // A checkpoint's write of the slice: what the write itself asks,
        // no bytes gathered, and then with the bytes it writes.
        asked_row(&at("the slice written, no byte kept"), &blocks(|| codec().serialized_size(state).expect("the slice's size")).1);
        asked_row(&at("the slice written into its bytes"), &blocks(|| links_section(state)).1);
        // The reads of one stored link: found, then each read a reader of
        // a stored link makes of it.
        let first = la(1);
        let probe: Tumbler = state
            .readlink(&first)
            .and_then(|link| link.from_slot().spans().next().map(|span| span.start()))
            .expect("the store's first link has a FROM span");
        asked_row(&at("readlink"), &blocks(|| state.readlink(&first).is_some()).1);
        asked_row(
            &at("readlink, every slot's spans walked"),
            &blocks(|| state.readlink(&first).map(|link| link.slots().map(|end| end.spans().count()).sum::<usize>())).1,
        );
        asked_row(
            &at("readlink, every span's start and width read"),
            &blocks(|| {
                state.readlink(&first).map(|link| {
                    link.slots().flat_map(|end| end.spans()).map(|span| span.start().len() + span.width().len()).sum::<usize>()
                })
            })
            .1,
        );
        asked_row(&at("readlink, FROM covers a probe"), &blocks(|| state.readlink(&first).map(|link| link.from_slot().covers(&probe))).1);
        asked_row(&at("readlink, TO's addrs counted"), &blocks(|| state.readlink(&first).map(|link| link.to_slot().addrs().count())).1);
        asked_row(
            &at("readlink, TO's single denoted address"),
            &blocks(|| state.readlink(&first).map(|link| link.to_slot().single_denoted().is_some())).1,
        );
        asked_row(&at("followlink FROM (a span set of the slot)"), &blocks(|| state.followlink(&first, FROM)).1);
        asked_row(&at("readlink, kept as a whole Link"), &blocks(|| state.readlink(&first).map(|link| link.to_link())).1);
        let ty = enc([&unregistered_ta(1)]);
        // A typed read's tuples, under each form a tuple could take: the
        // stored end carried, which is what a tuple holds; and beside it
        // what building each end whole, an endset a tuple, would ask more.
        let whole_ends = |tuples: &[skep_links::Tuple]| tuples.iter().map(|tuple| (tuple.from.to_endset(), tuple.to.to_endset())).collect::<Vec<_>>();
        let per_tuple = |bytes: u64, tuples: usize| format!("{:.1}", bytes as f64 / tuples.max(1) as f64);
        let (tuples, sized) = blocks(|| state.observe(&ty, Pattern::default(), View::Active));
        let (built, building) = blocks(|| whole_ends(&tuples));
        Row::of(&at("observe (a typed slice's tuples)"))
            .n("tuples", tuples.len())
            .n("asked_bytes", sized.asked_bytes())
            .n("asked_a_tuple", per_tuple(sized.asked_bytes(), tuples.len()))
            .n("more_with_each_end_built_whole_a_tuple", per_tuple(building.asked_bytes(), tuples.len()))
            .say();
        drop((tuples, built));
        let query = Endset::from_spans([iext(1, 17)]);
        let (tuples, sized) = blocks(|| state.stab_typed(&ty, FROM, &query, View::Active));
        let (built, building) = blocks(|| whole_ends(&tuples));
        Row::of(&at("stab_typed (a passage's tuples of one type)"))
            .n("tuples", tuples.len())
            .n("asked_bytes", sized.asked_bytes())
            .n("asked_a_tuple", per_tuple(sized.asked_bytes(), tuples.len()))
            .n("more_with_each_end_built_whole_a_tuple", per_tuple(building.asked_bytes(), tuples.len()))
            .say();
        drop(built);
    }
}
