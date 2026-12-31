//! Integration tests for M2's public surface. Each test states a claim the
//! design/interface actually makes (§-references inline); the toy `TestWorld`
//! follows the composition contract's shape — an `im` slice, a non-idempotent
//! `apply` that also maintains a derived hint, and a `#[serde(skip)]` hint
//! reseeded by `rebuild_derived`.
//!
//! This file holds the worlds, configurations and helpers the claims share;
//! the claims live in its children, one concern each: `writes` (the commit
//! path), `unwinds` (unwind safety), `recovery` (recovery and lifecycle),
//! `history` (bounded replay) and `checkpoints` (checkpoints and their
//! trigger).

mod checkpoints;
mod history;
mod recovery;
mod unwinds;
mod writes;

use std::fs;
use std::path::{Path, PathBuf};

use crate::mutilate::{flip_byte, seg_file, FRAME_MAGIC};
use serde::{Deserialize, Serialize};
use skep_kernel::{
    Attestation, BurnedSeqPolicy, CheckpointPolicy, Durability, Kernel, KernelConfig, Reclaim,
    SaltSource, Seq, Step, TxnError, WorldState,
};
use tempfile::{tempdir, TempDir};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TestWorld {
    items: im::Vector<u64>,
    /// Derived hint: maintained incrementally in `apply` (mandatory — §1/§7),
    /// skip-serialized so checkpoints exercise `rebuild_derived`.
    #[serde(skip)]
    sum: u64,
    /// Instrumentation: how many times `rebuild_derived` ran on this value's
    /// history ("ONCE at load, NEVER on a live commit").
    #[serde(skip)]
    rebuilds: u32,
}

#[derive(Debug, Serialize, Deserialize)]
enum TestRec {
    Append(u64),
    Blob(Vec<u8>),
    /// Stages and folds like any record and then panics when the commit
    /// region serializes it — the one way a test can unwind INSIDE that
    /// region, where the §3 guard rather than the closure phase answers.
    PanicOnSerialize(PanicsOnSerialize),
    /// Stages and folds like any record and then FAILS to serialize in the
    /// commit region — a record the journal cannot frame, whatever the disk
    /// is doing.
    FailsToSerialize(RefusesSerialization),
}

#[derive(Debug)]
struct PanicsOnSerialize;

impl Serialize for PanicsOnSerialize {
    fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        panic!("record serialization panicked inside the commit region");
    }
}

impl<'de> Deserialize<'de> for PanicsOnSerialize {
    fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
        // Nothing that panics on the way out ever reaches the journal.
        unreachable!("never serialized, so never journaled, so never read back")
    }
}

/// Returns a serializer ERROR rather than panicking. `transact` serializes
/// each staged record inside the commit region, so a refusal there is a
/// transaction that never becomes frames — the [`TxnError::Unencodable`] arm,
/// which shares the no-op discipline of §1's barrier failure and differs from
/// it in exactly one thing: no retry can succeed.
#[derive(Debug)]
struct RefusesSerialization;

impl Serialize for RefusesSerialization {
    fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom("record refused to serialize"))
    }
}

impl<'de> Deserialize<'de> for RefusesSerialization {
    fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
        unreachable!("never serialized, so never journaled, so never read back")
    }
}

impl WorldState for TestWorld {
    type Record = TestRec;

    fn apply(&self, _at: Seq, r: &TestRec) -> Self {
        let mut next = self.clone();
        match r {
            // Non-idempotent on purpose: double-application is visible, so
            // recovery equality proves exactly-once replay (§6/§7).
            TestRec::Append(x) => {
                next.items.push_back(*x);
                next.sum += *x;
            }
            TestRec::Blob(b) => {
                next.items.push_back(b.len() as u64);
                next.sum += b.len() as u64;
            }
            // Fold like any other record; the refusal waits for the journal.
            // A staged 0 leaves `sum` alone, so `rebuild_derived` agrees with
            // `apply` on it — and a leaked commit is still visible in `items`.
            TestRec::PanicOnSerialize(_) | TestRec::FailsToSerialize(_) => {
                next.items.push_back(0);
            }
        }
        next
    }

    fn rebuild_derived(self) -> Result<Self, skep_kernel::RebuildError> {
        let sum = self.items.iter().sum();
        Ok(TestWorld {
            sum,
            rebuilds: self.rebuilds + 1,
            items: self.items,
        })
    }
}

fn genesis() -> TestWorld {
    TestWorld {
        items: im::Vector::new(),
        sum: 0,
        rebuilds: 0,
    }
}

/// A world that refuses to serialize once a record has broken it. M2 never
/// inspects `W`, so `W`'s own serializer is the only thing that can fail a
/// checkpoint — which makes this the only route to
/// [`CheckpointError::Serialize`] and to §3/§6's logged-and-dropped rule.
#[derive(Clone, Debug, Default, Deserialize)]
struct FragileWorld {
    commits: u64,
    broken: bool,
}

impl Serialize for FragileWorld {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.broken {
            return Err(serde::ser::Error::custom("world refused to serialize"));
        }
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("FragileWorld", 2)?;
        st.serialize_field("commits", &self.commits)?;
        st.serialize_field("broken", &self.broken)?;
        st.end()
    }
}

/// What a record does to [`FragileWorld`]'s serializer. The record itself
/// always encodes either way; which one a call stages is the whole of what
/// the checkpoint tests turn on, so it is said at the call rather than
/// carried there as a `bool` a reader has to look up.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum Fragility {
    /// Leaves the world encodable.
    Sound,
    /// Breaks the world's serializer, permanently.
    Break,
}

impl WorldState for FragileWorld {
    type Record = Fragility;

    fn apply(&self, _at: Seq, record: &Fragility) -> Self {
        FragileWorld {
            commits: self.commits + 1,
            broken: self.broken || matches!(record, Fragility::Break),
        }
    }
}

/// The seeded salt source this suite's kernels write under (`SKJ4`):
/// deterministic, so a fixture's bytes are the same on every run.
const TEST_SEED: u64 = 0x4B;

fn cfg_fsync(dir: &Path) -> KernelConfig {
    cfg_retain(dir, 2)
}

/// A journal-backed configuration keeping `retain` checkpoint bases — the
/// knob rides on the journal, so a test that varies it names the journal.
fn cfg_retain(dir: &Path, retain: usize) -> KernelConfig {
    KernelConfig {
        durability: Durability::Fsync {
            journal_path: dir.to_path_buf(),
            retain_checkpoints: retain,
            reclaim: Reclaim::BelowOldestRetained,
            burned_seq: BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        },
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(TEST_SEED),
    }
}

/// [`cfg_retain`] with the trigger `checkpoint` in place of the caller's hand.
fn cfg_under(dir: &Path, retain: usize, checkpoint: CheckpointPolicy) -> KernelConfig {
    KernelConfig { checkpoint, ..cfg_retain(dir, retain) }
}

/// [`cfg_fsync`] under `TolerateGap`: a burned position is never given back.
fn cfg_tolerating_gaps(dir: &Path) -> KernelConfig {
    let mut cfg = cfg_fsync(dir);
    if let Durability::Fsync { burned_seq, .. } = &mut cfg.durability {
        *burned_seq = BurnedSeqPolicy::TolerateGap;
    }
    cfg
}

fn cfg_in_memory() -> KernelConfig {
    KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(TEST_SEED),
    }
}

// ---- the boards the claims start from ----

/// The board in `dir` under [`cfg_fsync`]: begun where no journal stands
/// there, recovered where one does.
#[track_caller]
fn open(dir: &Path) -> Kernel<TestWorld> {
    Kernel::open(cfg_fsync(dir), genesis()).unwrap()
}

/// [`open`]s `dir` again once `k`, the kernel that holds it, is closed.
#[track_caller]
fn reopen(k: Kernel<TestWorld>, dir: &Path) -> Kernel<TestWorld> {
    drop(k);
    open(dir)
}

/// A board [`open`]ed in a directory of its own, `xs` committed to it one
/// transaction each.
#[track_caller]
fn board(xs: &[u64]) -> (TempDir, Kernel<TestWorld>) {
    let dir = tempdir().unwrap();
    let k = open(dir.path());
    commit_each(&k, xs.iter().copied());
    (dir, k)
}

/// An empty board in a directory of its own, keeping `retain` bases under
/// the trigger `checkpoint`.
#[track_caller]
fn board_under(retain: usize, checkpoint: CheckpointPolicy) -> (TempDir, Kernel<TestWorld>) {
    let dir = tempdir().unwrap();
    let k = Kernel::open(cfg_under(dir.path(), retain, checkpoint), genesis()).unwrap();
    (dir, k)
}

/// [`board`], closed: its directory, its one segment and that segment's
/// frames, a record and a marker for each of `xs`.
#[track_caller]
fn closed_board(xs: &[u64]) -> (TempDir, PathBuf, Vec<(u64, u64)>) {
    let (dir, k) = board(xs);
    drop(k);
    let (seg, spans) = first_segment(dir.path());
    (dir, seg, spans)
}

/// A board of eight fat commits whose second landing, at 8 with one base kept,
/// reclaimed `seg-1.wal`: genesis is out of reach, and 8 is the floor.
#[track_caller]
fn reclaimed_board() -> (TempDir, Kernel<TestWorld>) {
    let (dir, k) = board_under(1, CheckpointPolicy::Manual);
    commit_blobs(&k, 2);
    assert_eq!(k.checkpoint().unwrap(), Seq(2));
    commit_blobs(&k, 6);
    assert_eq!(k.checkpoint().unwrap(), Seq(8));
    assert!(!seg_file(dir.path(), 1).exists(), "genesis must be unreachable");
    (dir, k)
}

/// An empty board that keeps no journal.
#[track_caller]
fn memory_board() -> Kernel<TestWorld> {
    Kernel::open(cfg_in_memory(), genesis()).unwrap()
}

/// One transaction staging `record` alone, its answer handed back whole:
/// the write a claim expects refused, or makes on a world of its own.
fn try_commit<W: WorldState>(
    k: &Kernel<W>,
    record: W::Record,
) -> Result<((), Seq), TxnError<()>> {
    try_commit_all(k, [record])
}

/// [`try_commit`] staging every one of `records`, in order.
fn try_commit_all<W: WorldState>(
    k: &Kernel<W>,
    records: impl IntoIterator<Item = W::Record>,
) -> Result<((), Seq), TxnError<()>> {
    k.transact(&[], |stg| {
        for record in records {
            stg.push(record);
        }
        Ok(())
    })
}

/// Offers `k` one more record: its answer, and whether the closure ran.
fn offer(k: &Kernel<TestWorld>, x: u64) -> (Result<((), Seq), TxnError<()>>, bool) {
    let mut ran = false;
    let out = k.transact(&[], |stg| {
        ran = true;
        stg.push(TestRec::Append(x));
        Ok(())
    });
    (out, ran)
}

/// One whole committed transaction staging one record, answering its
/// boundary `Seq` — distinct from `Staging::push`, which stages one record
/// inside a closure and commits nothing.
#[track_caller]
fn commit(k: &Kernel<TestWorld>, x: u64) -> Seq {
    try_commit(k, TestRec::Append(x)).unwrap().1
}

/// [`commit`] for each of `xs`, a transaction apiece.
#[track_caller]
fn commit_each(k: &Kernel<TestWorld>, xs: impl IntoIterator<Item = u64>) {
    for x in xs {
        commit(k, x);
    }
}

/// [`commit_each`], then the caller's checkpoint, which lands at `at`.
#[track_caller]
fn commit_and_land(k: &Kernel<TestWorld>, xs: impl IntoIterator<Item = u64>, at: u64) {
    commit_each(k, xs);
    assert_eq!(k.checkpoint().unwrap(), Seq(at));
}

/// [`commit`] with `attestation` in the marker's slot (signed ops): one
/// record, the slot filled for that transaction alone, answering its
/// boundary.
fn commit_attested(k: &Kernel<TestWorld>, x: u64, attestation: &Attestation) -> Seq {
    k.transact_attested(&[], Some(attestation), |stg| {
        stg.push(TestRec::Append(x));
        Ok::<(), ()>(())
    })
    .unwrap()
    .1
}

/// One committed transaction staging every record of `xs` — a composite,
/// whose boundary is its LAST record's `Seq` and whose interior seqs are no
/// boundary at all (§3).
#[track_caller]
fn commit_all(k: &Kernel<TestWorld>, xs: &[u64]) -> Seq {
    try_commit_all(k, xs.iter().map(|&x| TestRec::Append(x))).unwrap().1
}

fn world_items(w: &TestWorld) -> Vec<u64> {
    w.items.iter().copied().collect()
}

fn items(k: &Kernel<TestWorld>) -> Vec<u64> {
    world_items(k.snapshot().world())
}

/// The panic message of a caught unwind, whichever way the payload was boxed
/// — what the claims that drive a panic through the seam, and the one that
/// drives a nested `transact`, read the unwind by.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("<non-string panic payload>")
}

/// Every step of the write-fault seam, as a claim that arms them all walks.
///
/// The checkpoint write's and the journal's come in the order their write
/// paths reach them, then the open's tail keep.
const EVERY_STEP: [Step; 7] = [
    Step::CheckpointCreate,
    Step::CheckpointSync,
    Step::CheckpointDirSync,
    Step::JournalAppend,
    Step::JournalBarrier,
    Step::JournalRepair,
    Step::TailKeep,
];

/// ~300 KiB per record against the 1 MiB rotation threshold: four commits fill
/// a segment past the threshold, the fifth rotates.
const BLOB: usize = 300 * 1024;

/// [`commit`] staging one [`BLOB`]-sized record instead — the fat commit the
/// rotation, reclamation and byte-trigger fixtures are built from.
#[track_caller]
fn commit_blob(k: &Kernel<TestWorld>) -> Seq {
    try_commit(k, TestRec::Blob(vec![7u8; BLOB])).unwrap().1
}

/// [`commit_blob`], `n` times.
#[track_caller]
fn commit_blobs(k: &Kernel<TestWorld>, n: usize) {
    for _ in 0..n {
        commit_blob(k);
    }
}

// ---- physical-layer helpers (the on-disk format the design fixes: §1/§6) ----

/// The journal's frame header: magic + len + crc. Restated here because this
/// tier reads the format as bytes rather than through the crate's own parser.
const FRAME_HEADER_LEN: u64 = 12;

fn checkpoint_count(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().into_string().ok())
        .filter(|n| {
            n.strip_prefix("checkpoint.")
                .is_some_and(|s| s.parse::<u64>().is_ok())
        })
        .count()
}

/// `(offset, total frame length)` per frame, walking `[magic][len][crc][payload]`
/// on a clean journal segment.
fn frame_spans(path: &Path) -> Vec<(u64, u64)> {
    let buf = fs::read(path).unwrap();
    let mut spans = Vec::new();
    let mut pos = 0usize;
    let header = FRAME_HEADER_LEN as usize;
    while pos + header <= buf.len() {
        assert_eq!(&buf[pos..pos + 4], FRAME_MAGIC, "expected a clean frame stream");
        let len = u32::from_le_bytes(buf[pos + 4..pos + 8].try_into().unwrap()) as usize;
        spans.push((pos as u64, (header + len) as u64));
        pos += header + len;
    }
    spans
}

/// The segment a journal in `dir` begins with, and its [`frame_spans`].
#[track_caller]
fn first_segment(dir: &Path) -> (PathBuf, Vec<(u64, u64)>) {
    let seg = seg_file(dir, 1);
    let spans = frame_spans(&seg);
    (seg, spans)
}

/// Rots the frame at `span` of `seg`: the second byte of its payload flipped,
/// its header whole.
fn rot_frame(seg: &Path, span: (u64, u64)) {
    flip_byte(seg, span.0 + FRAME_HEADER_LEN + 1);
}

fn segment_count(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().into_string().ok())
        .filter(|n| n.starts_with("seg-") && n.ends_with(".wal"))
        .count()
}

// ---- the position the fold is handed (D1: a position, never a clock) ----

/// A world that keeps, for every record, the position the fold was handed
/// beside the record itself — the shape a store keeping a fact's commit
/// position takes, reduced to its pin.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct PositionedWorld {
    log: im::Vector<(u64, u64)>,
}

impl WorldState for PositionedWorld {
    type Record = u64;

    fn apply(&self, at: Seq, record: &u64) -> Self {
        let mut log = self.log.clone();
        log.push_back((at.0, *record));
        PositionedWorld { log }
    }
}

/// The position a world keeps for a record is the journal's own coordinate
/// for the transaction that commits it — its marker's `last_seq`, the one
/// every record of a composite shares and the one its acknowledgment names:
/// on the write path the transaction's first position plus its records
/// less one, where the staged world is sealed once the closure has staged
/// them all — under the trait's default, which this world takes, by folding
/// every record again at that number — and at every derivation — recovery
/// from genesis, bounded replay, and a load from a checkpoint — the
/// marker's. Under `TolerateGap` a burned range is skipped live exactly as
/// recovery skips it, so the live world and every derived one agree entry
/// for entry.
#[test]
fn the_position_folded_is_the_journals_own_commit_position_live_and_derived() {
    let dir = tempdir().unwrap();
    let cfg = cfg_tolerating_gaps(dir.path());
    let genesis = PositionedWorld { log: im::Vector::new() };
    let k = Kernel::open(cfg.clone(), genesis.clone()).unwrap();
    let push = |k: &Kernel<PositionedWorld>, xs: &[u64]| {
        try_commit_all(k, xs.iter().copied()).unwrap().1
    };
    // One record at 1; a composite committing at 4, every record of it
    // folded at 4; a rejected closure draws no position; a burned range
    // under TolerateGap is skipped.
    assert_eq!(push(&k, &[10]), Seq(1));
    assert_eq!(push(&k, &[20, 30, 40]), Seq(4));
    let rejected: Result<((), Seq), TxnError<&str>> = k.transact(&[], |stg| {
        stg.push(99);
        Err("rejected: the staged position is discarded with the staging")
    });
    assert!(matches!(rejected, Err(TxnError::Rejected(_))));
    k.fail_the_next(Step::JournalAppend, std::io::ErrorKind::StorageFull);
    let burned = try_commit(&k, 98);
    assert!(matches!(burned, Err(TxnError::Durability(_))), "got {burned:?}");
    assert_eq!(push(&k, &[50, 60]), Seq(7), "position 5 was burned and is not reused");
    let live = k.snapshot().world().clone();
    assert_eq!(
        live.log.iter().copied().collect::<Vec<_>>(),
        vec![(1, 10), (4, 20), (4, 30), (4, 40), (7, 50), (7, 60)],
        "live, each record was folded at the coordinate of the transaction that committed it"
    );
    assert_eq!(k.world_at(Seq(7)).unwrap(), live, "bounded replay folds the journal's seqs");
    assert_eq!(k.checkpoint().unwrap(), Seq(7));
    assert_eq!(push(&k, &[70]), Seq(8));
    let live = k.snapshot().world().clone();
    drop(k);
    let k = Kernel::open(cfg, genesis).unwrap();
    assert_eq!(k.snapshot().world(), &live, "a load from the checkpoint keeps every position");
    assert_eq!(k.world_at(Seq(8)).unwrap(), live);
    assert_eq!(
        k.snapshot().world().log.back().copied(),
        Some((8, 70)),
        "the record replayed above the checkpoint folds at its own seq"
    );
}

// ---- the seal of a composite: what it folds, and what it installs ----

thread_local! {
    /// How many records this thread's counted worlds have folded.
    static FOLDS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// This thread's count of folds since the last call, started again from
/// nothing.
fn folds_taken() -> u64 {
    FOLDS.with(|folds| folds.replace(0))
}

/// [`PositionedWorld`]'s log with the fold counted: the step both worlds
/// below share.
fn counted_push(log: &im::Vector<(u64, u64)>, at: Seq, record: u64) -> im::Vector<(u64, u64)> {
    FOLDS.with(|folds| folds.set(folds.get() + 1));
    let mut log = log.clone();
    log.push_back((at.0, record));
    log
}

/// A world that keeps each record's position and takes the trait's default
/// seal: a composite's records are folded again from its base.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct RefoldedWorld {
    log: im::Vector<(u64, u64)>,
}

impl WorldState for RefoldedWorld {
    type Record = u64;

    fn apply(&self, at: Seq, record: &u64) -> Self {
        RefoldedWorld {
            log: counted_push(&self.log, at, *record),
        }
    }
}

/// The same world answering the seal itself: the positions its folds kept
/// for the composite's records moved to the transaction's own, and no record
/// folded again.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct SealingWorld {
    log: im::Vector<(u64, u64)>,
}

impl WorldState for SealingWorld {
    type Record = u64;

    fn apply(&self, at: Seq, record: &u64) -> Self {
        SealingWorld {
            log: counted_push(&self.log, at, *record),
        }
    }

    fn sealed(mut self, _base: &Self, records: &[u64], at: Seq) -> Self {
        let standing = self.log.len() - records.len();
        for entry in self.log.iter_mut().skip(standing) {
            entry.0 = at.0;
        }
        self
    }
}

/// The segments of the journal in `dir`, by name.
fn segment_files(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("seg-"))
        })
        .collect();
    found.sort();
    found
}

/// Drives one history through a kernel of `W` and holds what it folded and
/// what it installed.
///
/// `folds_of_a_composite` is what a transaction of `n > 1` records asks of
/// the fold in all; `log` reads a world's entries. Every world the kernel
/// installed is then held to the world a second kernel folds from the
/// journal alone, at that position, and the two kernels' checkpoints to one
/// byte string.
fn a_history_is_sealed<W>(
    genesis: W,
    log: fn(&W) -> Vec<(u64, u64)>,
    folds_of_a_composite: fn(u64) -> u64,
) where
    W: WorldState<Record = u64> + PartialEq + std::fmt::Debug,
{
    let dir = tempdir().unwrap();
    let k = Kernel::open(cfg_tolerating_gaps(dir.path()), genesis.clone()).unwrap();
    let push = |xs: &[u64]| try_commit_all(&k, xs.iter().copied());
    let _ = folds_taken();
    let mut installed: Vec<(Seq, W)> = Vec::new();
    let mut next = 0u64;
    // A transaction of one record is folded once and never sealed; one of
    // two, of four and of seven is folded as its world seals it.
    for records in [1u64, 2, 4, 7, 1, 3] {
        let xs: Vec<u64> = (0..records).map(|i| next + i).collect();
        next += records;
        let (_, at) = push(&xs).unwrap();
        let folded = folds_taken();
        let expected = if records == 1 {
            1
        } else {
            folds_of_a_composite(records)
        };
        assert_eq!(
            folded, expected,
            "a transaction of {records} records was folded {folded} times"
        );
        installed.push((at, k.snapshot().world().clone()));
    }
    // A rejected closure folds what it staged and seals nothing; a zero-step
    // one folds nothing.
    let rejected: Result<((), Seq), TxnError<&str>> = k.transact(&[], |stg| {
        stg.push(900);
        stg.push(901);
        stg.push(902);
        Err("rejected")
    });
    assert!(matches!(rejected, Err(TxnError::Rejected(_))));
    assert_eq!(
        folds_taken(),
        3,
        "a rejected closure's three pushes, and no seal"
    );
    push(&[]).unwrap();
    assert_eq!(folds_taken(), 0, "a zero-step transaction folds nothing");
    // A composite the journal refuses was sealed before the refusal, and its
    // positions burned: the composite after it stands above them.
    k.fail_the_next(Step::JournalAppend, std::io::ErrorKind::StorageFull);
    assert!(matches!(push(&[910, 911]), Err(TxnError::Durability(_))));
    assert_eq!(
        folds_taken(),
        folds_of_a_composite(2),
        "the seal precedes the journal"
    );
    let (_, at) = push(&[next, next + 1, next + 2]).unwrap();
    assert_eq!(
        at,
        Seq(23),
        "positions 19 and 20 were burned and are not reused"
    );
    assert_eq!(folds_taken(), folds_of_a_composite(3));
    installed.push((at, k.snapshot().world().clone()));

    let live = k.snapshot().world().clone();
    let entries = log(&live);
    let positions: Vec<u64> = entries.iter().map(|(at, _)| *at).collect();
    assert_eq!(
        positions,
        [
            vec![1],
            vec![3; 2],
            vec![7; 4],
            vec![14; 7],
            vec![15],
            vec![18; 3],
            vec![23; 3]
        ]
        .concat(),
        "live, each record's position is the coordinate of the transaction that committed it"
    );
    assert_eq!(
        entries.iter().map(|(_, x)| *x).collect::<Vec<_>>(),
        (0..21).collect::<Vec<u64>>(),
        "each record once, in order"
    );
    assert_eq!(k.checkpoint().unwrap(), Seq(23));
    let checkpoint = fs::read(dir.path().join("checkpoint.23")).unwrap();
    drop(k);

    // A second directory holding the journal alone: a kernel opened there
    // folds every record from genesis, each at its marker's position.
    let replay = tempdir().unwrap();
    for segment in segment_files(dir.path()) {
        fs::copy(&segment, replay.path().join(segment.file_name().unwrap())).unwrap();
    }
    let replayed = Kernel::open(cfg_tolerating_gaps(replay.path()), genesis).unwrap();
    assert_eq!(
        replayed.recovery().map(|found| found.start_point),
        Some(Seq(0)),
        "the replay starts at genesis"
    );
    assert_eq!(
        replayed.snapshot().world(),
        &live,
        "the world installed is the world a fold from genesis derives"
    );
    for (at, world) in &installed {
        assert_eq!(
            &replayed.world_at(*at).unwrap(),
            world,
            "the world installed at {at:?} is the genesis fold's"
        );
    }
    assert_eq!(replayed.checkpoint().unwrap(), Seq(23));
    assert_eq!(
        fs::read(replay.path().join("checkpoint.23")).unwrap(),
        checkpoint,
        "the two kernels' checkpoints are one byte string"
    );
}

/// A composite is folded once where its world answers the seal, and twice
/// under the trait's default; either way the world installed is the world a
/// fold from genesis derives, and its checkpoint that fold's byte for byte.
///
/// Two worlds of one shape keep each record's position. The one that takes
/// the default pays `2n` folds for a transaction of `n > 1` records — the
/// refold from its base, which is right for any world. The one that answers
/// [`WorldState::sealed`] by moving the positions its folds kept pays `n`.
/// Both are driven through one history — a burned range and a rejected
/// closure in it — and each world a kernel installed is held to a second
/// kernel's fold of the journal alone.
#[test]
fn a_composite_is_folded_once_where_its_world_answers_the_seal_and_installs_the_genesis_fold() {
    a_history_is_sealed(
        RefoldedWorld {
            log: im::Vector::new(),
        },
        |world| world.log.iter().copied().collect(),
        |records| 2 * records,
    );
    a_history_is_sealed(
        SealingWorld {
            log: im::Vector::new(),
        },
        |world| world.log.iter().copied().collect(),
        |records| records,
    );
}
