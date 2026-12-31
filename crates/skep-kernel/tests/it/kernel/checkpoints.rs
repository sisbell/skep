//! Checkpoints (§6): their failures and what each leaves behind, retention
//! and the reclamation floor, the on-commit trigger's discipline, and the
//! deferred arm — the due flag, the thread's call that clears it first, and
//! the backstop.

use std::io;
use std::num::NonZeroU64;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use super::*;
use crate::mutilate::{append_bytes, ckpt_file, copy_dir, flip_last_byte, seg_file};
use sha2::{Digest, Sha256};
use skep_kernel::{CheckpointError, HistoryError, LandedStep, Reclaim};
use tempfile::tempdir;

/// The daemon's shape of the deferred policy — a commit count beside a byte
/// bound, the crossing deferred — at a count a test can reach.
fn deferred_every(n: u64) -> CheckpointPolicy {
    CheckpointPolicy::Deferred(Box::new(CheckpointPolicy::EitherOf(
        Box::new(CheckpointPolicy::EveryN(n)),
        Box::new(CheckpointPolicy::JournalBytes(u64::MAX)),
    )))
}

/// A crossing under the deferred arm SETS THE DUE FLAG and runs nothing on
/// the committing thread; the caller's own call to `checkpoint()` runs it,
/// the file lands, and the flag reads false after (M-I5 (f): the cadence's
/// window is bounded, and the checkpoint that bounds it is off the
/// committing thread). A caller's checkpoint with no flag set runs as any
/// call does and clears nothing it needs to.
#[test]
fn a_deferred_crossing_sets_the_due_flag_and_the_callers_checkpoint_services_it() {
    let (dir, k) = board_under(4, deferred_every(2));
    assert!(!k.checkpoint_due(), "nothing has crossed");
    commit(&k, 1);
    assert!(!k.checkpoint_due(), "1 of 2");
    commit(&k, 2);
    assert!(k.checkpoint_due(), "the crossing set the flag");
    assert_eq!(checkpoint_count(dir.path()), 0, "…and ran nothing on the committing thread");

    assert_eq!(k.checkpoint().unwrap(), Seq(2), "the caller's thread runs it");
    assert!(ckpt_file(dir.path(), 2).exists());
    assert!(!k.checkpoint_due(), "the flag reads false after the run");

    // The next window is the same again: no file at 3, the flag at 4.
    commit(&k, 3);
    assert!(!k.checkpoint_due());
    commit(&k, 4);
    assert!(k.checkpoint_due());
    assert_eq!(checkpoint_count(dir.path()), 1, "still the one the caller took");
}

/// THE BACKSTOP: a second crossing that finds the flag still set — no caller
/// serviced the first — runs the checkpoint INLINE on the committing thread,
/// as the inline arms do, and clears the flag; the crossing after that is a
/// deferred one again. So a caller that never services the flag gets a
/// checkpoint at every SECOND crossing: the journal between checkpoints is
/// bounded by two windows, never unbounded (M-I5 (f), the grace of one
/// window). And each such run is COUNTED, with the last one's failure kept
/// as text (§6, the kernel's read seam for the backstop's line): the count
/// is 0 before the first and moves at every inline run, landed or failed —
/// a failed run's commit lands all the same — the text names the failure's
/// cause while the last inline run failed and is `None` once one lands
/// after, and a caller's own `checkpoint()` moves neither.
#[test]
fn a_second_crossing_with_the_flag_set_runs_inline_as_the_backstop() {
    let (dir, k) = board_under(8, deferred_every(2));
    assert_eq!(k.inline_checkpoints(), 0, "nothing has run inline");
    assert_eq!(k.last_inline_checkpoint_failure(), None);
    commit_each(&k, 1..=8);
    // Crossings at 2, 4, 6, 8: the first and third deferred (nobody
    // services them), the second and fourth the backstop's, inline.
    assert!(!ckpt_file(dir.path(), 2).exists(), "the first crossing was deferred");
    assert!(ckpt_file(dir.path(), 4).exists(), "the second ran inline: the backstop");
    assert!(!ckpt_file(dir.path(), 6).exists(), "the third was deferred again");
    assert!(ckpt_file(dir.path(), 8).exists(), "the fourth ran inline");
    assert_eq!(checkpoint_count(dir.path()), 2);
    assert_eq!(k.inline_checkpoints(), 2, "the two backstop runs, counted");
    assert_eq!(k.last_inline_checkpoint_failure(), None, "the last of them landed");
    // …and RECORDED: the commit whose crossing ran it, and where it landed.
    let last = k.last_inline_checkpoint().expect("an inline run happened");
    assert_eq!((last.after, last.outcome), (Seq(8), Ok(Seq(8))), "run by the commit at 8");
    assert!(!k.checkpoint_due(), "an inline run clears the flag it was the backstop for");
    commit_each(&k, [9, 10]);
    assert!(k.checkpoint_due(), "…and the next crossing is deferred");
    assert_eq!(checkpoint_count(dir.path()), 2);
    assert_eq!(k.inline_checkpoints(), 2, "a deferred crossing runs nothing inline");

    // THE TEXT: the next backstop run FAILS — the full volume at the temp
    // file's sync — and the count moves all the same, the failure kept as
    // text for the caller above to say; the commit that ran it landed.
    k.fail_the_next(Step::CheckpointSync, io::ErrorKind::StorageFull);
    commit(&k, 11);
    assert_eq!(commit(&k, 12), Seq(12), "the backstop's failure never fails the commit");
    assert_eq!(k.inline_checkpoints(), 3, "a failed inline run counts");
    let text = k.last_inline_checkpoint_failure().expect("the last inline run failed");
    assert!(
        text.contains("StorageFull") && text.contains("CheckpointSync"),
        "the text names the cause: {text}"
    );
    assert!(!ckpt_file(dir.path(), 12).exists(), "…and the run did fail");
    let last = k.last_inline_checkpoint().expect("an inline run happened");
    assert_eq!(last.after, Seq(12), "the failed run is the commit at 12's");
    assert_eq!(last.outcome, Err(text.clone()), "…its failure the text read above");
    // A caller's own call is no inline run: it lands, and moves neither the
    // count nor the text.
    assert_eq!(k.checkpoint().unwrap(), Seq(12));
    assert_eq!(k.inline_checkpoints(), 3, "a caller's own checkpoint counts not");
    assert_eq!(k.last_inline_checkpoint_failure(), Some(text), "…and clears no text");
    // The next backstop run lands, and the text says so: the answer is the
    // last run's, not the last failure's.
    commit_each(&k, [13, 14]);
    assert!(k.checkpoint_due(), "deferred again");
    commit_each(&k, [15, 16]);
    assert!(ckpt_file(dir.path(), 16).exists(), "the backstop ran inline");
    assert_eq!(k.inline_checkpoints(), 4);
    assert_eq!(k.last_inline_checkpoint_failure(), None, "the last inline run landed");
    let last = k.last_inline_checkpoint().expect("an inline run happened");
    assert_eq!((last.after, last.outcome), (Seq(16), Ok(Seq(16))));
}

/// AN INLINE RUN's DURATION IS ITS OWN: the time the committing thread spent
/// in the checkpoint after its commit installed — what that commit's caller
/// waited past its own write, and every write a caller serializes behind it.
/// The run parks inside the world's serialize while the test holds it, so
/// the figure recorded is at least the hold, and the run is the commit at 1's.
#[test]
fn an_inline_runs_record_holds_the_time_it_kept_its_commit_waiting() {
    // Every commit crosses, inline.
    let (_dir, gate, k) = gated_board(CheckpointPolicy::EveryN(1));
    let writer = {
        let k = Arc::clone(&k);
        thread::spawn(move || try_commit(&k, 1).unwrap().1)
    };
    gate.entered.wait(); // the commit installed, its inline checkpoint parked in the serialize
    assert_eq!(k.current_seq(), Seq(1), "the commit landed before its checkpoint ran");
    let hold = Duration::from_millis(50);
    thread::sleep(hold);
    gate.release.wait();
    assert_eq!(writer.join().unwrap(), Seq(1));
    assert_eq!(k.inline_checkpoints(), 1);
    let last = k.last_inline_checkpoint().expect("the inline run, recorded");
    assert_eq!((last.after, last.outcome), (Seq(1), Ok(Seq(1))));
    assert!(last.held >= hold, "held {:?}: less than the {hold:?} the run parked", last.held);
}

/// Under an INLINE arm every crossing's checkpoint runs on the committing
/// thread, and every one is counted: the count is of the runs `transact`
/// made inline, whichever arm made them, and a caller's own call is none of
/// them.
#[test]
fn an_inline_arms_crossings_are_counted_as_the_backstops_are() {
    let (dir, k) = board_under(8, CheckpointPolicy::EveryN(2));
    commit_each(&k, 1..=6);
    assert_eq!(checkpoint_count(dir.path()), 3, "crossings at 2, 4 and 6");
    assert_eq!(k.inline_checkpoints(), 3, "each ran inline, and each counted");
    assert_eq!(k.last_inline_checkpoint_failure(), None);
    assert_eq!(k.checkpoint().unwrap(), Seq(6));
    assert_eq!(k.inline_checkpoints(), 3, "a caller's own call counts not");
}

/// A world whose serialize PARKS at a gate, once: the checkpointing thread
/// enters the gate inside `checkpoint()`, the test commits a crossing while
/// it stands there, then releases it. bincode walks a value twice — once to
/// size it, once to write it — so the gate arms for the first walk alone.
#[derive(Clone)]
struct GatedWorld {
    items: Vec<u64>,
    gate: Option<Arc<Gate>>,
}

struct Gate {
    armed: AtomicBool,
    entered: Barrier,
    release: Barrier,
}

impl Gate {
    fn new() -> Arc<Gate> {
        Arc::new(Gate {
            armed: AtomicBool::new(true),
            entered: Barrier::new(2),
            release: Barrier::new(2),
        })
    }
}

impl Serialize for GatedWorld {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if let Some(gate) = &self.gate {
            if gate.armed.swap(false, Ordering::AcqRel) {
                gate.entered.wait();
                gate.release.wait();
            }
        }
        self.items.serialize(s)
    }
}

impl<'de> Deserialize<'de> for GatedWorld {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Vec::<u64>::deserialize(d).map(|items| GatedWorld { items, gate: None })
    }
}

impl WorldState for GatedWorld {
    type Record = u64;

    fn apply(&self, _at: Seq, record: &u64) -> Self {
        let mut next = self.clone();
        next.items.push(*record);
        next
    }
}

/// An empty board of a [`GatedWorld`] under the trigger `checkpoint`: its
/// directory, the gate, and the kernel, shared.
fn gated_board(checkpoint: CheckpointPolicy) -> (TempDir, Arc<Gate>, Arc<Kernel<GatedWorld>>) {
    let dir = tempdir().unwrap();
    let gate = Gate::new();
    let world = GatedWorld { items: vec![], gate: Some(gate.clone()) };
    let k = Arc::new(Kernel::open(cfg_under(dir.path(), 4, checkpoint), world).unwrap());
    (dir, gate, k)
}

/// THE FLAG IS CLEARED BEFORE THE RUN, not after it: a checkpoint started
/// with the flag set clears it at its start, so a crossing DURING the run
/// finds it clear, sets it again and runs nothing inline — the thread
/// services it with one more call after this one returns. Cleared after the
/// run, every crossing during a long checkpoint would meet the backstop: an
/// inline checkpoint queued on the committing thread behind this one's
/// mutex, the writer's wait doubled. The checkpoint embodies the root it
/// loaded, at or below the head the crossing moved.
#[test]
fn the_flag_is_cleared_before_the_run_so_a_crossing_during_it_leaves_it_set_after() {
    let (dir, gate, k) = gated_board(deferred_every(2));
    let commit = |x: u64| try_commit(&k, x).unwrap().1;
    commit(1);
    commit(2);
    assert!(k.checkpoint_due(), "the first crossing");

    // The thread's call: it clears the flag, loads the root and parks
    // inside the serialize.
    let checkpointer = {
        let k = Arc::clone(&k);
        thread::spawn(move || k.checkpoint())
    };
    gate.entered.wait();
    assert!(!k.checkpoint_due(), "cleared at the run's start, the serialize still in flight");

    // A crossing DURING the run: it finds the flag clear, sets it, and runs
    // nothing inline — an inline run here would wait on the checkpoint
    // mutex the parked thread holds, which is the doubled wait the order
    // exists to avoid.
    commit(3);
    assert_eq!(commit(4), Seq(4));
    assert!(k.checkpoint_due(), "the crossing during the run set the flag again");
    assert_eq!(checkpoint_count(dir.path()), 0, "…and nothing ran inline");

    gate.release.wait();
    assert_eq!(checkpointer.join().unwrap().unwrap(), Seq(2), "the root it loaded, not the head");
    assert!(ckpt_file(dir.path(), 2).exists());
    assert!(k.checkpoint_due(), "set after the run: the thread's next call services it");
    assert_eq!(k.checkpoint().unwrap(), Seq(4), "…which embodies the crossing's head");
    assert!(!k.checkpoint_due());
    assert_eq!(checkpoint_count(dir.path()), 2);
}

/// THE COMPOSITE crosses on whichever half crosses first — the commit count
/// or the byte bound — and one crossing resets both windows: the count's
/// after a byte crossing, the bytes' after a count crossing. Inline here, so
/// the files are the witness.
#[test]
fn either_of_crosses_on_the_count_or_the_bytes_whichever_first_and_resets_both() {
    let (dir, k) = board_under(8, CheckpointPolicy::EitherOf(
        Box::new(CheckpointPolicy::EveryN(3)),
        Box::new(CheckpointPolicy::JournalBytes(4096)),
    ));
    assert_eq!(commit_blob(&k), Seq(1)); // one commit, far past the byte bound
    assert!(ckpt_file(dir.path(), 1).exists(), "the BYTES crossed first");
    commit_each(&k, 2..=3); // 1 and 2 of 3: the count's window restarted at 1
    assert_eq!(checkpoint_count(dir.path()), 1, "a byte crossing reset the count's window too");
    commit(&k, 4);
    assert!(ckpt_file(dir.path(), 4).exists(), "the COUNT crossed: 3 of 3 since 1");
    commit_each(&k, 5..=6); // 1 and 2 of 3, a few dozen bytes each
    assert_eq!(checkpoint_count(dir.path()), 2);
    assert_eq!(commit_blob(&k), Seq(7));
    assert!(ckpt_file(dir.path(), 7).exists(), "the bytes crossed again, at 3 of 3 as well");
    assert_eq!(checkpoint_count(dir.path()), 3);
}

/// The byte bound MOVES in a running kernel: `set_cadence_bytes` replaces the
/// threshold under the applier lock, wherever the arms nest it, and the next
/// commit tests the new bound against the window as it stands — the figure
/// a caller sizes from the newest checkpoint's length, re-read as each
/// lands. A policy holding no byte bound answers that nothing moved.
#[test]
fn set_cadence_bytes_moves_the_byte_bound_of_a_running_kernel() {
    let (dir, k) = board_under(4, deferred_every(1024));
    commit_each(&k, 1..=3);
    assert!(!k.checkpoint_due(), "3 of 1024, a few dozen bytes of u64::MAX");
    assert!(k.set_cadence_bytes(NonZeroU64::new(1).unwrap()), "the policy held a bound");
    commit(&k, 4);
    assert!(k.checkpoint_due(), "the moved bound: one byte, crossed by the next commit");
    assert_eq!(k.checkpoint().unwrap(), Seq(4));
    let newest = k.newest_checkpoint().expect("the base just written");
    assert_eq!(newest.seq, Seq(4));
    assert_eq!(
        newest.len,
        fs::metadata(ckpt_file(dir.path(), 4)).unwrap().len(),
        "the length a caller sizes the next bound by"
    );
    // Sized by it, as the daemon does — a bound no small commit reaches.
    assert!(k.set_cadence_bytes(NonZeroU64::new(newest.len * 1024).unwrap()));
    commit_each(&k, 5..=8);
    assert!(!k.checkpoint_due(), "the bound re-read: nothing crosses");

    let bare = Kernel::open(cfg_retain(&dir.path().join("manual"), 2), genesis()).unwrap();
    assert!(!bare.set_cadence_bytes(NonZeroU64::new(1).unwrap()), "Manual holds no bound");
}

/// A checkpoint that fails PAST its temp file's creation — the rename
/// refused by a directory at the checkpoint's own name — leaves no
/// `checkpoint.tmp`, answers the write's own failure, poisons nothing, and
/// lands on the retry once the name is clear: the kernel removes its own
/// temp file (M-I5 (f): a failed checkpoint keeps no room on the volume).
#[test]
fn a_checkpoint_that_fails_past_its_temp_files_creation_leaves_no_tmp() {
    let (dir, k) = board(&[10]);
    fs::create_dir(ckpt_file(dir.path(), 1)).unwrap();
    let err = k.checkpoint().expect_err("the rename onto a directory is refused");
    assert!(matches!(err, CheckpointError::Io(_)), "got {err:?}");
    assert!(!dir.path().join("checkpoint.tmp").exists(), "the temp file was removed");
    assert!(!k.is_poisoned());
    assert!(!k.checkpoint_due(), "a failed call clears the flag like a landed one");
    fs::remove_dir(ckpt_file(dir.path(), 1)).unwrap();
    assert_eq!(k.checkpoint().unwrap(), Seq(1));
    assert!(ckpt_file(dir.path(), 1).exists());
    assert!(!dir.path().join("checkpoint.tmp").exists());
}

#[test]
fn checkpoint_surfaces_the_serializers_account_of_an_unencodable_world() {
    let dir = tempdir().unwrap();
    let k = Kernel::open(cfg_fsync(dir.path()), FragileWorld::default()).unwrap();
    try_commit(&k, Fragility::Break).unwrap();
    let err = k
        .checkpoint()
        .expect_err("an unencodable world cannot be checkpointed");
    assert!(matches!(err, CheckpointError::Serialize(_)), "got {err:?}");
    // The cause travels: M2 never inspects `W`, so the serializer's own
    // account is the only thing that identifies the failure.
    assert!(std::error::Error::source(&err).is_some());
    // Nothing half-written, not even a stray tmp (§6's crash argument).
    assert_eq!(checkpoint_count(dir.path()), 0);
    assert!(!dir.path().join("checkpoint.tmp").exists());
    // A failed checkpoint is not a poison: the write path still works.
    try_commit(&k, Fragility::Sound).unwrap();
    assert_eq!(k.current_seq(), Seq(2));
}

#[test]
fn a_checkpoint_io_failure_is_retryable_and_never_poisons() {
    // §6: a failed checkpoint leaves at most an ignored `.tmp` and an
    // unreclaimed journal, so it is safe to retry — the opposite disposition
    // from `Serialize`, which repeats until `W` itself encodes. The two share
    // one two-arm match, and only one arm was exercised.
    let (dir, k) = board(&[10]);
    // The write builds through the FIXED `checkpoint.tmp`, so a directory on
    // that name fails `File::create` (EISDIR).
    fs::create_dir(dir.path().join("checkpoint.tmp")).unwrap();
    let err = k
        .checkpoint()
        .expect_err("a checkpoint that cannot be written fails");
    assert!(matches!(err, CheckpointError::Io(_)), "got {err:?}");
    // The cause travels, and it is the environment's — not `W`'s.
    assert!(std::error::Error::source(&err).is_some());
    assert_eq!(checkpoint_count(dir.path()), 0);
    // Never a poison, and never a disturbance to the write path.
    assert!(!k.is_poisoned());
    assert_eq!(commit(&k, 20), Seq(2));

    // "Safe to retry, and a retry re-does the whole sequence from a fresh
    // root": the base it then writes is at the NEW head, and it is a base a
    // reopen actually loads.
    fs::remove_dir(dir.path().join("checkpoint.tmp")).unwrap();
    assert_eq!(k.checkpoint().unwrap(), Seq(2));
    assert!(ckpt_file(dir.path(), 2).exists());
    let k = reopen(k, dir.path());
    assert_eq!(items(&k), vec![10, 20]);
    assert_eq!(k.current_seq(), Seq(2));
}

/// §6: the full volume BEFORE the rename — `StorageFull` at the temp file's
/// creation, or at its fsync with the header and body written — answers
/// `CheckpointError::Io` of that kind, naming the step, with NO base and NO
/// `checkpoint.tmp` (the sync's removed before the failure is answered, the
/// creation's never made), the kernel not poisoned, the due flag cleared as
/// a landed call clears it; and the next call lands, the arm having fired
/// once (M-I5 (f): a failed checkpoint keeps no room on the volume).
#[test]
fn a_checkpoint_that_fails_before_its_rename_lands_no_base_and_keeps_no_tmp() {
    for step in [Step::CheckpointCreate, Step::CheckpointSync] {
        let (dir, k) = board_under(4, deferred_every(1));
        let tmp = dir.path().join("checkpoint.tmp");
        commit(&k, 10);
        assert!(k.checkpoint_due(), "{step:?}: the crossing set the flag");
        k.fail_the_next(step, io::ErrorKind::StorageFull);
        let e = match k.checkpoint() {
            Err(CheckpointError::Io(e)) => e,
            other => panic!("{step:?}: expected the write's I/O failure, got {other:?}"),
        };
        assert_eq!(e.kind(), io::ErrorKind::StorageFull, "{step:?}: the kind, unchanged: {e}");
        assert!(e.to_string().contains(&format!("{step:?}")), "{step:?}: names the step: {e}");
        assert_eq!(checkpoint_count(dir.path()), 0, "{step:?}: no base landed");
        assert!(k.newest_checkpoint().is_none());
        assert!(!tmp.exists(), "{step:?}: no temp file survives");
        assert!(!k.is_poisoned());
        assert!(!k.checkpoint_due(), "{step:?}: a failed call clears the flag like a landed one");
        assert!(k.armed_steps().is_empty(), "{step:?}: the arm fired once");
        assert_eq!(k.checkpoint().unwrap(), Seq(1), "{step:?}: the next call lands");
        assert!(ckpt_file(dir.path(), 1).exists());
        assert!(!tmp.exists());
    }
}

/// §6: the full volume PAST the rename — `StorageFull` at the directory's
/// fsync — answers `CheckpointError::Landed` naming the directory sync as
/// the step, the cause of that kind, AND leaves the base ON DISK:
/// `newest_checkpoint` has moved to this call's `Seq`, the file is there,
/// retention did not run (a third base stands where two are kept), no
/// `checkpoint.tmp` remains and the kernel is not poisoned — what
/// `CheckpointError::Landed`'s card says survives. The next open loads that
/// base; the next call lands and applies the retention the failed one did
/// not.
#[test]
fn a_checkpoint_that_fails_past_its_rename_leaves_the_base_on_disk() {
    let (dir, k) = board(&[]); // retain 2
    for x in 1..=2 {
        commit_and_land(&k, [x], x);
    }
    commit(&k, 3);
    k.fail_the_next(Step::CheckpointDirSync, io::ErrorKind::StorageFull);
    let e = match k.checkpoint() {
        Err(CheckpointError::Landed { step: LandedStep::DirectorySync, cause }) => cause,
        other => panic!("expected the directory sync's failure over a landed base, got {other:?}"),
    };
    assert_eq!(e.kind(), io::ErrorKind::StorageFull, "the kind, unchanged: {e}");
    assert!(e.to_string().contains("CheckpointDirSync"), "names the step: {e}");
    // The base LANDED: the rename published it before the failure…
    let newest = k.newest_checkpoint().expect("a base stands");
    assert_eq!(newest.seq, Seq(3), "this call's base");
    assert!(ckpt_file(dir.path(), 3).exists());
    // …and nothing after the rename ran: a third base where two are kept.
    assert_eq!(checkpoint_count(dir.path()), 3, "retention did not run");
    assert!(!dir.path().join("checkpoint.tmp").exists());
    assert!(!k.is_poisoned());
    assert!(k.armed_steps().is_empty(), "the arm fired once");

    // The next open loads that base.
    let k = reopen(k, dir.path());
    let recovery = k.recovery().expect("journaled");
    assert_eq!(recovery.start_point, Seq(3), "the landed base is the start point");
    assert!(recovery.skipped.is_empty());
    assert_eq!(items(&k), vec![1, 2, 3]);
    // …and the next call lands and applies the retention the failed one
    // did not.
    commit_and_land(&k, [4], 4);
    assert_eq!(checkpoint_count(dir.path()), 2);
    assert!(ckpt_file(dir.path(), 3).exists() && ckpt_file(dir.path(), 4).exists());
}

/// §6: A PANIC IN THE CHECKPOINT WRITE. The arm fires inside `checkpoint()`
/// and propagates, the kernel not poisoned; and through THE BACKSTOP — the
/// deferred cadence's second crossing with the flag still set, which runs
/// the checkpoint inline on the committing thread — it unwinds out of
/// `transact` AFTER the commit landed: the order advanced, the root
/// installed, nothing poisoned, the kernel committing on. What the unwind
/// LEAVES is the step's: a panic before the temp file's creation leaves
/// nothing; one at the temp file's sync — inside the published window,
/// where the `Err` arm's removal does not run for an unwind — leaves
/// `checkpoint.tmp` whole on disk, which the next open removes and reports
/// by its size (`stray_checkpoint_removed`: "the open one a crash left").
/// Either way the reopen holds every commit, the one the panic unwound out
/// of included.
#[test]
fn a_panic_in_the_checkpoint_write_unwinds_out_of_transact_after_the_commit_landed() {
    for (step, leaves_the_tmp) in [(Step::CheckpointCreate, false), (Step::CheckpointSync, true)] {
        let dir = tempdir().unwrap();
        let tmp = dir.path().join("checkpoint.tmp");
        let cfg = cfg_under(dir.path(), 4, deferred_every(1));
        let k = Kernel::open(cfg.clone(), genesis()).unwrap();
        commit(&k, 1);
        assert!(k.checkpoint_due(), "{step:?}: the first crossing, deferred");

        // Directly: the arm fires inside `checkpoint()` and propagates.
        k.panic_at_the_next(step);
        let unwound = catch_unwind(AssertUnwindSafe(|| k.checkpoint()));
        let payload = unwound.expect_err("the armed step unwinds the call");
        assert_eq!(panic_message(&*payload), format!("injected panic at {step:?}"));
        assert!(!k.is_poisoned());
        assert!(!k.checkpoint_due(), "{step:?}: cleared first, before the run that unwound");
        assert_eq!(tmp.exists(), leaves_the_tmp, "{step:?}: what the unwind leaves");
        assert_eq!(checkpoint_count(dir.path()), 0);

        // Through the backstop: a crossing with the flag clear defers; the
        // next, finding it set, runs inline — and unwinds out of `transact`.
        assert_eq!(commit(&k, 2), Seq(2));
        assert!(k.checkpoint_due(), "{step:?}: the second crossing, deferred again");
        k.panic_at_the_next(step);
        let unwound = catch_unwind(AssertUnwindSafe(|| commit(&k, 3)));
        let payload = unwound.expect_err("the backstop's checkpoint unwinds out of transact");
        assert_eq!(panic_message(&*payload), format!("injected panic at {step:?}"));
        // …AFTER the commit landed.
        assert_eq!(k.current_seq(), Seq(3), "{step:?}: the order advanced");
        assert_eq!(items(&k), vec![1, 2, 3], "{step:?}: the root installed");
        assert!(!k.is_poisoned());
        assert!(k.armed_steps().is_empty(), "{step:?}: the arm fired once");
        assert!(!k.checkpoint_due(), "{step:?}: the backstop's call cleared the flag first");
        assert_eq!(tmp.exists(), leaves_the_tmp, "{step:?}: what the unwind leaves");
        assert_eq!(checkpoint_count(dir.path()), 0, "{step:?}: no base landed");
        // The kernel commits on.
        assert_eq!(commit(&k, 4), Seq(4));

        // The reopen: the stray reported by its size where one was left —
        // a whole checkpoint, its header and its body — and every commit
        // held.
        let left = leaves_the_tmp.then(|| fs::metadata(&tmp).unwrap().len());
        assert!(left.is_none_or(|len| len > 88), "{step:?}: a header and a body: {left:?}");
        drop(k);
        let k = Kernel::open(cfg, genesis()).unwrap();
        assert_eq!(k.stray_checkpoint_removed(), left, "{step:?}: the open reports the stray");
        assert!(!tmp.exists());
        assert_eq!(items(&k), vec![1, 2, 3, 4]);
        assert_eq!(k.current_seq(), Seq(4));
    }
}

#[test]
fn an_auto_triggered_checkpoint_failure_never_fails_the_committed_txn() {
    // §3/§6: the txn is already durable and installed, so there is no sound
    // path for the checkpoint's error through TxnError — surfacing it would
    // un-acknowledge a real effect. It is logged and dropped.
    let dir = tempdir().unwrap();
    let cfg = cfg_under(dir.path(), 2, CheckpointPolicy::EveryN(1));
    let k = Kernel::open(cfg, FragileWorld::default()).unwrap();
    try_commit(&k, Fragility::Sound).unwrap();
    assert!(ckpt_file(dir.path(), 1).exists(), "the auto-trigger is live");
    let (_, seq) = try_commit(&k, Fragility::Break)
        .expect("the commit is durable and installed; its checkpoint's failure is not its own");
    assert_eq!(seq, Seq(2));
    assert!(!ckpt_file(dir.path(), 2).exists()); // the checkpoint did fail
    assert_eq!(k.current_seq(), Seq(2));
}

/// …and the landing ANSWERS what it reclaimed (§6, the kernel's read seam
/// for the landing's line): `None` before any landing, `Some(0)` for a
/// landing that removed no segment — it says so — and the removed segments'
/// lengths, read before their removal, for one that did.
#[test]
fn reclamation_floor_is_the_oldest_retained_checkpoint() {
    let (dir, k) = board(&[]); // retain 2
    assert_eq!(k.last_reclaimed_bytes(), None, "no landing yet");
    commit_blobs(&k, 4);
    assert_eq!(k.checkpoint().unwrap(), Seq(4));
    assert_eq!(
        k.last_reclaimed_bytes(),
        Some(0),
        "seg-1 is active and never range-reclaimed: a landing that reclaimed nothing says so"
    );
    commit_blobs(&k, 4); // txn 5 rotates into seg-5 (§1 name-by-firstSeq)
    assert_eq!(commit_blob(&k), Seq(9)); // …and txn 9 into seg-9, CLOSING seg-5
    assert!(
        seg_file(dir.path(), 9).exists(),
        "the fixture must rotate twice"
    );
    let seg1_len = fs::metadata(seg_file(dir.path(), 1)).unwrap().len();
    assert_eq!(k.checkpoint().unwrap(), Seq(9));
    // Reclamation dropped the closed segment wholly below the OLDEST retained
    // checkpoint (S_old = 4)…
    assert!(!seg_file(dir.path(), 1).exists());
    assert_eq!(
        k.last_reclaimed_bytes(),
        Some(seg1_len),
        "the removed segment's length, read before its removal"
    );
    // …and kept the closed one above it, which covers (4, 8]: a floor at the
    // NEWEST checkpoint deletes it (§6).
    assert!(
        seg_file(dir.path(), 5).exists(),
        "reclamation ran below the newest retained checkpoint, taking the journal \
         the older base replays"
    );
    drop(k);
    // That floor is what makes the fallback real: corrupt the newest
    // checkpoint and recovery replays from the older RETAINED base — genesis
    // is gone, so no other base can carry the answer.
    flip_last_byte(&ckpt_file(dir.path(), 9));
    let k = open(dir.path());
    assert_eq!(items(&k).len(), 9);
    assert_eq!(k.snapshot().world().sum, 9 * BLOB as u64);
    assert_eq!(k.current_seq(), Seq(9));
}

/// RETENTION AND RECLAMATION ARE TWO POLICIES (§6, `Reclaim`): the fixture
/// of `reclamation_floor_is_the_oldest_retained_checkpoint` under
/// `Reclaim::Never` — two retained, three landings, the journal rotating
/// between them — keeps the newest two bases exactly as the reclaiming arm
/// does, naming the one it removes, and reclaims NOTHING: every segment
/// since genesis stands, each landing answering `Some(0)`, and a history
/// read below the oldest base answers by the fold from genesis, where the
/// reclaiming arm refuses it. Then the journal reopened under
/// `Reclaim::BelowOldestRetained`: its first landing reclaims below the
/// oldest base kept, the segments the other arm left are gone, and the same
/// read refuses `Reclaimed` naming that base as the floor — the policy is an
/// open's, read once and kept nowhere.
#[test]
fn never_keeps_every_segment_while_the_usual_bases_stand_and_folds_from_genesis_below_them() {
    let dir = tempdir().unwrap();
    let mut cfg = cfg_fsync(dir.path()); // retain 2
    let Durability::Fsync { reclaim, .. } = &mut cfg.durability else { unreachable!("journaled") };
    *reclaim = Reclaim::Never;
    let k = Kernel::open(cfg, genesis()).unwrap();
    commit_blobs(&k, 4); // Seqs 1..=4 fill seg-1 past the threshold
    assert_eq!(k.checkpoint().unwrap(), Seq(4)); // A
    assert_eq!(k.last_reclaimed_bytes(), Some(0));
    commit_blobs(&k, 4); // 5 rotates into seg-5; 6..=8 fill it
    assert_eq!(commit_blob(&k), Seq(9)); // 9 rotates into seg-9, CLOSING seg-5
    let a_len = fs::metadata(ckpt_file(dir.path(), 4)).unwrap().len();
    assert_eq!(k.checkpoint().unwrap(), Seq(9)); // B: keeps {A, B}
    // The reclaiming arm drops seg-1 here, wholly below A; this one keeps it.
    assert!(seg_file(dir.path(), 1).exists(), "nothing reclaimed below the oldest base");
    assert_eq!(k.last_reclaimed_bytes(), Some(0), "a landing that reclaimed nothing says so");
    commit_blobs(&k, 3); // 10..=12 fill seg-9 past the threshold
    assert_eq!(commit_blob(&k), Seq(13)); // 13 rotates into seg-13, CLOSING seg-9
    assert_eq!(k.checkpoint().unwrap(), Seq(13)); // C: keeps {B, C}, removes A
    // Retention as under the other arm: the newest two, the oldest named.
    assert_eq!(checkpoint_count(dir.path()), 2);
    assert!(!ckpt_file(dir.path(), 4).exists(), "A, the oldest of three, goes");
    assert!(ckpt_file(dir.path(), 9).exists() && ckpt_file(dir.path(), 13).exists());
    assert_eq!(k.last_removed_checkpoints(), vec![(Seq(4), a_len)]);
    // …and the journal whole: every segment since genesis.
    for first_seq in [1, 5, 9, 13] {
        assert!(seg_file(dir.path(), first_seq).exists(), "seg-{first_seq} stands");
    }
    assert_eq!(k.last_reclaimed_bytes(), Some(0));
    // Below the oldest base, B at 9: no retained checkpoint stands in, and
    // genesis does, while the journal reaches it — the fold over 1..=6.
    let below = k.world_at(Seq(6)).unwrap();
    assert_eq!(world_items(&below).len(), 6, "folded from genesis through the kept journal");
    assert_eq!(below.sum, 6 * BLOB as u64);
    assert_eq!(world_items(&k.world_at(Seq(2)).unwrap()).len(), 2);
    assert!(k.chain_at(Seq(0)).is_ok(), "genesis itself answers, the journal reaching it");
    assert!(k.attestation_at(Seq(1)).is_ok(), "…and the slot of the first transaction");

    // The same journal under the reclaiming arm: one more landing, and the
    // segments the other arm kept below the oldest base are gone.
    let k = reopen(k, dir.path());
    assert_eq!(k.recovery().unwrap().start_point, Seq(13), "C loaded");
    assert_eq!(commit(&k, 14), Seq(14));
    assert_eq!(k.checkpoint().unwrap(), Seq(14)); // D: keeps {C, D}, reclaims below C
    assert_eq!(checkpoint_count(dir.path()), 2);
    for first_seq in [1, 5, 9] {
        assert!(!seg_file(dir.path(), first_seq).exists(), "seg-{first_seq} reclaimed below C");
    }
    assert!(seg_file(dir.path(), 13).exists(), "the segment C stands in is the active one");
    assert!(k.last_reclaimed_bytes().unwrap() > 0, "the bytes of the three segments");
    let err = k.world_at(Seq(6)).expect_err("below the oldest base, genesis gone");
    assert!(
        matches!(err, HistoryError::Reclaimed { floor: Some(Seq(13)), .. }),
        "the floor is the oldest base kept: {err:?}"
    );
}

/// Checks that a landing asks what is still needed before it gives it up.
///
/// One base is kept by the count, so each landing would otherwise take the
/// base before it and every segment below its own. While the embedder
/// answers a position below the new base, that position's older base and the
/// journal above it stay, and every position past the answer is read with
/// its world and its slot, whatever landings come: never more than one base
/// past the count, the bases between going. A first landing has no older
/// base, and genesis stands in for it. The first landing whose answer needs
/// nothing gives up all that was held, and says that it held nothing. Where
/// no base lies at or below the answer and genesis is gone, the oldest base
/// is the one that stays.
#[test]
fn a_landing_keeps_what_its_embedder_still_needs_and_the_next_one_gives_it_up() {
    let (dir, k) = board_under(1, CheckpointPolicy::Manual);
    let needed = Arc::new(AtomicU64::new(2));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (answer, heard) = (Arc::clone(&needed), Arc::clone(&asked));
    k.ask_before_giving_up(move |landed| {
        heard.lock().unwrap().push(landed);
        Seq(answer.load(Ordering::Relaxed))
    });
    let bases = |dir: &Path| -> Vec<u64> {
        (0..=20).filter(|&seq| ckpt_file(dir, seq).exists()).collect()
    };
    // The first position past the answer, which stands on the most.
    let reads_past = |k: &Kernel<TestWorld>, answer: u64| {
        let at = answer + 1;
        assert_eq!(world_items(&k.world_at(Seq(at)).unwrap()).len() as u64, at);
        assert!(k.world_at(Seq(answer)).is_ok(), "the boundary before {at}");
        assert!(k.attestation_at(Seq(at)).is_ok(), "the slot of {at}");
    };

    // The first landing: no older base, and genesis stands in for it.
    assert_eq!(k.last_held_back(), None, "no landing yet");
    commit_blobs(&k, 5); // 1..=4 fill seg-1, 5 rotates into seg-5
    assert_eq!(k.checkpoint().unwrap(), Seq(5));
    let held = k.last_held_back().expect("the journal is held back");
    assert_eq!((held.needed_above, held.checkpoint), (Seq(2), None), "genesis is the base");
    assert_eq!(held.journal_bytes, fs::metadata(seg_file(dir.path(), 1)).unwrap().len());
    assert_eq!(k.last_reclaimed_bytes(), Some(0));
    reads_past(&k, 2);

    // The base at 5 is the older one from here on, whatever lands above it.
    needed.store(6, Ordering::Relaxed);
    for landing in [9, 13] {
        commit_blobs(&k, 4);
        assert_eq!(k.checkpoint().unwrap(), Seq(landing));
        assert_eq!(bases(dir.path()), [5, landing], "one base past the count, never a second");
        assert_eq!(k.last_held_back().and_then(|held| held.checkpoint), Some(Seq(5)));
        assert!(!seg_file(dir.path(), 1).exists(), "below the older base the journal goes");
        assert!(seg_file(dir.path(), 5).exists(), "above it the journal stays");
        reads_past(&k, 6);
    }

    // Nothing needed: the next landing gives up what the two before held.
    needed.store(u64::MAX, Ordering::Relaxed);
    commit_blobs(&k, 1);
    assert_eq!(k.checkpoint().unwrap(), Seq(14));
    assert_eq!(k.last_held_back(), None);
    assert_eq!(bases(dir.path()), [14]);
    assert!(!seg_file(dir.path(), 5).exists() && !seg_file(dir.path(), 9).exists());
    let heard = asked.lock().unwrap().clone();
    assert_eq!(
        heard,
        [5, 5, 9, 9, 13, 13, 14].map(Seq),
        "each landing asks by its own base, and ahead of it by the one that held something"
    );

    // An answer below every base with genesis gone: the oldest base stays.
    needed.store(3, Ordering::Relaxed);
    commit_blobs(&k, 4);
    assert_eq!(k.checkpoint().unwrap(), Seq(18));
    assert_eq!(bases(dir.path()), [14, 18]);
}

/// Checks that what was held back never stands in the next base's room.
///
/// A call whose base finds no room on the volume, its first step refused, has
/// let go ahead of it of what nothing needs any more, base and journal, and
/// says so though it failed: so the call after it finds that room.
#[test]
fn what_was_held_back_goes_before_the_next_base_is_written() {
    for (count, held) in [(1, vec![5, 9]), (2, vec![5, 9, 13])] {
        let (dir, k, needed) = board_holding_one_back(count);
        assert_eq!(bases_in(dir.path()), held, "{count} kept, and one older");
        assert!(k.last_made_room().is_empty(), "no landing but the last held anything");
        needed.store(u64::MAX, Ordering::Relaxed);
        no_room(&k);
        assert_eq!(bases_in(dir.path()), held[1..], "{count} kept");
        assert!(!seg_file(dir.path(), 5).exists(), "and the journal below the kept ones");
        let made_room = k.last_made_room();
        assert_eq!(made_room.checkpoints.len(), 1, "said of a call that failed");
        assert!(made_room.journal_bytes > 0);
        commit_blobs(&k, 1);
        let at = k.checkpoint().unwrap();
        assert_eq!(bases_in(dir.path()).last(), Some(&at.0));
        assert_eq!(k.last_held_back(), None);
    }
}

/// Checks that room is made while something is needed, and of no more than one.
///
/// The older base stays and a counted one goes, so that with the new base no
/// more stand than the settings name and one. The call fails, and nothing is
/// needed after it: the older one is then one of as many as are kept, and
/// stays with them until a base lands, whatever call fails meanwhile.
#[test]
fn a_landing_that_finds_no_room_leaves_as_many_bases_as_are_kept() {
    for (count, room_made) in [(1, vec![5]), (2, vec![5, 13]), (3, vec![5, 13, 17])] {
        let (dir, k, needed) = board_holding_one_back(count);
        let newest = k.newest_checkpoint();
        no_room(&k);
        assert_eq!(bases_in(dir.path()), room_made, "{count} kept: no more ahead of a base");
        assert_eq!(k.last_made_room().checkpoints.len(), 1, "said of a call that failed");
        assert_eq!(k.newest_checkpoint(), newest, "{count} kept: the newest is named still");
        assert!(k.world_at(Seq(7)).is_ok(), "the first position past the answer still reads");

        needed.store(u64::MAX, Ordering::Relaxed);
        no_room(&k);
        assert!(k.give_up_what_was_held().unwrap().is_empty(), "nor between two landings");
        assert_eq!(bases_in(dir.path()), room_made, "{count} kept, and as many stand");
        assert!(k.last_made_room().is_empty() && !k.last_made_room().kept_to_open);
        commit_blobs(&k, 1);
        let at = k.checkpoint().unwrap();
        let left: Vec<u64> = [&room_made[1..], &[at.0]].concat();
        let left = &left[left.len() - count..];
        assert_eq!(bases_in(dir.path()), left, "{count} kept: it goes with the next that lands");
        assert_eq!(k.last_held_back(), None);
    }
}

/// Checks that no base goes on the strength of one whose name is not sure.
///
/// The directory's sync failed after that base's rename, so a loss of power
/// may take it. The call after it, whose own base is refused, leaves the base
/// before it alone; and where an embedder needs what lies above it, the older
/// base kept for that is one whose name the disk holds.
#[test]
fn a_base_whose_name_is_not_sure_stands_in_for_no_other() {
    let (dir, k) = board_under(1, CheckpointPolicy::Manual);
    let stands = |seq| ckpt_file(dir.path(), seq).exists();
    commit_blobs(&k, 5);
    assert_eq!(k.checkpoint().unwrap(), Seq(5));
    commit_blobs(&k, 4);
    k.fail_the_next(Step::CheckpointDirSync, io::ErrorKind::Other);
    assert!(matches!(k.checkpoint(), Err(CheckpointError::Landed { .. })), "9 is not sure");
    k.fail_the_next(Step::CheckpointCreate, io::ErrorKind::StorageFull);
    assert!(k.checkpoint().is_err());
    assert!(stands(5) && stands(9), "5 is what a loss of power leaves");

    commit_blobs(&k, 4);
    k.ask_before_giving_up(|_| Seq(10));
    assert_eq!(k.checkpoint().unwrap(), Seq(13));
    assert!(stands(5) && !stands(9), "what lies above 10 is read from 5, never from 9");
    assert_eq!(k.last_held_back().and_then(|held| held.checkpoint), Some(Seq(5)));
}

/// The seqs of the bases that stand in `dir`, ascending.
fn bases_in(dir: &Path) -> Vec<u64> {
    (0..=60).filter(|&seq| ckpt_file(dir, seq).exists()).collect()
}

/// A landing of `k`'s whose own base finds no room on the volume.
#[track_caller]
fn no_room<W: WorldState>(k: &Kernel<W>) {
    k.fail_the_next(Step::CheckpointCreate, io::ErrorKind::StorageFull);
    assert!(k.checkpoint().is_err(), "its base finds no room");
}

/// Checks what an unsure base is worth where no other serves the need.
///
/// The name of the base at 6 is not sure, and what the embedder needs lies
/// right above it, with no sure base and no genesis below. It stays past the
/// count, so that every position needed reads. But it takes no counted base's
/// place, since a loss of power can take it: the call that finds no room
/// leaves all three, and says so.
#[test]
fn an_unsure_base_serves_a_need_and_makes_no_room() {
    let (dir, k) = board_under(2, CheckpointPolicy::Manual);
    let needed = Arc::new(AtomicU64::new(u64::MAX));
    let answer = Arc::clone(&needed);
    k.ask_before_giving_up(move |_| Seq(answer.load(Ordering::Relaxed)));
    commit_blobs(&k, 5); // seg-1 is closed, and goes with 7's landing
    assert_eq!(k.checkpoint().unwrap(), Seq(5));
    commit(&k, 1);
    k.fail_the_next(Step::CheckpointDirSync, io::ErrorKind::Other);
    assert!(k.checkpoint().is_err(), "6 is not sure");
    commit(&k, 1);
    assert_eq!(k.checkpoint().unwrap(), Seq(7));
    assert!(!seg_file(dir.path(), 1).exists(), "genesis is out of reach");
    needed.store(6, Ordering::Relaxed);
    commit(&k, 1);
    assert_eq!(k.checkpoint().unwrap(), Seq(8));
    assert_eq!(bases_in(dir.path()), [6, 7, 8]);
    assert_eq!(k.last_held_back().and_then(|held| held.checkpoint), Some(Seq(6)));
    commit(&k, 1);
    no_room(&k);
    assert_eq!(bases_in(dir.path()), [6, 7, 8], "7 is worth more to an open than 6");
    assert!(k.last_made_room().kept_to_open);
    assert!(k.world_at(Seq(6)).is_ok() && k.attestation_at(Seq(7)).is_ok());
}

/// Checks that nothing goes ahead of a landing where no embedder asks.
///
/// The board stands with one base more than this run keeps, and with room or
/// without, both policies are applied once the new base stands.
#[test]
fn where_nobody_asks_nothing_goes_ahead_of_a_landing() {
    let (dir, k) = board_under(2, CheckpointPolicy::Manual);
    for commits in [5, 4] {
        commit_blobs(&k, commits);
        k.checkpoint().unwrap();
    }
    drop(k);
    let k = reopen_under(dir.path(), 1);
    commit_blobs(&k, 1);
    no_room(&k);
    assert_eq!(bases_in(dir.path()), [5, 9]);
    assert!(k.last_made_room().is_empty() && !k.last_made_room().kept_to_open);
    assert_eq!(k.checkpoint().unwrap(), Seq(10));
    assert_eq!(bases_in(dir.path()), [10]);
}

/// A journal in `dir` that keeps `retain` bases, under `policy`.
fn cfg_reclaiming(dir: &Path, retain: usize, policy: Reclaim) -> KernelConfig {
    let mut cfg = cfg_under(dir, retain, CheckpointPolicy::Manual);
    let Durability::Fsync { reclaim, .. } = &mut cfg.durability else { unreachable!("journaled") };
    *reclaim = policy;
    cfg
}

/// Checks that what an earlier run held back makes room under either policy.
///
/// Nothing needs it in this run, which opened from the newest base: it goes
/// ahead of the first landing, which so finds its room, also where the whole
/// journal is kept and an open reaches back to genesis.
#[test]
fn what_an_earlier_run_held_back_makes_room_under_either_policy() {
    for reclaim in [Reclaim::BelowOldestRetained, Reclaim::Never] {
        let (dir, k, _) = board_holding_one_back_under(2, reclaim);
        drop(k);
        let k = Kernel::open(cfg_reclaiming(dir.path(), 2, reclaim), genesis()).unwrap();
        k.ask_before_giving_up(|_| Seq(u64::MAX));
        commit_blobs(&k, 1);
        no_room(&k);
        assert_eq!(bases_in(dir.path()), [9, 13], "{reclaim:?}");
        assert!(!k.last_made_room().kept_to_open, "{reclaim:?}");
        assert_eq!(seg_file(dir.path(), 5).exists(), matches!(reclaim, Reclaim::Never));
    }
}

/// What nobody has noticed of a board: what an older base cannot be opened by.
#[derive(Clone, Copy, Debug)]
enum Unseen {
    /// A bit has rotted in a closed segment between it and the newest.
    Rot,
    /// A bit has rotted in its own body, its header whole.
    Body,
    /// Bytes no writer left follow a closed segment's last commit.
    Junk,
    /// A segment between the two is not there, as in a copy taken meanwhile.
    Missing,
    /// Its own bytes are whole and hold no world this build reads.
    OfAnotherLayout,
}

impl Unseen {
    /// Does it to the board in `dir`, whose oldest base is the one at 5.
    fn befall(self, dir: &Path) {
        let between = seg_file(dir, 5); // 5 to 8, closed by 9
        match self {
            Unseen::Rot => rot_frame(&between, frame_spans(&between)[4]),
            Unseen::Body => drop(flip_last_byte(&ckpt_file(dir, 5))),
            Unseen::Junk => append_bytes(&between, &[7; 64]),
            Unseen::Missing => fs::remove_file(between).unwrap(),
            Unseen::OfAnotherLayout => put_a_body_in(&ckpt_file(dir, 5), &[]),
        }
    }
}

/// Puts `body` in the place of the checkpoint's at `path`, its header held to it.
///
/// The header (§6): the magic and the seq, then the body's checksum, its
/// length, the chain and the body's hash.
fn put_a_body_in(path: &Path, body: &[u8]) {
    let mut data = fs::read(path).unwrap()[..88].to_vec();
    data[12..16].copy_from_slice(&crc32c::crc32c(body).to_le_bytes());
    data[16..24].copy_from_slice(&(body.len() as u64).to_le_bytes());
    data[56..88].copy_from_slice(&Sha256::digest(body));
    data.extend_from_slice(body);
    fs::write(path, data).unwrap();
}

/// Checks that nothing a later open could need goes ahead of a landing.
///
/// The board has one base more than this run keeps, and the oldest opens no
/// board, for one reason or another that nobody has noticed; so it is too
/// where the damage came while the kernel ran. The run was opened from the
/// newest. Where the oldest is needed, a newer one would make the room of the
/// next in its stead, and does not: all stay, and the call says that it kept
/// what was to go. Where nothing is needed the oldest goes, which the board
/// opens without. Either way it opens with every commit after a landing that
/// found no room, for each count.
#[test]
fn a_base_goes_ahead_of_a_landing_only_where_the_board_opens_without_it() {
    let settings =
        [(1, 6, false), (2, u64::MAX, false), (1, u64::MAX, false), (2, 6, false), (1, 6, true)];
    for (unseen, settings) in [
        (Unseen::Rot, &settings[..]),
        (Unseen::Body, &settings[..1]),
        (Unseen::Junk, &settings[..1]),
        (Unseen::Missing, &settings[..2]),
        (Unseen::OfAnotherLayout, &settings[..2]),
    ] {
        for &(count, needed, while_it_runs) in settings {
            let case = format!(
                "{unseen:?}, {count} kept, needed above {needed}, while it runs: {while_it_runs}"
            );
            let (dir, k) = board_under(count + 1, CheckpointPolicy::Manual);
            commit_blobs(&k, 1);
            for _ in 0..=count {
                commit_blobs(&k, 4);
                k.checkpoint().unwrap();
            }
            let commits = world_items(k.snapshot().world()).len();
            drop(k);
            let bases = bases_in(dir.path());
            assert_eq!((bases[0], bases.len()), (5, count + 1), "{case}");
            assert!(!seg_file(dir.path(), 1).exists(), "genesis is out of reach");
            if !while_it_runs {
                unseen.befall(dir.path());
            }

            let k = reopen_under(dir.path(), count);
            k.ask_before_giving_up(move |_| Seq(needed));
            if while_it_runs {
                unseen.befall(dir.path());
            }
            commit_blobs(&k, 1);
            no_room(&k);
            let goes = usize::from(needed == u64::MAX);
            assert_eq!(bases_in(dir.path()), bases[goes..], "{case}");
            assert_eq!(k.last_made_room().kept_to_open, goes == 0, "{case}: it is said");
            drop(k);

            let k = reopen_under(dir.path(), count);
            assert_eq!(world_items(k.snapshot().world()).len(), commits + 1, "{case}");
            k.checkpoint().unwrap();
            assert_eq!(bases_in(dir.path()).len(), count, "{case}: with room it goes");
        }
    }
}

/// A world that takes its records in their order alone, and panics at another.
#[derive(Clone, Serialize, Deserialize)]
struct InOrder {
    next: u64,
}

impl WorldState for InOrder {
    type Record = (u64, Vec<u8>);

    fn apply(&self, _at: Seq, record: &(u64, Vec<u8>)) -> Self {
        assert_eq!(record.0, self.next, "a record out of its order");
        InOrder { next: self.next + 1 }
    }
}

/// Checks that an older base an open would panic over costs a landing nothing.
///
/// The base at 5 is needed. It reads whole and decodes, and its world is not
/// the one the journal goes on from. Nothing goes ahead, and the landing
/// itself is made.
#[test]
fn an_older_base_whose_fold_panics_is_one_the_board_does_not_open_from() {
    let dir = tempdir().unwrap();
    let open = |retain| {
        let cfg = cfg_under(dir.path(), retain, CheckpointPolicy::Manual);
        Kernel::open(cfg, InOrder { next: 1 }).unwrap()
    };
    let commit = |k: &Kernel<InOrder>, n| (1..=n).for_each(|_| {
        let next = k.snapshot().world().next;
        try_commit(k, (next, vec![7; BLOB])).unwrap();
    });
    let k = open(2);
    commit(&k, 5);
    k.checkpoint().unwrap();
    commit(&k, 4);
    k.checkpoint().unwrap();
    drop(k);
    let later = fs::read(ckpt_file(dir.path(), 9)).unwrap();
    put_a_body_in(&ckpt_file(dir.path(), 5), &later[88..]);

    let k = open(1);
    k.ask_before_giving_up(|_| Seq(6));
    commit(&k, 1);
    no_room(&k);
    assert_eq!(bases_in(dir.path()), [5, 9]);
    assert!(k.last_made_room().kept_to_open);
    assert_eq!(k.checkpoint().unwrap(), Seq(10));
    assert_eq!(bases_in(dir.path()), [5, 10]);
}

/// [`board_holding_one_back_under`] the policy that reclaims the journal.
fn board_holding_one_back(count: usize) -> (TempDir, Kernel<TestWorld>, Arc<AtomicU64>) {
    board_holding_one_back_under(count, Reclaim::BelowOldestRetained)
}

/// A board that keeps `count` bases and landed one more, with its embedder's
/// answer: 5, held for what lies above 6, and 9, 13 and so on.
fn board_holding_one_back_under(
    count: usize,
    reclaim: Reclaim,
) -> (TempDir, Kernel<TestWorld>, Arc<AtomicU64>) {
    let dir = tempdir().unwrap();
    let k = Kernel::open(cfg_reclaiming(dir.path(), count, reclaim), genesis()).unwrap();
    let needed = Arc::new(AtomicU64::new(6));
    let answer = Arc::clone(&needed);
    k.ask_before_giving_up(move |_| Seq(answer.load(Ordering::Relaxed)));
    for landing in 0..=count as u64 {
        commit_blobs(&k, if landing == 0 { 5 } else { 4 });
        assert_eq!(k.checkpoint().unwrap(), Seq(5 + 4 * landing));
    }
    assert_eq!(bases_in(dir.path()).len(), count + 1);
    (dir, k, needed)
}

/// Checks the same of the bases that one run landed, damaged since.
///
/// While something is needed the newer makes the room, the older opening the
/// board. Both are read again at each landing, whole, and the journal between
/// them: once a bit has rotted in either the newer stays, and the board opens
/// from it.
#[test]
fn a_held_base_is_read_again_before_a_newer_one_makes_room() {
    for unseen in [Unseen::Rot, Unseen::Body] {
        let (dir, k, _) = board_holding_one_back(1);
        no_room(&k);
        assert_eq!(bases_in(dir.path()), [5], "9 made the room");
        assert_eq!(k.checkpoint().unwrap(), Seq(9));

        unseen.befall(dir.path());
        commit_blobs(&k, 1);
        no_room(&k);
        assert_eq!(bases_in(dir.path()), [5, 9], "{unseen:?}: from 5 the board opens no more");
        drop(k);
        assert_eq!(items(&reopen_under(dir.path(), 1)).len(), 10, "{unseen:?}");
    }
}

/// Checks that the base held goes only once one that stays has read whole.
///
/// Nothing needs it any more, and a bit has rotted in the newest since that
/// landed. With one kept it stays, and the board opens from it; with two the
/// one between them opens the board as well, and it goes.
#[test]
fn a_base_held_back_goes_once_one_that_stays_has_read_whole() {
    for (count, left) in [(1, vec![5, 9]), (2, vec![9, 13])] {
        let (dir, k, needed) = board_holding_one_back(count);
        flip_last_byte(&ckpt_file(dir.path(), 5 + 4 * count as u64));
        needed.store(u64::MAX, Ordering::Relaxed);
        let commits = items(&k).len();
        no_room(&k);
        assert_eq!(bases_in(dir.path()), left, "{count} kept");
        drop(k);
        let k = reopen_under(dir.path(), count);
        assert_eq!(k.recovery().unwrap().start_point, Seq(left[0]), "{count} kept");
        assert_eq!(items(&k).len(), commits, "{count} kept");
    }
}

/// Checks that as many bases open the board as are kept, room made or not.
///
/// Two are kept, and an older one held. It takes the place of the middle one
/// only while the board opens from it: with a segment between the two gone it
/// does not, and the middle one stays, from which the board opens once the
/// newest is damaged.
#[test]
fn a_held_base_takes_the_place_of_a_counted_one_only_where_it_opens_the_board() {
    for unseen in [None, Some(Unseen::Missing)] {
        let (dir, k, _) = board_holding_one_back(2);
        assert_eq!(bases_in(dir.path()), [5, 9, 13]);
        if let Some(unseen) = unseen {
            unseen.befall(dir.path());
        }
        no_room(&k);
        drop(k);
        flip_last_byte(&ckpt_file(dir.path(), 13));
        let k = reopen_under(dir.path(), 2);
        let start = if unseen.is_none() { 5 } else { 9 };
        assert_eq!(k.recovery().unwrap().start_point, Seq(start), "{unseen:?}");
        assert_eq!(items(&k).len(), 13, "{unseen:?}");
    }
}

/// Checks that damage above both bases keeps no room from the next one.
///
/// No base that stands opens the board then, so either is worth no more than
/// the other: the one that is needed stays, or the newer where nothing is.
/// The next base finds its room, and the board opens from that.
#[test]
fn damage_above_every_base_holds_nothing_back() {
    for (still_needed, left) in [(6, [5]), (u64::MAX, [9])] {
        let (dir, k, needed) = board_holding_one_back(1);
        commit_blobs(&k, 2);
        let above = seg_file(dir.path(), 9);
        rot_frame(&above, frame_spans(&above)[2]); // the record at 10
        needed.store(still_needed, Ordering::Relaxed);
        no_room(&k);
        assert_eq!(bases_in(dir.path()), left, "needed above {still_needed}");
        assert_eq!(k.checkpoint().unwrap(), Seq(11));
        drop(k);
        assert_eq!(items(&reopen_under(dir.path(), 1)).len(), 11);
    }
}

/// Checks that no run relies on a base whose name an earlier one was unsure of.
///
/// In some landings of the runs before, each a list here, the directory's
/// sync failed, and later ones ended well. This run's first landing finds no
/// room, and then the power goes and takes every such name that still stands.
/// The board opens with every commit, for each count kept, a lowered one too.
#[test]
fn a_loss_of_power_takes_no_name_that_room_was_made_on_the_strength_of() {
    let (ok, no) = (true, false);
    for (count, runs, last) in [
        (1, vec![vec![ok, no]], 1),
        (2, vec![vec![ok, ok, no, no]], 2),
        (2, vec![vec![ok, ok, no], vec![ok, no]], 2),
        (2, vec![vec![ok, ok, no], vec![ok]], 1),
        (2, vec![vec![ok, ok, no, ok, no]], 2),
        (3, vec![vec![ok, ok, ok, no, no], vec![ok], vec![no]], 3),
        (2, vec![vec![no]], 2),
        (2, vec![vec![no, ok, no]], 2),
        (2, vec![vec![no], vec![ok, no]], 1),
    ] {
        let case = format!("{count} kept, then {last}, the syncs of each run {runs:?}");
        let dir = tempdir().unwrap();
        let mut unsure = Vec::new();
        for (run, syncs) in runs.iter().enumerate() {
            let k = reopen_under(dir.path(), count);
            k.ask_before_giving_up(|_| Seq(u64::MAX));
            if run == 0 {
                commit_blobs(&k, 5); // seg-1 is closed, and goes with the first sound one
            }
            for &ends_well in syncs {
                commit(&k, 1);
                if !ends_well {
                    k.fail_the_next(Step::CheckpointDirSync, io::ErrorKind::Other);
                    unsure.push(k.current_seq().0);
                }
                assert_eq!(k.checkpoint().is_ok(), ends_well, "{case}");
            }
        }

        let k = reopen_under(dir.path(), last);
        k.ask_before_giving_up(|_| Seq(u64::MAX));
        commit(&k, 1);
        let commits = items(&k).len();
        no_room(&k);
        drop(k);
        for seq in unsure {
            let _ = fs::remove_file(ckpt_file(dir.path(), seq));
        }
        let k = reopen_under(dir.path(), last);
        assert_eq!(items(&k).len(), commits, "{case}: every commit is there");
    }
}

/// A closed board whose one base embodies its first segment to the last commit.
///
/// That base is the one at 4. The commit at 5 closed the segment after it had
/// landed, so its landing gave nothing up, and nobody held anything back.
fn young_board(count: usize) -> TempDir {
    young_board_at(count, 4)
}

/// A closed board whose one base is at `base`, with one commit above it.
///
/// At 4 it is [`young_board`]'s. At 9 two segments were closed before that
/// base landed, and each stands.
fn young_board_at(count: usize, base: u64) -> TempDir {
    let (dir, k) = board_under(count, CheckpointPolicy::Manual);
    commit_blobs(&k, base as usize);
    assert_eq!(k.checkpoint().unwrap(), Seq(base));
    commit_blobs(&k, 1);
    assert!(seg_file(dir.path(), 5).exists(), "the first segment is closed");
    dir
}

/// The first positions of the segments that stand in `dir`, ascending.
fn segments_in(dir: &Path) -> Vec<u64> {
    (1..=60).filter(|&seq| seg_file(dir, seq).exists()).collect()
}

/// The files of the closed board in `dir`, in a directory of their own.
fn copy_of(dir: &Path) -> TempDir {
    let copy = tempdir().unwrap();
    copy_dir(dir, copy.path());
    copy
}

/// Checks that the board in `dir` opens with every one of `commits`.
#[track_caller]
fn opens_with(dir: &Path, count: usize, commits: usize, case: &str) {
    let opened = Kernel::open(cfg_under(dir, count, CheckpointPolicy::Manual), genesis());
    let k = opened.unwrap_or_else(|e| panic!("{case}: does not open: {e}"));
    assert_eq!(items(&k).len(), commits, "{case}: every commit");
}

/// Checks that a board's first landing gives up none of its journal.
///
/// Two segments are closed when it lands. They stand until a second base
/// does, in this run or a later one, whatever finds no room meanwhile, and
/// the board opens from genesis where the one base is damaged. Nobody asked
/// for them, so nothing says that they are held. The second landing gives up
/// all of them that the count leaves no reason for.
#[test]
fn a_boards_first_landing_keeps_its_journal_until_a_second_base_stands() {
    for (count, asks, a_later_run) in
        [(1, false, true), (1, true, false), (2, false, false), (2, true, true), (3, true, true)]
    {
        let case = format!("{count} kept, asks: {asks}, a later run: {a_later_run}");
        let ask = |k: &Kernel<TestWorld>| {
            if asks {
                k.ask_before_giving_up(|_| Seq(u64::MAX));
            }
        };
        let (dir, mut k) = board_under(count, CheckpointPolicy::Manual);
        ask(&k);
        commit_blobs(&k, 9);
        let len = |first| fs::metadata(seg_file(dir.path(), first)).unwrap().len();
        let closed = len(1) + len(5);
        assert_eq!(k.checkpoint().unwrap(), Seq(9));
        assert_eq!(k.last_reclaimed_bytes(), Some(0), "{case}");
        assert_eq!(k.last_held_back(), None, "{case}");
        if a_later_run {
            drop(k);
            k = reopen_under(dir.path(), count);
            ask(&k);
        }
        commit(&k, 1);
        no_room(&k);
        assert!(k.last_made_room().is_empty(), "{case}");
        assert!(k.give_up_what_was_held().unwrap().is_empty(), "{case}");
        assert_eq!(segments_in(dir.path()), [1, 5, 9], "{case}");
        let damaged = copy_of(dir.path());
        flip_last_byte(&ckpt_file(damaged.path(), 9));
        opens_with(damaged.path(), count, 10, &case);

        assert_eq!(k.checkpoint().unwrap(), Seq(10));
        assert_eq!(k.last_reclaimed_bytes(), Some(closed), "{case}");
        assert_eq!(segments_in(dir.path()), [9], "{case}");
    }
}

/// Checks that a need that ends leaves a lone base the journal below it.
///
/// The first landing kept the closed segments for its embedder too, and said
/// so. Once nothing needs them they are not held any more, and they stay as
/// the board's own second start, at its word and ahead of a landing.
#[test]
fn a_need_that_ends_takes_no_journal_from_a_lone_base() {
    for count in [1, 2] {
        let (dir, k) = board_under(count, CheckpointPolicy::Manual);
        let needed = Arc::new(AtomicU64::new(0));
        let answer = Arc::clone(&needed);
        k.ask_before_giving_up(move |_| Seq(answer.load(Ordering::Relaxed)));
        commit_blobs(&k, 5);
        assert_eq!(k.checkpoint().unwrap(), Seq(5));
        assert!(k.last_held_back().is_some_and(|held| held.journal_bytes > 0));
        needed.store(u64::MAX, Ordering::Relaxed);
        assert!(k.give_up_what_was_held().unwrap().is_empty(), "{count} kept");
        assert_eq!(k.last_held_back(), None, "{count} kept");
        no_room(&k);
        assert_eq!(segments_in(dir.path()), [1, 5], "{count} kept");
        drop(k);
        flip_last_byte(&ckpt_file(dir.path(), 5));
        opens_with(dir.path(), count, 5, &format!("{count} kept"));
    }
}

/// Checks that only a base that can be relied on ends a board's youth.
///
/// The first base is damaged, and the open passed over it; or a loss of power
/// can take its name. Beside it the second landing's own base is alone, so
/// the journal stays until the third has landed.
#[test]
fn a_base_that_is_not_to_be_relied_on_is_no_second_start() {
    for count in [1, 2] {
        for passed_over in [true, false] {
            let case = format!("{count} kept, passed over: {passed_over}");
            let (dir, mut k) = board_under(count, CheckpointPolicy::Manual);
            commit_blobs(&k, 5);
            if passed_over {
                assert_eq!(k.checkpoint().unwrap(), Seq(5));
                drop(k);
                flip_last_byte(&ckpt_file(dir.path(), 5));
                k = reopen_under(dir.path(), count);
            } else {
                k.fail_the_next(Step::CheckpointDirSync, io::ErrorKind::StorageFull);
                assert!(k.checkpoint().is_err());
            }
            commit_blobs(&k, 4);
            assert_eq!(k.checkpoint().unwrap(), Seq(9));
            assert_eq!(segments_in(dir.path()), [1, 5, 9], "{case}");
            let hurt = copy_of(dir.path());
            for base in bases_in(hurt.path()) {
                flip_last_byte(&ckpt_file(hurt.path(), base));
            }
            opens_with(hurt.path(), count, 9, &case);
            commit_blobs(&k, 1);
            assert_eq!(k.checkpoint().unwrap(), Seq(10));
            assert_eq!(segments_in(dir.path()), [9], "{case}");
        }
    }
}

/// Checks that a young board outlives its one base until a second one stands.
///
/// The second landing finds no room, in the run of the first or a later one,
/// and as often as it is tried. Its embedder needs nothing, or needed
/// something at the first try alone and says so at once, as the daemon does
/// after each try: that try found the first segment closed below the base and
/// kept it for the need, which makes it nothing that a landing held back.
/// Then the base is damaged, and the board opens from genesis.
#[test]
fn a_young_board_outlives_its_one_base_until_a_second_stands() {
    for count in [1, 2, 3] {
        for (a_later_run, needed_at_first) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let case =
                format!("{count} kept, a later run: {a_later_run}, needed: {needed_at_first}");
            let needed = Arc::new(AtomicU64::new(u64::MAX));
            let answer = Arc::clone(&needed);
            let ask = move |_| Seq(answer.load(Ordering::Relaxed));
            let (dir, k) = if a_later_run {
                let dir = young_board(count);
                let k = reopen_under(dir.path(), count);
                k.ask_before_giving_up(ask);
                (dir, k)
            } else {
                let (dir, k) = board_under(count, CheckpointPolicy::Manual);
                k.ask_before_giving_up(ask);
                commit_blobs(&k, 4);
                assert_eq!(k.checkpoint().unwrap(), Seq(4));
                commit_blobs(&k, 1);
                (dir, k)
            };
            if needed_at_first {
                needed.store(0, Ordering::Relaxed);
            }
            no_room(&k);
            needed.store(u64::MAX, Ordering::Relaxed);
            assert!(k.give_up_what_was_held().unwrap().is_empty(), "{case}");
            no_room(&k);
            assert!(k.last_made_room().is_empty(), "{case}: nothing went");
            assert!(!k.last_made_room().kept_to_open, "{case}: and nothing was to go");
            assert_eq!(k.last_held_back(), None, "{case}: nor is it held for the embedder");
            drop(k);
            flip_last_byte(&ckpt_file(dir.path(), 4));
            opens_with(dir.path(), count, 5, &case);
        }
    }
}

/// Checks a young board whose one base is damaged before the second landing.
///
/// The call that finds no room gives nothing up and says so, as it does of any
/// base that opens no board, and the board opens from genesis.
#[test]
fn a_young_boards_damaged_base_gives_nothing_up() {
    for count in [1, 2] {
        let dir = young_board(count);
        let k = reopen_under(dir.path(), count);
        k.ask_before_giving_up(|_| Seq(u64::MAX));
        flip_last_byte(&ckpt_file(dir.path(), 4));
        no_room(&k);
        assert!(k.last_made_room().is_empty() && k.last_made_room().kept_to_open);
        drop(k);
        opens_with(dir.path(), count, 5, &format!("{count} kept"));
    }
}

/// Checks that a first segment that a landing held back goes with the need.
///
/// The base at 2 lies within it, so it is no more than the journal above the
/// older base that the landing at 9 kept. Once nothing is needed both go, at
/// the embedder's word or ahead of the next landing, as that landing would
/// have had it.
#[test]
fn a_first_segment_held_back_goes_once_nothing_needs_it() {
    for at_its_word in [true, false] {
        let (dir, k) = board_under(1, CheckpointPolicy::Manual);
        let needed = Arc::new(AtomicU64::new(u64::MAX));
        let answer = Arc::clone(&needed);
        k.ask_before_giving_up(move |_| Seq(answer.load(Ordering::Relaxed)));
        commit_blobs(&k, 2);
        assert_eq!(k.checkpoint().unwrap(), Seq(2));
        commit_blobs(&k, 7);
        needed.store(8, Ordering::Relaxed);
        assert_eq!(k.checkpoint().unwrap(), Seq(9));
        assert_eq!(bases_in(dir.path()), [2, 9]);
        assert!(seg_file(dir.path(), 1).exists() && seg_file(dir.path(), 5).exists());
        needed.store(u64::MAX, Ordering::Relaxed);
        if at_its_word {
            assert!(k.give_up_what_was_held().unwrap().journal_bytes > 0);
        } else {
            no_room(&k);
        }
        assert_eq!(bases_in(dir.path()), [9], "at its word: {at_its_word}");
        assert!(!seg_file(dir.path(), 1).exists() && !seg_file(dir.path(), 5).exists());
        assert_eq!(k.last_held_back(), None);
    }
}

/// Where the second landing of a young board finds the volume full.
#[derive(Clone, Copy, Debug)]
enum Full {
    /// At this step of the seam's.
    At(Step),
    /// As the note beside the new base is made, its name taken.
    AtTheNote,
}

/// Checks a young board whose second landing is cut at each of its writes.
///
/// A kill leaves the temp file with none of its bytes, some or all, then the
/// note beside it, then the base with and without its note, then the first
/// base gone where one is kept, and then the segment; a full volume leaves
/// what the call that failed left. At each the board opens with every commit
/// though a bit of its oldest base has turned, or of its newest where two
/// stand. It does so too where another run has tried again and found no room.
/// `asks` is whether the program sets a question, and `first` where the first
/// base is ([`young_board_at`]).
#[track_caller]
fn opens_wherever_its_second_landing_is_cut(first: u64, count: usize, asks: bool) {
    let open = |dir: &Path| {
        let k = reopen_under(dir, count);
        if asks {
            k.ask_before_giving_up(|_| Seq(u64::MAX));
        }
        k
    };
    let young = young_board_at(count, first);
    let second = first + 1;
    let whole = copy_of(young.path());
    assert_eq!(open(whole.path()).checkpoint().unwrap(), Seq(second));
    let base = fs::read(ckpt_file(whole.path(), second)).unwrap();
    // What the call has given up by the time that it writes.
    let begun = copy_of(young.path());
    let k = open(begun.path());
    k.panic_at_the_next(Step::CheckpointCreate);
    assert!(catch_unwind(AssertUnwindSafe(|| k.checkpoint())).is_err());
    drop(k);

    let mut cuts: Vec<(String, TempDir)> = Vec::new();
    let tmp = |dir: &Path| dir.join("checkpoint.tmp");
    let note = |dir: &Path| dir.join(format!("checkpoint.{second}.unsafe"));
    for len in [0, 40, 88, base.len() / 2, base.len()] {
        let cut = copy_of(begun.path());
        fs::write(tmp(cut.path()), &base[..len]).unwrap();
        cuts.push((format!("killed with {len} bytes written"), cut));
    }
    let cut = copy_of(begun.path());
    fs::write(tmp(cut.path()), &base).unwrap();
    fs::write(note(cut.path()), b"").unwrap();
    cuts.push(("killed before the rename".into(), cut));
    let cut = copy_of(begun.path());
    fs::write(ckpt_file(cut.path(), second), &base).unwrap();
    cuts.push(("killed before the first base goes".into(), copy_of(cut.path())));
    fs::write(note(cut.path()), b"").unwrap();
    cuts.push(("killed before the directory's sync".into(), cut));
    for full in [
        Full::At(Step::CheckpointCreate),
        Full::At(Step::CheckpointSync),
        Full::At(Step::CheckpointDirSync),
        Full::AtTheNote,
    ] {
        let cut = copy_of(young.path());
        let k = open(cut.path());
        match full {
            Full::At(step) => k.fail_the_next(step, io::ErrorKind::StorageFull),
            Full::AtTheNote => fs::create_dir(note(cut.path())).unwrap(),
        }
        assert!(k.checkpoint().is_err(), "{full:?}");
        drop(k);
        if let Full::AtTheNote = full {
            fs::remove_dir(note(cut.path())).unwrap();
        }
        cuts.push((format!("full, {full:?}"), cut));
    }

    let commits = second as usize;
    for (cut, dir) in cuts {
        let again = copy_of(dir.path());
        let k = open(again.path());
        commit(&k, 1);
        no_room(&k);
        drop(k);
        for (dir, commits, when) in
            [(dir, commits, "as it was cut"), (again, commits + 1, "tried again")]
        {
            let stand = bases_in(dir.path());
            for damaged in [stand[0], stand[stand.len() - 1]] {
                let case =
                    format!("{count} kept, asks: {asks}: {cut}, {when}, {damaged} of {stand:?}");
                flip_last_byte(&ckpt_file(dir.path(), damaged));
                opens_with(dir.path(), count, commits, &case);
                flip_last_byte(&ckpt_file(dir.path(), damaged)); // and back
            }
        }
    }

    // Past its own base the landing gives up what its count does not keep.
    let left = if count == 1 { vec![second] } else { vec![first, second] };
    assert_eq!(bases_in(whole.path()), left, "{count} kept");
    let stand = segments_in(whole.path());
    assert_eq!(stand.len(), 1, "{count} kept: and the closed segments, of which stand {stand:?}");
    if count == 1 {
        let cut = copy_of(whole.path());
        for gone in segments_in(young.path()) {
            fs::copy(seg_file(young.path(), gone), seg_file(cut.path(), gone)).unwrap();
        }
        opens_with(cut.path(), count, commits, "killed before the segments go");
    }
    opens_with(whole.path(), count, commits, "landed");
}

#[test]
fn a_young_board_with_one_kept_opens_wherever_its_second_landing_is_cut() {
    opens_wherever_its_second_landing_is_cut(4, 1, true);
}

#[test]
fn a_young_board_with_two_kept_opens_wherever_its_second_landing_is_cut() {
    opens_wherever_its_second_landing_is_cut(4, 2, true);
}

#[test]
fn a_young_board_with_three_kept_opens_wherever_its_second_landing_is_cut() {
    opens_wherever_its_second_landing_is_cut(4, 3, true);
}

#[test]
fn a_young_board_with_one_kept_and_nobody_asking_opens_wherever_its_second_landing_is_cut() {
    opens_wherever_its_second_landing_is_cut(4, 1, false);
}

#[test]
fn a_young_board_with_two_kept_and_nobody_asking_opens_wherever_its_second_landing_is_cut() {
    opens_wherever_its_second_landing_is_cut(4, 2, false);
}

#[test]
fn a_board_grown_past_a_segment_with_one_kept_opens_wherever_its_second_landing_is_cut() {
    opens_wherever_its_second_landing_is_cut(9, 1, true);
}

#[test]
fn a_board_grown_past_a_segment_with_two_kept_opens_wherever_its_second_landing_is_cut() {
    opens_wherever_its_second_landing_is_cut(9, 2, true);
}

/// Checks that a board that lives on keeps no more for its first segment.
///
/// It is given up by the second landing, after one that failed too, and from
/// then on there stand the bases of the count and the segments above the
/// oldest of them, landing after landing.
#[test]
fn a_young_boards_first_segment_goes_with_its_second_landing() {
    for (count, asks) in [(1, true), (2, true), (3, true), (2, false)] {
        let dir = young_board(count);
        let k = reopen_under(dir.path(), count);
        if asks {
            k.ask_before_giving_up(|_| Seq(u64::MAX));
        }
        no_room(&k);
        assert!(seg_file(dir.path(), 1).exists());
        let len = fs::metadata(seg_file(dir.path(), 1)).unwrap().len();
        assert_eq!(k.checkpoint().unwrap(), Seq(5));
        assert_eq!(k.last_reclaimed_bytes(), Some(len), "{count} kept");
        let mut landed = vec![4, 5];
        for _ in 0..8 {
            commit_blobs(&k, 4);
            landed.push(k.checkpoint().unwrap().0);
            let kept = &landed[landed.len().saturating_sub(count)..];
            assert_eq!(bases_in(dir.path()), kept, "{count} kept");
            let segments = (1..=60).filter(|&seq| seg_file(dir.path(), seq).exists());
            let above = (0..15).map(|n| 1 + 4 * n).filter(|&first| {
                first + 3 > kept[0] && first <= landed[landed.len() - 1]
            });
            assert!(segments.eq(above), "{count} kept: the segments above {}", kept[0]);
            assert_eq!(k.last_held_back(), None);
        }
    }
}

/// The board in `dir` opened again, keeping `retain` bases.
#[track_caller]
fn reopen_under(dir: &Path, retain: usize) -> Kernel<TestWorld> {
    Kernel::open(cfg_under(dir, retain, CheckpointPolicy::Manual), genesis()).unwrap()
}

/// Checks that what was held back goes without a landing, once asked.
///
/// It goes where the embedder's answer needs it no more, at its word and with
/// no base written, and stays while the answer needs it. With nothing held
/// back nobody is asked.
#[test]
fn what_was_held_back_goes_at_the_embedders_word() {
    let (dir, k) = board_under(1, CheckpointPolicy::Manual);
    let needed = Arc::new(AtomicU64::new(6));
    let asked = Arc::new(AtomicU64::new(0));
    let (answer, count) = (Arc::clone(&needed), Arc::clone(&asked));
    k.ask_before_giving_up(move |_| {
        count.fetch_add(1, Ordering::Relaxed);
        Seq(answer.load(Ordering::Relaxed))
    });
    commit_blobs(&k, 5);
    assert_eq!(k.checkpoint().unwrap(), Seq(5));
    assert!(k.give_up_what_was_held().unwrap().is_empty(), "nothing held");
    assert_eq!(asked.load(Ordering::Relaxed), 1, "and nobody asked but by the landing");
    commit_blobs(&k, 4);
    assert_eq!(k.checkpoint().unwrap(), Seq(9));
    assert!(k.give_up_what_was_held().unwrap().is_empty(), "still needed");
    assert!(ckpt_file(dir.path(), 5).exists());

    needed.store(9, Ordering::Relaxed);
    let gone = k.give_up_what_was_held().unwrap();
    assert_eq!(gone.checkpoints.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(), [Seq(5)]);
    assert!(gone.journal_bytes > 0 && !seg_file(dir.path(), 5).exists());
    assert_eq!(k.last_held_back(), None);
    assert!(ckpt_file(dir.path(), 9).exists());
}

/// Retention keeps the newest `N` — and KEEPS THE BASES THAT LOAD (§6):
/// after an open that skipped the damaged `B` and loaded from `A`, the first
/// landing `C` keeps `A` beside `C` and removes `B` as excess, where
/// counting by name would keep `B` and delete `A`, the one base that
/// loaded; a second open, `A` and `C` sound, skips nothing; and the landing
/// after that counts as it always did. The claim with no skip is the first
/// half, unchanged. And every landing NAMES what its retention removed, by
/// seq and length read before the removal — the skipped `B` among them, the
/// end of the evidence the open's warning named — and a landing that removed
/// nothing names nothing.
#[test]
fn retention_keeps_the_newest_n_checkpoints() {
    let (dir, k) = board(&[]); // retain 2
    assert!(k.last_removed_checkpoints().is_empty(), "no landing yet");
    let mut first_len = 0;
    for x in 1..=3u64 {
        commit(&k, x);
        assert_eq!(k.checkpoint().unwrap(), Seq(x));
        if x == 1 {
            first_len = fs::metadata(ckpt_file(dir.path(), 1)).unwrap().len();
        }
        if x < 3 {
            assert!(k.last_removed_checkpoints().is_empty(), "nothing past the two kept");
        }
    }
    // The third checkpoint pushes the first out (§6), and says so.
    assert_eq!(checkpoint_count(dir.path()), 2);
    assert!(!ckpt_file(dir.path(), 1).exists());
    assert!(ckpt_file(dir.path(), 2).exists());
    assert!(ckpt_file(dir.path(), 3).exists());
    assert_eq!(k.last_removed_checkpoints(), vec![(Seq(1), first_len)]);
    drop(k);
    // What retention keeps is a REAL fallback base: destroy the newest and
    // recovery lands on the whole world from the one below it.
    let len = flip_last_byte(&ckpt_file(dir.path(), 3));
    let k = open(dir.path());
    assert_eq!(items(&k), vec![1, 2, 3]);
    assert_eq!(k.snapshot().world().sum, 6);
    assert_eq!(k.current_seq(), Seq(3));

    // RETENTION KEEPS THE BASES THAT LOAD: A = 2 loaded, B = 3 skipped.
    let recovery = k.recovery().expect("journaled");
    assert_eq!(recovery.start_point, Seq(2), "A loaded");
    let skipped: Vec<Seq> = recovery.skipped.iter().map(|b| b.seq).collect();
    assert_eq!(skipped, vec![Seq(3)], "B skipped");
    // The first landing after the skip, C = 4, keeps A and C and removes B.
    commit_and_land(&k, [4], 4);
    assert_eq!(checkpoint_count(dir.path()), 2);
    assert!(ckpt_file(dir.path(), 2).exists(), "A, the base the open loaded from, stands");
    assert!(!ckpt_file(dir.path(), 3).exists(), "B, the skipped base, is removed as excess");
    assert!(ckpt_file(dir.path(), 4).exists(), "C, the new base");
    assert_eq!(
        k.last_removed_checkpoints(),
        vec![(Seq(3), len)],
        "B named as it goes, its damaged file's length beside it"
    );
    let a_len = fs::metadata(ckpt_file(dir.path(), 2)).unwrap().len();
    // A second open — A and C sound — skips nothing; with B gone, the damage
    // that refused it can refuse nothing.
    let k = reopen(k, dir.path());
    let recovery = k.recovery().expect("journaled");
    assert_eq!(recovery.start_point, Seq(4));
    assert!(recovery.skipped.is_empty(), "nothing skipped: {recovery:?}");
    assert_eq!(items(&k), vec![1, 2, 3, 4]);
    // …and the landing after that counts as it always did: the newest two.
    commit_and_land(&k, [5], 5);
    assert!(!ckpt_file(dir.path(), 2).exists(), "A, now the oldest of three, goes");
    assert!(ckpt_file(dir.path(), 4).exists() && ckpt_file(dir.path(), 5).exists());
    assert_eq!(k.last_removed_checkpoints(), vec![(Seq(2), a_len)]);
}

/// §6, the rule's reason: after an open that skipped the newest base `B` and
/// loaded from `A`, the first landing's RECLAMATION FLOOR is `A`'s seq — the
/// oldest base KEPT — so the journal `A` replays through survives the
/// landing, and a damage to the new base `C` still leaves `A` a base that
/// carries the whole world. Counting by name would set the floor at `B`,
/// reclaim the segment below it, and leave the board on `C` alone with
/// genesis gone: one more damage, and the open refuses.
#[test]
fn the_first_landing_after_a_skip_reclaims_below_the_loaded_base_not_the_skipped_one() {
    let (dir, k) = board(&[]); // retain 2
    commit_blobs(&k, 4); // Seqs 1..=4 fill seg-1 past the threshold
    assert_eq!(k.checkpoint().unwrap(), Seq(4)); // A
    commit_blobs(&k, 4); // 5 rotates into seg-5; 6..=8 fill it
    assert_eq!(commit_blob(&k), Seq(9)); // 9 rotates into seg-9, CLOSING seg-5 (5..=8)
    assert_eq!(k.checkpoint().unwrap(), Seq(9)); // B: keeps {A, B}, reclaims seg-1 below A
    assert!(!seg_file(dir.path(), 1).exists(), "the fixture must reclaim genesis");
    assert!(seg_file(dir.path(), 5).exists(), "…and keep the segment above A");
    drop(k);
    // B damaged: the open loads A and replays 5..=9 through seg-5 and seg-9.
    flip_last_byte(&ckpt_file(dir.path(), 9));
    let k = open(dir.path());
    let recovery = k.recovery().expect("journaled");
    assert_eq!((recovery.start_point, recovery.replayed), (Seq(4), 5), "A loaded, five replayed");
    let skipped: Vec<Seq> = recovery.skipped.iter().map(|s| s.seq).collect();
    assert_eq!(skipped, vec![Seq(9)], "B skipped");
    commit_blobs(&k, 3); // 10..=12 fill seg-9 past the threshold
    assert_eq!(commit_blob(&k), Seq(13)); // 13 rotates into seg-13, CLOSING seg-9 (9..=12)
    assert_eq!(k.checkpoint().unwrap(), Seq(13)); // C

    // The landing kept A and C, removed B, and reclaimed below A — nothing:
    // seg-5 reaches 8, above A — where a floor at B would have taken seg-5.
    assert!(ckpt_file(dir.path(), 4).exists() && ckpt_file(dir.path(), 13).exists());
    assert!(!ckpt_file(dir.path(), 9).exists(), "B removed as excess");
    assert_eq!(checkpoint_count(dir.path()), 2);
    assert!(seg_file(dir.path(), 5).exists(), "the journal A replays through survives the landing");
    assert_eq!(
        k.last_reclaimed_bytes(),
        Some(0),
        "the floor is A's seq; nothing lies wholly below"
    );
    drop(k);
    // What the floor is for: damage C, and the open still lands on the whole
    // world from A — through the segment the old rule would have reclaimed.
    flip_last_byte(&ckpt_file(dir.path(), 13));
    let k = open(dir.path());
    assert_eq!(k.recovery().unwrap().start_point, Seq(4), "A carries the world again");
    assert_eq!(items(&k).len(), 13);
    assert_eq!(k.current_seq(), Seq(13));
}

/// A checkpoint written OVER a skipped name is a base again: the open
/// skipped `B` at the head, the first `checkpoint()` with nothing committed
/// since writes `B`'s name anew, sound, and retention counts it — kept
/// beside `A`, not passed over as the skipped file it replaced — and the
/// landing after it keeps the newest two as ever, the rewritten one among
/// them; a reopen loads it and skips nothing.
#[test]
fn a_checkpoint_written_over_a_skipped_name_is_a_base_again() {
    let (dir, k) = board(&[]); // retain 2
    commit_and_land(&k, [1], 1); // A
    commit_and_land(&k, [2], 2); // B, at the head
    drop(k);
    flip_last_byte(&ckpt_file(dir.path(), 2));
    let k = open(dir.path());
    assert_eq!(k.recovery().unwrap().start_point, Seq(1), "A loaded, B skipped");
    assert_eq!(k.current_seq(), Seq(2), "the head is B's seq");
    // The write at the head lands on B's name, sound, and is counted: kept
    // beside A, where passing the name over would delete the base just
    // written.
    assert_eq!(k.checkpoint().unwrap(), Seq(2));
    assert!(ckpt_file(dir.path(), 1).exists() && ckpt_file(dir.path(), 2).exists());
    assert_eq!(checkpoint_count(dir.path()), 2);
    assert_eq!(k.checkpoint_header(Seq(2)).map(|h| h.chain_head), Some(k.chain_head()));
    // The landing after it, in the same kernel: the newest two, the
    // rewritten base among them — its name is passed over no longer.
    commit_and_land(&k, [3], 3);
    assert!(!ckpt_file(dir.path(), 1).exists(), "A, the oldest of three, goes");
    assert!(ckpt_file(dir.path(), 2).exists(), "the rewritten base stands");
    assert!(ckpt_file(dir.path(), 3).exists());
    let k = reopen(k, dir.path());
    let recovery = k.recovery().unwrap();
    assert_eq!((recovery.start_point, recovery.skipped.len()), (Seq(3), 0));
    assert_eq!(items(&k), vec![1, 2, 3]);
}

/// THE STEP IS NAMED (§6): a failure after the base LANDED says which of
/// the three steps after the rename failed — the directory's fsync,
/// retention, the journal's reclamation — as `CheckpointError::Landed`'s
/// `step`, the cause beside it and under `source()`, the `Display` carrying
/// both; the base stands in every case, and a later call lands. A failure
/// BEFORE the rename carries no step: it is `Io`, and no base landed.
#[test]
fn a_failure_after_the_base_landed_names_its_step() {
    // The directory's fsync, through the seam.
    let (dir, k) = board(&[1]); // retain 2
    k.fail_the_next(Step::CheckpointDirSync, io::ErrorKind::StorageFull);
    let e = k.checkpoint().expect_err("the directory sync fails");
    assert!(
        matches!(e, CheckpointError::Landed { step: LandedStep::DirectorySync, .. }),
        "got {e:?}"
    );
    let text = e.to_string();
    assert!(text.contains("landed") && text.contains("StorageFull"), "{text}");
    let source = std::error::Error::source(&e).expect("the cause travels");
    assert!(source.to_string().contains("CheckpointDirSync"), "{source}");
    assert!(ckpt_file(dir.path(), 1).exists(), "the base landed");

    // Retention: a directory squatting on a name retention must remove — a
    // base by name, the oldest, which `remove_file` refuses.
    commit_and_land(&k, [2], 2);
    fs::create_dir(ckpt_file(dir.path(), 0)).unwrap();
    commit(&k, 3);
    let e = k.checkpoint().expect_err("retention cannot remove a directory");
    assert!(matches!(e, CheckpointError::Landed { step: LandedStep::Retention, .. }), "got {e:?}");
    assert!(e.to_string().contains("retention"), "{e}");
    assert!(std::error::Error::source(&e).is_some());
    assert!(ckpt_file(dir.path(), 3).exists(), "the base landed");
    assert!(ckpt_file(dir.path(), 1).exists(), "retention stopped at the name it could not remove");
    fs::remove_dir(ckpt_file(dir.path(), 0)).unwrap();
    assert_eq!(k.checkpoint().unwrap(), Seq(3), "the retry lands and applies the retention");
    assert_eq!(checkpoint_count(dir.path()), 2);

    // The journal's reclamation: a directory squatting on the closed
    // segment's name below the floor.
    let (dir, k) = board_under(1, CheckpointPolicy::Manual);
    commit_blobs(&k, 4); // four fill seg-1 past the threshold; the fifth rotates
    assert_eq!(k.checkpoint().unwrap(), Seq(4), "the base beside which the next reclaims");
    drop(k);
    let k = reopen_under(dir.path(), 1);
    commit_blobs(&k, 1);
    assert_eq!(segment_count(dir.path()), 2, "the fixture must rotate");
    let seg1 = seg_file(dir.path(), 1);
    fs::remove_file(&seg1).unwrap();
    fs::create_dir(&seg1).unwrap();
    let e = k.checkpoint().expect_err("reclamation cannot remove a directory");
    assert!(
        matches!(e, CheckpointError::Landed { step: LandedStep::Reclamation, .. }),
        "got {e:?}"
    );
    assert!(e.to_string().contains("reclamation"), "{e}");
    assert!(std::error::Error::source(&e).is_some());
    assert!(ckpt_file(dir.path(), 5).exists(), "the base landed");
    assert_eq!(k.last_reclaimed_bytes(), None, "a failed call is no landing");
    fs::remove_dir(&seg1).unwrap();
    assert_eq!(k.checkpoint().unwrap(), Seq(5), "the retry lands");
    assert_eq!(k.last_reclaimed_bytes(), Some(0), "…and finds nothing left to reclaim");

    // Before the rename: no step, and no base.
    let (dir, k) = board(&[1]);
    k.fail_the_next(Step::CheckpointSync, io::ErrorKind::StorageFull);
    let e = k.checkpoint().expect_err("the sync fails");
    assert!(matches!(e, CheckpointError::Io(_)), "no step before the rename: {e:?}");
    assert!(std::error::Error::source(&e).is_some());
    assert_eq!(checkpoint_count(dir.path()), 0, "no base landed");
}

/// THE HEADER BY SEQ: `checkpoint_header` answers the header of the one base
/// named — the start point's after an open that skipped a newer base, which
/// is what a caller sizes a floor by where the newest file's header is the
/// skipped base's claim — equal to the file's by its seq and its length;
/// `None` for a seq no checkpoint was taken at, for one retention has
/// removed, for genesis, and in memory; and a damaged BODY still answers its
/// header, as the newest read does.
#[test]
fn checkpoint_header_answers_the_start_points_header_by_its_seq() {
    let (dir, k) = board(&[]); // retain 2
    assert_eq!(k.checkpoint_header(Seq(1)), None, "no checkpoint yet");
    for x in 1..=2 {
        commit_and_land(&k, [x], x);
    }
    let one = k.checkpoint_header(Seq(1)).expect("the base at 1 answers its header");
    assert_eq!(one.seq, Seq(1));
    assert_eq!(one.len, fs::metadata(ckpt_file(dir.path(), 1)).unwrap().len());
    assert_eq!(k.checkpoint_header(Seq(2)), k.newest_checkpoint(), "the newest, by its seq");
    assert_eq!(k.checkpoint_header(Seq(3)), None, "no checkpoint was taken at 3");
    assert_eq!(k.checkpoint_header(Seq(0)), None, "genesis is no checkpoint");
    drop(k);
    // The newest base's body damaged: the open loads the older, and the
    // start point's header is the one to size by — the newest file's answers
    // too, its header being intact, and that claim is the one a caller must
    // not size by.
    flip_last_byte(&ckpt_file(dir.path(), 2));
    let k = open(dir.path());
    let start = k.recovery().unwrap().start_point;
    assert_eq!(start, Seq(1));
    let header = k.checkpoint_header(start).expect("the start point's header");
    assert_eq!(header.len, fs::metadata(ckpt_file(dir.path(), 1)).unwrap().len());
    assert_eq!(k.newest_checkpoint().map(|h| h.seq), Some(Seq(2)), "the newest file still answers");
    assert!(k.checkpoint_header(Seq(2)).is_some(), "…by its seq too: the body is not verified");
    // The first landing removes the skipped base and keeps the start point:
    // the removed one answers `None`, the kept one as before.
    commit_and_land(&k, [3], 3);
    assert_eq!(k.checkpoint_header(Seq(2)), None, "removed by retention");
    assert_eq!(k.checkpoint_header(Seq(1)), Some(header));
    // The landing after that removes the start point as any base.
    commit_and_land(&k, [4], 4);
    assert_eq!(k.checkpoint_header(Seq(1)), None);
    let in_memory = memory_board();
    assert_eq!(in_memory.checkpoint_header(Seq(0)), None, "no directory, no header");
}

#[test]
fn every_n_trigger_fires_on_commit_and_manual_calls_do_not_reset_it() {
    let (dir, k) = board_under(3, CheckpointPolicy::EveryN(3));
    commit_each(&k, [1, 2]);
    assert_eq!(checkpoint_count(dir.path()), 0); // threshold not crossed
    assert_eq!(k.checkpoint().unwrap(), Seq(2)); // caller-invoked
    assert!(ckpt_file(dir.path(), 2).exists());
    // A caller-invoked checkpoint() cannot touch the applier-locked cadence
    // counters, so the third commit still crosses EveryN(3) and auto-fires.
    commit(&k, 3);
    assert!(ckpt_file(dir.path(), 3).exists(), "auto-trigger did not fire");
}

#[test]
fn every_n_restarts_its_window_at_the_crossing() {
    // §6: a crossing resets the counters, so the next window starts at that
    // commit — which is what makes `EveryN(n)` "every n" rather than "every
    // commit from the nth on", a degeneration nothing else would report.
    let (dir, k) = board_under(4, CheckpointPolicy::EveryN(3));
    commit_each(&k, 1..=6);
    assert!(
        ckpt_file(dir.path(), 3).exists(),
        "the first window did not fire"
    );
    assert!(
        !ckpt_file(dir.path(), 4).exists(),
        "the window did not restart"
    );
    assert!(!ckpt_file(dir.path(), 5).exists());
    assert!(
        ckpt_file(dir.path(), 6).exists(),
        "the second window did not fire"
    );
    assert_eq!(checkpoint_count(dir.path()), 2);
}

#[test]
fn manual_policy_never_auto_checkpoints() {
    let (dir, k) = board(&[]); // Manual
    for x in 0..5 {
        commit(&k, x);
    }
    assert_eq!(checkpoint_count(dir.path()), 0);
}

#[test]
fn journal_bytes_trigger_counts_bytes_not_commits() {
    // The threshold is one no count of commits can reach, so the trigger
    // fires only on the commit that actually appends that many bytes (§6).
    let (dir, k) = board_under(2, CheckpointPolicy::JournalBytes(4096));
    commit_each(&k, 1..=5); // a few dozen journal bytes each
    assert_eq!(checkpoint_count(dir.path()), 0);
    commit_blob(&k); // one commit, far past the threshold
    assert!(ckpt_file(dir.path(), 6).exists(), "the byte trigger did not fire");
}

#[test]
fn journal_bytes_restarts_its_window_at_the_crossing() {
    // §6: a crossing resets EVERY counter, so `JournalBytes(n)` is "every n
    // bytes" rather than "every commit once n bytes have first gone by".
    // `every_n_restarts_its_window_at_the_crossing` observes the commit
    // counter; this observes the byte counter beside it.
    // 8: keep every base a stuck window would write.
    let (dir, k) = board_under(8, CheckpointPolicy::JournalBytes(4096));
    assert_eq!(commit_blob(&k), Seq(1)); // one commit, far past the threshold
    assert!(ckpt_file(dir.path(), 1).exists(), "the first window did not fire");
    commit_each(&k, 2..=6); // 88 journal bytes each: nowhere near a fresh window
    assert_eq!(
        checkpoint_count(dir.path()),
        1,
        "the byte window did not restart"
    );
    assert_eq!(commit_blob(&k), Seq(7));
    assert!(ckpt_file(dir.path(), 7).exists(), "the second window did not fire");
}

#[test]
fn a_zero_step_op_neither_journals_nor_advances_the_cadence() {
    // §6: a zero-step op installs nothing, so it never advances a counter or
    // trips the trigger — which is also what keeps `Interval` measuring from
    // real work rather than from read traffic.
    let (dir, k) = board_under(3, CheckpointPolicy::EveryN(2));
    let seg = seg_file(dir.path(), 1);
    for _ in 0..3 {
        assert_eq!(k.transact(&[], |_| Ok::<_, ()>(())).unwrap().1, Seq(0));
    }
    assert_eq!(
        fs::metadata(&seg).unwrap().len(),
        0,
        "a zero-step op journals nothing"
    );
    assert_eq!(checkpoint_count(dir.path()), 0);
    commit(&k, 1); // the FIRST commit: 1 of 2
    assert_eq!(
        checkpoint_count(dir.path()),
        0,
        "the zero-step ops advanced the cadence"
    );
    k.transact(&[], |_| Ok::<_, ()>(())).unwrap();
    commit(&k, 2); // the second commit crosses
    assert!(
        ckpt_file(dir.path(), 2).exists(),
        "the trigger counts commits, not calls"
    );
}

#[test]
fn interval_is_evaluated_on_commit_never_on_a_clock() {
    // Duration::ZERO: the window is always elapsed, so the first COMMIT
    // crosses — while a quiescent kernel fires nothing at all, which is what
    // lets §6 do without a timer thread and its shutdown coordination.
    let (dir, k) = board_under(2, CheckpointPolicy::Interval(Duration::ZERO));
    k.transact(&[], |_| Ok::<_, ()>(())).unwrap(); // a read: nothing new to persist
    assert_eq!(
        checkpoint_count(dir.path()),
        0,
        "a quiescent kernel fired the trigger"
    );
    commit(&k, 1);
    assert!(
        ckpt_file(dir.path(), 1).exists(),
        "the first commit past the window did not fire"
    );
}

#[test]
fn interval_does_not_fire_before_its_window_elapses() {
    let (dir, k) = board_under(2, CheckpointPolicy::Interval(Duration::from_secs(3600)));
    commit_each(&k, 1..=5);
    assert_eq!(checkpoint_count(dir.path()), 0);
}
