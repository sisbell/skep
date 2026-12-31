//! `Daemon`'s test hooks and the notices their holds write.
//!
//! Every `#[doc(hidden)]` item of `Daemon` is here.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::thread::{self, ThreadId};
use std::time::Duration;

use parking_lot::{Condvar, Mutex};
use skep_address::Address;
use skep_engine::{HistoryError, Recovery};
#[cfg(feature = "test-hooks")]
use skep_kernel::Step;
use skep_kernel::{Attestation, CheckpointHeader, SaltSource, Seq};
use skep_media::gate::LimitsRefused;
use skep_media::index::{Rebuild, WALK_FAULT, WALK_HOLD};
use skep_media::pruner::PrunePass;
use skep_media::serve::STREAM_HOLD;
use skep_media::MediaOptions;
#[cfg(feature = "test-hooks")]
use skep_util::notice::{self, Class};
use skep_util::permits::Permit;

use super::scan::RegionPermit;
use super::{Daemon, DaemonError};
use skep_core::auth::AuthOptions;

/// The worker's fault door: one process-wide arm.
///
/// It is the test seam behind [`Daemon::panic_the_next_worker`]:
/// `WORKER_FAULT_NONE` while nothing is armed, else one of the three arms.
/// The two once arms, `inside` and `outside`, are fired once by the next
/// worker that reaches each and disarmed as they fire; the every arm is
/// *read* at the outside site and never taken, so it fires in every worker
/// that reaches it and stands until another arming replaces it.
/// Process-wide, as the stream hold is, because the workers are the
/// transport's threads and a child binary arms it before any daemon exists.
static WORKER_FAULT: AtomicU8 = AtomicU8::new(WORKER_FAULT_NONE);

/// The door's four states.
///
/// They are nothing armed; a panic *inside* the handler's catch on the next
/// request; a panic *outside* it at the worker's next loop turn, after its
/// reply; and that same panic outside the catch in *every* worker that
/// reaches it, one reply each — the arm a suite ends every worker with
/// under the real worker floor, where one death leaves the rest serving.
const WORKER_FAULT_NONE: u8 = 0;
const WORKER_FAULT_INSIDE: u8 = 1;
const WORKER_FAULT_OUTSIDE: u8 = 2;
const WORKER_FAULT_EVERY: u8 = 3;

/// Returns the door's arm for its name.
///
/// The names are the words the hook takes and the child's variable
/// carries, one spelling for both.
///
/// # Panics
///
/// Panics on any other word: the arms are `inside`, `outside` and `every`.
fn worker_fault_arm(arm: &str) -> u8 {
    match arm {
        "inside" => WORKER_FAULT_INSIDE,
        "outside" => WORKER_FAULT_OUTSIDE,
        "every" => WORKER_FAULT_EVERY,
        other => panic!("no worker fault arm named {other:?}: `inside`, `outside` or `every`"),
    }
}

/// Takes a once arm where it is the one armed.
///
/// It answers `true` once per arming, so the panic fires on one worker and
/// no later one. The every arm is never taken: [`the_every_arm_stands`]
/// reads it.
fn take_the_worker_fault(arm: u8) -> bool {
    WORKER_FAULT
        .compare_exchange(arm, WORKER_FAULT_NONE, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// Returns whether the every arm stands.
///
/// It is read and never cleared, so every worker that asks is answered the
/// same until another arming replaces it.
fn the_every_arm_stands() -> bool {
    WORKER_FAULT.load(Ordering::Acquire) == WORKER_FAULT_EVERY
}

/// Fires the inside arm: the worker's side of it.
///
/// The transport calls it inside its handler's catch before the request is
/// routed: a panic whose payload is a literal, so the binary's hook carries
/// it, and whose location is the *caller's* — the site in the worker's
/// loop, as a fault there would name it; the catch answers
/// `500 internal_panic` and the worker serves on.
///
/// # Panics
///
/// Panics where the inside arm is armed, once per arming: that is the seam.
#[track_caller]
pub(super) fn fire_the_worker_fault_inside_the_catch() {
    if take_the_worker_fault(WORKER_FAULT_INSIDE) {
        panic!("the test seam's worker fault, inside the handler's catch");
    }
}

/// Fires the outside arm or the every arm: the worker's side of both.
///
/// The transport calls it at the worker's next loop turn after its reply is
/// written: a panic past the catch, located at the caller's site, which
/// ends the worker — the shape a worker's death has. The outside arm is
/// taken, so one worker ends; the every arm is read, so every worker that
/// reaches this site ends, each after its one reply, with one panic text
/// for both.
///
/// # Panics
///
/// Panics where the outside arm is armed (once per arming) or the every arm
/// stands: that is the seam.
#[track_caller]
pub(super) fn fire_the_worker_fault_outside_the_catch() {
    if take_the_worker_fault(WORKER_FAULT_OUTSIDE) || the_every_arm_stands() {
        panic!("the test seam's worker fault, outside the handler's catch");
    }
}

/// Takes a per-daemon arm where it stands: `true` once per arming.
fn take_the_fault(arm: &AtomicBool) -> bool {
    arm.swap(false, Ordering::AcqRel)
}

/// The write guard's hold, a test seam.
///
/// It is the seam behind [`Daemon::hold_the_write_guard`]: armed, the plain
/// write sequence parks *after* taking its permit and both of its locks —
/// the shape of the trigger inside an inline backstop, which holds the
/// guard for its whole run — until released; the writers behind it take
/// their permits and block on `serial_lock()`, and the one past the pool is
/// refused `write_busy` at once. Process-wide, as the index walk's hold is:
/// the sequence is a method of whichever daemon serves the write, and the
/// hold is armed before it.
struct WriteGuardHold {
    held: Mutex<bool>,
    released: Condvar,
}

/// The test seam's one hold on the write guard.
static WRITE_GUARD_HOLD: WriteGuardHold =
    WriteGuardHold { held: Mutex::new(false), released: Condvar::new() };

/// Parks while the write guard's hold is armed: the write sequence's side.
///
/// `op.rs`'s plain sequence calls it once its permit and its two locks are
/// taken; the locks and the permit are held through the park.
pub(super) fn park_while_the_write_guard_is_held() {
    let mut held = WRITE_GUARD_HOLD.held.lock();
    while *held {
        WRITE_GUARD_HOLD.released.wait(&mut held);
    }
}

/// The accept seam: the test seam behind [`Daemon::fail_the_next_accepts`].
///
/// The next `remaining` connections the workers accept are dropped — the
/// socket closed unanswered, so the peer meets a clean close — and each such
/// `accept` is read as having failed with the chosen error, so a suite
/// drives the accept pair (`operations.md` §1.1 m12; §4 row 33) without
/// exhausting the process's descriptors; the real `EMFILE` stays untested
/// in-process (row 33's test column, `none`). Process-wide, as the worker
/// fault door is: the workers are the transport's threads. Counts every
/// fire and the distinct workers that fired, so a suite can hold the pair to
/// one line across two workers.
struct AcceptFaults {
    remaining: usize,
    kind: io::ErrorKind,
    text: String,
    fired: u64,
    workers: Vec<ThreadId>,
}

/// A thread seam's arm: the next spawns it is asked about, refused.
///
/// The next `remaining` spawns are refused before any thread is made, each
/// with an `io::Error` whose text is `text` in place of the OS's, so a suite
/// drives a refused thread without exhausting the process's threads. Per
/// daemon, so no other daemon's spawns meet it. Two seams hold one: the live
/// streams' threads ([`Daemon::refuse_the_next_stream_threads`]) and the
/// workers' ([`Daemon::refuse_the_next_worker_threads`]).
pub(super) struct ThreadRefusals {
    remaining: usize,
    text: String,
}

impl ThreadRefusals {
    /// Returns the seam unarmed.
    pub(super) fn new() -> ThreadRefusals {
        ThreadRefusals { remaining: 0, text: String::new() }
    }

    /// Arms the next `k` spawns' refusal, `text` the error; replaces any arm.
    fn arm(&mut self, k: usize, text: &str) {
        self.remaining = k;
        self.text = text.to_string();
    }

    /// Takes one armed refusal: the error, one arm spent, or `None`.
    fn take(&mut self) -> Option<io::Error> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some(io::Error::other(self.text.clone()))
    }
}

/// The seam's one arm.
static ACCEPT_FAULTS: Mutex<AcceptFaults> = Mutex::new(AcceptFaults {
    remaining: 0,
    kind: io::ErrorKind::Other,
    text: String::new(),
    fired: 0,
    workers: Vec::new(),
});

/// Fails an accept where the seam is armed: the worker loop's side of it.
///
/// It is called with what `accept` answered: where the seam is armed and
/// the accept succeeded, the connection is dropped and the chosen error
/// answered in its place, one arm spent and this worker counted; otherwise
/// the answer as it came.
///
/// # Errors
///
/// The chosen error, where the seam is armed and the accept succeeded;
/// otherwise `accepted`'s own.
pub(super) fn fail_the_accept_if_armed(
    accepted: io::Result<(TcpStream, SocketAddr)>,
) -> io::Result<(TcpStream, SocketAddr)> {
    let mut faults = ACCEPT_FAULTS.lock();
    if faults.remaining == 0 || accepted.is_err() {
        return accepted;
    }
    faults.remaining -= 1;
    faults.fired += 1;
    let worker = thread::current().id();
    if !faults.workers.contains(&worker) {
        faults.workers.push(worker);
    }
    drop(accepted);
    Err(io::Error::new(faults.kind, faults.text.clone()))
}

impl Daemon {
    /// Fires the checkpoint thread's panic seam: the thread's side of it.
    ///
    /// The transport calls it at the top of the thread's loop turn, after
    /// the hold and before it looks at the flag: a panic whose payload is a
    /// literal, so the binary's hook carries it, located at the *caller's*
    /// site, which the loop's catch contains — the consequence line, the
    /// flag, and the thread's end.
    ///
    /// # Panics
    ///
    /// Panics where [`Daemon::panic_the_checkpoint_thread_next`] armed the
    /// seam, once per arming: that is the seam.
    #[track_caller]
    pub(super) fn fire_the_checkpoint_threads_fault(&self) {
        if take_the_fault(&self.faults.checkpointer) {
            panic!("the test seam's fault in the checkpoint thread's loop");
        }
    }

    /// Fires the pruner's panic seam: the pruner's side of it.
    ///
    /// The transport calls it at the top of the pruner's loop turn: the
    /// shape above, the pruner's catch containing it.
    ///
    /// # Panics
    ///
    /// Panics where [`Daemon::panic_the_pruner_next`] armed the seam, once
    /// per arming: that is the seam.
    #[track_caller]
    pub(super) fn fire_the_pruners_fault(&self) {
        if take_the_fault(&self.faults.pruner) {
            panic!("the test seam's fault in the pruner's loop");
        }
    }

    /// Fires the deferred unlink's panic seam: the unlink's side of it.
    ///
    /// It is called inside `Daemon::retire_asides` before the store's
    /// unlink: the shape above, the worker's catch around the unlink
    /// containing it — the reply already on the socket, the worker serving
    /// on.
    ///
    /// # Panics
    ///
    /// Panics where [`Daemon::panic_in_the_next_unlink`] armed the seam, once
    /// per arming: that is the seam.
    #[track_caller]
    pub(super) fn fire_the_unlinks_fault(&self) {
        if take_the_fault(&self.faults.unlink) {
            panic!("the test seam's fault in the deferred unlink");
        }
    }

    /// Arms a panic of the checkpoint thread at the top of its next loop turn.
    ///
    /// **Test hook** (the `fuzz_support` standing: `#[doc(hidden)]`, not a
    /// stable API). The turn is the one a crossing's wake, a tick or a
    /// release of the hold brings, and the panic fires once: the loop's catch
    /// says the consequence line, sets the liveness flag
    /// ([`Daemon::checkpoint_thread_ended`]) and the thread ends, every later
    /// checkpoint the backstop's. Arming again re-arms.
    #[doc(hidden)]
    pub fn panic_the_checkpoint_thread_next(&self) {
        self.faults.checkpointer.store(true, Ordering::Release);
    }

    /// Arms a panic of the pruner's thread at the top of its next loop turn.
    ///
    /// **Test hook** (the same standing). The turn comes within its
    /// readiness poll while the index walks, else at its next cadence, and
    /// the panic fires once: its catch says the consequence line, sets the
    /// flag ([`Daemon::pruner_thread_ended`]) and the thread ends, no pass
    /// running after. Arming again re-arms.
    #[doc(hidden)]
    pub fn panic_the_pruner_next(&self) {
        self.faults.pruner.store(true, Ordering::Release);
    }

    /// Arms a panic inside the next deferred unlink, once.
    ///
    /// **Test hook** (the same standing). The unlink is
    /// `Daemon::retire_asides`, which the transport runs after a blob
    /// family's reply is on the socket: the catch around it contains the
    /// panic, the aside stands for the pass, and the worker serves its next
    /// connection. Arming again re-arms.
    #[doc(hidden)]
    pub fn panic_in_the_next_unlink(&self) {
        self.faults.unlink.store(true, Ordering::Release);
    }

    /// Returns whether the checkpoint thread has ended on a caught panic.
    ///
    /// **Test hook** (the same standing). It reads the liveness flag the
    /// thread's catch sets this uptime. No standing line comes after it: the
    /// thread is the carrier.
    #[doc(hidden)]
    pub fn checkpoint_thread_ended(&self) -> bool {
        self.threads.checkpointer_ended.load(Ordering::Acquire)
    }

    /// Returns whether the pruner's thread has ended on a caught panic.
    ///
    /// **Test hook** (the same standing). It reads the liveness flag the
    /// thread's catch sets this uptime, which the standing line reads as
    /// `the pruner's thread is gone`.
    #[doc(hidden)]
    pub fn pruner_thread_ended(&self) -> bool {
        self.threads.pruner_ended.load(Ordering::Acquire)
    }

    /// Sets the standing interval to `millis`.
    ///
    /// **Test hook** (the same standing). The checkpoint thread's timed wait
    /// ticks every so many milliseconds from now in place of the shipped
    /// hour, the deadline still carried across the crossings' wakes — so a
    /// suite drives the standing line through a seam rather than a wait, as
    /// [`Daemon::set_head_writer_clock_millis`] drives the head's clock.
    /// Every daemon's interval is the constant until this is called.
    #[doc(hidden)]
    pub fn set_standing_interval_millis(&self, millis: u64) {
        self.commits.checkpoint_signal().set_tick_interval(Duration::from_millis(millis));
    }

    /// Fixes the head retry's clock at `millis`, its first period and its
    /// cap alike.
    ///
    /// **Test hook** (the same standing). The checkpoint thread's retry of
    /// an owed first head (`Daemon::retry_the_owed_head`) waits so many
    /// milliseconds in place of the shipped five seconds doubling to a
    /// minute, and no longer doubles; a deadline already armed is re-timed
    /// to `millis` from now and a parked wait woken to take it — so a suite
    /// drives the retry through a seam rather than a wait, or sets it long
    /// to judge the board while the head is owed and then short to see it
    /// land. Every daemon's clock is the constants' until this is called.
    #[doc(hidden)]
    pub fn set_head_retry_millis(&self, millis: u64) {
        self.commits.checkpoint_signal().set_retry_period(Duration::from_millis(millis));
    }

    /// Holds the head retry for good: no retry runs on this daemon.
    ///
    /// **Test hook** (the same standing). A deadline the head writer arms,
    /// before or after this, stands and is answered by no wait — so a suite
    /// that stands a claimed board with its first head owed pins what a
    /// write's turn does with it, or that the head stays owed, with no clock
    /// racing the cell. Armed before the refusal it is about. No release:
    /// the cells that hold need none.
    #[doc(hidden)]
    pub fn hold_the_head_retry(&self) {
        self.commits.checkpoint_signal().hold_retry();
    }

    /// Returns whether the head retry's deadline stands, held or not.
    ///
    /// **Test hook** (the same standing). It is armed at each refused first
    /// head, cleared as the checkpoint thread answers it and where the head
    /// that ends the debt lands — so a healthy board, and one whose refused
    /// head was a cadence head, answers `false`.
    #[doc(hidden)]
    pub fn head_retry_armed(&self) -> bool {
        self.commits.checkpoint_signal().retry_armed()
    }

    /// Arms a panic of the next worker, once, or of every worker.
    ///
    /// **Test hook** (the `fuzz_support` standing: `#[doc(hidden)]`, not a
    /// stable API). `"inside"` panics the next worker inside its handler's
    /// catch on its next request, the request answered `500 internal_panic`
    /// and the worker serving on; `"outside"` panics it outside the catch at
    /// its next loop turn after a reply, the worker ending; `"every"` is the
    /// outside arm's panic in every worker that reaches that site, each after
    /// its one reply, the arm read and never taken — so a suite drives the
    /// binary's panic hook and, under the real worker floor with one request
    /// per worker, the workers' end and the exit it earns. A once arm fires
    /// on the first worker to reach it and disarms; the every arm stands
    /// until another arming replaces it; arming again replaces the arm.
    /// Process-wide, armed before or after a daemon exists; a child binary
    /// is armed by the variable `SKEPD_TEST_WORKER_FAULT`, which `main.rs`
    /// reads under `test-hooks` and hands here.
    ///
    /// # Panics
    ///
    /// Panics on any other word, a caller's bug.
    #[doc(hidden)]
    pub fn panic_the_next_worker(arm: &str) {
        WORKER_FAULT.store(worker_fault_arm(arm), Ordering::Release);
    }

    /// Holds one fetch permit exactly as an in-flight fetch does.
    ///
    /// **Test hook** (the `fuzz_support` standing: `#[doc(hidden)]`, not a
    /// stable API). It answers `None` when all
    /// [`MAX_CONCURRENT_FETCHES`](skep_media::limits::MAX_CONCURRENT_FETCHES)
    /// are taken. A permit from here is a slot of the fetch pool alone:
    /// holding every one leaves `/op-at` and the class scans untouched.
    #[doc(hidden)]
    #[must_use = "a permit dropped at once holds nothing"]
    pub fn try_hold_fetch_permit(&self) -> Option<Permit<'_>> {
        self.fetches.try_hold()
    }

    /// Holds one upload permit exactly as an in-flight upload does.
    ///
    /// **Test hook** (the same standing). The upload is a creation or resume
    /// of `/blob/upload`; the hook answers `None` when all
    /// [`MAX_CONCURRENT_UPLOADS`](skep_media::limits::MAX_CONCURRENT_UPLOADS)
    /// are taken (M-I5 (f)). A permit from here is a slot of the upload pool
    /// alone: holding every one leaves the fetch, `/op-at` and the class
    /// scans untouched — and holds no worker, so a suite that pins the
    /// pool's count drains it here and a suite that pins worker *occupancy*
    /// holds real streams instead.
    #[doc(hidden)]
    #[must_use = "a permit dropped at once holds nothing"]
    pub fn try_hold_upload_permit(&self) -> Option<Permit<'_>> {
        self.uploads.try_hold()
    }

    /// Holds one write permit exactly as an in-flight write on `/op` does.
    ///
    /// **Test hook** (the same standing). It answers `None` when all
    /// `MAX_CONCURRENT_WRITES` are taken (`operations.md` §4 rows 25, 27). A
    /// permit from here is a slot of the write pool alone: holding every one
    /// refuses the next write on `/op` `write_busy` and leaves the fetch, the
    /// upload, `/op-at`, the class scans and every read untouched — and holds
    /// no worker, so a suite that pins the pool's count drains it here and a
    /// suite that pins worker *occupancy* parks real writes under
    /// [`Daemon::hold_the_write_guard`] instead.
    #[doc(hidden)]
    #[must_use = "a permit dropped at once holds nothing"]
    pub fn try_hold_write_permit(&self) -> Option<Permit<'_>> {
        self.write_permits.try_acquire()
    }

    /// Holds the one permit of `land_preview` exactly as a question in flight
    /// does.
    ///
    /// **Test hook** (the same standing). It answers `None` when the permit is
    /// taken, and holds no worker.
    #[doc(hidden)]
    #[must_use = "a permit dropped at once holds nothing"]
    pub fn try_hold_landing_permit(&self) -> Option<Permit<'_>> {
        self.landing_permit.try_acquire()
    }

    /// Makes the next `land_preview` panic in the middle of its work, once.
    ///
    /// **Test hook** (the same standing). The panic comes with the permit
    /// held, before the landing is priced.
    #[doc(hidden)]
    pub fn fail_the_next_landing(&self) {
        self.fail_a_landing.store(true, Ordering::Relaxed);
    }

    /// Panics where [`Daemon::fail_the_next_landing`] armed it.
    pub(super) fn fail_in_a_landing(&self) {
        if self.fail_a_landing.swap(false, Ordering::Relaxed) {
            panic!("test seam: a landing's word fails");
        }
    }

    /// Holds the write guard: the plain write sequence parks inside it.
    ///
    /// **Test hook** (the same standing). In this process, the plain write
    /// sequence parks after taking its permit and both of its locks until
    /// [`Daemon::release_the_write_guard`], the shape of the trigger inside
    /// an inline backstop; the writers behind it take their permits and park
    /// on the guard, and the one past the pool is refused `write_busy` at
    /// once, not after the guard frees. A process-wide seam, as the index
    /// walk's is.
    ///
    /// **Precondition.** A suite releases it before its daemon stops: a
    /// parked worker is one the stop joins.
    #[doc(hidden)]
    pub fn hold_the_write_guard() {
        *WRITE_GUARD_HOLD.held.lock() = true;
    }

    /// Releases the parked writer, and holds no later one.
    ///
    /// **Test hook** (the same standing).
    #[doc(hidden)]
    pub fn release_the_write_guard() {
        *WRITE_GUARD_HOLD.held.lock() = false;
        WRITE_GUARD_HOLD.released.notify_all();
    }

    /// Holds every fetch stream between two of its chunks.
    ///
    /// **Test hook** (the same standing). It is armed before a suite's
    /// request, so the suite can close the session or revoke the grant while
    /// the stream stands, then [`Daemon::release_the_fetch_stream`] and
    /// watch the re-check end it. A process-wide seam, as the index walk's
    /// is.
    #[doc(hidden)]
    pub fn hold_the_fetch_stream() {
        STREAM_HOLD.hold();
    }

    /// Releases every held fetch stream, and holds no later one.
    ///
    /// **Test hook** (the same standing).
    #[doc(hidden)]
    pub fn release_the_fetch_stream() {
        STREAM_HOLD.release();
    }

    /// Returns whether the cell index's walk at open died.
    ///
    /// **Test hook** (the `fuzz_support` standing: `#[doc(hidden)]`, not a
    /// stable API). It reads the failed state its thread's catch set
    /// (`operations.md` §4 row 26), which the three readers, the door, the
    /// pruner's loop and the standing line read; never true beside the
    /// production read of the walk's completion, [`Daemon::index_is_ready`].
    #[doc(hidden)]
    pub fn index_is_failed(&self) -> bool {
        self.media.index_failed()
    }

    /// Returns the walk's report once it has completed.
    ///
    /// **Test hook** (the same standing). It is the open-cost measure: the
    /// values walked, the cells and halt marks entered, its duration and the
    /// time past the prefix test.
    #[doc(hidden)]
    pub fn index_rebuild_report(&self) -> Option<Rebuild> {
        self.media.index().rebuild_report()
    }

    /// Returns the index's counts: cells, distinct hashes, halt marks.
    ///
    /// **Test hook** (the same standing).
    #[doc(hidden)]
    pub fn index_counts(&self) -> (usize, usize, usize) {
        self.media.index().counts()
    }

    /// Holds every cell index walk started from here on, in this process.
    ///
    /// **Test hook** (the same standing). Each walk parks before its first
    /// entry until [`Daemon::release_the_index_walk`]. Armed *before* a
    /// daemon opens, so a suite can serve requests against a daemon whose
    /// index is not ready: the readiness refusal at the three readers, every
    /// other request served, the composition clause at the release. A
    /// process-wide seam, since the walk starts inside the open.
    #[doc(hidden)]
    pub fn hold_the_index_walk() {
        WALK_HOLD.hold();
    }

    /// Releases every held index walk, and holds no later one.
    ///
    /// **Test hook** (the same standing).
    #[doc(hidden)]
    pub fn release_the_index_walk() {
        WALK_HOLD.release();
    }

    /// Fails the next cell index walk: it panics once, after its hold.
    ///
    /// **Test hook** (the same standing). The next walk started in this
    /// process panics after its hold and before its first entry, once (the
    /// seam disarms as it fires), so a suite serves requests against a
    /// daemon whose index failed (`operations.md` §4 row 26): the three
    /// readers' `index_failed` for the uptime, the door's lease arm as
    /// final, the pruner's one line and no pass, the standing line's clause.
    /// Armed *before* a daemon opens, as [`Daemon::hold_the_index_walk`] is,
    /// since the walk starts inside the open — a process-wide seam, as the
    /// hold is; armed under the hold, it fires at the release. Arming again
    /// re-arms. A child binary is armed by the variable
    /// `SKEPD_TEST_WALK_FAULT`, which `main.rs` reads under `test-hooks`.
    #[doc(hidden)]
    pub fn fail_the_index_walk() {
        WALK_FAULT.arm();
    }

    /// The line the feed walk's hold writes on the operator stream.
    ///
    /// The hold writes it as it parks — what the dirty-crash harness watches
    /// the child's stderr for before it kills.
    #[doc(hidden)]
    pub const FEED_WALK_HOLD_NOTICE: &'static str = skep_core::commits::FEED_WALK_HOLD_NOTICE;

    /// Holds every feed walk started from here on, in this process.
    ///
    /// **Test hook** (the same standing). Every walk — of a lost or torn
    /// `commits.log`'s region, of the bare positions a lost `feed-index.log`
    /// left unsorted, or both — parks after its `open:` lines and before its
    /// first position or boundary, writing [`Daemon::FEED_WALK_HOLD_NOTICE`],
    /// until [`Daemon::release_the_feed_walk`]. Armed *before* a daemon
    /// opens, so a suite serves requests against a daemon whose region or
    /// set is pending: the refusal on a page reaching it, every other request
    /// served, a write admitted, the landing at the release. A process-wide
    /// seam, since the walk starts inside the open; a child binary arms it
    /// by the variable `SKEPD_TEST_FEED_WALK_HOLD`, which `main.rs` reads
    /// under `test-hooks`. A held walk is one the stop ends: the walk parks
    /// in timed waits and reads the stop between them, so a daemon dropped
    /// while its walk is held joins it at once, nothing written, the region
    /// walked and the set sorted again at the next open.
    #[doc(hidden)]
    pub fn hold_the_feed_walk() {
        skep_core::commits::FEED_WALK_HOLD.hold();
    }

    /// Releases every held feed walk, and holds no later one.
    ///
    /// **Test hook** (the same standing).
    #[doc(hidden)]
    pub fn release_the_feed_walk() {
        skep_core::commits::FEED_WALK_HOLD.release();
    }

    /// Returns the region pending, `(low, head]`, or `None` once it landed.
    ///
    /// **Test hook** (the same standing). The region is the positions a lost
    /// or torn `commits.log` left uncovered that the walk behind the
    /// listener has yet to land, `low` covered and `head` the last of the
    /// region; `None` once the landing wrote it (or where the log covered
    /// the head). It is what a suite pins a page's refusal against; the
    /// landing itself a suite waits on through
    /// [`Daemon::feed_walk_pending`].
    #[doc(hidden)]
    pub fn feed_pending_region(&self) -> Option<(u64, u64)> {
        self.commits.feed_pending_region()
    }

    /// Returns the bare positions a lost index left unsorted, ascending.
    ///
    /// **Test hook** (the same standing). They are the positions
    /// `commits.log` holds bare above `feed-index.log`'s coverage that the
    /// walk behind the listener has yet to classify — the sibling of
    /// [`Daemon::feed_pending_region`] for the set the ruling adds: what a
    /// suite pins the open's pending set against, and watches shrink as the
    /// walk sorts and lands each position. Empty once every position has
    /// landed, or where the index covered them all.
    #[doc(hidden)]
    pub fn feed_pending_set(&self) -> Vec<u64> {
        self.commits.feed_pending_set()
    }

    /// Returns whether the feed walk has yet to land what the open left.
    ///
    /// **Test hook** (the same standing). True while the region or the set
    /// pends, and until the landing has rewritten the four index files once
    /// every position is sorted — the last position sorted leaves the set
    /// before that rewrite, so the set's emptiness alone is no landing. What
    /// a suite waits on before it reads the landed files (`common::spawn`
    /// waits on it); false where the open left nothing pending.
    #[doc(hidden)]
    pub fn feed_walk_pending(&self) -> bool {
        self.commits.feed_walk_pending()
    }

    /// Holds every feed walk started from here on after `k` positions sorted.
    ///
    /// **Test hook** (the same standing). The walk sorts and lands `k` of
    /// the bare positions a lost index left unsorted — each folded into the
    /// feed's memory and appended to `feed-index.log` as it is sorted — then
    /// parks, writing [`Daemon::FEED_WALK_HOLD_NOTICE`], until
    /// [`Daemon::release_the_feed_walk`]. A daemon stopped while it parks
    /// leaves the files a kill after `k` positions leaves — the index
    /// appended through the k-th, the other three fenced below the set — so
    /// a suite judges the next open's progress: `n − k` pending, none sorted
    /// twice. Armed before the open, as [`Daemon::hold_the_feed_walk`] is; a
    /// walk whose set holds no more than `k` never parks, landing everything.
    #[doc(hidden)]
    pub fn hold_the_feed_walk_after_sorting(k: u64) {
        skep_core::commits::FEED_WALK_HOLD.hold_after_sorting(k);
    }

    /// Arms a panic of the feed walk's thread, before its first boundary.
    ///
    /// **Test hook** (the same standing). The panic comes after the walk's
    /// `open:` line and its hold, once: its catch says the consequence line,
    /// sets the flag the standing line reads (`the feed walk's thread is
    /// gone`) and the thread ends, the region pending for the uptime,
    /// `/changes` refusing pages into it, a restart walking again.
    /// Process-wide, as the hold is: armed before the open, or while the walk
    /// parks at the hold; arming again re-arms.
    #[doc(hidden)]
    pub fn panic_the_feed_walk() {
        skep_core::commits::arm_the_feed_walks_fault();
    }

    /// Sets the feed walk's progress cadence.
    ///
    /// **Test hook** (the same standing). The walk's `progress:` line comes
    /// every `boundaries` boundaries or `millis` milliseconds, whichever
    /// comes first, in place of the shipped `FEED_WALK_PROGRESS_BOUNDARIES`
    /// and `FEED_WALK_PROGRESS_INTERVAL` — read by the walk per boundary, so
    /// a walk parked at the hold takes a cadence set meanwhile; nothing where
    /// this daemon runs no walk. As [`Daemon::set_standing_interval_millis`]
    /// drives the standing line through a seam rather than a wait.
    #[doc(hidden)]
    pub fn set_feed_walk_progress_cadence(&self, boundaries: u64, millis: u64) {
        self.commits.set_feed_walk_progress_cadence(boundaries, millis);
    }

    /// Runs the pruner's pass now, on this thread, and answers what it did.
    ///
    /// **Test hook** (the same standing). It is the pass the cadence runs,
    /// under the credential lock's write arm one file at a time, its line
    /// said as the cadence says it (`Daemon::say_the_pass`: row 34, or row 35
    /// where a step failed, each with the pass's duration); `None` where the
    /// index is not ready and the pass did not start. Each step's failure is
    /// the *report's* (`PrunePass::failed`, the step, its first cause and how
    /// many of its acts failed, beside the figures and the compaction's
    /// state), never a panic here: a suite reads it as the operator's line
    /// does.
    #[doc(hidden)]
    pub fn prune_now(&self) -> Option<PrunePass> {
        let pass = self.prune_pass();
        self.say_the_pass(&pass);
        pass.map(|timed| timed.report)
    }

    /// The line the pruner's hold writes on the operator stream as it parks.
    ///
    /// It is what the harness watches the child's stderr for before it
    /// kills.
    #[doc(hidden)]
    pub const PRUNE_HOLD_NOTICE: &'static str = skep_media::pruner::Pruner::PRUNE_HOLD_NOTICE;

    /// Holds the pass for good after its next rename aside.
    ///
    /// **Test hook** (the same standing). The hold comes with the arm
    /// released, the aside not yet unlinked, the next file's acquisition not
    /// yet taken — writing [`Daemon::PRUNE_HOLD_NOTICE`] and parking the
    /// pass's thread for good, so the dirty-crash harness can SIGKILL the
    /// process between the rename and the unlink and judge the reopen: an
    /// aside open removes. Not disarmable.
    #[doc(hidden)]
    pub fn hold_the_prune_pass_after_a_rename(&self) {
        self.pruner.arm_prune_hold();
    }

    /// Returns the pruner passes this daemon has completed.
    ///
    /// **Test hook** (the same standing). It counts the cadence's and the
    /// hook's alike, so a suite seeding files before the open waits for the
    /// cadence's first pass to end before it lapses their leases, rather
    /// than racing it.
    #[doc(hidden)]
    pub fn prune_passes_completed(&self) -> u64 {
        self.pruner.passes_completed()
    }

    /// The line [`Daemon::hold_blob_finish_at`]'s hold writes as it parks.
    ///
    /// It goes on the operator stream — what the harness watches the child's
    /// stderr for before it kills.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub const BLOB_HOLD_NOTICE: &'static str =
        "test seam: held inside a blob finish; kill this process";

    /// Holds every later finish of the blob store, for good, before `step`.
    ///
    /// **Test hook** (the same standing). The hold writes
    /// [`Daemon::BLOB_HOLD_NOTICE`] on the operator stream and parks the
    /// request's thread for good — so the dirty-crash harness
    /// (`tests/it/hazard.rs`) can SIGKILL the process *there* and judge the
    /// reopen over exactly the directory a crash at that step leaves. Held
    /// at the deferred `UnlinkAside` step, the hold parks the *transport's*
    /// thread after the reply is written, the answer already given. Not
    /// disarmable.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn hold_blob_finish_at(&self, step: skep_blobs::Step) {
        self.media.store().hold_at(step, || {
            notice::emit(Class::Failure, Self::BLOB_HOLD_NOTICE);
            loop {
                std::thread::park();
            }
        });
    }

    /// Returns the volume's capacity the media gate read once at the open.
    ///
    /// **Test hook** (the same standing). The capacity is the default
    /// per-account limit's source, so a suite judges the deposit read's
    /// `per_account` against the same read; `None` where the host answered
    /// none.
    #[doc(hidden)]
    pub fn media_capacity(&self) -> Option<u64> {
        self.media.capacity()
    }

    /// Fails every later blob-store finish at `step`; `None` fails nothing.
    ///
    /// **Test hook** (the same standing). The failure is an I/O error, the
    /// store's own injection (`skep-blobs`'s `fail_at`), so a suite drives a
    /// finish cut before its rename over the wire and judges the empty resume
    /// that finishes it.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn fail_blob_finish_at(&self, step: Option<skep_blobs::Step>) {
        self.media.store().fail_at(step);
    }

    /// Installs a media limits record, as the serving layer's channel would.
    ///
    /// **Test hook** (the same standing). It is the serving layer's channel
    /// (AUTH-4.70) in a suite's hand until that channel lands: the
    /// per-account limit, the venue's total, the lease interval (`None`
    /// keeps the daemon's default), the per-file cap (`None` is the route's
    /// own, `MAX_BLOB_BYTES`) and the record's address the deposit read
    /// echoes — the media gate's own hook.
    ///
    /// # Errors
    ///
    /// The install's refusal ([`LimitsRefused`]) where the cap named exceeds
    /// the route's (`operations.md` op-D6: refused as malformed, said once,
    /// the limits in force standing, never clamped), so a suite can present a
    /// record past the cap and read what the installer is answered.
    #[doc(hidden)]
    pub fn install_media_limits(
        &self,
        per_account: Option<u64>,
        venue_total: Option<u64>,
        lease_interval_ms: Option<u64>,
        per_file_cap: Option<u64>,
        address: Option<String>,
    ) -> Result<(), LimitsRefused> {
        self.media.install_limits(
            per_account,
            venue_total,
            lease_interval_ms,
            per_file_cap,
            address,
        )
    }

    /// Returns every line the media gate has said this uptime, oldest first.
    ///
    /// **Test hook** (the same standing). The lines are those said through
    /// the gate's own classed door — the floor's binding and its lift, a
    /// limits record's refusal, and the two media pools' edge pairs, said
    /// through a clone of that door — each `{class}: {text}`. Said below the
    /// daemon's door, so [`Daemon::lines_said`] holds none of them; the
    /// stream itself no in-process suite reads.
    #[doc(hidden)]
    pub fn media_lines_said(&self) -> Vec<String> {
        self.media.lines_said()
    }

    /// Advances the media gate's clock by `ms`.
    ///
    /// **Test hook** (the same standing). Every upload expiry and lease is
    /// judged against it, so a suite drives an expiration through a seam
    /// rather than a `sleep`.
    #[doc(hidden)]
    pub fn advance_media_clock_ms(&self, ms: u64) {
        self.media.advance_clock_ms(ms);
    }

    /// Advances the edge clock by `ms`.
    ///
    /// **Test hook** (the same standing). The clock is the one reading the
    /// eleven edge pairs judge their hold-down against
    /// (`skep_util::permits::edge_clock_now`;
    /// `skep_core::limits::EDGE_HOLD_DOWN`) — so a suite drives a pair's
    /// second line through a seam rather than a `sleep`, as
    /// [`Daemon::advance_media_clock_ms`] drives an expiry. The clock is the
    /// *process's* and not this daemon's: one offset every holder in the
    /// process reads, which is what makes it one clock for the eleven pairs —
    /// the seven permit pools' six (the class and the per-document pool share
    /// one), the worker pool's, the live-stream budget's, the live streams'
    /// threads', the accept loop's and the challenge store's, whose mint
    /// reads it for the nonces' time to live as well, so an expiry and the
    /// hold-down move together.
    #[doc(hidden)]
    pub fn advance_edge_clock_ms(&self, ms: u64) {
        skep_util::permits::advance_edge_clock_ms(ms);
    }

    /// Fails the next `k` accepts, on whichever workers take them.
    ///
    /// **Test hook** (the same standing). Each of the next `k` connections
    /// is dropped unanswered (the peer meets a clean close) and its `accept`
    /// read as failed with an `io::Error` of `kind` whose text is `text` — so
    /// a suite drives the accept pair (`operations.md` §1.1 m12; §4 row 33)
    /// across two workers without exhausting the process's descriptors.
    /// Process-wide, as the worker fault door is; arming again replaces the
    /// arm; [`Daemon::accept_faults_remaining`] counts it down.
    #[doc(hidden)]
    pub fn fail_the_next_accepts(k: usize, kind: io::ErrorKind, text: &str) {
        let mut faults = ACCEPT_FAULTS.lock();
        faults.remaining = k;
        faults.kind = kind;
        faults.text = text.to_string();
    }

    /// Returns the accepts the seam has yet to fail.
    ///
    /// **Test hook** (the same standing). It is what a suite waits on
    /// reaching zero before it reads the pair's line.
    #[doc(hidden)]
    pub fn accept_faults_remaining() -> usize {
        ACCEPT_FAULTS.lock().remaining
    }

    /// Refuses the next `k` live streams their thread, `text` the error.
    ///
    /// **Test hook** (the same standing). Each of the next `k` streams the
    /// budget admits meets, in place of the OS's spawn, an `io::Error` whose
    /// text is `text`: no thread is made and the socket is dropped, the clean
    /// close a refused thread gives — so a suite drives the live streams'
    /// thread pair (`listen.rs`'s `Subscribers::admit`) without exhausting
    /// the process's threads. Per daemon; arming again replaces the arm.
    #[doc(hidden)]
    pub fn refuse_the_next_stream_threads(&self, k: usize, text: &str) {
        self.stream_thread_faults.lock().arm(k, text);
    }

    /// Takes one armed refusal of a stream's thread: the admission's side.
    ///
    /// It answers the error the seam names in place of the spawn, one arm
    /// spent, or `None` where the seam is unarmed and the stream is spawned.
    pub(super) fn take_a_stream_thread_fault(&self) -> Option<io::Error> {
        self.stream_thread_faults.lock().take()
    }

    /// Refuses the next `k` worker threads their spawn, `text` the error.
    ///
    /// **Test hook** (the same standing). Each of the next `k` workers
    /// `serve_bound` spawns meets, in place of the OS's spawn, an
    /// `io::Error` whose text is `text`: no thread is made, and the start is
    /// retired as at a refused worker (`operations.md` §4 row 23) — so a
    /// suite drives that refusal without exhausting the process's threads.
    /// Per daemon; arming again replaces the arm.
    #[doc(hidden)]
    pub fn refuse_the_next_worker_threads(&self, k: usize, text: &str) {
        self.worker_thread_faults.lock().arm(k, text);
    }

    /// Takes one armed refusal of a worker's thread: `serve_bound`'s side.
    ///
    /// It answers the error the seam names in place of the spawn, one arm
    /// spent, or `None` where the seam is unarmed and the worker is spawned.
    pub(super) fn take_a_worker_thread_fault(&self) -> Option<io::Error> {
        self.worker_thread_faults.lock().take()
    }

    /// Returns how many accepts the seam has failed, and on how many workers.
    ///
    /// **Test hook** (the same standing). The count is this process's, the
    /// workers the *distinct* ones — the `{n}` the recovery line is owed,
    /// and the proof that two workers failed where the failure line was said
    /// once.
    #[doc(hidden)]
    pub fn accept_faults_fired() -> (u64, usize) {
        let faults = ACCEPT_FAULTS.lock();
        (faults.fired, faults.workers.len())
    }

    /// Sets the free space the floor reads, or the host's again for `None`.
    ///
    /// **Test hook** (the same standing). The floor reads `bytes` as the
    /// volume's free space, so a suite reaches the floor's refusal without
    /// filling a disk.
    #[doc(hidden)]
    pub fn set_media_free_space(&self, bytes: Option<u64>) {
        self.media.set_free_space(bytes);
    }

    /// Holds one reconstruction permit exactly as an in-flight one does.
    ///
    /// **Test hook** (the `fuzz_support` standing: `#[doc(hidden)]`, not a
    /// stable API). It answers `None` when the whole budget is taken. Real
    /// reconstructions finish in milliseconds, so the integration tests pin
    /// the counter through this instead of racing the engine.
    #[doc(hidden)]
    #[must_use = "a permit dropped at once holds nothing"]
    pub fn try_hold_reconstruction_permit(&self) -> Option<Permit<'_>> {
        self.history.try_hold_permit()
    }

    /// Holds one class-scan permit exactly as an in-flight class scan does.
    ///
    /// **Test hook** (the same standing as
    /// [`Daemon::try_hold_reconstruction_permit`]: `#[doc(hidden)]`, not a
    /// stable API). It answers `None` when all `MAX_CONCURRENT_CLASS_SCANS`
    /// are taken. A real class scan over a test-sized world finishes in
    /// microseconds, so the integration tests pin the counter through this
    /// instead of racing the store. A permit from here is a slot of the scan
    /// pool alone: holding every one leaves `/op-at`, `/dump?at` and
    /// `/chain?at` untouched, which is the disjointness the wire promises.
    #[doc(hidden)]
    #[must_use = "a permit dropped at once holds nothing"]
    pub fn try_hold_scan_permit(&self) -> Option<Permit<'_>> {
        self.scans.try_hold()
    }

    /// Holds one region-read permit of `d` exactly as an in-flight region
    /// read of `d` does.
    ///
    /// **Test hook** (the same standing as [`Daemon::try_hold_scan_permit`]:
    /// `#[doc(hidden)]`, not a stable API). It answers `None` when `d` holds
    /// its `MAX_REGION_READS_PER_DOCUMENT` region reads or the board its
    /// `MAX_CONCURRENT_REGION_READS` across every document — at once, where
    /// a region read at its document's width waits `REGION_READ_WAIT` first:
    /// a hook holds a pool and not a worker, so it never waits. A real region
    /// read over a test-sized world finishes in microseconds, so the
    /// integration tests pin the two counts through this instead of racing
    /// the store. A permit from here is a slot of `d`'s width and one of the
    /// ceiling, and a slot of no other pool: holding every one leaves the
    /// class scans, `/op-at`, `/dump?at` and `/chain?at` untouched — and
    /// holds no worker.
    #[doc(hidden)]
    #[must_use = "a permit dropped at once holds nothing"]
    pub fn try_hold_region_permit(&self, d: &Address) -> Option<RegionPermit<'_>> {
        self.scans.try_hold_region(d)
    }

    /// Fixes the head writer's clock at `millis`.
    ///
    /// **Test hook** (the same standing as the two above: `#[doc(hidden)]`,
    /// not a stable API). A test drives the published head's time bound
    /// (PUB-6.65 trigger (c)) through it rather than a `sleep`. The reading
    /// is wall-clock Unix milliseconds — the writer's own domain, whose hour
    /// is measured from the last head's recorded time or from open, both
    /// wall-clock — so a test sets it *relative to* the wall clock: a small
    /// number is dwarfed by that origin and the time bound never fires. A
    /// fixed reading holds until changed, and every value is one —
    /// `u64::MAX` included.
    ///
    /// It is the head writer's reading *alone*: every commit's `time`, and
    /// so `/health`'s `head_time`, is stamped by the change feed's own
    /// reading of the wall clock, which this seam does not move.
    #[doc(hidden)]
    pub fn set_head_writer_clock_millis(&self, millis: u64) {
        self.commits.set_head_writer_clock_millis(millis);
    }

    /// The line the claim's hold writes on the operator stream as it parks.
    ///
    /// The hold is [`Daemon::hold_between_the_claim_and_its_head`]'s; the
    /// line is what the harness watches the child's stderr for before it
    /// kills. `#[doc(hidden)]` with the hook.
    #[doc(hidden)]
    pub const CLAIM_HOLD_NOTICE: &'static str =
        "test seam: held between the claim and its head; kill this process";

    /// Holds the claim's step for good at the crash window, both locks held.
    ///
    /// **Test hook** (the same standing: `#[doc(hidden)]`, not a stable
    /// API). The window is after the claim's commit is durable and the fold
    /// has flipped, before `H.1`'s first commit opens
    /// (`Daemon::on_claim_flip`); the hold writes [`Daemon::CLAIM_HOLD_NOTICE`]
    /// on the operator stream and then parks the request's thread for good,
    /// so the dirty-crash harness (`tests/it/hazard.rs`, the kernel hazard
    /// suite's self-exec pattern) can SIGKILL the process *there* and judge
    /// the reopen (`Daemon::write_the_claims_head_if_owed`) over exactly the
    /// journal a crash between the two transactions leaves: the claim, and no
    /// head. A daemon so armed serves normally until a claim flips its board
    /// and cannot serve a write past that point — every later write waits on
    /// the parked locks — which is the point: it exists to be killed. Not
    /// disarmable.
    #[doc(hidden)]
    pub fn hold_between_the_claim_and_its_head(&self) {
        self.hold_between_claim_and_head.store(true, Ordering::Relaxed);
    }

    /// Makes the head writer's driver refuse the next head due, once.
    ///
    /// **Test hook** (the same standing: `#[doc(hidden)]`, not a stable
    /// API). Armed before a claim, the refused head is the claim's own `H.1`,
    /// handled exactly as a driver refusal is (`head.rs`, what a refusal
    /// does: surfaced once per cause with its position, the state
    /// unadvanced, the triggering write untouched), so a suite can stand a
    /// *running* claimed board with no board term and judge what the write
    /// path does next (the first head owed at every turn, a refused write's
    /// included — `tests/it/head.rs`) — and what the checkpoint thread's
    /// retry does, which the refusal arms: a cell that judges the write
    /// path's turn holds the retry first ([`Daemon::hold_the_head_retry`]),
    /// or drives it ([`Daemon::set_head_retry_millis`]), since it lands the
    /// head five seconds on. The refusal is injected *inside* the
    /// driver — the first store call of the head's write answers a
    /// `durability` rejection whose `detail` is the seam's standing one,
    /// `the test seam's refusal` — so it rides row 38's whole path. Disarms
    /// itself at the one refusal it injects.
    #[doc(hidden)]
    pub fn refuse_the_next_head_once(&self) {
        self.commits.refuse_next_head_once(None);
    }

    /// Refuses the next head once, with a `detail` of the suite's own.
    ///
    /// **Test hook** (the same standing). It is
    /// [`Daemon::refuse_the_next_head_once`] with that `detail` in place of
    /// the standing one — so a suite stands two *different* causes against
    /// the once-per-cause memo (`operations.md` §1.1 row 38) and judges the
    /// second said where the same cause again is not.
    #[doc(hidden)]
    pub fn refuse_the_next_head_once_as(&self, detail: &str) {
        self.commits.refuse_next_head_once(Some(detail));
    }

    /// Opens as [`Daemon::open_with`] does, under the seeded salt source.
    ///
    /// **Test hook** (the same standing: `#[doc(hidden)]`, not a stable
    /// API). The source is `SaltSource::Seeded(seed)`, in place of OS
    /// entropy, so two harness daemons over one op sequence write one chain
    /// and one head byte string (the head suite's determinism pin,
    /// `tests/it/head.rs`), and two seeds write two — the salt's effect
    /// pinned from the wire. Never a deployment's: the seeded stream is a
    /// pure function of the seed and the position, which is exactly the
    /// predictability the salt exists to deny a reader of `/chain?at=N`;
    /// `open_with`, like every production door, takes no source.
    ///
    /// # Errors
    ///
    /// [`Daemon::open_with`]'s: the [`DaemonError`] naming the subsystem
    /// that refused.
    #[doc(hidden)]
    pub fn open_seeded(
        data_dir: impl AsRef<Path>,
        opts: AuthOptions,
        seed: u64,
    ) -> Result<Daemon, DaemonError> {
        Self::open_under(data_dir.as_ref(), opts, MediaOptions::default(), SaltSource::Seeded(seed))
    }

    /// Returns what the engine's open found in the data dir.
    ///
    /// **Test hook** (the `fuzz_support` standing: `#[doc(hidden)]`, not a
    /// stable API). It is the start point, the retained checkpoints it
    /// passed over and the corrupt runs below the start point — the account
    /// the open's warnings are rendered from (`recovery_warnings`), so a
    /// suite can pin what the daemon *logged* against the report it logged
    /// it from.
    #[doc(hidden)]
    pub fn recovery(&self) -> Option<&Recovery> {
        self.engine.recovery()
    }

    /// Takes a kernel checkpoint now, on the calling thread.
    ///
    /// **Test hook** (the same standing). It is the real one, with every
    /// consequence a checkpoint has (`Kernel::checkpoint`), off the write
    /// path's guard, which is exactly what the daemon's checkpoint thread
    /// does when the cadence's flag is due (that thread adds the byte bound's
    /// and the floor's re-read and the feed's figures, which
    /// [`Daemon::service_the_checkpoint_now`] runs). It becomes the newest
    /// retained checkpoint, which is what the head suite drives the head's
    /// trigger (b) with, without committing a whole cadence window (the
    /// start's `checkpoint_every`, `CHECKPOINT_EVERY_COMMITS` by default);
    /// and it counts toward the bases this daemon retains (the start's
    /// `retain_checkpoints`, two by default), reclaiming the closed journal
    /// below the oldest where the start's reclamation says so, so a test
    /// that takes more than the count can find an old position answering
    /// `history_reclaimed` — and, under `never`, answering the state.
    ///
    /// # Panics
    ///
    /// Panics where the checkpoint cannot be taken: a seam whose act failed
    /// fails its test here, and not at a later assertion about a head that
    /// never came.
    #[doc(hidden)]
    pub fn checkpoint_now(&self) {
        self.engine.kernel().checkpoint().expect("the test seam's checkpoint");
    }

    /// Runs what the checkpoint thread runs when the cadence's flag is due.
    ///
    /// **Test hook** (the same standing). It runs on the calling thread: the
    /// checkpoint, and on a landing the byte bound and the media floor
    /// re-read from it and the change feed's figures read for the line; on
    /// a failure the operator's one line — so a suite drives the thread's
    /// whole act without waiting on the thread.
    #[doc(hidden)]
    pub fn service_the_checkpoint_now(&self) {
        self.service_the_checkpoint();
    }

    /// Returns the due flag the checkpoint thread services.
    ///
    /// **Test hook** (the same standing). It answers whether the kernel's
    /// cadence has crossed since the last checkpoint began
    /// (`Kernel::checkpoint_due`).
    #[doc(hidden)]
    pub fn checkpoint_is_due_now(&self) -> bool {
        self.checkpoint_is_due()
    }

    /// Moves the cadence's byte bound to `bytes`.
    ///
    /// **Test hook** (the same standing). The move is
    /// `Kernel::set_cadence_bytes`, under the applier lock, so a suite makes
    /// the next commit cross the cadence without committing a window of the
    /// cadence's count (1024 by default) or the bound's 24 MiB, and watches
    /// the thread service the flag. The
    /// thread re-reads the bound from the checkpoint that lands, so one
    /// crossing is what a suite buys.
    ///
    /// # Panics
    ///
    /// Panics on zero, which the bound's type refuses.
    #[doc(hidden)]
    pub fn set_checkpoint_bytes_bound(&self, bytes: u64) {
        let bound = NonZeroU64::new(bytes).expect("the test seam's byte bound is non-zero");
        self.engine.kernel().set_cadence_bytes(bound);
    }

    /// Parks the cadence, both of its bounds moved past any suite's total.
    ///
    /// **Test hook** (the same standing). The bounds are the commit count and
    /// the bytes (`Kernel::set_cadence_commits`, `Kernel::set_cadence_bytes`),
    /// so no checkpoint lands on this daemon's own trigger for its life and
    /// the journal reclaims nothing. For a suite whose subject is a board
    /// whose STATES must stay whole from genesis — a measure of the open's
    /// cost, a history read at any position — and nothing else:
    /// `checkpoint_now` still takes a checkpoint on demand.
    /// The checkpoint thread re-reads the byte bound only after a landing,
    /// and none lands, so the parked bounds hold.
    #[doc(hidden)]
    pub fn park_the_cadence(&self) {
        let past_any = NonZeroU64::new(u64::MAX).expect("u64::MAX is non-zero");
        let kernel = self.engine.kernel();
        kernel.set_cadence_commits(past_any);
        kernel.set_cadence_bytes(past_any);
    }

    /// Returns the newest retained checkpoint's header.
    ///
    /// **Test hook** (the same standing). The header carries its seq, chain,
    /// body hash and length (`Kernel::newest_checkpoint`); `None` before the
    /// first, so a suite pins which checkpoint the thread landed and the size
    /// the floor and the byte bound were re-read from.
    #[doc(hidden)]
    pub fn newest_checkpoint(&self) -> Option<CheckpointHeader> {
        self.engine.kernel().newest_checkpoint()
    }

    /// Returns the media floor in force.
    ///
    /// **Test hook** (the same standing). The floor is the larger of the
    /// constant and twice the newest checkpoint plus one maximal segment, as
    /// the gate reads it at every creation and every chunk — so a suite pins
    /// the open's reading and the thread's re-reading of it.
    #[doc(hidden)]
    pub fn media_floor_in_force(&self) -> u64 {
        self.media.floor()
    }

    /// Fails the feed's next rewrite past its rename, in each of its files.
    ///
    /// **Test hook** (the same standing). Each of the five files' next
    /// rewrite — a landing's — is refused at the reopen of the file it has just
    /// renamed into place — so a suite reaches the stop that arm carries: the
    /// file takes no further line this uptime, said once, the next open
    /// re-deriving. Each file's arm disarms itself at the one rewrite it
    /// fails.
    #[doc(hidden)]
    pub fn fail_the_feeds_next_rewrite_past_rename(&self) {
        self.commits.fail_the_feeds_next_rewrite_past_rename();
    }

    /// Returns the feed files stopped this uptime, by name.
    ///
    /// **Test hook** (the same standing). The files are `commits.log` and
    /// the four derived files that take no further line; the write path's
    /// own read carries each stop's position beside the name, which the
    /// standing line says.
    #[doc(hidden)]
    pub fn stopped_feed_files(&self) -> Vec<&'static str> {
        self.commits.stopped_feed_files().into_iter().map(|file| file.name).collect()
    }

    /// Fails the next `step` of the kernel's write paths with an I/O error.
    ///
    /// **Test hook** (the same standing). The error is of `kind`, through
    /// the kernel's own write-fault seam (`Kernel::fail_the_next`), which
    /// serves *both* write paths, the journal's as well as the checkpoint's,
    /// whatever this door's name says — reached through the daemon so a
    /// suite drives the checkpoint thread's failure line at each of the
    /// checkpoint's steps: `CheckpointSync` armed fails the checkpoint
    /// *before* its rename (no base, `CheckpointError::Io`),
    /// `CheckpointDirSync` fails the directory's sync *after* it (a landed
    /// base, `CheckpointError::Landed`); a full volume is
    /// `io::ErrorKind::StorageFull` — and the kernel's halt at the journal's:
    /// `JournalBarrier` armed fails a commit's barrier, `JournalRepair` armed
    /// beside it fails the truncation that repairs it, which poisons the
    /// kernel (`TxnError::Poisoned`, the write answered `poisoned`). Once:
    /// the arm fires and disarms; arming a step again replaces its arm.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn fail_the_next_checkpoint_step(&self, step: Step, kind: std::io::ErrorKind) {
        self.engine.kernel().fail_the_next(step, kind);
    }

    /// Arms a panic at the next `step` of the kernel's write paths.
    ///
    /// **Test hook** (the same standing). It is the seam's panic arm
    /// (`Kernel::panic_at_the_next`), beside the failure arm above: the
    /// checkpoint write's three steps, or `JournalAppend`, the unwind out of
    /// the commit region the kernel's guard repairs, whose repair
    /// `JournalRepair` armed to fail then fails — the kernel poisoned and the
    /// panic re-raised, so the write answers `500 internal_panic` at the
    /// transport's catch, where the kernel's halt line is read. Once, as the
    /// failure arm is.
    ///
    /// # Panics
    ///
    /// Panics where `step` is the barrier or the repair, which take no panic
    /// arm, as the kernel's door does.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn panic_at_the_next_kernel_step(&self, step: Step) {
        self.engine.kernel().panic_at_the_next(step);
    }

    /// Returns how many checkpoints the kernel has run inline this uptime.
    ///
    /// **Test hook** (the same standing). They are the runs on a committing
    /// thread (`Kernel::inline_checkpoints`) — under the daemon's deferred
    /// cadence, the backstop's runs alone — as the daemon reads it beside
    /// the due flag after every commit.
    #[doc(hidden)]
    pub fn inline_checkpoints(&self) -> u64 {
        self.engine.kernel().inline_checkpoints()
    }

    /// Returns how the last inline checkpoint failed, or `None`.
    ///
    /// **Test hook** (the same standing). The failure is as the kernel
    /// rendered it (`Kernel::last_inline_checkpoint_failure`); `None` where
    /// it landed or none has run. It is what the backstop's line carries
    /// after "the last".
    #[doc(hidden)]
    pub fn last_inline_checkpoint_failure(&self) -> Option<String> {
        self.engine.kernel().last_inline_checkpoint_failure()
    }

    /// Returns the journal bytes the last landed checkpoint reclaimed.
    ///
    /// **Test hook** (the same standing). The figure is
    /// `Kernel::last_reclaimed_bytes`'s — `Some(0)` for a landing that
    /// reclaimed nothing, `None` before any landing this uptime — the figure
    /// line 25 carries as "{r} journal bytes reclaimed".
    #[doc(hidden)]
    pub fn last_reclaimed_bytes(&self) -> Option<u64> {
        self.engine.kernel().last_reclaimed_bytes()
    }

    /// Returns the checkpoints the last landed checkpoint's retention removed.
    ///
    /// **Test hook** (the same standing). They are
    /// `Kernel::last_removed_checkpoints`'s — each by its position and its
    /// file's length, oldest first; empty where the landing removed none —
    /// the figures line 25's clause names as `checkpoint.{n} removed ({bytes}
    /// bytes)`, so a suite pins the clause against the kernel's own account
    /// under whatever retained count the start runs.
    #[doc(hidden)]
    pub fn last_removed_checkpoints(&self) -> Vec<(Seq, u64)> {
        self.engine.kernel().last_removed_checkpoints()
    }

    /// Returns every line the checkpoint thread has rendered this uptime.
    ///
    /// **Test hook** (the same standing). The lines are the thread's arms',
    /// oldest first, each as `{class}: {text}` — the landing (line 25), the
    /// failure (line 26) and the backstop's line (m13) with the class word
    /// each was emitted under — so a suite pins the words and the class of
    /// what went to the operator stream, which no suite captures in-process.
    /// The whole act is the thread's or
    /// [`Daemon::service_the_checkpoint_now`]'s; this is its record.
    #[doc(hidden)]
    pub fn checkpoint_lines(&self) -> Vec<String> {
        self.checkpointer.lines.lock().clone()
    }

    /// Returns every line this daemon has said through its own classed door.
    ///
    /// **Test hook** (the same standing). The lines are this uptime's, oldest
    /// first, each as `{class}: {text}` — a notice of several lines kept whole,
    /// the head then each line of the rest on a line of its own — the
    /// configuration warnings at both their moments, the open's-report `auth:`
    /// line, the node prefix, the blocked list at its three moments, the
    /// claim's flip line, the head written at open where a claimed board's
    /// journal held none, the pruner's pass and a reissue's refusal among them;
    /// and the standing line (`standing:`), the kernel's halt line, the full
    /// volume's line, the feed files' lines — a cut, the unreadable slots and
    /// the malformed names at their open, a stop past a rename while serving —
    /// and the four thread catches' consequence lines (`failure:`) — the
    /// checkpoint thread's, the pruner's, the feed walk's and a worker's — so a
    /// suite pins the words and the class of what went to the operator stream,
    /// which no suite captures in-process. The open's own lines (said before
    /// the write path exists) and the checkpoint thread's own landing, failure
    /// and backstop lines ([`Daemon::checkpoint_lines`]) are not among them.
    #[doc(hidden)]
    pub fn lines_said(&self) -> Vec<String> {
        self.said.lock().clone()
    }

    /// Returns the largest reading the daemon has taken of its resident set.
    ///
    /// **Test hook** (the same standing). The readings are one per landing (a
    /// landed failure's included), per backstop wake and per pruner pass that
    /// lands, `None` before the first; the figure line 25 carries as "the
    /// largest of this uptime's readings", so a suite pins the line's figure
    /// against the daemon's and its monotonicity across landings. It is no
    /// peak of the process's: what rose and fell between two readings is in
    /// none of them.
    #[doc(hidden)]
    pub fn resident_set_peak(&self) -> Option<u64> {
        self.resident.most()
    }

    /// Moves the media floor in force to `bytes`.
    ///
    /// **Test hook** (the same standing). The move is
    /// `MediaGate::set_floor`, the floor's twin of
    /// [`Daemon::set_checkpoint_bytes_bound`] — so a suite pins that the
    /// thread's re-read after a landing it did not take itself (a backstop's,
    /// a base that landed before its run failed) restores the floor the
    /// newest checkpoint sizes: a small board's checkpoint sizes the floor at
    /// its constant, which a suite cannot otherwise tell from "not re-read".
    #[doc(hidden)]
    pub fn set_media_floor(&self, bytes: u64) {
        self.media.set_floor(bytes);
    }

    /// Holds the checkpoint thread from the top of its next loop.
    ///
    /// **Test hook** (the same standing). The hold comes before the thread
    /// looks at the kernel's due flag, until
    /// [`Daemon::release_the_checkpoint_thread`] — so a suite lands a second
    /// crossing while the first's flag still stands and the kernel's
    /// backstop runs that checkpoint inline on the committing thread,
    /// deterministically and with no race against the thread, which on its
    /// release finds no flag and takes the backstop's wake arm. A held thread
    /// parks between landings and holds no lock. Released by the stop too,
    /// so a shutdown under the hold joins.
    #[doc(hidden)]
    pub fn hold_the_checkpoint_thread(&self) {
        *self.checkpointer.hold.held.lock() = true;
    }

    /// Releases the held checkpoint thread, and holds it at no later loop.
    ///
    /// **Test hook** (the same standing).
    #[doc(hidden)]
    pub fn release_the_checkpoint_thread(&self) {
        let hold = &self.checkpointer.hold;
        *hold.held.lock() = false;
        hold.released.notify_all();
    }

    /// Parks while the checkpoint thread's hold is armed and no stop is asked.
    ///
    /// It is the thread's side of the hold — `listen.rs`'s loop calls it at
    /// the top of each pass. Timed waits, so the stop reaches a thread held
    /// when it comes.
    pub(crate) fn wait_while_the_checkpoint_thread_is_held(&self, stopped: impl Fn() -> bool) {
        let hold = &self.checkpointer.hold;
        let mut held = hold.held.lock();
        while *held && !stopped() {
            hold.released.wait_for(&mut held, Duration::from_millis(50));
        }
    }

    /// Returns the marker slot of the transaction that committed boundary `at`.
    ///
    /// **Test hook** (the same standing: `#[doc(hidden)]`, not a stable
    /// API). It is `Kernel::attestation_at` on the daemon's own kernel, and
    /// takes a [`Seq`] as that read and [`Daemon::world_at`] take one — so a
    /// suite can pin *which* commits' marker slots the write-path check
    /// filled and which stayed empty (signed ops), against the journal itself
    /// rather than the feed: `/changes` serves the slot as the row's `attest`
    /// member off the attest store (`feed-attest.log`), which mirrors the
    /// marker at commit and is rebuilt above the reclaim floor from the
    /// one-scan list `Kernel::boundaries_above`, which answers at each
    /// boundary what this read answers there (the signed-ops design §7.3 (i)) —
    /// so the two are one value where both answer, and this read is what a
    /// suite compares the served member against.
    ///
    /// # Errors
    ///
    /// `Kernel::attestation_at`'s [`HistoryError`]: the journal's verdict on
    /// `at`.
    #[doc(hidden)]
    pub fn attestation_at(&self, at: Seq) -> Result<Option<Attestation>, HistoryError> {
        self.engine.kernel().attestation_at(at)
    }

    /// Returns the bases the daemon's kernel has loaded for its history reads.
    ///
    /// **Test hook** (the same standing). The count runs since the open —
    /// `Kernel::bases_loaded` on the daemon's own kernel, one per base a read
    /// stood on, a checkpoint's whole body decoded, genesis seeded or a base
    /// the kernel holds cloned — so a suite pins what a reopen *costs* in
    /// bases rather than in seconds: the attest store's rebuild
    /// (`feed-attest.log`) lists every boundary above its fence in one scan
    /// from one base (the operations design §3.3 step 2), where a read per
    /// position would take a base per position — one whole checkpoint decoded
    /// per commit since the last open, below the bases the kernel holds. The
    /// open's own reads load bases too (the feed's floor probe among them),
    /// so a suite reads this after two opens of one board and pins the
    /// *difference*, never an absolute.
    #[doc(hidden)]
    pub fn bases_loaded(&self) -> u64 {
        self.engine.kernel().bases_loaded()
    }

    /// Returns how many history reads stood on a base the kernel holds.
    ///
    /// **Test hook** (the same standing). The count runs since the open —
    /// `Kernel::held_bases_stood_on` on the daemon's own kernel, one per read
    /// whose base was a retained checkpoint's root the kernel holds in
    /// memory, so no checkpoint was read for it — and each such read moves
    /// [`Daemon::bases_loaded`] too. A suite reads it twice and pins the
    /// difference: which answers read a checkpoint, and which stood on a root.
    #[doc(hidden)]
    pub fn held_bases_stood_on(&self) -> u64 {
        self.engine.kernel().held_bases_stood_on()
    }

    /// Fails the next wait of a landing for the feed file `name`.
    ///
    /// **Test hook** (the same standing: `#[doc(hidden)]`, not a stable API).
    /// `for_good` fails every later one too. The file is `commits.log`,
    /// `feed-attest.log` or `feed-index.log`, the three a landing waits for,
    /// and the failure is answered as the disk's is: what the wait was for is
    /// in doubt until a start writes the file anew.
    ///
    /// # Panics
    ///
    /// Panics where `name` is no such file.
    #[doc(hidden)]
    pub fn fail_the_feeds_waits(&self, name: &str, for_good: bool) {
        self.commits.fail_the_feeds_waits(name, for_good);
    }

    /// Returns what the last wait that ended well made safe of `name`.
    ///
    /// **Test hook** (the same standing). It is the file's inode and its
    /// length as that wait began, so a suite can leave of a copied board what
    /// a loss of power may leave: no kill shows it, since a killed process
    /// loses nothing the OS already holds. `None` before the first such wait.
    #[doc(hidden)]
    pub fn feed_file_made_safe(&self, name: &str) -> Option<skep_core::commits::MadeSafe> {
        self.commits.feed_file_made_safe(name)
    }

    /// Fails the attest store's next write.
    ///
    /// **Test hook** (the same standing). The next line's write is refused
    /// where the file's module makes it — answered as every store failure is
    /// (SO-I5 (d)): that commit acked, every later write refused `poisoned`
    /// until a restart, whose open rebuilds the line from the journal. Not
    /// disarmable.
    ///
    /// # Panics
    ///
    /// Panics where the seam's own act fails.
    #[doc(hidden)]
    pub fn fail_the_attest_stores_next_write(&self) {
        self.commits.fail_the_attest_stores_next_write();
    }
}
