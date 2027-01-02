//! The daemon's write path: the whole ordering protocol on one card.
//!
//! A write commits, its change-feed record is appended, and its position is
//! announced, in that order, under one lock ([`Commits::commit_under`],
//! which runs inside a guard its caller holds).
//!
//! Holding the three together is what makes two guarantees facts about this
//! element rather than conventions each caller remembers. `commits.log` is
//! appended in position order with monotone times, which is the premise
//! `sidecar.rs` states its invariants on; and every position a `GET /events`
//! subscriber is told about is one `GET /changes` already carries — at the
//! classes that may see it, a region the open left pending aside until the
//! walk behind the listener lands it (below): the record is classified
//! against the post-commit head as it is made (`feed.rs`), which is why
//! this card holds the engine's store factory and takes a snapshot behind
//! each execute.
//!
//! That second guarantee is an induction with both halves held here.
//! [`Commits::open`] is the base case: the stream opens at the head the
//! feed's open has just reached — covered by the sidecar, or the last of a
//! region pending for the walk behind the listener — before any febe exists
//! to commit between the two, so a connecting subscriber is told
//! [`Commits::announced`] and that first position is already answerable, or
//! refused retry-class (`feed_rebuilding`) until the walk lands its region.
//! `Commits::commit_recorded` is the step, and both doors run it: each
//! announcement happens behind the record that made its position
//! answerable. Neither half is a rule a caller remembers, so the two can
//! never come apart in the window between a commit and its record. Reads
//! never come here and never take the lock.
//!
//! **And then the head writer's turn** (PUB-6.65). A session write, once
//! recorded and announced, gives the published head writer (`head.rs`, this
//! card's own child) its turn under the same guard. When the cadence is due,
//! the writer commits two writes of the daemon's own — the record's insert
//! and the publish into `H` — before [`Commits::commit_under`] returns. So
//! "after `commit_under` returns" means after this write and any head it
//! triggered: a caller
//! reading the world then reads the head's records beside its own, and pays
//! their fsyncs under whatever locks it holds, the credential write lock
//! included. The head's own writes take `Commits::commit_recorded`, the
//! protocol alone; the door is the whole difference between the two. And
//! *once*, the head is not the cadence's but the claim's (signed ops): the
//! write that claims the board is followed, under the same guard and before
//! any later write is admitted, by the board's first head `H.1`
//! ([`Commits::write_first_head`]) — the board term every attested write's
//! entry frame names — and a daemon that opens a claimed board with no head
//! writes it there, before it serves. Where the head writer's driver refuses
//! `H.1`, the refusal is surfaced and the claim stands, the head owed at the
//! write path's next turn — a refused write's turn included
//! ([`Commits::take_turn_after_refusal`]), ahead of the cadence's own
//! triggers — and on the checkpoint thread's retry clock
//! ([`Commits::retry_the_owed_head`]; the signal, below), whichever comes
//! first: so the board is without a board term until a head lands, for at
//! most one write where that write's turn lands it and for none where the
//! clock lands it first (`head.rs`, the claim's head, owed).
//!
//! **And the registry seed** (commons-seeding §1 to §4; `registry.rs`, this
//! card's other child). At every open, after this card opens and before the
//! listener binds, the daemon seeds the link-type registry document
//! `1.1.0.1.0.1` with what it lacks — one named section and one `defines`
//! link for every type the build knows, every row on a fresh board and the
//! missing ones on an upgraded or interrupted one — as the system principal,
//! through the head writer's own helpers and the one staging draft genesis
//! seeds, each commit riding `Commits::commit_recorded` as a head's does:
//! recorded with the system testimony, announced, and giving the head writer
//! no turn ([`Commits::seed_registry`]). A driver refusal ends the seed for
//! that open, said once, and the board serves on; the next open finishes it.
//!
//! **And the halt** (SO-I5 (d): no signature the board keeps is lost by a
//! crash, a power loss or a failed write). Below the reclaim floor the
//! attest store (`feed/attest.rs`) holds an entry signature's only copy, and
//! the record step writes each of its lines. Where one cannot be written the
//! commit it records stands and is acked, and from then on
//! `Commits::commit_recorded` refuses every commit, a session's and the head
//! writer's alike, for the rest of the uptime, so that no line lands after a
//! missing one. The refusal is M10's own for a board that cannot commit,
//! `poisoned` (`halt`). Reads are served throughout, and the restart's open
//! rebuilds the line from the journal, which no landing gives up meanwhile
//! (below).
//!
//! **And what a landing asks** (`feed/safe.rs`). A write waits for the disk
//! once, for the journal, and the feed's lines behind it are written and not
//! waited for: until a checkpoint's landing gives the journal's copy up,
//! each can be made from it again. So [`Commits::open`] sets the kernel's
//! question (`Kernel::ask_before_giving_up`): each landing, the checkpoint
//! thread's or one a writer runs inside its own commit, first waits for the
//! feed's files, off the feed's lock, and then gives up no more than what
//! they hold safely. While the feed is rebuilt, a file has stopped or a wait
//! has failed, the landings hold back what is still needed — one older
//! checkpoint and the journal above it — and say why
//! ([`Commits::held_for`]). It is kept no longer than that: the walk's
//! landing raises the checkpoint thread's signal, and the thread has the
//! kernel let it go (`Kernel::give_up_what_was_held`).
//!
//! **And the panic past the commit** (`operations.md` §4 row 34;
//! SO-I5 (d)'s carried-by clause). The kernel propagates a panic that comes
//! after its commit region — the inline backstop's checkpoint, a world's
//! destructor — with the transaction committed and installed, the lost-ack
//! case. An unwind out of `execute` there would leave the position
//! unrecorded and unannounced: a hole in the feed no later open re-covers,
//! since the reopen walk starts above the highest surviving entry, and an
//! attested write's signature lost with its journal segment. So
//! `Commits::commit_recorded` holds the kernel's snapshot from before the
//! execute, runs the execute under a catch, and where the kernel's position
//! moved under the unwind records the boundary as a bare entry — the walk's
//! own form, classified off the two worlds in hand, its attest line from the
//! marker the write admitted — announces it, and re-raises; where the
//! position did not move (the kernel's guard repaired the unwind out of its
//! commit region, or the panic came before any commit) nothing is recorded.
//! Nothing halts for the panic, and nothing is said twice: the write answers
//! the transport's `500 internal_panic`, the stream carries the hook's line
//! once (the re-raise runs no hook), and nothing of the position is said.
//! The head writer's commits ride the same door, so a head's commit that
//! panics after its install is recorded the same way.
//!
//! The read/write partition is M10's own `Op::is_read`. A read is exactly an
//! `Op` the change feed has nothing to record, so [`write_meta`] answers
//! `None` for precisely those — an equivalence it asserts against the
//! partition rather than assumes.
//!
//! **And the checkpoint thread's signal.** The kernel's cadence is
//! deferred: a commit that crosses it sets the kernel's due flag and runs no
//! checkpoint on the committing thread — unless the flag already stood, the
//! last crossing unserviced, when the kernel's backstop runs one inline —
//! and the daemon's checkpoint thread (`server/listen.rs`) runs it off the
//! guard. This card is where the two meet: after each commit's record step
//! (`Commits::commit_recorded`) the flag is read and, where it stands, the
//! thread is woken through [`CheckpointSignal`] — after the record step and
//! never before it, so a landing the thread begins finds the lines of the
//! commit that triggered it in the feed's files (`feed/safe.rs`). A
//! landing moves nothing of the feed: its six files are kept
//! whole from genesis (wire.md §The change feed, Retention), the journal's
//! reclamation bounding the board's STATES and never its record of events,
//! so after a landing the thread reads what the feed holds for its line
//! ([`Commits::feed_figures`]) and rewrites nothing. The same signal carries
//! the owed head's retry: the head writer arms it where the claim's first
//! head is refused and disarms it where a head ends the debt, and the
//! thread, woken by it, tries the head under the write path's lock
//! ([`Commits::retry_the_owed_head`]) — a board with no head owed arms
//! nothing, and its thread wakes as it did.
//!
//! **And the walk behind the listener** (`operations.md` §3.3 step 2; §4
//! row 16; §1.1 m15). Where `commits.log` was lost or torn, the feed's open
//! records the positions it does not cover as a pending region; where
//! `feed-index.log` was lost or cut, the bare positions it no longer
//! classifies as a pending set ([`FeedPending`]); and [`Commits::open`]
//! spawns `skepd-feed-walk` — a thread of this card's own, holding the
//! feed, the kernel's handle and the open's snapshot of the head's world —
//! which sorts the set's positions from the journal, each landed as it is
//! sorted, and proves and classifies the region's boundaries, as far as the
//! journal answers, while the board serves, says three lines for each
//! (`open:`, `progress:` at a cadence, `landing:`), and lands by one rewrite
//! under the feed's lock (`feed::Feed::walk_and_land`). Spawned here and not
//! beside the pruner and the checkpoint thread in `serve`, so an embedder
//! routing by hand through `Daemon::route` walks too; and stopped and joined
//! by this card's drop, so no thread of the walk's outlives the Daemon that
//! owns the feed — the thread holds the kernel's handle, and the journal
//! directory's lock with it, which refuses a reopen of the same directory
//! while it is held — the walk reading the stop before each position and
//! boundary and before the landing, so a Daemon dropped mid-walk ends it
//! with nothing further written, the crash-stop shape: the log as the open
//! found it, the positions sorted so far kept, the next open walking and
//! sorting the rest. Under the catch (row 41), a panic ends the thread with
//! the consequence line, naming the site the hook noted, and what it left
//! pending for the uptime, which the standing line re-says; the OS refusing
//! the thread runs the walk at the open instead, as the cell index's does,
//! said.
//!
//! **And the cell index's entry** (`media.md` Op inventory 1: "each entry is
//! entered in skepd's memory at every commit that mints a cell, whichever op
//! minted it … before that commit's guard drops"). `Commits::record` is the
//! one step every commit rides whose execute returns, and it takes the
//! post-commit snapshot under the guard — so it is where the index is
//! entered: for an `insert`, the values the ack placed, read off that
//! snapshot at the addresses the commit minted; for a `publish`, the values
//! the shot re-inserted as fresh identity under the trunk's content chain.
//! `copy` and `version` mint no cell and take no entry. Which values a write
//! may mint a cell at is decided per op by [`write_meta`] (`Minting`), off
//! the frame, through the index's cheap prefix test, so a prose insert of a
//! million bytes costs the hook a byte compare apiece and no read.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};
use skep_address::{document_of, parent, Address};
use skep_arrangement::{trunk_of, HasM5};
use skep_cell::names_kind_by_prefix;
use skep_engine::landing::{Landing, Named, NewLink, Part};
use skep_engine::{Engine, EngineStores, World};
use skep_febe::{MintTime, Op, OpKind, RejectCode, Rejection, Response, Stores, TimeSource};
use skep_kernel::{Attestation, Seq, Snapshot};
use skep_links::{read_with_in, supersession_claim_in, HasLinks, NamedAddress};
use skep_media::index::CellIndex;
use skep_namespace::{mailbox_address, HasM3};
use skep_util::caught::{self, Caught};
use skep_util::notice::{self, Class};

// The change feed behind `GET /changes`: its authority file, and the one
// question it asks the world.
mod classify;
mod doubt;
mod feed;
mod landing;
mod sidecar;

// The published head writer, which commits through this module's own door.
mod head;

// The link-type registry's seed, which commits through the head writer's
// helpers at every open.
mod registry;

// The time writer — the hourly `skep-time` record, through the head writer's
// helpers on the write path's cadence — and the hour a position is answered
// from it.
mod time;

pub use feed::{
    AttestStoreFigures, ChangesAnswer, ChangesQuery, FeedClass, FeedFigures, FileInDoubt, HeldFor,
    StoppedFile,
};
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub use feed::MadeSafe;
pub(crate) use head::board_term;
pub use registry::Seeded;
pub use sidecar::{FeedPending, Unsorted};

// The registry seed's test seams, for the daemon's suites: a row hidden
// from a board's seed, every row lifted, and a refusal of the seed's n-th
// commit.
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub use registry::{
    hide_a_type_from_the_seed, refuse_the_seeds_commit_once, unhide_every_type_from_the_seed,
};

use self::classify::derived_journal;
use self::head::HeadWriter;
use self::landing::{landed_docs, landed_record};
use self::time::TimeWriter;
use crate::limits::{HEAD_RETRY_CAP, HEAD_RETRY_FIRST, STANDING_INTERVAL};

/// What [`Commits::write_first_head`] came to.
///
/// It is one of the three states a claimed board's first head can be in
/// once the call returns, which the claim's flip line says on the operator
/// stream (`operations.md` §1.1 m14); the open's line 12 says a head it
/// wrote. Three and not a `bool`, because "not written now" is two states
/// the operator reads differently: a head that already stood — the cadence
/// wrote one before or at the claim, an hour idle before the ceremony's last
/// step being enough — leaves the board term present, and a refusal leaves
/// it owed, the board answering attested writes `board_unavailable` until a
/// head lands — at the next write's turn or on the checkpoint thread's retry
/// clock, whichever comes first (`head.rs`, the claim's head, owed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstHead {
    /// `H.1` landed in this call, naming the committed pair as it stood.
    Written,
    /// A head already stood, so none was written.
    ///
    /// The board term is present and names a position before this call's.
    Stood,
    /// The head writer's driver refused it.
    ///
    /// It is surfaced by the head writer, the head owed at the write path's
    /// next turn and on the checkpoint thread's retry clock.
    Refused,
}
use self::sidecar::{MergeTerms, OpTerms, WalkControl};
use crate::codec::op_name;
use crate::serial::{Serial, SerialFigures, SerialGuard};
use feed::Feed;

/// A system producer's standing refusal: the daemon condition (the
/// link-sets design §5.7, W8 (5)).
///
/// It is what `/health`'s `conditions` member and the standing line's
/// clause carry, one per producer whose last shot was refused — the head
/// writer's, the time writer's, the registry seed's — echoed as the write
/// halt is, so a face that reads `H` or the vocabulary derives "stale" from
/// the echo and never from silence. `producer` is the producer's name,
/// `head`, `time` or `registry`; `act` the op of the producer's commit the
/// refusal met, as the wire names it; `cause` the refusal as the operator
/// line renders a rejection, `{code}: {detail}` or the code alone, which
/// [`ProducerRefusal::code`] and [`ProducerRefusal::detail`] read apart;
/// `position` the committed position the refused shot was to stand above —
/// the one the head or the time record would have named, the kernel's head
/// at the seed's refusal; and `attempts` every refused attempt since the
/// producer last landed, the ones its once-per-cause line kept unsaid among
/// them. Read off each producer's memo under that memo's own lock
/// ([`Commits::producer_refusals`]) and cleared where the memo is: by that
/// producer's next landed shot — the head's with its `landing:` line, the
/// time writer's at its next record, the seed's at its next open, the one
/// turn it takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProducerRefusal {
    /// The producer: `head`, `time` or `registry`.
    pub producer: &'static str,
    /// The op of the producer's commit the refusal met, as the wire names it.
    pub act: &'static str,
    /// The refusal as the line renders a rejection: `{code}: {detail}`, or
    /// the code alone.
    pub cause: String,
    /// The committed position the refused shot was to stand above.
    pub position: u64,
    /// The attempts refused since the producer last landed.
    pub attempts: u64,
}

impl ProducerRefusal {
    /// Returns the refusal's code as the wire spells it: the cause up to its
    /// first `: `, or the whole where none rides.
    pub fn code(&self) -> &str {
        self.cause.split_once(": ").map_or(self.cause.as_str(), |(code, _)| code)
    }

    /// Returns the refusal's detail where one rides: the cause past `: `.
    pub fn detail(&self) -> Option<&str> {
        self.cause.split_once(": ").map(|(_, detail)| detail)
    }
}

/// A producer's memo of its standing refusal: the time writer's and the
/// registry seed's own, kept under each one's lock and read as the
/// condition it is.
///
/// The head writer keeps its own two (`head.rs`: the once-per-cause memo
/// and the refusals its clearing line counts), which read as the same
/// condition.
pub(crate) struct RefusalMemo {
    /// The op of the commit the last refusal met, as the wire names it.
    pub(crate) act: &'static str,
    /// The last refusal's cause, as the line renders a rejection.
    pub(crate) cause: String,
    /// The committed position the last refused shot was to stand above.
    pub(crate) position: u64,
    /// The attempts refused since the producer last landed.
    pub(crate) attempts: u64,
}

impl RefusalMemo {
    /// Returns the memo as `producer`'s condition.
    pub(crate) fn condition(&self, producer: &'static str) -> ProducerRefusal {
        ProducerRefusal {
            producer,
            act: self.act,
            cause: self.cause.clone(),
            position: self.position,
            attempts: self.attempts,
        }
    }
}

// The feed walk's test seams, for the daemon's hooks: the hold the walk
// parks at, the notice it writes as it parks, and its panic arm — and the
// feed's resident window, moved before an open.
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub use self::sidecar::{
    arm_the_feed_walks_fault, set_feed_resident_window, FEED_WALK_HOLD, FEED_WALK_HOLD_NOTICE,
};

/// The walk thread's name, as `ps` and the hook's line show it.
const FEED_WALK_THREAD: &str = "skepd-feed-walk";

/// The test seam: the OS refuses the next feed walk's thread, once.
///
/// Armed, the next `FeedWalk::spawn` meets the refusal its `Err` arm
/// answers — the walk run at the open, the board serving once it lands —
/// and disarms.
#[cfg(test)]
static REFUSE_THE_FEED_WALKS_THREAD: AtomicBool = AtomicBool::new(false);

/// The commit stream's wait bound.
///
/// A subscriber that has heard nothing for this long is answered
/// [`StreamStep::Keepalive`], which `server/listen.rs` frames as the wire's
/// `:ka` comment, so proxies and clients can detect liveness — and the
/// daemon detects a dead subscriber by the failed write within one interval.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// The write path.
///
/// It is the serialization point, the change feed's sidecars behind it, the
/// commit stream in front of it, and the published head writer whose turn
/// follows every session write.
///
/// The delegating methods below are one-line calls into the feed or the
/// stream, deliberately: what this card buys over holding the two side by
/// side is exclusive access. `Feed::record` and `CommitStream::announce` are
/// reachable only from `Commits::commit_recorded`, whose two callers are
/// [`Commits::commit_under`] and the head writer, this card's own child,
/// which is what makes the ordering above a property of this type rather
/// than a rule each handler remembers — `CommitsLog::record`'s caller
/// contract is discharged by there being nowhere else to fail it. Reaching
/// the two through here is what that costs.
///
/// What that does not buy is the guard's span. [`Commits::serial_lock`]
/// hands the lock out, so that the snapshot a caller's gates read was taken
/// under the same guard is that method's contract with its callers, not
/// this type's — the same shape as `CommitsLog::record`'s, one layer up.
pub struct Commits {
    /// The serialization point.
    ///
    /// M2's applier serializes the commits themselves anyway, so this only
    /// moves that point up — and buys the ordering: a write's sidecar record
    /// and its announcement ride behind its own commit. A process crash can
    /// lose at most the one in-flight record (the append is flushed before
    /// the lock releases), save the records held in memory alone while the
    /// walk's region pends or the file is stopped; an OS crash can lose more
    /// of the un-fsynced tail — either way the reopen walk re-covers the gap
    /// as bare entries.
    serial: Serial,
    /// The change feed behind `GET /changes` and `/health`'s `head_time`.
    ///
    /// It is `commits.log`, the daemon's testimony about its own writes, its
    /// four derived sidecars (wire v6; their class gate, wire v7.8) and the
    /// attest store beside them. Behind an `Arc` for one sharer, the walk
    /// thread (the module doc's walk behind the listener), which holds it for
    /// the walk's length and is joined before this card drops.
    feed: Arc<Feed>,
    /// The walk thread, where the feed's open left a region pending.
    ///
    /// It holds the thread's handle, joined at the drop — none where the OS
    /// refused the thread and the walk ran at the open — and the state it
    /// shares ([`FeedWalk`]); `None` on a board whose log covered the head.
    walk: Option<FeedWalk>,
    /// The commit stream behind `GET /events` (wire v4).
    commit_stream: CommitStream,
    /// The engine's store factory.
    ///
    /// The kernel behind it is where the post-commit snapshot each record is
    /// classified against comes from (`Feed::record` takes the head as it
    /// stands after the execute, under the serialization guard, so it is this
    /// commit's own state), and the pre-commit snapshot the door holds across
    /// each execute (the module doc's panic past the commit).
    stores: EngineStores,
    /// The published head writer (PUB-6.65), this card's own child.
    ///
    /// Given its turn by [`Commits::commit_under`] after every session write,
    /// it writes `H` on the cadence through [`Commits::commit_recorded`],
    /// under the caller's serialization guard.
    head_writer: HeadWriter,
    /// The time writer (the permanence record's D3 (c)), the other child.
    ///
    /// Given its turn after the head writer's, it writes the hourly
    /// `skep-time` record into the time document `1.1.0.1.0.4` through the
    /// head writer's helpers, on the one hour the head writer's clock
    /// measures; its records are what [`Commits::mint_time`] falls back on
    /// where the feed's line is gone.
    time_writer: TimeWriter,
    /// The cell index, the media gate's, shared.
    ///
    /// It is entered by [`Commits::record`] at every commit that mints a cell
    /// and returns from its execute, under the serialization guard, before it
    /// drops.
    index: Arc<CellIndex>,
    /// The halt (the module doc; SO-I5 (d)), never cleared once set.
    ///
    /// It is set where the attest store failed a line — by
    /// [`Commits::record`], or by the record an unwind left — and every
    /// commit after it is refused at [`Commits::commit_recorded`]'s door. Set
    /// and read under the serialization guard at the door, which is what
    /// orders it there; read outside the guard by `/health`'s `writes` member
    /// and the standing line ([`Commits::halted_at`]), one atomic load each,
    /// so the store is a release and those loads acquire.
    halted: AtomicBool,
    /// The position the halt was set at.
    ///
    /// It is the position of the commit whose attest line failed, in hand at
    /// the one site that sets `halted` and written before it — what the
    /// standing line re-says the halt by (`operations.md` §1 the rates: `the
    /// write path is halted since position {p} (feed-attest.log)`), joining
    /// the store's own line, which names the same position. Meaningful only
    /// while `halted` reads true.
    halted_at: AtomicU64,
    /// The kernel's halt line's once-flag (m10).
    ///
    /// It is whether [`KernelHaltLine`] has been said this uptime, by either
    /// of its two sites — [`Commits::commit_recorded`], after every execute
    /// that leaves the kernel poisoned, and the transport's handler catch
    /// after a caught panic on a write — both through
    /// [`Commits::say_the_kernels_halt_once`]. Poison does not persist across
    /// a restart, and neither does this.
    kernel_halt_said: AtomicBool,
    /// The durability refusals since the last write that landed.
    ///
    /// Per `operations.md` §1.1 m1 (§4 row 1), it holds the I/O kinds already
    /// said in this stretch, and the refusals counted with the position the
    /// first would have taken and the moment it was met — each kind's line
    /// said once per stretch ([`DurabilityRefusedLine`]), a new kind being a
    /// new condition, and the stretch closed by the next write that lands,
    /// said once with its length ([`WritesLandAgainLine`]). Set, read and
    /// cleared under the serialization guard at the door; the lock is what
    /// makes it `Sync`.
    refused: Mutex<RefusedStretch>,
    /// The registry seed's memo of its refusal (`registry.rs`).
    ///
    /// It is the seed's condition ([`ProducerRefusal`]): set where a driver
    /// refusal cut the seed short at this open, beside the line that says
    /// it, and standing for the uptime — the seed's next landed shot is its
    /// next open's, which starts with the memo empty. Read by
    /// [`Commits::producer_refusals`] under its own lock and no guard. The
    /// head writer's and the time writer's memos are their own.
    seed_refusal: Mutex<Option<RefusalMemo>>,
    /// The classed door with its record ([`Lines`]).
    ///
    /// Every line said from this card and the feed beneath it goes through
    /// it, the feed walk hold's notice aside (a test seam's, which goes to
    /// `notice::emit` directly) — the feed files' open-time lines (a cut, the
    /// unreadable slots, the malformed names, a hole the files opened with),
    /// the files' once-per-uptime stops and their failed appends, the walk's
    /// landing's refused rewrites,
    /// the head writer's refused head and its clearing, the kernel's halt and
    /// the durability refusals with their close — and, under the test seam,
    /// into the one record the daemon above shares (`LinesSaid`), in order
    /// with the lines the daemon says itself. Made before the feed opens and
    /// handed down, which is what lets a suite pin the open's lines
    /// in-process; and handed up once, to the deferred unlink's site
    /// ([`Commits::lines`]).
    said: Lines,
    /// The checkpoint thread's signal (the module doc).
    ///
    /// Raised after the record step of a commit that finds the kernel's due
    /// flag set, or whose execute ran a checkpoint inline — the kernel's
    /// backstop — and moved the inline count, and by the walk's thread once
    /// it has landed; its head retry armed by the head writer at each refused
    /// first head and disarmed where the debt ends; waited on by the thread
    /// `serve` spawns, stopped at shutdown.
    checkpoint_signal: Arc<CheckpointSignal>,
    /// The inline count as this card last saw it (m13).
    ///
    /// It is the kernel's `inline_checkpoints` after the last commit's record
    /// step, so the next commit's one load beside the due flag's tells a
    /// backstop run inside its execute from none. Read and moved under the
    /// serialization guard alone, as `halted` is at the door; the atomic is
    /// what makes the field `Sync`. Zero at open, as the kernel's count is at
    /// its open.
    inline_runs_seen: AtomicU64,
    /// The data directory this card opened in.
    ///
    /// It is what the registry seed's test seams key a board by
    /// (`registry.rs`): the seed runs inside the open, before any daemon
    /// exists to arm a hook on, and one test process opens many boards at
    /// once, so a seam armed for one directory touches no other board's
    /// seed. Read by nothing in a production build.
    #[cfg_attr(not(any(test, feature = "test-hooks")), allow(dead_code))]
    data_dir: std::path::PathBuf,
}

impl Commits {
    /// Opens the change feed, the commit stream and the head writer, in order.
    ///
    /// The change feed opens in `data_dir` — `commits.log` replayed and its
    /// derived sidecars checked — then the commit stream at the journal's
    /// committed head, then the head writer over the feed just replayed — in
    /// that order, the first two being the base case of this card's guarantee
    /// (see the module doc) — and last the walk behind the listener over what
    /// the feed's open left pending — a region, the bare positions a lost
    /// index left unsorted, or both — on a thread of its own or, where the
    /// OS refuses that thread, here, before this returns. `index` is the cell
    /// index every commit from here on enters.
    ///
    /// # Errors
    ///
    /// The feed's open's I/O error (`Feed::open`): fallible only in the feed
    /// — the lock and the stream are memory, and the head writer resumes as
    /// if no head were written where it cannot read one — so the caller's
    /// error type need name only that.
    pub fn open(data_dir: &Path, engine: &Engine, index: Arc<CellIndex>) -> io::Result<Commits> {
        // The door first, so the feed's open-time lines stand in the record
        // the daemon will share: a cut, the unreadable slots, the malformed
        // names are said by the files' opens, below any daemon.
        let said = Lines::new();
        let (feed, pending) = Feed::open(data_dir, engine, &said)?;
        let feed = Arc::new(feed);
        // What a landing asks before it gives anything up, set before any
        // commit of this card's can cross the cadence. Held weakly: the
        // kernel outlives this card where an embedder drops the one and keeps
        // the other, and a feed that is gone answers for nothing.
        let asked = Arc::downgrade(&feed);
        engine.kernel().ask_before_giving_up(move |landed| {
            asked.upgrade().map_or(Seq(0), |feed| feed.needed_above(landed))
        });
        // Opened after the feed, at the same head, and before any febe
        // exists to commit between the two: the stream's first announced
        // position is therefore one `/changes` already carries — or, where
        // the feed's open left a region pending, one it refuses retry-class
        // until the walk lands the region. That is the base case of this
        // card's guarantee, and it is why the two are sequenced statements —
        // the order is then a fact of the code rather than of the order two
        // fields happen to be listed in.
        let commit_stream = CommitStream::at(engine.kernel().current_seq());
        // The head writer resumes by reading H's latest member off the engine's
        // recovered root (PUB-6.65's I7 (a)) and its cadence's two counters off
        // the feed opened above — the commits landed since that head, and the
        // head's own recorded time — before the walk thread spawns, so a
        // pending region is one it reads as pending and resumes off the
        // kernel's seq (`head.rs`), never a race against the landing. It holds
        // the door, as `commits.log` does: a refused head and the landing that
        // clears it are lines of its own.
        let head_writer = HeadWriter::open(engine.stores(), &feed, &said);
        // The time writer resumes beside it: `T`'s latest record off the same
        // recovered root, and its hour's origin off the record, else off the
        // feed's first entry, else the open (`time.rs`).
        let time_writer = TimeWriter::open(engine.stores(), &feed, &said);
        // The walk, last (the module doc): over what the feed's open left
        // pending, on a thread of its own, the board serving meanwhile.
        // Its landing wakes the checkpoint thread, which lets go of what the
        // landings meanwhile kept for it.
        let checkpoint_signal = Arc::new(CheckpointSignal::new());
        let walk = pending.map(|snapshot| {
            let signal = Arc::clone(&checkpoint_signal);
            FeedWalk::spawn(Arc::clone(&feed), engine.stores(), snapshot, said.clone(), signal)
        });
        Ok(Commits {
            serial: Serial::new(),
            feed,
            walk,
            commit_stream,
            stores: engine.stores(),
            head_writer,
            time_writer,
            index,
            halted: AtomicBool::new(false),
            halted_at: AtomicU64::new(0),
            kernel_halt_said: AtomicBool::new(false),
            refused: Mutex::new(RefusedStretch::default()),
            seed_refusal: Mutex::new(None),
            said,
            checkpoint_signal,
            inline_runs_seen: AtomicU64::new(0),
            data_dir: data_dir.to_path_buf(),
        })
    }

    /// The test seam behind `skepd::Daemon::feed_pending_region`.
    ///
    /// It answers `(low, head]`, the positions a lost or torn `commits.log`
    /// left uncovered that the walk behind the listener has yet to land, or
    /// `None` — the feed's own read, under its lock and no guard. Not a
    /// stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn feed_pending_region(&self) -> Option<(u64, u64)> {
        self.feed.pending_region()
    }

    /// The test seam behind `skepd::Daemon::feed_pending_set`.
    ///
    /// It answers the bare positions `feed-index.log` lost that the walk
    /// behind the listener has yet to sort, ascending, or none — the feed's
    /// own read, under its lock and no guard. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn feed_pending_set(&self) -> Vec<u64> {
        self.feed.pending_set()
    }

    /// The test seam behind `skepd::Daemon::feed_walk_pending`.
    ///
    /// It answers whether the walk behind the listener has yet to land what
    /// the open left pending — the region, the set, or the landing's own
    /// rewrite of the files once every position is sorted — the feed's own
    /// read, under its lock and no guard: what a suite waits on before it
    /// reads the landed feed's files. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn feed_walk_pending(&self) -> bool {
        self.feed.walk_pending()
    }

    /// Returns the walk's death as a read (`operations.md` §1.1 row 41).
    ///
    /// It is what the walk thread left unlanded when it ended on a caught
    /// panic this uptime — the region `(low, head]`, the bare positions the
    /// index lost, or both ([`FeedPending`]) — or `None` while it walks,
    /// landed or never ran — one atomic load, the standing line's clause
    /// (`operations.md` §1 the rates: `the feed walk's thread is gone;
    /// positions (low, head] stay uncovered`, `… {n} bare positions the index
    /// lost stay unsorted`).
    pub fn feed_walk_gone(&self) -> Option<FeedPending> {
        let walk = self.walk.as_ref()?;
        walk.shared.ended.load(Ordering::Acquire).then_some(walk.shared.pending)
    }

    /// The test seam behind `skepd::Daemon::set_feed_walk_progress_cadence`.
    ///
    /// It sets the walk's `progress:` line every `boundaries` boundaries or
    /// `millis` milliseconds, whichever first, in place of the constants'
    /// figures — read by the walk per boundary, so a walk parked at the hold
    /// takes the cadence set meanwhile; nothing where no walk runs. Not a
    /// stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn set_feed_walk_progress_cadence(&self, boundaries: u64, millis: u64) {
        if let Some(walk) = &self.walk {
            walk.shared.control.progress_boundaries.store(boundaries, Ordering::Relaxed);
            walk.shared.control.progress_millis.store(millis, Ordering::Relaxed);
        }
    }

    /// Returns the halt as a read: the position the write path halted at.
    ///
    /// It is the commit whose attest line failed, or `None` while the write
    /// path admits writes (op-D10 (a); `operations.md` §1 the rates). Two
    /// atomic loads under no lock and no guard, for the two readers outside
    /// the door: `/health`'s `writes.halted` and the standing line's clause.
    /// A `Some` is terminal for the uptime, so it is actionable without a
    /// race; a `None` is the reading of one moment.
    pub fn halted_at(&self) -> Option<Seq> {
        self.halted.load(Ordering::Acquire).then(|| Seq(self.halted_at.load(Ordering::Acquire)))
    }

    /// Returns the system producers' standing refusals: the daemon
    /// conditions (the link-sets design §5.7, W8 (5)).
    ///
    /// One per producer whose last shot was refused — the head writer's,
    /// the time writer's, the registry seed's, in that order — each read off
    /// its own memo under that memo's lock and no guard, as [`halted_at`]
    /// is read: `/health`'s `conditions` member and the standing line's
    /// clause, the two readers outside the door, so the operator stream and
    /// the wire say one fact. Empty on a healthy board. A refusal is no
    /// halt: `halted_at` stands beside this, and of a halted board's
    /// producers the one that shoots after the halt stands refused `poisoned`
    /// here beside it, one that has had no shot due since standing in nothing.
    ///
    /// [`halted_at`]: Commits::halted_at
    pub fn producer_refusals(&self) -> Vec<ProducerRefusal> {
        let mut out = Vec::new();
        out.extend(self.head_writer.refusal());
        out.extend(self.time_writer.refusal());
        out.extend(self.seed_refusal.lock().as_ref().map(|memo| memo.condition("registry")));
        out
    }

    /// Says the kernel's halt line, once per uptime, where the kernel halted.
    ///
    /// The line is `operations.md` §1.1 m10's (§4 row 29), said by the
    /// once-flag this card holds from whichever of its two sites reaches it
    /// first: `Commits::commit_recorded`, after every execute — a session
    /// write's and the head writer's own, whose refusal its line names first
    /// — and the transport's handler catch, after a caught panic on a write
    /// (an unwind whose repair failed or that passed the barrier, the poison
    /// no `Rejected` carries until the next write, hours away on a quiet
    /// board). It asks the kernel itself, one atomic load, so a call on a
    /// kernel that has not halted says nothing. `{p}` is the kernel's
    /// installed head at the site (`Kernel::current_seq`), an ordering: no
    /// write lands past it until a restart; the cause is the kernel's own
    /// (`Kernel::poison_cause`), naming the failure, its positions and the
    /// segment and act each failure met. Through the classed door under
    /// `Class::Failure`, and — under the test seam — into the daemon's
    /// record, so a suite pins the words and the class. A second call says
    /// nothing: the state is standing, and the standing line re-says it.
    pub fn say_the_kernels_halt_once(&self) {
        let kernel = self.stores.kernel();
        if !kernel.is_poisoned() || self.kernel_halt_said.swap(true, Ordering::AcqRel) {
            return;
        }
        let line = KernelHaltLine { at: kernel.current_seq(), cause: kernel.poison_cause() };
        self.said.say(Class::Failure, line);
    }

    /// Says a durability refusal's line, once per kind per stretch.
    ///
    /// It is `operations.md` §1.1 m1's line (§4 row 1), said from
    /// [`Commits::commit_recorded`] where `execute` answered `Rejected` coded
    /// `Durability` — the journal's append or barrier, its segment rotation
    /// or the salt's entropy refused, a true no-op, the seqs rolled back.
    /// The I/O kind is M10's unmarshaled `io_kind`, and the detail the
    /// kernel's account of the file, the act and the OS's words: a full
    /// volume (`StorageFull`) keeps m1's words, every other kind names its
    /// cause and the acts that clear it ([`DurabilityRefusedLine`]). `{p}` is
    /// `Kernel::current_seq() + 1`, the first position the refused write
    /// would have taken: its boundary, for a multi-record write, lies that
    /// many seqs higher, which the answer does not carry, and what the
    /// operator reads is the ordering — no write lands past the head until
    /// the cause clears. A kind already said in the stretch says nothing; the
    /// refusal is counted all the same, for the landing that closes it.
    fn say_the_durability_refusal(&self, kind: io::ErrorKind, detail: Option<&str>) {
        let at = Seq(self.stores.kernel().current_seq().0.saturating_add(1));
        let mut stretch = self.refused.lock();
        stretch.refused += 1;
        stretch.since.get_or_insert_with(|| (at, Instant::now()));
        if stretch.kinds.contains(&kind) {
            return;
        }
        stretch.kinds.push(kind);
        drop(stretch);
        let full = kind == io::ErrorKind::StorageFull;
        self.said.say(Class::Failure, DurabilityRefusedLine { at, full, detail });
    }

    /// Closes the refused stretch where a write landed since `pre`.
    ///
    /// The kernel's position past `pre` is the arbiter, not the answer — an
    /// idempotency replay's ack lands nothing. A write that landed after
    /// durability refusals says so once, with the position it landed at, the
    /// refusals counted, how long the stretch lasted and the first refused
    /// position ([`WritesLandAgainLine`]), and the kinds are forgotten, so the
    /// next refusal is news again. Free where no refusal stands: one lock, one
    /// look.
    fn close_the_refused_stretch_where_landed(&self, pre: Seq) {
        let at = self.stores.kernel().current_seq();
        if at <= pre {
            return;
        }
        let mut stretch = self.refused.lock();
        let Some((since, began)) = stretch.since.take() else { return };
        let refused = std::mem::take(&mut stretch.refused);
        stretch.kinds.clear();
        drop(stretch);
        let elapsed_ms = began.elapsed().as_millis();
        self.said.say(Class::Landing, WritesLandAgainLine { at, refused, elapsed_ms, since });
    }

    /// Returns the classed door for a line whose site lies above this card.
    ///
    /// The line is the daemon's — the deferred unlink's at
    /// `server/blob_routes.rs`, row 37 and its clearing — so it stands in the
    /// one record beside the lines said from here and below, in order. The
    /// door itself, not its record: the site says through it and reads
    /// nothing.
    pub fn lines(&self) -> &Lines {
        &self.said
    }

    /// The test seam: the daemon's record of its said lines.
    ///
    /// This card holds it (the `said` field says why) and the daemon shares
    /// it. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn lines_said(&self) -> &LinesSaid {
        self.said.said()
    }

    /// Returns the checkpoint thread's signal.
    ///
    /// It is what the thread `serve` spawns waits on, and what the shutdown
    /// stops. Raised by `Commits::commit_recorded` after the record step of
    /// every commit that finds the kernel's due flag set, or whose execute
    /// ran the kernel's backstop inline; the thread reads the flag itself and
    /// runs the checkpoint where it stands. Its head retry is armed by the
    /// head writer while the claim's first head is owed, and the thread
    /// answers it with [`Commits::retry_the_owed_head`].
    pub fn checkpoint_signal(&self) -> &CheckpointSignal {
        &self.checkpoint_signal
    }

    /// Returns what the change feed holds, for a line of the daemon's.
    ///
    /// It is what the checkpoint thread reads after any checkpoint lands, its
    /// own or a backstop's, for its landing line ([`FeedFigures`]): the first
    /// position the feed's files hold a line for, `commits.log`'s size and
    /// the resident window's count beside the most it has held — the feed's
    /// files being kept whole from genesis, a landing moves nothing of them,
    /// and the line says what they hold. Under the feed's lock and no guard.
    pub fn feed_figures(&self) -> FeedFigures {
        self.feed.figures()
    }

    /// Returns the first position `commits.log` in `data_dir` holds a line for.
    ///
    /// It is the feed's coverage as the operator's inventory reports it
    /// under `journal.feed_from` (`skepd inventory`), read off the file
    /// alone with no feed opened — the first entry line above the file's
    /// fence, `None` where the file is absent or holds no such line. A torn
    /// or damaged line ends the read where the open's scan would end it.
    ///
    /// # Errors
    ///
    /// The OS refused the open or a read, an absent file aside.
    pub fn feed_first_held(data_dir: &Path) -> io::Result<Option<u64>> {
        sidecar::first_held_in(data_dir)
    }

    /// The test seam that fails the next rewrite past its rename.
    ///
    /// It is behind `skepd::Daemon::fail_the_feeds_next_rewrite_past_rename`:
    /// the next rewrite of each of the feed's five files fails past its
    /// rename, the stop that arm carries then reachable. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn fail_the_feeds_next_rewrite_past_rename(&self) {
        self.feed.fail_next_rewrite_past_rename();
    }

    /// Returns what `feed-attest.log` holds, for a line of the daemon's.
    ///
    /// The attest store's file is never compacted — below the reclaim floor
    /// its lines are an entry signature's only copy — so it grows by one line
    /// (~6.9 KB under tag 1) per attested commit for the life of the board;
    /// its slots resident are one blob per attested position inside the
    /// feed's resident window, trimmed as the window rises
    /// ([`AttestStoreFigures`]). The open says both once, and the checkpoint
    /// thread reads them at each landing for its line. Under the feed's lock
    /// and no guard.
    pub fn attest_store_figures(&self) -> AttestStoreFigures {
        self.feed.attest_store_figures()
    }

    /// Returns the stopped feed files, as a read.
    ///
    /// Of `commits.log` and the four derived files, they are those that take
    /// no further line this uptime, each with the position its stop was set
    /// at ([`StoppedFile`]) — the feed's one lock, no guard. The standing
    /// line's read, once an hour while any stands (`operations.md` §1 the
    /// rates), and the test seam `skepd::Daemon::stopped_feed_files`'s.
    pub fn stopped_feed_files(&self) -> Vec<StoppedFile> {
        self.feed.stopped_files()
    }

    /// The test seam behind `skepd::Daemon::set_head_writer_clock_millis`.
    ///
    /// It fixes the head writer's clock, so a test drives the time-bound
    /// trigger without a `sleep`. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn set_head_writer_clock_millis(&self, millis: u64) {
        self.head_writer.set_clock_millis(millis);
    }

    /// The test seam behind `skepd::Daemon::refuse_the_next_head_once`.
    ///
    /// It is behind its `_as` sibling too: the head writer's driver refuses
    /// the next head it is due to write, once, exactly as a driver refusal is
    /// handled — the refusal's `detail` the given one, or the seam's standing
    /// detail under `None`. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn refuse_next_head_once(&self, detail: Option<&str>) {
        self.head_writer.refuse_next_head_once(detail);
    }

    /// Returns why the last landing could not give up all it may.
    ///
    /// It is what of the feed was not safe on the disk, or not on file at
    /// all, below the position the checkpoint embodies ([`HeldFor`]), and
    /// empty where every row was. Whether anything was held back for it is
    /// the kernel's to say (`Kernel::last_held_back`). A rebuilding whose
    /// thread has ended reads as one that ended, which no landing outlives.
    /// Under the landings' own lock and no guard: a caller waits where a
    /// landing is waiting for the disk.
    pub fn held_for(&self) -> Vec<HeldFor> {
        let ended = self.feed_walk_gone().is_some();
        let mut held_for = self.feed.held_for();
        for why in &mut held_for {
            if let (HeldFor::Rebuilding(pending), true) = (&*why, ended) {
                *why = HeldFor::RebuildingEnded(*pending);
            }
        }
        held_for
    }

    /// Returns the feed files a failed wait left in doubt, as a read.
    ///
    /// Each may lack on the disk what it holds above a position, whatever a
    /// later wait answers, until a start writes it anew ([`FileInDoubt`]) —
    /// the standing line's read, once an hour while any stands. Under the
    /// landings' own lock, as [`Commits::held_for`] is.
    pub fn feed_files_in_doubt(&self) -> Vec<FileInDoubt> {
        self.feed.in_doubt()
    }

    /// The test seam behind `skepd::Daemon::fail_the_feeds_waits`.
    ///
    /// The next wait for the feed file `name`, or every one from here on,
    /// fails. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn fail_the_feeds_waits(&self, name: &str, for_good: bool) {
        self.feed.fail_waits(name, for_good);
    }

    /// The test seam behind `skepd::Daemon::feed_file_made_safe`.
    ///
    /// It answers what the last wait that ended well made safe of the feed
    /// file `name`. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn feed_file_made_safe(&self, name: &str) -> Option<MadeSafe> {
        self.feed.made_safe(name)
    }

    /// The test seam that refuses the attest store's next write.
    ///
    /// It is behind `skepd::Daemon::fail_the_attest_stores_next_write`, the
    /// failure answered as any store failure is (the module doc's halt). Not
    /// a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn fail_the_attest_stores_next_write(&self) {
        self.feed.fail_the_attest_stores_next_write();
    }

    /// Writes the claim's head, the board's first head `H.1` (signed ops).
    ///
    /// It is written now under the caller's serialization guard through the
    /// head writer's own door, whatever the cadence says — a no-op on a board
    /// that has a head. Two callers, both the daemon's: the claim-flip tail,
    /// under the guard the claim itself committed under, so the head names
    /// the claim's own position and no write lands between the two; and the
    /// open, on a claimed board whose journal holds no head — the crash
    /// window between the claim's transaction and the head's, or an `H.1` the
    /// head writer's driver refused while serving. The answer is one of
    /// [`FirstHead`]'s three, read by both callers: the flip's landing line
    /// says which (`operations.md` §1.1 m14) and the open says a head it
    /// wrote (row 12). The head writer answers whether a head landed; whether
    /// a head already stood is read here off the world the kernel holds after
    /// the call (`board_term`), so a refusal — the third case — is what is
    /// left; it leaves the head owed, written at the write path's next turn,
    /// by the checkpoint thread's retry ([`Commits::retry_the_owed_head`]) or
    /// at the next open, whichever comes first. Nothing else about a head
    /// moves: `HeadWriter::write_first_head` states the rule.
    pub fn write_first_head(&self, serial: &SerialGuard<'_>) -> FirstHead {
        if self.head_writer.write_first_head(self, serial) {
            return FirstHead::Written;
        }
        if board_term(self.stores.kernel().snapshot().world()).is_some() {
            FirstHead::Stood
        } else {
            FirstHead::Refused
        }
    }

    /// Takes the write-serialization lock alone.
    ///
    /// It is for the auth write sequences, which must take their world
    /// snapshot after no further commit can intervene (the gates' answers and
    /// the execute they gate then stand on one committed state). Lock order
    /// is fixed at the caller: the credential lock first, then this, never
    /// inverted.
    ///
    /// **Caller contract**, and the half [`Commits`] cannot hold for them:
    /// take the snapshot the gates read under this guard, and run any
    /// committing execute through [`Commits::commit_under`] under it. A
    /// refusal that commits nothing may drop the guard, which every gate arm
    /// does — an admission's or the media door's refusal once the head writer
    /// has had its turn ([`Commits::take_turn_after_refusal`]); what must not
    /// happen is a committing `execute` under this guard outside
    /// `commit_under`, which would leave the position unrecorded and
    /// unannounced and give the head writer no turn. Every execute the daemon
    /// performs outside the write path's two doors commits nothing: the guest
    /// reply — under this guard, or ahead of it at the credential and registry
    /// sequences' first step — runs under `SessionId::GUEST`, which M10 never
    /// binds, so M10 refuses a write under it without committing; and every
    /// other is a read, admitted by M10's own partition — `/op`'s through
    /// [`write_meta`], whose assertion holds it to that partition, and
    /// `/op-at`'s by asking it directly. Nothing here can check either half,
    /// and a snapshot taken outside the guard lets a commit land between what
    /// a gate read and what it gated.
    pub fn serial_lock(&self) -> SerialGuard<'_> {
        self.serial.lock()
    }

    /// Returns the write-serialization guard's takes and waits since the open.
    ///
    /// The share of takes that waited is how busy the serialization point is
    /// ([`SerialFigures`]); the checkpoint thread reads the figures at each
    /// landing for its line, the counts since the reading before. Two atomic
    /// loads, under no lock and no guard.
    pub fn serial_figures(&self) -> SerialFigures {
        self.serial.figures()
    }

    /// Runs one write, whole, under a serialization guard the caller holds.
    ///
    /// The caller took the guard already ([`Commits::serial_lock`]). The
    /// write is: execute, record the position it committed, announce that
    /// position, give the published head writer its turn, and hand back the
    /// answer. The first three are `Commits::commit_recorded`'s; the turn is
    /// this door's alone, and what it adds to "after this returns" is the
    /// module doc's to state. The guard argument is what keeps the four one
    /// operation though the lock's scope is the caller's write sequence.
    ///
    /// `execute` is a closure so this card stays free of M10's session and
    /// request types: what belongs here is the ordering, not the dispatch.
    /// It runs exactly once, inside the lock — or, once the write path has
    /// halted, never.
    ///
    /// **Precondition.** `meta` is [`write_meta`]'s answer for the `Op` that
    /// `execute` runs, attributed to its committer — at this door, the session
    /// `execute` runs it under. Nothing here can check the first half — the
    /// closure is opaque by design, which is what keeps this card free of
    /// M10 — and a mismatch is not a fault but a silent lie: the change feed
    /// reports that position under the wrong op kind, or names a document the
    /// write did not touch, permanently, since nothing re-derives an entry
    /// the sidecar already holds. The daemon's write sequences establish it
    /// by deriving `meta` from the frame they are about to execute, and are
    /// the only callers. The second half needs no discharging:
    /// [`FrameMeta::attributed`] is the only way to reach a [`WriteMeta`], so
    /// a path that forgot to attribute does not compile rather than
    /// testifying `"bare"` for a signed write.
    ///
    /// # Panics
    ///
    /// Panics where `execute` panics: the door records what the unwind
    /// committed, if anything, and re-raises it (the module doc's panic past
    /// the commit).
    pub fn commit_under(
        &self,
        serial: &SerialGuard<'_>,
        meta: WriteMeta,
        execute: impl FnOnce() -> Response,
    ) -> Response {
        let resp = self.commit_recorded(serial, meta, execute);
        // The head writer's turn (PUB-6.65), under the same guard. Given after
        // every write this door runs, a refusal included, save one whose
        // execute panicked, re-raised above before this line: whether anything
        // landed is the writer's to decide — the kernel's seq, never the
        // answer — so this door hands it nothing to decide it by. Then the
        // time writer's, on the same terms, after the head's own commits have
        // landed so a record names the position they left.
        self.head_writer.take_turn(self, serial);
        self.time_writer.take_turn(self, serial);
        resp
    }

    /// Returns the daemon's testimony of when `at` committed, for a read of a
    /// minted address's age.
    ///
    /// It is `read_link`'s and `doc_metadata`'s `time` (wire.md §Links (raw
    /// reads), §Namespace): the feed's recorded `time` for the position
    /// where the feed holds the line — exact to the minute, the line read by
    /// position and never by a walk (`Feed::time_at`) — else the hour the
    /// time document kept in `world` anchors it to (`time.rs`, `hour_at`:
    /// the newest `skep-time` record at or below the position), each
    /// answered with its source ([`TimeSource`]); `None` where neither
    /// holds a reading — a board younger than an hour whose line is gone,
    /// or a position below the first record. `world` is the snapshot the
    /// read was answered from, or the head's: every record at or below `at`
    /// stands in both.
    pub fn mint_time(&self, world: &World, at: Seq) -> Option<MintTime> {
        if let Some(millis) = self.feed.time_at(at.0) {
            return Some(MintTime { millis, source: TimeSource::Feed });
        }
        time::hour_at(world, at.0).map(|millis| MintTime { millis, source: TimeSource::Anchor })
    }

    /// Gives the head writer its turn after a write refused ahead of the store.
    ///
    /// The refusal is the sequence's, an admission refusal, which never
    /// reaches [`Commits::commit_under`]; the turn runs under the caller's
    /// serialization guard (SO-I4 (a)): nothing landed, so the cadence counts
    /// nothing and evaluates no trigger, and what the turn is for is the one
    /// head no trigger makes due — the claim's `H.1` where its driver refused
    /// it, owed until a head lands: this turn's, a later write's or the
    /// checkpoint thread's retry ([`Commits::retry_the_owed_head`]), whichever
    /// comes first (`head.rs`, the claim's head, owed). Free where no head is
    /// owed: one lock, one look at the state.
    pub fn take_turn_after_refusal(&self, serial: &SerialGuard<'_>) {
        self.head_writer.take_turn(self, serial);
    }

    /// Tries the claim's owed first head, under the caller's serialization
    /// guard.
    ///
    /// It is the third caller of the owed head (`head.rs`, the claim's head,
    /// owed), beside a write's turn ([`Commits::commit_under`],
    /// [`Commits::take_turn_after_refusal`]) and the open
    /// ([`Commits::write_first_head`]): the head writer's turn
    /// (`HeadWriter::take_turn`), which evaluates the owed first head ahead
    /// of every trigger and counts nothing where nothing landed, taken where
    /// the retry's deadline on [`CheckpointSignal`] passed — the thread
    /// `serve` spawns answering [`Woken::Retry`] by it — so a claimed board
    /// whose `H.1` was refused writes it with no write sent. Its commits ride
    /// the head writer's own door under this guard, as the open's do. A
    /// refusal is the head writer's to say, once per cause, and arms the next
    /// try one doubled period on; a landing after refusals says its clearing
    /// line; so the retry says nothing of its own. A no-op where no head is
    /// owed — one lock, one look at the state, and no turn — so a wake that
    /// a write's landing raced to the lock writes nothing: no head after the
    /// first comes of a retry.
    pub fn retry_the_owed_head(&self, serial: &SerialGuard<'_>) {
        if self.head_writer.first_head_owed() {
            self.head_writer.take_turn(self, serial);
        }
    }

    /// Runs the ordering protocol and nothing after it.
    ///
    /// The protocol is: execute, record the position the write committed,
    /// announce that position, and hand back the answer —
    /// [`Commits::commit_under`] less the head writer's turn.
    ///
    /// Every commit this daemon makes rides this step — `/op`'s through
    /// [`Commits::commit_under`], the published head's own and the registry
    /// seed's directly — and
    /// that is the one premise the commit stream's completeness and
    /// [`sidecar::CommitsLog::head_time`] rest on: a commit that bypassed it
    /// would be unrecorded and unannounced, and both would be wrong about it
    /// in silence. Their docs cite this step rather than naming the writers:
    /// a writer is covered by passing through it, and by nothing else.
    ///
    /// The head writer's door, and private to this module so it stays the
    /// system principal's alone — the head writer's, and the registry seed's
    /// through the head writer's helpers: a session write through it would
    /// commit without giving the head writer its turn. `execute` runs exactly
    /// once, inside the lock, and [`Commits::commit_under`]'s precondition on
    /// `meta` is this door's, its committer the head writer itself — no
    /// session, so its writes are attributed to [`head::SYSTEM_TESTIMONY`],
    /// and it discharges the first half as the write sequences do, deriving
    /// `meta` from the `Op` whose fields its driver call then runs.
    ///
    /// Once the write path has halted (the module doc; SO-I5 (d)), none of
    /// it: `execute` never runs, and the answer is M10's `Poisoned` (`Halt`),
    /// built as M10 builds it, so the bytes are M10's own. Being this door's,
    /// the refusal follows the write sequence's admission and whatever that
    /// sequence answers from a memo ahead of the door — the credential memo's
    /// recall, and the plain sequence's of a write repeated after its ack was
    /// lost, which so gets its original ack on a halted board — and precedes
    /// M10's whole `execute`: a repeat no memo answers meets the halt. A
    /// guest's write never reaches the door, and M10 refuses it
    /// `Unauthenticated`, committing nothing.
    ///
    /// **And the kernel's own halt** (m10), told from the write path's by the
    /// arm it comes through: the attest halt returns above, before `execute`,
    /// said once at its transition; a kernel that `execute` left poisoned — a
    /// session write's refusal coded `Poisoned`, or the head writer's own
    /// commit, whose refusal it answers in its own line — is the kernel's,
    /// and this door is the first site of the kernel's halt line, said once
    /// by [`Commits::say_the_kernels_halt_once`], one atomic load per write.
    ///
    /// **And the durability refusals** (m1): a `Rejected` coded `Durability`
    /// is the journal refusing the write's append, barrier, rotation or salt,
    /// said once per I/O kind per stretch by
    /// [`Commits::say_the_durability_refusal`] — M10's unmarshaled `io_kind`,
    /// set where it lowers `TxnError::Durability`, telling a full volume
    /// (`StorageFull`) from every other cause — and the stretch closed, said
    /// once, by the next write that lands
    /// ([`Commits::close_the_refused_stretch_where_landed`]). One match on the
    /// answer per write, and on an ack one lock and one look.
    ///
    /// **And the panic past the commit** (the module doc; `operations.md` §4
    /// row 34): `execute` runs under a catch, with the kernel's snapshot from
    /// before it held across it. An unwind is compared against that snapshot
    /// ([`Commits::record_the_commit_an_unwind_left`]): where the kernel's
    /// position moved, the write committed before it panicked, and the
    /// position is recorded as a classified bare entry and announced before
    /// the panic is re-raised to the transport's catch; where it did not,
    /// nothing is recorded.
    ///
    /// **Cost**, per commit: one `ArcSwap` load for the snapshot, held until
    /// this returns.
    ///
    /// # Panics
    ///
    /// Panics where `execute` panics: the panic is re-raised either way, so
    /// the answer a caller gets is the catch's `500 internal_panic`.
    fn commit_recorded(
        &self,
        serial: &SerialGuard<'_>,
        meta: WriteMeta,
        execute: impl FnOnce() -> Response,
    ) -> Response {
        if self.halted.load(Ordering::Relaxed) {
            let halt = Rejection::classified(meta.kind, RejectCode::Poisoned, None);
            return Response::Rejected(halt);
        }
        // The hold (row 34): the kernel's committed state before the
        // execute — one `ArcSwap` load — kept until this returns. It buys
        // two things: the compare and the diff the catch below needs, and
        // the superseded root's destructor moved. The kernel releases that
        // root as `transact` returns, which is where a world's destructor
        // could surface (the kernel card's second panic site, the lost-ack
        // case); held here, it drops after the record step and the
        // announce, where the handler's catch takes it with nothing owed.
        let pre = self.stores.kernel().snapshot();
        let resp = match catch_unwind(AssertUnwindSafe(execute)) {
            Ok(resp) => resp,
            // An unwind: record what it committed, then let the panic go on
            // to the transport's catch — the hook ran at the panic site, and
            // `resume_unwind` runs none.
            Err(payload) => {
                self.record_the_commit_an_unwind_left(serial, meta, &pre);
                self.say_the_kernels_halt_once();
                resume_unwind(payload);
            }
        };
        self.say_the_kernels_halt_once();
        if let Response::Rejected(rejection) = &resp {
            if rejection.code == RejectCode::Durability {
                let kind = rejection.io_kind.unwrap_or(io::ErrorKind::Other);
                self.say_the_durability_refusal(kind, rejection.detail.as_deref());
            }
        }
        if let Some(at) = self.record(serial, meta, &resp, pre.world()) {
            self.commit_stream.announce(at);
        }
        self.close_the_refused_stretch_where_landed(pre.seq());
        self.wake_the_checkpoint_thread_where_due();
        // The superseded root's last reference may be this one (the hold
        // above): released after the record step, as the hold promises.
        drop(pre);
        resp
    }

    /// Records the commit an unwinding `execute` left, where it left one.
    ///
    /// It is what [`Commits::commit_recorded`] records when `execute` unwound
    /// (`operations.md` §4 row 34; the module doc's panic past the commit):
    /// the kernel's committed position compared against `pre`, the snapshot
    /// the door took before the execute. Unmoved, nothing committed — the
    /// kernel's §3 guard repaired the unwind out of its commit region, or the
    /// panic came before any commit (a read's frame, a refusal, an
    /// idempotency replay) — and nothing is recorded. Moved, the write
    /// committed and the kernel propagated a later panic with the transaction
    /// installed, the lost-ack case: the boundary is recorded as a bare entry
    /// at the post-commit position — no op, docs, testimony or time, since
    /// the answer that carried them is lost in the unwind, and never invented
    /// — classified off the two worlds in hand by the walk's own derivation
    /// ([`derived_journal`]: the documents the commit touched, and the op and
    /// the terms the journal names), its attest line from the admitted marker
    /// — `meta.signed`'s value, the one the plain sequence's check admitted
    /// and the kernel wrote into the slot: kept, never re-derived and never
    /// dropped (SO-I5 (d)) — folded into the feed as a recorded position is
    /// ([`Feed::record_bare`]), then announced as a recorded commit is, a
    /// stretch of durability refusals closed as after any landed write, and
    /// the checkpoint thread woken as after any record step. An attest line
    /// the store cannot write halts the write path exactly as it does under
    /// [`Commits::record`]: the store's own cause, not the panic's.
    /// Nothing else moves — no halt for the panic, no line of the position's
    /// (the hook's line is the binary's, said at the panic site; the caller's
    /// re-raise runs no hook).
    ///
    /// **Cost**, on this arm alone: one `ArcSwap` load for the post snapshot
    /// and `derived_journal`'s diff of the two worlds — a full-link
    /// enumeration per world, and the walks its terms take (`classify.rs`
    /// states both) — under the guard.
    fn record_the_commit_an_unwind_left(
        &self,
        serial: &SerialGuard<'_>,
        meta: WriteMeta,
        pre: &Snapshot<World>,
    ) {
        let post = self.stores.kernel().snapshot();
        let at = post.seq();
        if at == pre.seq() {
            return;
        }
        let (docs, journal) = derived_journal(pre.world(), post.world());
        let attest = match meta.signed {
            Some(Signed::Marker(slot)) => Some(slot),
            Some(Signed::RecordSig) | None => None,
        };
        let recorded = self.feed.record_bare(serial, at.0, docs, journal, attest, post.world());
        if recorded.is_err() {
            self.halt_at(at);
        }
        // The position is answerable, so it is announced — behind its
        // record, which is the module doc's step — and the volume took it.
        self.commit_stream.announce(at);
        self.close_the_refused_stretch_where_landed(pre.seq());
        self.wake_the_checkpoint_thread_where_due();
    }

    /// Sets the halt at `at` (the module doc; SO-I5 (d)).
    ///
    /// The attest store has said it, once — the line's file and position. The
    /// position first, then the flag that makes it readable: the standing
    /// line and `/health` read the pair outside the guard.
    fn halt_at(&self, at: Seq) {
        self.halted_at.store(at.0, Ordering::Release);
        self.halted.store(true, Ordering::Release);
    }

    /// Wakes the checkpoint thread after a record step, where one is due.
    ///
    /// A crossing inside the execute set the kernel's due flag and ran
    /// nothing; the thread runs it (the module doc). One atomic load per
    /// commit, and a wake only where the flag stands — once per crossing, a
    /// second while the thread is still on its way coalescing into the one
    /// wait.
    ///
    /// **And the backstop's** (m13): a second atomic load beside the first —
    /// the kernel's count of checkpoints run inline on a committing thread,
    /// against the count this card last saw — raising the same signal where
    /// it moved, so a checkpoint the backstop ran inside this execute wakes
    /// the thread as a crossing does: the thread finds no flag, reads the
    /// newest checkpoint once and takes the landing's re-reads and the
    /// backstop's line off the count.
    fn wake_the_checkpoint_thread_where_due(&self) {
        let kernel = self.stores.kernel();
        let inline_runs = kernel.inline_checkpoints();
        let moved = inline_runs != self.inline_runs_seen.load(Ordering::Relaxed);
        if moved {
            self.inline_runs_seen.store(inline_runs, Ordering::Relaxed);
        }
        if kernel.checkpoint_due() || moved {
            self.checkpoint_signal.raise();
        }
    }

    /// Returns the data behind `GET /changes` at the requester's class.
    ///
    /// It reads the `FeedClass` the route resolved off its one head snapshot,
    /// and the query.
    pub fn changes(&self, class: &FeedClass<'_>, query: &ChangesQuery) -> ChangesAnswer {
        self.feed.page(class, query)
    }

    /// Returns the head position's recorded wall-clock time, or `None`.
    ///
    /// It is `/health`'s `head_time`, `None` where that position's record is
    /// bare, where nothing is recorded, or where the head lies in the region
    /// the walk behind the listener has yet to land.
    ///
    /// The feed answers for the head by answering for its last recorded
    /// position, which is the same position because every commit rides
    /// `Commits::commit_recorded`, which records it under the guard it
    /// committed under — a commit whose execute panicked after the kernel
    /// installed it included, recorded bare by the door's catch (the module
    /// doc's panic past the commit), for which this answers `None`. That
    /// premise is kept here; `CommitsLog::head_time` states what relying on
    /// it costs.
    pub fn head_time(&self) -> Option<u64> {
        self.feed.head_time()
    }

    /// Returns what one subscriber does next.
    ///
    /// See `CommitStream::next`, where the receiver names the stream and the
    /// bare word is complete.
    pub fn next_step(&self, last: Seq) -> StreamStep {
        self.commit_stream.next(last)
    }

    /// Ends every open stream.
    ///
    /// Each subscriber wakes on the broadcast and returns
    /// [`StreamStep::Shutdown`].
    pub fn shutdown(&self) {
        self.commit_stream.shutdown();
    }

    /// Returns the last position announced.
    ///
    /// It is what a subscriber connecting now is told first, and what a test
    /// can witness without opening a socket.
    ///
    /// Deliberately not the kernel's committed head. Between a write's
    /// commit and its change-feed record — [`Commits::commit_under`] holds
    /// the lock across both — the head names a position `/changes` cannot yet
    /// answer, and a subscriber told that number reads an empty delta and
    /// shows a stale view until the next commit. Announced positions sit
    /// behind their own records by construction — the open's head, where the
    /// feed's open left a region pending, once the walk lands it — which is
    /// what makes this card's guarantee hold for a stream's first event as
    /// well as its later ones.
    pub fn announced(&self) -> Seq {
        self.commit_stream.announced()
    }

    /// Records one write's answer in the feed.
    ///
    /// What this layer decides, over [`Feed::record`]'s own job of appending
    /// the lines, is whether there is anything to record: an ack carries the
    /// committed position, while a rejection committed nothing, and so did a
    /// write whose `ack_addr` says `committed: false` — a dedup hit, a
    /// well-known document found standing — whose `at` is the position its
    /// call was
    /// judged at, some other write's. Neither is recorded or announced, so no
    /// row carries this call's op, testimony or attestation at another
    /// write's position. Runs under the serialization lock. Exhaustive with
    /// no `_` arm, like the other `Response` walks in this crate: a new
    /// answer shape carrying a committed position must decide whether the
    /// change feed reports it, and fails to compile until it does.
    ///
    /// Returns the position [`Commits::commit_recorded`] announces, and in
    /// every case one `/changes` already carries — or, in a region the open
    /// left pending, carries once the walk lands it — which is the guarantee,
    /// rather than the narrower "the position whose record this call made".
    /// Two paths reach it: a new commit, whose record this call makes; and a
    /// position already recorded this uptime (an idempotency replay), which
    /// the feed declines and which was announced when it was first
    /// committed. A failed append is the third: the line is lost but the
    /// in-memory entry is not, so `/changes` answers that position this
    /// uptime and answers it bare after a restart. A failed attest store line
    /// is the fourth, and halts the write path (the module doc; SO-I5 (d)):
    /// this commit stands and is announced, and every later one is refused.
    ///
    /// The record is classified against the head as it stands after the
    /// execute — this commit's own post-state, since the serialization
    /// guard admits no other commit between the two — so a minted document
    /// is in the exception set the classification reads (PUB-7.7's
    /// one-snapshot clause, read from the feed's side). That guard is
    /// forwarded rather than dropped: the feed's own record and the
    /// authority file's below it are the same obligation, and each names it
    /// in its arguments.
    ///
    /// **The cell index is entered here**, off the same post-commit snapshot,
    /// under the same guard (the module doc) — for a fresh commit alone, the
    /// one whose position is the snapshot's own: an idempotency replay's
    /// memoized ack names an older position, and its cells were entered when
    /// it first committed.
    ///
    /// # Panics
    ///
    /// Panics in a debug build where an op whose documents are minted
    /// answered an ack other than `AckAddr` (the `Minted` arm's assertion).
    fn record(
        &self,
        serial: &SerialGuard<'_>,
        meta: WriteMeta,
        resp: &Response,
        pre: &World,
    ) -> Option<Seq> {
        let WriteMeta { kind, docs, testimony, signed, terms, minting } = meta;
        let (at, minted) = match resp {
            Response::Ack { at, .. } => (*at, None),
            Response::AckAddr { committed: false, .. } => return None,
            Response::AckAddr { addr, at, committed: true, .. } => (*at, Some(addr)),
            Response::AckEdit { at, .. } => (*at, None),
            Response::Delivery { .. }
            | Response::IDelivery { .. }
            | Response::Frontier { .. }
            | Response::SpanSet { .. }
            | Response::LineNumbers { .. }
            | Response::Addrs { .. }
            | Response::MaybeAddr { .. }
            | Response::EffectiveOwner { .. }
            | Response::Count { .. }
            | Response::Page { .. }
            | Response::LinkValuePage { .. }
            | Response::Homes { .. }
            | Response::Links { .. }
            | Response::Endsets { .. }
            | Response::Ispans { .. }
            | Response::ImagePage { .. }
            | Response::ProjectPage { .. }
            | Response::Bool { .. }
            | Response::DiscoverablePage { .. }
            | Response::LinkValue { .. }
            | Response::Follow { .. }
            | Response::Deletions { .. }
            | Response::Compare { .. }
            | Response::ComparePage { .. }
            | Response::Orphans { .. }
            | Response::Claims { .. }
            | Response::DocMetadata { .. }
            | Response::EditionClaims { .. }
            | Response::PublishCost { .. }
            | Response::UniversalGrants { .. }
            | Response::IssuedGrants { .. }
            | Response::Rejected(_) => return None,
        };
        // The post-commit snapshot, the head this record is classified
        // against: one `ArcSwap` load, under the serial guard, ahead of the
        // documents it answers the publication's row from.
        let post = self.stores.kernel().snapshot();
        // [`AffectedDocs::Minted`] and this arm are one decision in two
        // tables: a `Minted` op must answer `AckAddr`, the one ack whose
        // address is the document the write minted. `Ack` carries none, and
        // `AckEdit`'s two are a successor link and its supersession claim —
        // link addresses, not a minted document — so neither binds `minted`
        // above. A `Minted` op answering either would render `docs: []`,
        // indistinguishable on the wire from `delegate`'s legitimate empty
        // list, on the field wire.md tells clients to dispatch on. So the
        // arm below asserts the premise rather than defaulting quietly past
        // it, and its fallback is what keeps the walk total in release, not
        // a case with a meaning of its own.
        let docs = match docs {
            AffectedDocs::Named(v) => v,
            AffectedDocs::Minted => {
                // The obligation [`AffectedDocs::Minted`] states, made loud.
                // In release the fallback keeps this walk total and produces
                // a `docs: []` entry, which `feed`'s mask never masks:
                // the op, the wall-clock time and the fingerprint of the
                // signing key of a draft mint, served to every class,
                // permanently, since nothing re-derives an entry the sidecar
                // already holds.
                debug_assert!(
                    minted.is_some(),
                    "a Minted op must answer AckAddr, the ack carrying the document it minted"
                );
                minted.cloned().map(|a| vec![a]).unwrap_or_default()
            }
            // A create path's row: the minted document, then its account's
            // mailbox where this commit created it — an account's first mint
            // creates it in its own commit (M3's mailbox rule) — read off the
            // commit's two worlds: the mailbox the post-commit world
            // registers and the pre-commit one does not, which no commit but
            // this one can have made, the serial guard admitting none between
            // them. Any later mint names its document alone.
            AffectedDocs::MintedWithMailbox => {
                // The `Minted` arm's obligation, made loud for the same reason.
                debug_assert!(
                    minted.is_some(),
                    "a create or a fork answers AckAddr, the ack carrying the document it minted"
                );
                let mut docs: Vec<Address> = minted.cloned().into_iter().collect();
                let mailbox = minted.and_then(parent).as_ref().and_then(mailbox_address);
                if let Some(mailbox) = mailbox {
                    if !pre.m3().is_registered_document(&mailbox)
                        && post.world().m3().is_registered_document(&mailbox)
                    {
                        docs.push(mailbox);
                    }
                }
                docs
            }
            // The publication's row: the member first, then the edition
            // where the commit minted one, then the drafts — the rendering
            // draft always, then each other named draft the shot wrote, in
            // the request's order (B3-S10: "the drafts the shot named, the
            // rendering draft first among them") — the order the mirror
            // reads the member by; a draft is reduced away for a reader who
            // cannot read it, and the row keeps its `attest` all the same
            // (`feed::Inner::visible`) — then every other home the deposits
            // touched, in address order (the link-sets design §5.7): the
            // homes the request named by address, and, of the three lists
            // and the rider the plan may skip an entry of, each home whose
            // write LANDED,
            // read off the commit's two worlds — a `retract` target active
            // before and retracted after, an original of the rider active
            // before and retracted after (its home, the private document the
            // rider ended it in), a `read_with` set holding the
            // read-with after and not before, the trunk holding a daughter's
            // claim onto the minted member after (it cannot before: the
            // member is this commit's) — so a skipped entry's home is not
            // named.
            AffectedDocs::Published { drafts, mints, homes, retract, originals, read_with, supersede } => {
                debug_assert!(
                    minted.is_some(),
                    "a publish answers AckAddr, the ack carrying the member it minted"
                );
                let mut docs: Vec<Address> = Vec::new();
                if let Some(member) = minted {
                    let edition = trunk_of(member);
                    docs.push(member.clone());
                    if mints {
                        docs.push(edition.clone());
                    }
                    docs.extend(drafts);
                    let mut others: BTreeSet<Address> = homes.into_iter().collect();
                    let (before, after) = (pre.links(), post.world().links());
                    for target in retract.iter().chain(&originals) {
                        if before.is_active(target) && !after.is_active(target) {
                            others.extend(document_of(target));
                        }
                    }
                    for set in &read_with {
                        if !read_with_in(before, set, &edition, set) && read_with_in(after, set, &edition, set) {
                            others.insert(set.clone());
                        }
                    }
                    if supersede.iter().any(|daughter| supersession_claim_in(after, &edition, daughter, member)) {
                        others.insert(edition.clone());
                    }
                    others.retain(|home| !docs.contains(home));
                    docs.extend(others);
                }
                docs
            }
            AffectedDocs::Landed { tree, files, written } => {
                landed_docs(pre, post.world(), &tree, &files, &written)
            }
        };
        if post.seq() == at {
            match (&minting, minted) {
                (Minting::Insert { naming }, Some(start)) if !naming.is_empty() => {
                    self.index.enter_insert(post.world(), start, naming);
                }
                (Minting::Publish { reinserted }, Some(member)) if *reinserted > 0 => {
                    self.index.enter_publish(post.world(), member, *reinserted);
                }
                (Minting::Landing { tree, nth, reinserted }, _) if *reinserted > 0 => {
                    if let Some(record) = landed_record(pre, post.world(), tree, *nth) {
                        self.index.enter_publish(post.world(), &record, *reinserted);
                    }
                }
                _ => {}
            }
        }
        let terms = terms.complete(minted, post.world());
        let recorded = self.feed.record(
            serial,
            at.0,
            op_name(kind),
            docs,
            testimony,
            signed,
            terms,
            post.world(),
        );
        if recorded.is_err() {
            self.halt_at(at);
        }
        Some(at)
    }
}

/// The stop of the walk, at this card's drop (the module doc).
///
/// The thread is told to stop — read before its next boundary and before the
/// landing, so nothing is written past this — and joined, at most the list's
/// one scan, one boundary's reconstruction or one landing in flight. Last of
/// the daemon's acts: the server's stop joins the workers, the streams, the
/// pruner and the checkpoint thread, and the Daemon — this card with it —
/// drops after them, so the walk is the last thread let go.
impl Drop for Commits {
    fn drop(&mut self) {
        if let Some(walk) = self.walk.take() {
            walk.shared.control.stop.store(true, Ordering::Release);
            if let Some(handle) = walk.handle.lock().take() {
                let _ = handle.join();
            }
        }
    }
}

/// The walk thread's handle and its shared state.
///
/// They are the join handle the drop takes, and the state the thread and
/// this card both read ([`WalkShared`]).
struct FeedWalk {
    handle: Mutex<Option<JoinHandle<()>>>,
    shared: Arc<WalkShared>,
}

/// What the walk thread and the write path share.
///
/// It is what the thread has to land as the open left it ([`FeedPending`]),
/// the controls (the stop, the `progress:` cadence) and the liveness flag
/// its catch sets as it ends on a panic — never cleared, since nothing
/// re-spawns the walk but a restart, which walks again.
struct WalkShared {
    pending: FeedPending,
    control: WalkControl,
    ended: AtomicBool,
}

impl FeedWalk {
    /// Spawns `skepd-feed-walk` over what `feed`'s open left pending.
    ///
    /// The walk and its landing ([`Feed::walk_and_land`]) run under the catch
    /// (row 41; `caught::catch`) — a panic that escapes is the hook's prefixed
    /// line, then the consequence in the operator's terms, naming the site the
    /// hook noted ([`FeedWalkEndedLine`]), and the flag the standing line
    /// reads, what was left pending for the uptime. Spawned fallibly, as the
    /// daemon's other threads are: where the OS refuses the thread the walk
    /// runs here, at the open, as the cell index's does — the board serves
    /// later rather than never covering — said, and under the same catch: a
    /// panic on the opening thread marks the walk ended and what it left
    /// pending, said, and the open goes on, where an uncaught one would end
    /// the process with the open. Where the walk came to its landing, `landed`
    /// is raised: what the landings of checkpoints kept for it is kept no
    /// longer than it takes ([`Commits::held_for`]).
    fn spawn(
        feed: Arc<Feed>,
        stores: EngineStores,
        snapshot: Snapshot<World>,
        lines: Lines,
        landed: Arc<CheckpointSignal>,
    ) -> FeedWalk {
        let pending = feed.pending();
        let shared = Arc::new(WalkShared {
            pending,
            control: WalkControl::new(),
            ended: AtomicBool::new(false),
        });
        let body = {
            let feed = Arc::clone(&feed);
            let shared = Arc::clone(&shared);
            let stores = stores.clone();
            let lines = lines.clone();
            let landed = Arc::clone(&landed);
            move || {
                let walked = caught::catch(AssertUnwindSafe(|| {
                    feed.walk_and_land(stores.kernel(), &snapshot, &shared.control, &lines)
                }));
                if let Err(caught) = walked {
                    shared.ended.store(true, Ordering::Release);
                    lines.say(
                        Class::Failure,
                        FeedWalkEndedLine { caught: &caught, pending: shared.pending },
                    );
                } else {
                    landed.raise();
                }
            }
        };
        #[cfg(test)]
        let refused = REFUSE_THE_FEED_WALKS_THREAD.swap(false, Ordering::AcqRel);
        #[cfg(not(test))]
        let refused = false;
        let spawned = if refused {
            Err(io::Error::other("test seam: the walk's thread refused"))
        } else {
            thread::Builder::new().name(FEED_WALK_THREAD.into()).spawn(body)
        };
        let handle = match spawned {
            Ok(handle) => Some(handle),
            Err(e) => {
                lines.say(Class::Failure, FeedWalkRefusedLine { error: &e, pending });
                // The head's world again: this runs inside the open, before
                // any writer exists, so the root is the one the feed opened
                // at. Under the catch, as the thread's arm is: a panic here
                // ends the walk and not the open.
                let snapshot = stores.kernel().snapshot();
                let walked = caught::catch(AssertUnwindSafe(|| {
                    feed.walk_and_land(stores.kernel(), &snapshot, &shared.control, &lines)
                }));
                if let Err(caught) = walked {
                    shared.ended.store(true, Ordering::Release);
                    lines.say(Class::Failure, FeedWalkEndedLine { caught: &caught, pending });
                }
                None
            }
        };
        FeedWalk { handle: Mutex::new(handle), shared }
    }
}

/// The walk thread's consequence line.
///
/// It says `operations.md`'s words (§1.1 row 41; §3.3 step 2), then what the
/// dead walk costs every write. The words, with a region pending: `the feed
/// walk ended: {caught}; positions ({low}, {head}] stay uncovered — /changes
/// refuses pages into them until a restart, which walks again; until that
/// restart commits.log takes no line: every write since this open is held in
/// memory alone, and the restart's walk re-covers each as a bare entry, its
/// key and its time lost, the journal held back for that walk and growing —
/// restart soon` — `and {n} bare positions the index lost stay unsorted`
/// after the region where both pend; with the region
/// pending for the uptime, `CommitsLog::admit` holds every write in memory,
/// so the cost grows with each write until the restart. With the set alone
/// pending: `the feed walk ended: {caught}; {n} bare positions the index
/// lost stay unsorted — /changes refuses pages reaching them until a
/// restart, which sorts them again; until that restart the change feed's
/// index files take no line: every write since this open enters the feed's
/// memory alone, which the restart's open re-derives from commits.log, the
/// journal held back for the sort and growing — restart soon` — nothing is
/// lost there, the log taking every line.
/// `{caught}` is the panic as [`Caught`] renders it, `a panic at
/// {location}: {literal}`: the location the hook noted at the panic, on the
/// walk's thread, or `an unknown location` under a hook that noted none,
/// then the literal the code wrote, where it wrote one, and never a
/// formatted message, whose text a record's values may have made. A pure
/// value, pinned by `to_string()` in the unit suite; emitted under
/// `Class::Failure` by the thread's catch, once, after the hook's line has
/// said the panic itself.
pub(crate) struct FeedWalkEndedLine<'a> {
    pub(crate) caught: &'a Caught,
    pub(crate) pending: FeedPending,
}

impl fmt::Display for FeedWalkEndedLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the feed walk ended: {}; ", self.caught)?;
        match (self.pending.region, self.pending.unsorted) {
            (Some((low, head)), unsorted) => {
                write!(f, "positions ({low}, {head}] stay uncovered")?;
                if let Some(set) = unsorted {
                    write!(f, " and {} bare positions the index lost stay unsorted", set.count)?;
                }
                write!(
                    f,
                    " — /changes refuses pages into them until a restart, which walks again; \
                     until that restart commits.log takes no line: every write since this open \
                     is held in memory alone, and the restart's walk re-covers each as a bare \
                     entry, its key and its time lost, the journal held back for that walk and \
                     growing — restart soon"
                )
            }
            (None, Some(set)) => write!(
                f,
                "{} bare positions the index lost stay unsorted — /changes refuses pages \
                 reaching them until a restart, which sorts them again; until that restart the \
                 change feed's index files take no line: every write since this open enters \
                 the feed's memory alone, which the restart's open re-derives from commits.log, \
                 the journal held back for the sort and growing — restart soon",
                set.count
            ),
            (None, None) => f.write_str("nothing was left to land"),
        }
    }
}

/// The walk thread refused by the OS: the cause, and what happens instead.
///
/// It takes the pruner's and the checkpoint thread's form (`operations.md`
/// §1.1 rows 21, 22): the walk runs at the open, the board serving once it
/// lands. The words: `the feed walk: the OS refused its thread ({e}); {what}
/// are walked at the open instead, the board serving once the walk lands`,
/// `{what}` what the open left pending ([`FeedPending`]'s words). A pure
/// value, pinned by `to_string()`; emitted under `Class::Failure` where
/// `thread::Builder::spawn` refuses.
pub(crate) struct FeedWalkRefusedLine<'a> {
    pub(crate) error: &'a io::Error,
    pub(crate) pending: FeedPending,
}

impl fmt::Display for FeedWalkRefusedLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the feed walk: the OS refused its thread ({}); {} are walked at the open instead, \
             the board serving once the walk lands",
            self.error, self.pending
        )
    }
}

/// The kernel's halt line (`operations.md` §1.1 m10; §4 row 29).
///
/// It is in the operator stream's words: the position the kernel halted at,
/// its cause, what is refused and what serves, and the act.
///
/// The position is the installed head at the site, an ordering. The cause
/// is the kernel's own account (`Kernel::poison_cause`): which of the three
/// unrecoverable failures it was — a commit's repair that could not complete
/// durably, an unwind past the durability barrier, or the sequence order
/// exhausted — the transaction by its positions, and each failure's segment,
/// act and OS words. Where the kernel kept none, the line names the three
/// classes instead. A pure value, pinned by `to_string()` in the unit suite;
/// emitted under `Class::Failure` through
/// [`Commits::say_the_kernels_halt_once`], once an uptime, and re-said by
/// the standing line as `the kernel is poisoned since position {p}`, the
/// position this line names — no commit lands past it. Here and not in
/// `server.rs` beside the daemon's other lines because its first site is
/// this card's, below the daemon, and imports point down.
pub struct KernelHaltLine<'a> {
    /// `Kernel::current_seq` at the site.
    pub at: Seq,
    /// `Kernel::poison_cause` at the site, or `None` where it kept none.
    pub cause: Option<&'a str>,
}

impl fmt::Display for KernelHaltLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.cause {
            Some(cause) => write!(
                f,
                "the kernel halted its write paths at position {}: {cause}; every write is \
                 refused poisoned until a restart; reads serve; check the volume and the device, \
                 then restart",
                self.at
            ),
            None => write!(
                f,
                "the kernel halted its write paths at position {}: every write is refused \
                 poisoned until a restart; reads serve. The cause is one of three the kernel did \
                 not report — a commit that could not be rolled back durably, an unwind past the \
                 durability barrier, or the sequence order exhausted; check the volume and the \
                 device, then restart",
                self.at
            ),
        }
    }
}

/// The durability refusal's line (`operations.md` §1.1 m1; §4 row 1).
///
/// It names a write the journal refused, the position it would have taken
/// and the kernel's account, what lands and what serves, and the act.
///
/// A full volume keeps m1's words, the account after the position: `a write
/// was refused at a full volume at position {p} ({detail}): no write lands
/// until room is freed on the volume; reads serve; the next write succeeds
/// by itself once room stands, and no restart is owed — a restart before
/// room stands runs its open into the full volume, and where the open
/// refuses, reads stop with it`. Every other kind — a quota, the device's
/// `Input/output error` where the repair succeeded, a read-only remount, the
/// OS refusing entropy for the salt — is a write refused `durability`: `…
/// at position {p} ({detail}): no write lands until its cause clears; reads
/// serve; check the volume, its device and the board user's quota — the
/// next write succeeds by itself once the cause clears; a restart before
/// then runs its open into the same cause, and where the open refuses,
/// reads stop with it`. The open writes before it serves, so either cause
/// can refuse it; the line says so, since the act it would otherwise invite
/// is that restart. A pure value, pinned by `to_string()` in the unit suite;
/// emitted under `Class::Failure` through
/// [`Commits::say_the_durability_refusal`], once per kind per stretch. Here
/// beside [`KernelHaltLine`] for its reason: the site is this card's, below
/// the daemon.
pub(crate) struct DurabilityRefusedLine<'a> {
    /// `Kernel::current_seq() + 1` at the site.
    ///
    /// It is the first position the refused write would have taken.
    pub(crate) at: Seq,
    /// Whether the I/O kind is `StorageFull`, the volume's room.
    pub(crate) full: bool,
    /// The refusal's detail, the kernel's account.
    ///
    /// It names the file, the act and the OS's words.
    pub(crate) detail: Option<&'a str>,
}

impl fmt::Display for DurabilityRefusedLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = if self.full { "at a full volume" } else { "durability" };
        write!(f, "a write was refused {what} at position {}", self.at)?;
        if let Some(detail) = self.detail {
            write!(f, " ({detail})")?;
        }
        f.write_str(if self.full {
            ": no write lands until room is freed on the volume; reads serve; the next write \
             succeeds by itself once room stands, and no restart is owed — a restart before room \
             stands runs its open into the full volume, and where the open refuses, reads stop \
             with it"
        } else {
            ": no write lands until its cause clears; reads serve; check the volume, its device \
             and the board user's quota — the next write succeeds by itself once the cause \
             clears; a restart before then runs its open into the same cause, and where the \
             open refuses, reads stop with it"
        })
    }
}

/// The stretch's close (`operations.md` §1.1 m1).
///
/// Writes land again after durability refusals. The words: `writes land
/// again at position {p}, {n} refused over {d} ms since position {q}` —
/// `{p}` the position the landed write committed at, `{n}` the refusals the
/// stretch counted, `{d}` the outage's length, from the first refusal to
/// this landing, and `{q}` the position the first would have taken, which
/// its failure line named. A pure value, pinned by `to_string()` in the unit
/// suite; emitted under `Class::Landing` through
/// [`Commits::close_the_refused_stretch_where_landed`], once per stretch.
pub(crate) struct WritesLandAgainLine {
    pub(crate) at: Seq,
    pub(crate) refused: u64,
    /// The stretch's length, whole milliseconds.
    pub(crate) elapsed_ms: u128,
    pub(crate) since: Seq,
}

impl fmt::Display for WritesLandAgainLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "writes land again at position {}, {} refused over {} ms since position {}",
            self.at, self.refused, self.elapsed_ms, self.since
        )
    }
}

/// The durability refusals of one stretch.
///
/// It holds the I/O kinds said, and the refusals counted with the position
/// the first would have taken and the moment it was met.
#[derive(Debug, Default)]
struct RefusedStretch {
    kinds: Vec<io::ErrorKind>,
    refused: u64,
    since: Option<(Seq, Instant)>,
}

/// The classed door with its record.
///
/// It is `notice::emit` under a class word and, under the test seam, the
/// line kept in `LinesSaid`, the one record the daemon shares: made by
/// [`Commits::open`] before the feed opens and handed down to every site
/// below the daemon that says a line — the feed's open, each line file's and
/// `commits.log`'s rewrite, the attest store's open; the feed walk hold's
/// notice, a test seam's, aside — so the open-time lines (a cut, the
/// unreadable slots, the malformed names) and the uptime lines (a file's
/// stop, the kernel's halt, the durability refusals) stand in one record, in
/// order, and a suite pins them in-process. A clone shares the record;
/// outside the test seam it holds nothing and the door is `notice::emit`
/// alone.
#[derive(Clone)]
pub struct Lines {
    #[cfg(any(test, feature = "test-hooks"))]
    said: LinesSaid,
}

impl Lines {
    /// Returns a door over a fresh, empty record.
    pub(crate) fn new() -> Lines {
        Lines {
            #[cfg(any(test, feature = "test-hooks"))]
            said: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Says one classed line, into the record, then through `notice::emit`.
    ///
    /// The record takes `{class}: {what}`; `notice::emit` renders now and
    /// writes from its own thread.
    pub fn say(&self, class: Class, what: impl fmt::Display) {
        #[cfg(any(test, feature = "test-hooks"))]
        self.said.lock().push(format!("{class}: {what}"));
        notice::emit(class, what);
    }

    /// Returns the record this door writes into, for the daemon to share.
    ///
    /// Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn said(&self) -> &LinesSaid {
        &self.said
    }
}

/// The test seam: the daemon's record of its said lines.
///
/// It holds every line said through its classed door this uptime, each
/// `{class}: {text}`, oldest first — what `skepd::Daemon::lines_said`
/// answers. Behind an `Arc` and owned by the write path ([`Commits`]'s
/// `said`, a [`Lines`]), which the daemon above shares, because lines of the
/// daemon's are said from below it — the feed files' at their open, their
/// stops, the kernel's halt and the durability refusals at
/// [`Commits::commit_recorded`] — and a suite pins them in the one record,
/// in order with the rest. Not a stable API.
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub type LinesSaid = Arc<Mutex<Vec<String>>>;

// ── the read/write partition, and what a write records ───────────────────

/// How a write's entry is signed, as the sequence that admitted it knows.
///
/// It is the daemon's own assertion, recorded at commit, of why the row's
/// `key` is absent (signed-ops D12) — and, for the marker, the value itself,
/// which the attest store appends in the same `record` call that appends
/// `commits.log`. `None` is an unsigned entry, whose row serves `key`.
/// Reaches the feed by the one door [`FrameMeta::attributed`] guards.
#[derive(Debug)]
pub enum Signed {
    /// The marker slot is filled with this attestation.
    ///
    /// It is the one the plain sequence's check admitted and handed the
    /// kernel (`transact_attested`); the store mirrors it, the wire renders
    /// it as the row's `attest`.
    Marker(Attestation),
    /// The entry's signature is its record's own `sig` member.
    ///
    /// The record is a credential or a registry record, and the entry its
    /// deposit's `make_link`, where the record grade verified the `sig` under
    /// the set that opens its home (`record_grade_check` for a credential
    /// record, the registry admission for a registry one; signed-ops D26: a
    /// record is judged at its link). The link row alone: the atom's `insert`
    /// is admitted unsigned, so its row carries `key`, the daemon's testimony
    /// of the writing session — one asserted hand for an orphan atom whose
    /// link never lands, signed-ops D12's audit diagnostic. Neither row
    /// carries `attest`.
    RecordSig,
}

/// What the change feed will say about one write as far as the frame can tell.
///
/// It is the op kind, the affected documents, which of the op's own terms
/// its row carries — a `delegate`'s seated principal among them, the one
/// term taken from the request — and which content addresses the write may
/// mint a cell at. Not yet a [`WriteMeta`]: the AUTH testimony (AUTH-4.48)
/// is the committer's — a session's, or the head writer's own — which no
/// frame carries, and the entry's signedness is the admitting sequence's, so
/// [`FrameMeta::attributed`] is the only way to reach a value either of the
/// write path's doors accepts. A placeholder testimony would be a wrong
/// answer that looks right — `"bare"` is what a genuine bare-session write
/// records, and the feed never re-derives an entry it holds.
#[derive(Debug)]
pub struct FrameMeta {
    /// The kind of the op the frame carries.
    pub kind: OpKind,
    docs: AffectedDocs,
    /// Which of the op's own terms its row carries ([`RowTerms`]).
    terms: RowTerms,
    /// Which content addresses the write may mint a cell at ([`Minting`]).
    minting: Minting,
}

impl FrameMeta {
    /// Attributes this write to its committer, and to its signature if any.
    ///
    /// The committer is a session's testimony
    /// ([`crate::auth::session::SessionBinding::testimony`] — the
    /// establishing key's fingerprint, or `"bare"`), or the head writer's own
    /// (`head::SYSTEM_TESTIMONY`), which commits with no session at all. The
    /// signature ([`Signed`]) is the marker the plain sequence admitted, or a
    /// credential or registry record's own `sig`; `None` for an unsigned
    /// entry, the head writer's own included.
    pub fn attributed(self, testimony: String, signed: Option<Signed>) -> WriteMeta {
        WriteMeta {
            kind: self.kind,
            docs: self.docs,
            testimony,
            signed,
            terms: self.terms,
            minting: self.minting,
        }
    }
}

/// Which content addresses a write mints that may hold a cell.
///
/// It is the cell index's entry at commit, decided per op by [`write_meta`]
/// — every arm stating it, as it states its documents and its terms — off
/// the frame, and completed by [`Commits::record`] off the post-commit
/// snapshot. Two ops, and a landing by its record, mint content from a
/// request's or a draft's values; every other mints none, `copy` and `version`
/// sharing identity (the media record's §The publication seam: a copy of a
/// cell mints no baptism).
#[derive(Debug)]
enum Minting {
    /// No content value is minted.
    None,
    /// An `insert` or an edit: its values are minted I-adjacent from the
    /// ack's address, an edit's over all its changes in the changes' order.
    ///
    /// `naming` holds the indices of those whose bytes pass the index's
    /// prefix test — read ahead of the commit, so a prose insert enters
    /// nothing and reads nothing after it. An edit that mints nothing names
    /// none and answers no address.
    Insert { naming: Vec<usize> },
    /// A landing: its record is a publication of its own, which re-inserts
    /// `reinserted` values of the staging draft.
    ///
    /// The ack names the landing's snapshot, so the record's version is read
    /// off the commit's two worlds: it is the first version of the `nth`
    /// document that the landing makes. `tree` says in which account. The
    /// versions of the files mint nothing, their words being quoted.
    Landing { tree: Address, nth: usize, reinserted: u64 },
    /// A `publish`: the shot re-inserts `reinserted` values of the draft.
    ///
    /// The staging draft's values are re-inserted as fresh identity under the
    /// trunk's content chain — `reinserted` the count the shot's own
    /// arithmetic answers, each value read off the post-commit snapshot.
    Publish { reinserted: u64 },
}

/// What the change feed will say about one write.
///
/// It is the op kind, the affected documents, the committer's testimony,
/// the entry's signedness, which of the op's own terms its row carries and
/// which content addresses the write may mint a cell at. The frame-derived
/// stage of a `commits.log` entry — `sidecar::CommitMeta` is the next one,
/// completed at record time with the committed position, the wall-clock
/// time and the terms' values, from the ack and the post-commit world.
///
/// Reachable only through [`FrameMeta::attributed`] — a fact of the fields
/// and not of the call sites: they are private, so `server/op.rs`, which is
/// where the write sequences live and where a hand-built meta is the thing
/// to reach for, cannot spell the struct expression. That is what lets
/// [`Commits::commit_under`] state its precondition about one value.
#[derive(Debug)]
pub struct WriteMeta {
    kind: OpKind,
    docs: AffectedDocs,
    /// The write's AUTH testimony (AUTH-4.48; wire.md §The change feed).
    ///
    /// It is the establishing key's fingerprint hex, `"bare"` for a bare
    /// bind, or [`head::SYSTEM_TESTIMONY`] for the published head's own
    /// writes — never an absence, which the wire's `key` field reserves for
    /// testimony that was lost. Recorded on every line; served on the wire
    /// only where `signed` is `None` (signed-ops D12).
    testimony: String,
    /// The entry's signature, where it has one — see [`Signed`].
    signed: Option<Signed>,
    /// Which of the op's own terms its row carries ([`RowTerms`]).
    terms: RowTerms,
    /// Which content addresses the write may mint a cell at ([`Minting`]).
    minting: Minting,
}

/// A write's affected document(s) for the feed (wire.md §The change feed).
///
/// They are the write's target doc; a link write names its home
/// (`edit_link` both its homes, the successor's `d_s` first; `nullify` its
/// home and the target link's home, as a set — PUB-6.46); the minted
/// document for create/fork/version/stage/create_well_known_document, with
/// the account's mailbox after it where a create or a fork created it, and
/// the minted member for `publish`
/// (each known only from the ack); delegate/register_node touch no
/// document.
#[derive(Debug)]
enum AffectedDocs {
    /// The documents the frame itself names.
    ///
    /// Held as addresses, which is what the feed's classification wants — it
    /// reads each one against the head's exception set — so the rendering
    /// belongs at the sidecar's own door and not here: text handed down would
    /// be parsed straight back, and the parse would have nowhere to report a
    /// name it could not read.
    Named(Vec<Address>),
    /// The document the write mints, known only from its ack.
    ///
    /// An op classified `Minted` must answer `AckAddr`, the one ack whose
    /// address is the minted document — see [`Commits::record`]'s `Minted`
    /// arm, which is the other half of this decision.
    Minted,
    /// The document a create path mints, then its account's mailbox where
    /// the same commit created it.
    ///
    /// `create_new_document`'s and `fork`'s: an account's first mint creates
    /// the account's mailbox in its own commit (M3's mailbox rule; the
    /// mailbox design §3), and the row names the two in that order,
    /// `[home, mailbox]` — the document first, as every minting row leads
    /// with the document it minted. Whether the commit created the mailbox
    /// is read at record time off the commit's two worlds
    /// ([`Commits::record`]), so a later mint, whose commit creates none,
    /// names its document alone. The same `AckAddr` obligation as
    /// `Minted`'s.
    MintedWithMailbox,
    /// A publication's documents: the member the shot mints, known only
    /// from its ack, FIRST; then the edition it was minted under, where the
    /// commit minted one; then the rendering draft, whether or not the
    /// commit wrote it, then each other named draft where the commit homed
    /// a record in it, in the request's order; then every other home the
    /// deposits touched, in address order, each once (the link-sets design
    /// §5.7's feed row — "`docs` the UNION of every home the commit touched,
    /// `[member, D, …]`", the member first, a pinned order the mirror reads
    /// the member by; B3-S10: "the drafts the shot named, the rendering draft
    /// first among them", `[member, D, A, …]`).
    ///
    /// `drafts` are the named drafts the row names, each the document the
    /// request's address projects to, in the request's order: the rendering
    /// draft always — the draft whose newest publication row is where a
    /// reader reads its base (B3-S10), whether the commit minted a record in
    /// it (a run of its identity re-inserted: the shot mints each draft
    /// identity it meets the first time it meets it, and the twin fence
    /// refuses one a record already names), re-windowed it at a kept place
    /// (a stray ispan's among them, minting nothing; the design's F4), or
    /// wrote nothing in it, a shot that only removes or reorders published
    /// words; each `also` draft the commit WRITES — a run of its identity
    /// re-inserted (its record minted in it), or its `also_places` entry
    /// carrying a place (the commit re-windows it there, minting nothing in
    /// it) — so a draft whose arrangement the commit moved is on the row
    /// whether or not a record landed in it, and an `also` draft written
    /// alone never stands where the rendering draft does; empty where the
    /// request names no draft. `mints` is the request's
    /// mint form, the edition then the member's own trunk. `homes` are the
    /// homes the request's `links` entries name by address, and the private
    /// homes of the originals they name, each of which the commit writes
    /// where it lands at all; `retract` the targets, `originals` the
    /// originals the private rider ends (the link-sets design §5.7 (vi′)),
    /// `read_with` the sets
    /// and `supersede` the daughters of the lists whose write the
    /// plan may SKIP — a target already retracted, an original already
    /// retracted, a read-with standing in
    /// a published home of the maker's, a daughter a claim of the maker's
    /// own already names — so whether each landed is read at record time
    /// off the commit's two worlds ([`Commits::record`]), and a home nothing
    /// touched is not named: a landed supersession claim names the trunk of
    /// `doc`, its home (the merge bridge lane, brief A), a landed
    /// retraction of an original the private document it is homed in. The
    /// same `AckAddr`
    /// obligation as `Minted`'s.
    Published {
        drafts: Vec<Address>,
        mints: bool,
        homes: Vec<Address>,
        retract: Vec<Address>,
        originals: Vec<Address>,
        read_with: Vec<Address>,
        supersede: Vec<Address>,
    },
    /// A landing's documents: the tree FIRST, then each version that the
    /// commit made, then every other document that it wrote
    /// (CHANGE-SETS-1179; `landing.rs`).
    ///
    /// `files` are the documents that the request asks a next version of, and
    /// `written` the homes of its links and the staging draft. What was made
    /// is read at record time, off the commit's two worlds.
    Landed { tree: Address, files: Vec<Address>, written: Vec<Address> },
}

/// Which of the op's own terms (`sidecar::OpTerms`) its row carries.
///
/// Per wire.md §The change feed (AUTH-6.36, signed-ops D25), they are
/// decided per op by [`write_meta`], beside the documents, and completed at
/// record time ([`RowTerms::complete`]) from the ack and the post-commit
/// world, as [`AffectedDocs::Minted`] is. Four ops carry terms; every other
/// op's row carries none — wire.md's "absent on every other op's row",
/// stated arm by arm in the table rather than by a default.
#[derive(Debug)]
enum RowTerms {
    /// The row carries none of the op terms.
    Absent,
    /// `delegate`'s pair: the principal it seats, from the request.
    ///
    /// The minted account address comes from its `AckAddr`.
    Delegate { new_id: u64 },
    /// `make_link`'s minted link, from its `AckAddr`.
    ///
    /// For a replacing grant it is the grant record's address; its
    /// `replaces` link sits at the next.
    MakeLink,
    /// `publish`'s placed count, base extent and base.
    ///
    /// They are three of the post-commit world's shot terms of the member
    /// its `AckAddr` names, the very values `doc_metadata` serves for it
    /// (M5's `ShotPlace`, folded per member), so the row and the member read
    /// cannot disagree; the stretch list and the chain's depth, the terms'
    /// other two, are the member read's alone.
    Publish,
    /// An edit's base and merge, under either of its names, `edit` and
    /// `set_arrangement` (the landing lane; skep #764).
    ///
    /// Both come from the request: `base` the base the frame named, which
    /// the store recorded or refused the whole write; `merge` the sides the
    /// frame named, the head beside them and the position of the marker the
    /// frame puts back where it names one (skep #870), whether or not a
    /// `base` rides them. The store records the marker only beside a base
    /// (the owner's ruling N3), and a landing into a document with no
    /// recorded base moves no record at all, so its row is where that
    /// landing's position is found (N4). Each `None` where the frame named
    /// none, which the row renders `null`, so a reader tells a landing
    /// (`merge` present, no position in it) from a merge put back (`merge`
    /// naming the position it restored) from an undo or a withdrawal on a
    /// draft with a recorded base (`merge` null, `base` present) from a
    /// plain re-arrangement (both null); an undo on a document with no
    /// recorded base names neither, as a plain re-arrangement does.
    Edit { base: Option<Address>, merge: Option<(Vec<Address>, Address, Option<Seq>)> },
}

impl RowTerms {
    /// Returns the row's terms, or `None` for an op whose row carries none.
    ///
    /// They are completed from the ack's minted address and the post-commit
    /// world. A `delegate` or `make_link` that answered no `AckAddr`, or a
    /// `publish` whose member the fold holds no terms for, records none — the
    /// same fallback [`Commits::record`]'s `Minted` arm takes for `docs`, and
    /// as unreachable: each of the three answers `AckAddr`, and M5 journals a
    /// `ShotPlace` for every shot.
    ///
    /// # Panics
    ///
    /// Panics in a debug build where the terms do not resolve: asserted in
    /// debug for the same reason the `Minted` arm asserts.
    fn complete(self, minted: Option<&Address>, post: &World) -> Option<OpTerms> {
        let terms = match &self {
            RowTerms::Absent => return None,
            RowTerms::Delegate { new_id } => minted.map(|prefix| OpTerms::Delegate {
                new_prefix: prefix.to_string(),
                new_id: *new_id,
            }),
            RowTerms::MakeLink => minted.map(|link| OpTerms::MakeLink { link: link.to_string() }),
            RowTerms::Publish => {
                minted.and_then(|member| post.m5().shot_terms(member)).map(|t| OpTerms::Publish {
                    placed: t.placed.to_string(),
                    base_extent: t.base_extent.as_ref().map(ToString::to_string),
                    base: t.base.as_ref().map(ToString::to_string),
                })
            }
            // The landing's terms are the request's own, resolved at the
            // table: nothing of the ack or the world completes them.
            RowTerms::Edit { base, merge } => Some(OpTerms::Edit {
                base: base.as_ref().map(ToString::to_string),
                merge: merge.as_ref().map(|(sides, head, at)| MergeTerms {
                    sides: sides.iter().map(ToString::to_string).collect(),
                    head: head.to_string(),
                    at: at.map(|at| at.0),
                }),
            }),
        };
        debug_assert!(
            terms.is_some(),
            "{self:?} answers AckAddr and (a publish) folds its shot terms, so its row's terms \
             resolve"
        );
        terms
    }
}

/// Returns the [`FrameMeta`] of a landing, the one write that no [`Op`] asks
/// for.
///
/// Its row names the operation `land` (CHANGE-SETS-1393), the tree ahead of
/// all else, and no version's terms (CHANGE-SETS-1352).
pub fn landing_meta(landing: &Landing) -> FrameMeta {
    let tree = landing.tree.clone();
    let (mut files, mut written) = (Vec::new(), Vec::new());
    let (mut documents, mut minting) = (0, Minting::None);
    for part in &landing.parts {
        match part {
            Part::Record(shot) => {
                written.extend(shot.draft_document());
                // The media door's reading of the same shot: a count past a
                // u64 is one that the store refuses.
                let reinserted = u64::try_from(&shot.reinserted_values()).unwrap_or(u64::MAX);
                minting = Minting::Landing { tree: tree.clone(), nth: documents, reinserted };
                documents += 1;
            }
            // A new file's words are quoted, so it mints no cell. It is
            // counted, since the record can stand behind it.
            Part::LinksDocument | Part::NewFile(_) => documents += 1,
            Part::Version { doc, .. } => files.push(doc.clone()),
            Part::Link(NewLink { home: Named::Address(home), .. }) => written.push(home.clone()),
            Part::Link(_) => {}
        }
    }
    let docs = AffectedDocs::Landed { tree, files, written };
    FrameMeta { kind: OpKind::Land, docs, terms: RowTerms::Absent, minting }
}

/// Returns the [`FrameMeta`] of a write `Op`, or `None` for a read.
///
/// That is M10's read/write partition seen from the change feed's side.
/// Exhaustive with no `_` arm: a new `Op` fails to compile here until its
/// change-feed entry is decided — the documents its row names, the terms it
/// carries and the content it may mint a cell at, each arm stating all
/// three.
///
/// **Obligation.** `Some` for exactly the ops M10 executes as writes. This
/// table answers a second question — which documents a commit touched — so
/// it is its own match rather than a call to [`Op::is_write`]; the assertion
/// below is what keeps the two from drifting, since M10 owns the partition
/// and this table only restates its shape. What a drift would cost, were it
/// to reach a release build: a write classified here as a read runs outside
/// [`Commits::commit_under`]'s lock, unrecorded and unannounced —
/// `/changes` misses that position for the rest of the uptime, `/events`
/// never announces it, and `sidecar::CommitsLog::head_time`'s premise that
/// every commit is recorded fails, so `/health` reports an older position's
/// time as the head's, the one thing that method's contract says it does
/// not do. A read classified here as a write runs on `/op` through a write
/// sequence, under the serialization lock, rather than as a read; `/op-at`
/// asks the partition directly and is untouched. The two tables agree at 19
/// writes of 52.
///
/// **Second obligation**, and the one no assertion here can reach:
/// `classify::derived_docs` answers this same question — which documents a
/// commit touched — from the journal, for a position whose record was lost,
/// and the two must agree on the mask. Precisely: every draft this table
/// names must appear in that one's answer — save one, a publication's
/// rendering draft the commit wrote nothing in, which no witness of the
/// journal can see: the row names it so a draft's base reads off its newest
/// publication (B3-S10), and the mask does not move without it, the row's
/// member being published and so visible to every class — and that one's
/// answer must name nothing this table does not. An op whose effect no
/// witness of `derived_docs` catches derives an empty class, and an empty
/// class is never masked, so its draft writes are served to every requester
/// from the restart that reconstructs them. The compiler forces a new `Op`
/// through this table and through nothing there. The equivalence is about
/// the mask alone, so the narrowings inherit whatever difference remains: a
/// bare position whose derived class is empty is excluded from an `under=`
/// page where its recorded twin would match, and a bare publication whose
/// commit wrote nothing in its rendering draft is excluded from that draft's
/// `under=` and `drafts=true` pages. And a check is possible but not
/// worth its cost here — [`Commits::commit_under`] would have to run
/// `derived_docs` per write against the pre-commit snapshot its door holds,
/// a full link enumeration of two worlds on the write path even in a debug
/// build — so the pair of inclusions above is what a test at the wire
/// asserts instead.
///
/// **Third obligation**, the cell index's: `minting` is the index's entry at
/// commit, and the admission side of the same question is the media door's
/// ([`skep_media::door::media_door`], exhaustive over `Op` for the same
/// reason). An op the door admits a cell through must state its `Minting`
/// here: a cell this table does not name is entered by nothing until the
/// next open's walk, so within the uptime it counts in no base, and once its
/// deposit's lease lapses the pruner — whose absent reference is a
/// permission to unlink (M-I5 (b)) — takes the file a committed cell names.
///
/// # Panics
///
/// Panics in a debug build where this table and the read/write partition
/// disagree about `op`.
pub fn write_meta(op: &Op) -> Option<FrameMeta> {
    let meta = |kind, docs, terms, minting| Some(FrameMeta { kind, docs, terms, minting });
    let one = |a: &Address| AffectedDocs::Named(vec![a.clone()]);
    let absent = RowTerms::Absent;
    let no_cell = Minting::None;
    let answer = match op {
        // The document the create minted, and the account's mailbox where
        // the commit created it beside an account's first document (M3's
        // mailbox rule).
        Op::CreateNewDocument { .. } => {
            meta(OpKind::CreateNewDocument, AffectedDocs::MintedWithMailbox, absent, no_cell)
        }
        // The seated principal rides from the request; the minted prefix is
        // the ack's (`RowTerms::complete`).
        Op::Delegate { new_id, .. } => meta(
            OpKind::Delegate,
            AffectedDocs::Named(Vec::new()),
            RowTerms::Delegate { new_id: new_id.0 },
            no_cell,
        ),
        Op::RegisterNode { .. } => {
            meta(OpKind::RegisterNode, AffectedDocs::Named(Vec::new()), absent, no_cell)
        }
        // A `fork` opens the create's own transaction, so its row is the
        // create's: an account's first document — which only a fork below
        // the daemon's door mints, the door refusing it `mint_home_first` —
        // and the mailbox beside it, so the store and the feed agree.
        Op::Fork { .. } => {
            meta(OpKind::Fork, AffectedDocs::MintedWithMailbox, absent, no_cell)
        }
        // The well-known creation's row names the document it created,
        // known only from the ack, and carries no term and no cell: a bio, a
        // link page or a policy document, which is published, so its row is
        // served to every class. A call that finds the slot's document
        // standing commits nothing: its ack names the position it read, one
        // the feed already carries, so the record declines it and the
        // document has one row, its creation's. That is every call at the
        // mailbox's slot on an account holding its home: the mailbox stands
        // from the home's own commit, whose row names it (M3's mailbox
        // rule). A mailbox this op creates is one the store places on an
        // account holding no document, which the daemon's door refuses
        // `mint_home_first`; its row, private, is masked from everyone but
        // its owner.
        Op::CreateWellKnownDocument { .. } => {
            meta(OpKind::CreateWellKnownDocument, AffectedDocs::Minted, absent, no_cell)
        }
        // The values that may hold a cell, by index — the prefix test ahead
        // of the commit, so the record's entry reads only those.
        Op::Insert { doc, values, .. } => meta(
            OpKind::Insert,
            one(doc),
            absent,
            Minting::Insert {
                naming: values
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| names_kind_by_prefix(v.as_bytes()))
                    .map(|(i, _)| i)
                    .collect(),
            },
        ),
        Op::Delete { doc, .. } => meta(OpKind::Delete, one(doc), absent, no_cell),
        // A `copy` shares identity and mints no cell (the media record's §The
        // publication seam, consequence (b)) — nor does a `version` below: the
        // door judges neither, and the index enters neither.
        Op::Copy { doc, .. } => meta(OpKind::Copy, one(doc), absent, no_cell),
        // A `reinstate` places the client's ispans by identity and mints no
        // cell, as a `copy` does not; its row names the destination and
        // never an ispan's origin.
        Op::Reinstate { doc, .. } => meta(OpKind::Reinstate, one(doc), absent, no_cell),
        Op::Rearrange { doc, .. } => meta(OpKind::Rearrange, one(doc), absent, no_cell),
        // The edit under its two names (the landing lane, skep #764; the
        // one-commit edit): one row a call, named as the frame was — `edit`
        // or `set_arrangement` — naming the draft and never an ispan's origin,
        // as `reinstate`'s does, and carrying the request's base and merge
        // as its terms under both names. The merge is the request's beside
        // its head, with the position of a marker put back where the frame
        // names one (skep #870), whether or not a base rides it: the store
        // records the marker only beside a base (the owner's ruling N3),
        // and the row is what a landing into a document with no recorded
        // base leaves of its position, which the undo of that landing finds
        // it by (N4). The cell index is entered for the values the call
        // mints, by index into them in the order they are minted, which is
        // the changes' order — the prefix test ahead of the commit, as an
        // insert's: a frame whose changes place runs by identity mints
        // none, and its ack names no address.
        Op::SetArrangement { doc, arrangement: edit, .. } | Op::Edit { doc, edit, .. } => meta(
            op.kind(),
            one(doc),
            RowTerms::Edit {
                base: edit.base.as_ref().map(|b| b.member.clone()),
                merge: edit
                    .head
                    .as_ref()
                    .zip(edit.merge.as_ref())
                    .map(|(head, merge)| (merge.sides.clone(), head.member.clone(), merge.at)),
            },
            match edit.values().next() {
                None => Minting::None,
                Some(_) => Minting::Insert {
                    naming: edit
                        .values()
                        .enumerate()
                        .filter(|(_, v)| names_kind_by_prefix(v.as_bytes()))
                        .map(|(i, _)| i)
                        .collect(),
                },
            },
        ),
        Op::Version { .. } => meta(OpKind::Version, AffectedDocs::Minted, absent, no_cell),
        // The staging act (B3-S10) shares identity as a `version` does and
        // mints no cell; its row names the draft it minted, known only from
        // the ack — never the source it copied, so no standing line on the
        // source moves for it.
        Op::Stage { .. } => meta(OpKind::Stage, AffectedDocs::Minted, absent, no_cell),
        // The shot mints the chain's next member, known only from its ack —
        // the document it advances is the member's own trunk — and
        // re-inserts the named drafts' values as fresh identity under it,
        // minting one correspondence record per piece of draft identity it
        // re-inserts, homed in the draft whose identity the piece was (the
        // link-sets design §5.7), and re-windows every named draft at the
        // kept places the request sends for it — the rendering draft's in
        // `places`, each `also` draft's in its `also_places` entry (the
        // design's F4; §5.7 (viii)): the row names the rendering draft
        // beside the member ALWAYS, first among the drafts, whether or not
        // the commit writes it — so a draft's newest publication row names
        // the member the shot made, the draft's recorded base where the
        // shot moved it and the merge's member where it kept it (skep #944),
        // a shot that only removes or reorders published words among them
        // (B3-S10) — then each `also` draft the commit writes, in the request's
        // order: a run of its identity re-inserted, or its `also_places`
        // entry carrying a place, the two writes the commit can make in it;
        // all of it request arithmetic, each named draft once
        // (`Shot::reinserted_ispans_by_draft`, the rendering draft first, its
        // runs grouped in one pass, and the entries' drafts projected once).
        Op::Publish { target, shot, also_places, deposits, .. } => {
            let reinserted = shot.reinserted_values();
            let rewindowed: BTreeSet<Address> = also_places
                .iter()
                .filter(|entry| entry.carries_a_place())
                .map(|entry| trunk_of(&entry.draft))
                .collect();
            let drafts: Vec<Address> = shot
                .reinserted_ispans_by_draft()
                .into_iter()
                .enumerate()
                .filter(|(k, (draft, runs))| *k == 0 || !runs.is_empty() || rewindowed.contains(draft))
                .map(|(_, (draft, _))| draft)
                .collect();
            // The homes the deposits name by address (the link-sets design
            // §5.7): a `links` entry's home, and the private home of the
            // original it names, whose claim the commit writes there; and,
            // where the deposits claim at the document form, the trunk `doc`
            // names, the edition claim's home (skep #692) — the mint form's
            // edition is named by `mints` instead.
            let mut homes: BTreeSet<Address> = deposits
                .links
                .iter()
                .flat_map(|entry| {
                    let home = match &entry.home {
                        NamedAddress::Address(home) => Some(home.clone()),
                        NamedAddress::Member | NamedAddress::Edition => None,
                    };
                    home.into_iter().chain(entry.old.as_ref().and_then(document_of))
                })
                .collect();
            if deposits.claim {
                homes.extend(target.document().map(trunk_of));
            }
            meta(
                OpKind::Publish,
                AffectedDocs::Published {
                    drafts,
                    mints: target.mints(),
                    homes: homes.into_iter().collect(),
                    retract: deposits.retract.clone(),
                    originals: deposits.originals.iter().map(|entry| entry.old.clone()).collect(),
                    read_with: deposits.read_with.clone(),
                    supersede: deposits.supersede.clone(),
                },
                RowTerms::Publish,
                Minting::Publish { reinserted: u64::try_from(&reinserted).unwrap_or(u64::MAX) },
            )
        }
        Op::MakeLink { home, .. } => {
            meta(OpKind::MakeLink, one(home), RowTerms::MakeLink, no_cell)
        }
        // `emit` mints a link too, and its row carries no `link`: wire.md
        // §The change feed names `make_link` alone.
        Op::Emit { home, .. } => meta(OpKind::Emit, one(home), absent, no_cell),
        Op::Nullify { home, target } => {
            // The record's home and the target link's home (PUB-6.46): a
            // retraction lands at its target, so a draft-homed record
            // against a public link shows to a guest as the target's entry.
            // A set, each document once, so a guest's `docs` of the one read
            // as a same-home retraction's do. On a claimed board the row's
            // `attest` tells them apart: a row that lost a document to its
            // class's mask serves none (SO-I5 (e)). `document_of` is address
            // arithmetic (PUB-6.38); a target with no document is not a link
            // a committed nullify could have named, and contributes nothing.
            let mut docs = vec![home.clone()];
            if let Some(t) = document_of(target) {
                if &t != home {
                    docs.push(t);
                }
            }
            meta(OpKind::Nullify, AffectedDocs::Named(docs), absent, no_cell)
        }
        // `assert_sup` mints the supersession claim, and its row carries no
        // `link` (link-sets sweep 5 S3): a reader finds a claim by
        // `in_claims` or `out_claims`.
        Op::AssertSup { home, .. } => meta(OpKind::AssertSup, one(home), absent, no_cell),
        Op::EditLink { d_s, d_a, .. } => {
            // The successor's home leads (wire.md: "both its homes,
            // successor's first"), and the claim's home is appended only
            // when it differs — one home named twice is one document — and,
            // as `emit`'s, the row carries no `link` for the successor or the
            // claim it mints.
            let mut docs = vec![d_s.clone()];
            if d_a != d_s {
                docs.push(d_a.clone());
            }
            meta(OpKind::EditLink, AffectedDocs::Named(docs), absent, no_cell)
        }
        Op::NextAccountPrefix { .. }
        | Op::PrincipalPrefix { .. }
        | Op::EffectiveOwner { .. }
        | Op::PublishCost { .. }
        | Op::UniversalGrants { .. }
        | Op::IssuedGrants { .. }
        | Op::ReadLink { .. }
        | Op::FollowLink { .. }
        | Op::RetrieveV { .. }
        | Op::RetrieveI { .. }
        | Op::ContentFrontier { .. }
        | Op::RetrieveDocVSpan { .. }
        | Op::RetrieveDocVSpanSet { .. }
        | Op::LineNumbers { .. }
        | Op::ShowOrigin { .. }
        | Op::ShowDeletions { .. }
        | Op::Compare { .. }
        | Op::FindDocsContaining { .. }
        | Op::Image { .. }
        | Op::FindLinksV { .. }
        | Op::FindLinksFtt { .. }
        | Op::CountV { .. }
        | Op::CountFtt { .. }
        | Op::WindowV { .. }
        | Op::WindowFtt { .. }
        | Op::CountVByHome { .. }
        | Op::FindLinksVHistory { .. }
        | Op::RetrieveEndsets { .. }
        | Op::Project { .. }
        | Op::DiscoverableFrom { .. }
        | Op::DeleteOrphans { .. }
        | Op::InClaims { .. }
        | Op::OutClaims { .. }
        | Op::DocMetadata { .. }
        | Op::EditionClaims { .. } => None,
    };
    debug_assert_eq!(
        answer.is_some(),
        op.is_write(),
        "the change-feed table and M10's read/write partition disagree about this op"
    );
    answer
}

// ── the checkpoint thread's signal ───────────────────────────────────────

/// The checkpoint thread's signal.
///
/// It is a pending bit, the stop, the tick's deadline and the head retry's
/// under one mutex, one condvar — the pruner's cadence's shape, with a wake
/// beside the interval. `Commits::commit_recorded` raises it after the
/// record step of a commit that finds the kernel's due flag set, or whose
/// execute ran the kernel's backstop inline; the thread `skepd::serve`
/// spawns waits on it, runs the checkpoint and returns to wait; the shutdown
/// stops it, so a wait ends at once and no thread blocks a stop. A wake
/// while no thread waits is kept as the pending bit, so a crossing is never
/// lost to a thread that was busy; two wakes before one wait coalesce into
/// one, since the thread reads the kernel's flag and not a count. Costs one
/// mutex lock per wake and one per wait — once per crossing of the cadence,
/// and per commit only while a crossing's flag stands unserviced.
///
/// **And the tick** (`operations.md` §1 the rates; §1.1 m11): the wait is
/// timed — every [`STANDING_INTERVAL`] with neither raise nor stop it
/// answers [`Woken::Tick`], on which the thread says the standing line. The
/// deadline is held in the state and carried across `Due` wakes, never reset
/// by one: a board whose crossings wake the thread more often than the
/// interval still gets one tick per interval, the deadline found passed at
/// the first wait after it, where a wait timed from each wake would starve
/// the tick for as long as the crossings came. The stop outranks the tick
/// and a raise, and a raise outranks a tick whose deadline has passed beside
/// it; the raise is answered first and the tick at the next wait, so neither
/// is lost.
///
/// **And the retry** (`head.rs`, the claim's head, owed): beside the tick
/// the wait keeps a second deadline, armed only while the claim's first
/// head is owed — the head writer arms it at each refused first head,
/// [`HEAD_RETRY_FIRST`] on and doubling at every refused try to
/// [`HEAD_RETRY_CAP`], and disarms it at the head that ends the debt — and
/// answers [`Woken::Retry`] once it passes, on which the thread tries the
/// head under the write path's lock ([`Commits::retry_the_owed_head`]). A
/// raise outranks a retry whose deadline has passed beside it, and a retry
/// a tick, each answered at the next wait; the deadline is cleared as it is
/// answered and set again only by the next refusal. Unarmed — every board
/// whose first head stands or was never owed — the wait is the tick's alone.
pub struct CheckpointSignal {
    state: Mutex<SignalState>,
    cond: Condvar,
}

struct SignalState {
    pending: bool,
    stopped: bool,
    /// The tick's interval.
    ///
    /// It is [`STANDING_INTERVAL`], or the figure the test seam shortened it
    /// to.
    interval: Duration,
    /// When the next tick is due.
    ///
    /// It is set one interval past the moment each tick is answered, and
    /// otherwise moved only by the test seam (`set_tick_interval`).
    tick_due: Instant,
    /// When the owed first head is next tried, or `None` where it is not.
    ///
    /// It is set one period on by each refused first head
    /// (`CheckpointSignal::arm_head_retry`), cleared as the wait answers it
    /// and by the head that ends the debt (`disarm_head_retry`), and
    /// otherwise moved only by the test seam (`set_retry_period`).
    retry_due: Option<Instant>,
    /// The period the next arming waits.
    ///
    /// It starts at `retry_first` and doubles at every arming to
    /// `retry_cap`; the disarm sets it back.
    retry_period: Duration,
    /// The retry's first period.
    ///
    /// It is [`HEAD_RETRY_FIRST`], or the figure the test seam fixed it at.
    retry_first: Duration,
    /// The retry's longest period.
    ///
    /// It is [`HEAD_RETRY_CAP`], or the figure the test seam fixed it at.
    retry_cap: Duration,
    /// The test seam's hold on the retry (`hold_retry`).
    ///
    /// Set, a deadline that passes is answered by no wait, so a suite pins
    /// what a write's turn does with the head owed and no clock racing it.
    #[cfg(any(test, feature = "test-hooks"))]
    retry_held: bool,
}

impl SignalState {
    /// Returns the retry's deadline where one stands and no hold is on it.
    fn retry_deadline(&self) -> Option<Instant> {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.retry_held {
            return None;
        }
        self.retry_due
    }
}

/// What a wait on the [`CheckpointSignal`] ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woken {
    /// The signal was raised: a checkpoint may be due.
    Due,
    /// The standing interval passed with no raise and no stop.
    ///
    /// The thread says the standing line, where a standing state stands.
    Tick,
    /// The head retry's deadline passed: the first head is owed.
    ///
    /// The thread tries the claim's first head under the write path's lock
    /// ([`Commits::retry_the_owed_head`]).
    Retry,
    /// The stop was asked.
    Stop,
}

impl CheckpointSignal {
    fn new() -> CheckpointSignal {
        CheckpointSignal {
            state: Mutex::new(SignalState {
                pending: false,
                stopped: false,
                interval: STANDING_INTERVAL,
                tick_due: Instant::now() + STANDING_INTERVAL,
                retry_due: None,
                retry_period: HEAD_RETRY_FIRST,
                retry_first: HEAD_RETRY_FIRST,
                retry_cap: HEAD_RETRY_CAP,
                #[cfg(any(test, feature = "test-hooks"))]
                retry_held: false,
            }),
            cond: Condvar::new(),
        }
    }

    /// Raises the signal.
    ///
    /// The next wait, or the one in progress, answers [`Woken::Due`], unless
    /// the stop has been asked.
    pub(crate) fn raise(&self) {
        let mut state = self.state.lock();
        state.pending = true;
        self.cond.notify_one();
    }

    /// Waits for a raise, the head retry, the tick or the stop, whichever
    /// comes first.
    ///
    /// The stop outranks the others once asked, a raise outranking a retry
    /// or a tick that is due beside it, and a retry a tick (the outranked
    /// one then answers the next wait). A raise that came before this wait
    /// is answered at once; so is a retry or a tick whose deadline passed
    /// while the thread was busy, since each deadline stands in the state and
    /// no wake moved it. The retry's deadline is cleared as it is answered,
    /// so it is answered once per arming; the timed wait runs to the earlier
    /// of the two deadlines.
    pub fn wait(&self) -> Woken {
        let mut state = self.state.lock();
        loop {
            if state.stopped {
                return Woken::Stop;
            }
            if state.pending {
                state.pending = false;
                return Woken::Due;
            }
            let now = Instant::now();
            let retry_due = state.retry_deadline();
            if retry_due.is_some_and(|due| now >= due) {
                state.retry_due = None;
                return Woken::Retry;
            }
            if now >= state.tick_due {
                state.tick_due = now + state.interval;
                return Woken::Tick;
            }
            let deadline = retry_due.map_or(state.tick_due, |due| due.min(state.tick_due));
            self.cond.wait_until(&mut state, deadline);
        }
    }

    /// Arms the head retry one period from now, and doubles the period.
    ///
    /// It is the head writer's call at every refused first head (`head.rs`,
    /// the claim's head, owed) — the claim's, the open's, a write's turn's or
    /// a retry's own — so each refused try sets the next one period on, the
    /// period doubling to the cap; a parked wait is woken to take the
    /// deadline. One lock, nothing called under it.
    pub(crate) fn arm_head_retry(&self) {
        let mut state = self.state.lock();
        state.retry_due = Some(Instant::now() + state.retry_period);
        state.retry_period = state.retry_period.saturating_mul(2).min(state.retry_cap);
        self.cond.notify_one();
    }

    /// Disarms the head retry and sets its period back to the first.
    ///
    /// It is the head writer's call where the first head stops being owed —
    /// a head landed, or found standing, while it was owed — and nowhere
    /// else, so a healthy board's turns never take this lock. A wait parked
    /// on the deadline wakes at it, finds none and parks to the tick. One
    /// lock, nothing called under it.
    pub(crate) fn disarm_head_retry(&self) {
        let mut state = self.state.lock();
        state.retry_due = None;
        state.retry_period = state.retry_first;
    }

    /// Stops the signal: every wait answers [`Woken::Stop`], now and forever.
    pub fn stop(&self) {
        self.state.lock().stopped = true;
        self.cond.notify_all();
    }

    /// The test seam behind `skepd::Daemon::set_standing_interval_millis`.
    ///
    /// It moves the tick's interval to `interval` and the next tick due one
    /// interval from now, a parked wait woken to take the new deadline — so a
    /// suite drives the standing line in milliseconds. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn set_tick_interval(&self, interval: Duration) {
        let mut state = self.state.lock();
        state.interval = interval;
        state.tick_due = Instant::now() + interval;
        self.cond.notify_all();
    }

    /// The test seam behind `skepd::Daemon::set_head_retry_millis`.
    ///
    /// It fixes the retry's clock at `period` — its first period and its cap
    /// alike, so it no longer doubles — re-times a deadline that stands to
    /// one period from now, and wakes a parked wait to take it: so a suite
    /// drives the retry in milliseconds, or holds it off for as long as it
    /// likes. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn set_retry_period(&self, period: Duration) {
        let mut state = self.state.lock();
        state.retry_first = period;
        state.retry_cap = period;
        state.retry_period = period;
        if state.retry_due.is_some() {
            state.retry_due = Some(Instant::now() + period);
        }
        self.cond.notify_all();
    }

    /// The test seam behind `skepd::Daemon::hold_the_head_retry`.
    ///
    /// It holds the retry for good: a deadline armed, now or later, is
    /// answered by no wait — it stands until the head that ends the debt
    /// disarms it — so a suite pins what a write's turn does with the head
    /// owed and no clock racing it. No release. Not a stable API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn hold_retry(&self) {
        self.state.lock().retry_held = true;
    }

    /// The test seam behind `skepd::Daemon::head_retry_armed`.
    ///
    /// It answers whether a retry deadline stands, held or not. Not a stable
    /// API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn retry_armed(&self) -> bool {
        self.state.lock().retry_due.is_some()
    }

    /// The test seam's read of the period the next arming waits.
    ///
    /// The unit suite reads the doubling off it with no wait. Not a stable
    /// API.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn retry_period(&self) -> Duration {
        self.state.lock().retry_period
    }

    /// Returns whether the stop has been asked.
    ///
    /// It is what the thread reads between two checkpoints of one servicing,
    /// so a run in flight is let finish and no further one begins.
    pub fn is_stopped(&self) -> bool {
        self.state.lock().stopped
    }
}

// ── the commit stream (wire v4) ──────────────────────────────────────────

/// The last announced position and the shutdown flag, under one mutex.
///
/// One condvar rides beside them. Every committing write announces the
/// position it committed — every commit rides [`Commits::commit_recorded`],
/// which announces behind the record it made, so no head advance can be
/// missed; each subscriber blocks in [`CommitStream::next`] with the
/// keepalive interval as its wait bound. Shutdown broadcasts on the same
/// condvar, which is what makes closing open streams immediate rather than a
/// poll away.
struct CommitStream {
    state: Mutex<StreamState>,
    cond: Condvar,
}

struct StreamState {
    announced: Seq,
    shutdown: bool,
}

/// What a subscriber does next.
#[derive(Debug)]
pub enum StreamStep {
    /// A position past the subscriber's last-sent one was announced.
    Commit(Seq),
    /// Nothing moved for one keepalive interval.
    Keepalive,
    /// The daemon is stopping; end the stream.
    Shutdown,
}

impl CommitStream {
    /// Returns a stream whose first announced position is `announced`.
    ///
    /// [`Commits::open`] passes the head the feed's open has just reached —
    /// covered, or the last of a region pending for the walk behind the
    /// listener — the base case.
    fn at(announced: Seq) -> CommitStream {
        CommitStream {
            state: Mutex::new(StreamState { announced, shutdown: false }),
            cond: Condvar::new(),
        }
    }

    fn announce(&self, seq: Seq) {
        let mut state = self.state.lock();
        if seq > state.announced {
            state.announced = seq;
            self.cond.notify_all();
        }
    }

    fn shutdown(&self) {
        self.state.lock().shutdown = true;
        self.cond.notify_all();
    }

    /// Returns the position last announced.
    fn announced(&self) -> Seq {
        self.state.lock().announced
    }

    /// Blocks until the stream has a next step for the subscriber.
    ///
    /// That is when the announced position passes `last`, the daemon stops,
    /// or the keepalive interval elapses — whichever comes first. Returning
    /// the last announced position (not a queue of commits) is the
    /// coalescing: a burst of commits between wakes is one step.
    fn next(&self, last: Seq) -> StreamStep {
        let deadline = Instant::now() + KEEPALIVE_INTERVAL;
        let mut state = self.state.lock();
        loop {
            if state.shutdown {
                return StreamStep::Shutdown;
            }
            if state.announced > last {
                return StreamStep::Commit(state.announced);
            }
            if self.cond.wait_until(&mut state, deadline).timed_out() {
                return StreamStep::Keepalive;
            }
        }
    }
}

#[cfg(test)]
mod tests;
