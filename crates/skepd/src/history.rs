//! The history surface: the journal read as of a committed position (wire v3).
//!
//! It holds the whole obligation on one card: the budget every historical
//! answer spends, the throwaway kernel a historical world is read through,
//! the `as_of` stamping that makes the answer say which position it is
//! *of*, and the commit chain's value there (`/chain?at`), which spends the
//! same budget and loads the same base, folding none.
//!
//! The mechanism is the engine's bounded replay (`Engine::world_at`): a base
//! plus the journal's fold above it, per call, with no answer kept. The base
//! is a retained checkpoint's root the kernel holds in memory, where one
//! stands at or below the position, and the replay then costs its fold's
//! delta; or one read from disk or genesis, a whole second copy of the world.
//! Either is core-bound work, and the worst case a whole second world, so
//! [`History`] admits at most [`MAX_CONCURRENT_RECONSTRUCTIONS`] at once and
//! refuses the surplus outright ([`Unavailable::Busy`]) rather than queueing
//! — a worker parked behind a replay is a worker lost to live traffic, and a
//! reconstructed world left resident is memory nothing else accounts for.
//! The permit therefore spans the whole answer, not the engine call alone:
//! a detached `World` competes with the live one for no CPU and for up to a
//! full copy of its memory, so the budget bounds live reconstructions rather
//! than concurrent replays.
//!
//! One answer is longer than one call: an image read in pages. Each page is
//! a request of its own, and a page of one past state rebuilt per request
//! would rebuild that state once a page. So a paged read's world is kept
//! between its pages (`KeptRead`), with the permit that licenses it: the
//! read is one reconstruction and holds one permit from its first page to
//! its last, and the pool still bounds the reconstructed worlds resident —
//! a kept world is a permit held. A read nobody continues is let go
//! ([`KEPT_READ_IDLE`]; [`History::read_at`] states both ways), so a permit
//! is never held by one.
//!
//! [`Unavailable`] says why an answer cannot be given without knowing what
//! an HTTP status is; `server/reply.rs`'s `refuse_unavailable` is the one
//! mapping onto the wire's transport errors.
//!
//! The budget is a [`Permits`] pool — `skep_util::permits`, the daemon's one
//! permit mechanism, whose other instances are the class-scan, write, fetch
//! and upload pools — and beside it the pool's edge pair (`operations.md`
//! §1.1 m12; §4 row 27): an [`EdgeTracker`] the one door tells of every
//! refusal and admission, which answers the edge crossed — the first refusal
//! of an episode, the admission a hold-down past its last — and queues it
//! for the daemon's classed door, this module holding none
//! (`skep_core::limits::EDGE_HOLD_DOWN`'s card).

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[cfg(feature = "observe")]
use skep_engine::dump::WorldDump;
use skep_address::Address;
use skep_engine::{Engine, EngineStores, HistoryError, World};
use skep_febe::{GoOn, Op, OperationSurface, Request, Response, SessionId};
use skep_kernel::{CheckpointPolicy, Durability, Kernel, KernelConfig, SaltSource, Seq, Snapshot};
use skep_namespace::PrincipalId;
#[cfg(any(test, feature = "test-hooks"))]
use skep_util::permits::Permit;
use skep_util::permits::{edge_clock_now, EdgeTracker, OwnedPermit, Permits};

use skep_core::limits::EDGE_HOLD_DOWN;

/// The concurrent historical reconstructions allowed at once.
///
/// A reconstruction is `Engine::world_at` behind `/op-at` and `/dump?at`,
/// and the chain read behind `/chain?at` spends a permit of this pool for
/// the span of its call. Each is per call, with no answer kept, and each
/// stands on a base: a retained checkpoint's root the kernel holds in
/// memory, where one stands at or below the position and its file still
/// carries the header it was held against — cloned, sharing the root's
/// structure, so the fold costs its delta — or one it reads from disk, the
/// newest retained checkpoint at or below the position read whole,
/// deserialized and seeded, or genesis, which stands in below the oldest
/// retained checkpoint while the journal reaches it. Either way it reads
/// every journal segment above the base to the journal's end, and holds the
/// records between the base and the position before the fold begins
/// (`Kernel::world_at`'s cost card). A reconstruction folds them and leaves
/// that second world resident for as long as its answer is being built; the
/// chain read drops it unfolded (`Kernel::chain_at`'s card). So a permit's
/// peak is at most one whole world — a base from disk or genesis — and a
/// window's records whichever route holds it, and the pool's is two of each
/// beside the live world: the two permits bound that worst case, and the CPU
/// of the scan and the fold. Two keeps history panes serviceable without
/// letting core-bound replay occupy the worker pool or letting reconstructed
/// worlds accumulate one per worker.
///
/// A paged read's kept world is one of the two for as long as it is kept:
/// the permit is held with it, so the peak stands as stated and at most two
/// readers hold a kept world each.
pub(crate) const MAX_CONCURRENT_RECONSTRUCTIONS: usize = 2;

/// How long a kept read may stand with no page asked of it.
///
/// A paged read's reconstruction is kept between its pages, with its permit
/// ([`History::read_at`]). A reader between two pages is one round trip
/// away: a page is at most 4,096 runs, about 200 KB of JSON. Ten seconds is
/// far past any such round trip, and no longer than the whole read it
/// reclaims a permit from can itself take — one reconstruction of a
/// position a checkpoint cadence above its base ran 11 s on a small world.
/// Past it the read is taken for abandoned: the next historical question
/// lets its world and its permit go before it asks the pool, so a reader
/// that stopped — a client gone, an early stop — refuses no one for longer.
/// A reader slower than this loses nothing but the reconstruction: its
/// continuation is answered from a fresh one, the same page.
///
/// Judged on the edge clock (`skep_util::permits::edge_clock_now`), the
/// daemon's one seam for a duration, and only when a historical question
/// arrives: this module runs no thread, so on a board no one asks history
/// of, an abandoned read's world stays resident, within the pool's bound.
pub(crate) const KEPT_READ_IDLE: Duration = Duration::from_secs(10);

/// Why a historical answer is unavailable.
///
/// It is the daemon's momentary saturation, or the journal's own verdict on
/// the position. Deliberately free of HTTP: what a caller is owed for each
/// is a wire decision.
#[derive(Debug)]
pub(crate) enum Unavailable {
    /// Every reconstruction permit is in use.
    ///
    /// The position may be perfectly good. Retryable, and the only variant
    /// that is.
    ///
    /// **Precedence.** The permit is taken before the journal is consulted,
    /// so this precedes every [`HistoryError`] — including M2's own published
    /// refusal order. A `Busy` answer therefore says nothing about whether
    /// `at` is a good position: a request naming one long past the head is
    /// told to retry, and only a retry that finds a free permit learns
    /// otherwise.
    Busy,
    /// The bounded replay or the chain read refused the position.
    ///
    /// It is beyond the head, not a position (M2's `NotABoundary` — a number
    /// inside a multi-record commit), reclaimed, or the journal is
    /// unreadable. M2 fixes the order among these; [`Unavailable::Busy`] sits
    /// ahead of all of them.
    Journal(HistoryError),
}

impl Unavailable {
    /// Returns the journal's damage, where this refusal is one.
    ///
    /// Damage is at-rest corruption, or an I/O failure reading the journal
    /// other than `NotFound`, which the kernel answers for a segment a
    /// concurrent reclamation removed between its listing and its read, and
    /// which a retry clears. It is what a history read meets in a segment the
    /// write path never reads back, and what the next start's open reads and
    /// may refuse on (RUNBOOK §2). The saturation is no damage, nor is any
    /// verdict on the position asked: beyond the head, between two commits,
    /// reclaimed, no journal.
    pub(crate) fn journal_damage(&self) -> Option<&HistoryError> {
        let Unavailable::Journal(e) = self else { return None };
        let damage = match e {
            HistoryError::Corruption { .. } => true,
            HistoryError::Io(io) => io.kind() != std::io::ErrorKind::NotFound,
            HistoryError::BeyondHead { .. }
            | HistoryError::NotABoundary { .. }
            | HistoryError::Reclaimed { .. }
            | HistoryError::Unjournaled => false,
        };
        damage.then_some(e)
    }
}

/// Which paged read a page belongs to.
///
/// It is the position read, the reader, the document named and whether its
/// own arrangement was asked: a page of another position, another reader or
/// another document is another read, and never answered from this one's
/// world.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PagedRead {
    /// The position the read is as of.
    at: Seq,
    /// The reader: the presented session's principal, `None` the guest.
    principal: Option<PrincipalId>,
    /// The document the frame names.
    doc: Address,
    /// Whether the frame asks the document's own arrangement.
    own: bool,
}

impl PagedRead {
    /// Returns the paged read `op` is a page of at `at`, and its go-on.
    ///
    /// `Some` for the one read that answers in pages, `image`: the read, and
    /// the continuation the frame carries — `None` on a first page. `None`
    /// for every other op, which is one answer and one reconstruction.
    fn of(at: Seq, principal: Option<PrincipalId>, op: &Op) -> Option<(PagedRead, Option<&GoOn>)> {
        let Op::Image { d, own, cur, .. } = op else { return None };
        Some((PagedRead { at, principal, doc: d.clone(), own: *own }, cur.as_ref()))
    }
}

/// One paged read's reconstruction, kept between its pages.
struct KeptRead {
    /// The read it is kept for.
    read: PagedRead,
    /// The go-on its last page handed back: the `cur` its next page sends.
    next: GoOn,
    /// The world as of the read's position.
    world: World,
    /// The permit that licenses the world, held for as long as it is kept.
    ///
    /// Declared after the world, so a drop lets the world go first and the
    /// slot second: the pool never counts free a slot whose world stands.
    permit: OwnedPermit,
    /// The edge clock's reading when its last page was answered.
    last_page: Instant,
}

/// Renders the read and its go-on, never the world.
impl fmt::Debug for KeptRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeptRead")
            .field("read", &self.read)
            .field("next", &self.next)
            .field("last_page", &self.last_page)
            .finish_non_exhaustive()
    }
}

/// The history surface: the budget, and the three questions asked of it.
///
/// They are a read as of a position ([`History::read_at`]), the world's dump
/// there (`History::dump_at`, observe builds), and the chain's value there
/// ([`History::chain_at`]).
#[derive(Debug)]
pub(crate) struct History {
    /// The reconstruction budget, shared with the permits kept reads hold.
    permits: Arc<Permits>,
    /// The pool's edge pair (m12).
    ///
    /// It is the memory of the episode that stands, if one does, and the
    /// edges the one door crossed and has not yet handed the daemon
    /// ([`History::edge`]).
    edge: EdgeTracker,
    /// The paged reads kept between their pages, each holding one permit.
    ///
    /// At most [`MAX_CONCURRENT_RECONSTRUCTIONS`], a kept read being a
    /// permit held. Locked for a lookup, a removal or a push alone: never
    /// across a reconstruction or a read, and never while a world is
    /// dropped.
    kept: Mutex<Vec<KeptRead>>,
}

impl History {
    pub fn new() -> History {
        History {
            permits: Arc::new(Permits::new(MAX_CONCURRENT_RECONSTRUCTIONS)),
            edge: EdgeTracker::new(EDGE_HOLD_DOWN),
            kept: Mutex::new(Vec::new()),
        }
    }

    /// Takes a permit through the budget's one door.
    ///
    /// Every historical question passes through it *before* it examines
    /// `at`. That order is what puts `Busy` ahead of every journal verdict
    /// ([`Unavailable::Busy`]'s card states what that costs a caller), so it
    /// is written here once rather than by each question that spends a
    /// permit.
    ///
    /// **The edge pair's one site (m12).** The tracker is told of the refusal
    /// or the admission at the edge clock's instant, and the edge it answers
    /// — the first refusal of an episode, the first admission a hold-down
    /// past its last refusal — is queued for the daemon, which says it
    /// through its classed door once the request that crossed it is routed,
    /// before its reply is written, in the pool's words (`the history pool
    /// is saturated` / `has room again`).
    /// The test hook (`History::try_hold_permit`) takes its permits beside
    /// this door and crosses no edge: what a suite holds is the pool, not a
    /// request.
    ///
    /// **Abandoned reads first.** A kept read idle for [`KEPT_READ_IDLE`]
    /// is let go here, ahead of the pool, so the question at the door is
    /// never refused for a permit a read nobody continues still held. A
    /// page that joins its kept read asks no permit and does not come this
    /// way.
    ///
    /// The permit owns its hold on the pool, so a paged read can keep it
    /// with its world past this call.
    ///
    /// # Errors
    ///
    /// [`Unavailable::Busy`] when every permit is in use.
    fn admit(&self) -> Result<OwnedPermit, Unavailable> {
        let now = edge_clock_now();
        self.let_go_of_idle_reads(now);
        let permit = self.permits.try_acquire_owned();
        self.edge.queue(match &permit {
            Some(_) => self.edge.admitted(now),
            None => self.edge.refused(now),
        });
        permit.ok_or(Unavailable::Busy)
    }

    /// Returns the pool's edge tracker, for the daemon to drain.
    ///
    /// It holds the edges the one door crossed since the last drain, in
    /// order.
    pub(crate) fn edge(&self) -> &EdgeTracker {
        &self.edge
    }

    /// Reconstructs the world as of `at`, with the permit that licenses it.
    ///
    /// The guard is handed back rather than dropped here, so the budget
    /// bounds *live* reconstructed worlds and not merely concurrent replays:
    /// a detached world competes with the live one for no CPU and for up to
    /// a full copy of its memory — a whole one where its base came from disk
    /// or genesis, its fold's delta where it stood on a base the kernel
    /// holds — so a permit released at the engine call would leave up to one
    /// world resident per worker against a budget of
    /// [`MAX_CONCURRENT_RECONSTRUCTIONS`]. The permit therefore spans the
    /// read (or the dump) the world was reconstructed for, which is the
    /// same trade [`MAX_CONCURRENT_RECONSTRUCTIONS`] already makes for the
    /// replay: two slow historical answers make a third `Busy`.
    ///
    /// The world handed back carries its identity slice as of `at`
    /// (AUTH-6.20: the slice riding in the reconstructed World), folded by
    /// the same replay that built the rest of it.
    ///
    /// # Errors
    ///
    /// Admitted through [`History::admit`], so [`Unavailable::Busy`]
    /// precedes every journal verdict about `at`; the replay's own refusal
    /// is [`Unavailable::Journal`]. A position no retained checkpoint at or
    /// below it can stand in for — every one refused at its decode, its
    /// identity slice's among the causes, the journal below reclaimed — is
    /// refused whole as `Reclaimed` (AUTH-2.87), never served without its
    /// table. A position below the oldest retained checkpoint is served
    /// where the journal still reaches it — every such position where the
    /// start keeps the journal whole (`--reclaim-journal never`) — by the
    /// fold from genesis through the kept journal, under the same permit as
    /// any other.
    pub(crate) fn reconstruct(
        &self,
        engine: &Engine,
        at: Seq,
    ) -> Result<(OwnedPermit, World), Unavailable> {
        let permit = self.admit()?;
        let world = engine.world_at(at).map_err(Unavailable::Journal)?;
        Ok((permit, world))
    }

    /// Takes the kept read `read`'s page `cur` continues, out of the list.
    ///
    /// A continuation joins the kept read of its own read whose last page
    /// handed back the go-on it carries, whole: the position, the reader,
    /// the document, the arrangement asked and the go-on all agree, or
    /// nothing is taken. A first page — no `cur` — joins none, and lets go
    /// of every kept read of the same read: its reader has begun that read
    /// again, so the one it left is nobody's.
    fn take_kept(&self, read: &PagedRead, cur: Option<&GoOn>) -> Option<KeptRead> {
        let mut kept = self.kept();
        let Some(cur) = cur else {
            let left: Vec<KeptRead> = kept.extract_if(.., |k| k.read == *read).collect();
            // The worlds are dropped with the lock released.
            drop(kept);
            drop(left);
            return None;
        };
        let place = kept.iter().position(|k| k.read == *read && k.next == *cur)?;
        Some(kept.swap_remove(place))
    }

    /// Keeps `read` for its next page, unless one is kept at the same page.
    ///
    /// Two requests that sent one continuation — a reader's repeat while
    /// the first was in flight — each rebuilt the position; one world is
    /// kept and the other let go with its permit.
    fn keep(&self, read: KeptRead) {
        let mut kept = self.kept();
        if kept.iter().any(|k| k.read == read.read && k.next == read.next) {
            drop(kept);
            return;
        }
        kept.push(read);
    }

    /// Lets go of every kept read idle for [`KEPT_READ_IDLE`] at `now`.
    fn let_go_of_idle_reads(&self, now: Instant) {
        let idle: Vec<KeptRead> = self
            .kept()
            .extract_if(.., |k| now.saturating_duration_since(k.last_page) >= KEPT_READ_IDLE)
            .collect();
        drop(idle);
    }

    /// The kept reads, poisoned or not: nothing under the lock is left
    /// half-done by an unwind — a removal, a push — and a read kept or let
    /// go fails no answer.
    fn kept(&self) -> MutexGuard<'_, Vec<KeptRead>> {
        self.kept.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns the `WorldDump` of the world as of `at`, at the reader's class.
    ///
    /// It is the same bounded replay [`History::read_at`] answers from,
    /// rendered by the engine that reconstructed it through the per-class
    /// post-filter, exactly as the live `/dump` is. `/dump`'s two arms
    /// therefore each simply ask a collaborator for a filtered dump.
    ///
    /// **The two-world shape**, as [`History::read_at`] has it (PUB-6.48).
    /// The *state* dumped is the N-world's — its content, arrangements, links
    /// and its as-of-N publication slice — and the *predicate* it is filtered
    /// through is `readable`, which the route closes over the one head
    /// snapshot it took at admission, so a grant committed after `at` opens
    /// a draft's sections at `/dump?at=N` exactly as it satisfies a read
    /// there. Left to the N-world's own sets, a draft minted after `at`
    /// would be absent from them and dump as published (PUB-7.5's fail-open
    /// sign).
    ///
    /// The permit is held across the render, which is where this route's
    /// peak sits: the dump is a second whole-world materialization beside
    /// the world it renders.
    ///
    /// # Errors
    ///
    /// [`History::reconstruct`]'s: [`Unavailable::Busy`] ahead of every
    /// journal verdict about `at`, then the replay's [`Unavailable::Journal`].
    #[cfg(feature = "observe")]
    pub fn dump_at(
        &self,
        engine: &Engine,
        at: Seq,
        readable: impl Fn(&Address) -> bool,
    ) -> Result<WorldDump, Unavailable> {
        let (_permit, world) = self.reconstruct(engine, at)?;
        Ok(engine.dump_of_visible(&world, &readable))
    }

    /// Answers one already-classified read frame as of `at`.
    ///
    /// It reconstructs the world, runs the frame against a throwaway M10 over
    /// it, and stamps the position the answer is *of*. The world comes from
    /// [`History::reconstruct`] here and nowhere else, which is what
    /// discharges [`execute_read_on`]'s precondition on it — and the permit
    /// that call hands back is held across the read, so the world is
    /// accounted for as long as it is resident.
    ///
    /// **The reader, not the guest** (PUB-8.13, PUB-6.48). `principal` is the
    /// presented session's resolved principal (`None` = guest), and `head` is
    /// the one head snapshot the route took at admission — the read predicate
    /// for the N-world's answer is `readable()` against the head's exception
    /// set and grant set, never the N-world's: a grant committed after `at`
    /// satisfies a read at `at`. The caller has already run the doc-argument
    /// consult against that same snapshot ahead of the reconstruction
    /// (PUB-6.49) — for a doc-metadata list, its check one entry a document,
    /// a list every document of which it refused never reaching here; what
    /// runs here is the rest of the read surface — the per-run masks, the
    /// result-set filter, and that list's every entry judged again, the
    /// N-world's registration behind the head's verdict — through the same
    /// predicate.
    ///
    /// **A paged read is one reconstruction.** An `image` answered a short
    /// page keeps the world it was answered from, and the permit, for the
    /// continuation: the page that sends that page's go-on back, of the
    /// same document at the same position by the same reader, is answered
    /// from the kept world and asks the pool nothing, so it is never
    /// refused `Busy`. Each page is stamped the position asked, and is the
    /// page a fresh reconstruction answers, the world being that position's
    /// either way; the predicate is each request's own, the head's as it
    /// then stands. The world and the permit are let go when the read ends
    /// — a page that names no rest, or a refusal — and when it is
    /// abandoned: the same reader beginning that read again from its first
    /// page, or no page asked of it for [`KEPT_READ_IDLE`]
    /// ([`History::admit`]). A continuation that joins no kept read — of
    /// another position, another document, another reader, a go-on no kept
    /// read handed back, or one let go — is a first reconstruction of its
    /// own, as every other answer is.
    ///
    /// # Errors
    ///
    /// [`History::reconstruct`]'s, for every read but a page that joins its
    /// kept read: [`Unavailable::Busy`] ahead of every journal verdict about
    /// `at`, then the replay's [`Unavailable::Journal`].
    pub fn read_at(
        &self,
        engine: &Engine,
        at: Seq,
        frame: Request,
        principal: Option<PrincipalId>,
        head: &Snapshot<World>,
    ) -> Result<Response, Unavailable> {
        let Some((read, cur)) = PagedRead::of(at, principal, &frame.op) else {
            let (_permit, world) = self.reconstruct(engine, at)?;
            let mut resp = execute_read_on(world, frame, principal, head.world());
            stamp_as_of(&mut resp, at);
            return Ok(resp);
        };
        let (permit, world) = match self.take_kept(&read, cur) {
            Some(kept) => (kept.permit, kept.world),
            None => self.reconstruct(engine, at)?,
        };
        // One root clone: the world may be kept for the page after this one.
        let mut resp = execute_read_on(world.clone(), frame, principal, head.world());
        stamp_as_of(&mut resp, at);
        if let Response::ImagePage { next, .. } = &resp {
            let last_page = edge_clock_now();
            self.keep(KeptRead { read, next: next.clone(), world, permit, last_page });
        }
        Ok(resp)
    }

    /// Returns the commit chain's value as of `at`, for `GET /chain?at=N`.
    ///
    /// It is the kernel's own recomputation off its journal
    /// (`Kernel::chain_at`), under this pool's permit: the kernel selects the
    /// base — a root it holds, cloned, or one it loads, read whole,
    /// deserialized and seeded, its body hash being the door every byte it
    /// decodes passes — collects the records above it to `at` and reads every
    /// segment to the journal's end (the corrupt-run sweep and the chain's
    /// verification), exactly as a reconstruction does, and drops the world
    /// unfolded. So its cost and its peak are a reconstruction's minus the
    /// fold — at most one whole world and a window's records for the span of
    /// the call — and the permit spans the call alone and returns with
    /// it. A pool of its own would be lighter by the fold alone and would add
    /// its permits' worlds to this pool's peak, so sharing this one keeps the
    /// bound the wire promises for historical work, and the memory it costs,
    /// one number.
    ///
    /// # Errors
    ///
    /// Admitted through [`History::admit`], as a reconstruction is, so
    /// [`Unavailable::Busy`] comes first; the kernel's own refusal is
    /// [`Unavailable::Journal`].
    pub(crate) fn chain_at(&self, engine: &Engine, at: Seq) -> Result<[u8; 32], Unavailable> {
        let _permit = self.admit()?;
        engine.kernel().chain_at(at).map_err(Unavailable::Journal)
    }

    /// Holds one permit exactly as an in-flight reconstruction does.
    ///
    /// **Test hook** (the `fuzz_support` standing: not a stable API). It
    /// answers `None` when all [`MAX_CONCURRENT_RECONSTRUCTIONS`] are taken.
    /// Real reconstructions finish in milliseconds, so the integration tests
    /// pin the counter through this instead of racing the engine.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use = "a permit dropped at once holds nothing"]
    pub fn try_hold_permit(&self) -> Option<Permit<'_>> {
        self.permits.try_acquire()
    }
}

/// Runs one already-classified read frame against a historical world.
///
/// It is a throwaway in-memory M2 kernel rooted at that world, a throwaway
/// M10 over it, one `execute`. All the read semantics stay M10's and the
/// stores' — the daemon only assembles. The session is the reader's own
/// principal, or M10's guest ([`SessionId::GUEST`]) when the request
/// presented none: the read predicate resolves off it.
///
/// **Precondition.** `frame.op` is a read, and it is the *route* that
/// establishes it — `crate::server::Daemon::post_op_at` refuses a write
/// frame `400 write_at_history` before this is reached. Because the reader
/// is the presented principal rather than the guest, that refusal is, in a
/// release build, the only thing between a misclassified write and this
/// throwaway store: under a live session a write frame would execute here,
/// against a kernel that is dropped when this returns, and answer the
/// caller an acknowledgment for a write that did not happen, carrying a
/// position that names nothing ([`stamp_as_of`] leaves acks alone). The
/// route's own guard asks M10's read/write partition directly
/// (`Op::is_read`), which `skep_core::commits::write_meta` restates at 19
/// writes of 52 — the enum's variant count, which moves with `Op` and which
/// the codec suite's op-name table is held to — and warns can drift; so the
/// assert below is what makes this premise loud for the reader auditing
/// exactly that drift.
///
/// **The two-world shape** (PUB-6.48, PUB-6.61). The *content* answered is
/// the N-world's, the *predicate* it is answered through is the head's. The
/// throwaway front door is given M10's `ReadPredicate` closed over `head` —
/// the world of the one snapshot the route took at admission — so
/// `readable()` is evaluated against the head's exception set and grant set
/// for every per-run mask and every result-set filter of this read, and a
/// grant committed after `at` satisfies a read at `at`. Left to its own
/// world, the front door would read the N-world's sets: a document minted
/// after `at` is absent from them and so reads as published (the fail-open
/// sign, PUB-7.5), and every masking decision would turn on state the
/// reader may not hold today.
///
/// **Precondition.** `world` is one `Engine::world_at` produced — the
/// precondition [`detached_kernel`] states, which the bounded replay
/// discharges: it stands on a root the kernel holds, whose hints the live
/// fold or the open's seed made, or seeds a base it reads from disk or
/// genesis through `rebuild_derived`, and maintains the derived hints across
/// the fold.
///
/// The two worlds differ *by type* in the signature below — the content is
/// moved in, the mask is borrowed — so the transposition that would answer
/// the head's content through the N-world's sets, inverting both halves of
/// the shape above at once, does not compile.
///
/// The `Stores<World>` factory is the engine's [`EngineStores`], over this
/// throwaway kernel rather than the live one: which store driver fills which
/// slot is assembly knowledge, and the daemon holds none of it. The `Arc` is
/// one allocation against a whole-world replay; `head` is one root clone,
/// taken inside because the predicate's closure owns its captures.
///
/// # Panics
///
/// Panics in a debug build if `frame.op` is not a read: the assert that
/// makes the first precondition loud.
fn execute_read_on(
    world: World,
    frame: Request,
    principal: Option<PrincipalId>,
    head: &World,
) -> Response {
    debug_assert!(frame.op.is_read(), "the history surface runs read frames alone");
    let kernel = detached_kernel(world);
    // The predicate's closure is boxed behind M10's `ReadPredicate`, so it
    // owns its captures: one root clone, made here so the two worlds differ
    // by type at the signature above and the swap this card warns about
    // cannot compile.
    let head = head.clone();
    let febe = OperationSurface::new(
        Box::new(EngineStores::new(Arc::new(kernel))),
        std::num::NonZeroUsize::MIN,
    )
    .with_read_predicate(move |p: Option<PrincipalId>, doc: &Address| head.readable(p, doc));
    let session = match principal {
        Some(p) => febe.open_session(p),
        None => SessionId::GUEST,
    };
    febe.execute(session, frame)
}

/// Opens a throwaway M2 kernel rooted at `world`.
///
/// It runs in memory, with no journal, no recovery, and nothing it answers
/// outliving it — the one door this crate opens a second kernel through,
/// for the history surface, reading a reconstructed world
/// ([`execute_read_on`]). Dropped, it takes every transaction it ever ran
/// with it.
///
/// **Precondition.** `world` carries true derived hints — a live snapshot's
/// root, or one `Engine::world_at` produced. That is what discharges
/// `Durability::InMemory`'s genesis obligation: this mode does not load, so
/// `WorldState::rebuild_derived` never runs on the root, and the world is
/// read through whatever hints it arrives with. The live kernel maintains
/// them across every commit, and the bounded replay stands on a root the
/// live kernel maintained, or seeds a base it reads from disk or genesis
/// through `rebuild_derived`, and maintains them across the fold. A world
/// assembled any other way would be read through stale hints, and nothing
/// about the answer would look wrong.
///
/// # Panics
///
/// Panics if the in-memory open fails, which it cannot: it runs no
/// recovery.
fn detached_kernel(world: World) -> Kernel<World> {
    let cfg = KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        // The daemon's own source, for the record: a detached kernel frames
        // no marker and draws no salt. The salts of a reconstructed world's
        // history were read off the journal's markers by the replay that
        // built it, never regenerated — a reconstruction under any source is
        // the same reconstruction.
        salt: SaltSource::Os,
    };
    Kernel::open(cfg, world).expect("in-memory open runs no recovery and cannot fail")
}

/// Stamps the requested position as the answer's `as_of`.
///
/// The throwaway kernel is rooted at the historical world with its own seq
/// at 0, so M10's snapshot-seq stamping — correct live — must be overwritten
/// with the position the answer is *of*. Which shapes carry an `as_of` is
/// M10's classification, asked through `Response::as_of_mut` rather than
/// restated here: every read shape is stamped, writes cannot reach here,
/// and rejections carry no `as_of` at history exactly as they carry none
/// live.
fn stamp_as_of(resp: &mut Response, at: Seq) {
    if let Some(as_of) = resp.as_of_mut() {
        *as_of = at;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use super::*;

    /// Checks that the reconstruction permits' counter is exact.
    ///
    /// [`MAX_CONCURRENT_RECONSTRUCTIONS`] acquires succeed, the next fails,
    /// and a drop returns exactly one slot.
    #[test]
    fn reconstruction_permits_account_exactly() {
        let permits = Permits::new(MAX_CONCURRENT_RECONSTRUCTIONS);
        let first = permits.try_acquire().expect("permit 1 of 2");
        let second = permits.try_acquire().expect("permit 2 of 2");
        assert!(
            permits.try_acquire().is_none(),
            "the cap is exactly {MAX_CONCURRENT_RECONSTRUCTIONS} reconstructions"
        );
        drop(first);
        let third = permits.try_acquire().expect("a dropped permit reopens its slot");
        assert!(permits.try_acquire().is_none(), "still exactly one slot came back");
        drop(second);
        drop(third);
        let a = permits.try_acquire().expect("all slots return");
        let b = permits.try_acquire().expect("all slots return");
        drop((a, b));
    }

    /// Checks that real threads never hold more permits than the budget.
    ///
    /// Under real threads, at most [`MAX_CONCURRENT_RECONSTRUCTIONS`]
    /// holders exist at any instant — the invariant is asserted inside the
    /// hold, so any overshoot fails loudly regardless of scheduling.
    #[test]
    fn reconstruction_permits_bound_concurrent_holders() {
        let permits = Permits::new(MAX_CONCURRENT_RECONSTRUCTIONS);
        let holding = AtomicUsize::new(0);
        let granted = AtomicUsize::new(0);
        thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..200 {
                        let Some(permit) = permits.try_acquire() else { continue };
                        let holders = holding.fetch_add(1, Ordering::AcqRel) + 1;
                        assert!(
                            holders <= MAX_CONCURRENT_RECONSTRUCTIONS,
                            "{holders} concurrent holders exceeds the budget of \
                             {MAX_CONCURRENT_RECONSTRUCTIONS}"
                        );
                        granted.fetch_add(1, Ordering::Relaxed);
                        std::hint::spin_loop();
                        holding.fetch_sub(1, Ordering::AcqRel);
                        drop(permit);
                    }
                });
            }
        });
        assert!(granted.load(Ordering::Relaxed) > 0, "some acquires must have succeeded");
    }

    /// Checks that `History`'s budget is the permits' budget.
    ///
    /// Exhausting it through its test hook leaves the next hold `None`, and
    /// releasing the held permits returns them to the budget.
    #[test]
    fn history_hands_out_exactly_the_reconstruction_budget() {
        let history = History::new();
        let held: Vec<_> = (0..MAX_CONCURRENT_RECONSTRUCTIONS)
            .map(|_| history.try_hold_permit().expect("a permit"))
            .collect();
        assert!(
            history.try_hold_permit().is_none(),
            "the budget is exactly {MAX_CONCURRENT_RECONSTRUCTIONS} reconstructions"
        );
        drop(held);
        assert!(history.try_hold_permit().is_some(), "released permits return to the budget");
    }

    /// Checks that `Busy` precedes the journal's verdict for every question.
    ///
    /// [`History::admit`] stands ahead of every question that spends a
    /// permit: with the budget exhausted, the reconstruction and the chain
    /// read both answer `Busy` for a position the journal refuses on its own
    /// — an in-memory kernel keeps no journal, so any position is
    /// `Unjournaled` — and once a permit returns, the same question reaches
    /// that verdict. A question that consulted the journal first would answer
    /// the journal's verdict under saturation, the order the one door exists
    /// to prevent.
    #[test]
    fn busy_precedes_the_journals_verdict_for_every_question() {
        let engine = Engine::open(KernelConfig {
            durability: Durability::InMemory,
            checkpoint: CheckpointPolicy::Manual,
            salt: SaltSource::Seeded(0),
        })
        .expect("in-memory genesis cannot fail");
        let history = History::new();
        let at = Seq(1_000);
        let held: Vec<_> = (0..MAX_CONCURRENT_RECONSTRUCTIONS)
            .map(|_| history.try_hold_permit().expect("a permit"))
            .collect();
        assert!(
            matches!(history.reconstruct(&engine, at), Err(Unavailable::Busy)),
            "a saturated reconstruction is Busy before the journal is asked"
        );
        assert!(
            matches!(history.chain_at(&engine, at), Err(Unavailable::Busy)),
            "a saturated chain read is Busy before the journal is asked"
        );
        drop(held);
        assert!(
            matches!(
                history.reconstruct(&engine, at),
                Err(Unavailable::Journal(HistoryError::Unjournaled))
            ),
            "admitted, the reconstruction meets the journal's own verdict"
        );
        assert!(
            matches!(
                history.chain_at(&engine, at),
                Err(Unavailable::Journal(HistoryError::Unjournaled))
            ),
            "admitted, the chain read meets the journal's own verdict"
        );
    }

    /// Checks which page joins a kept read, and what lets one go.
    ///
    /// A continuation joins the read kept for its own position, reader,
    /// document, arrangement and go-on, and no other; a first page joins
    /// none and lets go of its own read's; and a read idle for
    /// [`KEPT_READ_IDLE`] is let go, its permit with it.
    #[test]
    fn a_page_joins_its_own_kept_read_and_an_idle_one_is_let_go() {
        let history = History::new();
        let d = |n: u32| {
            let tumbler = skep_address::Tumbler::new([1, 0, 1, 0, n].map(Into::into));
            skep_address::validate(tumbler.expect("nonempty")).expect("a document address")
        };
        let read = PagedRead { at: Seq(7), principal: Some(PrincipalId(1)), doc: d(1), own: false };
        let next = GoOn { at: 4097u32.into(), surface: d(1), arranged_at: Some(Seq(5)) };
        let now = Instant::now();
        let keep = || {
            let permit = history.permits.try_acquire_owned().expect("a permit");
            let (read, next, world) = (read.clone(), next.clone(), World::genesis());
            history.keep(KeptRead { read, next, world, permit, last_page: now });
        };
        keep();
        for other in [
            PagedRead { at: Seq(8), ..read.clone() },
            PagedRead { principal: None, ..read.clone() },
            PagedRead { doc: d(2), ..read.clone() },
            PagedRead { own: true, ..read.clone() },
        ] {
            assert!(history.take_kept(&other, Some(&next)).is_none(), "{other:?}: another read");
        }
        let later = GoOn { at: 8193u32.into(), ..next.clone() };
        assert!(history.take_kept(&read, Some(&later)).is_none(), "a go-on no page handed back");
        assert_eq!(history.kept().len(), 1, "kept through them all");
        assert!(history.take_kept(&read, Some(&next)).is_some(), "its own continuation");
        keep();
        assert!(history.take_kept(&read, None).is_none() && history.kept().is_empty(), "let go");
        keep();
        history.let_go_of_idle_reads(now + KEPT_READ_IDLE - Duration::from_millis(1));
        assert_eq!(history.kept().len(), 1, "short of the bound it stands, a permit held");
        history.let_go_of_idle_reads(now + KEPT_READ_IDLE);
        let free: Vec<_> = std::iter::from_fn(|| history.try_hold_permit()).collect();
        assert_eq!((history.kept().len(), free.len()), (0, MAX_CONCURRENT_RECONSTRUCTIONS));
    }

    /// Checks which refusals are the journal's damage (RUNBOOK §2).
    ///
    /// At-rest corruption is, and so is an I/O failure reading the journal,
    /// save `NotFound` — the segment a concurrent reclamation removed, which
    /// a retry clears. The saturation is not, nor is any verdict on the
    /// position asked.
    #[test]
    fn corruption_and_every_io_failure_but_a_removed_segment_are_the_journals_damage() {
        let journal = Unavailable::Journal;
        for damage in [
            journal(HistoryError::Corruption { at: Seq(9), cause: None }),
            journal(HistoryError::Io(std::io::Error::other("seg-3.wal: read: EIO"))),
        ] {
            assert!(damage.journal_damage().is_some(), "{damage:?}");
        }
        for refusal in [
            Unavailable::Busy,
            journal(HistoryError::Io(std::io::Error::from(std::io::ErrorKind::NotFound))),
            journal(HistoryError::BeyondHead { head: Seq(3) }),
            journal(HistoryError::NotABoundary { nearest: Seq(2) }),
            journal(HistoryError::Reclaimed { floor: Some(Seq(1)), cause: None }),
            journal(HistoryError::Unjournaled),
        ] {
            assert!(refusal.journal_damage().is_none(), "{refusal:?}");
        }
    }
}
