//! The feed consumer, one per board.
//!
//! `client.md` §4e.2, §4e.3 and `search.md` §4, §5.1, §5.4, §5.5, §5.6 draw
//! it: [`Consumer`] owns the feeder's lock, the two indexes — the board's
//! published index and one supplement per mounted principal — the document
//! index's two parts beside them, the per-range records, and one read-write
//! lock around the engines, under which "the feed thread writes and the
//! bridge's search thread reads" (§5.6): `prepare` outside it, `merge` under
//! its write side, `compacted` under the read side then `install` under the
//! write side ahead of a compacting save, `save` and every query under the
//! read side.
//!
//! **The poll** ([`Consumer::poll`]): "`/changes` carries no text and no span
//! … so every content change costs one read of the changed document …
//! coalesced to one read per changed document per poll" (§4e.2). The
//! `/health` pair is read before the drain; the published index's range is
//! drained from its cursor as a guest — every document a plain page names
//! is published and is read token-free at guest class — and each mounted
//! supplement's ranges with the session's token over `drafts=true`, read at
//! the principal's class; the distinct documents a page names are read once
//! each — the drafts face passing over what is published: a version, an
//! account's home named beside its mailbox, and each public document that a
//! publication's or a landing's row names beside a draft — `retrieve_v`
//! over the extent `span_set` answers, in parts past
//! [`MAX_DELIVERY_ITEMS`] and in smaller ones where the board refuses a part
//! for its size, asking for no whole value's bytes (CLIENT-2864), an edition
//! at its pinned member (the latest trunk
//! member a row named, a publication's, a landing's or any other,
//! `moved_head`, or the `head` one
//! `doc_metadata` of the document answers where the feed names none,
//! §2.4), a draft in sequence, a straddled draft's join held pending until
//! the next page settles it (§2.1); each document lands as its read
//! returns, so a page holds one unit at a time, and a unit whose extent or
//! resident charge would pass the ceiling is refused before it is read
//! whole, the refusal counted in the state's `seen` (§7.4); a bare row
//! whose `op` is `null`, `publish` or none this client knows is counted
//! against its range; a
//! range's `held` advances only behind a whole page — every document indexed
//! or its refusal recorded (`withheld`, `too_many_items`,
//! `answer_too_large`, `unit_past_the_ceiling`), the newest reason of a
//! document standing — while a transport error, or a board that does not know
//! the read, holds it (CLIENT-1758, CLIENT-2865) — and is
//! fixed as the `/health` pair where the poll drained to `more: false`, by
//! `GET /chain?at=<position>` alone at a save no draining poll fenced (§5.1);
//! the newest `H.k` the feed delivered is kept as the header's head record,
//! off the read made of `H` at every `key: "system"` `publish` row (§5.4);
//! the discovery reads — the principal-keyed grant query and
//! `universal_grants` — run beside each poll and feed widen (§4e.3).
//!
//! **The save** comes every [`SAVE_EVERY_UNITS`] changed units or
//! [`SAVE_EVERY`] and at close — interim pins, `search.md` §7.1 —
//! compacting first where `compaction_due`, by the directory's rename. No
//! read the consumer makes carries a query term, and the reads are driven
//! by the board's commits, the open, the session's triggers and the
//! person's own acts, never by what the person reads or searches (§4e.2's
//! host-log sentence).
//!
//! **At open** ([`Consumer::open`]): an unclaimed board has no `H.1` and no
//! index (`State::None`); the feeder's lock held by another process mounts
//! nothing while it is held (`State::Busy`, §5.6), and every poll and every
//! widening tries the mount again — where the lock is held still, one
//! local `flock` and no read, the board term read once — so the index
//! mounts at the first call after the other process lets it go; then the
//! aside check — a CRC-valid file naming another board, or a file naming
//! another principal's class, is moved aside under its own chain — and the
//! resume: `GET /chain?at=<held>` per saved pair, the saved `H.k` re-read
//! byte-equal where the answer is `history_reclaimed`, `Resume::judge` the
//! verdict — `Equal` resumes, `FromTheFloor` keeps the file and re-fixes
//! each range at the floor, the three divergences move the file aside with
//! its pair and build fresh, `history_busy` retries a bounded wait and is
//! left pending for the next poll past it, a supplement's as the published
//! index's — and the newer-skep dispositions as `LoadError` answers them, a
//! migrated index, which `Index::migrated_from` names, marked dirty for its
//! save (§5.4).
//!
//! **The triggers** (§4e.3): [`Consumer::widen`] at a session open and a
//! principal switch, and the poll's discovery reads at a discovered grant —
//! the ranges the principal's prefix, its ancestors' and each grant's, each
//! from its own `held` or, where new, from the start of the feed or the floor
//! the file records; [`Consumer::narrow`] at
//! close, death and switch-away — the supplement unmounted, its file kept;
//! revocation no operation (R90). A widening the mount cannot take yet — an
//! unclaimed board, a lock another process holds — keeps the session, its
//! supplement pending its open, and the live mount takes it over: the poll
//! makes each pending supplement's widening, a death there landing in
//! [`Poll::died`], and a narrowing drops the session first.
//!
//! **The person's acts** (§5.5): [`Consumer::reindex`], the refresh — each
//! range's feed read again from the lowest position the board still answers,
//! then every unit the pair holds that the walk did not read, by
//! `keys_by_range`, each at its own class, nothing dropped — and
//! [`Consumer::forget`], offered by the shell off [`Consumer::orphans`]
//! alone: the walk upward from `principal_prefix(n)`, a `key_set` read at
//! each account until one holds a set, judged at its terminus. The loop's
//! input is [`events`], the `/events` stream's commit
//! positions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use skep_address::{Address, Level, Nat};
use skep_identity::Fingerprint;
use skep_search::header;
use skep_search::{
    moved_head, Chain, ChainAnswer, ChainAt, Class, GapKind, Grant, GrantKind, HeadRecord, Header,
    Index, IndexError, Item, Kind, LoadError, Prefix, Prepared, RangeRecord, Refusal, Resume, Unit,
    UnitKey, CEILING_BYTES,
};

use crate::address::{doc_1_of, mailbox_of, parent_account, parse_address, within_principal_depth};
use crate::board::answers::{self, answer_too_large, Delivered, SlotStarts};
use crate::board::parts::{cut, positions, read_parts};
use crate::board::{frames, Answer, Board, ChainAtAnswer, ChangesAnswer, ChangesPage, ChangesQuery, KeySetAnswer, ListFault, Rejection, Token, HEAD_DOCUMENT};
use crate::derive::too_deep;
use crate::dial::{Method, RequestHead};
use crate::halt::Halt;
use crate::share::{open_to_all, Ended, Missed, ToAll};

use super::bridge::{SessionRef, Who};
use super::directory::{BoardDir, SearchDir};
use super::places::{account_of, bare_document, node_of, PlaceRecord, Places};
use super::state::{Facts, Lost, Newer, Part, Range, State, ANSWER_TOO_LARGE, PAST_THE_CEILING};

/// The save's cadence in changed units (`client.md` §4e.2; `search.md` §7.1).
///
/// The pin: "every 64 changed units or 30 seconds and at the shell's exit
/// (interim pins)".
pub const SAVE_EVERY_UNITS: usize = 64;

/// The save's cadence in time (the same pin).
pub const SAVE_EVERY: Duration = Duration::from_secs(30);

/// The delivery budget in positions one `retrieve_v` is bounded by.
///
/// A document past it is read in parts (`search.md` §2.1). The number is
/// the frames' one mirror of the board's.
pub use crate::board::frames::MAX_DELIVERY_ITEMS;

/// The grants class type address.
///
/// It is the principal-keyed discovery read's `ty`, at its one home,
/// `board::frames`, which the `share` module names too.
pub use crate::board::frames::T_GRANT;

/// The resume's bounded wait on `history_busy`: this many retries.
///
/// Each comes after [`RESUME_RETRY_WAIT`], before the resume is left
/// pending.
pub(super) const RESUME_RETRIES: usize = 10;

/// The wait between the resume's retries.
const RESUME_RETRY_WAIT: Duration = Duration::from_millis(100);

/// The operations whose bare row is not counted as a change not placed.
///
/// They are those that the board still tells of a row that lost its record,
/// but for `publish` (wire.md §The change feed, Bare entries). Every other bare
/// row is counted (CLIENT-1756): one that names no operation, as a landing's
/// that lost its record does (CHANGE-SETS-1394), and one whose operation this
/// client does not know, which may have changed any document's words.
const BARE_AND_NOT_COUNTED: [&str; 5] = ["delegate", "make_link", "nullify", "stage", "version"];

/// The reason recorded for a part that delivers past the span it asked.
///
/// It is recorded for no delivery at all too — the shell's own word.
const NOT_A_DELIVERY: &str = "not_a_delivery";

/// The reason recorded for a board's refusal off the wire's spelling.
const UNRECOGNIZED_REFUSAL: &str = "unrecognized_refusal";

/// The longest refusal recorded as the board spelled it.
const REFUSAL_BOUND: usize = 64;

/// The wait before the `/events` stream is dialed again after an attempt.
///
/// The attempt is a stream that ended, or a connect the board refused.
const RECONNECT_WAIT: Duration = Duration::from_millis(250);

/// The longest line the `/events` stream reads (wire.md §The commit stream).
///
/// An event is its position alone, at most 47 bytes, and 8 KiB is the bound
/// the wire puts on a feed row; a line past it ends the stream as a close
/// does.
pub(crate) const EVENT_LINE_BOUND: u64 = 8 * 1024;

/// The silence past which the `/events` stream is dead.
///
/// wire.md §The commit stream: "After 15 seconds of silence the daemon
/// writes the comment line `:ka` … Treat a stream silent well past that as
/// dead, and reconnect"; the bound is two keepalive intervals with no line.
pub(crate) const SILENCE_BOUND: Duration = Duration::from_secs(30);

/// The consumer, one per board (the module doc).
///
/// Every method but `close` takes `&self`: the mutating ones — `poll`,
/// `widen`, `narrow`, `reindex`, `forget`, `save` — serialize on one feed
/// mutex, the one writer, and may be called from the shell's feed thread;
/// `search`, `places`, `state` and `counts` read under the engines' read
/// side from any thread.
pub struct Consumer<'b> {
    board: &'b Board,
    dir: SearchDir,
    /// The one writer: the feed thread's calls run one at a time.
    feed: Mutex<()>,
    /// The read-write lock around the engines (`search.md` §5.6).
    pub(super) mount: RwLock<Mount>,
}

/// What the consumer has mounted.
///
/// A mount that is not live keeps the sessions widened while it was not,
/// each a supplement pending its open, and passes them to the live mount
/// that follows it.
pub(super) enum Mount {
    /// The board has no `H.1`: no directory, no index.
    Unclaimed(BTreeMap<u64, Supplement>),
    /// Another process holds the feeder's lock.
    Busy(BTreeMap<u64, Supplement>),
    /// The board's directory, locked, with its engines.
    Live(Live),
}

impl Mount {
    /// Returns whether the board's directory is mounted.
    fn is_live(&self) -> bool {
        matches!(self, Mount::Live(_))
    }

    /// Returns the supplements the mount holds, by principal.
    ///
    /// They are a live mount's, or the sessions a mount that is not live
    /// keeps.
    fn supplements_mut(&mut self) -> &mut BTreeMap<u64, Supplement> {
        match self {
            Mount::Unclaimed(kept) | Mount::Busy(kept) => kept,
            Mount::Live(live) => &mut live.supplements,
        }
    }
}

/// The live mount: the directory, the lock, the engines.
///
/// Beside them it holds the board's chain and the node's prefix.
pub(super) struct Live {
    dir: BoardDir,
    chain: Chain,
    /// The feeder's advisory lock, held for the consumer's life.
    _lock: File,
    /// The node's prefix — the whole board's range, for the refreshes.
    node: Prefix,
    /// Whether the board refused the last content read as a frame it does not
    /// know. It is the board's, whichever index's read met it.
    older_board: bool,
    pub(super) published: Slot,
    pub(super) supplements: BTreeMap<u64, Supplement>,
}

/// One index's slot.
///
/// It is faced as a newer skep's, pending its open — a resume
/// `history_busy` left pending, or a supplement not opened yet — or live.
pub(super) enum Slot {
    Faced(Newer),
    Pending,
    Engine(Engine),
}

/// One live index with everything the consumer keeps beside it.
pub(super) struct Engine {
    class: Class,
    name: String,
    places_name: String,
    pub(super) index: Index,
    pub(super) header: Header,
    pub(super) places: Places,
    /// Per range, the fetch fence: the last page's `last`.
    ///
    /// It is in memory; the durable position is the record's `held`.
    cursors: Vec<u64>,
    /// Drafts read in parts across a commit.
    ///
    /// They are held until the next page settles them (`search.md` §2.1).
    pending: Vec<PendingJoin>,
    /// The head members, document → `D.k`, for the published engine.
    ///
    /// A supplement's maps each draft to its own address.
    heads: BTreeMap<Address, Address>,
    building: Option<u64>,
    /// The person's refresh reading the ranges again, while it runs.
    walk: Option<Walk>,
    widening: Option<Range>,
    resumed: Option<(u64, ChainAt)>,
    lost: Option<Lost>,
    aside: bool,
    /// Units changed since the last save.
    changed: usize,
    /// Anything to save since the last save.
    dirty: bool,
    last_save: Instant,
}

/// What a refresh's walk of the ranges has met so far ([`Consumer::reindex`]).
///
/// It is kept apart from the records until the refresh ends: while it stands,
/// no page moves a range's `held` or its count of changes not placed, so a
/// refresh cut short, or a process that dies in one, leaves both as they
/// stood and passes nothing over.
struct Walk {
    /// Per range, the changes the walk could not place: the rows whose
    /// documents do not all read. A row that names no document is not among
    /// them, since it will never name one.
    unread: Vec<u64>,
    /// Whether a row that the walk read names no document: a version that such
    /// a row made is on no row, so the board is asked for each newest one
    /// ([`Consumer::newer_heads`]).
    nameless: bool,
    /// Per range, whether its feed was read to the end.
    ended: Vec<bool>,
    /// The documents read again so far, a refused one among them.
    read: BTreeSet<Address>,
    /// The engine's cursors as they stood before the walk.
    cursors: Vec<u64>,
    /// Its build as it stood before the walk.
    building: Option<u64>,
}

/// A draft's join read in parts across a commit.
///
/// The next page's rows install or discard it (`search.md` §2.1).
struct PendingJoin {
    range: usize,
    doc: Address,
    prepared: Prepared,
    first: u64,
    last: u64,
}

/// One mounted principal's supplement.
///
/// It carries its slot, its session's token and account, its honored set
/// (`search.md` §3.1's inputs) and the grant-typed links it has read.
pub(super) struct Supplement {
    pub(super) slot: Slot,
    token: Token,
    account: Address,
    /// The prefixes the discovery reads currently honor, with their grants.
    ///
    /// Each of the two kinds is the last set its own read answered: a read
    /// that fails leaves it ([`Consumer::discover`]). The set lives with the
    /// mount alone, so where the first read after a start fails there is none
    /// to keep, and none is honored until one answers.
    pub(super) honored: Vec<Honored>,
    /// The kinds of grant whose read was answered whole since the mount.
    ///
    /// Of any other kind it is not known which of the grants in the index's
    /// file still stand, so none of them is said to have ended.
    answered: Vec<GrantKind>,
    /// Every grant-typed link naming the principal, by address.
    ///
    /// They are the ones the discovery read has read — a link is immutable,
    /// so one read each. One that did not read is not among them, and is
    /// asked for again at the next discovery.
    links: BTreeMap<String, GrantLink>,
}

impl Supplement {
    /// Returns a session's supplement pending its open.
    ///
    /// The widening that follows opens it: at once on a live mount, at the
    /// poll that mounts on one that is not.
    fn pending(token: Token, account: Address) -> Supplement {
        Supplement { slot: Slot::Pending, token, account, honored: Vec::new(), answered: Vec::new(), links: BTreeMap::new() }
    }

    /// Returns the prefixes under which nothing is said to have ended, over the
    /// index's `ranges`: each that the discovery reads honor, and each that a
    /// grant opened of a kind whose read was not answered yet.
    ///
    /// An index opened again holds the ranges of the grants of its last run,
    /// and the honored set begins empty: a first read that fails would
    /// otherwise tell the reader that every one of those had been taken back
    /// (SP-14).
    pub(super) fn not_ended(&self, ranges: &[RangeRecord]) -> Vec<Prefix> {
        let not_known = ranges.iter().filter(|range| range.grant.as_ref().is_some_and(|grant| !self.answered.contains(&grant.kind))).filter_map(|range| range.under.clone());
        self.honored.iter().map(|honored| honored.prefix.clone()).chain(not_known).map(Prefix::new).collect()
    }
}

/// One honored prefix and the grant that opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Honored {
    pub(super) prefix: Address,
    pub(super) grant: Grant,
}

/// Returns whether `halt` is of a request that the board never answered: the
/// connection was not made, broke, or ran past its bound.
///
/// A refusal, an answer longer than the client reads and one that is none of
/// the wire's are answers: the same request would get the same again, so a poll
/// that ended there would never get past it (CLIENT-2912).
fn is_unanswered(halt: &Halt) -> bool {
    matches!(halt, Halt::Dial(fault) if !fault.answered())
}

/// What the discovery read of the named grants came to.
enum Discovery {
    /// The board answered.
    Answered(Value),
    /// The board refused it, or its answer is longer than the client reads or
    /// is none of the wire's.
    Failed,
    /// The session met the death signal.
    Closed,
}

/// What a grant-typed link naming the principal is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GrantLink {
    /// A grant over `prefix` by `issuer`.
    Grant { prefix: Address, issuer: Address },
    /// A revocation of the grant at `of`.
    Revocation { of: String },
    /// Neither — a record the fold admits for nothing.
    Other,
}

/// Which index a drain feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Face {
    Published,
    Supplement(u64),
}

/// What one poll did (the shell's event input beside the state).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Poll {
    /// The pages fetched.
    pub pages: usize,
    /// The documents read — one read each.
    pub documents: usize,
    /// The principals whose session met the death signal on a read.
    ///
    /// Each is unmounted, the shell's `session-died` arm to face.
    pub died: Vec<u64>,
}

/// A supplement no key the store holds can open (`search.md` §5.5).
///
/// It is the forget offer's input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Orphan {
    /// The supplement's principal.
    pub principal: u64,
    /// `principal_prefix(n)`, where the board still knows the principal.
    pub account: Option<String>,
}

/// The plan for one page: what to read, what the rows said.
struct Plan {
    reads: Vec<ReadPlan>,
    /// The rows that name no document, their testimony lost.
    lost: u64,
    /// The rows whose documents do not all read.
    unread: u64,
    /// Whether any row names no document, one that is not counted among them.
    nameless: bool,
    head_rows: Vec<Address>,
    head_moves: Vec<(Address, Address)>,
    /// Pending joins settled by this page: installed, or discarded.
    install: Vec<usize>,
    discard: Vec<usize>,
}

/// One document to read.
struct ReadPlan {
    doc: Address,
    member: Option<Address>,
    kind: Kind,
    /// The document's own `doc_metadata` is to be read first: an edition's for
    /// its trunk's head member, a draft's for whether it is a draft at all
    /// ([`Consumer::is_public`]).
    probe: bool,
}

/// What a document's read answered.
enum Fetched {
    Unit { prepared: Prepared, member: Option<Address>, kind: Kind, first: u64, last: u64, parts: u64 },
    Refused(String),
    /// The board refused the frame of the read itself: it says nothing of the
    /// document, and is kept beside none (CLIENT-2865).
    OlderBoard,
    Closed,
}

/// Why a part of a document's content was not answered.
enum PartFault {
    Halt(Halt),
    Closed,
}

/// How a read of a document's content ended, where it was not read whole:
/// the poll's halt, or what [`Fetched`] answers in the unit's place.
enum ContentEnd {
    Halt(Box<Halt>),
    Refused(String),
    OlderBoard,
    Closed,
}

/// What a content read ends as where a part of it failed.
///
/// An answer past the dialer's cap, met only at one position, is a refusal of
/// the document as the board's own is (CLIENT-1757): it is as long at the next
/// poll. Any other fault of the dial passes, and is the poll's.
impl From<ListFault<PartFault>> for ContentEnd {
    fn from(fault: ListFault<PartFault>) -> ContentEnd {
        match fault {
            ListFault::Read(PartFault::Closed) => ContentEnd::Closed,
            ListFault::Read(PartFault::Halt(halt)) if answer_too_large(&halt) => ContentEnd::Refused(ANSWER_TOO_LARGE.to_string()),
            ListFault::Read(PartFault::Halt(halt)) => ContentEnd::Halt(Box::new(halt)),
            ListFault::Refused { rejection, .. } if of_the_frame(&rejection) => ContentEnd::OlderBoard,
            ListFault::Refused { rejection, .. } => ContentEnd::Refused(refusal_reason(rejection.key())),
            ListFault::Shape { .. } => ContentEnd::Refused(NOT_A_DELIVERY.to_string()),
        }
    }
}

/// Returns whether a content read's refusal is of its frame: the board does
/// not know what the read asks, so it runs an older skep.
///
/// Every read of a document's content carries a member an older board has not
/// heard of, and a board answers a frame it cannot parse `malformed` under
/// the op `unparseable` (wire.md §Rejections).
fn of_the_frame(rejection: &Rejection) -> bool {
    rejection.code() == "malformed" && rejection.op() == Some("unparseable")
}

/// What a drain ended with.
enum Drained {
    Done,
    Closed,
}

/// Returns the face of an I/O fault the index directory met at `what`.
///
/// The file or directory it met it at rides beside the words, never in
/// them (§4b.3).
fn io_halt(what: &str, path: &std::path::Path, e: io::Error) -> Halt {
    Halt::face_at(
        path,
        format!("the search index's {what} failed: {e}"),
        "the index directory could not be read or written",
        "check the data directory's permissions and free space",
    )
}

fn zero_chain() -> Chain {
    Chain::from_bytes([0; 32])
}

impl<'b> Consumer<'b> {
    /// Opens the consumer over `board` and `dir` (the module doc).
    ///
    /// The board term is read for the directory's key, the lock taken, and
    /// the aside check and the resume run over the published index. An
    /// unclaimed board mounts nothing and answers `State::None`; a held lock
    /// mounts nothing and answers `State::Busy` until a poll or a widening
    /// finds it free (`search.md` §5.6).
    ///
    /// # Errors
    ///
    /// The board term's read; an I/O fault creating the directory, taking
    /// the lock, reading the index file or moving it aside, faced; the
    /// resume's `/chain` and head reads; an index file whose reader fails
    /// before any byte is judged, faced.
    ///
    /// # Panics
    ///
    /// Panics if the head document's pinned address does not parse or lies
    /// under no node; it does, so neither `expect` fires.
    pub fn open(board: &'b Board, dir: SearchDir) -> Result<Consumer<'b>, Halt> {
        let consumer = Consumer { board, dir, feed: Mutex::new(()), mount: RwLock::new(Mount::Unclaimed(BTreeMap::new())) };
        consumer.mount()?;
        Ok(consumer)
    }

    /// Returns the search directory.
    pub fn dir(&self) -> &SearchDir {
        &self.dir
    }

    /// Returns the board's directory, where the board has one.
    ///
    /// # Panics
    ///
    /// Panics where the engines' lock is poisoned.
    pub fn board_dir(&self) -> Option<BoardDir> {
        match &*self.mount.read().expect("the engines' lock") {
            Mount::Live(live) => Some(live.dir.clone()),
            _ => None,
        }
    }

    /// Returns whether `principal`'s supplement is mounted.
    ///
    /// # Panics
    ///
    /// Panics where the engines' lock is poisoned.
    pub fn mounted(&self, principal: u64) -> bool {
        match &*self.mount.read().expect("the engines' lock") {
            Mount::Live(live) => live.supplements.contains_key(&principal),
            _ => false,
        }
    }

    /// Mounts the board's directory where the mount is not live yet.
    ///
    /// An unclaimed board stays `Unclaimed`; a lock another process holds
    /// leaves the mount `Busy`, to be tried again at the next call; a lock
    /// taken mounts the directory with its published index open (the module
    /// doc's open). The sessions the mount kept pass to the live one, each
    /// supplement still pending its open.
    ///
    /// # Errors
    ///
    /// As [`Consumer::open`]'s.
    ///
    /// # Panics
    ///
    /// As [`Consumer::open`]'s, and where the engines' lock is poisoned.
    fn mount(&self) -> Result<(), Halt> {
        if self.read().is_live() {
            return Ok(());
        }
        let Some(term) = self.board.board_term()? else { return Ok(()) };
        let chain = Chain::from_bytes(term.chain);
        let dir = self.dir.board(&chain);
        dir.ensure().map_err(|e| io_halt("directory", dir.path(), e))?;
        let Some(lock) = dir.try_lock().map_err(|e| io_halt("lock", dir.path(), e))? else {
            let mut mount = self.write();
            let kept = std::mem::take(mount.supplements_mut());
            *mount = Mount::Busy(kept);
            return Ok(());
        };
        let head = parse_address(HEAD_DOCUMENT).expect("the head document's address");
        let node = Prefix::new(node_of(&head).expect("the head document lies under a node"));
        let published = self.open_slot(&dir, &chain, Class::Guest, &BoardDir::published_name(), &BoardDir::published_places_name())?;
        let mut mount = self.write();
        let supplements = std::mem::take(mount.supplements_mut());
        *mount = Mount::Live(Live { dir, chain, _lock: lock, node, older_board: false, published, supplements });
        Ok(())
    }

    /// Opens one index file into a slot.
    ///
    /// Absent → fresh; loaded → the aside check and the resume; faced,
    /// damaged or misplaced as `LoadError` answers.
    ///
    /// # Errors
    ///
    /// An I/O fault reading the file or moving it aside, faced; the resume's
    /// halts; an index file whose reader fails before any byte is judged,
    /// faced.
    fn open_slot(&self, dir: &BoardDir, chain: &Chain, class: Class, name: &str, places_name: &str) -> Result<Slot, Halt> {
        let path = dir.file(name);
        let bytes = match fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(io_halt("read", &path, e)),
        };
        let mut aside = false;
        let mut lost = None;
        let mut resumed = None;
        let mut loaded = None;
        if let Some(bytes) = bytes {
            match Index::load(&mut &bytes[..], class) {
                Ok((index, mut header)) => {
                    if header.board != *chain {
                        // A misplaced file: another board's holding, CRC-valid.
                        self.set_aside(dir, name, places_name, &header.board)?;
                        aside = true;
                    } else {
                        match self.resume(&mut header)? {
                            Resumed::Cursors(cursors, from_floor) => {
                                resumed = from_floor;
                                loaded = Some((index, header, cursors));
                            }
                            Resumed::Aside(saved) => {
                                self.set_aside(dir, name, places_name, &header.board)?;
                                lost = Some(Lost::Diverged { held: saved });
                            }
                            Resumed::Pending => return Ok(Slot::Pending),
                        }
                    }
                }
                Err(LoadError::NewerVersion { v }) => return Ok(Slot::Faced(Newer::Version { v })),
                Err(LoadError::NewerTokenizer { revision }) => return Ok(Slot::Faced(Newer::Tokenizer { revision })),
                Err(LoadError::OtherClass { .. }) => {
                    // Another principal's holding, refused before its body:
                    // its own chain off its header line, by the crate's one
                    // parser.
                    let own = first_line(&bytes).and_then(|line| header::parse(line).ok()).map(|p| p.board).unwrap_or(*chain);
                    self.set_aside(dir, name, places_name, &own)?;
                    aside = true;
                }
                Err(LoadError::Damaged { what }) => lost = Some(Lost::Damaged { what }),
                Err(LoadError::UnknownMember { name: member }) => {
                    lost = Some(Lost::Damaged { what: format!("an unknown header member `{member}`") })
                }
                Err(e) => {
                    return Err(Halt::face_at(
                        &path,
                        format!("the search index could not be read: {e}"),
                        "the file's reader failed before any byte was judged",
                        "check the data directory",
                    ))
                }
            }
        }
        let places = match fs::read(dir.file(places_name)) {
            Ok(bytes) if loaded.is_some() => Places::decode(&bytes).unwrap_or_default(),
            _ => Places::new(),
        };
        let (index, header, cursors, building) = match loaded {
            // A migrated index is dirty at once, so it is saved under the
            // running revision and the next load migrates nothing (§5.1).
            Some((index, header, cursors)) => (index, header, cursors, None),
            None => {
                let (index, header) = fresh(class, chain);
                let cursors = header.ranges.iter().map(|r| r.held.position).collect();
                // The published index's first build reads the whole board
                // from the start of the feed, position 0; a fresh
                // supplement's first fetch is a widening, not a build.
                let building = matches!(class, Class::Guest).then_some(0);
                (index, header, cursors, building)
            }
        };
        let dirty = building.is_some() || index.migrated_from().is_some() || resumed.is_some();
        let mut heads = BTreeMap::new();
        for (doc, record) in places.docs() {
            if let Some(member) = &record.member {
                heads.insert(doc.clone(), member.clone());
            }
        }
        Ok(Slot::Engine(Engine {
            class,
            name: name.to_string(),
            places_name: places_name.to_string(),
            index,
            header,
            places,
            cursors,
            pending: Vec::new(),
            heads,
            building,
            walk: None,
            widening: None,
            resumed,
            lost,
            aside,
            changed: 0,
            dirty,
            last_save: Instant::now(),
        }))
    }

    /// Moves the index file and its places part aside.
    ///
    /// They go under the file's own chain.
    ///
    /// # Errors
    ///
    /// An I/O fault moving either aside, faced.
    fn set_aside(&self, dir: &BoardDir, name: &str, places_name: &str, own: &Chain) -> Result<(), Halt> {
        dir.move_aside(name, own).map_err(|e| io_halt("aside", &dir.file(name), e))?;
        if dir.file(places_name).is_file() {
            dir.move_aside(places_name, own).map_err(|e| io_halt("aside", &dir.file(places_name), e))?;
        }
        Ok(())
    }

    /// Resumes a loaded file's ranges (`search.md` §5.4).
    ///
    /// The resume makes one `GET /chain?at` per distinct saved position, the
    /// `H.k` re-read where the answer is `history_reclaimed`, the verdict
    /// `Resume::judge`'s — and one more at the floor for each range resumed
    /// from it, to re-fix the range's pair there.
    ///
    /// # Errors
    ///
    /// A `/chain` read's or the head re-read's halt.
    fn resume(&self, header: &mut Header) -> Result<Resumed, Halt> {
        let mut answers: BTreeMap<u64, ChainAnswer> = BTreeMap::new();
        let mut cursors = Vec::with_capacity(header.ranges.len());
        let mut from_floor = None;
        let mut refixed: Vec<(usize, ChainAt)> = Vec::new();
        for (i, range) in header.ranges.iter().enumerate() {
            let held = range.held;
            let answer = match answers.get(&held.position) {
                Some(a) => *a,
                None => {
                    let a = self.chain_answer(held.position, header.head.as_ref())?;
                    let Some(a) = a else { return Ok(Resumed::Pending) };
                    answers.insert(held.position, a);
                    a
                }
            };
            match Resume::judge(held, header.head.as_ref(), &answer) {
                Resume::Equal => cursors.push(held.position),
                Resume::FromTheFloor { floor } => {
                    let floor = floor.unwrap_or(0);
                    cursors.push(floor);
                    header.floor = Some(header.floor.map_or(floor, |f| f.max(floor)));
                    from_floor.get_or_insert((floor, held));
                    // The chain re-fixed at the floor where it still answers;
                    // else the next draining poll's pair fixes it.
                    if let ChainAtAnswer::Chain { chain, .. } = self.board.chain_at(floor)? {
                        refixed.push((i, ChainAt { position: floor, chain: Chain::from_bytes(chain) }));
                    }
                }
                Resume::Diverged { saved } | Resume::BeyondHead { saved, .. } | Resume::DifferentChain { saved, .. } => {
                    return Ok(Resumed::Aside(saved))
                }
                Resume::Busy => return Ok(Resumed::Pending),
            }
        }
        for (i, held) in refixed {
            header.ranges[i].held = held;
        }
        Ok(Resumed::Cursors(cursors, from_floor))
    }

    /// Reads `GET /chain?at=<position>` as a `ChainAnswer`.
    ///
    /// `history_busy` is retried a bounded wait; `None` where it stayed busy.
    ///
    /// # Errors
    ///
    /// The `/chain` read's or the head re-read's halt.
    fn chain_answer(&self, position: u64, head: Option<&HeadRecord>) -> Result<Option<ChainAnswer>, Halt> {
        for attempt in 0..=RESUME_RETRIES {
            let answer = match self.board.chain_at(position)? {
                ChainAtAnswer::Chain { chain, .. } => ChainAnswer::Chain(Chain::from_bytes(chain)),
                ChainAtAnswer::HistoryReclaimed { floor } => {
                    let reread = match head {
                        Some(record) => self.reread_head(record)?,
                        None => None,
                    };
                    ChainAnswer::Reclaimed { floor, head: reread }
                }
                ChainAtAnswer::BeyondHead { head } => ChainAnswer::BeyondHead { head: head.unwrap_or(0) },
                ChainAtAnswer::NotAPosition { nearest } => ChainAnswer::BeyondHead { head: nearest.unwrap_or(0) },
                ChainAtAnswer::Busy => {
                    if attempt < RESUME_RETRIES {
                        thread::sleep(RESUME_RETRY_WAIT);
                        continue;
                    }
                    return Ok(None);
                }
            };
            return Ok(Some(answer));
        }
        Ok(None)
    }

    /// Re-reads the saved `H.k` as a guest.
    ///
    /// The answer is the pair its record names now, or `None` where the
    /// member is gone or holds no head record.
    ///
    /// # Errors
    ///
    /// The guest read's halt.
    fn reread_head(&self, record: &HeadRecord) -> Result<Option<ChainAt>, Halt> {
        let v = self.board.guest(&frames::retrieve_v(&record.member.to_string(), 1, 1))?;
        Ok(answers::head_pair(&v).map(|(position, chain)| ChainAt { position, chain: Chain::from_bytes(chain) }))
    }

    /// Reads the `/health` pair before a draining poll (`search.md` §5.1).
    ///
    /// # Errors
    ///
    /// The `/health` read's halt; a `/health` with no `chain_head`, as a
    /// response fault.
    fn health_pair(&self) -> Result<ChainAt, Halt> {
        let health = self.board.health()?;
        let chain = health.chain_head().ok_or_else(|| {
            Halt::Dial(crate::dial::DialError::Response("`/health` carried no `chain_head`".into()))
        })?;
        Ok(ChainAt { position: health.log_position(), chain: Chain::from_bytes(chain) })
    }

    /// Polls the feed once (the module doc).
    ///
    /// The poll mounts where the mount is not live — a poll that still finds
    /// it so answers at once, having read nothing where the lock is held —
    /// then opens the published slot where it is pending, reads the
    /// `/health` pair, drains the published range as a guest, widens each
    /// supplement pending its open and, for every other, makes its discovery
    /// reads and drains its ranges with its token, and saves at its cadence.
    ///
    /// # Errors
    ///
    /// A read's halt — the board term at a mount, the `/health` pair, the
    /// feed, a document, a head record, the discovery reads, `/chain` at a
    /// floor or a save; an I/O fault in the index directory, faced. A
    /// session that met the death signal is no error: it lands in
    /// [`Poll::died`].
    ///
    /// # Panics
    ///
    /// Panics where the feed mutex or the engines' lock is poisoned.
    pub fn poll(&self) -> Result<Poll, Halt> {
        let _feed = self.feed.lock().expect("the feed mutex");
        let mut outcome = Poll::default();
        self.mount()?;
        if !self.read().is_live() {
            return Ok(outcome);
        }
        self.open_pending(Face::Published)?;
        let pair = self.health_pair()?;
        self.drain(Face::Published, &pair, &mut outcome, false)?;
        let principals: Vec<u64> = match &*self.read() {
            Mount::Live(live) => live.supplements.keys().copied().collect(),
            _ => Vec::new(),
        };
        for principal in principals {
            let face = Face::Supplement(principal);
            let drained = if self.is_pending(face) {
                self.widen_supplement(principal, &pair, &mut outcome)?
            } else {
                match self.discover(principal)? {
                    Some(honored) => {
                        self.adopt_honored(principal, honored);
                        self.drain(face, &pair, &mut outcome, false)?
                    }
                    None => Drained::Closed,
                }
            };
            if let Drained::Closed = drained {
                self.unmount(principal);
                outcome.died.push(principal);
            }
        }
        self.maybe_save(false)?;
        Ok(outcome)
    }

    /// Returns whether a face's slot is pending its open.
    ///
    /// # Panics
    ///
    /// Panics where the engines' lock is poisoned.
    fn is_pending(&self, face: Face) -> bool {
        match &*self.read() {
            Mount::Live(live) => matches!(Self::slot_of(live, face), Some(Slot::Pending)),
            _ => false,
        }
    }

    /// Opens a face's slot where it is pending (`search.md` §5.4).
    ///
    /// The slot is a resume `history_busy` left pending past its retries, or
    /// a supplement not opened yet; its file is opened afresh, the aside
    /// check and the resume made, and a resume busy again leaves it pending.
    ///
    /// # Errors
    ///
    /// As `open_slot`'s.
    ///
    /// # Panics
    ///
    /// Panics where the engines' lock is poisoned.
    fn open_pending(&self, face: Face) -> Result<(), Halt> {
        let (dir, chain) = match &*self.read() {
            Mount::Live(live) if matches!(Self::slot_of(live, face), Some(Slot::Pending)) => (live.dir.clone(), live.chain),
            _ => return Ok(()),
        };
        let slot = match face {
            Face::Published => self.open_slot(&dir, &chain, Class::Guest, &BoardDir::published_name(), &BoardDir::published_places_name())?,
            Face::Supplement(n) => self.open_slot(&dir, &chain, Class::Principal(n), &BoardDir::supplement_name(n), &BoardDir::supplement_places_name(n))?,
        };
        if let Mount::Live(live) = &mut *self.write() {
            match face {
                Face::Published => live.published = slot,
                Face::Supplement(n) => {
                    if let Some(s) = live.supplements.get_mut(&n) {
                        s.slot = slot;
                    }
                }
            }
        }
        Ok(())
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Mount> {
        self.mount.read().expect("the engines' lock")
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Mount> {
        self.mount.write().expect("the engines' lock")
    }

    /// Returns the slot of a face under a guard, where the face is mounted.
    fn slot_of(live: &Live, face: Face) -> Option<&Slot> {
        match face {
            Face::Published => Some(&live.published),
            Face::Supplement(n) => live.supplements.get(&n).map(|s| &s.slot),
        }
    }

    /// Returns the engine of a face under a guard, where it is live.
    fn engine_of(live: &Live, face: Face) -> Option<&Engine> {
        match face {
            Face::Published => match &live.published {
                Slot::Engine(e) => Some(e),
                _ => None,
            },
            Face::Supplement(n) => match live.supplements.get(&n).map(|s| &s.slot) {
                Some(Slot::Engine(e)) => Some(e),
                _ => None,
            },
        }
    }

    fn engine_of_mut(live: &mut Live, face: Face) -> Option<&mut Engine> {
        match face {
            Face::Published => match &mut live.published {
                Slot::Engine(e) => Some(e),
                _ => None,
            },
            Face::Supplement(n) => match live.supplements.get_mut(&n).map(|s| &mut s.slot) {
                Some(Slot::Engine(e)) => Some(e),
                _ => None,
            },
        }
    }

    /// Drains one face's ranges (the module doc).
    ///
    /// `widening` marks the state while each range fetches.
    ///
    /// # Errors
    ///
    /// A read's halt — the feed, a document, a head record, a recorded
    /// refusal's re-read, `/chain` at a floor or a save; an I/O fault at a
    /// save, faced. The session's death is `Drained::Closed`, no error.
    fn drain(&self, face: Face, pair: &ChainAt, outcome: &mut Poll, widening: bool) -> Result<Drained, Halt> {
        let (token, class, ranges) = {
            let guard = self.read();
            let Mount::Live(live) = &*guard else { return Ok(Drained::Done) };
            let Some(engine) = Self::engine_of(live, face) else { return Ok(Drained::Done) };
            let token = match face {
                Face::Published => None,
                Face::Supplement(n) => live.supplements.get(&n).map(|s| s.token.clone()),
            };
            let ranges: Vec<(Option<Address>, u64)> =
                engine.header.ranges.iter().zip(&engine.cursors).map(|(r, c)| (r.under.clone(), *c)).collect();
            (token, engine.class, ranges)
        };
        let drafts = matches!(face, Face::Supplement(_));
        let walking = self.read_live(face, |e| e.walk.is_some()).unwrap_or(false);
        // The coalescing across this drain's ranges (§4e.2: "one read per
        // changed document per poll"): a document read on one range's page
        // is not read again for another range's row at or below that read's
        // position — a sub-account's draft lies under its ancestor's range
        // too.
        let mut recent: BTreeMap<Address, u64> = BTreeMap::new();
        for (i, (under, mut cursor)) in ranges.into_iter().enumerate() {
            if widening {
                self.with_engine(face, |e| e.widening = Some(Range::of(under.as_ref())));
                // The recorded refusals retried at the next widening of a
                // range that covers them (`search.md` §4).
                match self.retry_refusals(face, i, token.as_ref(), class)? {
                    Fetched::Closed => return Ok(Drained::Closed),
                    Fetched::OlderBoard => return Ok(self.held_at_an_older_board(face)),
                    Fetched::Unit { .. } | Fetched::Refused(_) => {}
                }
            }
            let mut limit: Option<u64> = None;
            let mut reclaimed = false;
            let mut fenced = true;
            let under_text = under.as_ref().map(ToString::to_string);
            loop {
                let query = ChangesQuery { since: cursor, under: under_text.as_deref(), drafts, limit };
                match self.board.changes(token.as_ref(), &query)? {
                    ChangesAnswer::Page(page) => {
                        outcome.pages += 1;
                        let mut plan = self.plan(face, i, &page, &recent);
                        self.settle_page(face, &mut plan);
                        // Each document lands as its read returns, so a page
                        // holds one unit at a time and a read that fails
                        // keeps what the reads before it landed; the cursor
                        // and `held` still move behind the whole page alone.
                        for read in &plan.reads {
                            if read.kind == Kind::Draft && read.probe && self.is_public(&read.doc)? {
                                continue;
                            }
                            let fetched = self.read_document(token.as_ref(), class, read)?;
                            match &fetched {
                                Fetched::Closed => return Ok(Drained::Closed),
                                Fetched::OlderBoard => return Ok(self.held_at_an_older_board(face)),
                                Fetched::Unit { last, .. } => {
                                    recent.insert(read.doc.clone(), *last);
                                }
                                // A walk reads the feed from its start, so a
                                // refused document's older rows are passed
                                // over: the read was made past every commit
                                // of the pair's.
                                Fetched::Refused(_) if walking => {
                                    recent.insert(read.doc.clone(), pair.position);
                                }
                                Fetched::Refused(_) => {}
                            }
                            outcome.documents += 1;
                            self.land_read(face, i, read, fetched);
                        }
                        let mut head_records = Vec::new();
                        for member in &plan.head_rows {
                            let v = self.board.guest(&frames::retrieve_v(&member.to_string(), 1, 1))?;
                            if let Some((position, chain)) = answers::head_pair(&v) {
                                head_records.push(HeadRecord { member: member.clone(), at: ChainAt { position, chain: Chain::from_bytes(chain) } });
                            }
                        }
                        self.close_page(face, i, &page, &plan, head_records);
                        cursor = page.last;
                        if !page.more {
                            break;
                        }
                        self.maybe_save(false)?;
                    }
                    ChangesAnswer::HistoryReclaimed { floor } => {
                        let floor = floor.unwrap_or(pair.position);
                        let refixed = match self.board.chain_at(floor)? {
                            ChainAtAnswer::Chain { chain, .. } => Some(ChainAt { position: floor, chain: Chain::from_bytes(chain) }),
                            _ => None,
                        };
                        self.with_engine(face, |e| {
                            e.header.floor = Some(e.header.floor.map_or(floor, |f| f.max(floor)));
                            if let Some(held) = refixed.filter(|_| e.walk.is_none()) {
                                e.header.ranges[i].held = held;
                            }
                            e.cursors[i] = floor;
                            e.dirty = true;
                        });
                        if cursor >= floor {
                            // The floor answered no position above the cursor:
                            // nothing below the head can be fetched.
                            cursor = pair.position;
                            self.with_engine(face, |e| e.cursors[i] = pair.position);
                            break;
                        }
                        cursor = floor;
                        if reclaimed {
                            // A second floor within one range's drain: the
                            // board reclaimed history while the drain ran. The
                            // range ends at this floor, held there, and the
                            // next poll drains on from it.
                            fenced = false;
                            break;
                        }
                        reclaimed = true;
                    }
                    ChangesAnswer::TooLarge { fits } => limit = Some(fits),
                    ChangesAnswer::Closed => return Ok(Drained::Closed),
                }
            }
            // The fence (`search.md` §5.1): every entry at or below the pair's
            // position lay on the pages that drained, so `held` is that pair —
            // unless a pending join still holds the range at its last page, or
            // the drain ended at a floor short of the pair. A refresh's walk
            // fixes it once the refresh ends (`Engine::end_walk`).
            self.with_engine(face, |e| {
                if e.cursors[i] < cursor {
                    e.cursors[i] = cursor;
                }
                e.widening = None;
                if let Some(walk) = &mut e.walk {
                    walk.ended[i] = fenced;
                    return;
                }
                if fenced && !e.pending.iter().any(|p| p.range == i) {
                    e.header.ranges[i].held = *pair;
                    e.dirty = true;
                }
                if fenced && e.building.is_some() && face == Face::Published {
                    e.building = None;
                }
            });
        }
        Ok(Drained::Done)
    }

    /// Ends a face's drain at a board that does not know the index's read.
    ///
    /// The range stays at its last whole page, and so does every range after
    /// it: each names the same read. No other read is asked in its place
    /// (CLIENT-2865), and the next poll asks this one again.
    fn held_at_an_older_board(&self, face: Face) -> Drained {
        self.with_engine(face, |e| e.widening = None);
        Drained::Done
    }

    /// Re-reads one range's recorded refusals.
    ///
    /// `search.md` §4: "retried at the next widening of a range that covers
    /// it"; §5.5: the refresh over every range, but for a document its walk
    /// has read already. Each document is read again
    /// at the face's class, indexed where the board now admits it — its
    /// record then cleared — or its refusal recorded afresh. Answers `Closed`
    /// where the session died, and `OlderBoard` where the board does not know
    /// the read, every refusal then standing as it was recorded.
    ///
    /// # Errors
    ///
    /// A document read's halt.
    fn retry_refusals(&self, face: Face, range: usize, token: Option<&Token>, class: Class) -> Result<Fetched, Halt> {
        let docs: Vec<Address> = {
            let guard = self.read();
            let Mount::Live(live) = &*guard else { return Ok(Fetched::Refused(String::new())) };
            let Some(engine) = Self::engine_of(live, face) else { return Ok(Fetched::Refused(String::new())) };
            let read = |doc: &Address| engine.walk.as_ref().is_some_and(|walk| walk.read.contains(doc));
            engine.header.ranges.get(range).map(|r| r.refusals.iter().map(|f| f.doc.clone()).filter(|doc| !read(doc)).collect()).unwrap_or_default()
        };
        for doc in docs {
            let plan = {
                let guard = self.read();
                let engine = match &*guard {
                    Mount::Live(live) => Self::engine_of(live, face),
                    _ => None,
                };
                let Some(engine) = engine else { return Ok(Fetched::Refused(String::new())) };
                match face {
                    Face::Published => {
                        let member = engine.heads.get(&doc).cloned();
                        ReadPlan { doc: doc.clone(), member: member.clone(), kind: Kind::Edition, probe: member.is_none() }
                    }
                    Face::Supplement(_) => ReadPlan { doc: doc.clone(), member: Some(doc.clone()), kind: Kind::Draft, probe: false },
                }
            };
            let fetched = self.read_document(token, class, &plan)?;
            if let Fetched::Closed | Fetched::OlderBoard = fetched {
                return Ok(fetched);
            }
            self.with_engine(face, |e| e.land(range, &doc, fetched));
        }
        Ok(Fetched::Refused(String::new()))
    }

    /// Makes a short write-locked edit of one face's engine.
    fn with_engine<R>(&self, face: Face, f: impl FnOnce(&mut Engine) -> R) -> Option<R> {
        let mut guard = self.write();
        let Mount::Live(live) = &mut *guard else { return None };
        Self::engine_of_mut(live, face).map(f)
    }

    /// Takes a short read-locked look at one face's engine.
    fn read_live<R>(&self, face: Face, f: impl FnOnce(&Engine) -> R) -> Option<R> {
        let guard = self.read();
        let Mount::Live(live) = &*guard else { return None };
        Self::engine_of(live, face).map(f)
    }

    /// Plans one page under the read side.
    ///
    /// The plan holds the distinct documents its rows name with the member
    /// each is read at, the bare rows — a row whose documents do not all read
    /// among them: read as naming fewer, a changed document would never be
    /// indexed and nothing would say so (SP-14) — the head rows, the pending
    /// joins it settles.
    ///
    /// # Panics
    ///
    /// Panics if the head document's pinned address does not parse; it does,
    /// so the `expect` never fires. Panics where the engines' lock is
    /// poisoned.
    fn plan(&self, face: Face, range: usize, page: &ChangesPage, recent: &BTreeMap<Address, u64>) -> Plan {
        let guard = self.read();
        let engine = match &*guard {
            Mount::Live(live) => Self::engine_of(live, face),
            _ => None,
        };
        let mut plan = Plan { reads: Vec::new(), lost: 0, unread: 0, nameless: false, head_rows: Vec::new(), head_moves: Vec::new(), install: Vec::new(), discard: Vec::new() };
        let Some(engine) = engine else { return plan };
        let head_doc = parse_address(HEAD_DOCUMENT).expect("the head document's address");
        let public = |doc: &Address| match &*guard {
            Mount::Live(live) => Self::engine_of(live, Face::Published).and_then(|e| e.places.get(doc)).is_some_and(|record| record.kind == Kind::Edition),
            _ => false,
        };
        let mut changed: BTreeMap<Address, u64> = BTreeMap::new();
        let mut heads: BTreeMap<Address, Address> = BTreeMap::new();
        let mut rows: Vec<(u64, Address)> = Vec::new();
        // The documents of the drafts face that a row names beside another, so
        // that the row does not say which of them is the draft.
        let mut beside: BTreeSet<Address> = BTreeSet::new();
        for row in &page.changes {
            let op = row["op"].as_str();
            let at = row["at"].as_u64().unwrap_or(0);
            if row["docs"].is_null() {
                plan.nameless = true;
                if !op.is_some_and(|op| BARE_AND_NOT_COUNTED.contains(&op)) {
                    plan.lost += 1;
                }
                continue;
            }
            // The documents that read are read all the same; one that does
            // not is a change the feed could not place, and the row counts
            // as a bare one, whatever its op.
            let docs: Vec<Option<Address>> = row["docs"].as_array().map_or_else(|| vec![None], |docs| docs.iter().map(|doc| doc.as_str().and_then(parse_address)).collect());
            if docs.contains(&None) {
                plan.unread += 1;
            }
            let named: Vec<Address> = docs.into_iter().flatten().collect();
            let several = face != Face::Published && {
                let own = |addr: &&Address| bare_document(addr).is_some_and(|doc| doc == **addr && !home_beside_its_mailbox(&doc, &named));
                named.iter().filter(own).count() > 1
            };
            for addr in named.iter().cloned() {
                let Some(doc) = bare_document(&addr) else { continue };
                // An account's first mint creates its mailbox in the same
                // commit, and its row names the two, `[home, mailbox]`
                // (wire.md §The change feed). The home is published — the
                // board admits no other first mint — so it is the published
                // face's, and the drafts face passes it over as it passes a
                // `publish` row's member; the mailbox beside it is a draft.
                if face != Face::Published && home_beside_its_mailbox(&doc, &named) {
                    continue;
                }
                if addr != doc {
                    // A member names an edition's version, never a draft: on
                    // the published face it moves the edition's head; on the
                    // drafts face it is passed over — a `publish` row reaches
                    // that face naming the member first and, beside it, its
                    // rendering draft and any draft its records are homed in
                    // (wire.md §The change feed), and the drafts alone are
                    // that face's.
                    if face != Face::Published {
                        continue;
                    }
                    // Whatever the row's operation: the trunk's newest member
                    // is the head, a landing's as a publication's
                    // (CHANGE-SETS-1393).
                    let current = heads.get(&doc).or_else(|| engine.heads.get(&doc));
                    if let Some(new_head) = moved_head(&doc, current, &addr) {
                        if row["key"].as_str() == Some("system") && op == Some("publish") && doc == head_doc {
                            plan.head_rows.push(new_head.clone());
                        }
                        heads.insert(doc.clone(), new_head);
                    }
                }
                // A landing's row names its tree and the document of its
                // links, which are public, beside the draft its record was
                // written in (CHANGE-SETS-1179), and a publication's may name
                // a public home. What is public is the published face's alone:
                // kept here too, its words would be found twice, and the old
                // ones still once a row that names no draft had changed them.
                if several {
                    if public(&doc) {
                        continue;
                    }
                    beside.insert(doc.clone());
                }
                rows.push((at, doc.clone()));
                let latest = changed.entry(doc).or_insert(at);
                *latest = (*latest).max(at);
            }
        }
        for (i, pending) in engine.pending.iter().enumerate() {
            if pending.range != range {
                continue;
            }
            let straddled = rows.iter().any(|(at, doc)| *doc == pending.doc && *at > pending.first && *at <= pending.last);
            if straddled {
                plan.discard.push(i);
            } else {
                plan.install.push(i);
            }
        }
        for (doc, latest) in changed {
            if recent.get(&doc).is_some_and(|read_at| *read_at >= latest) {
                continue;
            }
            let read = match face {
                Face::Published => {
                    let member = heads.get(&doc).or_else(|| engine.heads.get(&doc)).cloned();
                    let probe = member.is_none() && !engine.places.get(&doc).is_some_and(|r| r.member.is_none() && r.kind == Kind::Edition);
                    ReadPlan { doc, member, kind: Kind::Edition, probe }
                }
                Face::Supplement(_) => ReadPlan { member: Some(doc.clone()), probe: beside.contains(&doc), doc, kind: Kind::Draft },
            };
            plan.reads.push(read);
        }
        plan.head_moves = heads.into_iter().collect();
        plan
    }

    /// Reads one document (`search.md` §2.1).
    ///
    /// The trunk's head is read where it is unknown, then `span_set` and
    /// `retrieve_v` read in parts over the extent — token-free at guest class
    /// for the published index, under the session's token at the principal's
    /// class for the supplement — and `prepare` runs outside every lock.
    ///
    /// **No whole value's bytes** (CLIENT-2864). Every part asks for no
    /// composite value's bytes, and each comes as its length: the index holds
    /// a gap in the value's place whatever its bytes, so a document costs its
    /// positions, never the bytes of one value shown at many of them. A part
    /// the board refuses for its size all the same is asked again as fewer
    /// positions ([`read_parts`]; CLIENT-1754), and one position refused, or
    /// answered past what the client reads, is the document's refusal.
    ///
    /// **What the read holds.** The
    /// board's word bounds nothing of it: an extent past the ceiling
    /// is refused unread — a position holds at most one byte of text, so such
    /// a document holds more text than the index admits or is that much gap,
    /// and reading it would take more parts than any unit within the ceiling
    /// needs; no part may deliver past the positions it asked; and the unit's
    /// resident charge is counted as its items are made and refused past the
    /// ceiling ([`items_of`]). A document refused so is never held whole to
    /// learn it, and its refusal, recorded beside its range, is a unit the
    /// state's `seen` counts: the index says what it left out.
    ///
    /// # Errors
    ///
    /// A read's halt — the head's, `span_set` or a part's `retrieve_v`.
    /// The death signal is `Fetched::Closed`, a board's refusal and an answer
    /// past the client's cap `Fetched::Refused`, and a refusal of the frame
    /// `Fetched::OlderBoard`, no error.
    fn read_document(&self, token: Option<&Token>, class: Class, read: &ReadPlan) -> Result<Fetched, Halt> {
        let mut member = read.member.clone();
        if read.probe && read.kind == Kind::Edition {
            member = self.head_member(&read.doc)?;
        }
        let target = member.clone().unwrap_or_else(|| read.doc.clone());
        let unit_member = match read.kind {
            Kind::Draft => Some(read.doc.clone()),
            Kind::Edition => member.clone(),
        };
        let extent_answer = match self.board.op(token, &frames::span_set(&target.to_string()))? {
            Answer::Closed => return Ok(Fetched::Closed),
            Answer::Document(v) => v,
        };
        if let Some(r) = Rejection::of(&extent_answer) {
            return Ok(Fetched::Refused(refusal_reason(r.key())));
        }
        // A length that does not read is the document's refusal in the word of
        // a delivery that does not: it keeps its last text, where an extent of
        // 0 would index it as empty (SP-14).
        let Some(extent) = answers::content_extent(&extent_answer) else {
            return Ok(Fetched::Refused(NOT_A_DELIVERY.to_string()));
        };
        if extent > CEILING_BYTES {
            return Ok(Fetched::Refused(PAST_THE_CEILING.to_string()));
        }
        let target = target.to_string();
        let mut items: Vec<Item> = Vec::new();
        let mut charge: u64 = 0;
        let mut first: Option<u64> = None;
        let mut last = extent_answer["as_of"].as_u64().unwrap_or(0);
        let mut parts = 0;
        // The one span asked is cut into parts of one stretch each.
        let content = read_parts(
            cut(&[extent], |_| 0),
            |part| frames::with_longest_value(frames::retrieve_v(&target, part[0].into + 1, positions(part)), 0),
            |_| target.clone(),
            |frame| match self.board.op(token, frame) {
                Ok(Answer::Document(v)) => Ok(v),
                Ok(Answer::Closed) => Err(PartFault::Closed),
                Err(halt) => Err(PartFault::Halt(halt)),
            },
            |fault| matches!(fault, PartFault::Halt(halt) if answer_too_large(halt)),
            |part, answer| {
                let Some((delivered, as_of)) = answers::delivery(answer) else { return Ok(false) };
                items_of(delivered, part[0].into + 1, positions(part), &mut charge, &mut items).map_err(|reason| ContentEnd::Refused(reason.to_string()))?;
                first.get_or_insert(as_of);
                last = as_of;
                parts += 1;
                Ok(true)
            },
        );
        // A read answered in part, or refused for anything but its frame, is
        // one the board knows.
        match content {
            Ok(()) if parts == 0 => {}
            Ok(()) => self.note_older_board(false),
            Err(ContentEnd::Halt(halt)) => return Err(*halt),
            Err(ContentEnd::Closed) => return Ok(Fetched::Closed),
            Err(ContentEnd::OlderBoard) => {
                self.note_older_board(true);
                return Ok(Fetched::OlderBoard);
            }
            Err(ContentEnd::Refused(reason)) => {
                self.note_older_board(false);
                return Ok(Fetched::Refused(reason));
            }
        }
        let unit = match Unit::new(UnitKey::new(read.doc.clone()), unit_member.clone(), read.kind, class, last, items) {
            Ok(unit) => unit,
            Err(e) => return Ok(Fetched::Refused(format!("discontiguous:{e}"))),
        };
        Ok(Fetched::Unit { prepared: Index::prepare(unit), member, kind: read.kind, first: first.unwrap_or(last), last, parts })
    }

    /// Notes that the board started again (CLIENT-2867).
    ///
    /// What was said of an older board was said of the one that ran before,
    /// so the state no longer says it. The embedder calls it where the commit
    /// stream opened again ([`Events::reopened`]), ahead of the poll that
    /// follows: a board that is still older, with a range behind, is said so
    /// again by that poll's own content read. Where nothing stands behind, no
    /// content is read and the state stands cleared until the next content
    /// read, whether or not the board was rebuilt: `/health` names no start
    /// and no build, and nothing else says it.
    ///
    /// # Panics
    ///
    /// Panics where the engines' lock is poisoned.
    pub fn board_started_again(&self) {
        self.note_older_board(false);
    }

    /// Notes whether the board refused the last content read as a frame it
    /// does not know (CLIENT-2867).
    ///
    /// The next content read the board takes clears it, and so does the
    /// board's start ([`Consumer::board_started_again`]).
    fn note_older_board(&self, older: bool) {
        let stands = matches!(&*self.read(), Mount::Live(live) if live.older_board != older);
        if stands {
            if let Mount::Live(live) = &mut *self.write() {
                live.older_board = older;
            }
        }
    }

    /// Reads the trunk's head member (`search.md` §2.4).
    ///
    /// It is the `head` one `doc_metadata` of `doc` answers a guest: the
    /// newest member of the trunk's chain, whichever member a reader names
    /// (wire.md §The response envelope, `doc_metadata`). `None` for a
    /// published document without a member, whose `head` is `null`, and
    /// for a document the board refuses the guest or answers in no shape
    /// this client reads: the read that follows is of the document itself,
    /// and meets what the board says of it.
    ///
    /// # Errors
    ///
    /// The guest read's halt.
    fn head_member(&self, doc: &Address) -> Result<Option<Address>, Halt> {
        let v = self.board.guest(&frames::doc_metadata(&[doc.to_string()]))?;
        if Rejection::of_one(&v).is_some() {
            return Ok(None);
        }
        let entry = answers::sole_entry(&v).filter(|entry| answers::published(entry).is_some());
        Ok(entry.and_then(|entry| entry["head"].as_str()).and_then(parse_address))
    }

    /// Returns whether `doc` is public, as the board answers a guest.
    ///
    /// It is asked of a document that a row of the drafts feed names beside
    /// others and that the published index does not hold, as where a session
    /// opens before that index is built. A document that the board refuses the
    /// guest is a draft, and an answer that does not say leaves it one: the
    /// read that follows meets what the board says of it.
    ///
    /// # Errors
    ///
    /// The guest read's halt.
    fn is_public(&self, doc: &Address) -> Result<bool, Halt> {
        let v = self.board.guest(&frames::doc_metadata(&[doc.to_string()]))?;
        Ok(Rejection::of_one(&v).is_none() && answers::sole_entry(&v).and_then(answers::published) == Some(true))
    }

    /// Settles a page under the write side, ahead of its reads.
    ///
    /// It settles the pending joins — installed where no row straddled the
    /// parts, discarded, and re-read by this page's own plan, where one did —
    /// and the heads its rows moved.
    fn settle_page(&self, face: Face, plan: &mut Plan) {
        let mut guard = self.write();
        let Mount::Live(live) = &mut *guard else { return };
        let Some(engine) = Self::engine_of_mut(live, face) else { return };
        let mut settled: Vec<usize> = plan.install.iter().chain(&plan.discard).copied().collect();
        settled.sort_unstable();
        for i in settled.into_iter().rev() {
            let pending = engine.pending.remove(i);
            if plan.install.contains(&i) {
                engine.merge(pending.prepared, Kind::Draft, Some(pending.doc.clone()));
            }
        }
        for (doc, head) in std::mem::take(&mut plan.head_moves) {
            engine.heads.insert(doc, head);
        }
    }

    /// Lands one read under the write side as it returns.
    ///
    /// It is merged, held pending where a draft's parts straddled a commit,
    /// or its refusal recorded.
    fn land_read(&self, face: Face, range: usize, planned: &ReadPlan, read: Fetched) {
        let mut guard = self.write();
        let Mount::Live(live) = &mut *guard else { return };
        let Some(engine) = Self::engine_of_mut(live, face) else { return };
        if let Some(walk) = &mut engine.walk {
            walk.read.insert(planned.doc.clone());
        }
        match read {
            Fetched::Unit { prepared, member, kind, first, last, parts } => {
                if kind == Kind::Draft && parts > 1 && first != last {
                    engine.pending.push(PendingJoin { range, doc: planned.doc.clone(), prepared, first, last });
                    return;
                }
                if let Some(member) = &member {
                    engine.heads.insert(planned.doc.clone(), member.clone());
                }
                engine.merge(prepared, kind, member);
            }
            Fetched::Refused(reason) => engine.refuse(range, planned.doc.clone(), reason),
            Fetched::OlderBoard | Fetched::Closed => {}
        }
    }

    /// Closes a page under the write side, behind its last read.
    ///
    /// The bare rows are counted — of a refresh's page, the rows whose
    /// documents do not all read, in the walk's own count — the head record
    /// kept, the cursor advanced.
    fn close_page(&self, face: Face, range: usize, page: &ChangesPage, plan: &Plan, head_records: Vec<HeadRecord>) {
        let mut guard = self.write();
        let Mount::Live(live) = &mut *guard else { return };
        let Some(engine) = Self::engine_of_mut(live, face) else { return };
        let bare = plan.lost + plan.unread;
        if let Some(walk) = &mut engine.walk {
            walk.unread[range] += plan.unread;
            walk.nameless |= plan.nameless;
        } else if bare > 0 {
            engine.header.ranges[range].bare_rows += bare;
            engine.dirty = true;
        }
        for record in head_records {
            let newer = engine.header.head.as_ref().is_none_or(|h| h.member < record.member);
            if newer {
                engine.header.head = Some(record);
                engine.dirty = true;
            }
        }
        engine.cursors[range] = page.last;
        if engine.building.is_some() {
            engine.building = Some(page.last);
        }
    }

    /// Makes the discovery reads (`client.md` §4e.3; R90 (b)).
    ///
    /// They are the principal-keyed grant-typed query and
    /// `universal_grants`, beside each other; it answers the honored set
    /// they yield, or `None` where the session met the death signal.
    ///
    /// `universal_grants` is read page by page to the last, and its set is
    /// taken once all pages are in (PUB-2070, PUB-2074).
    ///
    /// **A read that fails keeps what the last one answered** (SP-14,
    /// PUB-3072). Where the board refuses one of the two, or any page of the
    /// second, or answers it with more than the client reads or with what does
    /// not read, a page that leads back among them, that is no word that
    /// nothing is shared: the grants of its kind stand as the last whole answer
    /// left them, the pages that did come changing nothing, the other read's
    /// beside them, and the poll goes on. A request that the board never
    /// answered ends the poll with the set as it was: the next one would be
    /// lost too, and the poll after begins anew. A grant withdrawn meanwhile
    /// so stands in the set until the read answers again; the board still
    /// decides what a session reads. A read that answers replaces its kind
    /// whole. A row of `universal_grants` whose prefix, or an issuer in it
    /// whose address, is longer than this client holds is passed over, since
    /// nothing stands there and any account may grant one.
    ///
    /// **A link is read by its whole slots, and once** (PUB-5.15): a grant
    /// names exactly one prefix and exactly this account, a revocation
    /// exactly one record, and a link that names more in either slot is
    /// neither. What a link says is remembered for the life of the mount, a
    /// link never changing; one that does not read, or whose own read the
    /// board refuses, is remembered as nothing and asked for again at the next
    /// discovery, the rest of the set standing as it answered (SP-14). One
    /// refused alone for its weight is remembered as neither: it would be
    /// refused so at every poll, and a grant weighs nothing.
    ///
    /// # Errors
    ///
    /// The halt of a read that the board did not answer ([`is_unanswered`]) —
    /// the grant query, a link's read or a page of `universal_grants` — and
    /// every halt of a link's read.
    fn discover(&self, principal: u64) -> Result<Option<Vec<Honored>>, Halt> {
        let (token, account, known, last) = {
            let guard = self.read();
            let Mount::Live(live) = &*guard else { return Ok(Some(Vec::new())) };
            let Some(s) = live.supplements.get(&principal) else { return Ok(Some(Vec::new())) };
            (s.token.clone(), s.account.clone(), s.links.clone(), s.honored.clone())
        };
        let kept = |kind: GrantKind| last.iter().filter(move |honored| honored.grant.kind == kind).cloned();
        let mut links = known;
        let found = match self.discovery(&token, &frames::find_links_ftt(T_GRANT, &account.to_string()))? {
            Discovery::Closed => return Ok(None),
            Discovery::Failed => None,
            // The discovery's answer as a set: every link the supplement ever
            // read is tested against it once, in log time.
            Discovery::Answered(v) => answers::addrs(&v).map(|addrs| addrs.into_iter().map(str::to_string).collect::<BTreeSet<String>>()),
        };
        let mut named: Vec<Honored> = Vec::new();
        let mut answered = Vec::new();
        match &found {
            Some(_) => answered.push(GrantKind::Named),
            None => named.extend(kept(GrantKind::Named)),
        }
        if let Some(addrs) = found {
            // What a link's entry says of it: a grant to this account, the
            // revocation of one, or neither, an absent link among them; `None`
            // for an entry that does not read. An address that does not parse
            // is one longer than this client holds, where nothing stands.
            let read_of = |link: &str, entry: &Value| -> Option<GrantLink> {
                let (from, to) = match (answers::link_slot_starts(entry, 0), answers::link_slot_starts(entry, 1)) {
                    (SlotStarts::NoLink, _) | (_, SlotStarts::NoLink) => return Some(GrantLink::Other),
                    (SlotStarts::Unread, _) | (_, SlotStarts::Unread) => return None,
                    (SlotStarts::Starts(from), SlotStarts::Starts(to)) => (from, to),
                };
                let Some(from) = <[&str; 1]>::try_from(from).ok().and_then(|[from]| parse_address(from)) else { return Some(GrantLink::Other) };
                Some(match from.level() {
                    Level::Document | Level::Account if to == [account.to_string()] => match parse_address(link).and_then(|l| account_of(&l)) {
                        Some(issuer) => GrantLink::Grant { prefix: from, issuer },
                        None => GrantLink::Other,
                    },
                    Level::Element => GrantLink::Revocation { of: from.to_string() },
                    Level::Document | Level::Account | Level::Node => GrantLink::Other,
                })
            };
            // The links the supplement has not read, in as few lists as
            // carry them, each entry read as a list of one's is.
            let unread: Vec<&String> = addrs.iter().filter(|link| !links.contains_key(*link)).collect();
            // A read's fault is its halt, or `None` at the death signal.
            let listed = answers::read_list(
                &unread,
                |list| frames::read_link(list),
                |frame| self.board.op_list(Some(&token), frame).map_err(Some)?.ok_or(None),
                |fault: &Option<Halt>| fault.as_ref().is_some_and(answers::answer_too_large),
                |index, entry, _| {
                    links.extend(read_of(unread[index], entry).map(|said| (unread[index].clone(), said)));
                    true
                },
            );
            match listed {
                Ok(()) => {}
                Err(ListFault::Read(None)) => return Ok(None),
                Err(ListFault::Read(Some(halt))) => return Err(halt),
                // The board refused a link's own read, or answered no list:
                // each link left is read alone and judged by its own answer.
                Err(ListFault::Refused { .. } | ListFault::Shape { .. }) => {
                    for link in unread {
                        if links.contains_key(link) {
                            continue;
                        }
                        let v = match self.board.op(Some(&token), &frames::read_link(&[link]))? {
                            Answer::Closed => return Ok(None),
                            Answer::Document(v) => v,
                        };
                        let said = match answers::sole_entry(&v) {
                            Some(entry) => read_of(link, entry),
                            None => Rejection::of(&v).filter(|r| r.key() == "too_many_items").map(|_| GrantLink::Other),
                        };
                        links.extend(said.map(|said| (link.clone(), said)));
                    }
                }
            }
            let revoked: BTreeSet<&str> = links
                .values()
                .filter_map(|l| match l {
                    GrantLink::Revocation { of } => Some(of.as_str()),
                    _ => None,
                })
                .collect();
            for (address, link) in &links {
                if let GrantLink::Grant { prefix, issuer } = link {
                    if addrs.contains(address) && !revoked.contains(address.as_str()) {
                        named.push(Honored { prefix: prefix.clone(), grant: Grant { kind: GrantKind::Named, issuer: issuer.clone() } });
                    }
                }
            }
        }
        let ToAll { rows, ended } = open_to_all(&self.board, Some(&token));
        match ended {
            Ended::Whole => {
                answered.push(GrantKind::AnyPrincipal);
                named.extend(rows.into_iter().filter_map(|(prefix, issuers)| Some(Honored { prefix, grant: Grant { kind: GrantKind::AnyPrincipal, issuer: issuers.into_iter().next()? } })));
            }
            Ended::Early { missed: Missed::SessionEnded, .. } => return Ok(None),
            Ended::Early { missed: Missed::Page(halt), .. } if is_unanswered(&halt) => return Err(halt),
            Ended::Early { missed: Missed::Page(_), .. } => named.extend(kept(GrantKind::AnyPrincipal)),
        }
        if let Mount::Live(live) = &mut *self.write() {
            if let Some(s) = live.supplements.get_mut(&principal) {
                s.links = links;
                let new: Vec<GrantKind> = answered.into_iter().filter(|kind| !s.answered.contains(kind)).collect();
                s.answered.extend(new);
            }
        }
        Ok(Some(named))
    }

    /// Makes the discovery read of the named grants under `token`.
    ///
    /// # Errors
    ///
    /// The halt of a read that the board did not answer ([`is_unanswered`]).
    fn discovery(&self, token: &Token, frame: &Value) -> Result<Discovery, Halt> {
        match self.board.op(Some(token), frame) {
            Ok(Answer::Closed) => Ok(Discovery::Closed),
            Ok(Answer::Document(v)) if Rejection::of(&v).is_some() => Ok(Discovery::Failed),
            Ok(Answer::Document(v)) => Ok(Discovery::Answered(v)),
            Err(halt) if is_unanswered(&halt) => Err(halt),
            Err(_) => Ok(Discovery::Failed),
        }
    }

    /// Adopts the honored set.
    ///
    /// A prefix new to the supplement's header is a widening at a
    /// fold-honored grant — a range from where a new one starts
    /// (`Engine::add_range`), its grant's cell keys written beside it
    /// (`search.md` §3.1, §4).
    fn adopt_honored(&self, principal: u64, honored: Vec<Honored>) {
        let mut guard = self.write();
        let Mount::Live(live) = &mut *guard else { return };
        let Some(s) = live.supplements.get_mut(&principal) else { return };
        if let Slot::Engine(engine) = &mut s.slot {
            // The ranges' prefixes as a set: each honored prefix is tested
            // once, in log time, whatever count of grants the board names.
            let mut known: BTreeSet<Address> = engine.header.ranges.iter().filter_map(|r| r.under.clone()).collect();
            for h in &honored {
                if known.insert(h.prefix.clone()) {
                    engine.add_range(Some(h.prefix.clone()), Some(h.grant.clone()));
                }
            }
        }
        s.honored = honored;
    }

    /// Widens to `session`'s principal (`client.md` §4e.3).
    ///
    /// It runs at a session open, a principal switch, a re-mount. The mount
    /// is made where it is not live and the session's token given to its
    /// supplement, a new one pending its open; then the `/health` pair is
    /// read and the widening made: the principal's supplement opened where
    /// it is pending — the aside check and the resume as at the published
    /// index — its ranges the principal's own account prefix, its ancestors'
    /// and each honored grant's, each fetched from its own `held` or, where
    /// new, from the start of the feed or the floor the supplement's file
    /// records, the state `Widening` while each fetches and,
    /// after, the one the pair composes. A mount still not live — an
    /// unclaimed board, a lock another process holds — keeps the session and
    /// reads nothing more; the poll that mounts makes its widening.
    ///
    /// # Errors
    ///
    /// In this order: an account deeper than the namespace delegates,
    /// refused before any read; the board term's read and the directory's
    /// faults at a mount; an account the address grammar refuses, faced; the
    /// `/health` pair's; the supplement's open; the discovery reads' halts;
    /// the drain reads' halts; a save's faults. A session that met the death
    /// signal is unmounted, no error.
    ///
    /// # Panics
    ///
    /// Panics where the feed mutex or the engines' lock is poisoned.
    pub fn widen(&self, session: SessionRef<'_>) -> Result<(), Halt> {
        let _feed = self.feed.lock().expect("the feed mutex");
        // The session's account is `principal_prefix`'s answer: one deeper
        // than the namespace delegates is the board's fault, refused before
        // its ancestors become ranges.
        if !within_principal_depth(session.account) {
            return Err(too_deep(session.account));
        }
        self.mount()?;
        let principal = session.principal;
        let account = parse_address(session.account).ok_or_else(|| {
            Halt::face(
                "the session's account is no address",
                format!("`principal_prefix({principal})` answered text the address grammar refuses"),
                "check the board",
            )
        })?;
        let live = {
            let mut mount = self.write();
            let supplements = mount.supplements_mut();
            match supplements.get_mut(&principal) {
                Some(s) => s.token = session.token.clone(),
                None => {
                    supplements.insert(principal, Supplement::pending(session.token.clone(), account));
                }
            }
            mount.is_live()
        };
        if !live {
            return Ok(());
        }
        let pair = self.health_pair()?;
        let mut outcome = Poll::default();
        if let Drained::Closed = self.widen_supplement(principal, &pair, &mut outcome)? {
            self.unmount(principal);
        }
        self.maybe_save(false)
    }

    /// Makes a mounted supplement's widening (`client.md` §4e.3).
    ///
    /// Its slot is opened where it is pending; then, with the account its
    /// supplement holds, the ranges of its subtree — the account and its
    /// ancestors — are added where new, the discovery reads made and each
    /// range drained against `pair`, the state `Widening` while it fetches.
    /// Answers `Closed` where the session met the death signal, for the
    /// caller to unmount.
    ///
    /// # Errors
    ///
    /// The slot's open; the discovery reads' halts; the drain reads' halts.
    ///
    /// # Panics
    ///
    /// Panics where the engines' lock is poisoned.
    fn widen_supplement(&self, principal: u64, pair: &ChainAt, outcome: &mut Poll) -> Result<Drained, Halt> {
        let face = Face::Supplement(principal);
        self.open_pending(face)?;
        let account = match &*self.read() {
            Mount::Live(live) => live.supplements.get(&principal).map(|s| s.account.clone()),
            _ => None,
        };
        let Some(account) = account else { return Ok(Drained::Done) };
        let mut prefixes = vec![account.clone()];
        let mut at = account.to_string();
        while let Some(parent) = parent_account(&at) {
            if let Some(addr) = parse_address(&parent) {
                prefixes.push(addr);
            }
            at = parent;
        }
        self.with_engine(face, |e| {
            for prefix in &prefixes {
                if !e.header.ranges.iter().any(|r| r.under.as_ref() == Some(prefix)) {
                    e.add_range(Some(prefix.clone()), None);
                }
            }
        });
        match self.discover(principal)? {
            Some(honored) => self.adopt_honored(principal, honored),
            None => return Ok(Drained::Closed),
        }
        self.drain(face, pair, outcome, true)
    }

    /// Narrows away from `principal` (`client.md` §4e.3).
    ///
    /// It runs at `close(session)`, at `session-died` in every arm but the
    /// shell's own restart, and at a switch-away: the supplement saved and
    /// unmounted, its file kept (`search.md` §5.5), the document index's
    /// principal part retired from `places` with it. A session a mount that
    /// is not live kept is dropped, so no later poll widens it.
    ///
    /// # Errors
    ///
    /// The save's faults: a `/chain` read's halt, the serializer failing, an
    /// I/O fault writing a file, faced.
    ///
    /// # Panics
    ///
    /// Panics where the feed mutex or the engines' lock is poisoned.
    pub fn narrow(&self, principal: u64) -> Result<(), Halt> {
        let _feed = self.feed.lock().expect("the feed mutex");
        self.save_face(Face::Supplement(principal), true)?;
        self.unmount(principal);
        Ok(())
    }

    /// Unmounts `principal`'s supplement, or drops the session a mount kept.
    ///
    /// # Panics
    ///
    /// Panics where the engines' lock is poisoned.
    fn unmount(&self, principal: u64) {
        self.write().supplements_mut().remove(&principal);
    }

    /// Refreshes the pair: its ranges, and every unit it holds
    /// (`search.md` §5.5).
    ///
    /// It is `client.md` §4b.1's `opts.reindex`. Each range's feed is read
    /// again from the lowest position the board still answers, through the
    /// drain that feeds the index, so a document no row named when its row
    /// last came is read once the row reads. Where a row of the public feed
    /// names no document, each public document whose newest version no row
    /// told is then read at it. Then every refusal and every
    /// unit held that the walk did not read is read again, enumerated by
    /// `keys_by_range` over each range: no document is read twice. Each read
    /// is made at its unit's own class — the published units token-free, the
    /// supplement's at the principal's — and replaces the unit as any re-read
    /// does, and nothing is dropped: a unit whose re-read is refused keeps
    /// its text and records its refusal. The state is `Building` while it
    /// runs; the guest form refreshes the published index alone.
    ///
    /// **The count of changes not placed** is then what the walk counted: a
    /// row whose documents still do not all read is counted still, and
    /// withholds `complete`. A row that names no document at all is cleared
    /// from it, since it will never name one and a count of it would stand
    /// for good; a document that such a row alone named stays outside the
    /// index, and no read of the feed finds it.
    ///
    /// A refresh that does not end — a read's halt, the session's death, a
    /// board that does not know the index's read — clears no count and moves
    /// no range: every record stands as it stood, but for the units read, and
    /// the next poll goes on from there.
    ///
    /// # Errors
    ///
    /// The `/health` pair's read; a re-read's halt, the feed's among them; a
    /// save's faults.
    ///
    /// # Panics
    ///
    /// Panics where the feed mutex or the engines' lock is poisoned.
    pub fn reindex(&self, who: Who<'_>) -> Result<(), Halt> {
        let _feed = self.feed.lock().expect("the feed mutex");
        if !self.read().is_live() {
            return Ok(());
        }
        let pair = self.health_pair()?;
        let mut faces = vec![Face::Published];
        if let Some(principal) = who.principal() {
            if self.mounted(principal) {
                faces.push(Face::Supplement(principal));
            }
        }
        for face in faces {
            self.refresh(face, &pair)?;
        }
        self.maybe_save(true)
    }

    /// Refreshes one face ([`Consumer::reindex`]).
    ///
    /// # Errors
    ///
    /// [`Consumer::read_again`]'s, every record then left as it stood.
    fn refresh(&self, face: Face, pair: &ChainAt) -> Result<(), Halt> {
        let begun = self.with_engine(face, |e| {
            let ranges = e.header.ranges.len();
            let from = e.header.floor.unwrap_or(0);
            let held = e.header.ranges.iter().map(|r| r.held.position).min().unwrap_or(0);
            e.walk = Some(Walk {
                unread: vec![0; ranges],
                nameless: false,
                ended: vec![false; ranges],
                read: BTreeSet::new(),
                cursors: std::mem::replace(&mut e.cursors, vec![from; ranges]),
                building: e.building.replace(held),
            });
        });
        if begun.is_none() {
            return Ok(());
        }
        let whole = self.read_again(face, pair);
        self.with_engine(face, |e| e.end_walk(pair, matches!(whole, Ok(true))));
        whole.map(drop)
    }

    /// Reads a face's ranges again, then what the walk of them did not read:
    /// each recorded refusal, and each unit the face holds.
    ///
    /// The answer is whether it was all read: `false` where the session died,
    /// the board does not know the index's read, or a range's feed was not
    /// read to its end.
    ///
    /// # Errors
    ///
    /// [`Consumer::drain`]'s, and a document read's halt.
    fn read_again(&self, face: Face, pair: &ChainAt) -> Result<bool, Halt> {
        if let Drained::Closed = self.drain(face, pair, &mut Poll::default(), false)? {
            return Ok(false);
        }
        let (token, class, ranges) = {
            let guard = self.read();
            let Mount::Live(live) = &*guard else { return Ok(false) };
            let Some(engine) = Self::engine_of(live, face) else { return Ok(false) };
            if !engine.walk.as_ref().is_some_and(|walk| walk.ended.iter().all(|ended| *ended)) {
                return Ok(false);
            }
            let token = match face {
                Face::Published => None,
                Face::Supplement(n) => live.supplements.get(&n).map(|s| s.token.clone()),
            };
            (token, engine.class, engine.header.ranges.len())
        };
        for range in 0..ranges {
            if let Fetched::Closed | Fetched::OlderBoard = self.retry_refusals(face, range, token.as_ref(), class)? {
                return Ok(false);
            }
        }
        if face == Face::Published && self.read_live(face, |e| e.walk.as_ref().is_some_and(|walk| walk.nameless)) == Some(true) {
            let Some(moved) = self.newer_heads()? else { return Ok(false) };
            for (doc, head) in moved {
                self.with_engine(face, |e| e.heads.insert(doc.clone(), head.clone()));
                let plan = ReadPlan { doc: doc.clone(), member: Some(head), kind: Kind::Edition, probe: false };
                let read = self.read_document(None, class, &plan)?;
                if let Fetched::Closed | Fetched::OlderBoard = read {
                    return Ok(false);
                }
                // The published index has the one range, the whole board's.
                self.with_engine(face, |e| e.land(0, &doc, read));
            }
        }
        let held: Vec<(usize, Address)> = {
            let guard = self.read();
            let Mount::Live(live) = &*guard else { return Ok(false) };
            let Some(engine) = Self::engine_of(live, face) else { return Ok(false) };
            let mut seen: BTreeSet<Address> = engine.walk.as_ref().map(|walk| walk.read.clone()).unwrap_or_default();
            let mut held = Vec::new();
            for (i, range) in engine.header.ranges.iter().enumerate() {
                let prefix = range.under.clone().map(Prefix::new).unwrap_or_else(|| live.node.clone());
                for key in engine.index.keys_by_range(&prefix) {
                    if seen.insert(key.doc().clone()) {
                        held.push((i, key.doc().clone()));
                    }
                }
            }
            held
        };
        for (range, doc) in held {
            let plan = {
                let guard = self.read();
                let engine = match &*guard {
                    Mount::Live(live) => Self::engine_of(live, face),
                    _ => None,
                };
                let Some(engine) = engine else { return Ok(false) };
                match face {
                    Face::Published => {
                        let member = engine.heads.get(&doc).cloned();
                        let probe = member.is_none() && !engine.places.get(&doc).is_some_and(|r| r.member.is_none());
                        ReadPlan { doc: doc.clone(), member, kind: Kind::Edition, probe }
                    }
                    Face::Supplement(_) => ReadPlan { doc: doc.clone(), member: Some(doc.clone()), kind: Kind::Draft, probe: false },
                }
            };
            let read = self.read_document(token.as_ref(), class, &plan)?;
            if let Fetched::Closed | Fetched::OlderBoard = read {
                return Ok(false);
            }
            self.with_engine(face, |e| e.land(range, &doc, read));
        }
        Ok(true)
    }

    /// Returns each public document that the index holds whose newest version
    /// is a later one than the index knows, with that version.
    ///
    /// It is the `head` that `doc_metadata` answers a guest, asked for all of
    /// them in as few lists as carry them. No row names the version that a
    /// commit made whose row lost its record (CHANGE-SETS-1394), so without it
    /// a refresh would read each such document at the version before, and call
    /// the index complete. A document that the board refuses the guest is
    /// passed over: its own read meets the refusal. `None` where the board
    /// refuses the list, or an answer does not read: the refresh is then not
    /// whole (SP-14).
    ///
    /// # Errors
    ///
    /// The guest read's halt.
    fn newer_heads(&self) -> Result<Option<Vec<(Address, Address)>>, Halt> {
        let known = |e: &Engine| -> Vec<(Address, Option<Address>)> {
            e.places.docs().filter(|(_, record)| record.kind == Kind::Edition).map(|(doc, _)| (doc.clone(), e.heads.get(doc).cloned())).collect()
        };
        let known = self.read_live(Face::Published, known).unwrap_or_default();
        let asked: Vec<String> = known.iter().map(|(doc, _)| doc.to_string()).collect();
        let mut moved = Vec::new();
        let listed = answers::read_list(
            &asked,
            |list| frames::doc_metadata(list),
            |frame| self.board.op_list(None, frame).map_err(Some)?.ok_or(None),
            |fault: &Option<Halt>| fault.as_ref().is_some_and(answer_too_large),
            |index, entry, _| {
                if answers::published(entry).is_none() {
                    return entry["code"].is_string();
                }
                let head = match entry.get("head") {
                    Some(Value::Null) => return true,
                    head => head.and_then(Value::as_str).and_then(parse_address),
                };
                let (doc, current) = &known[index];
                moved.extend(head.as_ref().and_then(|head| moved_head(doc, current.as_ref(), head)).map(|head| (doc.clone(), head)));
                head.is_some()
            },
        );
        match listed {
            Ok(()) => Ok(Some(moved)),
            Err(ListFault::Read(Some(halt))) => Err(halt),
            Err(ListFault::Read(None) | ListFault::Refused { .. } | ListFault::Shape { .. }) => Ok(None),
        }
    }

    /// Finds the orphaned supplements (`search.md` §5.5; PATTERNS P17).
    ///
    /// For each supplement in the board's directory: the walk upward from
    /// `principal_prefix(n)`, a `key_set` read at each account until one
    /// holds a set — orphaned where no fingerprint the store holds
    /// (`held_keys`) stands in that set's `enrolled`, where the walk finds no
    /// set, or where the board no longer knows the principal; an account
    /// deeper than the namespace delegates is no orphan. Made at the
    /// directory's open beside the resume check, by the shell, and never on
    /// the keystroke path; the forget offer is the shell's own window's.
    ///
    /// # Errors
    ///
    /// The board term's read where nothing is mounted; an I/O fault listing
    /// the directory, faced; a `principal_prefix` or `key_set` read's halt.
    ///
    /// # Panics
    ///
    /// Panics where the engines' lock is poisoned.
    pub fn orphans(&self, held_keys: &[Fingerprint]) -> Result<Vec<Orphan>, Halt> {
        let dir = match &*self.read() {
            Mount::Live(live) => live.dir.clone(),
            _ => match self.board.board_term()? {
                Some(term) => self.dir.board(&Chain::from_bytes(term.chain)),
                None => return Ok(Vec::new()),
            },
        };
        let mut orphans = Vec::new();
        for principal in dir.supplements().map_err(|e| io_halt("listing", dir.path(), e))? {
            let Some(account) = self.board.principal_prefix(principal)? else {
                orphans.push(Orphan { principal, account: None });
                continue;
            };
            // An account deeper than the namespace delegates is the board's
            // fault, never the person's: no walk climbs it, and no forget is
            // offered on it.
            if !within_principal_depth(&account) {
                continue;
            }
            let mut at = account.clone();
            let opened = loop {
                match self.board.key_set(&at)? {
                    KeySetAnswer::NotAnAccount => break false,
                    KeySetAnswer::Set(set) if !set.is_empty() => {
                        break set.enrolled.iter().any(|e| held_keys.contains(&e.fingerprint));
                    }
                    KeySetAnswer::Set(_) => match parent_account(&at) {
                        Some(parent) => at = parent,
                        None => break false,
                    },
                }
            };
            if !opened {
                orphans.push(Orphan { principal, account: Some(account) });
            }
        }
        Ok(orphans)
    }

    /// Forgets `principal`'s supplement (`search.md` §5.5).
    ///
    /// The supplement is unmounted where mounted — a session a mount that is
    /// not live kept is dropped — and its two files deleted: the person's act
    /// alone, offered by the shell off [`Consumer::orphans`].
    ///
    /// # Errors
    ///
    /// The board term's read where nothing is mounted; an I/O fault deleting
    /// a file, faced — a file already absent is no fault.
    ///
    /// # Panics
    ///
    /// Panics where the feed mutex or the engines' lock is poisoned.
    pub fn forget(&self, principal: u64) -> Result<(), Halt> {
        let _feed = self.feed.lock().expect("the feed mutex");
        self.unmount(principal);
        let dir = match &*self.read() {
            Mount::Live(live) => live.dir.clone(),
            _ => match self.board.board_term()? {
                Some(term) => self.dir.board(&Chain::from_bytes(term.chain)),
                None => return Ok(()),
            },
        };
        for name in [BoardDir::supplement_name(principal), BoardDir::supplement_places_name(principal)] {
            match fs::remove_file(dir.file(&name)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(io_halt("forget", &dir.file(&name), e)),
            }
        }
        Ok(())
    }

    /// Forces the save: every mounted index written by rename.
    ///
    /// Each is compacted first where due.
    ///
    /// # Errors
    ///
    /// A `/chain` read's halt fixing a range's `held`; the serializer
    /// failing, or an I/O fault writing a file, faced.
    ///
    /// # Panics
    ///
    /// Panics where the feed mutex or the engines' lock is poisoned.
    pub fn save(&self) -> Result<(), Halt> {
        let _feed = self.feed.lock().expect("the feed mutex");
        self.maybe_save(true)
    }

    /// Closes the consumer: the save at the shell's exit.
    ///
    /// The lock dies with the value.
    ///
    /// # Errors
    ///
    /// As [`Consumer::save`]'s.
    ///
    /// # Panics
    ///
    /// As [`Consumer::save`]'s.
    pub fn close(self) -> Result<(), Halt> {
        self.save()
    }

    fn maybe_save(&self, force: bool) -> Result<(), Halt> {
        let faces: Vec<Face> = match &*self.read() {
            Mount::Live(live) => std::iter::once(Face::Published).chain(live.supplements.keys().map(|n| Face::Supplement(*n))).collect(),
            _ => Vec::new(),
        };
        for face in faces {
            self.save_face(face, force)?;
        }
        Ok(())
    }

    /// Saves one face where its cadence is due, or where `force` is set.
    ///
    /// `held` is fixed by `GET /chain?at` for a range no draining poll
    /// fenced, the compaction made where due — `compacted` under the read
    /// side, `install` under the write side — and the file serialized under
    /// the read side and written by rename.
    ///
    /// # Errors
    ///
    /// A `/chain` read's halt; the serializer failing, or an I/O fault
    /// writing a file, faced.
    fn save_face(&self, face: Face, force: bool) -> Result<(), Halt> {
        let (dir, fixes, compacted) = {
            let guard = self.read();
            let Mount::Live(live) = &*guard else { return Ok(()) };
            let Some(engine) = Self::engine_of(live, face) else { return Ok(()) };
            let due = engine.changed >= SAVE_EVERY_UNITS || engine.last_save.elapsed() >= SAVE_EVERY;
            if !(force || (engine.dirty && due)) || !engine.dirty && !force {
                return Ok(());
            }
            // A refresh's walk moves its cursors ahead of the counts it will
            // put beside them, so none is fixed while it runs.
            let fixes: Vec<(usize, u64)> = engine
                .header
                .ranges
                .iter()
                .zip(&engine.cursors)
                .enumerate()
                .filter(|(i, (r, c))| engine.walk.is_none() && r.held.position < **c && !engine.pending.iter().any(|p| p.range == *i))
                .map(|(i, (_, c))| (i, *c))
                .collect();
            let compacted = engine.index.compaction_due().then(|| engine.index.compacted());
            (live.dir.clone(), fixes, compacted)
        };
        let mut fixed: Vec<(usize, ChainAt)> = Vec::new();
        for (i, position) in fixes {
            if let ChainAtAnswer::Chain { chain, .. } = self.board.chain_at(position)? {
                fixed.push((i, ChainAt { position, chain: Chain::from_bytes(chain) }));
            }
        }
        self.with_engine(face, |e| {
            if let Some(compacted) = compacted {
                e.index.install(compacted);
            }
            for (i, held) in fixed {
                e.header.ranges[i].held = held;
            }
        });
        let (name, bytes, places_name, places_bytes) = {
            let guard = self.read();
            let Mount::Live(live) = &*guard else { return Ok(()) };
            let Some(engine) = Self::engine_of(live, face) else { return Ok(()) };
            let mut bytes = Vec::new();
            engine.index.save(&engine.header, &mut bytes).map_err(|e| {
                Halt::face(format!("the search index could not be serialized: {e}"), "the crate's writer failed", "check the data directory")
            })?;
            (engine.name.clone(), bytes, engine.places_name.clone(), engine.places.encode())
        };
        dir.write_whole(&name, &bytes).map_err(|e| io_halt("save", &dir.file(&name), e))?;
        dir.write_whole(&places_name, &places_bytes).map_err(|e| io_halt("save", &dir.file(&places_name), e))?;
        self.with_engine(face, |e| {
            e.changed = 0;
            e.dirty = false;
            e.last_save = Instant::now();
        });
        Ok(())
    }

    /// Returns the state of the pair `who` searches.
    ///
    /// It is the guest form's from the published index alone, a session's
    /// from it and that principal's supplement where one is mounted
    /// (`client.md` §4b.2, §4e.5).
    ///
    /// # Panics
    ///
    /// Panics where the engines' lock is poisoned.
    pub fn state(&self, who: Who<'_>) -> State {
        let guard = self.read();
        match &*guard {
            Mount::Unclaimed(_) => State::None,
            Mount::Busy(_) => State::Busy,
            Mount::Live(live) => {
                let mut parts = Vec::new();
                match part_of(&live.published, live.older_board) {
                    Some(part) => parts.push(part),
                    None => return State::Busy,
                }
                if let Some(principal) = who.principal() {
                    if let Some(s) = live.supplements.get(&principal) {
                        match part_of(&s.slot, live.older_board) {
                            Some(part) => parts.push(part),
                            None => return State::Busy,
                        }
                    }
                }
                State::compose(&parts)
            }
        }
    }

    /// Returns the counts per account at the call's class (A-255).
    ///
    /// They are the published part's, with the principal's part's added for
    /// a session whose supplement is mounted.
    ///
    /// # Panics
    ///
    /// Panics where the engines' lock is poisoned.
    pub fn counts(&self, who: Who<'_>) -> BTreeMap<Address, usize> {
        let guard = self.read();
        let mut counts = BTreeMap::new();
        let Mount::Live(live) = &*guard else { return counts };
        let mut parts = vec![&live.published];
        if let Some(principal) = who.principal() {
            if let Some(s) = live.supplements.get(&principal) {
                parts.push(&s.slot);
            }
        }
        for slot in parts {
            if let Slot::Engine(e) = slot {
                for (account, n) in e.places.counts() {
                    *counts.entry(account).or_insert(0) += n;
                }
            }
        }
        counts
    }
}

impl Engine {
    /// Adds a range at a widening (`search.md` §4).
    ///
    /// It is read from the floor the file records, or from the start of the
    /// feed, position 0, where it records none; its pair is the genesis seed
    /// at 0 until a drain fixes it.
    fn add_range(&mut self, under: Option<Address>, grant: Option<Grant>) {
        self.header.ranges.push(RangeRecord { under, held: ChainAt { position: 0, chain: zero_chain() }, refusals: Vec::new(), bare_rows: 0, grant });
        self.cursors.push(self.header.floor.unwrap_or(0));
        self.dirty = true;
    }

    /// Lands what the re-read of `doc`, a document of `range`, answered: the
    /// unit merged, or its refusal recorded. A refresh's is noted as read.
    fn land(&mut self, range: usize, doc: &Address, read: Fetched) {
        if let Some(walk) = &mut self.walk {
            walk.read.insert(doc.clone());
        }
        match read {
            Fetched::Unit { prepared, member, kind, .. } => {
                if let Some(member) = &member {
                    self.heads.insert(doc.clone(), member.clone());
                }
                self.merge(prepared, kind, member);
            }
            Fetched::Refused(reason) => self.refuse(range, doc.clone(), reason),
            Fetched::OlderBoard | Fetched::Closed => {}
        }
    }

    /// Ends a refresh's walk ([`Consumer::reindex`]).
    ///
    /// Where it read all it had to, each range's count of changes not placed
    /// is the walk's own, and its `held` the pair the walk began at, but for a
    /// range a pending join still holds; else the counts, the cursors and the
    /// build stand as they stood before it.
    fn end_walk(&mut self, pair: &ChainAt, whole: bool) {
        let Some(walk) = self.walk.take() else { return };
        self.widening = None;
        self.dirty = true;
        if !whole {
            self.cursors = walk.cursors;
            self.building = walk.building;
            return;
        }
        for (i, unread) in walk.unread.into_iter().enumerate() {
            self.header.ranges[i].bare_rows = unread;
            if !self.pending.iter().any(|p| p.range == i) {
                self.header.ranges[i].held = *pair;
            }
        }
        self.building = None;
    }

    /// Merges a prepared unit under the write side (`search.md` §1.4).
    ///
    /// The class check and the ceiling are the crate's; the places row is
    /// written from the same delivery; every recorded refusal of the document
    /// is cleared, whichever range recorded it — the index reads at its one
    /// class, so a unit it holds is a refusal no range still stands behind,
    /// and none of them composes a state after it.
    fn merge(&mut self, prepared: Prepared, kind: Kind, member: Option<Address>) {
        let doc = prepared.key().doc().clone();
        let label = Places::first_line(prepared.unit());
        match self.index.merge(prepared) {
            Ok(()) => {
                self.changed += 1;
                self.dirty = true;
                self.places.record(doc.clone(), PlaceRecord { kind, member, label });
                for record in &mut self.header.ranges {
                    record.refusals.retain(|r| r.doc != doc);
                }
            }
            Err(IndexError::PastTheCeiling { .. }) => self.dirty = true,
            Err(_) => {}
        }
    }

    /// Records a read's refusal beside the range (`search.md` §4).
    ///
    /// It records the document and its reason — the wire's word, or the
    /// shell's own — once per document, and the newest reason is the one that
    /// stands: a document first withheld and then refused for its size is
    /// counted among those refused for size, and one refused for its size and
    /// then withheld is not (SEARCH-1437). The index reads at its one class,
    /// so the reason is every range's that records the document, whichever of
    /// them the read was made for.
    fn refuse(&mut self, range: usize, doc: Address, reason: String) {
        if range >= self.header.ranges.len() {
            return;
        }
        for (at, record) in self.header.ranges.iter_mut().enumerate() {
            match record.refusals.iter_mut().find(|r| r.doc == doc) {
                Some(standing) => {
                    self.dirty |= standing.reason != reason;
                    standing.reason.clone_from(&reason);
                }
                None if at == range => {
                    record.refusals.push(Refusal { doc: doc.clone(), reason: reason.clone() });
                    self.dirty = true;
                }
                None => {}
            }
        }
    }
}

/// Returns the composition's part for a slot.
///
/// `None` for a pending resume, which the state answers as busy.
/// `older_board` is the mount's, the same for every slot of it.
fn part_of(slot: &Slot, older_board: bool) -> Option<Part<'_>> {
    match slot {
        Slot::Faced(newer) => Some(Part::Faced(newer.clone())),
        Slot::Pending => None,
        Slot::Engine(e) => Some(Part::Index(Facts {
            stats: e.index.stats(),
            header: &e.header,
            older_board,
            building: e.building,
            widening: e.widening.clone(),
            resumed: e.resumed,
            lost: e.lost.clone(),
            aside: e.aside,
        })),
    }
}

/// What the resume decided for a loaded file.
enum Resumed {
    /// Each range's fetch fence, with the floor the ranges resumed from.
    ///
    /// The floor comes with the pair they held, where the open met
    /// `history_reclaimed`.
    Cursors(Vec<u64>, Option<(u64, ChainAt)>),
    /// The history diverged: the file moved aside with the saved pair.
    Aside(ChainAt),
    /// `history_busy` past its retries.
    ///
    /// The open leaves the file and the next poll retries.
    Pending,
}

/// Returns a fresh index of `class` for the board at `chain`.
///
/// The published index has its one range, the board's whole feed; a
/// supplement has none, its ranges a widening's.
fn fresh(class: Class, chain: &Chain) -> (Index, Header) {
    let ranges = match class {
        Class::Guest => vec![RangeRecord { under: None, held: ChainAt { position: 0, chain: zero_chain() }, refusals: Vec::new(), bare_rows: 0, grant: None }],
        Class::Principal(_) => Vec::new(),
    };
    (Index::new(class), Header { board: *chain, floor: None, ranges, head: None })
}

/// Returns the first line of a file, its `\n` included.
fn first_line(bytes: &[u8]) -> Option<&[u8]> {
    bytes.iter().position(|&b| b == b'\n').map(|at| &bytes[..=at])
}

/// Types one part's items as the index takes them (`search.md` §2.1).
///
/// Each lands at its start ordinal from `from`, pushed onto the unit's
/// `items`. A part delivers the span it asked as the document stands at the
/// part's own position — `width` positions from `from`, fewer where the
/// extent shrank under the read, the span within the extent being what a
/// delivery holds (wire.md §Content values; M6's `retrieve_v`) — and never
/// more. The unit's resident `charge` grows by each item as the index will
/// hold it — its text, its own slot, a withheld ispan's origin a component at
/// a time — counted before the item is made, against [`CEILING_BYTES`], the
/// most text the whole index holds (`search.md` §7.4): the item table rests
/// resident beside the text it counts, so one read holds no more for one
/// unit than the index holds for all.
///
/// # Errors
///
/// A part past its span is [`NOT_A_DELIVERY`], refused at the item that
/// passes it; a unit whose charge passes [`CEILING_BYTES`] is
/// [`PAST_THE_CEILING`].
fn items_of(delivered: Vec<Delivered>, from: u64, width: u64, charge: &mut u64, items: &mut Vec<Item>) -> Result<(), &'static str> {
    const SLOT: u64 = std::mem::size_of::<Item>() as u64;
    const COMPONENT: u64 = std::mem::size_of::<Nat>() as u64 + 8;
    let end = from.checked_add(width).ok_or(NOT_A_DELIVERY)?;
    let mut start = from;
    for d in delivered {
        let held = match &d {
            Delivered::Text(bytes) => SLOT.saturating_add(bytes.len() as u64),
            Delivered::Withheld { origin, .. } => {
                let components = origin.bytes().filter(|b| *b == b'.').count() as u64 + 1;
                SLOT.saturating_add(components.saturating_mul(COMPONENT))
            }
            Delivered::Atom | Delivered::Unknown { .. } => SLOT,
        };
        *charge = charge.saturating_add(held);
        if *charge > CEILING_BYTES {
            return Err(PAST_THE_CEILING);
        }
        let item = match d {
            Delivered::Text(bytes) => Item::Text { start, bytes },
            Delivered::Atom => Item::Gap { start, width: 1, kind: GapKind::Atom },
            Delivered::Withheld { origin, width } => Item::Gap {
                start,
                width,
                kind: match parse_address(&origin) {
                    Some(origin) => GapKind::Withheld { origin },
                    None => GapKind::Unknown,
                },
            },
            Delivered::Unknown { width } => Item::Gap { start, width, kind: GapKind::Unknown },
        };
        start = start.checked_add(item.width()).filter(|s| *s <= end).ok_or(NOT_A_DELIVERY)?;
        items.push(item);
    }
    Ok(())
}

/// Returns the reason a board's refusal is recorded under beside its range.
///
/// It is the wire's word where it is one (codes of `[a-z0-9_]`, a family's
/// detail after a `:`, at most [`REFUSAL_BOUND`] bytes, the longest wire.md
/// names being 28), else [`UNRECOGNIZED_REFUSAL`]: the record is saved with
/// every save and survives restarts, so it never holds a board's text of its
/// own choosing.
fn refusal_reason(key: &str) -> String {
    let word = |segment: &str| !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if key.len() <= REFUSAL_BOUND && key.split(':').all(word) {
        key.to_string()
    } else {
        UNRECOGNIZED_REFUSAL.to_string()
    }
}

/// Returns whether `doc` is an account's home that `named` names beside the
/// account's mailbox.
///
/// That is the row of an account's first mint: the board creates the
/// mailbox in the commit that mints the account's doc 1, and the row names
/// the two (wire.md §The change feed; the mailbox design §3).
fn home_beside_its_mailbox(doc: &Address, named: &[Address]) -> bool {
    let Some(account) = account_of(doc).map(|a| a.to_string()) else { return false };
    doc.to_string() == doc_1_of(&account) && named.iter().any(|other| other.to_string() == mailbox_of(&account))
}

// ── the loop's input: `GET /events` ──────────────────────────────────────

/// A handle that stops an [`Events`] iterator from another thread.
///
/// The read in progress ends it as it returns — on a line, a silence or a
/// close — a commit that line carries yielded first.
#[derive(Debug, Clone)]
pub struct Stop(Arc<AtomicBool>);

impl Stop {
    /// Stops the iterator at its next read.
    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The commit stream as the shell's loop input.
///
/// It is `GET /events` on the dialer's streamed form (`client.md` §4e.2,
/// §7; wire.md §The commit stream), each `commit` event's `log_position`
/// yielded — "React to movement by re-querying", the shell's `poll` the
/// reaction — the stream reconnected where it closes, falls silent past
/// `SILENCE_BOUND` (a read that times out short of it is silence on a live
/// stream, which the stream survives), or writes a line past
/// `EVENT_LINE_BOUND`; every attempt after the first waits
/// `RECONNECT_WAIT`, so a board that refuses the stream is dialed four times
/// a second at most. The initial event after a reconnect is "potentially
/// having skipped history" and so a poll like any other. The wire's stream
/// never ends on its own, so one that opens after an attempt before it may be
/// a board that started again, and [`Events::reopened`] says so. The consumer
/// is the shell's: this iterator carries the transport alone and the thread
/// it runs on is the embedder's.
pub struct Events<'b> {
    board: &'b Board,
    body: Option<Box<dyn BufRead + Send>>,
    stop: Arc<AtomicBool>,
    event: Option<String>,
    /// The line read so far, kept across a read that timed out.
    ///
    /// A line the board writes slowly is so read whole.
    line: Vec<u8>,
    /// When the stream last answered a line, or opened.
    heard: Instant,
    /// A connect was attempted: every later one waits [`RECONNECT_WAIT`].
    attempted: bool,
    /// A stream opened past the first attempt, not yet asked about.
    reopened: bool,
}

/// Returns the stream over `board`'s `/events`.
pub fn events(board: &Board) -> Events<'_> {
    Events {
        board,
        body: None,
        stop: Arc::new(AtomicBool::new(false)),
        event: None,
        line: Vec::new(),
        heard: Instant::now(),
        attempted: false,
        reopened: false,
    }
}

impl Events<'_> {
    /// Returns a handle to stop this iterator.
    pub fn stopper(&self) -> Stop {
        Stop(self.stop.clone())
    }

    /// Returns whether the stream has opened again since this was last asked.
    ///
    /// It has where an attempt before the one that opened it failed, or
    /// opened a stream that ended: the board may have started again between
    /// the two. It is no proof of a start — a broken connection and a stream
    /// silent past its bound are dialed again too — and the board gives none.
    /// Ask it as a commit is yielded, ahead of the poll that commit is for.
    pub fn reopened(&mut self) -> bool {
        std::mem::take(&mut self.reopened)
    }

    fn connect(&mut self) -> Result<(), Halt> {
        let head = RequestHead { method: Method::Get, path: "/events".to_string(), headers: Vec::new(), content_length: None, awaited: 0 };
        let mut empty = io::empty();
        let resp = self.board.dialer().stream(self.board.dialed(), &head, &mut empty, &mut |_| {})?;
        if resp.status != 200 {
            return Err(Halt::Dial(crate::dial::DialError::Response(format!("`GET /events` answered {}", resp.status))));
        }
        let body: Box<dyn Read + Send> = resp.body;
        self.body = Some(Box::new(BufReader::new(body)));
        self.heard = Instant::now();
        Ok(())
    }

    /// Drops the stream, to be dialed again.
    ///
    /// The line and the event read on it are the old stream's.
    fn hang_up(&mut self) {
        self.body = None;
        self.line.clear();
        self.event = None;
    }
}

impl Iterator for Events<'_> {
    type Item = Result<u64, Halt>;

    fn next(&mut self) -> Option<Result<u64, Halt>> {
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return None;
            }
            if self.body.is_none() {
                let again = std::mem::replace(&mut self.attempted, true);
                if again {
                    thread::sleep(RECONNECT_WAIT);
                }
                if let Err(halt) = self.connect() {
                    return Some(Err(halt));
                }
                self.reopened |= again;
            }
            let body = self.body.as_mut().expect("connected above");
            let room = EVENT_LINE_BOUND.saturating_sub(self.line.len() as u64);
            let read = Read::take(&mut **body, room).read_until(b'\n', &mut self.line);
            match read {
                Ok(0) => {
                    // The stream closed.
                    self.hang_up();
                    continue;
                }
                Ok(_) if self.line.last() != Some(&b'\n') => {
                    if self.line.len() as u64 >= EVENT_LINE_BOUND {
                        // A line past the bound: no event is that long.
                        self.hang_up();
                    }
                    continue;
                }
                Ok(_) => {}
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    // A read that timed out: silence on a live stream, dead
                    // past the bound.
                    if self.heard.elapsed() >= SILENCE_BOUND {
                        self.hang_up();
                    }
                    continue;
                }
                Err(_) => {
                    // A broken connection: dialed again.
                    self.hang_up();
                    continue;
                }
            }
            self.heard = Instant::now();
            let line = std::mem::take(&mut self.line);
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end_matches(['\r', '\n']);
            if let Some(event) = line.strip_prefix("event:") {
                self.event = Some(event.trim().to_string());
            } else if let Some(data) = line.strip_prefix("data:") {
                if self.event.as_deref() == Some("commit") {
                    let v: Value = serde_json::from_str(data.trim()).unwrap_or(Value::Null);
                    if let Some(position) = v["log_position"].as_u64() {
                        return Some(Ok(position));
                    }
                }
            } else if line.is_empty() {
                self.event = None;
            }
        }
    }
}
