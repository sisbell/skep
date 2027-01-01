//! [`Shell`], the core (the dev provider record §2.2 (B)).
//!
//! It holds the boards the shell is opened over, each dialed through the one
//! logging dialer and named to the page by an opaque reference; the sessions
//! it holds, each named by a reference in the token's place, so the page
//! never holds a token; the session mode the shell was started in — bare as
//! the run's principal on the permissive board, the keyless session that
//! reads alone, or signed content-scoped with a dev key in the store, which
//! writes too (both selectable per run); and one method per row of
//! `client.md` §4b.1 — and of `places`, the document index's listing beside
//! `search` (A-255), of `publication.standing`, the read of a draft's
//! standing (skep #864), and of `history.past`, the read of a draft's past
//! state (skep #853) — each taking the row's input as a value and answering
//! the row's output or a [`Refusal`] under the row's armed name, the board's
//! own refusals carried verbatim — and of `changes`, the change feed's page
//! from a position at the session's class, or narrowed to its drafts, or as
//! a guest the published feed's, and each under an address where one is
//! named — a draft's history — read for a client that comes back to a
//! board. The row methods are this module's alone behind one door,
//! [`Shell::call`], which dispatches on the bridge's spelling — one arm per
//! call, the compiler holding the match exhaustive — and logs every call, so
//! no call reaches a row past the log; [`Shell::fetch`] alone is public
//! beside it, because it streams; it logs its own call as `call` does. The
//! ten ceremonial rows — the key store's two and the eight walks over
//! `skep_client::ceremony` — are the child module `ceremony`'s, `pub(super)`
//! to the door; a transport runs each call on the connection's thread. The
//! page's two answers, [`Shell::answer`] and [`Shell::cancel`], route to the
//! walk that asked; the secret and consent moments of a walk go to the dev
//! arm the run named ([`ArmConfig`]) — or, under [`ArmConfig::Refuse`], the
//! setting of a client with no person present, are refused `person_required`
//! and answered by nothing. A death signal a call meets ends the session by
//! the one sequence the board's feed thread runs too (`Sessions::end`) — the
//! reason derived on the call's thread, the swap and the `session-died` run
//! on the board's feed thread — and the call answers `session_died` with the
//! reason that sequence derived, save a burst's `op`: the hold holds the
//! burst `session_died` before the end — the signal met at its dial, or at
//! the read its shift or its moved hold makes after the board refused it as
//! typed against an older state — and the call answers `held` once the line
//! carries that reason (`Holds::note_death`, §3c.4); a later call on
//! the ended reference, or on one of an earlier run of the shell, is
//! answered `session_died` too, with the reason kept or the restart arm
//! ([`Shell::session`]).
//! The four `publication` rows — the panel, the four numbers, the one
//! request composed, signed and sent, the cancel — are the child module
//! `publication`'s, `pub(super)` to the door, with the panels they stand on,
//! and `publication.standing` beside them, the read of a draft's standing
//! that stands on no panel.
//! The four `merge` rows — the composition landed in a draft, the shot
//! carrying the supersession claim with the record after it, the undo, the
//! withdrawal — are the child module `merge`'s, `pub(super)` to the door,
//! with the compositions they stand on. The two `history` rows — a draft's
//! past state read and mapped with nothing written, `history.past`, and made
//! current by one write, `history.restore`, typed against the page's own
//! state of the draft (B3-S7) — are the child module `history`'s,
//! `pub(super)` to the door.
//! The `text` family's five rows — `text.replace`, a text edit of a draft
//! that replaces the bytes that differ alone, so every byte it did not
//! change keeps its identity, `text.edit`, several such edits in one
//! call, each made as its minimal changes and all of them landed or none,
//! in one commit (skep #1079, #1082), its landed answer showing the lines
//! it changed (skep
//! #1080), `text.move`, whole lines of a draft moved by identity, by one
//! `rearrange` about their starts, its landed answer showing them where
//! they now stand (skep #1085), `text.mark`, a private copy of a draft's
//! whole content by identity to diff against later, and `text.diff`, what
//! changed in a draft since such a document, told by identity and written
//! nowhere (skep #1091), each made of the `op`, `held`, `resolve` and
//! `changes` rows' calls within the one call the log keeps — are the child
//! module
//! `text`'s, `pub(super)` to the door, with the two caps it keeps
//! ([`MAX_DRAFT_POSITIONS`], [`MAX_NEW_BYTES`]) and the figures of those
//! rows ([`ROWS_CONTEXT_LINES`], [`ROWS_MAX_RUN`], [`ROWS_RUN_HEAD`],
//! [`ROWS_RUN_TAIL`], [`ROWS_MAX_LINE_CHARS`], [`ROWS_MAX_BYTES`]).
//! The bursts a session sends with an `id`, and
//! the FOLLOWER writes the page hands over with them — a `make_link`, a
//! `nullify` or a `delete` sent with `after`, written at its burst's ack,
//! its pieces resolved against the insert's words, and at the shell's stop
//! before any session closes (§3c.6) — are the child module `follow`'s
//! table, which the `op` row enters and waits on, and which the page's
//! `close` waits on before it sends the frames it carries and ends the
//! session.
//!
//! **This machine's notebook** (foundations §3.4 F-C1; L1). Where the verb
//! that runs the own node hands the shell its start and its stop
//! ([`NodeControl`], [`ShellOptions::node_control`]), the node stands
//! stopped from the open, the stop set before the board's feed thread reads
//! the board, so no `daemon` event is said before the person's act, and its
//! board is out of `boards()`. `node.start`, the notebook door's act, asks
//! the write door a ceremony asks, runs the control's start, hands the
//! board's `/health` to the hold, and lists the board as `Running` is said.
//! Every stop the shell makes of the node says `Stopped` first, then runs
//! the control's stop, so the board's feed says nothing of the node going
//! down; a stop whose `/health` read finds the board unclaimed takes it out
//! of the list first (L1 part 1). `node.stop`, the person's stop, stops the
//! node whatever the read finds, a board read claimed or not read staying
//! listed; the claim ceremony's cancel or close at that board stops it only
//! where the read finds it unclaimed, a node read claimed, or not read, left
//! for the verb to stop at quit. `node.restart`, the act that clears a halt,
//! a poison or a silence (§3c.4: a restart alone clears `poisoned` and
//! `halted`), asks the start's door before it stops anything, stops a node
//! not yet stopped with no read and the list left as it stands, then starts
//! it as `node.start` does: a stopped notebook's restart is its start. One
//! lock holds every start and stop the shell makes of its node.
//!
//! **What the shell refuses without asking.** A write frame in the guest
//! form ([`WRITE_KINDS`]; the board would answer `unauthenticated`, so no
//! dial is made); and, at ONE WRITE DOOR every write the shell sends meets
//! before any dial and any read the write makes ([`Shell::write_door`]; the
//! held store's shape (vi) item 4), in one order: a write under a bare
//! session — the keyless session reads alone (foundations §3.3 state 3), so
//! no `bare` write of this shell's is ever committed
//! (`write_in_bare_session`, `SessionEntry::may_write`); a write at a board
//! whose held store another shell holds — a frame, a row of the publication
//! or merge family, the restore, the text edit, and every ceremony that
//! writes to the board — ONE SHELL PER DATA DIRECTORY (§3c.3): until a second
//! launch hands its address to the running client and exits, the second window
//! reads alone at the board, runs no ceremony there (skep #829) and starts no
//! notebook there, nothing held and nothing sent (`another_window`,
//! `Holds::another_window`), a ceremony's door touching the board's store
//! first, so a window that has opened no session there meets the board's locks
//! as they stand (`Holds::touch_store`; skep #880); a write of a kind
//! the hold never holds (`hold::UNHOLDABLE_WRITES` — the mint among them,
//! skep #868 — the shot, the restore's and the merge rows' writes) while a
//! hold stands at the board, refused at once with its cause (`stopped`,
//! `poisoned`, `halted`), never held and never dialed
//! (`Holds::unholdable_refusal`; skep #850);
//! and a whole-draft write — `history.restore`, `merge.compose` over `into`
//! or over the draft a merge record of the principal's names, `merge.land`,
//! `merge.undo`, `merge.withdraw`, `publication.confirm` over the rendering
//! draft and every draft `also` names — while a line of the acting
//! principal's stands held on a draft it writes, in any state, refused
//! `held_lines` naming the draft and the count (`Holds::held_lines`; §3c.4,
//! THE HELD-LINES GATE; skep #849, #854) — the burst writes not gated, a
//! burst on such a draft held `behind` the standing lines as before, and an
//! `edit` gated as those writes are: `text.replace`, `text.edit` and an
//! `edit` frame through `op` each ask the gate of the draft the edit names,
//! an edit being no burst, which would land ahead of a held line (skep
//! #1082); `resolve(send)` under a bare
//! session, refused by its own row (`write_in_bare_session`): it sends no
//! write itself — the lines it hands back go out by a resend, which sends
//! under no bare session — so it asks no door, and it stands at another
//! window (§3c.3); a
//! `publish` frame under a session (`publish_is_a_call`: a publication
//! crosses as `publication.confirm`, the shell composing the one request
//! from the panel it holds, since the page composes no write — §4b.1's `op`
//! row, decision 1 (b)); a grant of a whole account to every account
//! (`whole_account_to_everyone`: it would open each draft of the account, and
//! each later one as it is written — PUB-2853); an `after` in the guest form,
//! beside an `/op-at` frame or a frame that is no `make_link`, no `nullify` and
//! no `delete`, a piece of a follower standing anywhere but among a
//! `make_link`'s `from` or `to` spans or a delete's anchors, and a delete
//! follower's anchors not of the follower's form, each `malformed_args`
//! (`Follower::of`); and a call's arguments not of its row's form (`shapes`'
//! declarations): a required member absent or of another form (`accept`'s
//! `address`, absent, answers `no_address`), and an optional member present in
//! another form, refused `malformed_args` naming it before any dial — never
//! read as absent; absent or `null`, an optional member is the row's default.
//! Nothing else of a frame: `op` is a frame pipe, the frame's semantics the
//! wire's, and a credential act from the page is refused by the daemon's own
//! `content_session` beneath the shell. Every other `/op` under a session,
//! `/op-at`'s aside, goes by the hold's one path (`Holds::send`): what a burst
//! is refused at the act for (`Burst::admit`), what is held and what is
//! reissued within the call are the hold's to say — the standing hold's cause
//! asked once more there as the door's check behind the shell's, for a follower
//! write sent at its burst's ack — and what a signed session's attest signs is
//! `SessionEntry::attest`'s. Where this shell does not reach a row — `upload`
//! and `restore`, the media rows (the past state's two `history` rows are
//! others) — the call answers `not_reached` naming where it stops, never a
//! silent stub: `skep-client` sends a file and fetches one held to its cell,
//! behind its `tree` feature, which this shell does not turn on, and holds
//! nothing that makes a picture's document, inserts its cell or links its type;
//! `fetch` reaches the dialer's streamed form and no further (the §Recovery
//! order of the media design is not run here).

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use serde_json::{json, Value};
use skep_address::{Address, Level};
use skep_client::address::{account_of, is_address_text, parse_address};
use skep_client::board::frames::T_GRANT;
use skep_client::board::{AtAnswer, Board, Rejection};
use skep_client::derive::Mode;
use skep_client::dial::{Headers, Method, RequestHead};
use skep_client::halt::Halt;
use skep_client::search::{QueryTooLong, SearchOpts, QUERY_BOUND};
use skep_client::sheet::render_inert;
use skep_client::store::{FileStore, KeyFacts};
use skep_client::publication::Fault;
use skep_client::unsealed::{no_link_to, no_share_of_a_change, no_version_by_hand, said_not_known, KeptIn, LinkEnds, NoShare, Of, Unknown};
use skep_client::Origin;

use crate::dev_arm::DevArm;
use crate::events::{Event, EventBus, EventName};
use crate::feed::{answer_without_index, changes_since, places_without_index, query_too_long, BridgeSearchOpts, ChangesRead, Feed, FeedThreads, Searcher, Shared};
use crate::held::{Anchors, CopiesOwed, MAX_BURST_ID_BYTES};
use crate::hold::{AtDeath, BoardState, Holds, OpAnswer, ResolveAct, Resolved, Verdict};
use crate::log::{CallOutcome, Log, ShellDialer};
use crate::person::{Answerer, Pending};
use crate::refs::{session_run, BoardEntry};
use crate::refusal::{Name, Refusal};
use crate::script;
use crate::sessions::{self, SessionEntry, Sessions};
use crate::wire::{json_len, WRITE_KINDS};
use crate::Talk;

mod ceremony;
mod follow;
mod gaps;
mod publication;
mod history;
mod merge;
mod text;

use follow::{Closing, Followed, Follower, Followers, FOLLOW_AT_STOP};
use merge::Merges;
use publication::{address_arg, clipped, Publications};
pub use text::{MAX_DRAFT_POSITIONS, MAX_NEW_BYTES, ROWS_CONTEXT_LINES, ROWS_MAX_BYTES, ROWS_MAX_LINE_CHARS, ROWS_MAX_RUN, ROWS_RUN_HEAD, ROWS_RUN_TAIL};

/// The session mode a run names, both arms selectable per run.
///
/// Bare opens each session as the principal on the permissive board, a
/// session for reading alone; signed opens it content-scoped with the
/// store's key for the principal, a session that writes too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionMode {
    /// The bare bind as `principal`: the keyless session, which reads alone.
    ///
    /// It is foundations §3.3 state 3's session: every write under it is
    /// refused `write_in_bare_session` before any dial.
    Bare {
        /// The principal the run's sessions and ceremonial rows act as.
        ///
        /// They act as it where a call names none, save `claim`, which leaves
        /// the default to its walk.
        principal: u64,
    },
    /// The signed content-scoped handshake as `principal`, which writes.
    ///
    /// It opens under the key the store holds for the principal.
    Signed {
        /// The principal the run's sessions and ceremonial rows act as.
        ///
        /// They act as it where a call names none, save `claim`, which leaves
        /// the default to its walk.
        principal: u64,
    },
}

impl SessionMode {
    /// Returns the principal the mode names.
    pub fn principal(self) -> u64 {
        match self {
            SessionMode::Bare { principal } | SessionMode::Signed { principal } => principal,
        }
    }

    /// Returns the mode's name.
    pub fn name(self) -> &'static str {
        match self {
            SessionMode::Bare { .. } => "bare",
            SessionMode::Signed { .. } => "signed",
        }
    }
}

/// Who answers the secret and consent moments of a walk (`client.md` §4b.3).
///
/// It is the dev arm a run names — the auto-answer, the default, or a
/// script's answers — or no one, every such moment refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ArmConfig {
    /// The auto arm, which answers like a developer on a throwaway board.
    ///
    /// Each moment is answered that way, and the anchor files are placed
    /// beside the store.
    #[default]
    Auto,
    /// A script's answers, one per moment in order (`script`'s grammar).
    Script(Vec<script::Answer>),
    /// No person is present: an agent's client, or any unattended one.
    ///
    /// Every secret and consent moment is refused `person_required`, answered
    /// by no arm and sent to no page, and the walk is abandoned there; public
    /// moments still cross to the page as `moment` events, and a native
    /// statement is said on `Talk` as the arm would say it. A merge is then
    /// an agent's (`shell/merge.rs`, `Surface`): a gap it settles is recorded
    /// `resolved_by` `agent`, and a take-back of its landing or withdrawal is
    /// typed against that write's own position, so a change since, the
    /// agent's own among them, refuses it `arrangement_moved`.
    Refuse,
}

/// What a shell is opened over.
///
/// It holds [`ShellOptions::new`]'s four, and the three a run may set beside
/// them. Its `Debug` leaves out the `Talk` sink, a closure, and the node's
/// control.
#[derive(Clone)]
#[non_exhaustive]
pub struct ShellOptions {
    /// The boards, each a canonical origin dialed and signed at itself.
    ///
    /// They are distinct ([`Shell::open`]'s precondition).
    pub boards: Vec<Origin>,
    /// The dev key store, a throwaway directory and never `~/.skep`.
    ///
    /// At this pin it is also the data directory the index and the held
    /// store sit under (`client.md` §3c.1, §4e.4's drift).
    pub store_dir: PathBuf,
    /// The session mode every `session` call opens under.
    pub session_mode: SessionMode,
    /// Who answers the secret and consent moments: the auto arm unless set.
    pub arm: ArmConfig,
    /// Where the talk lines go.
    pub talk: Talk,
    /// The board that is the shell's own node, where the verb runs one.
    ///
    /// It is `probe()`'s subject, and one of `boards` ([`Shell::open`]'s
    /// precondition).
    pub own_node: Option<Origin>,
    /// The own node's start and stop, where the verb hands the shell them.
    ///
    /// Given, the node stands stopped from the open and its board is out of
    /// `boards()` until `node.start` or `node.restart` starts it (L1); none,
    /// the verb starts and stops the node itself and reports each by
    /// [`Shell::set_node_state`], and `node.start`, `node.stop` and
    /// `node.restart` are refused `no_own_node`. It is given beside `own_node`
    /// alone ([`Shell::open`]'s precondition).
    pub node_control: Option<Arc<dyn NodeControl>>,
}

impl ShellOptions {
    /// Returns options for a shell over `boards`, its key store at `store_dir`.
    ///
    /// Its sessions open in `session_mode` and its talk lines go to `talk`;
    /// the dev arm answers itself, and no own node or node control is set.
    pub fn new(boards: Vec<Origin>, store_dir: PathBuf, session_mode: SessionMode, talk: Talk) -> ShellOptions {
        ShellOptions { boards, store_dir, session_mode, arm: ArmConfig::default(), talk, own_node: None, node_control: None }
    }
}

impl fmt::Debug for ShellOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellOptions")
            .field("boards", &self.boards)
            .field("store_dir", &self.store_dir)
            .field("session_mode", &self.session_mode)
            .field("arm", &self.arm)
            .field("own_node", &self.own_node)
            .finish_non_exhaustive()
    }
}

/// The own node's state as the verb that owns it reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeState {
    /// The node is running.
    Running,
    /// The node is stopped.
    Stopped,
}

/// The start and the stop of this machine's own node (L1).
///
/// The verb that runs the node hands it to the shell
/// ([`ShellOptions::node_control`]). The shell starts the node at the
/// notebook door's act, the `node.start` call, and at `node.restart`; it
/// stops it at the person's `node.stop`, at `node.restart` before its
/// start, and at the claim ceremony's cancel or close where the board reads
/// unclaimed — each from the thread of the call that acts, the shell's
/// stop's among them, and one at a time. A start follows a stop as often as
/// the person asks, at the origin the shell holds for the node.
pub trait NodeControl: Send + Sync {
    /// Starts the node at the origin the shell holds for it.
    ///
    /// A node already running is left running, and the start answers `Ok`.
    ///
    /// # Errors
    ///
    /// Returns why the node did not start, the node then stopped: the
    /// refusal of the call that asked, `node.start` or `node.restart`, a
    /// path its face names said in the shell's own window and never sent to
    /// the page (§4b.3).
    fn start(&self) -> Result<(), Halt>;

    /// Stops the node: its orderly stop.
    ///
    /// A node already stopped is left stopped. The call that asks waits on
    /// it under the node's lock, however long the orderly stop takes. The
    /// orderly stop has no bound of its own: a daemon whose handler or
    /// checkpoint never returns (a disk I/O that hangs, a deadlock) never
    /// finishes it, and the call waits with it, the node's lock held.
    fn stop(&self);
}

/// Who sends a write through the shell's one write door
/// ([`Shell::write_door`]).
#[derive(Clone, Copy)]
pub(super) enum Writer<'a> {
    /// A row under a session: a frame through `op`, a row of the publication
    /// or merge family, the restore.
    Session(&'a SessionEntry),
    /// A ceremony, or the notebook's start or restart: the board it acts at.
    ///
    /// A ceremony runs the library's walk under no session of this shell's,
    /// so the door touches the board's held store before it answers
    /// ([`Holds::touch_store`]).
    Board(&'a BoardEntry),
}

/// One write as the shell's one write door reads it ([`Shell::write_door`]):
/// what its refusal names, the wire op the standing hold judges it by, and
/// the drafts it sets whole.
pub(super) struct Write<'a> {
    named: Named<'a>,
    /// The op the standing hold judges (`hold::UNHOLDABLE_WRITES`): a frame's
    /// own, or the first write a row dials; `None` for a write judged by no
    /// standing hold — a ceremony's, `publication.open`'s, which writes
    /// nothing, and a follower's, whose burst's hold answers for it.
    kind: Option<&'a str>,
    /// The drafts the write sets whole, each asked for its held lines.
    drafts: Vec<String>,
}

/// What a write's refusal names: the frame's `op`, or the row's `call`.
#[derive(Clone, Copy)]
enum Named<'a> {
    Op(&'a str),
    Call(&'a str),
}

impl<'a> Write<'a> {
    /// A write frame through `op`: named and judged by its op.
    pub(super) fn frame(op: &'a str) -> Write<'a> {
        Write { named: Named::Op(op), kind: Some(op), drafts: Vec::new() }
    }

    /// A follower write through `op` (§3c.6): named by its op and judged by
    /// its burst's hold — its burst held, the follower is refused
    /// `not_followed` with the hold's cause, and sent at the burst's ack it
    /// meets the hold's own check (`Holds::send`), a link write's refusal
    /// under a standing hold and a delete's hold — so the standing hold is
    /// not asked of it ahead of its burst.
    pub(super) fn follower(op: &'a str) -> Write<'a> {
        Write { named: Named::Op(op), kind: None, drafts: Vec::new() }
    }

    /// A row named `call` whose first write dials the wire op `kind`.
    pub(super) fn call(call: &'a str, kind: &'a str) -> Write<'a> {
        Write { named: Named::Call(call), kind: Some(kind), drafts: Vec::new() }
    }

    /// A row named `call` that writes nothing a standing hold judges.
    ///
    /// It is a ceremony, whose walk's writes are the library's,
    /// `publication.open`, which reads, `node.start` or `node.restart`,
    /// which starts the node, or the call of the `text` family whose one
    /// write is a burst, `text.move`, its write a frame sent through `op`,
    /// meeting the door again on that row's path. `text.replace` and
    /// `text.edit`, whose one write is an `edit` frame, and `text.mark`,
    /// whose first write is a mint, are judged by it ([`Write::call`]).
    pub(super) fn unjudged(call: &'a str) -> Write<'a> {
        Write { named: Named::Call(call), kind: None, drafts: Vec::new() }
    }

    /// The write over `drafts` whole: the held-lines gate asks each, in
    /// this order.
    pub(super) fn over(mut self, drafts: impl IntoIterator<Item = String>) -> Write<'a> {
        self.drafts.extend(drafts);
        self
    }

    /// The refusal's detail: `{"op": …}` for a frame, `{"call": …}` for a
    /// row.
    fn named(&self) -> Value {
        match self.named {
            Named::Op(op) => json!({"op": op}),
            Named::Call(call) => json!({"call": call}),
        }
    }

    /// The call the write names, for the refusals past the door that name
    /// it; a frame's op where it names no call.
    pub(super) fn call_name(&self) -> &'a str {
        match self.named {
            Named::Op(op) | Named::Call(op) => op,
        }
    }
}

/// One call of the bridge, as [`Shell::call`] dispatches it.
///
/// It is a call of §4b.1 — the `publication` family's four, the `merge`
/// family's four, `history.restore`, the past state the merge row draws
/// beside them, and `held.show`, the `held` row's call for the halt face's
/// own act, among them — this machine's notebook's three acts beside
/// `probe`, the door's act `node.start`, the stop `node.stop` and the
/// restart `node.restart` (L1), the read of a draft's standing beside the
/// publication family, `publication.standing` (skep #864), the price of a
/// publication with no panel stood, `publication.price`, the read of a
/// past state before its restore, `history.past` (skep #853), the document
/// index's listing `places` (A-255), the text edit of a draft,
/// `text.replace` (skep #1070), several of them in one call, `text.edit`
/// (skep #1079), whole lines of a draft moved by identity, `text.move`
/// (skep #1085), a mark of a draft to diff against, `text.mark`, what
/// changed in a draft since one, `text.diff` (skep #1091), or the change
/// feed's page `changes`: one
/// arm per call, which the compiler holds exhaustive, and the list a
/// transport admits a call by, [`CALLS`], spelled from `Call::ALL` — so no
/// call is listed that the dispatch does not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Boards,
    Session,
    Close,
    Keygen,
    Fingerprint,
    Claim,
    Enroll,
    Bind,
    Recover,
    Rotate,
    Retire,
    Handoff,
    Accept,
    Health,
    Probe,
    NodeStart,
    NodeStop,
    NodeRestart,
    Op,
    PublicationOpen,
    PublicationCount,
    PublicationConfirm,
    PublicationCancel,
    PublicationStanding,
    PublicationPrice,
    MergeCompose,
    MergeLand,
    MergeUndo,
    MergeWithdraw,
    HistoryPast,
    HistoryRestore,
    Upload,
    Fetch,
    Restore,
    Search,
    Places,
    Held,
    HeldShow,
    Resolve,
    TextReplace,
    TextEdit,
    TextMove,
    TextMark,
    TextDiff,
    Changes,
}

impl Call {
    /// Every call, in §4b.1's order.
    ///
    /// `node.start`, `node.stop` and `node.restart` stand after `probe`, whose
    /// answer each gives; the `publication` family after `op`, whose publish
    /// arm it carries, its two reads closing it — a draft's standing, and a
    /// price with no panel stood — and the
    /// `merge` family after it, whose shot its landing rides, `history.past`
    /// and `history.restore` closing the merge row that draws the restore, the
    /// read before the write; `places` stands beside `search`, `held.show`
    /// after `held`, whose row owes it, the `text` family's `text.replace`,
    /// `text.edit`, `text.move`, `text.mark` and `text.diff` after
    /// `resolve`, the rows they are made of standing before them, and the
    /// change feed's `changes` last.
    const ALL: [Call; 45] = [
        Call::Boards,
        Call::Session,
        Call::Close,
        Call::Keygen,
        Call::Fingerprint,
        Call::Claim,
        Call::Enroll,
        Call::Bind,
        Call::Recover,
        Call::Rotate,
        Call::Retire,
        Call::Handoff,
        Call::Accept,
        Call::Health,
        Call::Probe,
        Call::NodeStart,
        Call::NodeStop,
        Call::NodeRestart,
        Call::Op,
        Call::PublicationOpen,
        Call::PublicationCount,
        Call::PublicationConfirm,
        Call::PublicationCancel,
        Call::PublicationStanding,
        Call::PublicationPrice,
        Call::MergeCompose,
        Call::MergeLand,
        Call::MergeUndo,
        Call::MergeWithdraw,
        Call::HistoryPast,
        Call::HistoryRestore,
        Call::Upload,
        Call::Fetch,
        Call::Restore,
        Call::Search,
        Call::Places,
        Call::Held,
        Call::HeldShow,
        Call::Resolve,
        Call::TextReplace,
        Call::TextEdit,
        Call::TextMove,
        Call::TextMark,
        Call::TextDiff,
        Call::Changes,
    ];

    /// Returns the call as the bridge spells it.
    const fn as_str(self) -> &'static str {
        match self {
            Call::Boards => "boards",
            Call::Session => "session",
            Call::Close => "close",
            Call::Keygen => "keygen",
            Call::Fingerprint => "fingerprint",
            Call::Claim => "claim",
            Call::Enroll => "enroll",
            Call::Bind => "bind",
            Call::Recover => "recover",
            Call::Rotate => "rotate",
            Call::Retire => "retire",
            Call::Handoff => "handoff",
            Call::Accept => "accept",
            Call::Health => "health",
            Call::Probe => "probe",
            Call::NodeStart => "node.start",
            Call::NodeStop => "node.stop",
            Call::NodeRestart => "node.restart",
            Call::Op => "op",
            Call::PublicationOpen => "publication.open",
            Call::PublicationCount => "publication.count",
            Call::PublicationConfirm => "publication.confirm",
            Call::PublicationCancel => "publication.cancel",
            Call::PublicationStanding => "publication.standing",
            Call::PublicationPrice => "publication.price",
            Call::MergeCompose => "merge.compose",
            Call::MergeLand => "merge.land",
            Call::MergeUndo => "merge.undo",
            Call::MergeWithdraw => "merge.withdraw",
            Call::HistoryPast => "history.past",
            Call::HistoryRestore => "history.restore",
            Call::Upload => "upload",
            Call::Fetch => "fetch",
            Call::Restore => "restore",
            Call::Search => "search",
            Call::Places => "places",
            Call::Held => "held",
            Call::HeldShow => "held.show",
            Call::Resolve => "resolve",
            Call::TextReplace => "text.replace",
            Call::TextEdit => "text.edit",
            Call::TextMove => "text.move",
            Call::TextMark => "text.mark",
            Call::TextDiff => "text.diff",
            Call::Changes => "changes",
        }
    }

    /// Returns the call the bridge spells `name`.
    fn named(name: &str) -> Option<Call> {
        Call::ALL.into_iter().find(|call| call.as_str() == name)
    }
}

/// The bridge's forty-four calls, as it spells them, in its order.
///
/// They are §4b.1's thirty-two — the `publication` family's four, the
/// `merge` family's four, `history.restore` and `held.show` among them —
/// this machine's notebook's three acts, `node.start`, `node.stop` and
/// `node.restart` (L1), the read of a draft's standing,
/// `publication.standing` (skep #864), the price of a publication with no
/// panel stood, `publication.price`, the read of a past state before its
/// restore, `history.past` (skep #853), the document index's listing,
/// `places` (A-255), the text edit of a draft, `text.replace` (skep #1070),
/// several of them in one call, `text.edit` (skep #1079), whole lines of a
/// draft moved by identity, `text.move` (skep #1085), a mark of a draft to
/// diff against, `text.mark`, what changed in a draft since one,
/// `text.diff` (skep #1091), and the change feed's page, `changes`: the
/// list a transport admits a call by, every name of it one [`Shell::call`]
/// answers.
pub const CALLS: [&str; Call::ALL.len()] = {
    let mut names = [""; Call::ALL.len()];
    let mut i = 0;
    while i < names.len() {
        names[i] = Call::ALL[i].as_str();
        i += 1;
    }
    names
};

/// A fetched blob: the head of the board's `200` and its body, read to close.
///
/// Every other status is a refusal; its call is logged as the body is
/// dropped.
#[non_exhaustive]
pub struct Fetched {
    /// The head of the board's `200`.
    pub headers: Headers,
    /// The body, read to close.
    pub body: Box<dyn Read + Send>,
}

impl fmt::Debug for Fetched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fetched({} headers)", self.headers.0.len())
    }
}

/// A fetched body as [`Shell::fetch`] hands it out.
///
/// It is the board's stream, the bytes read through it counted, and the
/// call logged once, as it is dropped — `CallOutcome::Stream`, `bytes_out`
/// the bytes its reader took — so the call is the log's whether its body is
/// read to the end or dropped part-way, a page that hangs up mid-stream
/// among them.
struct LoggedBody {
    body: Box<dyn Read + Send>,
    log: Arc<Log>,
    bytes_in: usize,
    bytes_out: usize,
    started: Instant,
}

impl Read for LoggedBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.body.read(buf)?;
        self.bytes_out += n;
        Ok(n)
    }
}

impl Drop for LoggedBody {
    fn drop(&mut self) {
        self.log.call(Call::Fetch.as_str(), self.bytes_in, self.bytes_out, self.started.elapsed(), CallOutcome::Stream);
    }
}

/// The shell.
///
/// Dropping it stops it ([`Shell::shutdown`]): no feed thread, open session
/// or `held/<chain>/` lock of it outlives it, and each board's `/events`
/// reader, asked to stop, ends at its next read.
pub struct Shell {
    boards: Vec<Arc<BoardEntry>>,
    /// Each board's feed handle by the board's reference, fixed at the open.
    ///
    /// A call waiting on one board's feed thread holds nothing another call
    /// needs.
    feeds: Vec<(String, Feed)>,
    /// Each board's two feed threads, taken and stopped at the shell's stop.
    threads: Mutex<Vec<FeedThreads>>,
    sessions: Arc<Sessions>,
    bus: Arc<EventBus>,
    pending: Arc<Pending>,
    /// Who answers the secret and consent moments.
    ///
    /// It is the dev arm, or no one under [`ArmConfig::Refuse`], where the
    /// person refuses each.
    arm: Arc<Answerer>,
    log: Arc<Log>,
    /// The one dialer every board dials through, cloned.
    ///
    /// Every board — the shell's own and a guest form's — dials through it:
    /// one record, one stop (`ShellDialer::stop`, at [`Shell::shutdown`]), so
    /// a feed thread a board holds in a read without end is freed at its next
    /// exchange.
    dialer: ShellDialer,
    store: Arc<FileStore>,
    /// The held-burst holds (§3c).
    ///
    /// They are the one path of every `/op` the `op` row sends under a
    /// session, the queue `held` and `resolve` read and act on, the halted
    /// file `held.show` shows and `halted_file` reads, the own node's stopped
    /// state, and the resend the boards' feed threads drive.
    holds: Arc<Holds>,
    /// The publication panels (§4b.1's `publication` family).
    ///
    /// One family per (board, principal), the standing panel and the held
    /// ones behind it, each dying with the session it stands under — dropped
    /// by the bus's watcher at `session-died`, whichever thread met the
    /// death.
    publications: Arc<Publications>,
    /// The merge compositions (§4b.1's `merge` family).
    ///
    /// One per (board, principal), the latest composed standing, dying with
    /// the session it stands under as the panels do.
    merges: Arc<Merges>,
    /// The bursts each session sent with an `id`, and the follower writes
    /// waiting on them (§3c.6; the `op` row's `after`).
    ///
    /// A session's table goes at its `session-died`, by the bus's watcher as
    /// the panels do, and the shell's stop waits on its followers before any
    /// session closes.
    followers: Arc<Followers>,
    session_mode: SessionMode,
    talk: Talk,
    /// The own node, where the shell runs one.
    own_node: Option<OwnNode>,
    host_name: String,
}

/// This machine's own node as the shell holds it.
///
/// It is the node's board, the verb's start and stop where the verb handed
/// the shell them, whether `boards()` lists the board, and the one lock
/// every start and stop the shell makes of the node holds (L1).
struct OwnNode {
    /// The node's board.
    entry: Arc<BoardEntry>,
    /// The start and the stop ([`ShellOptions::node_control`]).
    control: Option<Arc<dyn NodeControl>>,
    /// Whether `boards()` lists the node's board.
    ///
    /// It is set from the open where no control is given; with one, from the
    /// node's `Running` ([`Shell::set_node_state`]) until a stop whose read
    /// finds the board unclaimed clears it ([`Shell::stop_node`]).
    listed: AtomicBool,
    /// The lock every start and stop the shell makes of the node holds.
    ///
    /// One of them stands at a time.
    acting: Mutex<()>,
}

impl OwnNode {
    /// Returns whether the node is `entry`'s board.
    fn is(&self, entry: &BoardEntry) -> bool {
        self.entry.reference == entry.reference
    }

    /// Returns the node taken for one act, where the shell holds its control.
    ///
    /// The lock is held until the answer is dropped.
    fn act(&self) -> Option<Acting<'_>> {
        let control = self.control.as_deref()?;
        // The lock guards no value, so a poisoned one is taken as it stands.
        let lock = self.acting.lock().unwrap_or_else(PoisonError::into_inner);
        Some(Acting { own: self, control, _lock: lock })
    }
}

/// This machine's own node taken for one start or stop, under its lock (L1).
///
/// It is the node, its control, and the lock the act holds, so the shell's
/// start and stop ([`Shell::start_node`], [`Shell::stop_node`]) run one at
/// a time: each takes it, and nothing reaches the control outside one.
struct Acting<'a> {
    own: &'a OwnNode,
    control: &'a dyn NodeControl,
    _lock: MutexGuard<'a, ()>,
}

impl fmt::Debug for Shell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Shell({} boards, {} sessions, {})", self.boards.len(), self.sessions.len(), self.session_mode.name())
    }
}

/// Returns a principal argument as a call passes it, where `v` is one.
///
/// A principal is a non-negative integer no greater than 2^53 − 1
/// (AUTH-6.36).
fn principal_arg(v: &Value) -> Option<u64> {
    v.as_u64().filter(|n| *n <= (1u64 << 53) - 1)
}

/// Reads an optional argument as its row declares it (`shapes`' declarations).
///
/// Absent or `null`, it is `None`; present and of the form `read` takes, it
/// is `Some` — asked once, here, and never read as absent.
///
/// # Errors
///
/// Returns `malformed_args` naming `member` where it is present and of no
/// such form.
fn optional<'a, T>(args: &'a Value, member: &str, read: impl FnOnce(&'a Value) -> Option<T>) -> Result<Option<T>, Refusal> {
    match args.get(member) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => read(v).map(Some).ok_or_else(|| Refusal::malformed(member)),
    }
}

/// Returns the `anchors` a session-form frame carries, read in their form.
///
/// A delete follower's are its own, read in the follower's form by
/// `Follower::of`, so none is read here for it.
///
/// # Errors
///
/// Returns `malformed_args` naming `anchors` where they are present beside
/// any other frame and not of `Anchors`' form (`held::Anchors::of`).
fn anchors_of(args: &Value, follower: Option<&Follower>) -> Result<Option<Anchors>, Refusal> {
    if follower.is_some_and(Follower::reads_anchors) {
        return Ok(None);
    }
    optional(args, "anchors", Anchors::of)
}

/// Returns a close's `after` as its row declares it, where `v` is one.
///
/// It is a list of the `id`s of bursts the session sent, each a string of at
/// most [`MAX_BURST_ID_BYTES`] bytes, the bound the follower table keeps a
/// burst's `id` to.
fn burst_ids(v: &Value) -> Option<Vec<String>> {
    v.as_array()?.iter().map(|id| id.as_str().filter(|id| id.len() <= MAX_BURST_ID_BYTES).map(str::to_string)).collect()
}

/// The bytes of a page's string a close's line on `Talk` names, at most.
const NAMED_BYTES: usize = 120;

/// One frame a close carries, as its list's check read it (SP-18).
///
/// It is the list's entry — its `anchors` and its `after` read as the `op`
/// row's session form reads them when it is sent — and the entry's frame, an
/// object of no `/op-at` form; the check holds a follower's `after` to the
/// `id` of no frame after it in the list ([`carried`]).
struct Carried<'a> {
    entry: &'a Value,
    frame: Value,
}

impl Carried<'_> {
    /// Returns the frame as a close's line names it: its `op` and document.
    ///
    /// The document is named where the frame names one, and the burst's `id`
    /// where it carries one, each clipped and rendered inert (SP-20).
    fn named(&self) -> String {
        let inert = |text: &str| render_inert(&clipped(text, NAMED_BYTES));
        let mut named = format!("`{}`", inert(self.frame["op"].as_str().unwrap_or("?")));
        if let Some(doc) = self.frame["doc"].as_str() {
            named.push_str(&format!(" on `{}`", inert(doc)));
        }
        if let Some(id) = self.frame["id"].as_str() {
            named.push_str(&format!(", burst `{}`", inert(id)));
        }
        named
    }
}

/// Reads a close's `frames` as its row declares them (`CloseFrame[]`).
///
/// # Errors
///
/// Returns `malformed_args` naming `frames` where it is present and no list,
/// where an entry is no object or its `frame` is no object or one of the
/// `/op-at` form — the close sends what the page composed and did not dial,
/// which no read of history is — or where an entry's `after` is the `id` of a
/// frame after it in the list, which the close sends only once that follower
/// has waited for it.
fn carried(args: &Value) -> Result<Option<Vec<Carried<'_>>>, Refusal> {
    let Some(entries) = optional(args, "frames", Value::as_array)? else { return Ok(None) };
    let malformed = || Refusal::malformed("frames");
    let mut frames = Vec::with_capacity(entries.len());
    let mut last: HashMap<&str, usize> = HashMap::new();
    for (k, entry) in entries.iter().enumerate() {
        let (frame, at) = Shell::frame_of(entry).map_err(|_| malformed())?;
        if at.is_some() {
            return Err(malformed());
        }
        if let Some(id) = entry["frame"]["id"].as_str() {
            last.insert(id, k);
        }
        frames.push(Carried { entry, frame });
    }
    if entries.iter().enumerate().any(|(k, entry)| entry["after"].as_str().and_then(|after| last.get(after)).is_some_and(|later| *later > k)) {
        return Err(malformed());
    }
    Ok(Some(frames))
}

/// Returns whether the form a call names is the guest form.
///
/// The forms are §4b.1's (its `op`, `fetch` and `search` rows): the guest
/// form — `guest: true`, no `session` — or the session form — a `session`,
/// no `guest: true`.
///
/// # Errors
///
/// Returns `malformed_args` naming `guest` where it is present and no
/// boolean; any other combination names neither form, and is refused
/// `malformed_args` naming `session`.
fn guest_form(args: &Value) -> Result<bool, Refusal> {
    match (optional(args, "guest", Value::as_bool)?.unwrap_or(false), args.get("session")) {
        (true, None) => Ok(true),
        (false, Some(_)) => Ok(false),
        _ => Err(Refusal::malformed("session")),
    }
}

/// Reads a `search` call's `opts` as declared (`SearchOpts`).
///
/// They are an object where present, each member of its form, and where
/// absent the defaults: the bound limit, no offset, no reindex. A `limit` or
/// an `offset` past `usize` saturates — every hit, or past every hit, what
/// it means wherever `usize` holds it — and never wraps to a smaller bound.
///
/// # Errors
///
/// Returns `malformed_args` naming `opts` where it is present and no object,
/// then naming `opts.<member>` where a member is not of its form — `limit`,
/// then `offset`, then `reindex`.
fn search_opts(args: &Value) -> Result<BridgeSearchOpts, Refusal> {
    optional(args, "opts", |v| v.is_object().then_some(()))?;
    let opts = &args["opts"];
    let in_opts = |member: &'static str| move |_: Refusal| Refusal::malformed(format!("opts.{member}"));
    let limit = optional(opts, "limit", Value::as_u64).map_err(in_opts("limit"))?;
    let offset = optional(opts, "offset", Value::as_u64).map_err(in_opts("offset"))?;
    let reindex = optional(opts, "reindex", Value::as_bool).map_err(in_opts("reindex"))?;
    let saturate = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    let defaults = SearchOpts::default();
    let bounds = SearchOpts { limit: limit.map_or(defaults.limit, saturate), offset: offset.map_or(defaults.offset, saturate) };
    Ok(BridgeSearchOpts { bounds, reindex: reindex.unwrap_or(false) })
}

/// Returns a `places` call's prefix, its `opts.under`, where it names one.
///
/// The prefix is an address in its one spelling, within the component
/// budget (`publication::address_arg`, as `changes` reads its `under`);
/// absent, the call lists the whole index.
///
/// # Errors
///
/// In this order: `malformed_args` naming `opts` where it is present and no
/// object, then naming `opts.under` where that is present and no such
/// address.
fn places_under(args: &Value) -> Result<Option<Address>, Refusal> {
    optional(args, "opts", |v| v.is_object().then_some(()))?;
    optional(&args["opts"], "under", address_arg).map_err(|_| Refusal::malformed("opts.under"))
}

/// Where a guest form reads (§4b.1).
///
/// It is one of this shell's boards, or a canonical origin its list holds no
/// board at — a followed link's.
#[derive(Debug)]
enum GuestTarget {
    Board(Arc<BoardEntry>),
    Origin(Origin),
}

/// Returns today's date, read when a walk runs.
///
/// The anchor boxes' default is derived per run (§4.2 step 2), the label it
/// fills is permanent (AUTH-5.42), and a desktop shell runs for days.
fn today() -> String {
    civil_date(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

/// Returns `yyyy-mm-dd` from unix seconds (civil-from-days).
fn civil_date(secs: u64) -> String {
    let z = (secs / 86400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Returns the machine's host name for the anchor boxes' default.
///
/// It is `HOSTNAME`, `COMPUTERNAME`, else `dev-machine`; its first label,
/// lowercased.
fn host_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .and_then(|t| {
            let line = t.lines().next().unwrap_or_default().trim();
            let name = line.split_once('.').map_or(line, |(n, _)| n).to_lowercase();
            (!name.is_empty()).then_some(name)
        })
        .unwrap_or_else(|| "dev-machine".to_string())
}

impl Shell {
    /// Opens the shell: one entry per board, the feed threads started.
    ///
    /// The store is opened (nothing written until a key is made); nothing is
    /// dialed here, so nothing refuses — under the signed mode the key is
    /// checked at the first `session`, or before serving by
    /// [`Shell::check_signed_key`]. Where a node control is given, the own
    /// node stands stopped from here and its board out of `boards()` until
    /// `node.start` or `node.restart` starts it (L1).
    ///
    /// # Panics
    ///
    /// Panics where the caller's precondition is broken, naming the one
    /// broken, before anything starts: `opts.boards` are distinct — one board
    /// twice would be two feeds and two held stores over one chain, the
    /// second finding the first's lock held — `opts.own_node`, where set, is
    /// one of them, and `opts.node_control` is set beside `opts.own_node`
    /// alone.
    pub fn open(opts: ShellOptions) -> Shell {
        assert!(opts.boards.iter().enumerate().all(|(i, origin)| !opts.boards[..i].contains(origin)), "ShellOptions' precondition: the boards are distinct");
        assert!(opts.own_node.as_ref().is_none_or(|own| opts.boards.contains(own)), "ShellOptions' precondition: own_node, where set, is one of the boards");
        assert!(opts.node_control.is_none() || opts.own_node.is_some(), "ShellOptions' precondition: node_control is set beside own_node alone");
        let log = Arc::new(Log::new());
        let dialer = ShellDialer::new(Arc::clone(&log));
        let bus = Arc::new(EventBus::new());
        let store = Arc::new(FileStore::open(&opts.store_dir));
        // The store the restart arm re-opens a session under: the signed
        // mode's, none under the bare mode (a bare session is never
        // re-opened silently).
        let reopen_store = matches!(opts.session_mode, SessionMode::Signed { .. }).then(|| Arc::clone(&store));
        let sessions = Arc::new(Sessions::new(reopen_store, Arc::clone(&opts.talk)));
        let arm = Arc::new(match opts.arm {
            // The auto arm places each anchor beside the store, never under it
            // (§3.4 refuses a destination under the store): `<store>-anchors/`.
            ArmConfig::Auto => {
                let mut anchors = opts.store_dir.as_os_str().to_owned();
                anchors.push("-anchors");
                Answerer::Arm(DevArm::auto(PathBuf::from(anchors), Arc::clone(&opts.talk)))
            }
            ArmConfig::Script(answers) => Answerer::Arm(DevArm::script(answers, Arc::clone(&opts.talk))),
            // No arm: the person refuses every secret and consent moment.
            ArmConfig::Refuse => Answerer::Refuse(Arc::clone(&opts.talk)),
        });
        let mut boards = Vec::new();
        let mut own_entry = None;
        for origin in &opts.boards {
            let entry = Arc::new(BoardEntry::new(Board::new(origin.clone(), dialer.clone())));
            if opts.own_node.as_ref() == Some(origin) {
                own_entry = Some(Arc::clone(&entry));
            }
            boards.push(entry);
        }
        let holds = Holds::new(Arc::clone(&sessions), Arc::clone(&bus), Arc::clone(&store), opts.store_dir.clone(), Arc::clone(&opts.talk), boards.iter().cloned());
        let control = opts.node_control;
        let own_node = own_entry.map(|entry| OwnNode { entry, listed: AtomicBool::new(control.is_none()), control, acting: Mutex::new(()) });
        // A node the shell starts stands stopped from here, the stop set
        // ahead of the board's feed thread, whose first `/health` read would
        // find it silent and say so (L1); the stop is marked told, so nothing
        // is said of it.
        if let Some(own) = own_node.as_ref().filter(|own| own.control.is_some()) {
            holds.set_node_stopped(&own.entry.reference, true);
        }
        // The publication panels die with their session (§4b.1's one session
        // rule): the bus's watcher drops a dead session's at its
        // `session-died`, whichever thread — a call's, or a board's feed
        // thread's — met the death, and says `ended` for each.
        let publications = Arc::new(Publications::default());
        // The merge compositions die with their session the same way, by
        // the same watcher, saying nothing: a composition's state crosses
        // in its calls' answers alone.
        let merges = Arc::new(Merges::default());
        // A session's followed bursts go with it the same way: every follower
        // still waiting on one answers as a call on the ended session does.
        let followers = Arc::new(Followers::new(Arc::clone(&opts.talk)));
        let (watched, watched_merges, watched_followers) = (Arc::clone(&publications), Arc::clone(&merges), Arc::clone(&followers));
        bus.watch(move |bus, event| {
            if event.name == EventName::SessionDied {
                if let Some(session) = event.data["session"].as_str() {
                    watched.ended(bus, session);
                    watched_merges.ended(session);
                    watched_followers.ended(session);
                }
            }
        });
        let shared = Shared { bus: Arc::clone(&bus), sessions: Arc::clone(&sessions), data_dir: opts.store_dir.clone(), talk: Arc::clone(&opts.talk), holds: Arc::clone(&holds) };
        let threads: Vec<FeedThreads> = boards.iter().map(|entry| FeedThreads::spawn(Arc::clone(entry), shared.clone())).collect();
        let feeds = boards.iter().zip(&threads).map(|(entry, board_threads)| (entry.reference.clone(), board_threads.feed())).collect();
        Shell {
            boards,
            feeds,
            threads: Mutex::new(threads),
            sessions,
            bus,
            pending: Arc::new(Pending::new()),
            arm,
            log,
            dialer,
            store,
            holds,
            publications,
            merges,
            followers,
            session_mode: opts.session_mode,
            talk: opts.talk,
            own_node,
            host_name: host_name(),
        }
    }

    /// Returns the bus, for a transport's event stream.
    pub fn bus(&self) -> &EventBus {
        &self.bus
    }

    /// Returns one more subscriber to the event stream.
    pub fn subscribe(&self) -> Receiver<Event> {
        self.bus.subscribe()
    }

    /// Returns the log, for `GET /bridge/log`.
    pub fn log(&self) -> &Log {
        &self.log
    }

    /// Returns whether the dev arm is a script.
    ///
    /// It is false where the run holds no arm.
    pub fn arm_is_script(&self) -> bool {
        matches!(&*self.arm, Answerer::Arm(arm) if arm.is_script())
    }

    /// Returns the board references issued, in the list's order.
    ///
    /// The own node's is among them while `boards()` leaves its board out.
    pub fn board_references(&self) -> Vec<String> {
        self.boards.iter().map(|entry| entry.reference.clone()).collect()
    }

    /// Sets the own node's state as the verb that owns it reports it.
    ///
    /// It is what `probe` answers for that node, announced on the `daemon`
    /// event at its board (`client.md` §4b.2: "the shell owns the child
    /// process"); a shell that runs no node has none to report. A deliberate
    /// stop is said here once: while it stands the board's feed announces
    /// nothing of its own, and `Running` here is the one `running`
    /// (`Holds::set_node_stopped`), what holds still after it — a silence, a
    /// halt, a head that will not read — told by the feed as it stands
    /// (`feed.rs`'s `announce`; skep #865). `Running` lists the node's board
    /// in `boards()` before it is said, a board the shell's own start or
    /// restart runs among them (L1), and `Stopped` changes no listing.
    /// `Running` ends the hold at the node's board and hands the board's feed
    /// thread its probe, as `resolve(send)` hands it: the caller waits on no
    /// dial.
    pub fn set_node_state(&self, state: NodeState) {
        let Some(own) = &self.own_node else { return };
        let board_reference = own.entry.reference.as_str();
        let running = matches!(state, NodeState::Running);
        if running {
            own.listed.store(true, Ordering::SeqCst);
        }
        let state = match state {
            NodeState::Running => "running",
            NodeState::Stopped => "stopped",
        };
        self.bus.emit(EventName::Daemon, json!({"board": board_reference, "state": state}));
        // The own node's stopped state is the hold's (§3c.4): every burst at
        // its board holds `stopped` without a dial, `probe` answers it, and
        // `Running` ends the hold, the resend run on the board's feed thread
        // where a session that may write stands.
        self.holds.set_node_stopped(board_reference, !running);
        if running {
            self.feed(board_reference).probe();
        }
    }

    /// Returns the signed mode's key at every board: the check before serving.
    ///
    /// It is the store's key for the principal at every board, its public
    /// facts. Under the bare mode it is `Ok` with no key: its sessions sign
    /// nothing.
    ///
    /// # Errors
    ///
    /// Returns `no_key` where the store is keyless for one, and
    /// `store_unreadable` where the store cannot be read.
    pub fn check_signed_key(&self) -> Result<Vec<KeyFacts>, Refusal> {
        let SessionMode::Signed { principal } = self.session_mode else { return Ok(Vec::new()) };
        let mut keys = Vec::new();
        for entry in &self.boards {
            let mode = || entry.board.health().map(|h| Mode::of(&h)).unwrap_or(Mode::Unclaimed);
            keys.push(sessions::signing_key(&self.store, entry.board.dialed(), principal, mode)?);
        }
        Ok(keys)
    }

    /// Returns the held file P38 halted for `principal` at a board.
    ///
    /// It is for the embedding app to show natively (`client.md` §3c.3), in
    /// a native dialog or by revealing the file in its folder; the path
    /// never crosses the bridge — the page's `store_halted` carries the
    /// halt's `why` alone and the page asks for the showing by `held.show`
    /// (§4b.3; SP-15). It is `Some` wherever
    /// `held(session)`, under a session of `principal`'s at the board,
    /// answers `store_halted`, and `None` where no halted file of the
    /// principal's stands there — a principal this shell has opened no
    /// session for among them, since nothing is opened here (P39).
    ///
    /// # Errors
    ///
    /// Returns `unknown_board` where this shell issued no board under
    /// `board_reference`.
    pub fn halted_file(&self, board_reference: &str, principal: u64) -> Result<Option<PathBuf>, Refusal> {
        let entry = self.board_entry(&Value::from(board_reference))?;
        Ok(self.holds.halted_file(&entry.reference, principal))
    }

    /// Returns what `principal`'s held file at a board still owes its lines.
    ///
    /// It is the native side's read of what a close leaves behind
    /// (`client.md` §3c.3; skep #860), for an embedder's stop to say: the
    /// lines no file holds, and those settled whose `done` no file holds,
    /// which `held(session)` no longer lists and a relaunch lists as held
    /// again. It crosses no bridge, and takes the board and the principal
    /// so an embedder whose session has ended reads it too. It reads what
    /// the shell holds, zero for a principal it has opened no session for
    /// there, since nothing is opened here (P39).
    ///
    /// # Errors
    ///
    /// Returns `unknown_board` where this shell issued no board under
    /// `board_reference`.
    pub fn copies_owed(&self, board_reference: &str, principal: u64) -> Result<CopiesOwed, Refusal> {
        let entry = self.board_entry(&Value::from(board_reference))?;
        Ok(self.holds.copies_owed(&entry.reference, principal))
    }

    fn say(&self, line: impl AsRef<str>) {
        (self.talk)(line.as_ref());
    }

    /// Returns the feed handle of the board `board_reference` names.
    ///
    /// # Panics
    ///
    /// Panics where no board of this shell is under `board_reference`; every
    /// board of this shell has its feed, fixed at the open.
    fn feed(&self, board_reference: &str) -> &Feed {
        self.feeds.iter().find(|(r, _)| r == board_reference).map(|(_, feed)| feed).expect("every board of this shell has its feed, fixed at the open")
    }

    /// Returns the entry of the board a reference names.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `board` where the reference is no
    /// string, and `unknown_board`, the pin's unknown-board refusal, where
    /// this shell issued none.
    fn board_entry(&self, board_reference: &Value) -> Result<Arc<BoardEntry>, Refusal> {
        let Some(board_reference) = board_reference.as_str() else { return Err(Refusal::malformed("board")) };
        self.boards.iter().find(|entry| entry.reference == board_reference).cloned().ok_or_else(|| Refusal::shell(Name::UNKNOWN_BOARD, json!({"board": board_reference})))
    }

    /// Returns the session a reference names.
    ///
    /// A session whose end is under way is found too: the call dials under
    /// it, meets the death and waits on its end, answered the reason.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `session` where the reference
    /// is no string; then, where this shell holds no live session under it,
    /// `session_died` `{session, reason}` where this run ended it — the
    /// death's reason as derived, `reason.session` the re-opened reference
    /// and `reason.fingerprint` its key where the restart arm re-opened one,
    /// or the `closed` arm for the page's own close (skep #532, #579);
    /// `session_died` with the restart arm, not re-opened, for a well-formed
    /// reference of another run of the shell — one from before its restart
    /// (skep #625); and the pin's "session ended", `session_ended`, for any
    /// other: a reference this run dropped from its ring of ended ones, or
    /// never issued.
    fn session(&self, session_reference: &Value) -> Result<Arc<SessionEntry>, Refusal> {
        let Some(session_reference) = session_reference.as_str() else { return Err(Refusal::malformed("session")) };
        self.sessions.get(session_reference).ok_or_else(|| self.session_gone(session_reference))
    }

    /// Returns the refusal of a reference no live session stands under.
    ///
    /// It is [`Shell::session`]'s three arms, in its order: the reason this
    /// run kept, the restart arm for another run's reference, `session_ended`
    /// for the rest.
    fn session_gone(&self, session_reference: &str) -> Refusal {
        if let Some(reason) = self.sessions.ended_reason(session_reference) {
            return Refusal::shell(Name::SESSION_DIED, json!({"session": session_reference, "reason": reason}));
        }
        if session_run(session_reference).is_some_and(|run| run != self.sessions.run()) {
            return Refusal::shell(Name::SESSION_DIED, json!({"session": session_reference, "reason": sessions::restart_reason(None, None)}));
        }
        Refusal::shell(Name::SESSION_ENDED, json!({"session": session_reference}))
    }

    /// Ends `session`, whose token met the death signal at a call.
    ///
    /// The signal was met at one of the shell's calls; the session is ended
    /// by the one sequence the board's feed thread runs too, whichever caller
    /// came first — the reason derived here, the swap and the `session-died`
    /// handed to the board's feed thread through its handle and waited for
    /// (`feed`'s `Cmd::Ended`) — and the call's refusal, carrying the reason,
    /// is returned.
    fn died(&self, session: &SessionEntry) -> Refusal {
        let reason = self.sessions.end(session, &mut self.feed(&session.board_reference), &self.bus);
        Refusal::shell(Name::SESSION_DIED, json!({"session": session.reference, "reason": reason}))
    }

    // ── The calls ────────────────────────────────────────────────────────

    /// Answers one call by name, the log kept.
    ///
    /// The row's method is dispatched on the bridge's spelling, one arm per
    /// call. A halt whose face is about a file — the key store, a key file,
    /// an anchor file, the search index — crosses as its three words alone,
    /// and its path, which never crosses the bridge (`client.md` §4b.3;
    /// SP-15), is said on `Talk` with the call, the refusal's name and the
    /// face, so the act that names the file can be done from the shell's
    /// own window.
    ///
    /// # Errors
    ///
    /// Returns the row's own refusals; `unknown_call` for a name the bridge
    /// does not spell, logged by its length alone; and `streamed_call` for
    /// `fetch`, which streams — a transport serves it on its own route, and a
    /// direct caller takes [`Shell::fetch`].
    pub fn call(&self, name: &str, args: &Value) -> Result<Value, Refusal> {
        let started = Instant::now();
        let bytes_in = json_len(args);
        let call = Call::named(name);
        let answer = match call {
            Some(Call::Boards) => Ok(self.boards()),
            Some(Call::Session) => self.session_call(args),
            Some(Call::Close) => self.close(args),
            Some(Call::Keygen) => self.keygen(args),
            Some(Call::Fingerprint) => self.fingerprint(args),
            Some(Call::Claim) => self.claim(args),
            Some(Call::Enroll) => self.enroll(args),
            Some(Call::Bind) => self.bind(args),
            Some(Call::Recover) => self.recover(args),
            Some(Call::Rotate) => self.rotate(args),
            Some(Call::Retire) => self.retire(args),
            Some(Call::Handoff) => self.handoff(args),
            Some(Call::Accept) => self.accept(args),
            Some(Call::Health) => self.health(args),
            Some(Call::Probe) => Ok(self.probe()),
            Some(Call::NodeStart) => self.node_start(),
            Some(Call::NodeStop) => self.node_stop(),
            Some(Call::NodeRestart) => self.node_restart(),
            Some(Call::Op) => self.op(args).map_err(|refusal| {
                // A change that is no burst is refused at once, and says as a held one
                // does that it never lands. Any other frame's refusal is the board's alone.
                let frame = &args["frame"];
                let edits = matches!(frame["op"].as_str(), Some("edit" | "set_arrangement"));
                match frame["doc"].as_str().filter(|_| edits) {
                    Some(doc) => refusal.told_if_never(doc),
                    None => refusal,
                }
            }),
            Some(Call::PublicationOpen) => self.publication_open(args),
            Some(Call::PublicationCount) => self.publication_count(args),
            Some(Call::PublicationConfirm) => self.publication_confirm(args),
            Some(Call::PublicationCancel) => self.publication_cancel(args),
            Some(Call::PublicationStanding) => self.publication_standing(args),
            Some(Call::PublicationPrice) => self.publication_price(args),
            Some(Call::MergeCompose) => self.merge_compose(args),
            Some(Call::MergeLand) => self.merge_land(args),
            Some(Call::MergeUndo) => self.merge_undo(args),
            Some(Call::MergeWithdraw) => self.merge_withdraw(args),
            Some(Call::HistoryPast) => self.history_past(args),
            Some(Call::HistoryRestore) => self.history_restore(args),
            Some(Call::Upload) => self.upload(args),
            Some(Call::Fetch) => Err(Refusal::shell(Name::STREAMED_CALL, json!({"call": "fetch", "detail": "fetch streams its bytes: a transport serves it on its own route, and a direct caller takes `Shell::fetch`"}))),
            Some(Call::Restore) => self.restore(args),
            Some(Call::Search) => self.search(args),
            Some(Call::Places) => self.places(args),
            Some(Call::Held) => self.held(args),
            Some(Call::HeldShow) => self.held_show(args),
            Some(Call::Resolve) => self.resolve(args),
            Some(Call::TextReplace) => self.text_replace(args),
            Some(Call::TextEdit) => self.text_edit(args),
            Some(Call::TextMove) => self.text_move(args),
            Some(Call::TextMark) => self.text_mark(args),
            Some(Call::TextDiff) => self.text_diff(args),
            Some(Call::Changes) => self.changes(args),
            None => Err(Refusal::shell(Name::UNKNOWN_CALL, json!({"call": name}))),
        };
        let (bytes_out, outcome) = match &answer {
            Ok(v) => (json_len(v), CallOutcome::Result),
            Err(r) => (json_len(&r.to_value()), CallOutcome::Refused),
        };
        match call {
            Some(call) => self.log.call(call.as_str(), bytes_in, bytes_out, started.elapsed(), outcome),
            None => self.log.unknown_call(name.len(), bytes_in, bytes_out, started.elapsed()),
        }
        if let (Some(call), Err(refusal @ Refusal::Halt { face, .. })) = (call, &answer) {
            if face.path.is_some() {
                self.say(format!("{}: {refusal}", call.as_str()));
            }
        }
        answer
    }

    /// Answers `boards()` with `[{board, name, origin}]`.
    ///
    /// Every board the shell was opened over is listed, save the own node's
    /// while the shell has not started it (L1): from the open where a node
    /// control is given until `Running` is said, and again from a stop whose
    /// read finds the board unclaimed — `node.stop`'s, or a claim's end
    /// ([`Shell::stop_node`]). `name` is the
    /// origin, v1's fallback: every board takes it while no board publishes a
    /// display name.
    fn boards(&self) -> Value {
        let listed = |entry: &&Arc<BoardEntry>| self.own_node.as_ref().is_none_or(|own| !own.is(entry) || own.listed.load(Ordering::SeqCst));
        Value::Array(self.boards.iter().filter(listed).map(|entry| json!({"board": entry.reference, "name": entry.board.dialed().as_str(), "origin": entry.board.dialed().as_str()})).collect())
    }

    /// Answers `session(board, principal)`: the mode's opening as `principal`.
    ///
    /// It answers `{session, principal, account, writes, fingerprint,
    /// opened_at}`, with `another_window` beside them while another shell holds
    /// the board's held store: the reference issued in the token's place;
    /// `writes` — whether the session itself may write
    /// ([`SessionEntry::may_write`]): the signed mode's session writes, the
    /// bare mode's keyless one reads alone and has every write refused
    /// `write_in_bare_session`, which the page learns here, before it offers
    /// one; the board's own state can refuse a write beside it — the own node
    /// stopped, its writes halted or its write path poisoned (§3c.4), which
    /// this answer does not report, or another shell holding its held store
    /// (§3c.3), every write at the board refused `another_window`, which it
    /// reports: `another_window: true`, present only while that state stands as
    /// the session opens, read after the open, which tries the store again, so
    /// an open that takes the store answers none, and every later edge of the
    /// state emitted as `another-window` ([`Holds::another_window`];
    /// skep #827); `fingerprint`, the key the session was opened with, as the
    /// store's `fingerprint` rows spell it — read off the session itself
    /// ([`SessionEntry::key`]), never from a second selection of the store's,
    /// which a later binding moves, so the page names the key its session signs
    /// with and never works it out from the rows' bindings — and `null` for a
    /// bare session, which holds none (skep #579); and `opened_at`, the board's
    /// position read before the session opened ([`SessionEntry::opened_at`]),
    /// where the session's drafts feed starts — the position a page's
    /// drafts-only `changes` read starts from after the session's end
    /// (skep #740).
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `board`, then `unknown_board`;
    /// `malformed_args` naming `principal` where it is present in another
    /// form; then the mode's opening's refusals (`sessions::open_bare`,
    /// `sessions::open_signed`).
    fn session_call(&self, args: &Value) -> Result<Value, Refusal> {
        let entry = self.board_entry(&args["board"])?;
        let principal = optional(args, "principal", principal_arg)?.unwrap_or(self.session_mode.principal());
        let open = match self.session_mode {
            SessionMode::Bare { .. } => sessions::open_bare(&entry.board, principal)?,
            SessionMode::Signed { .. } => sessions::open_signed(&entry.board, &self.store, principal)?,
        };
        let session = self.sessions.register(&entry, open, &mut self.feed(&entry.reference));
        // The principal's held file read whole at its session's open (§3c.7),
        // so `held(session)` lists its lines at once. The resend is not run
        // here: the page reads `held(session)` right after opening, and a
        // synchronous resend would clear the lines before it; the feed's probe
        // and its daemon-running tick drive it once a session that may write
        // stands (§3c.5).
        self.holds.open_session(&session);
        let fingerprint = session.key().map(|key| key.to_hex());
        let mut opened =
            json!({"session": session.reference, "principal": principal, "account": session.facts.account, "writes": session.may_write(), "fingerprint": fingerprint, "opened_at": session.opened_at});
        // Read after the open, which tries another shell's store again.
        if self.holds.another_window(&entry.reference) {
            opened["another_window"] = Value::Bool(true);
        }
        Ok(opened)
    }

    /// Answers `close(session, after?, frames?)`: the frames, then the end.
    ///
    /// They are the page's last words, then the session's end (§4b.1's `close`
    /// row; §3c.6). The close is entered in the session's follower table for as
    /// long as it runs, so the shell's stop waits on it (`Followers::closing`).
    /// It waits for each burst `after` names until that burst's call answers —
    /// an `id` that has not reached the shell within `BURST_ARRIVAL_WAIT` of
    /// the close waited for no longer, and said on `Talk` — and then for the
    /// follower writes the session handed over (`Closing::followers`). It sends
    /// each of `frames` in the list's order, each answered before the next is
    /// sent, by the path every `op` of the session form takes — the write door,
    /// a follower's wait on its burst, the hold, the shift by its anchors — so
    /// the words the page composed and did not dial before its close are
    /// written or held in the order it composed them, never raced by the close
    /// (SWEEP 11 CLOSE C8 (a)); and it waits for the followers again. Every
    /// frame is sent whatever the one before it answered, save that once the
    /// session no longer stands — a frame's send met the death signal, or the
    /// shell's stop past its bound or another close ended it — each frame after
    /// is answered as a call on the ended session, unsent
    /// ([`Shell::send_carried`]). Then, where the session still stands, it
    /// leaves the table, its drafts rows are read to the head under its token
    /// and its supplement released (`Feed::closing`, answered before the token
    /// closes), `POST /session/close` is sent (idempotent at the board), and
    /// its own arm goes out on `session-died`, after every `feed` row of the
    /// session; a session ended under the close is ended no second time. The
    /// close is the shell's act, whatever the board says — §4b.1's row arms no
    /// refusal at the board: a token the board did not close, or never answered
    /// for, is said on `Talk` and dies at the board's restart. It answers
    /// `{sent}`, each frame's answer in the list's order, where `frames` is
    /// given, and `{}` where it is not.
    ///
    /// # Errors
    ///
    /// In this order, nothing waited on and nothing sent: `malformed_args`
    /// naming `session` where it is no string; naming `after` where it is
    /// present and no list of strings of at most [`MAX_BURST_ID_BYTES`] bytes;
    /// naming `frames` where it is present and not of its form ([`carried`]);
    /// and "session ended", `session_ended`, for a reference this shell holds
    /// no session under — stale, or ended by a death met first.
    fn close(&self, args: &Value) -> Result<Value, Refusal> {
        let Some(session_reference) = args["session"].as_str() else { return Err(Refusal::malformed("session")) };
        let after = optional(args, "after", burst_ids)?.unwrap_or_default();
        let frames = carried(args)?;
        let session = self.sessions.get(session_reference).ok_or_else(|| Refusal::shell(Name::SESSION_ENDED, json!({"session": session_reference})))?;
        let closing = self.followers.closing(&session.reference, || self.sessions.get(&session.reference).is_some());
        let missing = closing.bursts(&after);
        if let Some(first) = missing.first() {
            self.say(format!(
                "close: {} burst(s) named in {}'s `after`, the first `{}`, had not reached the shell {} s into the close; its frames are sent without them",
                missing.len(),
                session.reference,
                render_inert(first),
                follow::BURST_ARRIVAL_WAIT.as_secs()
            ));
        }
        self.await_followers(&closing, &session, "its frames are sent");
        let sent = frames.map(|frames| self.send_carried(&session, frames));
        self.await_followers(&closing, &session, "the session ends");
        if let Some(session) = self.sessions.close(&session.reference) {
            self.feed(&session.board_reference).closing(&session);
            if let Err(h) = session.board.session_close(&session.token) {
                self.say(format!("close: the board did not close {}'s token ({h}); it dies at the board's restart", session.reference));
            }
            self.bus.emit(EventName::SessionDied, json!({"session": session.reference, "reason": sessions::closed()}));
        }
        drop(closing);
        Ok(sent.map_or_else(|| json!({}), |sent| json!({"sent": sent})))
    }

    /// Waits, for the page's close, until no follower of its session waits.
    ///
    /// It is the close's wait ([`Closing::followers`]); the followers still
    /// waiting at the wait's bound are said on `Talk`, with `next`, what the
    /// close does without them.
    fn await_followers(&self, closing: &Closing<'_>, session: &SessionEntry, next: &str) {
        let under_way = closing.followers();
        if under_way > 0 {
            self.say(format!(
                "close: {under_way} write(s) handed over with their bursts under {} were still under way at the close's {} s bound; {next} without them",
                session.reference,
                FOLLOW_AT_STOP.as_secs()
            ));
        }
    }

    /// Sends a close's frames under `session` in order, answering each.
    ///
    /// The answers are the `close` row's `sent`. Each is sent as the `op` row's
    /// session form sends it ([`Shell::carried_frame`]) while the session
    /// stands, and once it stands no longer each frame after is answered as a
    /// call on the ended session ([`Shell::session_gone`]), unsent. An answer
    /// is `op`'s answer, or `{refused}` with the refusal. A frame held, refused
    /// or unsent is said on `Talk`, since the page that sent it may be gone
    /// (SP-12): its place in the list, its `op`, its document and its burst's
    /// `id`, and the hold's cause or the refusal's name — a halt about a file
    /// with its path, which never crosses the bridge (SP-15).
    fn send_carried(&self, session: &SessionEntry, frames: Vec<Carried<'_>>) -> Vec<Value> {
        let count = frames.len();
        let mut answers = Vec::with_capacity(count);
        for (k, carried) in frames.into_iter().enumerate() {
            let named = carried.named();
            let stands = self.sessions.get(&session.reference).is_some();
            let answer = if stands { self.carried_frame(session, carried) } else { Err(self.session_gone(&session.reference)) };
            let what = match &answer {
                Ok(v) if v["resp"] == "held" => Some(format!("was held `{}`", render_inert(v["cause"].as_str().unwrap_or("held")))),
                Ok(_) => None,
                Err(refusal) if !stands => Some(format!("was not sent: the session had ended (`{}`)", refusal.name())),
                Err(refusal @ Refusal::Halt { face, .. }) if face.path.is_some() => Some(format!("was refused: {refusal}")),
                Err(refusal) => Some(format!("was refused `{}`", render_inert(refusal.name()))),
            };
            if let Some(what) = what {
                self.say(format!("close: frame {} of {count} under {}, {named}, {what}", k + 1, session.reference));
            }
            answers.push(answer.unwrap_or_else(|refusal| json!({"refused": refusal.to_value()})));
        }
        answers
    }

    /// Answers one frame a close carries as `op`'s session form answers it.
    ///
    /// # Errors
    ///
    /// As [`Shell::op`]'s session form past its session's lookup: the
    /// follower's and the anchors' form (`Follower::of`, `anchors_of`), the
    /// door's refusals ([`Shell::admit_frame`]), then the follow's or the
    /// hold's answer ([`Shell::send_frame`]).
    fn carried_frame(&self, session: &SessionEntry, carried: Carried<'_>) -> Result<Value, Refusal> {
        let Carried { entry, frame } = carried;
        let follower = Follower::of(entry, &frame, None)?;
        let anchors = anchors_of(entry, follower.as_ref())?;
        self.admit_frame(session, &frame, follower.is_some())?;
        self.send_frame(session, frame, follower, anchors)
    }

    /// Answers `health(board)` with `{health, mode}`.
    ///
    /// They are the `/health` document verbatim and the derived mode. The
    /// read is the board's verdict too, handed to the hold as the probe's is
    /// (`Holds::note_health_read`; skep #863): a board found answering here
    /// ends its silence at once, so a burst after it is dialed, and one this
    /// read finds silent holds every burst there until a `/health` answers.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `board`, `unknown_board`, and the
    /// `/health` read's refusal: the board's, or `unreachable`.
    fn health(&self, args: &Value) -> Result<Value, Refusal> {
        let entry = self.board_entry(&args["board"])?;
        let read = entry.board.health();
        self.holds.note_health_read(&entry.reference, &read);
        let health = read?;
        Ok(json!({"health": health.body, "mode": Mode::of(&health).name()}))
    }

    /// Answers `probe()` with `{daemon, reason?, dialed, signed}`.
    ///
    /// It is the state the `daemon` event says (`hold::BoardState`) of the
    /// own node where the shell runs one, else of the first board, taken
    /// after this call's own `/health` read, none made where the owner
    /// stopped the node: `stopped`, `unreachable`, `halted`,
    /// `head_unreadable` with its `reason`, else `running`, a refusal of the
    /// read among the answers. A read that reaches no board, its scheme one
    /// this build does not hold, answers `unreachable`. The read is the
    /// board's verdict, handed to the hold as the probe's is
    /// (`Holds::note_health_read`; skep #863, #865), so this answer and the
    /// `daemon` event agree.
    fn probe(&self) -> Value {
        let entry = match &self.own_node {
            Some(own) => Some(&own.entry),
            None => self.boards.first(),
        };
        let Some(entry) = entry else { return json!({"daemon": "unreachable", "dialed": null, "signed": null}) };
        let undialed = !self.holds.node_stopped(&entry.reference) && self.holds.note_health_read(&entry.reference, &entry.board.health()) == Verdict::Undialed;
        let state = if undialed { BoardState::Unreachable } else { self.holds.state(&entry.reference) };
        let mut answer = json!({"daemon": state.as_str(), "dialed": entry.board.dialed().as_str(), "signed": entry.board.signed().as_str()});
        if let Some(reason) = state.reason() {
            answer["reason"] = Value::from(reason);
        }
        answer
    }

    /// Answers `node.start()`, the notebook door's act: the own node started.
    ///
    /// It is foundations §3.4 F-C1's act under L1, and it answers `probe()`'s
    /// answer once the act is done. A node already running is started no
    /// second time and says no second `running`. Else the call asks the
    /// write door a ceremony asks ([`Shell::write_door`]), then starts the
    /// node ([`Shell::start_node`]). A start the control refuses leaves the
    /// node stopped and its board out of `boards()`.
    ///
    /// # Errors
    ///
    /// In this order: `no_own_node` naming the `call` where the shell holds
    /// no node control ([`ShellOptions::node_control`]); `another_window`
    /// naming the call where another shell holds the board's held store
    /// (§3c.3), nothing started; and the control's refusal as the halt it
    /// is, the path a face names said on `Talk` and never answered
    /// ([`Shell::call`]).
    fn node_start(&self) -> Result<Value, Refusal> {
        let acting = self.own_node_for(Call::NodeStart)?;
        let entry = &acting.own.entry;
        if self.holds.node_stopped(&entry.reference) {
            self.write_door(Writer::Board(entry), &Write::unjudged(Call::NodeStart.as_str()))?;
            self.start_node(&acting)?;
        }
        Ok(self.probe())
    }

    /// Answers `node.stop()`, the person's stop: the own node stopped.
    ///
    /// It is the stop the daemon segment offers in place (foundations §3.1;
    /// L1), and it answers `probe()`'s answer once the act is done. A node
    /// already stopped asks the control nothing and says no second
    /// `stopped`. Else the board's `/health` is read once and the node
    /// stopped whatever the read finds ([`Shell::stop_node`]): a board it
    /// finds unclaimed leaves `boards()` — an unbegun notebook's end, as at
    /// the cancel on the claim's panel, where no `claim` call runs (L1
    /// part 1; F-C4) — and one it finds claimed, or does not reach, stays
    /// listed, so a notebook that may be the person's is never hidden. It
    /// asks no write door: it sends nothing, and a second window's node is
    /// one its door never let start.
    ///
    /// # Errors
    ///
    /// Returns `no_own_node` naming the `call` where the shell holds no node
    /// control ([`ShellOptions::node_control`]).
    fn node_stop(&self) -> Result<Value, Refusal> {
        let acting = self.own_node_for(Call::NodeStop)?;
        let entry = &acting.own.entry;
        if !self.holds.node_stopped(&entry.reference) {
            let unclaimed = self.reads_unclaimed(entry);
            self.stop_node(&acting, unclaimed);
        }
        Ok(self.probe())
    }

    /// Answers `node.restart()`: the own node stopped, then started again.
    ///
    /// It is the act the daemon segment offers at a halted, a poisoned or a
    /// silent notebook (foundations §3.1: "stop it and start it again here";
    /// §3c.4: a restart alone clears `poisoned` and `halted`), and it
    /// answers `probe()`'s answer once the act is done. The call asks the
    /// write door the start asks ([`Shell::write_door`]) before it stops
    /// anything; then a node not yet stopped — running, halted, silent, its
    /// head unreadable — is stopped with no read and the list left as it
    /// stands ([`Shell::stop_node`]), and the node is started as
    /// `node.start` starts it ([`Shell::start_node`]): a stopped notebook's
    /// restart is its start. A start the control refuses leaves the node
    /// stopped and the list as it stood.
    ///
    /// # Errors
    ///
    /// In this order: `no_own_node` naming the `call` where the shell holds
    /// no node control ([`ShellOptions::node_control`]); `another_window`
    /// naming the call where another shell holds the board's held store
    /// (§3c.3), nothing stopped and nothing started; and the control's
    /// refusal of the start as the halt it is, the path a face names said
    /// on `Talk` and never answered ([`Shell::call`]).
    fn node_restart(&self) -> Result<Value, Refusal> {
        let acting = self.own_node_for(Call::NodeRestart)?;
        let entry = &acting.own.entry;
        self.write_door(Writer::Board(entry), &Write::unjudged(Call::NodeRestart.as_str()))?;
        if !self.holds.node_stopped(&entry.reference) {
            self.stop_node(&acting, false);
        }
        self.start_node(&acting)?;
        Ok(self.probe())
    }

    /// Returns the own node taken for `call`, one of the notebook's acts.
    ///
    /// The node's lock is held until the answer is dropped ([`Acting`]).
    ///
    /// # Errors
    ///
    /// Returns `no_own_node` naming the call where the shell holds no node
    /// control ([`ShellOptions::node_control`]).
    fn own_node_for(&self, call: Call) -> Result<Acting<'_>, Refusal> {
        self.own_node.as_ref().and_then(OwnNode::act).ok_or_else(|| Refusal::shell(Name::NO_OWN_NODE, json!({"call": call.as_str()})))
    }

    /// Starts the own node: the control's start, then `Running` (L1).
    ///
    /// Once the control's start answers, the board's `/health` is read and
    /// handed to the hold before the stop is lifted, ending the silence the
    /// stopped node's reads left and the halt or the poison a restart
    /// cleared, so the board's feed tells no stale state of a node that
    /// answers; then `Running` lists the board and says `running` once
    /// ([`Shell::set_node_state`]).
    ///
    /// # Errors
    ///
    /// Returns the control's refusal as the halt it is, the node left
    /// stopped and the list as it stood.
    fn start_node(&self, acting: &Acting<'_>) -> Result<(), Refusal> {
        acting.control.start()?;
        let entry = &acting.own.entry;
        self.holds.note_health_read(&entry.reference, &entry.board.health());
        self.set_node_state(NodeState::Running);
        Ok(())
    }

    /// Stops the own node: `Stopped` said, then the control's stop (L1).
    ///
    /// The board leaves `boards()` first where `unlist`, a stop whose read
    /// found it unclaimed (L1 part 1). `Stopped` is said and the stop set
    /// ([`Shell::set_node_state`]) before the control's stop runs, so the
    /// board's feed says nothing of the node going down and a burst there
    /// meets the `stopped` hold, never a node mid-stop; a node the hold
    /// already holds stopped says nothing again.
    fn stop_node(&self, acting: &Acting<'_>, unlist: bool) {
        let own = acting.own;
        if unlist {
            own.listed.store(false, Ordering::SeqCst);
        }
        if !self.holds.node_stopped(&own.entry.reference) {
            self.set_node_state(NodeState::Stopped);
        }
        acting.control.stop();
    }

    /// Returns whether the board's `/health`, read once here, says unclaimed.
    ///
    /// The read is handed to the hold as every `/health` read is (skep
    /// #863). A read that does not answer says nothing of the claim, so a
    /// notebook that may be claimed is never taken for an unbegun one.
    fn reads_unclaimed(&self, entry: &BoardEntry) -> bool {
        let read = entry.board.health();
        self.holds.note_health_read(&entry.reference, &read);
        read.is_ok_and(|health| matches!(Mode::of(&health), Mode::Unclaimed))
    }

    /// Ends the notebook a claim left unbegun, its node stopped and unlisted.
    ///
    /// It is foundations §3.4 F-C4's end under L1 part 1: the claim
    /// ceremony's end at the person's cancel or close at the own node's board
    /// (`ceremony`'s `claim`). It acts only where the shell holds the node's
    /// control and the board's `/health`, read once here, says it unclaimed
    /// ([`Shell::reads_unclaimed`]): a claim that landed leaves a claimed
    /// notebook running, and a board the read does not reach — the shell's
    /// stop may refuse every dial by then — is left as it stands, the verb's
    /// to stop at quit. Where it acts, it makes the stop `node.stop` makes of
    /// an unclaimed notebook ([`Shell::stop_node`]): the board leaves the
    /// list, then `Stopped` is said, then the control's stop runs.
    pub(super) fn end_unbegun_notebook(&self, entry: &BoardEntry) {
        let Some(acting) = self.own_node.as_ref().filter(|own| own.is(entry)).and_then(OwnNode::act) else { return };
        if self.reads_unclaimed(entry) {
            self.stop_node(&acting, true);
        }
    }

    /// Returns the guest form's target (§4b.1's `op` and `search` rows).
    ///
    /// The board a reference names is read first; else the canonical origin
    /// given, parsed by §1.6's grammar, read as this shell's own board where
    /// its list holds one at that origin.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `board` where it is present in
    /// another form, then `unknown_board` where this shell issued none; else
    /// `malformed_args` naming `origin` where it is present in another form,
    /// `malformed_args` naming `board or origin` where neither is given, and
    /// `not_canonical` where the origin given is no canonical origin.
    fn guest_target(&self, args: &Value) -> Result<GuestTarget, Refusal> {
        if optional(args, "board", Value::as_str)?.is_some() {
            return Ok(GuestTarget::Board(self.board_entry(&args["board"])?));
        }
        let origin = optional(args, "origin", Value::as_str)?.ok_or_else(|| Refusal::malformed("board or origin"))?;
        let origin = Origin::parse(origin).ok_or_else(|| Refusal::shell(Name::NOT_CANONICAL, json!({"origin": origin})))?;
        Ok(match self.boards.iter().find(|entry| *entry.board.dialed() == origin) {
            Some(entry) => GuestTarget::Board(Arc::clone(entry)),
            None => GuestTarget::Origin(origin),
        })
    }

    /// Returns the board the guest form dials, token-free.
    ///
    /// It is one of this shell's own, or a board at the origin its list holds
    /// none at, dialed through the shell's one dialer.
    ///
    /// # Errors
    ///
    /// Returns the target's refusals ([`Shell::guest_target`]).
    fn guest_board(&self, args: &Value) -> Result<Arc<Board>, Refusal> {
        Ok(match self.guest_target(args)? {
            GuestTarget::Board(entry) => Arc::clone(&entry.board),
            GuestTarget::Origin(origin) => Arc::new(Board::new(origin, self.dialer.clone())),
        })
    }

    /// Returns the frame, and its `at` where the page sent the `/op-at` form.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `frame` where it is no object.
    fn frame_of(args: &Value) -> Result<(Value, Option<u64>), Refusal> {
        let frame = &args["frame"];
        if !frame.is_object() {
            return Err(Refusal::malformed("frame"));
        }
        if let Some(at) = frame["at"].as_u64() {
            if frame["frame"].is_object() {
                return Ok((frame["frame"].clone(), Some(at)));
            }
        }
        Ok((frame.clone(), None))
    }

    /// Returns the board's response document as the call's answer, whole.
    ///
    /// # Errors
    ///
    /// Returns a `rejected` document as the board's refusal, verbatim.
    fn document_answer(v: Value) -> Result<Value, Refusal> {
        match Rejection::of(&v) {
            Some(r) => Err(Refusal::from(r.refused(&v))),
            None => Ok(v),
        }
    }

    /// Answers `op(session, frame)` and the guest forms: one frame to a board.
    ///
    /// Under a session the frame goes to the board the session stands at
    /// under its token, by the hold's one path ([`Holds::send`]) — the attest
    /// composed where the session holds a key and the kind has an entry
    /// frame, a burst held where the board cannot take it, a reissue-class
    /// answer reissued within the call, and an ack noted for the hold's
    /// `base` — an `/op-at` frame aside, its answer the board's own; or
    /// token-free at guest class, the board or origin named read first. Under
    /// a bare session — the keyless session, which reads alone (foundations
    /// §3.3 state 3) — a write is refused without a dial, the `/op-at` form's
    /// too ([`SessionEntry::may_write`]), and so is one at a board whose held
    /// store another shell holds (§3c.3). An `/op-at` refusal is the board's
    /// verdict, as every other is; a death signal met at the dial, at a read
    /// the attest needed, or at a read a stale burst's shift or moved hold
    /// makes ends the session.
    ///
    /// **The follower** (§3c.6). A burst carrying an `id` is entered in the
    /// session's table before its dial and its answer after
    /// (`Followers::sent`), whichever arm gives it. A `make_link`, a
    /// `nullify` or a `delete` sent with `after`, the `id` of a burst the
    /// session sent, is a follower: it waits for that burst's answer and for
    /// the followers of it before it, its pieces — a link's ends', a delete's
    /// anchors' — are resolved against an insert's ack, and it goes by the
    /// hold's one path as every session write does, a delete with its
    /// anchors, answered as the frame's own send is ([`Shell::follow`]) — at
    /// the shell's stop and at the page's close too, each of which waits on
    /// it before the session closes. The frames a close carries go by the
    /// same path past the session's lookup ([`Shell::close`]).
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `frame` where it is no object,
    /// then the form's (`guest_form`). In the guest form, `malformed_args`
    /// naming `after` where one is given, then the target's (`unknown_board`,
    /// `not_canonical`, `malformed_args`), then a write refused without a dial
    /// (`write_in_guest_form`), then the board's verdict or `unreachable`. In
    /// the session form, `malformed_args` naming `after`, a member of the
    /// frame, or `anchors` or a place in them where the follower is not of
    /// its form (`Follower::of`) — a delete follower's anchors read there in
    /// the form below, save that an anchor or a run of `span` may be a piece
    /// of the words of the burst `after` names, `{burst, offset}` or `{burst,
    /// offset, width}` — then naming `anchors` where the member is present
    /// beside any other frame and not of its declared form — `{before,
    /// after, span?}`, each anchor an I-address, a piece `{burst, offset}`
    /// naming `offset` positions into the words of a burst the session sent
    /// with the `id` `burst`, a string of at most `held::MAX_BURST_ID_BYTES`
    /// bytes (skep #969), or `null`, `span` a non-empty list of `{start,
    /// width}` runs, `start` an I-address and `width` a natural of 1 or more
    /// in its decimal string, the whole within the board's frame cap as
    /// compact JSON (`held::MAX_ANCHOR_BYTES`) — never read as absent; then
    /// naming `session`, then `session_ended`; a write
    /// refused at the shell's one write door ([`Shell::write_door`]) —
    /// `write_in_bare_session` under a bare session, then `another_window` at a
    /// board whose held store another shell holds, then `stopped`, `poisoned`
    /// or `halted` for a write of a kind the hold never holds while a hold
    /// stands at the board — a follower excepted, whose burst's hold answers
    /// for it (`not_followed`), the standing hold asked of it where it dials; a
    /// `publish` frame refused `publish_is_a_call` without a dial — a
    /// publication crosses as `publication.confirm`, composed by the shell from
    /// the panel it holds, never as a frame the page composed (§4b.1's `op`
    /// row, decision 1 (b)); a grant of a whole account to every account
    /// refused `whole_account_to_everyone` without a dial (PUB-2853); a share by
    /// itself of the draft that holds the new words of one's changes refused
    /// `of_a_change`, or `change_not_known` where that was not read, with no write
    /// dialed; for a
    /// follower, the follow's answer ([`Shell::follow`]) — `not_followed`,
    /// `no_such_burst`, `malformed_args` naming a place whose piece its burst
    /// cannot name or `frame.doc` where a delete's anchors name words of a
    /// burst on another document, or its own answer, the hold's below; else the
    /// hold's answer ([`Holds::send`]) — a burst's door's refusals among it
    /// (`Burst::admit`), `malformed_args` naming `frame.id` where the burst's
    /// `id` begins `shell:`, the prefix of the `id`s the hold resends a held
    /// line under (skep #971) — the anchors handed to it for a burst's line —
    /// the identities on either side of the span the burst edits and, for a
    /// delete or a rearrange, of the units it holds, by which the shell shifts
    /// the burst where the board refuses it as typed against an older state
    /// (skep #442, #751); absent, the burst is admitted as one the shell cannot
    /// shift, held as a moved document there; a piece placed by the burst it
    /// names, held on the document or kept there (`Holds::place_anchors`; skep
    /// #969), and refused, nothing held or dialed, `malformed_args` naming
    /// `anchors.before` or `anchors.after` where that burst is no insert or
    /// `offset` is not below its positions, else `no_such_burst`
    /// `{anchor, burst}` where no such burst is held or kept — an unholdable
    /// write under a standing hold refused `stopped`, `poisoned` or `halted`
    /// (§3c.4) — or for an `/op-at` frame the board's verdict or `unreachable`;
    /// and `session_died` where a death signal met at the dial or at a read the
    /// attest needed ends the session — save for a burst, which the hold holds
    /// `session_died` before the end (§3c.4), the signal met at its dial or at
    /// the read its shift or its moved hold makes, the call answering `held`
    /// once its line carries the death's reason, or the hold's own refusal
    /// (`held_full`, `store_halted`) where it could not hold it.
    fn op(&self, args: &Value) -> Result<Value, Refusal> {
        let (frame, at) = Self::frame_of(args)?;
        let op = frame["op"].as_str().unwrap_or("");
        if guest_form(args)? {
            // A follower waits on a session's burst, and a guest sends none.
            if !args["after"].is_null() {
                return Err(Refusal::malformed("after"));
            }
            let board = self.guest_board(args)?;
            if WRITE_KINDS.contains(&op) {
                return Err(Refusal::shell(Name::WRITE_IN_GUEST_FORM, json!({"op": op})));
            }
            return match at {
                Some(at) => match board.op_at(None, at, &frame)? {
                    AtAnswer::Document(v) => Self::document_answer(v),
                    other => Err(at_refusal(other)),
                },
                None => Self::document_answer(board.guest(&frame)?),
            };
        }
        let follower = Follower::of(args, &frame, at)?;
        let anchors = anchors_of(args, follower.as_ref())?;
        let session = self.session(&args["session"])?;
        self.admit_frame(&session, &frame, follower.is_some())?;
        let Some(at) = at else { return self.send_frame(&session, frame, follower, anchors) };
        match session.board.op_at(Some(&session.token), at, &frame)? {
            AtAnswer::Document(v) => Self::document_answer(v),
            AtAnswer::Closed => Err(self.died(&session)),
            other => Err(at_refusal(other)),
        }
    }

    /// Admits a session-form frame under `session` before any of it is sent.
    ///
    /// A write meets the shell's one write door ([`Shell::write_door`]) — a
    /// follower as one its burst's hold answers for (`Write::follower`), and
    /// an `edit`, under either of its frame's two names — `edit`, which
    /// mints values, and `set_arrangement`, which places runs by identity —
    /// as a write over the draft it names, so one sent behind a
    /// held line of the principal's on that draft is refused `held_lines`
    /// and never lands ahead of the line —
    /// and a `publish` frame is refused: a publication crosses as
    /// `publication.confirm`, composed by the shell from the panel it holds,
    /// never as a frame the page composed (§4b.1's `op` row, decision 1 (b)).
    /// A link that would open a whole account to every account is refused too
    /// ([`whole_account_opened`]), as `skep share` refuses it, and so is one that would
    /// open the draft that holds the new words of one's changes
    /// ([`Shell::nothing_of_a_change_opened`]), or the document of a change that was not
    /// handed in. So are the board's own `version` of a page on which the caller handed a
    /// change in ([`Shell::no_version_of_a_change`]), and a public link that leads from or to
    /// a private document of a change ([`Shell::no_link_to_a_change`]). Only for these is
    /// anything read.
    ///
    /// # Errors
    ///
    /// Returns the write door's refusals, then `publish_is_a_call`, then
    /// `whole_account_to_everyone`, then `of_a_change` or `change_not_known`, then
    /// `session_died`.
    fn admit_frame(&self, session: &SessionEntry, frame: &Value, follower: bool) -> Result<(), Refusal> {
        let op = frame["op"].as_str().unwrap_or("");
        if WRITE_KINDS.contains(&op) {
            // A follower waits on its burst, whose hold answers for it
            // (`not_followed`): the standing hold is asked of it where it
            // dials, never ahead of its burst.
            let write = if follower { Write::follower(op) } else { Write::frame(op) };
            // An `edit` lands whatever lines stand held on its draft, and so
            // does the same operation under its other name, placing runs by
            // identity: the held-lines gate is asked of the draft the frame
            // names, whichever name carries it.
            let edits = op == "edit" || op == "set_arrangement";
            let over = frame["doc"].as_str().filter(|_| edits && !follower).map(str::to_string);
            self.write_door(Writer::Session(session), &write.over(over))?;
        }
        if op == "publish" {
            return Err(Refusal::shell(Name::PUBLISH_IS_A_CALL, json!({"op": op})));
        }
        if let Some(account) = whole_account_opened(frame) {
            return Err(Refusal::shell(Name::WHOLE_ACCOUNT_TO_EVERYONE, json!({"op": op, "account": account})));
        }
        for document in documents_opened(frame) {
            self.nothing_of_a_change_opened(session, op, &document)?;
        }
        self.no_version_of_a_change(session, frame)?;
        self.no_link_to_a_change(session, frame)
    }

    /// Refuses the board's own `version` where it would add one to a page on which the
    /// caller handed a change in: each version there is a seal (CHANGE-SETS-1362). A copy of
    /// another account's page is a new document, and is let by.
    ///
    /// # Errors
    ///
    /// Returns `of_a_change`, `change_not_known`, `unreachable`, and `session_died`.
    fn no_version_of_a_change(&self, session: &SessionEntry, frame: &Value) -> Result<(), Refusal> {
        let Some(source) = frame["d_src"].as_str().filter(|_| frame["op"] == "version").and_then(parse_address) else { return Ok(()) };
        let account = session.facts.account.as_deref().unwrap_or("");
        no_version_by_hand(&session.board, &session.token, account, &source).map_err(|fault| self.of_a_change_by_hand(session, "version", fault, |kept| kept.said().replacen("Nothing was published by this", "No version was made by this", 1), "no version was made by this"))
    }

    /// Refuses a link that would be public and leads from or to a private document of a
    /// change (CHANGE-SETS-1011), in whichever form its ends are given.
    ///
    /// # Errors
    ///
    /// Returns `of_a_change`, `change_not_known`, `unreachable`, and `session_died`.
    fn no_link_to_a_change(&self, session: &SessionEntry, frame: &Value) -> Result<(), Refusal> {
        let op = frame["op"].as_str().unwrap_or("");
        let Some(named) = led_to(frame) else { return Ok(()) };
        let account = session.facts.account.as_deref().unwrap_or("");
        no_link_to(&session.board, &session.token, account, &named).map_err(|fault| self.of_a_change_by_hand(session, op, fault, KeptIn::said_of_a_link, "no link was written"))
    }

    /// Returns the refusal of a frame that would do by hand what no hand does with a
    /// change, `said` its words and `undone` what is not done where that is not known. A
    /// board that gave no answer is told as `unreachable`, as at every other read.
    fn of_a_change_by_hand(&self, session: &SessionEntry, op: &str, fault: Fault, said: impl Fn(&KeptIn) -> String, undone: &str) -> Refusal {
        match fault {
            Fault::OfAChange(kept) => {
                let mut refusal = of_a_change(&kept, said(&kept));
                if let Refusal::Shell { detail, .. } = &mut refusal {
                    detail["op"] = json!(op);
                }
                refusal
            }
            Fault::ChangeNotKnown { unreachable: Some(dial), .. } => Refusal::Unreachable(*dial),
            Fault::ChangeNotKnown { document, why, .. } => Refusal::shell(Name::CHANGE_NOT_KNOWN, json!({"op": op, "doc": document.to_string(), "why": said_not_known(&document, &why, undone)})),
            _ => self.died(session),
        }
    }

    /// Refuses a link that would share `document` by itself where that is the draft into
    /// which its account types the new words of its changes (CHANGE-SETS-1418), or the
    /// document of a change that was not handed in (CHANGE-SETS-1380), as `skep share`
    /// refuses it.
    ///
    /// # Errors
    ///
    /// Returns `of_a_change`, `change_not_known`, and `session_died` where the read met
    /// the death signal.
    fn nothing_of_a_change_opened(&self, session: &SessionEntry, op: &str, document: &Address) -> Result<(), Refusal> {
        no_share_of_a_change(&session.board, &session.token, document).map_err(|refused| match refused {
            NoShare::Refused(refused) => {
                let drafts = refused.drafts.as_ref().map(|drafts| drafts.iter().map(|one| json!({"change": one.change, "file": one.file, "path": one.path, "draft": one.draft})).collect::<Vec<_>>());
                let why = refused.said(&|draft| format!("the same {op} with {draft} in its `from`"));
                Refusal::shell(Name::OF_A_CHANGE, json!({"op": op, "doc": document.to_string(), "is": if refused.is_a_change { "change" } else { "staging" }, "drafts": drafts, "unknown": unknown_json(&refused.unknown), "why": why}))
            }
            NoShare::NotKnown { document, why } => Refusal::shell(Name::CHANGE_NOT_KNOWN, json!({"op": op, "doc": document.to_string(), "why": said_not_known(&document, &why, "nothing was shared by this")})),
            NoShare::SessionEnded => self.died(session),
        })
    }

    /// Sends a session-form frame of no `/op-at` form, and answers it.
    ///
    /// It goes under `session`: a follower by its follow ([`Shell::follow`]);
    /// any other frame by the hold's one path ([`Shell::send`]) with its
    /// `anchors`, a burst with an `id` kept for its followers, its outcome the
    /// answer, whichever arm gives it (`Followers::sent`).
    ///
    /// # Errors
    ///
    /// Returns the follow's refusals or the send's.
    fn send_frame(&self, session: &SessionEntry, frame: Value, follower: Option<Follower>, anchors: Option<Anchors>) -> Result<Value, Refusal> {
        if let Some(follower) = follower {
            return self.follow(session, follower, frame);
        }
        let stands = || self.sessions.get(&session.reference).is_some();
        let sent = self.followers.sent(&session.reference, &frame, stands);
        let answer = self.send(session, frame, anchors);
        if let Some(sent) = sent {
            sent.settle(&answer);
        }
        answer
    }

    /// Sends one frame under `session` by the hold's one path, and answers it.
    ///
    /// It is the `op` row's answer for every frame its session form sends
    /// by [`Holds::send`], a follower's at its burst's ack among them, with
    /// `anchors` for a burst's line. A death signal the send meets ends the
    /// session first, by the one sequence, so the death's reason is derived;
    /// a burst the hold held at it is then answered `held`, its line
    /// carrying that reason (`Holds::note_death`; §3c.4).
    ///
    /// # Errors
    ///
    /// Returns the hold's answer's refusals, and `session_died` where a frame
    /// that is no burst met the death signal; a burst the hold could not
    /// hold at the death answers the hold's own refusal (`held_full`,
    /// `store_halted`).
    fn send(&self, session: &SessionEntry, frame: Value, anchors: Option<Anchors>) -> Result<Value, Refusal> {
        match self.holds.send(session, frame, anchors) {
            OpAnswer::Answered(answer) => answer,
            OpAnswer::Died(at_death) => {
                let died = self.died(session);
                match at_death {
                    AtDeath::NotABurst => Err(died),
                    AtDeath::Held(held) => Ok(self.holds.note_death(session, held, &died)),
                    AtDeath::Refused(refusal) => Err(refusal),
                }
            }
        }
    }

    /// Admits a write at the shell's one write door.
    ///
    /// The door stands before any dial and any read the write makes (the
    /// held store's shape (vi) item 4). Every write the shell sends asks
    /// it: a write frame through `op` —
    /// `/op-at`'s too; every row of the publication and merge families and
    /// `history.restore`, through [`Shell::signed`]; `text.replace`,
    /// `text.edit`, `text.move` and `text.mark`, once before the call's
    /// first read, each write it sends asking again as a frame through `op`
    /// (`Shell::text_call`), `text.diff`, which sends none, asking nothing;
    /// and every ceremony that
    /// writes to the board, which runs under no session of this shell's and
    /// asks as its board ([`Writer::Board`]), as the notebook's start and
    /// restart (`node.start`, `node.restart`) ask. `write` is the write as the
    /// door reads it ([`Write`]): what its refusal names — the `op`, or the
    /// `call` — the wire op the standing hold judges it by, and the drafts it
    /// sets whole. Nothing of the write is dialed here. A ceremony's door
    /// first touches the board's held store where it is not yet whole
    /// ([`Holds::touch_store`]): the board's head read once and the store's
    /// locks tried, as a session's open tries them, since no session of this
    /// shell's has touched the store for the ceremony (skep #880). A write
    /// that met the door is followed to its end, never refused at it again
    /// mid-way — the restart re-open among them
    /// ([`Shell::signed_within_call`]).
    ///
    /// # Errors
    ///
    /// The first of four that holds, in this order:
    ///
    /// 1. `write_in_bare_session` — the session holds no key, the keyless
    ///    session reading alone (foundations §3.3 state 3; not asked of a
    ///    ceremony, whose session rules are its walk's);
    /// 2. `another_window` — another shell holds the held store of the board
    ///    ([`Holds::another_window`]): ONE SHELL PER DATA DIRECTORY (§3c.3),
    ///    the second window reading alone there, nothing held and nothing
    ///    sent, no ceremony run from it (skep #829) and no notebook started
    ///    or restarted — from a shell that has opened no session at the
    ///    board too, its door reading the board's locks as its touch found
    ///    them (skep #880);
    /// 3. `stopped`, `poisoned` or `halted` — a hold stands at the board and
    ///    the write is of a kind the hold never holds
    ///    (`hold::UNHOLDABLE_WRITES`; [`Holds::unholdable_refusal`]), the
    ///    detail naming the `op` judged (skep #850, #868);
    /// 4. `held_lines {doc, held}` — a whole-draft write, and a draft it
    ///    writes holds lines of the acting principal's the board has not
    ///    kept, in any state ([`Holds::held_lines`]; §3c.4, THE HELD-LINES
    ///    GATE; skep #849, #854): the first such draft in the write's order,
    ///    the rendering draft before the drafts `also` names, `held` the
    ///    lines standing on it.
    fn write_door(&self, writer: Writer<'_>, write: &Write<'_>) -> Result<(), Refusal> {
        let board_reference = match writer {
            Writer::Session(session) => {
                if !session.may_write() {
                    return Err(Refusal::shell(Name::WRITE_IN_BARE_SESSION, write.named()));
                }
                session.board_reference.as_str()
            }
            Writer::Board(entry) => {
                // A ceremony runs under no session of this shell's, whose open
                // would have touched the store: the door touches it.
                self.holds.touch_store(&entry.reference);
                entry.reference.as_str()
            }
        };
        if self.holds.another_window(board_reference) {
            return Err(Refusal::shell(Name::ANOTHER_WINDOW, write.named()));
        }
        if let Some(refusal) = write.kind.and_then(|kind| self.holds.unholdable_refusal(board_reference, kind)) {
            return Err(refusal);
        }
        if let Writer::Session(session) = writer {
            for doc in &write.drafts {
                let held = self.holds.held_lines(session, doc);
                if held > 0 {
                    return Err(Refusal::shell(Name::HELD_LINES, json!({"doc": doc, "held": held})));
                }
            }
        }
        Ok(())
    }

    /// Sends a follower write once the burst it names is answered (§3c.6).
    ///
    /// It waits on the burst in the session's table (`Followers::follow`),
    /// and goes, once its pieces are resolved against the burst's ack, by
    /// the hold's one path under `session`, as every session write does
    /// ([`Shell::send`]): a delete with its anchors, so the board's refusal
    /// of it as typed against an older state shifts it, and held where the
    /// hold holds a burst (D6 BM-73).
    ///
    /// # Errors
    ///
    /// Returns the follow's refusals — `not_followed`, `no_such_burst`,
    /// `malformed_args` naming a place whose piece the burst cannot name, or
    /// `frame.doc` — and the write's own answer: the hold's refusals, the
    /// board's verdict, and `session_died` where its dial met the death
    /// signal, the session ended by the one sequence, a delete the hold held
    /// at it answered `held` instead. Where the session ended while the
    /// follower waited, it is answered as [`Shell::session`] answers a
    /// reference no live session stands under.
    fn follow(&self, session: &SessionEntry, follower: Follower, frame: Value) -> Result<Value, Refusal> {
        let stands = || self.sessions.get(&session.reference).is_some();
        let dial = |frame, anchors| self.send(session, frame, anchors);
        match self.followers.follow(&session.reference, follower, frame, stands, dial) {
            Followed::Answered(answer) => answer,
            Followed::Ended => Err(self.session_gone(&session.reference)),
        }
    }

    /// Answers `upload(session, target)`: not reached.
    ///
    /// Of `media.md`'s walk, `skep-client` holds the sending (the PUT and its
    /// resume), behind its `tree` feature, which this shell does not turn on;
    /// the rest (the create, the cell's insert, the typing link) it does not
    /// hold. The provider would take a path.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `session`, or `session_ended`, where
    /// the session does not stand, and `not_reached` where it does.
    fn upload(&self, args: &Value) -> Result<Value, Refusal> {
        self.session(&args["session"])?;
        Err(Refusal::shell(Name::NOT_REACHED, json!({"call": "upload", "detail": "of the media walk, skep-client sends the file (the PUT and its resume) behind a feature this shell does not turn on; the create, the cell's insert and the typing link are not in it; the provider would take a path in `args`"})))
    }

    /// Answers `restore(session, i)`: not reached, as `upload`.
    ///
    /// The sending it would be made of is in `skep-client`, behind the feature
    /// this shell does not turn on.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `session`, or `session_ended`, where
    /// the session does not stand, and `not_reached` where it does.
    fn restore(&self, args: &Value) -> Result<Value, Refusal> {
        self.session(&args["session"])?;
        Err(Refusal::shell(Name::NOT_REACHED, json!({"call": "restore", "detail": "the repair is a plain upload matched by hash (media.md), and the sending is in skep-client behind a feature this shell does not turn on"})))
    }

    /// Answers `fetch(session, i)` and its guest forms: a `/blob` read.
    ///
    /// It is `GET /blob?i=<address>` on the dialer's streamed form, the bytes
    /// streamed back as the daemon checked them against the cell before its
    /// first byte — the client side of `media.md` §Recovery (the length held,
    /// the re-hash) is not run here. A non-200 is the board's refusal; the
    /// death signal on the head ends the session. It is logged as `call` logs
    /// every row — a refusal at once, a stream as its body is dropped,
    /// `bytes_out` the bytes read from it — so a transport serves the bytes
    /// and logs nothing; it reads the body to its end or drops it.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `i` where it is no address in
    /// its one spelling; the form's; in the guest form the target's
    /// (`unknown_board`, `not_canonical`, `malformed_args`), in the session
    /// form `malformed_args` naming `session`, then `session_ended`;
    /// `unreachable` where the dial fails; `session_died` where the head
    /// carries the death signal; and the board's refusal for a non-200.
    pub fn fetch(&self, args: &Value) -> Result<Fetched, Refusal> {
        let started = Instant::now();
        let bytes_in = json_len(args);
        match self.fetch_row(args) {
            Ok(Fetched { headers, body }) => Ok(Fetched { headers, body: Box::new(LoggedBody { body, log: Arc::clone(&self.log), bytes_in, bytes_out: 0, started }) }),
            Err(refusal) => {
                self.log.call(Call::Fetch.as_str(), bytes_in, json_len(&refusal.to_value()), started.elapsed(), CallOutcome::Refused);
                Err(refusal)
            }
        }
    }

    /// Does the `fetch` row's own work, unlogged.
    ///
    /// It is [`Shell::fetch`]'s answer before its call is logged.
    ///
    /// # Errors
    ///
    /// Returns the refusals [`Shell::fetch`] names.
    fn fetch_row(&self, args: &Value) -> Result<Fetched, Refusal> {
        let i = args["i"].as_str().ok_or_else(|| Refusal::malformed("i"))?;
        if !is_address_text(i) {
            return Err(Refusal::malformed("i"));
        }
        let (board, session) = if guest_form(args)? {
            (self.guest_board(args)?, None)
        } else {
            let session = self.session(&args["session"])?;
            (Arc::clone(&session.board), Some(session))
        };
        let headers = session.iter().map(|s| ("Skepd-Session".to_string(), s.token.as_str().to_string())).collect();
        let head = RequestHead { method: Method::Get, path: format!("/blob?i={i}"), headers, content_length: None, awaited: 0 };
        let mut empty = std::io::empty();
        let resp = board.dialer().stream(board.dialed(), &head, &mut empty, &mut |_| {}).map_err(Refusal::Unreachable)?;
        if resp.headers.get("Skepd-Session").is_some_and(|v| v.trim() == "closed") {
            if let Some(session) = &session {
                return Err(self.died(session));
            }
        }
        if resp.status != 200 {
            let mut body = Vec::new();
            let reader = resp.body;
            let _ = reader.take(64 * 1024).read_to_end(&mut body);
            return Err(Refusal::board(resp.status, serde_json::from_slice(&body).unwrap_or(Value::Null)));
        }
        Ok(Fetched { headers: resp.headers, body: resp.body })
    }

    /// Answers a `search` call off the board's consumer.
    ///
    /// `search(session|guest, board, query, opts)` → `{hits, places, state,
    /// …}` (`SearchAnswer`): the session form at the session's own board — a
    /// `board` given beside it naming that board, else `malformed_args` — and
    /// the guest form at the board its reference or its canonical origin
    /// names ([`Shell::guest_target`]), an origin this shell holds no board at
    /// answered with no index (`state: none`).
    ///
    /// # Errors
    ///
    /// Its refusals come in this order, the first that holds answering:
    /// `malformed_args` naming `query`; `query_too_long`, the shell's own
    /// bound on the call's text (§4b.1's `search` row: "length-bounded …
    /// then parsed"), asked before any other member is read and before any
    /// index is asked, at every target; `malformed_args` naming `opts` or one
    /// of its members; then the form's and the target's; then `feed_stopped`
    /// once the board's feed thread has stopped, and the search's own.
    fn search(&self, args: &Value) -> Result<Value, Refusal> {
        let query = args["query"].as_str().ok_or_else(|| Refusal::malformed("query"))?;
        if query.len() > QUERY_BOUND {
            return Err(query_too_long(QueryTooLong { bound: QUERY_BOUND, length: query.len() }));
        }
        let opts = search_opts(args)?;
        match self.index_reader(args)? {
            Some((feed, who)) => feed.search(who, query, opts),
            None => Ok(answer_without_index()),
        }
    }

    /// Lists the board's document index: `places(session|guest, board, opts)`.
    ///
    /// It answers `{docs, counts, state}` off the board's consumer: the
    /// document index read whole at the call's class (A-255; foundations §2),
    /// as `search` draws its `places` — the session form at the session's own
    /// board, the guest form at the board its reference or its canonical
    /// origin names, an origin this shell holds no board at answered with no
    /// index (`state: none`). `opts.under`, where given, narrows the
    /// documents and their counts to that prefix.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `opts`, then `opts.under`; the
    /// form's and the target's, as `search` meets them; `feed_stopped` once
    /// the board's feed thread has stopped.
    fn places(&self, args: &Value) -> Result<Value, Refusal> {
        let under = places_under(args)?;
        match self.index_reader(args)? {
            Some((feed, who)) => feed.places(who, under),
            None => Ok(places_without_index()),
        }
    }

    /// Returns the feed of the board whose index a call reads, and who reads.
    ///
    /// The session form reads at the session's own board, the guest form at
    /// the board its reference or its canonical origin names
    /// ([`Shell::guest_target`]); `None` for an origin this shell holds no
    /// board at — a followed link's — whose index it does not hold.
    ///
    /// # Errors
    ///
    /// In this order: the form's (`guest_form`); for the guest form, the
    /// target's (`guest_target`); for the session form, `malformed_args`
    /// naming `session` where it is no string, then `session_ended`, then
    /// `malformed_args` naming `board` where one given beside the session is
    /// no string or names another board.
    fn index_reader(&self, args: &Value) -> Result<Option<(&Feed, Searcher)>, Refusal> {
        if guest_form(args)? {
            return Ok(match self.guest_target(args)? {
                GuestTarget::Board(entry) => Some((self.feed(&entry.reference), Searcher::Guest)),
                GuestTarget::Origin(_) => None,
            });
        }
        let session = self.session(&args["session"])?;
        if optional(args, "board", Value::as_str)?.is_some_and(|board| board != session.board_reference) {
            return Err(Refusal::malformed("board"));
        }
        Ok(Some((self.feed(&session.board_reference), Searcher::Session(session))))
    }

    /// Answers `held(session)` with the acting principal's held bursts.
    ///
    /// They are the bursts at the session's board in resend order (§4b.1),
    /// from this principal's file and no other (P39), each moved line of a
    /// moved document naming the hands of the verdict the document stands on
    /// now, and whether they are named `again` (skep #973, #989). The call
    /// may read the board: one `/changes` page under the session's token for
    /// each moved document whose current verdict the session was never told
    /// or listed the hands of, or two where the board refused its burst again
    /// with no row since the person's `send`, none at a board not answering
    /// or with the own node stopped, the hands then named `unread` and read
    /// again by the walk (`Holds::lines`, its cost stated there, SP-23). It
    /// says no event.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `session`, then `session_ended`; and
    /// `store_halted` where P38 halted the file, naming its `why` alone:
    /// `newer` (a newer `v`), `unknown_member` (an unknown header member, or
    /// a header off its spelling) or `damaged` (a line not read whole, the
    /// header's or a body line's). No path crosses (§4b.3): the page asks for
    /// the file's showing by `held.show`.
    fn held(&self, args: &Value) -> Result<Value, Refusal> {
        let session = self.session(&args["session"])?;
        self.holds.lines(&session)
    }

    /// Answers `held.show(session)` with `{shown}` (§3c.3).
    ///
    /// It is the halt face's own act, "show the file". Where P38 halted the
    /// acting principal's held file at the session's board, the shell shows
    /// it in its own window — its path, why it is halted and the act its why
    /// asks, on `Talk` — as often as the person asks, and answers `shown:
    /// true`; else it says nothing and answers `shown: false`
    /// (`Holds::show_halted`). The path crosses in neither direction (§4b.3;
    /// SP-15), and the session names the principal, so a page learns nothing
    /// of a principal not its session's (P39); the embedding app reads the
    /// same file natively by [`Shell::halted_file`].
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `session`, then `session_died` or
    /// `session_ended` ([`Shell::session`]).
    fn held_show(&self, args: &Value) -> Result<Value, Refusal> {
        let session = self.session(&args["session"])?;
        Ok(json!({"shown": self.holds.show_halted(&session)}))
    }

    /// Answers `resolve(session, {held, act})` with the act's outcome.
    ///
    /// The answer is §4b.1's. `"drop"` on a line in any state — refused,
    /// moved, or holding, the person's discard of words the probe would send
    /// (skep #726, #983) — marks it, and every line held after it on that
    /// document, dropped (its answer below); on a `sent` line, holding or
    /// handed over as `answers_lost`, it reads for the line's landing first,
    /// save where no dial of the line may have left this device (§3c.4;
    /// skep #866, #983): a landing found keeps the line, nothing dropped,
    /// and answers `{kept: true}`, the lines behind it handed to the board's
    /// feed thread's probe as a `"send"`'s are; a read that cannot tell drops
    /// nothing and is refused; and a read that meets the death signal ends
    /// the session by the one sequence. `"send"` on a refused or moved line
    /// re-enters the automatic machine for that document, the call answering
    /// "once the line is handed to the machine, never after its ack": the
    /// probe that resends it is handed to the board's feed thread
    /// (`Feed::probe`). Neither act takes a line a send has out for its
    /// dials, whose answer keeps or re-marks it (skep #983). Under a bare
    /// session, which reads alone ([`SessionEntry::may_write`]), `"drop"` is
    /// the keyless session's discard, a local act that commits nothing to the
    /// board and reads for no landing (`Holds::resolve`), and `"send"` does
    /// not stand, since no resend sends under it. At a board whose held store
    /// another shell holds (§3c.3)
    /// both stand: the write door refuses every new write there, and the
    /// lines `"send"` hands back were held before that state was found, sent
    /// from memory as the board takes them.
    ///
    /// **The lines a drop names** (§3c.4; skep #993). A drop that took lines
    /// whose words may already stand on the board — each marked `sent`, a
    /// dial of it possibly having left this device, and ruled out by no read
    /// of the drop's own — answers `{may_have_landed: [k, …]}`, their
    /// ordinals in `k` order, and `{}` where it took none (`Holds::resolve`):
    /// the lines are dropped all the same, and the page and agents word what
    /// the ordinals say, a landing that stands showing in the feed's next
    /// `drafts` row and the next `image` read.
    ///
    /// # Errors
    ///
    /// In this order, the first that holds answering:
    ///
    /// 1. `malformed_args` naming `session`, then `session_ended` where this
    ///    shell holds no session under the reference;
    /// 2. `malformed_args` naming `held`, then `act` — an act the row does
    ///    not spell (`ResolveAct::named`) is the argument it is, refused
    ///    before any line is asked;
    /// 3. `write_in_bare_session` for `"send"` under a bare session;
    /// 4. `store_halted`, `no_such_held`, `not_resolvable` and
    ///    `landing_unread`, as `Holds::resolve` orders them;
    /// 5. `session_died` where the drop's read met the death signal, the
    ///    session ended by the one sequence.
    fn resolve(&self, args: &Value) -> Result<Value, Refusal> {
        let session = self.session(&args["session"])?;
        let k = args["held"].as_u64().ok_or_else(|| Refusal::malformed("held"))?;
        let act = args["act"].as_str().and_then(ResolveAct::named).ok_or_else(|| Refusal::malformed("act"))?;
        if act == ResolveAct::Send && !session.may_write() {
            return Err(Refusal::shell(Name::WRITE_IN_BARE_SESSION, json!({"act": "send"})));
        }
        match self.holds.resolve(&session, k, act)? {
            Resolved::Dropped { may_have_landed } if may_have_landed.is_empty() => Ok(json!({})),
            Resolved::Dropped { may_have_landed } => Ok(json!({"may_have_landed": may_have_landed})),
            Resolved::HandedBack => {
                self.feed(&session.board_reference).probe();
                Ok(json!({}))
            }
            Resolved::Kept => {
                self.feed(&session.board_reference).probe();
                Ok(json!({"kept": true}))
            }
            Resolved::Died => Err(self.died(&session)),
        }
    }

    /// Answers `changes` in its two forms with `{entries, next, head}`.
    ///
    /// The session form is `{session, since, limit?, class?, under?}`, the
    /// guest form `{guest: true, board?, origin?, since, limit?, under?}`.
    /// Either is the board's change feed from the position `since`
    /// (`feed::changes_since`) — what a client that comes back to a board
    /// missed: each entry in the `feed` event's update shape, oldest first,
    /// bounded by `limit` and the wire's page budget; `next` the position to
    /// ask from next time, past every entry answered and never past one
    /// withheld; `head` the board's latest position, its own `/health` read,
    /// taken before the page. The session form reads at the session's class
    /// — the published feed token-free and the drafts supplement under its
    /// token, merged by position, each entry `published` or `drafts` by the
    /// read that answered it — or, with `class: "drafts"`, the one value the
    /// member takes, the drafts supplement alone: the page's read, from the
    /// position its session opened at (`opened_at` on the `session` answer),
    /// of the drafts rows a session's end cut off before it regained one
    /// (skep #740). The guest form reads the published feed alone,
    /// token-free, at the board its reference or its canonical origin names
    /// ([`Shell::guest_target`], as `search` and `places` take it;
    /// skep #749). `under`, an address of any level in its one spelling
    /// (`publication::address_arg`, as `places` reads its prefix), narrows
    /// every read either form makes to the rows whose reduced `docs` name a
    /// document at or under it (PUB-7.31; wire.md §The change feed,
    /// Narrowings): one draft's history, a row per change with its hand and
    /// its time (skep #652). `next` is then a position of the narrowed feed —
    /// asked again with the same `under`, it misses no row under the address,
    /// and it read no row outside it — and `head` and the retention floor
    /// stay the board's. A draft the session may not read never appears: the
    /// gating is the board's, at the token's class. A drafts entry names its
    /// writer — `by`, the session of this shell that wrote it, and `burst`,
    /// the page's `id` of the burst it carries — from the hold's record of
    /// the session's principal's writes (`Holds::written`; skep #1000), an
    /// ended session's writes among them. The read is one call's, on the
    /// caller's thread: the board's feed thread keeps its own cursors and is
    /// not asked, and the shell keeps no position of the page's — every form
    /// reads from `since`.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `since` where it is no
    /// non-negative integer, then `limit` where one is given in another form,
    /// then `class` where one is given and is not the string `"drafts"`, then
    /// `under` where one is given and is no address in its one spelling within
    /// the component budget; the form's (`guest_form`); in the guest form,
    /// `malformed_args` naming `class` where one is given — no token to read a
    /// drafts page under — then the target's (`unknown_board`,
    /// `not_canonical`, `malformed_args`); in the session form
    /// `malformed_args` naming `session`, then `session_died` or
    /// `session_ended` ([`Shell::session`]); the board's own —
    /// `history_reclaimed` with its floor where `since` lies below the feed's
    /// memory, `malformed_changes` for a `limit` off the route's range,
    /// `feed_rebuilding` — and `unreachable`; `session_died` where the read
    /// met the death signal, the session ended by the one sequence.
    fn changes(&self, args: &Value) -> Result<Value, Refusal> {
        let since = args["since"].as_u64().ok_or_else(|| Refusal::malformed("since"))?;
        let limit = optional(args, "limit", Value::as_u64)?;
        let drafts_alone = optional(args, "class", |v| v.as_str().filter(|class| *class == "drafts"))?.is_some();
        let under = optional(args, "under", address_arg)?;
        let (board, session) = if guest_form(args)? {
            if drafts_alone {
                return Err(Refusal::malformed("class"));
            }
            (self.guest_board(args)?, None)
        } else {
            let session = self.session(&args["session"])?;
            (Arc::clone(&session.board), Some(session))
        };
        let written = |at| session.as_deref().and_then(|session| self.holds.written(session, at));
        match changes_since(&board, session.as_deref(), drafts_alone, since, limit, under.as_ref(), written)? {
            ChangesRead::Page(page) => Ok(json!({"entries": page.entries, "next": page.next, "head": page.head})),
            ChangesRead::Died => Err(match &session {
                Some(session) => self.died(session),
                // A token-free read meets no death signal: an answer the
                // shell does not read, faced as `feed::page_from` faces one.
                None => Refusal::from(Halt::face(
                    "the board answered a guest's `/changes` with the death signal, which no token-free read meets".to_string(),
                    "`skep-client` read a `/changes` answer this shell does not carry for the guest form",
                    "report it: the shell's `changes` row is behind the library",
                )),
            }),
        }
    }

    // ── The two answers ──────────────────────────────────────────────────

    /// Handles `answer(id, value)`: `value` handed to the walk that asked.
    ///
    /// The value is of the form its moment's kind takes (`MomentEvent.kind`).
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `value` where it is of another form,
    /// the moment still waiting; `no_such_moment` where no moment of that id
    /// waits.
    pub fn answer(&self, id: &str, value: Value) -> Result<(), Refusal> {
        self.pending.answer(id, value)
    }

    /// Handles `cancel(id)`: the walk that asked abandoned at that moment.
    ///
    /// # Errors
    ///
    /// Returns `no_such_moment` where no moment of that id waits.
    pub fn cancel(&self, id: &str) -> Result<(), Refusal> {
        self.pending.cancel(id)
    }

    // ── The stop ─────────────────────────────────────────────────────────

    /// Runs the clean stop.
    ///
    /// Every pending moment is cancelled and the moment table closed, so a
    /// walk that asks the page after the stop is abandoned at once; the
    /// follower writes the page handed over with their bursts are waited on —
    /// each burst's dial, then the follower's own, under the session still
    /// open — and so is each of the page's closes under way, its frames sent
    /// and its session ended (`Shell::close`), for at most `FOLLOW_AT_STOP`,
    /// each follower still waiting then refused `not_followed` and each close
    /// left to its frames, said on `Talk` (`Followers::drain`; §3c.6
    /// step (2)); every session is out of the table and its close sent to its
    /// board — a board that does not answer keeps the token until its
    /// restart, said on `Talk` as `close` says it; the shell's dialer is
    /// stopped; every board's feed threads are stopped — each `/events`
    /// reader asked to stop, ending at its next read, each consumer saved and
    /// closed, each feed thread joined, so the `held/<chain>/` locks its holds
    /// kept are free once this returns. The dialer stops after the sessions'
    /// closes, which dial, and before the threads are asked to stop: from
    /// then on every dial is refused as one that made no connection
    /// (`ShellDialer::stop`), so a feed thread a board holds in a read
    /// without end — pages whose `more` never ends — is freed at its next
    /// exchange, and past the followers' wait the stop waits on no board past
    /// one exchange's bound. A second stop finds nothing left to
    /// stop, and dropping the shell runs it. Nothing of the held-burst store
    /// is written here — every held line is already synced at its `op`
    /// (persist-first, §3c.6's step 3).
    ///
    /// **Unverified here** (the record §7 item 1): that the desktop
    /// framework's close hook runs this, that the page's last `op` — a
    /// follower's among them — reaches the shell before the webview is
    /// destroyed, and that a follower's call outlives the webview, is the
    /// framework's to prove — no Tauri source is on this machine; a crash
    /// loses at most the open or in-flight burst (R14), and that burst's
    /// followers with it.
    ///
    /// # Panics
    ///
    /// Panics where the feed threads' lock is poisoned.
    pub fn shutdown(&self) {
        self.pending.cancel_all();
        self.followers.drain(Instant::now() + FOLLOW_AT_STOP);
        for session in self.sessions.all() {
            if self.sessions.close(&session.reference).is_some() {
                if let Err(h) = session.board.session_close(&session.token) {
                    self.say(format!("stop: the board did not close {}'s token ({h}); it dies at the board's restart", session.reference));
                }
            }
        }
        self.dialer.stop();
        let threads = std::mem::take(&mut *self.threads.lock().expect("the feed threads' lock"));
        for board_threads in threads {
            board_threads.stop();
        }
    }
}

impl Drop for Shell {
    /// Runs the clean stop where its owner made none ([`Shell::shutdown`]).
    ///
    /// No feed thread, open session or `held/<chain>/` lock of the shell
    /// outlives it, and each board's `/events` reader, asked to stop, ends at
    /// its next read.
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Returns the account a write would open whole to every account of the
/// board, or `None` where it opens none (PUB-2853).
///
/// A write opens one where the link it deposits — a `make_link`'s or an
/// `emit`'s own, an `edit_link`'s successor — is typed as a grant, its `from`
/// names an account, whose prefix covers every document of the account, and
/// its `to` names no one, which the board reads as every bound principal
/// (wire.md §The read predicate). An empty `to` is one in either spelling of
/// an end.
fn whole_account_opened(frame: &Value) -> Option<String> {
    let link = match frame["op"].as_str() {
        Some("make_link" | "emit") => frame,
        Some("edit_link") => &frame["successor"],
        _ => return None,
    };
    let named = |end: &Value| -> Vec<String> { end["addrs"].as_array().into_iter().flatten().filter_map(Value::as_str).filter_map(parse_address).map(|address| address.to_string()).collect() };
    let to = &link["to"];
    let nobody = [to, &to["addrs"], &to["spans"]].into_iter().any(|list| list.as_array().is_some_and(Vec::is_empty));
    if !nobody || !named(&link["ty"]).iter().any(|ty| ty == T_GRANT) {
        return None;
    }
    named(&link["from"]).into_iter().find(|from| account_of(from).as_deref() == Some(from))
}

/// Returns the documents that a write would open by themselves, to one account or to every
/// one: each that the `from` of a link typed as a grant names by its address, in whichever
/// form the slot is given, and whoever its `to` names.
///
/// A grant opens only what belongs to the account in whose document it is homed, so a
/// document of another's is left out: a link onto that opens nothing. So is a `from` that
/// names another record, which is a grant taken back. A `from` that names a passage, by
/// positions, opens nothing either.
fn documents_opened(frame: &Value) -> Vec<Address> {
    let link = match frame["op"].as_str() {
        Some("make_link" | "emit") => frame,
        Some("edit_link") => &frame["successor"],
        _ => return Vec::new(),
    };
    if !named_in(&link["ty"]).iter().any(|ty| ty.to_string() == T_GRANT) {
        return Vec::new();
    }
    let home = [&link["home"], &frame["home"]].into_iter().find_map(Value::as_str).and_then(account_of);
    let mut out: Vec<Address> = Vec::new();
    for from in named_in(&link["from"]) {
        let whose = account_of(&from.to_string());
        if from.level() == Level::Document && (home.is_none() || whose == home) && !out.contains(&from) {
            out.push(from);
        }
    }
    out
}

/// Returns what a write of a link names, whatever form its ends are given in; `None` for a
/// write that makes none.
///
/// It is homed where the frame says, an `edit_link` in the homes of its two links. An end in
/// the form of a place, `{source, span}`, is told with its place, since the board stores the
/// words that stand there.
///
/// A grant is a share, and its own refusal answers for it ([`documents_opened`]): a file's
/// draft of a change can be shared.
fn led_to(frame: &Value) -> Option<LinkEnds> {
    let (link, homes, links) = match frame["op"].as_str() {
        Some("make_link" | "emit") => (frame, vec![&frame["home"]], Vec::new()),
        Some("edit_link") => (&frame["successor"], vec![&frame["d_s"], &frame["d_a"]], vec![&frame["original"]]),
        Some("assert_sup") => (&Value::Null, vec![&frame["home"]], vec![&frame["old"], &frame["new"]]),
        _ => return None,
    };
    let types = named_in(&link["ty"]);
    if !types.is_empty() && types.iter().all(|ty| ty.to_string() == T_GRANT) {
        return None;
    }
    let addresses = |values: Vec<&Value>| values.into_iter().filter_map(Value::as_str).filter_map(parse_address).collect::<Vec<Address>>();
    let mut named = LinkEnds { homes: addresses(homes), documents: addresses(links), places: Vec::new() };
    for end in [&link["from"], &link["to"], &link["ty"]] {
        named.documents.extend(named_in(end));
        for place in [end, &end["resolve"]].into_iter().filter_map(Value::as_array).flatten() {
            let Some(source) = place["source"].as_str().and_then(parse_address) else { continue };
            let ordinal = |member: &str| place["span"][member].as_str().and_then(|text| text.rsplit('.').next()?.parse::<u64>().ok());
            named.places.push((source, ordinal("start").zip(ordinal("width"))));
        }
    }
    Some(named)
}

/// Returns the addresses that an end of a link names, in each form an end is given in: a
/// list of addresses, a list of spans by their starts, under its name or bare, or one
/// address alone.
fn named_in(end: &Value) -> Vec<Address> {
    let lists = [end, &end["addrs"], &end["spans"]].into_iter().filter_map(Value::as_array).flatten();
    lists.chain(std::iter::once(end)).filter_map(|one| one.as_str().or_else(|| one["start"].as_str())).filter_map(parse_address).collect()
}

/// Returns the refusal of what would be done by hand with a change, `why` the words that say
/// it.
pub(super) fn of_a_change(kept: &KeptIn, why: String) -> Refusal {
    let is = match kept.of {
        Of::Staging { .. } => "staging",
        Of::Change { .. } => "change",
        Of::File { .. } => "file",
        Of::Unnamed { .. } => "unnamed",
        Of::NotKnown { .. } => "not_known",
        Of::Edition { .. } => "edition",
    };
    let passages: Vec<Value> = kept.quoted.iter().flat_map(|quoted| &quoted.places).map(|(ordinal, width)| json!({"ordinal": ordinal, "width": width})).collect();
    let draft = kept.quoted.as_ref().map(|quoted| quoted.draft.to_string());
    Refusal::shell(Name::OF_A_CHANGE, json!({"doc": kept.document.to_string(), "is": is, "owner": kept.owner, "draft": draft, "passages": passages, "link": kept.link.as_ref().map(ToString::to_string), "published_in": kept.published_in, "unknown": unknown_json(&kept.unknown), "why": why}))
}

/// Returns the changes that are not known whole as an answer names them.
fn unknown_json(unknown: &[Unknown]) -> Value {
    unknown.iter().map(|one| json!({"change": one.change, "met": one.met})).collect()
}

/// Returns an `/op-at` refusal as the board's verdict.
///
/// It is the status and the error document the wire answers it with
/// (wire.md §Reading history), rebuilt from the variant `skep-client` read
/// them into — a member the variant holds rides the body, as "when known"
/// has it. The document and the death signal are the caller's to read
/// before this; an answer of any other kind halts naming it.
fn at_refusal(a: AtAnswer) -> Refusal {
    let error_document = |error: &str, member: &str, known: Option<u64>| {
        let mut body = json!({"error": error});
        if let Some(n) = known {
            body[member] = Value::from(n);
        }
        body
    };
    let (status, body) = match a {
        AtAnswer::HistoryReclaimed { floor } => (410, error_document("history_reclaimed", "floor", floor)),
        AtAnswer::BeyondHead { head } => (400, error_document("beyond_head", "head", head)),
        AtAnswer::NotAPosition { nearest } => (400, error_document("not_a_position", "nearest", nearest)),
        AtAnswer::Busy => (503, json!({"error": "history_busy"})),
        other => {
            let state = format!("the board answered `/op-at` with {other:?}, which is no refusal the shell reads");
            return Refusal::from(Halt::face(state, "`skep-client` read an `/op-at` answer this shell does not carry", "report it: the shell's `op` row is behind the library"));
        }
    };
    Refusal::board(status, body)
}

#[cfg(test)]
mod tests;
