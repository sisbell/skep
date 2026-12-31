//! `skep-shell`, the shell's core, written once.
//!
//! It is the bridge of `client.md` §4b — "the contract between the bundled
//! app's shell and its page" — as a library over `skep-client`: [`Shell`]
//! answers every call of §4b.1, `places`, the document index's listing
//! (A-255), and `changes`, the change feed's page at the session's class,
//! through one door, [`Shell::call`], which logs each — `fetch`, which
//! streams, through [`Shell::fetch`] beside it — and pushes every event of
//! §4b.2 on one stream; and the three things the library does not hold and
//! every shell needs are written here once, so the dev provider
//! (`skep-dev serve`) and the desktop shell share them and rewrite the
//! transport alone. A transport reaches the crate through this root —
//! [`Shell`] and what opens it, the own node's [`NodeControl`] among it,
//! [`Refusal`] and its [`Name`], [`Log`] and its [`CallOutcome`], [`Event`]
//! and its [`EventName`] (an [`UnknownEventName`] where a spelling names
//! none), [`Talk`], [`CALLS`], the text edit's two caps,
//! [`MAX_DRAFT_POSITIONS`] and [`MAX_NEW_BYTES`], and the figures of the
//! rows a several-pair edit and a move of lines answer with
//! ([`ROWS_CONTEXT_LINES`], [`ROWS_MAX_RUN`], [`ROWS_RUN_HEAD`],
//! [`ROWS_RUN_TAIL`], [`ROWS_MAX_LINE_CHARS`], [`ROWS_MAX_BYTES`]) — and
//! two public modules, [`script`] and [`shapes`]; the rest is private.
//! The modules, in the order they are declared, each naming only those
//! above it:
//!
//! * `refs` — the reference registry's names (§4b.1, the pin): a board
//!   reference and a session reference are opaque names this process mints
//!   from OS entropy, never a credential, never derived from an origin or a
//!   token, valid in this process alone; `BoardEntry`, one board under the
//!   reference minted for it, the pair every reader takes whole; and a held
//!   line's dial id, the `id` the hold resends it under, which never crosses
//!   the bridge and is kept with its line in the held file (skep #971).
//! * `log` — [`Log`], the call log and the dial log the page's gate reads
//!   (the structure record §6.3's class 5): every call the page made and
//!   every dial the shell made, sizes and timing, never a token or a body,
//!   the latest entries kept and a call of no name kept by its length — and
//!   the one dialer every board dials through, which dials nothing once the
//!   shell's stop stands.
//! * `events` — the event stream: every §4b.2 event as a value, named by an
//!   [`EventName`] of the nine, fanned out to every subscriber, and the
//!   watchers run after the fan-out on the emitting thread.
//! * `never` — what is told of a write that never goes through, on published
//!   words or in another account's document: why, and what does what was meant.
//! * `refusal` — [`Refusal`], the one refusal shape the page renders: the
//!   board's own verdict verbatim, a halt's face, the block, the
//!   unreachable board, and the shell's own armed refusals, each named by
//!   one token from one closed list.
//! * `wire` — the wire's shared facts the composer, the held store, the
//!   burst's door and the resend, the call log and the text edit read: the
//!   board's frame cap and a frame's compact bytes, the tumbler component
//!   budget and an address read within it, the document address in its one
//!   spelling, a natural in either of the spellings the board's parse takes,
//!   and the wire's value forms both ways with the insert's value budget;
//!   and the wire's write kinds, the one list that says which ops write,
//!   which the root hands a transport too ([`WRITE_KINDS`]): an op outside
//!   it is a read.
//! * `attest` — the attest a signed session composes for the checked set
//!   (the shell signs where signed ops requires): the entry frame over the
//!   eleven kinds that have one, each axis composed by the shell from its own
//!   reads and never from a preimage the page supplies — and the board's
//!   budgets the composer keeps as the board keeps them: its wire lists, a
//!   tumbler's components, an insert's values, a slot's spans, a shot's
//!   re-inserted values and its body.
//! * `held` — the held-burst store (`client.md` §3c): one append-only file
//!   per (board, principal) beside the key store — a header and two line
//!   forms, the directory lock, the line-by-line read with P38's faces, the
//!   synced append (persist-first) and the compaction at every line done —
//!   and a principal's queue, the memory the queue and the file its copy,
//!   a copy the device refused — a line's, a re-mark's or a `done`'s — owed
//!   in memory with every copy after it until the retry writes them in `k`
//!   order, as one copy with one sync and one by one only where the device
//!   refuses it, so the file never holds a line without the lines standing
//!   before it, nor a re-mark after its line's `done`, a line's anchors
//!   bounded at their one door, a hold adding no line past
//!   four frames' and one line's anchors' bounds in its bytes or past a line
//!   budget in its lines, and its file's re-marks within a re-mark budget
//!   that a resend's mark of a line — its `sent`, its dial id named — spends
//!   none of.
//! * [`script`] — the dev arm's script: the grammar a script file's answers
//!   are parsed by.
//! * `dev_arm` — the dev arm for the secret and consent moments (§4b.3): a
//!   script's answers in order, or an auto-answer, each answer said on the
//!   `Talk` stream and never sent to the page — the native statements,
//!   naming where key material rests, said there too.
//! * `person` — the person over the bridge: a `Person` whose public moments
//!   become `moment(id, kind, data)` events and block on a channel the
//!   page's `answer(id, …)` — of the form the moment's kind takes — or
//!   `cancel(id)` fills, and whose secret and consent moments, and native
//!   statements, go to the dev arm — or, where the run holds none
//!   ([`ArmConfig::Refuse`], a client with no person present), the moments
//!   are refused there, `person_required`, reaching no arm and no page, and
//!   the statements said on `Talk`.
//! * `sessions` — the session table: every token this shell holds, beside
//!   the board it is valid at, under the reference the page holds, the two
//!   openings (bare, which reads alone, and signed, which writes too), the
//!   attest a session's key signs, and a session's end — one sequence,
//!   whichever caller met the death signal — with the reason a
//!   `session-died` carries, derived from public reads as §4b.2 says under
//!   the key store the table holds; a leaving session's drafts supplement,
//!   one per principal, released to another standing session of its
//!   principal.
//! * `hold` — the hold (`client.md` §3c.4, §3c.5): the one path of every
//!   `/op` the `op` row sends under a session — attested, dialed, each
//!   answer read through the classification table, the one owner of every
//!   reissue's bound and of which answers leave a write possibly landed,
//!   and each ack noted for the base — and among it a
//!   burst's door, admitted where some send of it the board can take and
//!   held where the board cannot take it, and the eleven non-burst writes a
//!   standing hold refuses at once with its cause; the per-(board,
//!   principal) queue over `held`'s file, each board's under its own lock,
//!   one shell per data directory and one writer per board — a board whose
//!   store another shell holds, by either of its two locks, read alone, no
//!   file opened under the other shell's lock (`Holds::another_window`, the
//!   shell's write door's question), each edge of that state emitted as
//!   `another-window`; the board's state, the most severe that holds, each
//!   change taken once for the `daemon` event (`Holds::state_change`; skep
//!   #865); whether each board answers, by its `/health` verdict
//!   — a request the board gives no answer to holding every burst there at
//!   once until that verdict, and a line's two minutes counted across the
//!   board's answering time alone (skep #863); its child `resend` holds the
//!   walk the feed thread's probe drains in bounded turns: each document read
//!   once a pass as the walk reaches it, with §3c.5's three outcomes — a
//!   moved document's hands named and its head's shift tested against the
//!   text as it now stands (skep #867) — the lines sent in `k` order across
//!   the documents, the pass ending at the first request the board gives no
//!   answer to; its child `labels` the label a key this store does not hold
//!   goes by, read off the account's signature-filtered credential records
//!   and kept (skep #869).
//! * `feed` — the feed thread per board, its state the feeder:
//!   `search::Consumer` polled on the `/events` commits, coalesced into one
//!   waiting read, the published feed read from the head the board first
//!   answers with, the `/changes` pages re-read to the head by one reader
//!   for the `feed` events, the `index` and `mode` events as the state
//!   moves, the `daemon` event as the board's state moves, and
//!   the bridge's two calls over the index — `search` and the listing
//!   `places` — answered off it; it also hands every `/health` it reads to
//!   the hold, which judges by it whether the board answers and reads its
//!   `writes.halted`, and runs the probe on a deadline of its own, at the
//!   tick that ends an announced silence and at a hand-over, a drain's turns
//!   back to back with the work queued behind each served first; and beside
//!   the thread, the one read
//!   behind `changes` — the same feed from a position a client names, at its
//!   session's class.
//! * `shell` — [`Shell`]: the boards, the sessions, the session mode (bare
//!   as the run's principal, which reads alone — every write in it refused
//!   before any dial — or signed with a dev key; the `session` answer says
//!   which, `writes`, and under which key, `fingerprint`; skep #579), every
//!   write at a board whose held store another shell holds refused
//!   `another_window` before any dial (§3c.3) at the write door the bare
//!   refusal shares — the `session` answer saying so,
//!   `another_window`, and each later edge of that state an `another-window`
//!   event (skep #827) — this machine's notebook, started by `node.start`
//!   through the [`NodeControl`] the verb hands it, stopped by `node.stop`
//!   and at the claim ceremony's cancel or close where its board reads
//!   unclaimed, and stopped then started again by `node.restart`, the act
//!   that clears a halt, a poison or a silence, its board listed by
//!   `boards()` from its start until a stop finds it unclaimed (L1) — and
//!   one private method per §4b.1 row, per `places` and per `changes`,
//!   behind [`Shell::call`], whose dispatch the compiler holds to one arm
//!   per call — the ten ceremonial rows in its child `ceremony`, the four
//!   `publication` rows, the panels they stand on, the read of a
//!   draft's standing, `publication.standing`, and the price of a
//!   publication with no panel stood, `publication.price`, beside them in
//!   its child `publication`, the four `merge` rows and the compositions
//!   they stand on in its child `merge`, and a draft's past state read and
//!   mapped with nothing written, `history.past`, and made current by one write
//!   typed against the page's own state of it, `history.restore`, in its child
//!   `history`, and the text edit of a draft that keeps every unchanged
//!   byte's identity, `text.replace`, and several such edits in one call,
//!   each made as its minimal changes and all of them landed or none, in
//!   one commit, `text.edit` (skep #1079, #1082), its landed answer showing
//!   the lines it
//!   changed (skep #1080), whole lines of a draft moved by identity,
//!   `text.move` (skep #1085), its landed answer showing them where they
//!   now stand, a private copy of a draft's content by identity to diff
//!   against later, `text.mark`, and what changed in a draft since such a
//!   document, told by identity with nothing written, `text.diff` (skep
//!   #1091), each made of the `op`, `held` and `resolve` rows' calls, in
//!   its child `text` — each row taking and answering values
//!   shaped exactly as the row's columns — an argument of another form
//!   refused, never read as absent;
//!   in its child `follow`, the bursts each session sends with an `id` and the
//!   follower writes the page hands over with them (`op`'s `after`, §3c.6),
//!   each written at its burst's ack and at the stop before any session closes;
//!   [`Shell::fetch`] is public beside it because it streams, and logs its
//!   own call. Dropping a shell stops it: no feed thread, open session or
//!   `held/<chain>/` lock of it outlives it, and each board's `/events`
//!   reader, asked to stop, ends at its next read.
//! * [`shapes`] — the declarations: [`shapes::declarations`], a TypeScript
//!   declaration file for every value that crosses the bridge, pinned by a
//!   test that round-trips each type's JSON against the declared fields.
//!
//! The crate honours `skep-client`'s own rule — no async runtime, no HTTP
//! crate, no argument-parsing crate: std and `serde_json` alone beside the
//! workspace's crates — and holds no transport: the loopback server is the
//! dev verb's, the native bridge the shell's. `tests/it/tidy.rs` holds the
//! crate to the arrangement this root declares.

#![forbid(unsafe_code)]

use std::sync::Arc;

mod refs;
mod log;
mod events;
mod never;
mod refusal;
mod wire;
mod attest;
mod held;
pub mod script;
mod dev_arm;
mod person;
mod sessions;
mod hold;
mod feed;
mod shell;
pub mod shapes;

pub use events::{Event, EventBus, EventName, UnknownEventName};
pub use held::CopiesOwed;
pub use log::{CallOutcome, Log};
pub use refusal::{Name, Refusal};
pub use shell::{ArmConfig, Fetched, NodeControl, NodeState, SessionMode, Shell, ShellOptions, CALLS, MAX_DRAFT_POSITIONS, MAX_NEW_BYTES, ROWS_CONTEXT_LINES, ROWS_MAX_BYTES, ROWS_MAX_LINE_CHARS, ROWS_MAX_RUN, ROWS_RUN_HEAD, ROWS_RUN_TAIL};
pub use wire::WRITE_KINDS;

/// Where the shell's talk lines go: the verb's stderr, a suite's vector.
pub type Talk = Arc<dyn Fn(&str) + Send + Sync>;

/// The auto-traits and the error trait this crate promises without saying so.
///
/// A transport holds the shell behind an `Arc` across its connection
/// threads and shares its log; an event crosses to the thread that writes
/// it out; a shell's options cross to the thread that opens it, and a
/// fetched body to the thread that reads it; and every error the crate
/// answers is a `std::error::Error` a caller's `?` carries. Beside them,
/// every plain value a transport compares or counts by — an outcome, a
/// mode, an arm, a node's state, a scripted answer, an event's or a
/// refusal's name, a declared shape — is a key: `Eq + Hash`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send<T: Send>() {}
    fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}
    fn assert_key<K: Eq + std::hash::Hash>() {}
    assert_send_sync::<Shell>();
    assert_send_sync::<ShellOptions>();
    assert_send_sync::<Log>();
    assert_send_sync::<Event>();
    assert_send_sync::<EventBus>();
    assert_send_sync::<Refusal>();
    assert_send::<Fetched>();
    assert_error::<Refusal>();
    assert_error::<script::ScriptError>();
    assert_error::<UnknownEventName>();
    assert_key::<CallOutcome>();
    assert_key::<SessionMode>();
    assert_key::<ArmConfig>();
    assert_key::<NodeState>();
    assert_key::<script::Answer>();
    assert_key::<EventName>();
    assert_key::<Name>();
    assert_key::<shapes::Shape>();
    assert_key::<shapes::Field>();
};
