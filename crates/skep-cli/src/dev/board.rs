//! The frames over the claimant's one content-scoped signed session.
//!
//! As wire.md §Sessions has it, a content-scoped session "reads, holds its
//! draft visibility, writes content, publishes, grants and closes exactly
//! as a full session does": the tool deposits no credential, so `Content` is
//! its scope, and it works on an enforcing board too. Every write the tool
//! makes, each as a suite of the workspace spells it, with the envelope's
//! `id` on every write (§Correlation and idempotency) and the `attest`
//! member on every publish-class one:
//!
//! * the staging draft's mint — `create_new_document` flagless, no attest
//!   (a draft's mint is outside the publish-class gate);
//! * the per-byte `insert` — the string form, one value per byte — in
//!   frames of at most [`INSERT_CHUNK`] bytes at consecutive ordinals (the
//!   search budgets' `try_insert`), `{"hex"}` in every frame where the whole
//!   insert is not UTF-8;
//! * the edition's mint — `create_new_document` with `published: true`, the
//!   attest over `entry_body_empty(CreateNewDocument)`, `doc` the account;
//! * the shot — `publish` naming the staging `draft`, so its ispans are
//!   "re-inserted as fresh identity under `doc`'s own I-space" and a guest
//!   reads them (the search suite's `published()` form — never the budgets
//!   harness's `publish_windows`, whose ispans stay windows a guest meets as
//!   `withheld`); its frame through skep-client's one request builder
//!   (`frames::publication`, no deposit) and its body through the one body
//!   builder (`entry_body_publication` over `entry_body_publish`'s shot,
//!   which a request carrying no deposit spells byte for byte): one value
//!   per byte for every ispan the commit copies in — the document's own
//!   I-space placed by reference and the draft's re-inserted — a window for
//!   an ispan onto any other document, signed by where it quotes from, and the
//!   base group where `base` and `base_extent` are named ("either both or
//!   neither");
//! * the attested `make_link` — the from-end a V-spec the tool resolves
//!   through `image` "against the base the transaction will take" into the
//!   I-extent spans the daemon stores (the daemon suite's `extent_span`:
//!   the ispan's start, a width of zeros but the last component), the to-end
//!   and the type address-form, their unit spans; the body
//!   `entry_body_make_link` over the three slot rows, the `replaces` row
//!   empty; `doc` the home;
//! * the reads: `image`, `doc_metadata` as a guest, `next_account_prefix`,
//!   `principal_prefix`, `/chain?at=0`'s reclaim floor; and the bare
//!   sessions the second account takes on a permissive board.
//!
//! **The retry.** As the daemon suite's harness retries `503 write_busy`
//! (`skepd/tests/it/resolve.rs` `op_as_written_retrying_write_busy`), a
//! write answered `503 write_busy`, `durability` or
//! `attestation_invalid:board_unavailable` — the three transient tokens —
//! is sent again after [`WRITE_BUSY_BACKOFF_FIRST`], doubling to
//! [`WRITE_BUSY_BACKOFF_CAP`], until answered otherwise or
//! [`WRITE_BUSY_PATIENCE`] runs out, each retry counted ([`Retries`]); a
//! stall's line is said at most once per [`STALL_SAID_EVERY`] across the
//! run — at the run's first transient refusal, then at the first met that
//! long after the last line — each line naming the token, the write's op
//! and envelope id, its refusals so far and the run's; a write the patience
//! ran out on halts naming its op, its envelope id, the token as the board
//! spells it and why the board kept answering it. Every other rejection
//! stops the run as the board's own refusal (exit 1, its `code:detail`
//! verbatim) — a `poisoned` one holding its write as in flight, since a
//! restart may land it — transport as exit 4, the write whose request it
//! may have carried held so too ([`Writer::take_in_flight`]), and the death
//! signal as a halt. A halt that echoes a board's answer echoes no more of
//! it than [`clipped`] keeps.

use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use skep_address::{Address, Nat, Span, Tumbler};
use skep_client::address::parse_address;
use skep_client::board::{
    acked_addr, acked_at, frames, paged_image, Answer, AtAnswer, Board, ChainAtAnswer, Opened, Rejection, Scope,
    SessionBody, Token,
};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::dial::DialError;
use skep_client::leak_gate::{look, Matter, OwnSecrets, Paths, Unanswered};
use skep_client::sign::{sig_hex, Signer};
use skep_client::Halt;
use skep_identity::{
    entry_body_empty, entry_body_make_link, entry_body_publication, entry_body_publish, entry_frame,
    unit_span, BoardTerm, ContentFreeOp, DocTerm, EntryBody, EntrySlot, LinkSlots, ShotBase,
    ShotSegmentPiece,
};

use crate::shared::clipped;
use crate::terminal::talk;

/// The most bytes one `insert` frame carries: 128 KiB.
///
/// It is the search budgets' chunk. One transaction is bounded by the
/// kernel's `MAX_TXN_BYTES`, and the codec's `MAX_INSERT_VALUES` caps a
/// frame at 2¹⁸ values; a run of single-byte values costs the journal its
/// bytes and two records, so the chunk sits well inside both, and the
/// per-value cap is the one it meets first.
pub const INSERT_CHUNK: usize = 1 << 17;

/// The first pause before a write refused transiently is sent again.
pub const WRITE_BUSY_BACKOFF_FIRST: Duration = Duration::from_millis(1);

/// The pause's cap, the backoff doubling up to it.
pub const WRITE_BUSY_BACKOFF_CAP: Duration = Duration::from_millis(64);

/// How long one write is retried before the run stops.
pub const WRITE_BUSY_PATIENCE: Duration = Duration::from_secs(60);

/// The least time between two lines a stall says.
///
/// The span is the run's, not a stall's: a line is said at the run's first
/// transient refusal, then at the first refusal met this long after the
/// last line — a storm says one line per ten seconds, never one per write,
/// and a stall met again later in the run is said again once the span has
/// passed.
pub const STALL_SAID_EVERY: Duration = Duration::from_secs(10);

/// The citation type: every link the tool writes is typed it.
///
/// It is the commons' `3.13 citation` under the registry document's
/// subspace 3, as the wire spells its pinned classes
/// (`1.1.0.1.0.1.0.3.<n>`).
pub const CITATION_TYPE: &str = "1.1.0.1.0.1.0.3.13";

/// The retries made, by token.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Retries {
    pub write_busy: u64,
    pub durability: u64,
    pub board_unavailable: u64,
}

/// One ispan of an arrangement as the wire carries it.
///
/// It holds its origin — the document that minted its addresses — its
/// first I-address and its width.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ispan {
    pub origin: String,
    pub i_start: String,
    pub width: u64,
}

/// One ispan placed in a shot, in V-order.
///
/// It holds the ispan, and the bytes at its positions where the commit
/// copies them in — the document's own ispan and the staging draft's — or
/// none for a window onto another document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    pub ispan: Ispan,
    pub bytes: Option<Vec<u8>>,
}

/// A V-spec: `width` content positions of `source` from ordinal `from`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VSpec<'a> {
    pub source: &'a str,
    pub from: u64,
    pub width: u64,
}

/// The transient tokens, retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transient {
    WriteBusy,
    Durability,
    BoardUnavailable,
}

impl Transient {
    /// Returns the token as the board answers it.
    ///
    /// The board answers it so (wire.md §HTTP status codes, §Rejection
    /// codes), and its own operator stream names it so.
    fn token(self) -> &'static str {
        match self {
            Transient::WriteBusy => "write_busy",
            Transient::Durability => "durability",
            Transient::BoardUnavailable => "attestation_invalid:board_unavailable",
        }
    }

    /// Returns why the board kept answering it, in the wire's terms.
    fn cause(self) -> &'static str {
        match self {
            Transient::WriteBusy => "the board's write permit pool stayed full: other writers held every permit, and the write was refused before any lock, nothing committed",
            Transient::Durability => {
                "the commit's durability barrier kept failing and the write did nothing — at a full volume no retry succeeds until the operator frees room, which the board's operator stream names"
            }
            Transient::BoardUnavailable => {
                "the board has no H.1 for the attest to name: on a claimed board only the one write after a refused H.1 answers so, and that write's own turn writes the head — a refusal that persists is a journal damaged below H.1"
            }
        }
    }
}

impl Retries {
    /// Counts one retry of `transient`.
    fn tally(&mut self, transient: Transient) {
        match transient {
            Transient::WriteBusy => self.write_busy += 1,
            Transient::Durability => self.durability += 1,
            Transient::BoardUnavailable => self.board_unavailable += 1,
        }
    }

    /// Returns the retries of every token.
    pub fn total(&self) -> u64 {
        self.write_busy + self.durability + self.board_unavailable
    }
}

/// Returns whether a transport halt's exchange may have carried its request.
///
/// It may have carried it to the board at every phase but the four that end
/// before a byte of it is written — a scheme no transport holds, a host
/// unresolved, a connection never made (refused, past its bound, or its TLS
/// handshake broken off), a request this client refuses to write.
fn may_have_sent(d: &DialError) -> bool {
    !matches!(d, DialError::NotHeld(_) | DialError::Resolve(_) | DialError::Connect(_) | DialError::NotQuantumSafe(_) | DialError::Request(_))
}

/// A write frame in flight: sent, and its fate unread.
///
/// Its fate is one the run cannot read off its answer — the one write a
/// run stopped there may have landed with no line of the manifest
/// recording it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlight {
    /// The frame's envelope id.
    pub id: String,
    /// Why its fate is unread.
    pub unsettled: Unsettled,
}

/// Why an [`InFlight`] frame's fate is unread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsettled {
    /// Its answer was never read.
    ///
    /// A transport halt broke the exchange after the request may have been
    /// written ([`may_have_sent`]).
    Unanswered,
    /// Answered `poisoned`.
    ///
    /// The write that halted the kernel inside its commit may leave its
    /// frames in the journal, which the restart's open then lands (wire.md
    /// §Rejection codes; the shell's held burst `sent: true`, `client.md`
    /// §3c.2) — and the run cannot tell that write from one refused at a
    /// kernel already halted.
    Poisoned,
}

/// The claimant's one content-scoped signed session over the board.
///
/// It holds the device key that signs its attested writes, and the counts.
pub struct Writer<'b> {
    board: &'b Board,
    session: Session<'b>,
    signer: Box<dyn Signer>,
    /// The secrets the key store holds, which no document of the tool's
    /// carries.
    own: OwnSecrets,
    account: String,
    term: BoardTerm,
    pub retries: Retries,
    /// The write frames sent, retries included.
    pub writes: u64,
    /// The reads sent, under the session or as a guest.
    ///
    /// `/chain?at=0`, the reclaim floor's read, is among them.
    pub reads: u64,
    /// When a stall was last said ([`STALL_SAID_EVERY`]).
    stall_said: Option<Instant>,
    /// The write frame sent whose fate is unread.
    ///
    /// It is set as each write frame goes out, cleared as its answer — an
    /// ack, a rejection, a refusal, the death signal — comes back, and held
    /// where a transport halt broke the exchange after the request may have
    /// been written ([`may_have_sent`]) or the answer was `poisoned`
    /// ([`Unsettled`]).
    in_flight: Option<InFlight>,
    /// The `at` of the newest ack this writer received.
    ///
    /// It is the document state the next insert is typed against (wire.md
    /// §Arrangement, the typed state; skep #442) until a newer ack moves it
    /// — the mint's for a draft's first chunk, then each chunk's own. `None`
    /// until the first ack of the run: a resumed run's first insert types
    /// against the board's head, read once.
    last_acked: Option<u64>,
}

impl<'b> Writer<'b> {
    /// Opens the session: `H.1`'s term read, then the handshake.
    ///
    /// The handshake is at content scope; a board without `H.1` has no term
    /// for an attest to name.
    ///
    /// # Errors
    ///
    /// Returns a halt where the board has no `H.1`, the halt the term's read
    /// comes to, and the pre-check's halts as the library renders them.
    pub fn open(
        board: &'b Board,
        signer: Box<dyn Signer>,
        own: OwnSecrets,
        principal: u64,
    ) -> Result<Writer<'b>, Halt> {
        let term = board.board_term()?.ok_or_else(|| {
            Halt::face(
                "this board has no H.1",
                "the head document's first member — the term every attested write names — is not readable: the board is unclaimed, or its journal is damaged below H.1",
                // RUNBOOK.md §2.
                "claim the board first (`skep claim`), or restore it",
            )
        })?;
        let session = handshake(board, Scope::Content, &*signer, principal, Site::Session)?;
        let account = session.account().to_string();
        Ok(Writer {
            board,
            session,
            signer,
            own,
            account,
            term,
            retries: Retries::default(),
            writes: 0,
            reads: 0,
            stall_said: None,
            in_flight: None,
            last_acked: None,
        })
    }

    /// Takes the write frame in flight, where one is held.
    ///
    /// One is held where a transport halt broke its exchange after the
    /// request may have been written, or its answer was `poisoned` — the
    /// one write a run stopped there may have landed, or may land at the
    /// board's restart, with no line of the manifest recording it.
    pub fn take_in_flight(&mut self) -> Option<InFlight> {
        self.in_flight.take()
    }

    /// Reads `next_account_prefix(parent)`, the library's namespace read.
    ///
    /// The read is counted.
    ///
    /// # Errors
    ///
    /// Returns the halt the read comes to.
    pub fn next_account_prefix(&mut self, parent: &str) -> Result<Option<String>, Halt> {
        self.reads += 1;
        self.board.next_account_prefix(parent)
    }

    /// Reads `principal_prefix(principal)`, the library's namespace read.
    ///
    /// The read is counted.
    ///
    /// # Errors
    ///
    /// Returns the halt the read comes to.
    pub fn principal_prefix(&mut self, principal: u64) -> Result<Option<String>, Halt> {
        self.reads += 1;
        self.board.principal_prefix(principal)
    }

    /// Closes the session: its ordinary end.
    ///
    /// # Errors
    ///
    /// Returns the halt the close comes to.
    pub fn close(self) -> Result<(), Halt> {
        self.session.close()?;
        Ok(())
    }

    /// Returns the `attest` member over `body` for a write.
    ///
    /// The write's `doc` row is `doc`; the member is the entry frame under
    /// `H.1`'s pair, the account and the row, signed by the device key.
    ///
    /// # Errors
    ///
    /// Returns a halt where the account or `doc` is no address.
    fn attest(&self, doc: &str, body: &EntryBody) -> Result<Value, Halt> {
        let account = address(&self.account)?;
        let doc = address(doc)?;
        let alg = self.signer.public_key().alg();
        let frame = entry_frame(alg, self.term, &account, DocTerm::One(&doc), body);
        Ok(json!({"alg": alg, "sig": sig_hex(&self.signer.sign(&frame))}))
    }

    /// Makes one write under the session, `id` its envelope key: the ack.
    ///
    /// The three transient tokens are retried.
    ///
    /// # Errors
    ///
    /// Returns the halt [`Writer::write_as`] comes to.
    ///
    /// # Panics
    ///
    /// Panics where [`Writer::write_as`] does.
    pub fn write(&mut self, frame: Value, id: &str) -> Result<Value, Halt> {
        let token = self.session.token().clone();
        self.write_as(&token, frame, id)
    }

    /// Makes [`Writer::write`]'s write under `token`'s session.
    ///
    /// The session is the claimant's — every [`Writer::write`], and an
    /// insert given no token — or a bare one the second account takes. Each
    /// frame is held in flight from its sending to its answer
    /// ([`Writer::take_in_flight`]). A stall's line is said at most once per
    /// [`STALL_SAID_EVERY`] across the run — at the run's first transient
    /// refusal, then at the first met that long after the last line — naming
    /// the token, the write's op and envelope id, its refusals and seconds so
    /// far, and the run's retries by token: a storm is otherwise a minute of
    /// silence per write, its count said only at the end.
    ///
    /// # Errors
    ///
    /// Returns the board's own refusal for every rejection but the three
    /// transient tokens, a `poisoned` one holding its write in flight; a
    /// halt naming the op, the envelope id and the token where a transient
    /// one outlasts [`WRITE_BUSY_PATIENCE`]; a transport halt, or a refusal
    /// the board answers by HTTP status other than `503 write_busy`, as it
    /// is; and a halt at the death signal.
    ///
    /// # Panics
    ///
    /// Panics if `frame` is neither a JSON object nor null: its `id` is set
    /// by `serde_json`'s index, which panics on any other value.
    pub fn write_as(&mut self, token: &Token, mut frame: Value, id: &str) -> Result<Value, Halt> {
        frame["id"] = Value::String(id.to_string());
        let began = Instant::now();
        let deadline = began + WRITE_BUSY_PATIENCE;
        let mut backoff = WRITE_BUSY_BACKOFF_FIRST;
        let mut refused = 0u64;
        loop {
            self.writes += 1;
            self.in_flight =
                Some(InFlight { id: id.to_string(), unsettled: Unsettled::Unanswered });
            let answer = self.board.op(Some(token), &frame);
            if !matches!(&answer, Err(Halt::Dial(d)) if may_have_sent(d)) {
                self.in_flight = None;
            }
            let transient = match answer {
                Ok(Answer::Document(v)) => match Rejection::of(&v) {
                    None => {
                        if let Some(at) = acked_at(&v) {
                            self.last_acked = Some(at);
                        }
                        return Ok(v);
                    }
                    Some(r) if r.key() == "durability" => Transient::Durability,
                    Some(r) if r.token() == "attestation_invalid:board_unavailable" => {
                        Transient::BoardUnavailable
                    }
                    Some(r) => {
                        if r.key() == "poisoned" {
                            self.in_flight = Some(InFlight {
                                id: id.to_string(),
                                unsettled: Unsettled::Poisoned,
                            });
                        }
                        return Err(r.refused(&v));
                    }
                },
                Ok(Answer::Closed) => return Err(session_closed()),
                Err(Halt::Refused(r)) if r.status == 503 && r.code == "write_busy" => {
                    Transient::WriteBusy
                }
                Err(h) => return Err(h),
            };
            refused += 1;
            self.retries.tally(transient);
            if self.stall_said.is_none_or(|at| at.elapsed() >= STALL_SAID_EVERY) {
                self.stall_said = Some(Instant::now());
                talk(format!(
                    "the board answered `{}` to `{}` (envelope id `{id}`), {refused} time{} over {:.1} s for this write; this run's \
                     retries so far: write_busy {}, durability {}, board_unavailable {} — a write is retried for up to {} s",
                    transient.token(),
                    frame["op"].as_str().unwrap_or("?"),
                    if refused == 1 { "" } else { "s" },
                    began.elapsed().as_secs_f64(),
                    self.retries.write_busy,
                    self.retries.durability,
                    self.retries.board_unavailable,
                    WRITE_BUSY_PATIENCE.as_secs()
                ));
            }
            if Instant::now() >= deadline {
                return Err(Halt::face(
                    format!(
                        "the board refused `{}` (envelope id `{id}`) as `{}` for {} s, {refused} times",
                        frame["op"].as_str().unwrap_or("?"),
                        transient.token(),
                        WRITE_BUSY_PATIENCE.as_secs()
                    ),
                    transient.cause(),
                    "read the board's operator stream (a full volume is named there), then run again: the manifest holds what landed",
                ));
            }
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(WRITE_BUSY_BACKOFF_CAP);
        }
    }

    /// Makes one read of a paged image, at the head or as of `at`.
    ///
    /// It answers the document, a rejection included, for the paged read to
    /// follow or begin again.
    ///
    /// # Errors
    ///
    /// The death signal is a halt; a position the board refuses — every
    /// reconstruction permit in use, reclaimed, past the head or inside a
    /// commit — is this tool's halt naming it; a transport halt stands as
    /// it is.
    fn page(&mut self, frame: &Value, at: Option<u64>) -> Result<Value, Halt> {
        self.reads += 1;
        let Some(at) = at else {
            return match self.session.op(frame)? {
                Answer::Document(v) => Ok(v),
                Answer::Closed => Err(session_closed()),
            };
        };
        match self.board.op_at(Some(self.session.token()), at, frame)? {
            AtAnswer::Document(v) => Ok(v),
            AtAnswer::Closed => Err(session_closed()),
            refused => Err(Halt::face(
                format!("the board did not answer `image` as of position {at}"),
                format!("{refused:?}"),
                "run again: the manifest holds what landed, and the run resumes after it",
            )),
        }
    }

    /// Makes one token-free read: the answer, a rejection included.
    ///
    /// # Errors
    ///
    /// Returns the halt the read comes to.
    pub fn guest(&mut self, frame: &Value) -> Result<Value, Halt> {
        self.reads += 1;
        self.board.guest(frame)
    }

    /// Mints a private draft into `account`: flagless, no attest.
    ///
    /// # Errors
    ///
    /// Returns the halt the write comes to, and one where its ack names no
    /// address.
    pub fn mint_draft(&mut self, account: &str, id: &str) -> Result<String, Halt> {
        let v = self.write(json!({"op": "create_new_document", "account": account}), id)?;
        minted(&v)
    }

    /// Mints an edition into the claimant's account.
    ///
    /// It is `published: true`, attested over the empty body, `doc` the
    /// account.
    ///
    /// # Errors
    ///
    /// Returns the halt the attest or the write comes to, and one where its
    /// ack names no address.
    pub fn mint_edition(&mut self, id: &str) -> Result<String, Halt> {
        let account = self.account.clone();
        let mut frame = json!({"op": "create_new_document", "account": account, "published": true});
        frame["attest"] =
            self.attest(&account, &entry_body_empty(ContentFreeOp::CreateNewDocument))?;
        let v = self.write(frame, id)?;
        minted(&v)
    }

    /// Inserts `bytes` per byte into `doc` from content ordinal `ordinal`.
    ///
    /// The frames hold at most [`INSERT_CHUNK`] bytes at consecutive
    /// ordinals — the envelope id `id` on the first frame, `id:2`, `id:3`,
    /// … on the rest; under `token` where one is given, else the session.
    /// It answers the next fresh ordinal. Each frame is typed against the
    /// writer's newest ack (`as_of`, wire.md §Arrangement; skep #442): the
    /// mint's for a draft's first chunk, then the chunk before it — or, in an
    /// run that has acked nothing yet, the board's head read once.
    ///
    /// # Errors
    ///
    /// Returns the halt the first frame that does not land comes to, as
    /// [`Writer::write_as`] answers it, or the halt the head's read comes to.
    pub fn insert(
        &mut self,
        token: Option<&Token>,
        doc: &str,
        ordinal: u64,
        bytes: &[u8],
        id: &str,
    ) -> Result<u64, Halt> {
        let token = token.cloned().unwrap_or_else(|| self.session.token().clone());
        let mut typed = match self.last_acked {
            Some(at) => at,
            None => {
                self.reads += 1;
                self.board.health()?.log_position()
            }
        };
        let mut from = 0usize;
        let mut at = ordinal;
        let mut chunk = 0u64;
        while from < bytes.len() {
            chunk += 1;
            let mut end = (from + INSERT_CHUNK).min(bytes.len());
            let value = match std::str::from_utf8(bytes) {
                Ok(text) => {
                    while !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    Value::String(text[from..end].to_string())
                }
                Err(_) => json!({"hex": hex(&bytes[from..end])}),
            };
            let frame = json!({
                "op": "insert",
                "doc": doc,
                "at": {"subspace": "1", "ordinal": at.to_string()},
                "values": [value],
                "as_of": typed,
            });
            let chunk_id = if chunk == 1 { id.to_string() } else { format!("{id}:{chunk}") };
            let acked = self.write_as(&token, frame, &chunk_id)?;
            typed = acked_at(&acked).unwrap_or(typed);
            at += (end - from) as u64;
            from = end;
        }
        Ok(at)
    }

    /// Reads `image` over content ordinals of `doc`, whole.
    ///
    /// The ordinals run `from ..`, `width` of them; it answers the V→I ispans,
    /// each with its origin. A region in more ispans than one answer carries
    /// is read a page a frame, each counted among the reads, as one state
    /// (`skep_client`'s `paged_image`): a document written between two
    /// pages is read again from its first, and past the restart bound every
    /// page is read as of the last first page's position.
    ///
    /// # Errors
    ///
    /// Returns the halt the read comes to — at a position, the board's
    /// refusal of it among them — and one where the answer holds no ispans
    /// this tool can read.
    pub fn image(&mut self, doc: &str, from: u64, width: u64) -> Result<Vec<Ispan>, Halt> {
        let v = paged_image(&frames::image(doc, from, width), |frame, at| self.page(frame, at))?;
        if let Some(r) = Rejection::of(&v) {
            return Err(r.refused(&v));
        }
        let ispans = v["ispans"].as_array().ok_or_else(|| unexpected("image", &v))?;
        ispans.iter()
            .map(|r| {
                let i_start =
                    r["i_start"].as_str().ok_or_else(|| unexpected("image", &v))?.to_string();
                let width = r["width"]
                    .as_str()
                    .and_then(|w| w.parse().ok())
                    .ok_or_else(|| unexpected("image", &v))?;
                let origin = origin_of(&i_start).ok_or_else(|| unexpected("image", &v))?;
                Ok(Ispan { origin, i_start, width })
            })
            .collect()
    }

    /// Publishes the shot, the next member of `doc`'s chain.
    ///
    /// Its arrangement is `placed` in V-order, `draft` the staging draft
    /// whose ispans are re-inserted, `base` the member staged from with its
    /// extent or none for the birth version — attested over the body the
    /// module doc states. It answers the member's address.
    ///
    /// # Errors
    ///
    /// [`Board::shot_by_stretches`]'s.
    pub fn shot(
        &mut self,
        doc: &str,
        draft: &str,
        base: Option<(&str, u64)>,
        placed: &[Placed],
        id: &str,
    ) -> Result<String, Halt> {
        self.shot_by_stretches(doc, draft, base, &[], placed, id)
    }

    /// Publishes the shot as [`Board::shot`] does, naming the stretches of
    /// its base its ispans replace.
    ///
    /// Each of `stretches` is `(start, width, count)`: `width` positions of
    /// the base from `start` on replaced by the next `count` entries of
    /// `placed`, the counts taking every entry in order. The member is the
    /// base with those stretches replaced, and the body signed closes a
    /// segment at each stretch's end and carries the stretch row behind its
    /// base group. With none it is the whole form: `placed` the member's
    /// whole arrangement, the body the one [`Board::shot`] signs.
    ///
    /// # Errors
    ///
    /// Returns a halt for a window of width 0 or one whose I-start is no
    /// address — the tool's fault, nothing written — and for a `base` member
    /// that is no address; one where the check for secrets stops the shot,
    /// nothing written; the halt the attest or the write comes to; and one
    /// where its ack names no address.
    pub fn shot_by_stretches(
        &mut self,
        doc: &str,
        draft: &str,
        base: Option<(&str, u64)>,
        stretches: &[(u64, u64, usize)],
        placed: &[Placed],
        id: &str,
    ) -> Result<String, Halt> {
        let starts: Vec<Option<Address>> = placed
            .iter()
            .map(|p| if p.bytes.is_none() { parse_address(&p.ispan.i_start) } else { None })
            .collect();
        // Where each stretch's entries end among `placed`: its piece closes
        // the segment there.
        let mut ends = stretches.iter().scan(0usize, |reach, stretch| {
            *reach += stretch.2;
            Some((*reach, stretch.0, stretch.1))
        }).peekable();
        let mut pieces: Vec<ShotSegmentPiece<'_>> = Vec::new();
        for (index, (p, start)) in placed.iter().zip(&starts).enumerate() {
            while let Some((_, start, width)) = ends.next_if(|(reach, _, _)| *reach <= index) {
                pieces.push(ShotSegmentPiece::Stretch { start, width });
            }
            match (&p.bytes, start) {
                (Some(bytes), _) => pieces
                    .extend(bytes.iter().map(|b| ShotSegmentPiece::Value(std::slice::from_ref(b)))),
                (None, Some(start)) => {
                    let width = NonZeroU64::new(p.ispan.width).ok_or_else(|| {
                        Halt::face(
                            "a window of width 0",
                            format!("the ispan at {} has no positions", p.ispan.i_start),
                            "this is the tool's fault; nothing was written",
                        )
                    })?;
                    pieces.push(ShotSegmentPiece::Window { start, width });
                }
                (None, None) => {
                    return Err(Halt::face(
                        format!("`{}` is not an address", p.ispan.i_start),
                        "a window's I-start could not be parsed",
                        "this is the tool's fault; nothing was written",
                    ))
                }
            }
        }
        pieces.extend(ends.map(|(_, start, width)| ShotSegmentPiece::Stretch { start, width }));
        let member = base.map(|(m, _)| address(m)).transpose()?;
        let shot_base =
            base.zip(member.as_ref()).map(|((_, extent), member)| ShotBase { member, extent });
        // The one body builder and the one frame builder every shot goes
        // through — the shell's and the merge landing's: a request carrying
        // no deposit spells today's body and frame byte for byte.
        let body = entry_body_publication(entry_body_publish(pieces, shot_base), &[]);
        let ispans: Vec<Value> =
            placed.iter().map(|p| frames::shot_ispan(&p.ispan.origin, &p.ispan.i_start, p.ispan.width)).collect();
        // The words copied in, looked through before the frame is written.
        let words: Vec<u8> = placed.iter().filter_map(|p| p.bytes.as_deref()).flatten().copied().collect();
        let matter = Matter::of_text("the document's words", &words, &self.own).under(self.session.token());
        let answer = look(matter).map_err(|stopped| Halt::face(format!("the shot of {doc} was not written"), stopped.lines(Paths::Told).join("\n"), "nothing was written"))?;
        let judged = answer.over_text(&words, ispans).map_err(|e: Unanswered| Halt::face("the shot was not written", e.to_string(), "this is the tool's fault; nothing was written"))?;
        let mut frame = frames::publication(&frames::PublishFrame {
            judged: &judged,
            members: frames::PublishMembers { doc: Some(doc), draft: Some(draft), base, stretches, ..frames::PublishMembers::default() },
            attest: None,
            id: None,
        });
        frame["attest"] = self.attest(doc, &body)?;
        let v = self.write(frame, id)?;
        minted(&v)
    }

    /// Makes an attested citation link homed in `home`.
    ///
    /// `from` is a V-spec, resolved through `image` into the spans the
    /// daemon stores — its source a version address, which `image` and the
    /// store's own resolution read alike, where a bare published address
    /// would float to the head under `image` alone; `to` and the type are
    /// address-form. It answers the link's address.
    ///
    /// # Errors
    ///
    /// Returns the halt `image`, the attest or the write comes to; a halt
    /// where an ispan `image` answered is no content extent; one where `to` is
    /// no address; and one where the write's ack names no address.
    pub fn link(
        &mut self,
        home: &str,
        from: VSpec<'_>,
        to: &str,
        id: &str,
    ) -> Result<String, Halt> {
        let ispans = self.image(from.source, from.from, from.width)?;
        let from_spans: Vec<Span> = ispans
            .iter()
            .map(|r| extent_span(&r.i_start, r.width))
            .collect::<Option<_>>()
            .ok_or_else(|| {
                Halt::face(
                    "an ispan `image` answered is no content extent",
                    clipped(&format!("{ispans:?}")),
                    "this is a board fault; nothing was written",
                )
            })?;
        let to_spans = [unit_span(&address(to)?)];
        let ty_spans = [unit_span(&address(CITATION_TYPE)?)];
        let body = entry_body_make_link(LinkSlots {
            from: EntrySlot(&from_spans),
            to: EntrySlot(&to_spans),
            ty: EntrySlot(&ty_spans),
        });
        let mut frame = json!({
            "op": "make_link",
            "home": home,
            "from": [{"source": from.source, "span": {"start": format!("1.{}", from.from), "width": format!("0.{}", from.width)}}],
            "to": {"addrs": [to]},
            "ty": {"addrs": [CITATION_TYPE]},
        });
        frame["attest"] = self.attest(home, &body)?;
        let v = self.write(frame, id)?;
        minted(&v)
    }

    /// Returns whether `doc` is registered.
    ///
    /// `doc_metadata` as a guest answers its state, or `doc_not_registered`.
    ///
    /// # Errors
    ///
    /// Any other rejection is the board's refusal, and the read's own halt
    /// stands as it is.
    pub fn registered(&mut self, doc: &str) -> Result<bool, Halt> {
        let v = self.guest(&frames::doc_metadata(&[doc]))?;
        match Rejection::of_one(&v) {
            None => Ok(true),
            Some(r) if r.key() == "doc_not_registered" => Ok(false),
            Some(r) => Err(r.refused_one(&v)),
        }
    }

    /// Opens a bare session as `principal`, or `None` where it is refused.
    ///
    /// It is honoured on a claimed-permissive board, refused on an
    /// enforcing one.
    ///
    /// # Errors
    ///
    /// Returns the halt the open comes to.
    pub fn bare(&self, principal: u64) -> Result<Option<Token>, Halt> {
        match self.board.session_open(SessionBody::Bare { principal })? {
            Opened::Token(t) => Ok(Some(t)),
            Opened::Rejected | Opened::Blocked { .. } => Ok(None),
        }
    }

    /// Reads the journal's reclaim floor.
    ///
    /// The floor is the oldest position `/chain?at` still answers, read off
    /// `/chain?at=0`'s `410 history_reclaimed` answer (the library's
    /// `Board::chain_at`); `0` where genesis is retained.
    ///
    /// # Errors
    ///
    /// The one retry-class answer, `503 history_busy` (every reconstruction
    /// permit in use; wire.md §Reading history), is a halt saying so: it
    /// comes after every write is recorded, so the run after it writes
    /// nothing and reads the floor again. Any other answer is a halt naming
    /// it, and the read's own halt stands as it is.
    pub fn reclaim_floor(&mut self) -> Result<u64, Halt> {
        self.reads += 1;
        match self.board.chain_at(0)? {
            ChainAtAnswer::Chain { .. } => Ok(0),
            ChainAtAnswer::HistoryReclaimed { floor } => Ok(floor.unwrap_or(0)),
            ChainAtAnswer::Busy => Err(Halt::face(
                "/chain?at=0 answered 503 history_busy",
                // wire.md §HTTP status codes.
                "the board was busy reading history — every reconstruction permit in use (a retry-class 503) \
                 — and took nothing; every write of this seed is recorded",
                "run again: the manifest holds every write, so the next run writes nothing and reads this again",
            )),
            other => Err(Halt::face(
                format!("/chain?at=0 answered {}", clipped(&format!("{other:?}"))),
                "position 0 is no position a board refuses as beyond its head or between commits",
                "this board is not speaking the wire this tool expects",
            )),
        }
    }
}

/// Returns the halt the death signal comes to.
///
/// The session is dead, and the run stops where it stands.
fn session_closed() -> Halt {
    Halt::face(
        "the board closed this session",
        "the death signal rode the answer: a daemon restart, the key's retirement, a block or a genesis at the account ended the token",
        "run again: the manifest holds what landed, and the run resumes after it",
    )
}

/// Returns the halt an answer this tool cannot read comes to.
///
/// The answer lacks the member the frame's `resp` promises; its opening is
/// echoed.
fn unexpected(op: &str, v: &Value) -> Halt {
    Halt::face(
        format!("`{op}` answered a document this tool cannot read"),
        clipped(&v.to_string()),
        "this board is not speaking the wire this tool expects; nothing more was written",
    )
}

/// Returns an `ack_addr`'s minted address.
///
/// # Errors
///
/// Returns the halt an ack without one is ([`unexpected`]).
fn minted(v: &Value) -> Result<String, Halt> {
    acked_addr(v).map(str::to_string).ok_or_else(|| unexpected("the write", v))
}

/// Returns `text` as an address.
///
/// # Errors
///
/// Returns the halt a board answering no address is.
fn address(text: &str) -> Result<Address, Halt> {
    parse_address(text).ok_or_else(|| {
        Halt::face(
            format!("`{text}` is not an address"),
            "an address this tool composed or the board answered does not parse",
            "this is a tool or board fault; nothing more was written",
        )
    })
}

/// Returns the document a content I-address was minted under.
///
/// It is the prefix before its last `.0.1.`.
pub fn origin_of(i_addr: &str) -> Option<String> {
    i_addr.rfind(".0.1.").map(|at| i_addr[..at].to_string())
}

/// Returns a tumbler from its dotted decimal.
fn tumbler(text: &str) -> Option<Tumbler> {
    let comps: Option<Vec<Nat>> =
        text.split('.').map(|c| c.parse::<u64>().ok().map(Nat::from)).collect();
    Tumbler::new(comps?).ok()
}

/// Returns a stored content extent from an ispan as `image` answers it.
///
/// The ispan is its I-start and its width in positions; the extent is the
/// start's own tumbler, and a width of zeros at every component but the
/// last, which holds the count (the daemon suite's `extent_span`).
fn extent_span(i_start: &str, width: u64) -> Option<Span> {
    let start = tumbler(i_start)?;
    let mut comps = vec![Nat::from(0u64); start.len()];
    *comps.last_mut()? = Nat::from(width);
    Span::new(start, Tumbler::new(comps).ok()?).ok()
}

/// Returns lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
