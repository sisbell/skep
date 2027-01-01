//! `Board { dialed, signed, dialer }` (`client.md` §1.1's `board` row).
//!
//! It holds the origin this client dials and the origin it signs for this
//! board — one string for every direct dial, the `skep` command's and the
//! frontend's, two where a frontend addresses its own dual-bound node
//! (AUTH-4.57 (a)'s client half) — with the wire's endpoints and the
//! token-free frames, and no ceremony semantics.
//!
//! Every token-bearing dial of this crate but the close rides one
//! authenticated exchange, [`Board::authed`] (P28): the token in
//! `Skepd-Session`, the request through the one `Dialer`, a
//! `Skepd-Session: closed` on the answer's head returned as
//! [`Authed::Closed`] for AUTH-5.66's `closed` arm — the one reader of the
//! death signal beside [`Board::session_close`], which presents its token
//! through [`Board::exchange`] and reads the signal as
//! [`CloseAnswer::already_dead`] (wire.md §Sessions). A request whose body or
//! whose answer streams rides that exchange's twin, [`Board::authed_stream`],
//! which reads the signal off its head the same way, as
//! [`AuthedStream::Closed`]; what sends a file and what fetches one, the
//! `media` module behind the `tree` feature, read no header of the session
//! for themselves. A request that
//! presents no token cannot meet that signal, and the board settles it
//! once: [`Board::guest`], the token-free answers of `op_at` and `changes`,
//! and `changes_key`, which presents no token at all, halt on it as a fault
//! of the board or the transport, so no reader of a guest answer decides
//! what a `closed` would mean — save a caller that hands [`Board::op`] no
//! token, which answers the signal as [`Answer::Closed`] all the same.
//!
//! The three principal-free registry reads — `principal_prefix`,
//! `effective_owner`, `key_set` — are `/op` frames carried as methods
//! because they take no token and every pre-check makes them (AUTH-5.65;
//! AUTH-6.37; AUTH-6.18), and `next_account_prefix`, the namespace's
//! frontier read, rides beside them; `op_at` and `changes_key` are here
//! because `derive`'s one admitted read cannot be made without them
//! (§1.1). `op` is a general frame pipe for an embedder; the fence is a
//! statement of scope, kept by what this crate's own code sends through it
//! — every frame of which [`frames`] spells, and whose read answers the
//! child `answers` decodes, but for the registry reads' answers, which
//! `Board` decodes itself, and an envelope member a caller reads in place.
//! The readers of a find's addresses ([`addrs`]), of a document's claims
//! ([`claims`]) and of a document's length ([`content_extent`]) are an
//! embedder's too, so what does not read is told alike on both sides (SP-14).
//! Beside those the crate lends an embedder readers no code of its own
//! calls, each of an answer the embedder dialed for itself: [`merge_marker`],
//! a draft's merge marker off a `doc_metadata` answer; [`homes`], the count
//! by home's rows; [`line_numbers`], the line read's numbers;
//! [`whole_image`], a document's whole image, which the `text` module's
//! diff takes two of; [`history`], the retracted-links read's window; and
//! [`link_page`], a windowed link read's page, with the two tests of where a
//! link's stored slots lie that a reader of such a search keeps by,
//! [`LinkValue::to_at_or_under`] and [`LinkValue::typed_at_or_under`], and
//! [`ToFilter`] over the first.
//! [`Board::board_term`] reads `H.1`'s pair, once per board
//! (signed-ops D13), and `Board::board_head`, behind `acting`, is what
//! every signed write of this crate reads before it is sent: that pair, a
//! board no one has claimed, or a claimed board whose head is owed, which
//! is never read as unclaimed (SP-14). [`Board::changes`] — the feed's
//! page — and [`Board::chain_at`] are the feed consumer's two reads
//! (`client.md` §4e.2, §4e.3), the consumer standing behind the `search`
//! feature, and `changes` is the merge's feed walk's too, behind `merge`:
//! in the default build nothing in this crate calls either, and §1.1's "no
//! `/changes` feed consumer" holds of that build as written.
//! `Board::feed_after`, behind `tree`, reads that feed page after page for
//! an import, and never takes a page that did not answer for its end (SP-14).
//!
//! A write whose answer the transport lost is asked again by one function,
//! `send_write`, behind `merge` and `tree`: once, and under the id the frame
//! carries, so nothing lands twice. It tells its caller which ask answered
//! (`Asked`). `share` asks again by itself, since there a gateway's answer is a lost one
//! too (PUB-1295); and so does `landing::act`, which looks whether the landing stands before it
//! sends that again (CHANGE-SETS-1358).

use std::fmt;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::{json, Value};
use skep_identity::{BoardTerm, Fingerprint, PublicKey};

use crate::dial::{DialError, Dialer, Method, Request, RequestHead, Response, StreamedResponse};
#[cfg(feature = "acting")]
use crate::halt::HALTED;
use crate::halt::{Halt, Refused, UNNAMED};
use crate::origin::Origin;

#[cfg(feature = "acting")]
pub(crate) mod answered;
pub(crate) mod answers;
pub mod frames;
#[cfg(feature = "acting")]
pub mod parts;
#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;

pub use answers::{
    addrs, answer_too_large, claims, compare_pass, content_extent, edition_claims as edition_claim_rows, history, homes, image_pass, in_one_state, line_numbers, link_page, link_value, link_value_page, link_value_page_listed, link_value_row, link_values, list_entries, merge_marker,
    metadata_answers, paged_compare, paged_image, publish_cost, read_list, sole_entry, testimony, whole_image, whole_image_read, Claim, EditionClaim, Flagged, History, HistoryRow, HomeCount, ImageIspan, Image, LineNumbers, LinkPage, LinkSpan, LinkValue,
    LinkValuePage, ListAnswer, ListFault, MergeMarker, Pass, PublishCost, Testimony, TimeFrom, ToFilter, PAGE_RESTARTS,
};

/// The enroll credential type address, the first of the three.
///
/// The three credential type addresses (AUTH-7.1 horn B; wire.md §The claim
/// ceremony and credentials) are subspace 3 of the ghost document, ordinals
/// enroll · retire · claim.
pub const T_ENROLL: &str = "1.1.0.1.0.1.0.3.1";
/// The retire credential type address, the second of the three.
pub const T_RETIRE: &str = "1.1.0.1.0.1.0.3.2";
/// The claim credential type address, the third of the three.
pub const T_CLAIM: &str = "1.1.0.1.0.1.0.3.3";

/// The supersedes class's reserved ghost tumbler.
///
/// It is the type slot of the claim an `assert_sup` deposits (wire.md
/// §Links (writes)): the one unit span its entry body's type row carries,
/// and the type the supersession trail's resume read discovers by
/// (AUTH-5.59 step 2).
pub const T_SUPERSEDES: &str = "1.1.0.1.0.1.0.1.4";

/// The retraction class's reserved ghost tumbler, `[R]`.
///
/// It is the fifth of the format's five (`1.1.0.1.0.1.0.1.x`, x = 1..=5:
/// pred_def, pred_stable, retired, supersedes, retraction) — the type slot
/// of the tuple a `nullify` deposits and of a publication's `retract` entry
/// (wire.md §The publish shot and head-float, the deposits: "a retraction is
/// `nullify`'s tuple at the target's home"), and the type the
/// retraction-stands read discovers by: a tuple of this class whose `to`
/// names the target.
pub const T_RETRACTION: &str = "1.1.0.1.0.1.0.1.5";

/// The published head document `H` (wire.md §The other endpoints, PUB-6.65).
///
/// It and its first version member `H.1` are pinned forever: the board term
/// every entry frame names (signed-ops D13) is read off `H.1`, once per
/// board.
pub const HEAD_DOCUMENT: &str = "1.1.0.1.0.2";
/// The head document's first version member `H.1`, the board term's source.
pub const HEAD_MEMBER_1: &str = "1.1.0.1.0.2.1";

/// A session token — 32 lowercase hex (wire.md §Sessions).
///
/// Anything else is no token, so the type admits nothing else.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Token(String);

impl Token {
    /// Parses a token: exactly 32 lowercase hex once trimmed, else `None`.
    pub fn parse(s: &str) -> Option<Token> {
        let s = s.trim();
        (s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .then(|| Token(s.to_string()))
    }

    /// Returns the token's text — what `Skepd-Session` carries.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A token is a write capability (AUTH-4.53) and prints as none of itself.
impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(…)")
    }
}

/// `GET /health`'s answer, whole (wire.md §The other endpoints).
///
/// It holds the body verbatim for the `health` command's stdout, and the
/// fields the mode and the origin arm derive from (AUTH-6.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    /// The body parsed: the fields the mode and the origin arm derive from.
    pub body: Value,
    /// The body's bytes verbatim, for the `health` command's stdout.
    pub raw: Vec<u8>,
}

impl Health {
    /// Returns `auth.claimant` — `null` while unclaimed.
    pub fn claimant(&self) -> Option<&str> {
        self.body["auth"]["claimant"].as_str()
    }

    /// Returns `auth.local_trust`.
    pub fn local_trust(&self) -> bool {
        self.body["auth"]["local_trust"].as_bool().unwrap_or(false)
    }

    /// Returns the origins `auth` lists under `name`, whole or not at all.
    fn list(&self, name: &str) -> Option<Vec<&str>> {
        self.body["auth"][name].as_array()?.iter().map(Value::as_str).collect()
    }

    /// Returns `auth.origins` — the bare arm's set.
    ///
    /// `None` where the answer does not say it: the member is absent or no
    /// list, or an entry of it is no text. An empty set is a set of none
    /// (SP-14).
    pub fn origins(&self) -> Option<Vec<&str>> {
        self.list("origins")
    }

    /// Returns where the board stands for those who read it, by its own origins
    /// and `dialed`, the one it is reached at: no read is made (CLIENT-1518).
    ///
    /// A loopback dial with only loopback origins configured is a notebook that
    /// no other device reaches; one with another origin configured is a notebook
    /// that its owner has put on a network; and any other dial is a served board.
    ///
    /// # Errors
    ///
    /// A loopback dial whose `auth.origins` do not read: they are never read as
    /// naming no other (SP-14).
    pub fn venue(&self, dialed: &Origin) -> Result<Venue, Halt> {
        if !dialed.names_loopback_host() {
            return Ok(Venue::Served);
        }
        let origins = self.origins().ok_or_else(|| off_the_wire("`/health`", "its `auth.origins` is no list of origins"))?;
        let on_a_network = origins.iter().any(|origin| Origin::parse(origin).is_some_and(|origin| !origin.names_loopback_host()));
        Ok(Venue::Notebook { on_a_network })
    }

    /// Returns the origin that somebody else reaches the board at, which this client
    /// dials at `dialed`: that one, but for a notebook on a network, which is dialed on
    /// its own machine and answers the others at the first origin that is no loopback
    /// one.
    pub fn reached_at(&self, dialed: &Origin) -> String {
        let others = || self.origins()?.into_iter().find(|origin| Origin::parse(origin).is_some_and(|origin| !origin.names_loopback_host())).map(str::to_string);
        match self.venue(dialed) {
            Ok(Venue::Notebook { on_a_network: true }) => others().unwrap_or_else(|| dialed.to_string()),
            _ => dialed.to_string(),
        }
    }

    /// Returns `auth.signed_origins` — the signed arm's set (AUTH-6.14).
    ///
    /// `None` where the answer does not say it, as [`Health::origins`].
    pub fn signed_origins(&self) -> Option<Vec<&str>> {
        self.list("signed_origins")
    }

    /// Returns whether the board takes uploads: `media.uploads`.
    ///
    /// `false` where the member is absent or no truth value: a board that
    /// does not say it takes them is asked for none, since the other guess
    /// would send it bytes to refuse (MEDIA-1151).
    pub fn takes_uploads(&self) -> bool {
        self.body["media"]["uploads"].as_bool().unwrap_or(false)
    }

    /// Returns `log_position` — the committed head.
    ///
    /// Every answer [`Board::health`] returns says it. A value made by hand
    /// that does not is read as 0.
    pub fn log_position(&self) -> u64 {
        self.body["log_position"].as_u64().unwrap_or(0)
    }

    /// Returns `chain_head` — the commit chain's value at the committed head.
    ///
    /// It is the chain of the `log_position` beside it, the two read off one
    /// kernel snapshot (wire.md §The other endpoints); `None` where the body
    /// carries none as 64 hex digits, either case. With `log_position` it is
    /// the `(position, chain)` pair a feed consumer saves as a range's
    /// `held` (`client.md` §4e.2).
    pub fn chain_head(&self) -> Option<[u8; 32]> {
        self.body["chain_head"].as_str().and_then(crate::hex::decode32)
    }
}

/// The board's head as a signed write reads it (SP-14).
///
/// It is what [`Board::board_head`] answers: `H.1`'s pair, or — where the
/// board serves no head record — which of the two boards that serve none
/// it is, by whether `/health` names a claimant.
#[cfg(feature = "acting")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BoardHead {
    /// `H.1`'s pair, which a signed write's entry frame names.
    Term(BoardTerm),
    /// No head record, and no claimant named: a board no one has claimed.
    ///
    /// It is the one board that asks no write for its `attest`, dropping
    /// one unread (wire.md §Sessions, `attestation_required`).
    Unclaimed,
    /// No head record at a board that names a claimant: its head is owed.
    ///
    /// The board writes `H.1` at the next write's turn, refusing that write
    /// `attestation_invalid:board_unavailable`, or at its own try with no
    /// write sent (wire.md §The other endpoints); until then no signed write
    /// can be made at it.
    Owed {
        /// The account `/health` names as the board's claimant.
        claimant: String,
    },
}

/// The page a `GET /changes` serves where no `limit` is sent.
///
/// It is the route's default (wire.md §The change feed, Paging: "default
/// 256").
pub const DEFAULT_CHANGES_LIMIT: u64 = 256;

/// One `GET /changes` page query (wire.md §The change feed).
///
/// It holds the fence, the two narrowings and the page's cap. `limit` is
/// sent only where set — the route's default is [`DEFAULT_CHANGES_LIMIT`] —
/// so a `fits` answered on `malformed_changes` is re-asked with that limit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChangesQuery<'a> {
    /// `since=<position>`: the page is `(since, head]`.
    pub since: u64,
    /// The `under=<address-or-prefix>` narrowing.
    ///
    /// It keeps the entries whose reduced `docs` name a document at or under
    /// that address or prefix.
    pub under: Option<&'a str>,
    /// The `drafts=true` narrowing: the supplement's page.
    ///
    /// It keeps the entries whose reduced `docs` name a draft the presented
    /// class may read.
    pub drafts: bool,
    /// `limit=<n>`, 1 to 4096; the route's default, 256, where unset.
    pub limit: Option<u64>,
}

impl ChangesQuery<'_> {
    /// Returns the request path with its query.
    ///
    /// `since` comes first, and each member is spelled once.
    fn path(&self) -> String {
        let mut path = format!("/changes?since={}", self.since);
        if let Some(under) = self.under {
            path.push_str("&under=");
            path.push_str(under);
        }
        if self.drafts {
            path.push_str("&drafts=true");
        }
        if let Some(limit) = self.limit {
            path.push_str(&format!("&limit={limit}"));
        }
        path
    }
}

/// One page of the change feed (wire.md §The change feed).
///
/// It holds the rows as the wire serves them — a consumer reads the members
/// it knows and ignores the rest, the forward rule — `last`, the next
/// request's `since`, and `more`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangesPage {
    /// The entries, oldest first, each the wire's own object.
    pub changes: Vec<Value>,
    /// The final entry's position, or the `since` echoed on an empty page.
    pub last: u64,
    /// Whether entries stand past `last`.
    pub more: bool,
}

/// `GET /changes`'s answers (wire.md §The change feed).
///
/// They are the page; the retention floor, an answer and never an exit
/// (`client.md` §2.3); the byte budget's refusal carrying the `limit` that
/// fits; and, under a token alone, the death signal. Non-exhaustive: the
/// set is the wire's.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangesAnswer {
    /// One page of the feed.
    Page(ChangesPage),
    /// `410 history_reclaimed` — `since` reaches below the feed's memory.
    ///
    /// `floor` is the oldest position still answerable, when known.
    HistoryReclaimed { floor: Option<u64> },
    /// `400 malformed_changes` naming a `limit` past the 2 MiB page budget.
    ///
    /// `fits` is the largest limit whose page from the same `since` fits,
    /// re-asked at once. A malformed query of this client's own framing
    /// carries no `fits` and is the board's refusal instead.
    TooLarge { fits: u64 },
    /// The death signal on a token-bearing read.
    ///
    /// A token-free read halts on it instead (the module's doc).
    Closed,
}

/// What a walk of the change feed came to ([`Board::feed_after`]).
///
/// Only [`End`](Walked::End) says that the feed was read to its end: a page
/// the board did not answer, or one that does not say whether more stands,
/// is the walk's fault and none of these (SP-14).
#[cfg(feature = "tree")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Walked<T> {
    /// A row stopped the walk, with what was made of it.
    Stopped(T),
    /// Every row past the position the walk began at was read, `last` being
    /// the position it was read to.
    End { last: u64 },
    /// The feed's memory begins past the position asked from, at `floor`
    /// where that is known.
    Reclaimed { floor: Option<u64> },
    /// The death signal under the token.
    Closed,
}

/// `GET /chain?at=<position>`'s answers (wire.md §Reading history).
///
/// They are the chain's value as of the position, the three position faults
/// and the reconstruction bound — each an answer, the resume's judgment
/// being the embedder's (`client.md` §4e.3). Token-blind, so no death
/// signal has an arm here. Non-exhaustive: the set is the wire's.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChainAtAnswer {
    /// `200 {"at": N, "chain": …}` — the chain's thirty-two bytes.
    Chain { at: u64, chain: [u8; 32] },
    /// `410 history_reclaimed` — the position predates retained history.
    ///
    /// It carries `floor` where known.
    HistoryReclaimed { floor: Option<u64> },
    /// `400 beyond_head` — the position exceeds the committed head.
    BeyondHead { head: Option<u64> },
    /// `400 not_a_position` — `nearest` the greatest position at or below.
    NotAPosition { nearest: Option<u64> },
    /// `503 history_busy` — every reconstruction permit is in use.
    ///
    /// A retry-class refusal, never a queue.
    Busy,
}

/// `GET /challenge`'s answer: the nonce and the TTL read off the body.
///
/// The TTL is 60 000 ms as built and never assumed (`client.md` §2.2).
/// [`Board::challenge`] refuses a body that carries either absent, so the
/// nonce and the TTL it answers are the board's own and never a sentinel
/// standing in for one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// The nonce a signed body names.
    pub nonce: String,
    /// The principal challenged — the one asked, where the body names none.
    pub principal: u64,
    /// The nonce's time to live, the body's `ttl_ms`.
    pub ttl: Duration,
}

/// A signed session's scope (AUTH RES-63).
///
/// `Full`, the body without `scope`, signed under the v1 bytes; `Content`,
/// the body carrying `"scope": "content"`, signed under the v2 bytes
/// (AUTH-6.2, AUTH-6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The body without `scope`, signed under the v1 bytes.
    Full,
    /// The body carrying `"scope": "content"`, signed under the v2 bytes.
    Content,
}

impl Scope {
    /// Returns the body's own `scope` string — `content` — or none at `Full`.
    pub fn wire(self) -> Option<&'static str> {
        match self {
            Scope::Full => None,
            Scope::Content => Some("content"),
        }
    }
}

/// `POST /session`'s three body forms (AUTH-6.2).
#[derive(Debug, Clone, Copy)]
pub enum SessionBody<'a> {
    /// `{"principal": n}`.
    Bare { principal: u64 },
    /// The signed body, scoped or full.
    ///
    /// `origin` is the board's signed origin, which the board supplies.
    Signed { principal: u64, nonce: &'a str, sig_hex: &'a str, scope: Scope },
}

/// `POST /session`'s answers, the credential's three (wire.md §Sessions).
///
/// They are the token, the one 401, and the 403 with its record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// The session opened: its token.
    Token(Token),
    /// `401 session_rejected` — every failure of the credential, one code.
    Rejected,
    /// `403 prefix_blocked` — the takedown record's version address.
    Blocked { record: String },
}

/// `POST /session/close`'s answer (AUTH-4.47).
///
/// It is the `204` that answers the caller's own close — no signal rides a
/// live token's (wire.md §Sessions) — and whether the death signal rode it,
/// the token already dead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseAnswer {
    /// Whether the death signal rode the `204`: the token was already dead.
    pub already_dead: bool,
}

/// One authenticated exchange's two outcomes (P28).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authed {
    /// The answer, with no death signal on its head.
    Response(Response),
    /// The answer rode `Skepd-Session: closed`: the token is dead.
    ///
    /// It is the death signal (wire.md §Sessions) — AUTH-5.66's `closed` arm.
    Closed(Response),
}

/// One authenticated exchange's two outcomes where its bodies stream.
///
/// It is [`Authed`]'s twin, the answer's body still to be read.
#[derive(Debug)]
pub enum AuthedStream {
    /// The answer, with no death signal on its head.
    Response(StreamedResponse),
    /// The answer rode `Skepd-Session: closed`: the token is dead.
    Closed(StreamedResponse),
}

/// `POST /op`'s answer.
///
/// It is the response document — an ack or a `rejected` — or the death
/// signal, whether or not a token rode; [`Board::guest`] reads a token-free
/// frame as the document alone, and halts on the signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The response document — an ack or a `rejected`.
    Document(Value),
    /// The death signal rode the answer.
    Closed,
}

/// `POST /op-at`'s answers (wire.md §Reading history).
///
/// They are the position's own document, the three position faults, the
/// reconstruction bound, and — under a token alone — the death signal.
/// Non-exhaustive: the set is the wire's, which this crate does not own.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AtAnswer {
    /// The position's own document.
    Document(Value),
    /// The death signal on a token-bearing read.
    ///
    /// A token-free read halts on it instead (the module's doc).
    Closed,
    /// `410 history_reclaimed` — the position predates retained history.
    ///
    /// It carries `floor` where known. An answer, never an exit (`client.md`
    /// §2.3).
    HistoryReclaimed { floor: Option<u64> },
    /// `400 beyond_head`.
    BeyondHead { head: Option<u64> },
    /// `400 not_a_position` — `nearest` the greatest position at or below.
    NotAPosition { nearest: Option<u64> },
    /// `503 history_busy` — a retry-class refusal, never a queue.
    Busy,
}

/// The one `/changes` point query this crate makes (`client.md` §1.1).
///
/// Its answer is the `key` of the row at one position, for an unsigned
/// record alone (AUTH-6.15). Non-exhaustive: the testimony's forms are the
/// wire's.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeKey {
    /// The enrolled key whose signed session committed the row.
    Key(Fingerprint),
    /// A bare-session write.
    Bare,
    /// The board's own daemon, as the system account.
    System,
    /// `null` — lost metadata, never invented.
    ///
    /// A `key` this client cannot read as a fingerprint answers so too.
    Lost,
    /// Absent — the row's entry carries its own signature.
    ///
    /// The signature is a signed entry's marker slot, or a credential
    /// record's own `sig`; no second authority for its hand.
    Signed,
    /// No row at that position on this feed (a read position, or masked).
    NoEntry,
    /// `410 history_reclaimed` below the feed's floor.
    HistoryReclaimed { floor: Option<u64> },
}

/// One enrolled entry of a `key_set` answer (AUTH-6.18).
///
/// It holds the key, the fingerprint it hashes to — the decode refuses an
/// answer whose two disagree (AUTH-1.7), so every lookup by fingerprint
/// finds the key it names — and the flag it was enrolled under. The key's
/// `ALGS` token is `key.alg()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledKey {
    /// The fingerprint `key` hashes to.
    pub fingerprint: Fingerprint,
    /// The enrolled public key.
    pub key: PublicKey,
    /// Whether the key was enrolled under the anchor flag.
    pub anchor: bool,
}

/// One retired entry of a `key_set` answer (AUTH-1.30).
///
/// It carries the flag the fingerprint was *enrolled* under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetiredKey {
    /// The retired fingerprint.
    pub fingerprint: Fingerprint,
    /// Whether the fingerprint was enrolled under the anchor flag.
    pub anchor: bool,
}

/// An account's credential table as the wire serves it (AUTH-6.18).
///
/// Both lists are in fingerprint order. A keyless account — every unseeded
/// account, at every depth (AUTH-6.19) — answers two empty lists.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeySet {
    /// The answer's `as_of`: the position the set was read at.
    pub as_of: u64,
    /// The enrolled entries, in the order served.
    pub enrolled: Vec<EnrolledKey>,
    /// The retired entries, in the order served.
    pub retired: Vec<RetiredKey>,
}

impl KeySet {
    /// Returns whether both lists are empty.
    ///
    /// An empty set is the by-reference account's answer.
    pub fn is_empty(&self) -> bool {
        self.enrolled.is_empty() && self.retired.is_empty()
    }

    /// Returns the enrolled entry for `fp`, where one stands.
    pub fn enrolled(&self, fp: &Fingerprint) -> Option<&EnrolledKey> {
        self.enrolled.iter().find(|e| &e.fingerprint == fp)
    }

    /// Returns the retired entry for `fp`, where one stands.
    pub fn retired(&self, fp: &Fingerprint) -> Option<&RetiredKey> {
        self.retired.iter().find(|e| &e.fingerprint == fp)
    }

    /// Returns whether any enrolled entry carries the anchor flag.
    ///
    /// It is AUTH-5.16's test.
    pub fn has_anchor(&self) -> bool {
        self.enrolled.iter().any(|e| e.anchor)
    }
}

/// `key_set`'s answer: the set, or `not_an_account` (AUTH-6.19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySetAnswer {
    /// The account's credential table.
    Set(KeySet),
    /// The `not_an_account` refusal: the address names no account.
    NotAnAccount,
}

/// `effective_owner`'s pair (AUTH-6.37).
///
/// It holds the longest registered prefix containing the address and the
/// principal seated there; the address is an allocated seat iff `prefix`
/// equals it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// The longest registered prefix containing the address.
    pub prefix: String,
    /// The principal seated at `prefix`.
    pub principal: u64,
}

/// Where a board stands, for those who read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Venue {
    /// It is served, to whoever can reach it.
    Served,
    /// It is a notebook, on its owner's own machine.
    Notebook {
        /// Whether its owner has it answer at an origin of a network's too.
        on_a_network: bool,
    },
}

impl Venue {
    /// Says who can read what is published there, as the end of a sentence about
    /// it (PUB-1734, PUB-1965).
    ///
    /// It is said so wherever it is said: at the claim, ahead of a publication and
    /// behind it.
    pub fn who_reads(self) -> &'static str {
        match self {
            Venue::Served => "anyone can read it, with an account on this board or with none",
            Venue::Notebook { on_a_network: false } => "whatever can reach the notebook can read it, which is this device alone while the notebook is bound to no network",
            Venue::Notebook { on_a_network: true } => "whatever can reach the notebook can read it, each device on the network that its owner bound it to among them",
        }
    }

    /// Says to whoever is about to have an account there that one can publish on
    /// it, by `line`, and who can read what is.
    pub fn published_here(self, line: &str) -> String {
        let never = if matches!(self, Venue::Notebook { .. }) { " The notebook is never part of the public world." } else { "" };
        format!("you can publish on this board, a page or a whole project (`{line}`, which shows its plan first): {}, and it can never be taken back.{never}", self.who_reads())
    }
}

/// One board, as this client addresses it.
///
/// Its two origins are read through [`Board::dialed`] and [`Board::signed`]
/// and fixed where it is made — by [`Board::new`] and
/// [`Board::signing_for`] — so no caller moves the dialed origin under
/// `H.1`'s pair, which is cached for the board at that origin: a term
/// carried to another board would sign every record frame wrong.
pub struct Board {
    /// The origin this client dials.
    dialed: Origin,
    /// The origin this client signs for this board (AUTH-4.8).
    ///
    /// It is the dialed one for every direct client; the configured override
    /// at a frontend's own dual-bound node.
    signed: Origin,
    dialer: Box<dyn Dialer>,
    /// `H.1`'s pair, read once per board and cached for good.
    ///
    /// It is set only once the board answers one.
    term: OnceLock<BoardTerm>,
    /// How many hold it to asking again where the board is busy
    /// ([`Board::patiently`]).
    patient: AtomicUsize,
    /// Whether the last request ran out of its time with no answer.
    silent: AtomicBool,
}

/// How long a busy board is waited for before each time it is asked again
/// (SOURCE-CLIENT-1387, SOURCE-CLIENT-1640).
pub const PAUSES: [Duration; 3] = [Duration::from_millis(200), Duration::from_millis(500), Duration::from_millis(1000)];

/// What holds a [`Board`] to asking again where it is busy, until it goes.
#[derive(Debug)]
pub struct Patiently<'b>(&'b Board);

impl Drop for Patiently<'_> {
    fn drop(&mut self) {
        self.0.patient.fetch_sub(1, Ordering::Relaxed);
    }
}

impl fmt::Debug for Board {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Board(dialed {}, signed {})", self.dialed, self.signed)
    }
}

/// A rejection's `site` (wire.md §Rejections): where in the request the
/// refusal is about, each member where the code carries it.
///
/// `addr` names a document or a member — `withheld`'s origin, `not_owner`'s
/// `doc`, draft or account, `already_published`'s member; `index` an entry
/// in a list — an `ispans` entry at `kept_place_moved` and
/// `stray_place_unrecorded`, a deposit's entry in its own list at the six
/// deposit tokens; `fault` a code's own sub-token where one rides; `budget`
/// and `fits` ride a delivery's `too_many_items` alone, and say which budget
/// the read met and how many of the positions it asked that budget lets by
/// (`parts::read_parts` goes on by them). Empty where the code carries no
/// site.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Site {
    /// `site.addr`.
    pub addr: Option<String>,
    /// `site.index`.
    pub index: Option<u64>,
    /// `site.fault`.
    pub fault: Option<String>,
    /// `site.budget`: the figure of the budget a delivery was refused at.
    pub budget: Option<u64>,
    /// `site.fits`: how many of the positions a delivery asked, from the
    /// first, that budget lets by.
    pub fits: Option<u64>,
}

impl Site {
    /// Reads a refusal's `site` member, each part where the refusal fills it.
    fn of(site: &Value) -> Site {
        let text = |member: &str| site[member].as_str().map(str::to_string);
        Site { addr: text("addr"), index: site["index"].as_u64(), fault: text("fault"), budget: site["budget"].as_u64(), fits: site["fits"].as_u64() }
    }
}

/// A `rejected` document, decoded (wire.md §Rejections).
///
/// Its parts are read through [`Rejection::key`], the one token a walk
/// dispatches on, [`Rejection::site`], where the code names a site, and are
/// otherwise rendered whole — [`Rejection::token`] for a face,
/// [`Rejection::refused`] for surfacing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    code: String,
    detail: Option<String>,
    op: Option<String>,
    site: Site,
}

impl Rejection {
    /// Returns the `rejected` document's parts, where the document is one.
    pub fn of(v: &Value) -> Option<Rejection> {
        if v["resp"].as_str() != Some("rejected") {
            return None;
        }
        Some(Rejection {
            code: v["code"].as_str().unwrap_or("?").to_string(),
            detail: v["detail"].as_str().map(str::to_string),
            op: v["op"].as_str().map(str::to_string),
            site: Site::of(&v["site"]),
        })
    }

    /// Returns a list answer's refused entry as the rejection a read of that
    /// address alone answers (wire.md §The response envelope,
    /// `doc_metadata`).
    ///
    /// The entry carries the refusal's `code`, and its `detail` and `site`
    /// where the refusal names them; `op` is the request's own name, which
    /// the entry does not carry. `None` for an entry that carries no `code`:
    /// one the board read.
    pub fn of_entry(entry: &Value, op: &str) -> Option<Rejection> {
        let code = entry["code"].as_str()?;
        Some(Rejection {
            code: code.to_string(),
            detail: entry["detail"].as_str().map(str::to_string),
            op: Some(op.to_string()),
            site: Site::of(&entry["site"]),
        })
    }

    /// Returns the refusal a read of one address answers.
    ///
    /// It is the whole answer's, where the document is a `rejected` one
    /// ([`Rejection::of`]); else, where the document is a `doc_metadata` list
    /// of one, its one entry's in its place ([`Rejection::of_entry`]), under
    /// `doc_metadata` — the refusal the read of that one document answers,
    /// so a caller maps it where and as it maps any. `None` where neither is
    /// refused.
    pub fn of_one(v: &Value) -> Option<Rejection> {
        Rejection::of(v).or_else(|| {
            if v["resp"].as_str() != Some("doc_metadata") {
                return None;
            }
            Rejection::of_entry(answers::sole_entry(v)?, "doc_metadata")
        })
    }

    /// Returns the `code`.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Returns the `detail`, where one rode.
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// Returns the `op` the rejection answers, where the document names one.
    pub fn op(&self) -> Option<&str> {
        self.op.as_deref()
    }

    /// Returns the `site`, empty where the code carries none.
    pub fn site(&self) -> &Site {
        &self.site
    }

    /// Returns the one token a walk dispatches on.
    ///
    /// wire.md §Rejections: "key client behavior on the token, never on
    /// prose". The token is the `detail` of the two families that carry a
    /// machine token there — `credential_refused`, `registry_refused` — and
    /// the `code` itself everywhere else, whose `detail`, where one rides, is
    /// prose.
    pub fn key(&self) -> &str {
        match (self.code.as_str(), self.detail.as_deref()) {
            ("credential_refused" | "registry_refused", Some(d)) => d,
            (code, _) => code,
        }
    }

    /// Returns whether it is of the board's state and not of the request: a
    /// write that the board could not store, or one whose words it does not
    /// look through while it makes its index again. The same request can be
    /// taken later.
    pub fn says_to_wait(&self) -> bool {
        self.code == "durability" || self.key() == "index_rebuilding"
    }

    /// Returns the `code:detail` token.
    pub fn token(&self) -> String {
        match &self.detail {
            Some(d) => format!("{}:{d}", self.code),
            None => self.code.clone(),
        }
    }

    /// Returns the refusal a read of one address answers, as the family's
    /// `Refused` member: [`Rejection::refused`] over the rejected document
    /// that read answers.
    ///
    /// It is the whole answer where `v` is a `rejected` one; else, the list
    /// answer of one whose entry is the refusal ([`Rejection::of_one`]), that
    /// entry with the `resp` and `op` the list's answer and its request say
    /// beside its own members — so an entry's refusal is surfaced, its site
    /// among it, exactly as the read of the one document's refusal is.
    pub fn refused_one(&self, v: &Value) -> Halt {
        if v["resp"].as_str() == Some("rejected") {
            return self.refused(v);
        }
        let mut body = answers::sole_entry(v).cloned().unwrap_or(Value::Null);
        if let Some(members) = body.as_object_mut() {
            members.insert("resp".into(), Value::String("rejected".into()));
            if let Some(op) = &self.op {
                members.insert("op".into(), Value::String(op.clone()));
            }
        }
        self.refused(&body)
    }

    /// Returns the refusal of a read of `what`, one of several a caller made,
    /// as [`Rejection::refused`] does, its detail naming `what` first.
    pub(crate) fn refused_about(&self, body: &Value, what: &str) -> Halt {
        let said = self.detail.as_ref().map(|detail| format!(": {detail}")).unwrap_or_default();
        Rejection { detail: Some(format!("the read of {what}{said}")), ..self.clone() }.refused(body)
    }

    /// Returns the refusal as the family's `Refused` member.
    pub fn refused(&self, body: &Value) -> Halt {
        Halt::Refused(Refused {
            status: 200,
            code: self.code.clone(),
            detail: self.detail.clone(),
            op: self.op.clone(),
            body: body.clone(),
        })
    }
}

/// Returns whether an answer is the board's own word to ask again later: that
/// it is busy, or a rejection that says so ([`Rejection::says_to_wait`]).
fn says_to_wait(resp: &Response) -> bool {
    /// More bytes than a rejection has.
    const REJECTION: usize = 4096;
    match resp.status {
        503 => matches!(transport_refused(resp), Halt::Refused(refused) if refused.is_busy() && refused.is_the_boards()),
        200 if resp.body.len() <= REJECTION => json_of(resp).is_ok_and(|answer| Rejection::of(&answer).is_some_and(|rejection| rejection.says_to_wait())),
        _ => false,
    }
}

/// Returns whether a request is one of the media upload's own, beside the read
/// of what an account has sent.
fn sends_a_file(req: &Request) -> bool {
    const FAMILY: &str = "/blob/upload";
    req.path.starts_with(FAMILY) && !(req.path == FAMILY && matches!(req.method, Method::Get))
}

/// Returns a non-200 transport refusal as the family's `Refused` member.
///
/// The refusal's body is `{"error": "<name>", "detail": …?}`.
pub(crate) fn transport_refused(resp: &Response) -> Halt {
    let body: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    Halt::Refused(Refused {
        status: resp.status,
        code: body["error"].as_str().unwrap_or(UNNAMED).to_string(),
        detail: body["detail"].as_str().map(str::to_string),
        op: body["op"].as_str().map(str::to_string),
        body,
    })
}

/// Sends one write under `token`, asking it again once where the transport
/// lost its answer and the frame carries an `id`.
///
/// The board answers a frame under an id it has acknowledged in the session
/// with that acknowledgment, never judging it again (wire.md §Correlation
/// and idempotency), so the second ask lands nothing twice: it gets the
/// write's acknowledgment where the first ask applied it, and applies it
/// where the first ask never reached the board. A frame naming no id is
/// sent once. The answer says whether it is the re-ask's ([`Asked`]).
#[cfg(feature = "acting")]
pub(crate) fn send_write(board: &Board, token: &Token, frame: &Value) -> Asked {
    match board.op(Some(token), frame) {
        Err(Halt::Dial(first)) if frame.get("id").is_some() => {
            Asked { answer: board.op(Some(token), frame), again: true, taken: first.reached() }
        }
        answer => Asked { answer, again: false, taken: false },
    }
}

/// What [`send_write`] answered.
#[cfg(feature = "acting")]
pub(crate) struct Asked {
    /// The last ask's answer, or the halt it met: [`Board::op`]'s, a dial
    /// fault past the one re-ask among them.
    pub(crate) answer: Result<Answer, Halt>,
    /// Whether the first ask's answer was lost at the transport, `answer`
    /// being the re-ask's.
    ///
    /// A document the re-ask answers is the write's verdict, its
    /// acknowledgment answered from the board's memo where the first ask
    /// committed; any other answer of the re-ask leaves the write
    /// unconfirmed, since the first ask may have committed before its answer
    /// was lost and the memo does not outlive a restart.
    #[cfg_attr(not(feature = "merge"), allow(dead_code))]
    pub(crate) again: bool,
    /// Whether that first ask may have reached the board: `false` where no
    /// connection stood to carry it, and where there was one ask alone.
    pub(crate) taken: bool,
}

#[cfg(feature = "acting")]
impl Asked {
    /// Returns whether the board may have done the write though no verdict of its
    /// own says so: a request reached it, and what it answered was lost or was no
    /// verdict, as where the board has halted.
    pub(crate) fn may_stand(&self) -> bool {
        self.taken
            || match &self.answer {
                Ok(Answer::Document(answer)) => Rejection::of(answer).is_some_and(|rejection| rejection.code() == HALTED),
                Err(Halt::Dial(fault)) => fault.reached(),
                Err(Halt::Refused(refused)) => refused.status >= 500 && !refused.is_busy(),
                _ => false,
            }
    }
}

#[cfg(feature = "acting")]
impl Asked {
    /// Returns whether it is still not known what became of the write: it may stand
    /// ([`Asked::may_stand`]), and the last asking was given no verdict either.
    pub(crate) fn is_in_doubt(&self) -> bool {
        let judged = matches!(&self.answer, Ok(Answer::Document(answer)) if Rejection::of(answer).is_none_or(|rejection| rejection.code() != HALTED));
        !judged && self.may_stand()
    }
}

pub(crate) fn json_of(resp: &Response) -> Result<Value, Halt> {
    json_of_body(&resp.body)
}

/// Returns the fault of an answer to `op` the wire does not give: `what` says
/// what of it does not read.
pub(crate) fn off_the_wire(op: &str, what: impl fmt::Display) -> Halt {
    Halt::Dial(crate::dial::DialError::Response(format!("not a {op} answer: {what}")))
}

/// Returns a `/changes` page's rows, whole or not at all (SP-14).
///
/// # Errors
///
/// A page whose `changes` is absent or no list, or an entry of which names no
/// position, is no answer the wire gives (wire.md §The change feed).
fn page_rows(v: &Value) -> Result<&Vec<Value>, Halt> {
    v["changes"].as_array().filter(|rows| rows.iter().all(|row| row["at"].is_u64())).ok_or_else(|| off_the_wire("`/changes`", "its `changes` is no list of rows that each name their position"))
}

/// Returns where a `/changes` page ends and whether more stands: its `last`
/// and its `more`.
///
/// # Errors
///
/// A page that does not say either, or says it as another type, is no answer
/// the wire gives: a guessed end would pass changes over, or read them again
/// for ever, and a guessed `more` would call a feed read to its end (SP-14).
fn page_end(v: &Value) -> Result<(u64, bool), Halt> {
    let last = v["last"].as_u64().ok_or_else(|| off_the_wire("`/changes`", "its `last` is no position"))?;
    let more = v["more"].as_bool().ok_or_else(|| off_the_wire("`/changes`", "its `more` is no truth value"))?;
    Ok((last, more))
}

/// Parses an answer's body as one JSON document.
///
/// # Errors
///
/// A body that is not JSON: told by the parser's words, a line and a column,
/// and by its length. No byte of it is in the fault, since a session's answer
/// cut short holds its token and a delivery a document's text (SP-15).
fn json_of_body(body: &[u8]) -> Result<Value, Halt> {
    serde_json::from_slice(body).map_err(|e| Halt::Dial(crate::dial::DialError::Response(format!("the answer was not JSON ({e}): {} bytes, not shown", body.len()))))
}

/// What a `retrieve_v` of one position answered ([`value_read`]).
#[cfg(feature = "acting")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ValueRead {
    /// A composite value, whole: a record's bytes.
    Atom(Vec<u8>),
    /// A value of another kind, which is no record's: a content byte, a link
    /// position, a value given by its length alone.
    Other,
    /// The board holds a value there that this reader may not read.
    Withheld,
}

/// Decodes the answer of a `retrieve_v` of one position.
///
/// `None` where the answer does not read: it is no delivery, holds no item, or
/// its item's bytes do not decode. Such an answer says nothing of what stands
/// there, so no reader takes it for another value or for none (SP-14).
#[cfg(feature = "acting")]
pub(crate) fn value_read(v: &Value) -> Option<ValueRead> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    let item = v["items"].as_array()?.first()?.as_object().filter(|item| !item.is_empty())?;
    if item.contains_key("withheld") {
        return Some(ValueRead::Withheld);
    }
    match answers::first_atom(v) {
        Some(bytes) => Some(ValueRead::Atom(bytes)),
        None => (!item.contains_key("atom") && !item.contains_key("atom_hex")).then_some(ValueRead::Other),
    }
}

/// Returns a write ack's `at`, where the document is an ack.
pub fn acked_at(v: &Value) -> Option<u64> {
    matches!(v["resp"].as_str(), Some("ack" | "ack_addr" | "ack_edit")).then(|| v["at"].as_u64()).flatten()
}

/// Returns an `ack_addr`'s minted address.
pub fn acked_addr(v: &Value) -> Option<&str> {
    (v["resp"].as_str() == Some("ack_addr")).then(|| v["addr"].as_str()).flatten()
}

/// Returns an ack's `head_moved`, where the document is an ack carrying one.
///
/// wire.md §The response envelope: a `set_arrangement` or an `edit` that
/// named a `head` the trunk has since moved past lands all the same, and
/// its ack — `ack`, or `ack_addr` where the write minted — carries the
/// trunk's current head as `head_moved`, the tell that a newer version
/// stands; the member is absent where the head named is the trunk's, and on
/// every other op's ack, so `None` is the common answer.
pub fn acked_head_moved(v: &Value) -> Option<&str> {
    matches!(v["resp"].as_str(), Some("ack" | "ack_addr")).then(|| v["head_moved"].as_str()).flatten()
}

/// Returns whether the document is an `ack_addr` that committed nothing.
///
/// wire.md §The response envelope: a `create_well_known_document` that finds
/// its slot's document standing, and an `emit`, `nullify` or `assert_sup` answered
/// with the incumbent it deduplicated against, commit nothing; their
/// `ack_addr` names the standing address and carries `"committed": false`,
/// its `at` the position the call was judged at — some other write's, never
/// one to note as this call's. The member is absent on every ack that
/// committed, so `false` is the common answer.
pub fn acked_nothing(v: &Value) -> bool {
    v["resp"].as_str() == Some("ack_addr") && v["committed"].as_bool() == Some(false)
}

impl Board {
    /// Returns a board dialed and signed at one origin.
    ///
    /// It is the `skep` command's shape: `session_open` frames the origin the
    /// dialer dials. The dialer is any [`Dialer`] — an `Arc<dyn Dialer>` a
    /// shell shares with `resolve`'s transport is one, so one dialer serves
    /// both.
    pub fn new(dialed: Origin, dialer: impl Dialer + 'static) -> Board {
        Board { signed: dialed.clone(), dialed, dialer: Box::new(dialer), term: OnceLock::new(), patient: AtomicUsize::new(0), silent: AtomicBool::new(false) }
    }

    /// Returns the board signed for `signed`, still dialed at its own origin.
    ///
    /// It is the frontend's shell at its own dual-bound node (AUTH-4.57 (a)'s
    /// client half; §7): `Board::new(dialed, dialer).signing_for(signed)`,
    /// each origin named by the call that sets it, so the two cannot trade
    /// places.
    pub fn signing_for(mut self, signed: Origin) -> Board {
        self.signed = signed;
        self
    }

    /// Returns the origin this client dials.
    pub fn dialed(&self) -> &Origin {
        &self.dialed
    }

    /// Returns the origin this client signs for this board (AUTH-4.8).
    ///
    /// It is the dialed one for every direct client; the configured override
    /// at a frontend's own dual-bound node.
    pub fn signed(&self) -> &Origin {
        &self.signed
    }

    /// Returns the one dialer.
    ///
    /// It is for an embedder's own calls over the same transport.
    pub fn dialer(&self) -> &dyn Dialer {
        &*self.dialer
    }

    /// Makes one exchange through the dialer at the dialed origin; while
    /// [`Board::patiently`] holds, again after each of [`PAUSES`] where the
    /// board answers that it is busy.
    ///
    /// # Errors
    ///
    /// [`Halt::Dial`] where the dialer fails.
    pub fn exchange(&self, req: &Request) -> Result<Response, Halt> {
        let mut resp = self.exchanged(req)?;
        for pause in PAUSES.iter().filter(|_| self.is_patient() && !sends_a_file(req)) {
            if !says_to_wait(&resp) {
                break;
            }
            std::thread::sleep(*pause);
            resp = self.exchanged(req)?;
        }
        Ok(resp)
    }

    /// Makes one exchange, and keeps whether it ran out of its time.
    fn exchanged(&self, req: &Request) -> Result<Response, DialError> {
        let answered = self.dialer.exchange(&self.dialed, req);
        self.silent.store(matches!(answered, Err(DialError::Timeout(_))), Ordering::Relaxed);
        answered
    }

    /// Returns whether the board took the last request and gave no answer to it within
    /// the time that a request is given: whoever is to be told soon how an act ended
    /// asks such a one nothing more, since each asking would take as long again.
    #[cfg(feature = "tree")]
    pub(crate) fn gave_no_answer_in_time(&self) -> bool {
        self.silent.load(Ordering::Relaxed)
    }

    /// Holds every request of this board's, until the answer goes, to being
    /// asked again where the board took nothing of the request and says why it
    /// could not yet: by a `503` that names its cause, but `index_failed`, or
    /// by a rejection that says to wait ([`Rejection::says_to_wait`]).
    ///
    /// A `503` that names none is a gateway's, which says nothing of what the
    /// board did. The requests that send a file wait by a patience of their own
    /// ([`Patience`](crate::media::Patience)).
    pub fn patiently(&self) -> Patiently<'_> {
        self.patient.fetch_add(1, Ordering::Relaxed);
        Patiently(self)
    }

    /// Returns whether a busy board is asked again under every request.
    pub(crate) fn is_patient(&self) -> bool {
        self.patient.load(Ordering::Relaxed) > 0
    }

    /// Makes one authenticated exchange (P28).
    ///
    /// The token rides in `Skepd-Session` where one rides, the request is
    /// dialed, and the death signal on the answer's head is returned as
    /// [`Authed::Closed`] — the one reader of it beside
    /// [`Board::session_close`].
    ///
    /// # Errors
    ///
    /// [`Halt::Dial`] where the dialer fails.
    pub fn authed(&self, token: Option<&Token>, req: Request) -> Result<Authed, Halt> {
        let req = match token {
            Some(t) => req.header("Skepd-Session", t.as_str()),
            None => req,
        };
        let resp = self.exchange(&req)?;
        Ok(if resp.session_closed() { Authed::Closed(resp) } else { Authed::Response(resp) })
    }

    /// Makes one authenticated exchange whose bodies stream.
    ///
    /// It is the twin of [`Board::authed`].
    ///
    /// The token rides in `Skepd-Session` where one rides, `body` is written
    /// where `head` declares one, and the death signal on the answer's head
    /// is returned as [`AuthedStream::Closed`]. The headers of an interim
    /// answer are passed over.
    ///
    /// # Errors
    ///
    /// [`Halt::Dial`] where the dialer fails.
    pub fn authed_stream(&self, token: Option<&Token>, mut head: RequestHead, body: &mut dyn Read) -> Result<AuthedStream, Halt> {
        if let Some(t) = token {
            head.headers.push(("Skepd-Session".to_string(), t.as_str().to_string()));
        }
        let resp = self.dialer.stream(&self.dialed, &head, body, &mut |_| {})?;
        Ok(if resp.session_closed() { AuthedStream::Closed(resp) } else { AuthedStream::Response(resp) })
    }

    /// Reads `GET /health` (AUTH-6.13), the body whole.
    ///
    /// # Errors
    ///
    /// A status other than `200` is the board's refusal, [`Halt::Refused`];
    /// a dial that fails, a body that is not JSON and one whose
    /// `log_position` is no position are [`Halt::Dial`]: a head that is not
    /// said is never position 0 (SP-14).
    pub fn health(&self) -> Result<Health, Halt> {
        let resp = self.exchange(&Request::get("/health"))?;
        if resp.status != 200 {
            return Err(transport_refused(&resp));
        }
        let body = json_of(&resp)?;
        if !body["log_position"].is_u64() {
            return Err(off_the_wire("`/health`", "its `log_position` is no position"));
        }
        Ok(Health { body, raw: resp.body })
    }

    /// Asks whether the board refuses to take back a published link of the type `ty`, by
    /// `GET /kept` (wire.md §The other endpoints): so whether one stays for good there.
    ///
    /// The inner error is why it is not known to: another answer than a plain yes to this
    /// very type, or that this board has no such route, as one of an older build. A row for
    /// the type in the board's vocabulary is no answer.
    ///
    /// # Errors
    ///
    /// [`Halt::Dial`] where no answer came.
    pub fn keeps_in_public(&self, ty: &str) -> Result<Result<(), String>, Halt> {
        let resp = self.exchange(&Request::get(format!("/kept?type={ty}")))?;
        let body: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
        if resp.status != 200 {
            return Ok(Err(format!("asked whether it does, it answered {} `{}`", resp.status, crate::sheet::shown(body["error"].as_str().unwrap_or(UNNAMED).chars().take(64).collect::<String>().as_bytes()))));
        }
        Ok(match (&body["kept_in_public"], body["type"].as_str()) {
            (Value::Bool(true), Some(of)) if of == ty => Ok(()),
            (Value::Bool(false), Some(of)) if of == ty => Err("it says itself that whoever wrote one can take it back".to_string()),
            _ => Err("asked whether it does, it gave an answer that says neither".to_string()),
        })
    }

    /// Reads `GET /challenge?principal=n` (wire.md §Sessions).
    ///
    /// The nonce, the principal and `ttl_ms` are read off the body.
    ///
    /// # Errors
    ///
    /// A body missing any of them — or carrying an empty nonce or a TTL of
    /// zero — is no challenge this client signs: the face names which member
    /// is missing, and no nonce is spent on it. A principal that is not said
    /// is never taken for the one asked for (SP-14). A status other than
    /// `200` is the board's refusal, [`Halt::Refused`]; a dial that fails or a
    /// body that is not JSON is [`Halt::Dial`].
    pub fn challenge(&self, principal: u64) -> Result<Challenge, Halt> {
        let resp = self.exchange(&Request::get(format!("/challenge?principal={principal}")))?;
        if resp.status != 200 {
            return Err(transport_refused(&resp));
        }
        let v = json_of(&resp)?;
        let missing = |member: &str| {
            Halt::face(
                format!("the challenge carried no {member}"),
                format!("`GET /challenge` answered a body without the {member} the wire pins"),
                "this board is not speaking the wire this client expects; nothing was written",
            )
        };
        let nonce = v["nonce"].as_str().filter(|n| !n.is_empty()).ok_or_else(|| missing("nonce"))?;
        let ttl_ms = v["ttl_ms"].as_u64().filter(|t| *t > 0).ok_or_else(|| missing("ttl_ms"))?;
        let principal = v["principal"].as_u64().ok_or_else(|| missing("principal"))?;
        Ok(Challenge { nonce: nonce.to_string(), principal, ttl: Duration::from_millis(ttl_ms) })
    }

    /// Opens a session: `POST /session` (AUTH-6.2).
    ///
    /// The body is the bare body, or the signed body over the signed origin
    /// — `origin` is `self.signed`, never a string the caller supplies
    /// (AUTH-4.8).
    ///
    /// # Errors
    ///
    /// A `400 malformed_session_request` is this client's own framing,
    /// surfaced as the board's refusal (§2.3's exit 1), as is every status
    /// other than `200`, `401` and a `403 prefix_blocked`. A `200` carrying no
    /// session token, a body that is not JSON or a dial that fails is
    /// [`Halt::Dial`].
    pub fn session_open(&self, body: SessionBody<'_>) -> Result<Opened, Halt> {
        let body = match body {
            SessionBody::Bare { principal } => json!({"principal": principal}),
            SessionBody::Signed { principal, nonce, sig_hex, scope } => {
                let mut body = json!({"principal": principal, "nonce": nonce, "origin": self.signed.as_str(), "sig": sig_hex});
                if let Some(s) = scope.wire() {
                    body["scope"] = Value::from(s);
                }
                body
            }
        };
        let resp = self.exchange(&Request::post("/session", body.to_string().into_bytes()))?;
        match resp.status {
            200 => {
                let v = json_of(&resp)?;
                let token = v["session"]
                    .as_str()
                    .and_then(Token::parse)
                    .ok_or_else(|| Halt::Dial(crate::dial::DialError::Response("no session token in the answer".into())))?;
                Ok(Opened::Token(token))
            }
            401 => Ok(Opened::Rejected),
            403 => {
                let v = json_of(&resp)?;
                if v["error"].as_str() == Some("prefix_blocked") {
                    Ok(Opened::Blocked { record: v["record"].as_str().unwrap_or("").to_string() })
                } else {
                    Err(transport_refused(&resp))
                }
            }
            _ => Err(transport_refused(&resp)),
        }
    }

    /// Closes a session: `POST /session/close` (AUTH-4.47).
    ///
    /// The `204` is idempotent; the death signal on it says the token was
    /// already dead.
    ///
    /// # Errors
    ///
    /// A status other than `204` is the board's refusal, [`Halt::Refused`];
    /// a dial that fails is [`Halt::Dial`].
    pub fn session_close(&self, token: &Token) -> Result<CloseAnswer, Halt> {
        let resp = self.exchange(&Request::post("/session/close", Vec::new()).header("Skepd-Session", token.as_str()))?;
        if resp.status != 204 {
            return Err(transport_refused(&resp));
        }
        Ok(CloseAnswer { already_dead: resp.session_closed() })
    }

    /// Sends `POST /op` — one frame in, one response document out.
    ///
    /// The status is 200 whenever the daemon produced one, a rejection
    /// included.
    ///
    /// # Errors
    ///
    /// A non-200 is a transport refusal, the family's `Refused`; a dial that
    /// fails or a body that is not JSON is [`Halt::Dial`].
    pub fn op(&self, token: Option<&Token>, frame: &Value) -> Result<Answer, Halt> {
        let req = Request::post("/op", frame.to_string().into_bytes());
        match self.authed(token, req)? {
            Authed::Closed(_) => Ok(Answer::Closed),
            Authed::Response(resp) => {
                if resp.status != 200 {
                    return Err(transport_refused(&resp));
                }
                Ok(Answer::Document(json_of(&resp)?))
            }
        }
    }

    /// Makes a guest read — one frame presenting no token.
    ///
    /// The read is answered as its response document, a rejection included.
    ///
    /// # Errors
    ///
    /// The death signal, which no tokenless request can meet, halts here
    /// (the module's doc); otherwise [`Board::op`]'s errors.
    pub fn guest(&self, frame: &Value) -> Result<Value, Halt> {
        match self.op(None, frame)? {
            Answer::Closed => Err(guest_closed()),
            Answer::Document(v) => Ok(v),
        }
    }

    /// Sends `POST /op` as [`Board::op`] does, the answer read as a list
    /// answer: its entries left as bytes, each parsed when it is read
    /// ([`ListAnswer`]). `None` is the death signal, [`Answer::Closed`].
    ///
    /// It is the door of a read of many addresses ([`read_list`]): a list
    /// answer is mostly its entries, and read here it is never held as one
    /// tree. An answer that is no list — a rejection of the whole request
    /// among them — is its document, as [`Board::op`] answers it.
    ///
    /// # Errors
    ///
    /// [`Board::op`]'s.
    pub fn op_list(&self, token: Option<&Token>, frame: &Value) -> Result<Option<ListAnswer>, Halt> {
        let req = Request::post("/op", frame.to_string().into_bytes());
        match self.authed(token, req)? {
            Authed::Closed(_) => Ok(None),
            Authed::Response(resp) => {
                if resp.status != 200 {
                    return Err(transport_refused(&resp));
                }
                match ListAnswer::scanned(resp.body) {
                    Ok(list) => Ok(Some(list)),
                    Err(body) => Ok(Some(json_of_body(&body)?.into())),
                }
            }
        }
    }

    /// Makes a guest read as [`Board::guest`] does, the answer read as a
    /// list answer ([`Board::op_list`]).
    ///
    /// # Errors
    ///
    /// [`Board::guest`]'s.
    pub fn guest_list(&self, frame: &Value) -> Result<ListAnswer, Halt> {
        self.op_list(None, frame)?.ok_or_else(guest_closed)
    }

    /// Makes a guest read whose answer must be a document, not a rejection.
    ///
    /// It is the registry reads' shape.
    ///
    /// # Errors
    ///
    /// A rejection is the board's refusal; otherwise [`Board::guest`]'s
    /// errors.
    fn read(&self, frame: &Value) -> Result<Value, Halt> {
        let v = self.guest(frame)?;
        match Rejection::of(&v) {
            Some(r) => Err(r.refused(&v)),
            None => Ok(v),
        }
    }

    /// Makes a guest discovery, answering its addresses in the order served.
    ///
    /// # Errors
    ///
    /// A rejection is the board's refusal; an answer that is no list of
    /// addresses, or one entry of which is none, is [`Halt::Dial`], never a
    /// shorter list (SP-14); otherwise [`Board::guest`]'s errors.
    #[cfg(feature = "acting")]
    pub(crate) fn guest_addrs(&self, frame: &Value) -> Result<Vec<String>, Halt> {
        let v = self.read(frame)?;
        let addrs = answers::addrs(&v).ok_or_else(|| off_the_wire(frame["op"].as_str().unwrap_or("?"), crate::halt::clipped(&v.to_string(), 200)))?;
        Ok(addrs.into_iter().map(str::to_string).collect())
    }

    /// Sends `POST /op-at` — one read frame answered as of `at`.
    ///
    /// The position faults and the reconstruction bound are answers of this
    /// read, never exits (wire.md §Reading history). A list read of one
    /// address whose one entry is the position's load refusal in its place —
    /// `history_busy`, `history_reclaimed` — answers that refusal's arm, as
    /// the read of the one address meets it; a list of more hands its entries
    /// back in its document, each in its place.
    ///
    /// # Errors
    ///
    /// A token-free read halts on the death signal (the module's doc). Any
    /// other status or `error` is a transport refusal, [`Halt::Refused`]; a
    /// dial that fails or a `200` body that is not JSON is [`Halt::Dial`].
    pub fn op_at(&self, token: Option<&Token>, at: u64, frame: &Value) -> Result<AtAnswer, Halt> {
        let body = json!({"at": at, "frame": frame});
        let req = Request::post("/op-at", body.to_string().into_bytes());
        match self.authed(token, req)? {
            Authed::Closed(_) if token.is_none() => Err(guest_closed()),
            Authed::Closed(_) => Ok(AtAnswer::Closed),
            Authed::Response(resp) => {
                let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
                match (resp.status, v["error"].as_str()) {
                    (200, _) => {
                        let v = json_of(&resp)?;
                        Ok(answers::sole_load_refusal(&v).unwrap_or(AtAnswer::Document(v)))
                    }
                    (410, Some("history_reclaimed")) => Ok(AtAnswer::HistoryReclaimed { floor: v["floor"].as_u64() }),
                    (400, Some("beyond_head")) => Ok(AtAnswer::BeyondHead { head: v["head"].as_u64() }),
                    (400, Some("not_a_position")) => Ok(AtAnswer::NotAPosition { nearest: v["nearest"].as_u64() }),
                    (503, Some("history_busy")) => Ok(AtAnswer::Busy),
                    _ => Err(transport_refused(&resp)),
                }
            }
        }
    }

    /// Reads the `key` of the row at `at` — the one `/changes` point query.
    ///
    /// The query (`client.md` §1.1) is read as a guest — the credential rows
    /// live in a published doc 1 — for an unsigned record alone (AUTH-6.15).
    ///
    /// # Errors
    ///
    /// It presents no token, so the death signal on its answer is a fault of
    /// the board or the transport (the module's doc), a halt. A status other
    /// than `200` and `410 history_reclaimed` is a transport refusal,
    /// [`Halt::Refused`]; a dial that fails is [`Halt::Dial`], as are a `200`
    /// body that is not JSON and a page whose rows do not read, which say
    /// nothing of whether the row is there (SP-14).
    pub fn changes_key(&self, at: u64) -> Result<ChangeKey, Halt> {
        let since = at.saturating_sub(1);
        let req = Request::get(format!("/changes?since={since}&limit=1"));
        match self.authed(None, req)? {
            Authed::Closed(_) => Err(guest_closed()),
            Authed::Response(resp) => {
                let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
                match resp.status {
                    200 => {}
                    410 if v["error"].as_str() == Some("history_reclaimed") => {
                        return Ok(ChangeKey::HistoryReclaimed { floor: v["floor"].as_u64() })
                    }
                    _ => return Err(transport_refused(&resp)),
                }
                let v = json_of(&resp)?;
                let Some(entry) = page_rows(&v)?.iter().find(|r| r["at"].as_u64() == Some(at)) else {
                    return Ok(ChangeKey::NoEntry);
                };
                Ok(match entry.get("key") {
                    None => ChangeKey::Signed,
                    Some(Value::Null) => ChangeKey::Lost,
                    Some(Value::String(s)) if s == "bare" => ChangeKey::Bare,
                    Some(Value::String(s)) if s == "system" => ChangeKey::System,
                    Some(Value::String(s)) => match Fingerprint::parse_hex(s) {
                        Some(fp) => ChangeKey::Key(fp),
                        None => ChangeKey::Lost,
                    },
                    Some(_) => ChangeKey::Lost,
                })
            }
        }
    }

    /// Reads one page of the feed from `since` (wire.md §The change feed).
    ///
    /// It is the `/changes` page read (`client.md` §4e.2), under the
    /// narrowings the query names, as a guest where no token rides — the
    /// published feed — or at the presented session's class — the
    /// supplement's `drafts=true` page. The feed consumer behind the `search`
    /// feature and the merge's feed walk behind `merge` are this read's
    /// callers in this crate; `changes_key` above stays the fence's one point
    /// query. The retention floor and the page budget's refusal are answers.
    ///
    /// # Errors
    ///
    /// A token-free read halts on the death signal (the module's doc). Every
    /// answer moves its reader on, or is no answer the wire gives (§The
    /// change feed, Paging): a page's `last` is never below `since` and
    /// passes it wherever `more` stands, and a `fits` is a limit of at least
    /// one row below the one asked — so a reader re-asking as each answer
    /// says advances or shrinks every time; an answer that does not is
    /// [`Halt::Dial`], as are a page with no list of rows that each name their
    /// position, never read as a page of no change, a page that does not say
    /// its `last` or its `more` (SP-14), a dial that fails and a `200` body
    /// that is not JSON. Any other status or `error` is a
    /// transport refusal, [`Halt::Refused`].
    pub fn changes(&self, token: Option<&Token>, query: &ChangesQuery<'_>) -> Result<ChangesAnswer, Halt> {
        let req = Request::get(query.path());
        let off_the_wire = |what: String| off_the_wire("`/changes`", what);
        match self.authed(token, req)? {
            Authed::Closed(_) if token.is_none() => Err(guest_closed()),
            Authed::Closed(_) => Ok(ChangesAnswer::Closed),
            Authed::Response(resp) => {
                let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
                match (resp.status, v["error"].as_str()) {
                    (200, _) => {
                        let v = json_of(&resp)?;
                        let changes = page_rows(&v)?.clone();
                        let (last, more) = page_end(&v)?;
                        if last < query.since || (more && last <= query.since) {
                            return Err(off_the_wire(format!("a page from {} whose `last` is {last} with `more` {more}", query.since)));
                        }
                        Ok(ChangesAnswer::Page(ChangesPage { changes, last, more }))
                    }
                    (410, Some("history_reclaimed")) => Ok(ChangesAnswer::HistoryReclaimed { floor: v["floor"].as_u64() }),
                    (400, Some("malformed_changes")) if v["fits"].as_u64().is_some() => {
                        let fits = v["fits"].as_u64().unwrap_or(0);
                        let asked = query.limit.unwrap_or(DEFAULT_CHANGES_LIMIT);
                        if fits == 0 || fits >= asked {
                            return Err(off_the_wire(format!("a `fits` of {fits} for a page of {asked}")));
                        }
                        Ok(ChangesAnswer::TooLarge { fits })
                    }
                    _ => Err(transport_refused(&resp)),
                }
            }
        }
    }

    /// Reads the change feed from `query.since`, page after page, handing each
    /// row to `each` until one stops the walk or the feed ends.
    ///
    /// `query` is each page's, its `since` the page's before it; where a page
    /// would pass the board's budget the walk asks for the rows that fit and
    /// keeps to that number.
    ///
    /// # Errors
    ///
    /// [`Board::changes`]'s, for any page: a page that was not answered, or
    /// that does not say whether more stands, is never the feed's end
    /// (SP-14), so what the walk had read by then is no whole answer.
    #[cfg(feature = "tree")]
    pub(crate) fn feed_after<T>(&self, token: Option<&Token>, query: &ChangesQuery<'_>, mut each: impl FnMut(&Value) -> Option<T>) -> Result<Walked<T>, Halt> {
        let mut query = query.clone();
        loop {
            match self.changes(token, &query)? {
                ChangesAnswer::Page(page) => {
                    if let Some(made) = page.changes.iter().find_map(&mut each) {
                        return Ok(Walked::Stopped(made));
                    }
                    if !page.more {
                        return Ok(Walked::End { last: page.last });
                    }
                    query.since = page.last;
                }
                ChangesAnswer::TooLarge { fits } => query.limit = Some(fits),
                ChangesAnswer::HistoryReclaimed { floor } => return Ok(Walked::Reclaimed { floor }),
                ChangesAnswer::Closed => return Ok(Walked::Closed),
            }
        }
    }

    /// Reads `GET /chain?at=<position>` (wire.md §Reading history).
    ///
    /// The answer is the commit chain's value as of `at`, recomputed by the
    /// kernel off its own journal under one of the board's two reconstruction
    /// permits — token-blind and class-invariant, so no token rides. The
    /// resume check a saved `(position, chain)` pair is judged by
    /// (`client.md` §4e.3; `search.md` §5.4) is this read's caller; the
    /// judgment is the embedder's, the position faults and the bound its
    /// answers.
    ///
    /// # Errors
    ///
    /// A `200` whose body is not JSON, carries no 32-byte `chain` or does not
    /// say the position it is of, and a dial that fails, are [`Halt::Dial`]:
    /// a position that is not said is never taken for the one asked for
    /// (SP-14). Any other status or `error` is a transport refusal,
    /// [`Halt::Refused`].
    pub fn chain_at(&self, at: u64) -> Result<ChainAtAnswer, Halt> {
        let resp = self.exchange(&Request::get(format!("/chain?at={at}")))?;
        let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
        match (resp.status, v["error"].as_str()) {
            (200, _) => {
                let v = json_of(&resp)?;
                let unread = || Halt::Dial(crate::dial::DialError::Response(format!("not a chain answer: {v}")));
                let chain = v["chain"].as_str().and_then(crate::hex::decode32).ok_or_else(unread)?;
                Ok(ChainAtAnswer::Chain { at: v["at"].as_u64().ok_or_else(unread)?, chain })
            }
            (410, Some("history_reclaimed")) => Ok(ChainAtAnswer::HistoryReclaimed { floor: v["floor"].as_u64() }),
            (400, Some("beyond_head")) => Ok(ChainAtAnswer::BeyondHead { head: v["head"].as_u64() }),
            (400, Some("not_a_position")) => Ok(ChainAtAnswer::NotAPosition { nearest: v["nearest"].as_u64() }),
            (503, Some("history_busy")) => Ok(ChainAtAnswer::Busy),
            _ => Err(transport_refused(&resp)),
        }
    }

    /// Reads `principal_prefix(n)` — the principal's account address.
    ///
    /// The answer is `None` for an unknown principal (wire.md §Namespace;
    /// AUTH-5.67 (2): the address is derived, never configured).
    ///
    /// # Errors
    ///
    /// A rejection is the board's refusal; otherwise [`Board::guest`]'s
    /// errors.
    pub fn principal_prefix(&self, principal: u64) -> Result<Option<String>, Halt> {
        let v = self.read(&frames::principal_prefix(principal))?;
        Ok(v["addr"].as_str().map(str::to_string))
    }

    /// Reads `next_account_prefix(parent)` — the next delegable prefix.
    ///
    /// The answer is `None` for an ineligible parent.
    ///
    /// # Errors
    ///
    /// A rejection is the board's refusal; otherwise [`Board::guest`]'s
    /// errors.
    pub fn next_account_prefix(&self, parent: &str) -> Result<Option<String>, Halt> {
        let v = self.read(&frames::next_account_prefix(parent))?;
        Ok(v["addr"].as_str().map(str::to_string))
    }

    /// Reads `effective_owner(addr)` (AUTH-6.37).
    ///
    /// The answer is the pair, or `None` where either member is null — the
    /// wire answers the two null together.
    ///
    /// # Errors
    ///
    /// A rejection is the board's refusal; otherwise [`Board::guest`]'s
    /// errors.
    pub fn effective_owner(&self, addr: &str) -> Result<Option<Owner>, Halt> {
        let v = self.read(&frames::effective_owner(addr))?;
        match (v["prefix"].as_str(), v["principal"].as_u64()) {
            (Some(prefix), Some(principal)) => Ok(Some(Owner { prefix: prefix.to_string(), principal })),
            _ => Ok(None),
        }
    }

    /// Reads `key_set(account)` (AUTH-6.18) at the head.
    ///
    /// The set, or `not_an_account` (AUTH-6.19), comes back as an answer.
    ///
    /// # Errors
    ///
    /// Another rejection is the board's refusal; an answer that is no
    /// well-formed `key_set`, or one whose fingerprint disagrees with its
    /// key, is [`Halt::Dial`], as is one that leaves out its `as_of` or the
    /// `anchor` of a key; otherwise [`Board::guest`]'s errors.
    pub fn key_set(&self, account: &str) -> Result<KeySetAnswer, Halt> {
        key_set_of(&self.guest(&frames::key_set(account))?)
    }

    /// Reads `key_set(account)` as of `at` (AUTH-2.94's base read, P12).
    ///
    /// # Errors
    ///
    /// [`Board::op_at`]'s errors, and the document refusals
    /// [`Board::key_set`] names.
    pub fn key_set_at(&self, account: &str, at: u64) -> Result<Option<KeySetAnswer>, Halt> {
        match self.op_at(None, at, &frames::key_set(account))? {
            AtAnswer::Document(v) => key_set_of(&v).map(Some),
            _ => Ok(None),
        }
    }

    /// Returns the board term — `H.1`'s `(position, chain)` pair.
    ///
    /// The pair (signed-ops D13) is read once per board by `retrieve_v` on
    /// the pinned first member of the head document (wire.md §The other
    /// endpoints) and parsed off the `skep-head` record. It is `None` only
    /// where the board serves no `H.1` — unclaimed, or the one write after a
    /// refused head — and never where a record stands that cannot be read
    /// (SP-14). Only a pair is kept: an absence or an error is read again at
    /// the next call. It is the one per-board content read the fence admits.
    ///
    /// # Errors
    ///
    /// In this order:
    ///
    /// 1. [`Board::guest`]'s errors;
    /// 2. a rejection other than `doc_not_registered`, the board's refusal;
    /// 3. a halt naming why, where a record stands and cannot be read: its
    ///    answer no delivery, its first item no record atom, the atom no
    ///    JSON, the record of another type, or naming no position or no
    ///    chain.
    pub fn board_term(&self) -> Result<Option<BoardTerm>, Halt> {
        if let Some(term) = self.term.get() {
            return Ok(Some(*term));
        }
        let term = self.read_board_term()?;
        if let Some(term) = term {
            let _ = self.term.set(term);
        }
        Ok(term)
    }

    /// Returns the board's head as a signed write reads it (SP-14).
    ///
    /// It is [`Board::board_term`]'s pair where `H.1` stands. Where the
    /// board serves no head record, `/health` is read: no claimant named is
    /// [`BoardHead::Unclaimed`], and a claimant named is [`BoardHead::Owed`]
    /// — no head record is never read as a board no one has claimed. Every
    /// signed write of this crate reads it before it is sent, and sends
    /// nothing where the head is owed.
    ///
    /// # Errors
    ///
    /// [`Board::board_term`]'s, a head record that stands and cannot be read
    /// among them; then, where the board serves no head record,
    /// [`Board::health`]'s.
    #[cfg(feature = "acting")]
    pub(crate) fn board_head(&self) -> Result<BoardHead, Halt> {
        if let Some(term) = self.board_term()? {
            return Ok(BoardHead::Term(term));
        }
        Ok(match self.health()?.claimant() {
            None => BoardHead::Unclaimed,
            Some(claimant) => BoardHead::Owed { claimant: claimant.to_string() },
        })
    }

    /// Reads the board term off `H.1`, as [`Board::board_term`] keeps it.
    ///
    /// No record is `None`: the head document not registered, or a delivery
    /// holding no item. A record that stands is read whole or refused naming
    /// why, never read as no record (SP-14).
    ///
    /// # Errors
    ///
    /// [`Board::board_term`]'s, in its order.
    fn read_board_term(&self) -> Result<Option<BoardTerm>, Halt> {
        let v = self.guest(&frames::retrieve_v(HEAD_MEMBER_1, 1, 1))?;
        if let Some(r) = Rejection::of(&v) {
            return if r.key() == "doc_not_registered" { Ok(None) } else { Err(r.refused(&v)) };
        }
        let unreadable = |why: &str| {
            Halt::face(
                "the board's head record (`H.1`) stands and cannot be read",
                // signed-ops D13.
                format!("{why}; a signed write's entry frame signs over the position and chain it names, so none can be made at this board"),
                "this is the board's own record, never your keys: its operator restores it, and no signature is made at this board until it reads",
            )
        };
        if v["resp"].as_str() != Some("delivery") {
            return Err(unreadable("its answer is no delivery"));
        }
        let Some(items) = v["items"].as_array() else { return Err(unreadable("its delivery holds no item list")) };
        if items.is_empty() {
            return Ok(None);
        }
        let Some(bytes) = answers::first_atom(&v) else { return Err(unreadable("its value is no record atom")) };
        let rec: Value = serde_json::from_slice(&bytes).map_err(|_| unreadable("its value is no JSON"))?;
        if rec["type"].as_str() != Some("skep-head") {
            return Err(unreadable("it is a record of another type"));
        }
        let Some(position) = rec["position"].as_u64() else { return Err(unreadable("it names no position")) };
        let Some(chain) = rec["chain"].as_str().and_then(crate::hex::decode32) else { return Err(unreadable("it names no chain")) };
        Ok(Some(BoardTerm { log_position: position, chain }))
    }
}

/// Returns the halt for the death signal on a request that presented no token.
///
/// It is no session's answer, so a fault of the board or the transport
/// (wire.md §Sessions).
pub(crate) fn guest_closed() -> Halt {
    Halt::face(
        "a token-free read met the death signal",
        "the board answered `Skepd-Session: closed` to a request that presented no token",
        "this is a fault in the board or the transport, not in your keys; nothing was written",
    )
}

/// Decodes a `key_set` document (AUTH-6.18), or `not_an_account`.
///
/// # Errors
///
/// Another rejection is the board's refusal; a document that is no
/// well-formed `key_set` answer, or one whose fingerprint disagrees with its
/// key, is [`Halt::Dial`]. So is one that does not say the position it was
/// read at, or whether each of its keys, enrolled or retired, is an anchor: a
/// key's grade is never guessed (SP-14).
fn key_set_of(v: &Value) -> Result<KeySetAnswer, Halt> {
    if let Some(r) = Rejection::of(v) {
        if r.key() == "not_an_account" {
            return Ok(KeySetAnswer::NotAnAccount);
        }
        return Err(r.refused(v));
    }
    let shape = || off_the_wire("key_set", v);
    if v["resp"].as_str() != Some("key_set") {
        return Err(shape());
    }
    let mut set = KeySet { as_of: v["as_of"].as_u64().ok_or_else(shape)?, ..KeySet::default() };
    for e in v["enrolled"].as_array().ok_or_else(shape)? {
        let alg = e["alg"].as_str().ok_or_else(shape)?;
        let key = PublicKey::parse(alg, e["key"].as_str().ok_or_else(shape)?).map_err(|_| shape())?;
        let fingerprint = e["fingerprint"].as_str().and_then(Fingerprint::parse_hex).ok_or_else(shape)?;
        if Fingerprint::of(&key) != fingerprint {
            return Err(shape());
        }
        set.enrolled.push(EnrolledKey { fingerprint, key, anchor: e["anchor"].as_bool().ok_or_else(shape)? });
    }
    for e in v["retired"].as_array().ok_or_else(shape)? {
        let fingerprint = e["fingerprint"].as_str().and_then(Fingerprint::parse_hex).ok_or_else(shape)?;
        set.retired.push(RetiredKey { fingerprint, anchor: e["anchor"].as_bool().ok_or_else(shape)? });
    }
    Ok(KeySetAnswer::Set(set))
}
