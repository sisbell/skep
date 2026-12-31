//! The attest a signed session composes for every write of the checked set.
//!
//! The shell checks a write and signs where signed ops requires; as
//! `client.md` §4b.3 has it, the shell "signs only the entry frame of an op
//! it has checked, composing every axis of that frame itself — the `board`
//! term from its own read of the board it dials, the account from the
//! session — and never a preimage the page supplies". For a frame of the
//! eleven kinds that have an entry frame ([`CheckedKind`]; wire.md
//! §Credential refusals) — `create_new_document`, `fork`, `version`,
//! `create_well_known_document`, `insert`, `publish`, `make_link`, `emit`,
//! `nullify`, `assert_sup`, `edit_link` —
//! the attest is the entry frame under `H.1`'s pair, the session's account,
//! the frame's `doc` term and the body the kind's grammar spells, signed by
//! the session's key, attached as the frame's `attest` member. The wire's
//! own rule is to attach when in doubt: the publish class is the daemon's
//! classification, and an `attest` on a write outside it is dropped unread,
//! so every write of the eleven kinds under a signed session is attested, a
//! draft's included, and a well-known creation at every slot, the private
//! mailbox's among them — save a frame an `attest` already rides
//! ([`wants_attest`]) and a write at a board no one has claimed that serves
//! no `H.1` to sign over; a head record that stands and cannot be read, or a
//! claimed board that serves none, refuses the write `head_unreadable`, never
//! sending it unsigned (`SessionEntry::attest`; SP-14). One composer: the
//! body builders are `skep-identity`'s, as the daemon's verifier composes
//! through them (`skep-core`'s `auth/entry.rs`), the slots as stored — an
//! address-form slot's unit spans, an I-span slot's spans as given, a V-spec
//! slot's I-extents resolved through `image`, as `skep-dev seed`'s link is —
//! and a `publish`'s copied ispans by their values, read back through the
//! origin's arrangement under the session's own token, a window by its
//! address. A frame the composer cannot make — a value it cannot read, a
//! slot source it may not read, a term it cannot spell — halts naming what
//! stopped it, and nothing is sent: the shell never sends a frame it could
//! not sign. A death signal met at one of those reads is no halt of the
//! composer's but the session's end ([`Unattested::Died`]), which its caller
//! runs. The wire's value forms, both ways, and its naturals are `wire`'s:
//! the composer spells a frame's `values` and reads a delivery back through
//! them, reads each natural a frame names — an I-span's width, an ispan's, a
//! shot's `base_extent`, a member-position end's ordinals and widths — in
//! either of the spellings the board's parse takes, a decimal string or a
//! non-negative JSON integer, so `5` and `"5"` sign one body, and faces
//! what they refuse as its own halt.
//!
//! **The board's budgets, kept as the board keeps them.** Every read the
//! composer makes is one a page's frame names, and every value it holds is
//! one a board answered, so each of its costs is held to the budget the
//! board's own parse, store or composer holds the same frame to — an array's
//! length ([`MAX_WIRE_LIST`]), a tumbler's components
//! ([`MAX_TUMBLER_COMPONENTS`]), an insert's values ([`MAX_INSERT_VALUES`]),
//! a slot's resolved spans ([`MAX_SLOT_SPANS`]), a shot's body
//! ([`MAX_FRAME_BYTES`]) — each counted before the work it bounds, a shot's
//! whole arithmetic before its first read. A shot's RE-INSERT is held to
//! the board's two budgets too — the distinct positions its draft's ispans
//! name, and the units the store would stage them as — and of those the
//! shell holds no number: the board states both, and counts the units,
//! which only its stored values tell, in the answer to ONE read of the
//! shot's own members (`publish_cost`, wire.md §Arrangement), the first
//! read a shot that re-inserts anything costs, made once its arithmetic has
//! passed. A frame past a budget is a frame the board refuses whatever it
//! carries, so the composer halts on it as on any frame it cannot make; no
//! budget here is one the board does not keep, so no frame the board takes
//! is refused for one.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::num::NonZeroU64;
use std::ops::Range;

use serde_json::{json, Value};
use skep_address::{Address, Nat, Span, Tumbler};
use skep_client::address::{document_of, well_known_of, WELL_KNOWN_SLOTS};
use skep_client::board::{addrs, answer_too_large, claims, content_extent, frames, publish_cost, read_list, sole_entry, whole_image_read, Answer, Board, ListAnswer, ListFault, PublishCost, Rejection, Token, T_SUPERSEDES};
use skep_client::dial::MAX_ANSWER_BYTES;
use skep_client::halt::Halt;
use skep_client::sign::{sig_hex, Signer};
use skep_identity::{
    entry_body_assert_sup, entry_body_edit_link, entry_body_emit, entry_body_empty, entry_body_insert, entry_body_make_link,
    entry_body_make_link_replacing, entry_body_nullify, entry_body_publication, entry_frame, unit_span, BoardTerm, ContentFreeOp,
    DepositHome, DepositKind, DepositRow, DepositSlot, DocTerm, EntryBody, EntrySlot, LinkSlots, MemberPositions, PublishBody,
    PublishRefusal, ShotBase, SlotElement, SIG_ALGS,
};

use crate::refusal::{Name, Refusal};
use crate::wire::{bounded_address, delivered_values, natural, values_of, within_components, ValuesFault, MAX_FRAME_BYTES, MAX_INSERT_VALUES, MAX_TUMBLER_COMPONENTS};

/// The retraction class's reserved ghost tumbler, `[R]`.
///
/// It is the fifth of the format's five (`1.1.0.1.0.1.0.1.x`, x = 1..=5:
/// pred_def, pred_stable, retired, supersedes, retraction) — the type slot
/// of the tuple a `nullify` deposits, fixed by kind (`skep-links`'s
/// `retraction_tuple`).
const T_RETRACTION: &str = "1.1.0.1.0.1.0.1.5";

/// A kind of the checked set: one of the eleven that have an entry frame.
///
/// The board checks one more, `land`, a whole landing (wire.md §Landings).
/// The shell makes up none and signs none, so it is no kind here.
///
/// The eleven (wire.md §Credential refusals) are read off a frame's op by
/// [`CheckedKind::named`] alone, so the composer's dispatch is one arm per
/// kind, which the compiler holds exhaustive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckedKind {
    CreateNewDocument,
    Fork,
    Version,
    CreateWellKnownDocument,
    Insert,
    Publish,
    MakeLink,
    Emit,
    Nullify,
    AssertSup,
    EditLink,
}

impl CheckedKind {
    /// The eleven, in the wire's order.
    const ALL: [CheckedKind; 11] = [
        CheckedKind::CreateNewDocument,
        CheckedKind::Fork,
        CheckedKind::Version,
        CheckedKind::CreateWellKnownDocument,
        CheckedKind::Insert,
        CheckedKind::Publish,
        CheckedKind::MakeLink,
        CheckedKind::Emit,
        CheckedKind::Nullify,
        CheckedKind::AssertSup,
        CheckedKind::EditLink,
    ];

    /// Returns the kind as the wire spells it.
    const fn as_str(self) -> &'static str {
        match self {
            CheckedKind::CreateNewDocument => "create_new_document",
            CheckedKind::Fork => "fork",
            CheckedKind::Version => "version",
            CheckedKind::CreateWellKnownDocument => "create_well_known_document",
            CheckedKind::Insert => "insert",
            CheckedKind::Publish => "publish",
            CheckedKind::MakeLink => "make_link",
            CheckedKind::Emit => "emit",
            CheckedKind::Nullify => "nullify",
            CheckedKind::AssertSup => "assert_sup",
            CheckedKind::EditLink => "edit_link",
        }
    }

    /// Returns the kind the wire spells `op`, where it is one of the eleven.
    fn named(op: &str) -> Option<CheckedKind> {
        CheckedKind::ALL.into_iter().find(|kind| kind.as_str() == op)
    }
}

/// The most elements one wire array may carry: the codec's `MAX_WIRE_LIST`.
///
/// It is `skep-core`'s codec's constant, refused at the board's parse
/// (`malformed`, the frame unparsed: `op: unparseable`) whatever the array
/// holds: a slot's addresses, V-specs or spans, `emit`'s `to`, a shot's
/// `stretches`. The codec's constant is private, so the suite pins this one
/// by the board's behaviour: a list at it parsed, one past it refused.
pub const MAX_WIRE_LIST: usize = 4096;

/// The most ispans one frame may place: the codec's cap on a shot's `ispans`.
///
/// It is the store's number for what one request places, 65,536, which the
/// board parses a shot's `ispans` to — the whole arrangement of a first
/// publication, or the ispans of a change — where it parses every other list
/// to [`MAX_WIRE_LIST`]. A frame past it is refused at the board's parse as
/// a longer list of any kind is, so the composer stops there first. Pinned
/// equal to the store's by the suite.
pub const MAX_WIRE_ISPANS: usize = 1 << 16;

/// The most spans one link slot may resolve to: M7's `MAX_SLOT_SPANS`.
///
/// It is the per-slot budget the store charges a slot in whichever form,
/// one span per ispan a V-spec resolves to, refused `slot_too_large`: a
/// number the frame does not show, so the composer stops at the first span
/// past it. Pinned equal to M7's by the suite.
const MAX_SLOT_SPANS: usize = 4096;

/// The most positions a shot may copy in by value.
///
/// It is the body budget's own consequence and no number of its own: every
/// value costs a shot's body at least its four-byte length prefix
/// (`PublishBody::push`), so a body within [`MAX_FRAME_BYTES`] carries at
/// most a quarter as many copied positions as it has bytes, whatever they
/// hold.
const MAX_COPIED_POSITIONS: u64 = (MAX_FRAME_BYTES / 4) as u64;

/// Returns whether `op` is one of the eleven kinds that have an entry frame.
pub fn in_checked_set(op: &str) -> bool {
    CheckedKind::named(op).is_some()
}

/// Returns the kind of `frame` the shell composes an attest for.
///
/// Its op is one of the eleven, no `attest` riding it — the one reader of the
/// composer's precondition, which [`wants_attest`] and [`Composer::attach`]
/// share.
fn wanted_kind(frame: &Value) -> Option<CheckedKind> {
    frame["op"].as_str().and_then(CheckedKind::named).filter(|_| frame.get("attest").is_none())
}

/// Returns whether the shell composes an attest for `frame`.
///
/// It does where its op is one of the eleven kinds and no `attest` rides it
/// already — a page-supplied attest is left as it stands, the board's to
/// judge, since the shell signs only what it composed.
pub fn wants_attest(frame: &Value) -> bool {
    wanted_kind(frame).is_some()
}

/// Returns the most bytes the attest this composer attaches adds to a frame.
///
/// It is the member `,"attest":{"alg":"…","sig":"…"}` at the longest
/// algorithm token and the longest signature, in hex, of the rows a key
/// signs under (`SIG_ALGS`) — the room a burst's frame keeps for the attest
/// every send of it under a signed session carries.
pub fn attest_room() -> usize {
    let token = SIG_ALGS.iter().map(|row| row.token.len()).max().unwrap_or(0);
    let sig = SIG_ALGS.iter().map(|row| row.sig_len()).max().unwrap_or(0);
    r#","attest":{"alg":"","sig":""}"#.len() + token + 2 * sig
}

/// The composer: a board, a token, a key, an account and the board term.
///
/// The reads are made at the board under `token`; the key is the one that
/// signs, the account the session's, and the board term `H.1`'s pair.
pub struct Composer<'a> {
    pub board: &'a Board,
    pub token: &'a Token,
    pub signer: &'a dyn Signer,
    pub account: &'a str,
    pub board_term: BoardTerm,
}

/// Why the composer attached no attest.
///
/// Either the call's refusal — its own halt, as `attest_not_composed`;
/// `head_unreadable` where the board's head record, which it signs over,
/// stands and cannot be read, or a claimed board serves none (SP-14);
/// `store_unreadable` where the session's key file cannot be read and
/// `no_account` where the board answered the session none
/// (`SessionEntry::attest`); a board's refusal of a read verbatim;
/// `unreachable` where a read went unanswered — or the
/// session's death signal met at one of its reads, which is no refusal of
/// the composer's: the caller ends the session (`Sessions::end`) and
/// answers `session_died` with the reason the end derives.
#[derive(Debug)]
pub enum Unattested {
    /// The call's refusal: nothing was sent.
    Refused(Refusal),
    /// The death signal on the session's token: nothing was sent.
    ///
    /// It was met at a read the composer made.
    Died,
}

/// The composer's own halt, named `attest_not_composed`.
///
/// A halt of another member — a board's refusal of a read, a read
/// unanswered — is carried as that member.
impl From<Halt> for Unattested {
    fn from(h: Halt) -> Unattested {
        Unattested::Refused(Refusal::of_named(Name::ATTEST_NOT_COMPOSED, h))
    }
}

impl From<Refusal> for Unattested {
    fn from(r: Refusal) -> Unattested {
        Unattested::Refused(r)
    }
}

impl fmt::Display for Unattested {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unattested::Refused(r) => r.fmt(f),
            Unattested::Died => f.write_str("the session died at a read the attest's composer made"),
        }
    }
}

impl std::error::Error for Unattested {}

/// The frame's `doc` term, owned.
#[derive(Debug)]
enum OwnedDocTerm {
    One(Address),
    Pair { d_s: Address, d_a: Address },
}

impl OwnedDocTerm {
    /// Returns the term as [`entry_frame`] takes it: a view of this owned term.
    fn as_doc_term(&self) -> DocTerm<'_> {
        match self {
            OwnedDocTerm::One(a) => DocTerm::One(a),
            OwnedDocTerm::Pair { d_s, d_a } => DocTerm::Pair { d_s, d_a },
        }
    }
}

/// An I-range as the composer counts it.
///
/// It holds the I-addresses `prefix.first` up to, not including,
/// `prefix.reach` — an ispan `image` answers, or one a shot copies in, its
/// `i_start` split at its last component ([`split_i`]) and its width added.
/// Made by [`IRange::new`] alone, where the reach is spellable, so every
/// walk of its positions stands on one bound, asked once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IRange<'a> {
    prefix: &'a str,
    first: u64,
    reach: u64,
}

impl<'a> IRange<'a> {
    /// Returns the `width` positions from `prefix.first`.
    ///
    /// They are a range where `first + width` is spellable; none where it is
    /// not.
    fn new(prefix: &'a str, first: u64, width: u64) -> Option<IRange<'a>> {
        Some(IRange { prefix, first, reach: first.checked_add(width)? })
    }

    /// Returns the last components of its positions, in order.
    fn positions(self) -> Range<u64> {
        self.first..self.reach
    }

    /// Returns how many positions it holds.
    fn width(self) -> u64 {
        self.reach - self.first
    }
}

/// Returns how many distinct positions `ranges` name, merging them in place.
///
/// It is the count the store holds a shot's re-insert to: the ranges sorted
/// by prefix then first position, each walked against the reach the merge
/// holds for its prefix, so a position two ranges name counts once and a
/// range inside an earlier one adds nothing. `O(n log n)` in the ranges.
fn distinct_positions(ranges: &mut [IRange<'_>]) -> u64 {
    ranges.sort_by(|a, b| a.prefix.cmp(b.prefix).then(a.first.cmp(&b.first)));
    let mut count = 0u64;
    let mut held: Option<(&str, u64)> = None; // the prefix and the reach merged so far
    for range in ranges.iter() {
        let reach = match held {
            Some((prefix, reach)) if prefix == range.prefix => reach,
            _ => range.first,
        };
        let from = range.first.max(reach);
        if range.reach > from {
            count += range.reach - from;
        }
        held = Some((range.prefix, range.reach.max(reach)));
    }
    count
}

/// One ispan of a shot as its body takes it, in the shot's V-order.
///
/// It is a copied ispan, by the I-range whose values it brings in and its
/// origin, or a window onto another document's I-space.
#[derive(Debug)]
enum ShotPart<'f> {
    Copied { origin: &'f str, range: IRange<'f> },
    Window { start: Address, width: NonZeroU64 },
}

/// The positions a shot copies in from one origin document, wanted.
///
/// It holds the I-ranges of each I-address prefix the shot's ispans name,
/// gathered before any read, so the read that follows holds the values the
/// shot names and never one per position the origin holds beside them. It
/// is the read-back's first phase of three, each a type of its own so no
/// phase's step is taken out of turn: [`Wanted::seal`] numbers the wanted
/// positions and begins the [`Reading`], whose [`Reading::finish`] answers
/// the [`ReadBack`].
#[derive(Debug)]
struct Wanted<'f> {
    origin: &'f str,
    ranges: HashMap<&'f str, Vec<WantedRange>>,
}

/// The wanted I-ranges of each prefix, merged and sorted, each indexed.
///
/// Each takes the index its first position takes — a dense numbering of
/// the wanted positions. Made by [`Wanted::seal`] alone, so every lookup
/// through it stands on ranges its binary search can read.
#[derive(Debug)]
struct WantedIndex<'f>(HashMap<&'f str, Vec<WantedRange>>);

/// One origin's read under way.
///
/// It holds the wanted positions' index, a bit per wanted position marking
/// it read — never a stored value per position an ispan's width claims, only
/// one bit — and each read position's value kept once, as an offset and a
/// length in `bytes`.
#[derive(Debug)]
struct Reading<'f> {
    wanted: WantedIndex<'f>,
    seen: Vec<u64>,
    kept: Vec<Kept>,
    bytes: Vec<u8>,
}

/// One origin's values read back, each kept value sorted by its index.
///
/// They are sorted for [`ReadBack::value`] to find.
#[derive(Debug)]
struct ReadBack<'f> {
    wanted: WantedIndex<'f>,
    kept: Vec<Kept>,
    bytes: Vec<u8>,
}

/// One merged wanted I-range.
///
/// It holds its first position's last component, its reach — one past its
/// last position's — and the index its first position takes.
#[derive(Debug, Clone, Copy)]
struct WantedRange {
    first: u64,
    reach: u64,
    index: u64,
}

/// One value read back: its index, offset and length in its read's `bytes`.
///
/// Each is under 2^32, the shot's positions and its kept bytes both being
/// held under [`MAX_FRAME_BYTES`].
#[derive(Debug, Clone, Copy)]
struct Kept {
    index: u32,
    offset: u32,
    len: u32,
}

/// Returns whether a list read's fault is the dialer's refusal of an answer
/// past its cap: the fault a list is read as its halves on.
fn too_large(fault: &Option<Halt>) -> bool {
    fault.as_ref().is_some_and(answer_too_large)
}

fn fault(state: impl Into<String>, cause: impl Into<String>) -> Halt {
    Halt::face(state, cause, "this is the shell's frame and never your act; nothing was sent")
}

/// Returns the halt of `what`, an answer the board gave that does not read.
///
/// Nothing is signed over what an answer leaves unsaid (SP-14).
fn unread(what: String, v: &Value) -> Halt {
    let mut body = v.to_string();
    if let Some((end, _)) = body.char_indices().nth(200) {
        body.truncate(end);
    }
    fault(format!("the board's answer for {what} does not read"), body)
}

/// Returns `text` as an address.
///
/// # Errors
///
/// Returns the halt a frame naming no address is, where `text` is no dotted
/// address within [`MAX_TUMBLER_COMPONENTS`] components.
fn addr(text: &str, what: &str) -> Result<Address, Halt> {
    bounded_address(text).ok_or_else(|| {
        fault(format!("the frame's `{what}` is not an address: `{text}`"), format!("the attest's frame names every address in its dotted spelling, at most {MAX_TUMBLER_COMPONENTS} components long"))
    })
}

/// Returns the frame's member `name` as a string.
///
/// # Errors
///
/// Returns a halt where the frame carries no string `name`.
fn member<'f>(frame: &'f Value, name: &str) -> Result<&'f str, Halt> {
    frame[name].as_str().ok_or_else(|| fault(format!("the frame carries no `{name}`"), "the attest's grammar for this op names the member"))
}

/// Checks a wire array against [`MAX_WIRE_LIST`].
///
/// It is asked before the first element is read or resolved.
///
/// # Errors
///
/// Returns the halt for an array past [`MAX_WIRE_LIST`] elements, which the
/// board's parse refuses `malformed`.
fn check_wire_list(list: &[Value], what: &str) -> Result<(), Halt> {
    if list.len() > MAX_WIRE_LIST {
        return Err(fault(format!("the frame's `{what}` lists {} elements, past the wire's {MAX_WIRE_LIST}", list.len()), "the board refuses a frame holding a longer array `malformed`, unparsed"));
    }
    Ok(())
}

/// Pushes `span` onto a slot's spans.
///
/// # Errors
///
/// Returns the halt for a slot past [`MAX_SLOT_SPANS`] — the store's
/// `slot_too_large` — met at the first span past it, as M7's own resolution
/// meets it.
fn push_span(spans: &mut Vec<Span>, span: Span, what: &str) -> Result<(), Halt> {
    if spans.len() == MAX_SLOT_SPANS {
        return Err(fault(format!("the frame's `{what}` slot resolves to more than {MAX_SLOT_SPANS} spans"), "the board refuses such a slot `slot_too_large`, the store's per-slot budget"));
    }
    spans.push(span);
    Ok(())
}

/// Returns the halt for what a shot's [`PublishBody`] refused.
fn body_refused(refusal: PublishRefusal) -> Halt {
    match refusal {
        PublishRefusal::PastBudget => fault(format!("the shot's body passes the board's {MAX_FRAME_BYTES}-byte budget"), "the board refuses such a shot `attestation_invalid:frame_too_large`"),
        PublishRefusal::Unspellable => fault("the shot places more than 2^64 − 1 positions", "a shot's count is eight bytes; the board refuses a longer one"),
    }
}

/// Returns the halt for what [`values_of`] refused.
///
/// That is a frame's `values` the composer cannot spell as the entry body's
/// value sequence.
fn values_refused(why: ValuesFault) -> Halt {
    match why {
        ValuesFault::NotAWireForm => fault("the frame's `values` are not the wire's forms", "a value is a string, `{\"hex\"}`, `{\"atom\"}` or `{\"atom_hex\"}`"),
        ValuesFault::PastBudget => fault(
            format!("the frame's `values` mint more than {MAX_INSERT_VALUES} values"),
            "the board refuses an insert past its value budget `malformed`, unparsed, whatever its values hold",
        ),
    }
}

/// Returns the trunk of a document-level address text.
///
/// The trunk is the address with its version components dropped — the
/// document field after the second `0` separator kept to its first
/// component (`1.0.1.0.1.2` → `1.0.1.0.1`); an element address is taken to
/// its document first. It is the projection `skep-arrangement`'s `trunk_of`
/// makes, reproduced over the spelling, of a text within
/// [`MAX_TUMBLER_COMPONENTS`] — counted before it is split.
fn trunk_text(text: &str) -> Option<String> {
    if !within_components(text) {
        return None;
    }
    let doc = document_of(text).unwrap_or_else(|| text.to_string());
    let comps: Vec<&str> = doc.split('.').collect();
    let mut zeros = comps.iter().enumerate().filter(|(_, c)| **c == "0").map(|(i, _)| i);
    let (_first, second) = (zeros.next()?, zeros.next()?);
    if zeros.next().is_some() || second + 1 >= comps.len() {
        return None;
    }
    Some(comps[..=second + 1].join("."))
}

/// Returns a tumbler from its dotted decimal within [`MAX_TUMBLER_COMPONENTS`].
///
/// The components are counted before one is converted.
fn tumbler(text: &str) -> Option<Tumbler> {
    if !within_components(text) {
        return None;
    }
    let comps: Option<Vec<Nat>> = text.split('.').map(|c| c.parse::<u64>().ok().map(Nat::from)).collect();
    Tumbler::new(comps?).ok()
}

/// Returns a stored content extent from an ispan as `image` answers it.
///
/// It is the start's own tumbler, and a width of zeros at every component
/// but the last, which holds the count (`skep-dev seed`'s `extent_span`).
fn extent_span(i_start: &str, width: u64) -> Option<Span> {
    let start = tumbler(i_start)?;
    let mut comps = vec![Nat::from(0u64); start.len()];
    *comps.last_mut()? = Nat::from(width);
    Span::new(start, Tumbler::new(comps).ok()?).ok()
}

/// Returns one span of the wire's I-span form as stored.
///
/// The form is `{"start": "<address>", "width": <n>}`, `width` positions
/// from the content address `start` (wire.md §Links (writes)), the width a
/// natural in either of the wire's spellings ([`natural`]), so `5` and `"5"`
/// are one span: stored verbatim as the content extent [`extent_span`]
/// builds, what a V-spec over the same positions resolves to. A link slot
/// and a deposit's end read it here alike.
///
/// # Errors
///
/// Returns a halt where `width` is no natural — a negative or fractional
/// number, a string that is no decimal count — or where `start` is no
/// tumbler or the pair no span, a zero width among them, which the board
/// refuses `malformed`.
fn iextent(s: &Value, what: &str) -> Result<Span, Halt> {
    let width = natural(&s["width"]).ok_or_else(|| fault(format!("the frame's `{what}` span's `width` is no natural"), s.to_string()))?;
    s["start"].as_str().and_then(|start| extent_span(start, width)).ok_or_else(|| fault(format!("the frame's `{what}` span does not parse"), s.to_string()))
}

/// Splits an I-address at its last component.
///
/// It answers the prefix, and the last component as a number — the
/// coordinate an ispan's positions advance along.
fn split_i(i_addr: &str) -> Option<(&str, u64)> {
    let (prefix, last) = i_addr.rsplit_once('.')?;
    Some((prefix, last.parse().ok()?))
}

/// Returns the `insert` arm's terms, read off the frame alone.
///
/// No read is made: the terms are the document's trunk, and the body over
/// the declared deposit and the values, each recognized as the board's
/// parse recognizes it, within its budgets. They are the composer's
/// `insert` arm, and what the burst's door (`hold`'s `Burst::admit`) asks
/// of an insert a signed session attests at every send, before the burst
/// can be held: an insert the composer cannot attest is one no resend of it
/// could ever send.
///
/// # Errors
///
/// Returns a halt where the frame carries no `doc`, where its `doc` has no
/// trunk or its `deposit` is no address, and where its `values` are not the
/// wire's forms or mint past [`MAX_INSERT_VALUES`].
pub fn insert_terms(frame: &Value) -> Result<(Address, EntryBody), Halt> {
    let doc = member(frame, "doc")?;
    let trunk = trunk_text(doc).ok_or_else(|| fault(format!("the frame's `doc` has no trunk: `{doc}`"), "an insert's doc term is the document's trunk"))?;
    let declared = frame["deposit"].as_str().map(|t| addr(t, "deposit")).transpose()?;
    let values = values_of(&frame["values"]).map_err(values_refused)?;
    Ok((addr(&trunk, "doc")?, entry_body_insert(declared.as_ref(), values.iter().map(AsRef::as_ref))))
}

/// Returns one ispan of an `image` answer as the I-range it maps.
///
/// Its `i_start` is split at its last component and its width added, the
/// reach spellable.
///
/// # Errors
///
/// Returns a halt where the ispan is no I-extent: its `i_start` or its
/// `width` unreadable, or its reach unspellable.
fn image_ispan<'v>(ispan: &'v Value, origin: &str) -> Result<IRange<'v>, Halt> {
    let bad = || fault(format!("an ispan `image` answered over {origin} is no I-extent"), ispan.to_string());
    let (prefix, first) = ispan["i_start"].as_str().and_then(split_i).ok_or_else(bad)?;
    let width: u64 = ispan["width"].as_str().and_then(|w| w.parse().ok()).ok_or_else(bad)?;
    IRange::new(prefix, first, width).ok_or_else(bad)
}

impl<'f> Wanted<'f> {
    fn new(origin: &'f str) -> Wanted<'f> {
        Wanted { origin, ranges: HashMap::new() }
    }

    /// Adds the positions of `range` to those wanted.
    fn want(&mut self, range: IRange<'f>) {
        self.ranges.entry(range.prefix).or_default().push(WantedRange { first: range.first, reach: range.reach, index: 0 });
    }

    /// Begins the read, every wanted position given an index.
    ///
    /// The wanted ranges of each prefix are merged and sorted, every wanted
    /// position given an index — under [`MAX_COPIED_POSITIONS`] in all, the
    /// widths summed having been held to it — and a bit to mark it read.
    fn seal(self) -> Reading<'f> {
        let mut ranges = self.ranges;
        let mut positions = 0u64;
        for prefix_ranges in ranges.values_mut() {
            prefix_ranges.sort_unstable_by_key(|r| r.first);
            let mut merged: Vec<WantedRange> = Vec::with_capacity(prefix_ranges.len());
            for r in prefix_ranges.drain(..) {
                match merged.last_mut() {
                    Some(last) if r.first <= last.reach => last.reach = last.reach.max(r.reach),
                    _ => merged.push(r),
                }
            }
            for r in &mut merged {
                r.index = positions;
                positions += r.reach - r.first;
            }
            *prefix_ranges = merged;
        }
        Reading { wanted: WantedIndex(ranges), seen: vec![0; positions.div_ceil(64) as usize], kept: Vec::new(), bytes: Vec::new() }
    }
}

impl WantedIndex<'_> {
    /// Returns the index of the position `prefix.n`, where it is wanted.
    fn index(&self, prefix: &str, n: u64) -> Option<u64> {
        let ranges = self.0.get(prefix)?;
        let r = ranges.get(ranges.partition_point(|r| r.reach <= n))?;
        (r.first <= n).then(|| r.index + (n - r.first))
    }
}

impl<'f> Reading<'f> {
    /// Keeps the value read at `prefix.n`, where the shot wants it.
    ///
    /// It is kept the first time it is read — and counted against `spent`,
    /// the body budget every origin's kept values share: a distinct value the
    /// shot copies in is one its body carries at least once, at its length
    /// and its four-byte prefix, so the kept values never pass
    /// [`MAX_FRAME_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns the halt for a shot's body past its budget where the value
    /// would take the kept values past [`MAX_FRAME_BYTES`].
    fn keep(&mut self, prefix: &str, n: u64, value: &[u8], spent: &mut usize) -> Result<(), Halt> {
        let Some(index) = self.wanted.index(prefix, n) else { return Ok(()) };
        let (word, bit) = ((index / 64) as usize, 1u64 << (index % 64));
        if self.seen[word] & bit != 0 {
            return Ok(());
        }
        self.seen[word] |= bit;
        *spent = spent.checked_add(4).and_then(|s| s.checked_add(value.len())).filter(|s| *s <= MAX_FRAME_BYTES).ok_or_else(|| body_refused(PublishRefusal::PastBudget))?;
        let to_u32 = |n: u64| u32::try_from(n).map_err(|_| body_refused(PublishRefusal::PastBudget));
        let kept = Kept { index: to_u32(index)?, offset: to_u32(self.bytes.len() as u64)?, len: to_u32(value.len() as u64)? };
        self.bytes.extend_from_slice(value);
        self.kept.push(kept);
        Ok(())
    }

    /// Finishes the read, the kept values sorted by index.
    ///
    /// The marks of what was read are let go.
    fn finish(self) -> ReadBack<'f> {
        let Reading { wanted, mut kept, bytes, .. } = self;
        kept.sort_unstable_by_key(|k| k.index);
        ReadBack { wanted, kept, bytes }
    }
}

impl ReadBack<'_> {
    /// Returns the value read back at `prefix.n`.
    ///
    /// It answers one where the shot wants it and the origin holds it.
    fn value(&self, prefix: &str, n: u64) -> Option<&[u8]> {
        let index = u32::try_from(self.wanted.index(prefix, n)?).ok()?;
        let kept = self.kept[self.kept.binary_search_by_key(&index, |k| k.index).ok()?];
        let offset = kept.offset as usize;
        self.bytes.get(offset..offset + kept.len as usize)
    }
}

impl Composer<'_> {
    /// Makes one read under the session, answering the document.
    ///
    /// # Errors
    ///
    /// Returns a rejection as the board's refusal, verbatim; the death signal
    /// as [`Unattested::Died`]; and a halt of the read as its member — a
    /// refused exchange the board's refusal, the block `blocked`, a read
    /// unanswered `unreachable`, the library's own halt
    /// `attest_not_composed`.
    fn read(&self, frame: &Value) -> Result<Value, Unattested> {
        Self::document(self.board.op(Some(self.token), frame)?)
    }

    /// Reads the image the `image` frame `frame` asks for, whole.
    ///
    /// It is [`Composer::read`] for a region in more ispans than one answer
    /// carries: the pages read in order as one state (`whole_image_read`),
    /// the document an `ispans` answer holding every ispan, so a body is never
    /// composed over a first page.
    ///
    /// # Errors
    ///
    /// [`Composer::read`]'s, at whichever page met them.
    fn image(&self, frame: &Value) -> Result<Value, Unattested> {
        Self::document(whole_image_read(self.board, Some(self.token), frame)?)
    }

    /// Returns the document a read answered.
    ///
    /// # Errors
    ///
    /// Returns a rejection as the board's refusal, verbatim — a list read of
    /// one document's refusal in its place among them ([`Rejection::of_one`])
    /// — and the death signal as [`Unattested::Died`].
    fn document(answer: Answer) -> Result<Value, Unattested> {
        match answer {
            Answer::Closed => Err(Unattested::Died),
            Answer::Document(v) => match Rejection::of_one(&v) {
                Some(r) => Err(r.refused_one(&v).into()),
                None => Ok(v),
            },
        }
    }

    /// Returns a slot's spans as stored.
    ///
    /// They are the address form's unit spans; the I-span form's spans,
    /// `{"spans": [{"start", "width"}]}`, each `width` positions from its
    /// content address `start` as a content extent ([`iextent`]), the width a
    /// decimal string or a JSON integer alike — what a V-spec slot over the
    /// same positions stores, no read made for it; a V-spec list's I-extents
    /// resolved through `image` — bare, as `make_link`'s slots spell it, or
    /// as `edit_link`'s successor `ty` spells it, `{"resolve": […]}`
    /// (wire.md §Links (writes)); or a span list verbatim (`emit`'s `ty`).
    /// The list is held within [`MAX_WIRE_LIST`] before its first element is
    /// read, and its spans within [`MAX_SLOT_SPANS`] as they resolve.
    ///
    /// # Errors
    ///
    /// Returns a halt where the slot is of no form, its list passes
    /// [`MAX_WIRE_LIST`], an address, a V-spec's span or a span does not
    /// parse, an I-span's width is no natural, an element is of no known
    /// form, `image` answers no ispans or an ispan that is no content extent, or
    /// the spans pass [`MAX_SLOT_SPANS`]; and whatever an `image` read
    /// refuses ([`Composer::read`]).
    fn slot(&self, slot: &Value, what: &str) -> Result<Vec<Span>, Unattested> {
        if let Some(addrs) = slot["addrs"].as_array() {
            check_wire_list(addrs, what)?;
            return addrs.iter().map(|a| Ok(unit_span(&addr(a.as_str().unwrap_or(""), what)?))).collect();
        }
        if let Some(iextents) = slot["spans"].as_array() {
            check_wire_list(iextents, what)?;
            let mut spans = Vec::new();
            for s in iextents {
                push_span(&mut spans, iextent(s, what)?, what)?;
            }
            return Ok(spans);
        }
        let Some(list) = slot["resolve"].as_array().or_else(|| slot.as_array()) else {
            return Err(
                fault(format!("the frame's `{what}` slot is of no form"), "a slot is `{\"addrs\": […]}`, `{\"spans\": [I-spans]}`, `{\"resolve\": [V-specs]}`, a V-spec list, or a span list").into()
            );
        };
        check_wire_list(list, what)?;
        let mut spans = Vec::new();
        for item in list {
            if let Some(source) = item["source"].as_str() {
                let (from, width) = v_spec(&item["span"]).ok_or_else(|| fault(format!("the frame's `{what}` V-spec is not a content span"), "a V-spec's span is `{\"start\": \"1.<ordinal>\", \"width\": \"0.<width>\"}`"))?;
                let v = self.image(&frames::image(source, from, width))?;
                let ispans = v["ispans"].as_array().ok_or_else(|| fault("`image` answered no ispans", v.to_string()))?;
                for r in ispans {
                    let i_start = r["i_start"].as_str().unwrap_or("");
                    let w: u64 = r["width"].as_str().and_then(|w| w.parse().ok()).unwrap_or(0);
                    let span = extent_span(i_start, w).ok_or_else(|| fault("an ispan `image` answered is no content extent", r.to_string()))?;
                    push_span(&mut spans, span, what)?;
                }
            } else if let (Some(start), Some(width)) = (item["start"].as_str(), item["width"].as_str()) {
                let span = tumbler(start).zip(tumbler(width)).and_then(|(s, w)| Span::new(s, w).ok());
                push_span(&mut spans, span.ok_or_else(|| fault(format!("the frame's `{what}` span does not parse"), item.to_string()))?, what)?;
            } else {
                return Err(fault(format!("the frame's `{what}` slot holds an element of no known form"), item.to_string()).into());
            }
        }
        Ok(spans)
    }

    /// Reads back `wanted`'s values through the origin's own arrangement.
    ///
    /// The read is made under the session's token: the extent, refused past
    /// what one delivery can carry (every position costs a delivery at least
    /// a byte); the V→I map through `image`, its widths summed to that extent
    /// before the values are asked for; and the values through `retrieve_v`,
    /// walked beside the map position by position, each position the shot
    /// copies in kept once against `spent`.
    ///
    /// # Errors
    ///
    /// Returns a halt where the extent does not read, never a document of no
    /// positions (SP-14), or passes [`MAX_ANSWER_BYTES`] positions, an ispan
    /// of the map is no I-extent, the map or the delivery disagrees with the
    /// extent, a position cannot be read back as values, or the kept values
    /// pass [`MAX_FRAME_BYTES`]; and whatever a read refuses
    /// ([`Composer::read`]).
    fn read_back<'f>(&self, wanted: Wanted<'f>, spent: &mut usize) -> Result<ReadBack<'f>, Unattested> {
        let origin = wanted.origin;
        let mut reading = wanted.seal();
        let set = self.read(&frames::span_set(origin))?;
        let extent = content_extent(&set).ok_or_else(|| unread(format!("the length of {origin}"), &set))?;
        if extent > MAX_ANSWER_BYTES as u64 {
            return Err(fault(
                format!("{origin} holds {extent} positions, more than one delivery can carry"),
                format!("a delivery answers at most {MAX_ANSWER_BYTES} bytes, and every position costs it one at least"),
            )
            .into());
        }
        if extent > 0 {
            let image = self.image(&frames::image(origin, 1, extent))?;
            let ispans = image["ispans"].as_array().map(Vec::as_slice).unwrap_or_default();
            let mut mapped = 0u64;
            for ispan in ispans {
                let width = image_ispan(ispan, origin)?.width();
                mapped = mapped.checked_add(width).filter(|m| *m <= extent).ok_or_else(|| disagree(origin, "maps more positions than its extent"))?;
            }
            if mapped != extent {
                return Err(disagree(origin, "maps fewer positions than its extent").into());
            }
            let delivery = self.read(&frames::retrieve_v(origin, 1, extent))?;
            let mut positions = delivered_values(&delivery);
            for ispan in ispans {
                let range = image_ispan(ispan, origin)?;
                for n in range.positions() {
                    match positions.next() {
                        Some(Ok(value)) => reading.keep(range.prefix, n, &value, spent)?,
                        Some(Err(item)) => {
                            return Err(fault(
                                format!("a position of {origin} cannot be read back for the shot's body"),
                                format!("the delivery holds an item the composer cannot spell as values — a withheld ispan, a reference, a hex that does not decode, or one it does not know: {item}"),
                            )
                            .into())
                        }
                        None => return Err(disagree(origin, "is delivered short of its extent").into()),
                    }
                }
            }
            if positions.next().is_some() {
                return Err(disagree(origin, "is delivered past its extent").into());
            }
        }
        Ok(reading.finish())
    }

    /// Returns the `publish` body, under the board's frame budget.
    ///
    /// The budget is [`MAX_FRAME_BYTES`], the parity the daemon holds a
    /// shot's body to. The body holds each ispan the shot names in V-order, an
    /// ispan onto the shot document's own trunk or the staging draft copied by
    /// its values, any other a window; then the base group; then, where the
    /// frame names `stretches`, the stretch row — each stretch closed where
    /// its `count` of the ispans ends, the open value stretch ended with it,
    /// as the board composes it (`PublishBody::stretch`). A frame naming no
    /// `stretches` spells no row: the whole form's body is unchanged.
    ///
    /// # Errors
    ///
    /// The request's arithmetic comes first, every ispan classed and counted
    /// before anything is read: the ispans within [`MAX_WIRE_ISPANS`] and the
    /// stretches within [`MAX_WIRE_LIST`], each stretch three naturals and
    /// their counts the ispans' — a halt where the list is no array of such
    /// entries, is empty, or its counts do not sum to the ispans; the
    /// positions placed within the body's eight-byte count, and the copied
    /// ones within what a body under the budget can carry — a halt past
    /// each, and for a shot that names no `ispans` or an ispan whose member,
    /// count or I-address does not read, an ispan's count a natural in either
    /// of the wire's spellings ([`natural`]). Then `base` and `base_extent`
    /// are read, both or neither — a halt for a `base_extent` that is no
    /// natural, and for one of the two without the other. Then, where the
    /// shot re-inserts anything of its draft, THE BOARD's TWO RE-INSERT
    /// BUDGETS, asked of the board ([`Composer::reinsert_budgets`], the
    /// shot's first read): a halt where the distinct positions the draft's
    /// ispans name pass the positions budget the board states, and where the
    /// units the board counts them as pass its units budget — each a shot
    /// the board refuses `too_many_values` — and whatever that read itself
    /// answers. Then each origin's values are read back
    /// ([`Composer::read_back`]), keeping the positions the shot copies in,
    /// and the body is built — a halt for a copied position its origin's
    /// arrangement does not hold, and for a body past the budget.
    fn publish_body(&self, frame: &Value, trunk: &str) -> Result<EntryBody, Unattested> {
        let draft = frame["draft"].as_str();
        let draft_trunk = draft.and_then(trunk_text);
        let ispans = frame["ispans"].as_array().ok_or_else(|| fault("the shot names no `ispans`", "a `publish` frame carries its ispans in V-order"))?;
        if ispans.len() > MAX_WIRE_ISPANS {
            return Err(fault(format!("the shot's `ispans` lists {} ispans, past the {MAX_WIRE_ISPANS} one frame may place", ispans.len()), "the board refuses a frame placing more `malformed`, unparsed").into());
        }
        // The stretch list, where the frame names its change: each entry
        // its start, its width and its count of the ispans, the counts the
        // ispans' together. Absent and `null` alike are the whole form.
        let stretches: Vec<(u64, u64, usize)> = match &frame["stretches"] {
            Value::Null => Vec::new(),
            Value::Array(list) => {
                check_wire_list(list, "stretches")?;
                let term = |entry: &Value, name: &str| natural(&entry[name]).ok_or_else(|| fault(format!("a stretch's `{name}` is no natural"), entry.to_string()));
                let listed = list
                    .iter()
                    .map(|entry| Ok((term(entry, "start")?, term(entry, "width")?, usize::try_from(term(entry, "count")?).unwrap_or(usize::MAX))))
                    .collect::<Result<Vec<_>, Halt>>()?;
                if listed.is_empty() || listed.iter().try_fold(0usize, |sum, stretch| sum.checked_add(stretch.2)) != Some(ispans.len()) {
                    return Err(fault(
                        "the shot's `stretches` do not take its ispans",
                        format!("each stretch takes the next `count` entries of `ispans`, and together every one: {} ispans", ispans.len()),
                    )
                    .into());
                }
                listed
            }
            other => return Err(fault("the shot's `stretches` is no list", other.to_string()).into()),
        };
        let (mut placed, mut copied) = (0u64, 0u64);
        // The draft-native ranges, for the distinct count the store holds
        // to its budget: merged once every ispan is read.
        let mut draft_ranges: Vec<IRange<'_>> = Vec::new();
        let mut parts: Vec<ShotPart<'_>> = Vec::with_capacity(ispans.len());
        let mut origins: HashMap<&str, usize> = HashMap::new();
        let mut wants: Vec<Wanted<'_>> = Vec::new();
        for ispan in ispans {
            let origin = member(ispan, "origin")?;
            let i_start = member(ispan, "i_start")?;
            let width = natural(&ispan["width"]).and_then(NonZeroU64::new).ok_or_else(|| fault("an ispan's `width` is not a count of one or more", ispan.to_string()))?;
            placed = placed.checked_add(width.get()).ok_or_else(|| body_refused(PublishRefusal::Unspellable))?;
            let origin_trunk = trunk_text(origin);
            let draft_native = draft.is_some_and(|d| d == origin || draft_trunk.as_deref() == origin_trunk.as_deref());
            if origin_trunk.as_deref() == Some(trunk) || draft_native {
                let range = split_i(i_start)
                    .and_then(|(prefix, first)| IRange::new(prefix, first, width.get()))
                    .ok_or_else(|| fault("a copied ispan's `i_start` is no I-address its width can follow", ispan.to_string()))?;
                // A sum of some of the ispans `placed` sums, so it never
                // passes it.
                copied += width.get();
                if draft_native {
                    draft_ranges.push(range);
                }
                let i = *origins.entry(origin).or_insert_with(|| {
                    wants.push(Wanted::new(origin));
                    wants.len() - 1
                });
                wants[i].want(range);
                parts.push(ShotPart::Copied { origin, range });
            } else {
                parts.push(ShotPart::Window { start: addr(i_start, "ispans[].i_start")?, width });
            }
        }
        // The distinct positions the draft-native ispans name, as the store
        // counts them: the ranges of each prefix merged, each position once
        // however many ispans name it. Held, below, to the budget the board
        // states for them.
        let reinserted = distinct_positions(&mut draft_ranges);
        if copied > MAX_COPIED_POSITIONS {
            return Err(fault(
                format!("the shot copies in {copied} positions, more than a body of {MAX_FRAME_BYTES} bytes can carry"),
                "every value a shot copies in costs its body four bytes at least; the board refuses a longer body",
            )
            .into());
        }
        let base_member = frame["base"].as_str().map(|b| addr(b, "base")).transpose()?;
        // Absent and `null` alike carry no extent, as the board's parse reads
        // them; any other value is a natural or the composer's halt.
        let base_extent = match &frame["base_extent"] {
            Value::Null => None,
            extent => Some(natural(extent).ok_or_else(|| fault("the shot's `base_extent` is no natural", extent.to_string()))?),
        };
        let base = match (&base_member, base_extent) {
            (Some(member), Some(extent)) => Some(ShotBase { member, extent }),
            (None, None) => None,
            _ => return Err(fault("the shot names `base` without `base_extent`, or the reverse", "either both or neither (wire.md §The publish shot)").into()),
        };
        // The re-insert's two budgets are the board's, and so is the count
        // of its units: asked once, of this shot's own members, where the
        // shot re-inserts anything — the first read it costs, ahead of
        // every value's.
        if reinserted > 0 {
            let cost = self.reinsert_budgets(frame)?;
            if reinserted > cost.position_budget {
                return Err(fault(
                    format!("the shot re-inserts {reinserted} distinct values from its draft, past the board's {}", cost.position_budget),
                    "the board refuses such a shot `too_many_values`, by its request's arithmetic",
                )
                .into());
            }
            if cost.units > cost.unit_budget {
                return Err(fault(
                    format!("the shot re-inserts its draft's values as {} units, past the board's {}", cost.units, cost.unit_budget),
                    "a unit is an atom or a whole run of single bytes, two records each; the board refuses such a shot `too_many_values`, by its own count of them",
                )
                .into());
            }
        }
        let mut spent = 0usize;
        let read_backs: Vec<ReadBack<'_>> = wants.into_iter().map(|wanted| self.read_back(wanted, &mut spent)).collect::<Result<_, _>>()?;
        let mut body = PublishBody::within(MAX_FRAME_BYTES, base).map_err(body_refused)?;
        let push = |mut body: PublishBody, part: &ShotPart<'_>| -> Result<PublishBody, Unattested> {
            match part {
                ShotPart::Copied { origin, range } => {
                    let read_back = &read_backs[origins[origin]];
                    for n in range.positions() {
                        let value = read_back.value(range.prefix, n).ok_or_else(|| {
                            fault(
                                format!("the shot copies in {}.{n}, which {origin}'s arrangement does not hold", range.prefix),
                                "a copied ispan's values are read back through its origin's own arrangement; a position outside it cannot be composed",
                            )
                        })?;
                        body = body.push(value).map_err(body_refused)?;
                    }
                    Ok(body)
                }
                ShotPart::Window { start, width } => Ok(body.window(start, *width).map_err(body_refused)?),
            }
        };
        // Stretch by stretch: each stretch's ispans, then its close — the
        // boundary no segment crosses. A frame naming no stretch closes none.
        let mut parts = parts.iter();
        for (start, width, count) in stretches {
            for part in parts.by_ref().take(count) {
                body = push(body, part)?;
            }
            body = body.stretch(start, width).map_err(body_refused)?;
        }
        for part in parts {
            body = push(body, part)?;
        }
        Ok(body.finish())
    }

    /// Asks the board what it holds a shot's re-insert to, and what it
    /// counts this shot's as: ONE `publish_cost` read of `frame`'s own
    /// members, its `id` and `attest` left out (wire.md §Arrangement).
    ///
    /// The answer's `position_budget` and `unit_budget` are the two budgets
    /// the board's store refuses a shot `too_many_values` past, and `units`
    /// its own count of what this shot's draft-native ispans would be staged
    /// as, read off the stored values the shell never sees whole. The
    /// shell keeps no copy of either number: a board that states others is
    /// the board this shot is composed for.
    ///
    /// # Errors
    ///
    /// Returns whatever the read refuses ([`Composer::read`]) — the board's
    /// own verdict on these members, which it parses as it parses the
    /// `publish` — and the composer's halt where the answer is no price.
    fn reinsert_budgets(&self, frame: &Value) -> Result<PublishCost, Unattested> {
        let asked = frames::publish_cost(frame.clone());
        let v = self.read(&asked)?;
        publish_cost(&v).ok_or_else(|| fault("the board's answer to the shot's price is no price", v.to_string()).into())
    }

    /// Returns whether each link of `targets` is retracted already, in order.
    ///
    /// It is the skip the board's plan decides for a `retract` entry, by
    /// the fact the plan decides it by: the link's own state, its
    /// tombstone, which `read_link` serves as `retracted_at`. One
    /// `read_link` list of the targets, a list a wire list's worth: a
    /// target is retracted where its link reads and its `retracted_at`
    /// names a position. Never a search for links of the retraction class
    /// aimed at the target: the board matches a four-set by overlap, so
    /// that search answers a link typed by an ancestor of the class too —
    /// one such link aimed at the node answers it for every link of the
    /// board — and answers nothing for a target whose retraction was itself
    /// retracted, while the plan, reading the tombstone, composes the row
    /// in the first case and none in the second. A target that reads as no
    /// link is not retracted: the plan refuses its entry, and the row
    /// spelled for it is signed over nothing that lands. No target, no
    /// read.
    ///
    /// The read is the client's reader of many addresses (`read_list`): the
    /// board refuses a list whole (`too_many_items`) where its answer would
    /// weigh more than a client reads or its values carry too many spans,
    /// and the client reads no answer past its own cap; a list refused
    /// either way is read again as its two halves, in order, down to a list
    /// of one, whose refusal is the read's.
    ///
    /// # Errors
    ///
    /// Returns whatever a read refuses ([`Composer::read`]), and a halt
    /// where the answer is no list of as many entries as targets asked.
    fn retraction_stands(&self, targets: &[&str]) -> Result<Vec<bool>, Unattested> {
        let mut stands = Vec::with_capacity(targets.len());
        read_list(targets, |list| frames::read_link(list), |frame| self.listed(frame), too_large, |_, entry, _| {
            stands.push(!entry["link"].is_null() && !entry["retracted_at"].is_null());
            true
        })
        .map_err(|fault| Self::list_fault(fault, "the board's answer to a link list is no list of its links"))?;
        Ok(stands)
    }

    /// Makes one read of a list under the session, its answer's entries
    /// read one at a time (`Board::op_list`). The fault is the read's halt,
    /// or `None` at the death signal.
    fn listed(&self, frame: &Value) -> Result<ListAnswer, Option<Halt>> {
        self.board.op_list(Some(self.token), frame).map_err(Some)?.ok_or(None)
    }

    /// Maps the fault of a read of many addresses as the same fault of a
    /// list of one is mapped ([`Composer::document`]): the death signal
    /// [`Unattested::Died`], a halt its member, a rejection the board's
    /// refusal verbatim, and an answer that is no list of its addresses a
    /// halt of the shell's, stated by `no_list`.
    fn list_fault(fault: ListFault<Option<Halt>>, no_list: &str) -> Unattested {
        match fault {
            ListFault::Read(None) => Unattested::Died,
            ListFault::Read(Some(halt)) => halt.into(),
            ListFault::Refused { rejection, answer, .. } => rejection.refused_one(&answer).into(),
            ListFault::Shape { answer, .. } => self::fault(no_list, answer.to_string()).into(),
        }
    }

    /// Returns whether a read-with from `edition` to `set` stands in a
    /// PUBLISHED home the session's account owns — the skip the board's plan
    /// decides for a `read_with` entry at the document form: the rows the
    /// three slots match, each kept where its stored `from` and `to` are
    /// exactly the two unit spans, its home's ω the account's and its home
    /// published.
    ///
    /// **Its reads.** The find, then the hits' values in one `read_link`
    /// list a wire list's worth, then one `doc_metadata` list of the homes
    /// of the hits that stand exactly. A home's entry answers its owner's
    /// seat beside its state — ω of the home's own account, the seat
    /// `effective_owner` of that home answers, both being the one
    /// longest-prefix match over the seats at or above the account the home
    /// lies in — so no read of the owner is made. Where the board refuses a
    /// hit's own read, or a home's entry stands refused in its place, the
    /// lists cannot say what each hit's own reads would, and the hits are
    /// read one at a time ([`Composer::read_with_stands_each`]).
    ///
    /// # Errors
    ///
    /// Returns whatever a read refuses ([`Composer::read`]), and a halt where
    /// the find's list does not read whole: a link left out of it would be
    /// signed for again (SP-14).
    fn read_with_stands(&self, edition: &str, set: &str) -> Result<bool, Unattested> {
        let q = json!({"op": "find_links_ftt", "q": {"home": "any", "from": frames::unit_span(edition), "to": frames::unit_span(set), "ty": frames::unit_span(T_READ_WITH)}});
        let v = self.read(&q)?;
        let hits: Vec<String> = addrs(&v).ok_or_else(|| unread(format!("the list of links reading {edition} with {set}"), &v))?.into_iter().map(str::to_string).collect();
        match self.read_with_stands_listed(&hits, edition, set) {
            Some(stands) => stands,
            None => self.read_with_stands_each(&hits, edition, set),
        }
    }

    /// Decides [`Composer::read_with_stands`] of `hits` by two lists, or
    /// answers `None` where a list cannot stand for each hit's own reads: a
    /// list the board refuses that cannot be read shorter, an answer that
    /// is no list, or a home refused in its place.
    fn read_with_stands_listed(&self, hits: &[String], edition: &str, set: &str) -> Option<Result<bool, Unattested>> {
        let homed: Vec<(&str, &str)> = hits.iter().filter_map(|hit| home_of_link(hit).map(|home| (hit.as_str(), home))).collect();
        let links: Vec<&str> = homed.iter().map(|(hit, _)| *hit).collect();
        // The homes of the hits whose stored ends are exactly the two unit
        // spans, each once, in the hits' order.
        let mut homes: Vec<&str> = Vec::new();
        let exact = |entry: &Value, slot: usize, start: &str| {
            let spans = entry["link"]["slots"][slot].as_array();
            spans.is_some_and(|s| s.len() == 1) && entry["link"]["slots"][slot][0]["start"].as_str() == Some(start)
        };
        let listed = read_list(&links, |list| frames::read_link(list), |frame| self.listed(frame), too_large, |index, entry, _| {
            let home = homed[index].1;
            if exact(entry, 0, edition) && exact(entry, 1, set) && !homes.contains(&home) {
                homes.push(home);
            }
            true
        });
        match listed {
            Ok(()) => {}
            Err(ListFault::Read(fault)) => return Some(Err(Self::list_fault(ListFault::Read(fault), ""))),
            Err(ListFault::Refused { .. } | ListFault::Shape { .. }) => return None,
        }
        // Each home's owner's seat and its state, off the one entry.
        let (mut stands, mut refused) = (false, false);
        let listed = read_list(&homes, |list| frames::doc_metadata(list), |frame| self.listed(frame), too_large, |_, entry, _| {
            match entry["published"].as_bool() {
                Some(published) => stands |= published && entry["owner"].as_str() == Some(self.account),
                None => refused = true,
            }
            true
        });
        match listed {
            Ok(()) if !refused => Some(Ok(stands)),
            Err(ListFault::Read(fault)) => Some(Err(Self::list_fault(ListFault::Read(fault), ""))),
            Ok(()) | Err(ListFault::Refused { .. } | ListFault::Shape { .. }) => None,
        }
    }

    /// Decides [`Composer::read_with_stands`] of `hits` one at a time: each
    /// hit's value, its home's owner and its home's state read by
    /// themselves, in the hits' order, so a refusal is met at the hit it is
    /// of and never ahead of a hit that stands.
    ///
    /// # Errors
    ///
    /// Returns whatever a read refuses ([`Composer::read`]).
    fn read_with_stands_each(&self, hits: &[String], edition: &str, set: &str) -> Result<bool, Unattested> {
        for hit in hits {
            let Some(home) = home_of_link(hit) else { continue };
            let answer = self.read(&frames::read_link(&[hit]))?;
            let link = sole_entry(&answer).cloned().unwrap_or(Value::Null);
            let exact = |slot: usize, start: &str| {
                let spans = link["link"]["slots"][slot].as_array();
                spans.is_some_and(|s| s.len() == 1) && link["link"]["slots"][slot][0]["start"].as_str() == Some(start)
            };
            if !(exact(0, edition) && exact(1, set)) {
                continue;
            }
            let owner = self.read(&frames::effective_owner(home))?;
            if owner["prefix"].as_str() != Some(self.account) {
                continue;
            }
            let answer = self.read(&frames::doc_metadata(&[home]))?;
            let meta = sole_entry(&answer).cloned().unwrap_or(Value::Null);
            if meta["published"].as_bool() == Some(true) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns the deposit rows of a `publish` frame (the link-sets design
    /// §5.7's signed entry), as the board's composer spells them from its
    /// plan: per home in the signed order — the member by tag, then a minted
    /// edition, then every other home in address order — the edition claim
    /// (`claim: true`, at either form: `from` the edition — by tag where
    /// `mint` mints it, by its unit span where `doc` names it, the row then
    /// first in `doc`'s own group — `to` the `draft`; whether the edition
    /// `doc` names holds no member yet is the board's refusal,
    /// `claim_refused`, never the signer's), the copies (`links`, in order: the type slot as stored, each
    /// end as spelled), the retractions (`retract`, in order, each homed in
    /// its target's document) and the read-withs (`read_with`, in order,
    /// each homed in its set, `from` the edition — the trunk, or the tag at
    /// the mint form) and the supersession claims (`supersede`, in order,
    /// each homed in the trunk by address: the supersedes class, `from` the
    /// daughter, `to` the member BY TAG — the one address of the claim no
    /// signer holds before the commit; at the mint form, where no trunk
    /// stands, homed under the edition's tag so the frame signs at all, the
    /// board refusing every such entry at the plan — the merge bridge lane).
    /// The three skips the plan decides are read off the board
    /// ([`Composer::retraction_stands`], [`Composer::read_with_stands`],
    /// [`Composer::claimed_by_own`]) and the skipped entries' rows left out,
    /// so the body signed is the body the board composes — the group the
    /// client's own builder spells for the same request, byte for byte. A
    /// frame carrying no deposit composes no row and makes no read.
    ///
    /// # Errors
    ///
    /// Returns a halt where a list passes [`MAX_WIRE_LIST`], an entry lacks
    /// a member or names what does not parse, or `claim` names no `draft`;
    /// and whatever a read refuses ([`Composer::read`]).
    fn deposit_rows(&self, frame: &Value) -> Result<Vec<OwnedRow>, Unattested> {
        let mints = frame["mint"].as_bool().unwrap_or(false);
        let claims = frame["claim"].as_bool().unwrap_or(false);
        let trunk = frame["doc"].as_str().and_then(trunk_text);
        let empty = Vec::new();
        let list = |name: &str| -> Result<&Vec<Value>, Halt> {
            let list = frame[name].as_array().unwrap_or(&empty);
            check_wire_list(list, name)?;
            Ok(list)
        };
        let mut homes: BTreeMap<OwnedHome, Vec<OwnedRow>> = BTreeMap::new();
        let mut push = |home: OwnedHome, kind, ty, from, to| {
            homes.entry(home.clone()).or_default().push(OwnedRow { home, kind, ty, from, to });
        };
        if claims {
            let draft = addr(member(frame, "draft")?, "draft")?;
            let (home, from) = match (mints, &trunk) {
                (true, _) => (OwnedHome::Edition, OwnedSlot::Stored(vec![OwnedElement::Edition])),
                (false, Some(trunk)) => {
                    let edition = addr(trunk, "doc")?;
                    (OwnedHome::Addr(edition.clone()), OwnedSlot::unit(&edition))
                }
                (false, None) => return Err(fault("the frame carries `claim` and names neither `doc` nor `mint`", "the edition claim is homed in the edition the commit mints or the one `doc` names (wire.md §Arrangement)").into()),
            };
            push(home, DepositKind::EditionClaim, OwnedSlot::unit(&addr(T_EDITION, "edition type")?), from, OwnedSlot::unit(&draft));
        }
        for entry in list("links")? {
            let home = match member(entry, "home")? {
                "member" => OwnedHome::Member,
                "edition" => OwnedHome::Edition,
                text => OwnedHome::Addr(addr(text, "links[].home")?),
            };
            push(home, DepositKind::Copy, deposit_end(&entry["ty"], "links[].ty")?, deposit_end(&entry["from"], "links[].from")?, deposit_end(&entry["to"], "links[].to")?);
        }
        // The targets' states in one read, ahead of their rows.
        let targets: Vec<&str> = list("retract")?
            .iter()
            .map(|target| target.as_str().ok_or_else(|| fault("the frame's `retract` names an entry that is no address", target.to_string())))
            .collect::<Result<_, _>>()?;
        for (target, retracted) in targets.iter().copied().zip(self.retraction_stands(&targets)?) {
            if retracted {
                continue;
            }
            let home = home_of_link(target).ok_or_else(|| fault(format!("the frame's `retract` entry is no link address: `{target}`"), "a link address lies in its home's link subspace, `<home>.0.2.<n>`"))?;
            let home = addr(home, "retract[]")?;
            push(OwnedHome::Addr(home.clone()), DepositKind::Retraction, OwnedSlot::unit(&addr(T_RETRACTION, "retraction type")?), OwnedSlot::unit(&home), OwnedSlot::unit(&addr(target, "retract[]")?));
        }
        for set in list("read_with")? {
            let set = set.as_str().ok_or_else(|| fault("the frame's `read_with` names an entry that is no address", set.to_string()))?;
            if let Some(trunk) = &trunk {
                if self.read_with_stands(trunk, set)? {
                    continue;
                }
            }
            let from = match &trunk {
                Some(trunk) => OwnedSlot::unit(&addr(trunk, "doc")?),
                None => OwnedSlot::Stored(vec![OwnedElement::Edition]),
            };
            push(OwnedHome::Addr(addr(set, "read_with[]")?), DepositKind::ReadWith, OwnedSlot::unit(&addr(T_READ_WITH, "read-with type")?), from, OwnedSlot::unit(&addr(set, "read_with[]")?));
        }
        for daughter in list("supersede")? {
            let daughter = daughter.as_str().ok_or_else(|| fault("the frame's `supersede` names an entry that is no address", daughter.to_string()))?;
            if self.claimed_by_own(daughter)? {
                continue;
            }
            let home = match &trunk {
                Some(trunk) => OwnedHome::Addr(addr(trunk, "doc")?),
                None => OwnedHome::Edition,
            };
            push(home, DepositKind::Supersede, OwnedSlot::unit(&addr(T_SUPERSEDES, "supersedes type")?), OwnedSlot::unit(&addr(daughter, "supersede[]")?), OwnedSlot::Stored(vec![OwnedElement::Member]));
        }
        Ok(homes.into_values().flatten().collect())
    }

    /// Returns whether an ACTIVE claim of the session's account's own names
    /// `daughter` as its `old` — the skip the board's plan decides for a
    /// `supersede` entry, whatever the claim's `new` (wire.md §The publish
    /// shot and head-float, the deposits): `in_claims` at the daughter on
    /// the active view, each claim kept where its home's ω is the account.
    ///
    /// # Errors
    ///
    /// Returns whatever a read refuses ([`Composer::read`]), and a halt where
    /// the claims do not read whole: one left out would be signed for again
    /// (SP-14).
    fn claimed_by_own(&self, daughter: &str) -> Result<bool, Unattested> {
        let v = self.read(&frames::in_claims(daughter))?;
        for claim in claims(&v).ok_or_else(|| unread(format!("the list of claims naming {daughter}"), &v))? {
            if !claim.active {
                continue;
            }
            let owner = self.read(&frames::effective_owner(&claim.home))?;
            if owner["prefix"].as_str() == Some(self.account) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns the frame's `doc` term and body, as its `kind` spells them.
    ///
    /// # Errors
    ///
    /// Returns a halt where the frame lacks a member its kind's grammar names
    /// or names an address the composer cannot spell, and whatever
    /// [`well_known_term`], [`insert_terms`], [`Composer::slot`],
    /// [`Composer::publish_body`] and [`Composer::deposit_rows`] refuse.
    fn doc_term_and_body(&self, kind: CheckedKind, frame: &Value) -> Result<(OwnedDocTerm, EntryBody), Unattested> {
        let one = |text: &str, what: &str| -> Result<OwnedDocTerm, Halt> { Ok(OwnedDocTerm::One(addr(text, what)?)) };
        Ok(match kind {
            CheckedKind::CreateNewDocument => (one(member(frame, "account")?, "account")?, entry_body_empty(ContentFreeOp::CreateNewDocument)),
            CheckedKind::Fork => (one(self.account, "account")?, entry_body_empty(ContentFreeOp::Fork)),
            CheckedKind::Version => (one(self.account, "account")?, entry_body_empty(ContentFreeOp::Version)),
            CheckedKind::CreateWellKnownDocument => (OwnedDocTerm::One(well_known_term(frame)?), entry_body_empty(ContentFreeOp::CreateWellKnownDocument)),
            CheckedKind::Insert => {
                let (trunk, body) = insert_terms(frame)?;
                (OwnedDocTerm::One(trunk), body)
            }
            CheckedKind::MakeLink => {
                let home = member(frame, "home")?;
                let (from, to, ty) = (self.slot(&frame["from"], "from")?, self.slot(&frame["to"], "to")?, self.slot(&frame["ty"], "ty")?);
                let slots = LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) };
                let body = match frame["replaces"].as_str() {
                    None => entry_body_make_link(slots),
                    Some(r) => entry_body_make_link_replacing(slots, &addr(r, "replaces")?),
                };
                (one(home, "home")?, body)
            }
            CheckedKind::Emit => {
                let home = member(frame, "home")?;
                let from = [unit_span(&addr(member(frame, "from")?, "from")?)];
                let to_list = frame["to"].as_array().map(Vec::as_slice).unwrap_or_default();
                check_wire_list(to_list, "to")?;
                let to: Vec<Span> = to_list.iter().map(|a| Ok(unit_span(&addr(a.as_str().unwrap_or(""), "to")?))).collect::<Result<_, Halt>>()?;
                let ty = self.slot(&frame["ty"], "ty")?;
                (one(home, "home")?, entry_body_emit(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) }))
            }
            CheckedKind::Nullify => {
                let home = member(frame, "home")?;
                let from = [unit_span(&addr(home, "home")?)];
                let to = [unit_span(&addr(member(frame, "target")?, "target")?)];
                let ty = [unit_span(&addr(T_RETRACTION, "retraction")?)];
                (one(home, "home")?, entry_body_nullify(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) }))
            }
            CheckedKind::AssertSup => {
                let home = member(frame, "home")?;
                let from = [unit_span(&addr(member(frame, "old")?, "old")?)];
                let to = [unit_span(&addr(member(frame, "new")?, "new")?)];
                let ty = [unit_span(&addr(T_SUPERSEDES, "supersedes")?)];
                (one(home, "home")?, entry_body_assert_sup(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) }))
            }
            CheckedKind::EditLink => {
                let successor = &frame["successor"];
                let (from, to, ty) = (self.slot(&successor["from"], "successor.from")?, self.slot(&successor["to"], "successor.to")?, self.slot(&successor["ty"], "successor.ty")?);
                let original = unit_span(&addr(member(frame, "original")?, "original")?);
                let body = entry_body_edit_link(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) }, &original);
                (OwnedDocTerm::Pair { d_s: addr(member(frame, "d_s")?, "d_s")?, d_a: addr(member(frame, "d_a")?, "d_a")? }, body)
            }
            CheckedKind::Publish => {
                let term = publish_term(frame)?;
                let shot = self.publish_body(frame, &term)?;
                let rows = self.deposit_rows(frame)?;
                let rows: Vec<DepositRow<'_>> = rows.iter().map(OwnedRow::borrow).collect();
                (one(&term, "doc")?, entry_body_publication(shot, &rows))
            }
        })
    }

    /// Attaches the attest for `frame`, signed by the session's key.
    ///
    /// Its entry frame is composed, signed by the session's key and attached
    /// as the frame's `attest`.
    ///
    /// # Errors
    ///
    /// Returns [`Unattested::Died`] where a read the composer made met the
    /// session's death signal, and [`Unattested::Refused`] for a frame it
    /// cannot compose ([`Composer::read`], [`Composer::doc_term_and_body`])
    /// or whose session's account is no address.
    ///
    /// # Panics
    ///
    /// Panics where its precondition, the caller's, is broken — discharged
    /// by `SessionEntry::attest` through [`wants_attest`]: the frame's op one
    /// of the eleven kinds, no `attest` riding it; a frame outside it is a bug of
    /// this crate's, and `attach` panics naming the obligation.
    pub fn attach(&self, frame: &mut Value) -> Result<(), Unattested> {
        let kind = wanted_kind(frame).expect("Composer::attach's precondition: wants_attest admitted the frame");
        let (doc_term, body) = self.doc_term_and_body(kind, frame)?;
        let account = addr(self.account, "account")?;
        let alg = self.signer.public_key().alg();
        let bytes = entry_frame(alg, self.board_term, &account, doc_term.as_doc_term(), &body);
        frame["attest"] = json!({"alg": alg, "sig": sig_hex(&self.signer.sign(&bytes))});
        Ok(())
    }
}

/// Returns a `create_well_known_document` frame's `doc` term: the slot
/// document's own address.
///
/// It is `<account>.0.<slot>`, the frame's `account` then `.0.` and its
/// `slot` — the document the creation makes, as the board composes the term
/// it verifies (wire.md §Credential refusals, the creation's cell): the
/// address is a function of the request, so it is signed before the commit,
/// and a frame signed for one slot verifies at no other. The term is the
/// same at every slot, the mailbox's among them, where the board drops the
/// attest unread.
///
/// # Errors
///
/// Returns a halt where the frame carries no `account`, where its `slot` is
/// no well-known slot's number (`skep-client`'s `WELL_KNOWN_SLOTS`, which
/// its suite holds equal to the namespace's four) — a frame the board
/// refuses at its parse whatever it carries — or where the two spell no
/// address.
fn well_known_term(frame: &Value) -> Result<Address, Halt> {
    let account = member(frame, "account")?;
    let slot = frame["slot"]
        .as_u64()
        .filter(|slot| WELL_KNOWN_SLOTS.contains(slot))
        .ok_or_else(|| fault("the frame's `slot` names no well-known slot", "a well-known creation names its slot by number: 2 the mailbox, 3 the bio, 4 the link page, 5 the policy document (wire.md §Namespace)"))?;
    addr(&well_known_of(account, slot), "account")
}

/// Returns a `publish` frame's `doc` term (the link-sets design §5.7): the
/// trunk of `doc` at the document form, the `account` at the mint form —
/// `mint: true` with `account` and no `doc`. `claim` rides either form
/// (skep #692) and is no part of the term: whether the edition `doc` names
/// may take the claim — it holds no member yet — is the board's refusal,
/// `claim_refused`, never the signer's.
///
/// # Errors
///
/// Returns a halt where the frame is of neither form — `doc` beside `mint`,
/// `account` without it, neither member — or where its `doc` has no trunk.
fn publish_term(frame: &Value) -> Result<String, Halt> {
    let mint = frame["mint"].as_bool().unwrap_or(false);
    match (frame["doc"].as_str(), frame["account"].as_str(), mint) {
        (Some(doc), None, false) => trunk_text(doc).ok_or_else(|| fault(format!("the frame's `doc` has no trunk: `{doc}`"), "a publish's doc term is the document's trunk")),
        (None, Some(account), true) => Ok(account.to_string()),
        _ => Err(fault("the frame names neither `doc` alone nor `account` with `mint`", "a publish is the document form or the mint form (wire.md §Arrangement)")),
    }
}

/// The home of a deposit's rows, as the signed entry orders homes: the
/// member by tag, then the edition, then every address in address order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum OwnedHome {
    Member,
    Edition,
    Addr(Address),
}

/// One element of a deposit's slot row, owned ahead of the builder's borrow.
#[derive(Debug, Clone)]
enum OwnedElement {
    Span(Span),
    Member,
    Edition,
}

/// One slot of a deposit's rows, owned: as stored, or the member positions.
#[derive(Debug, Clone)]
enum OwnedSlot {
    Stored(Vec<OwnedElement>),
    Member(Vec<MemberPositions>),
}

/// One deposit's rows, owned — [`DepositRow`]'s owning twin.
#[derive(Debug, Clone)]
struct OwnedRow {
    home: OwnedHome,
    kind: DepositKind,
    ty: OwnedSlot,
    from: OwnedSlot,
    to: OwnedSlot,
}

impl OwnedSlot {
    fn unit(a: &Address) -> OwnedSlot {
        OwnedSlot::Stored(vec![OwnedElement::Span(unit_span(a))])
    }

    fn borrow(&self) -> DepositSlot<'_> {
        match self {
            OwnedSlot::Stored(elements) => DepositSlot::Stored(
                elements
                    .iter()
                    .map(|e| match e {
                        OwnedElement::Span(s) => SlotElement::Span(s),
                        OwnedElement::Member => SlotElement::Member,
                        OwnedElement::Edition => SlotElement::Edition,
                    })
                    .collect(),
            ),
            OwnedSlot::Member(spans) => DepositSlot::MemberPositions(spans.clone()),
        }
    }
}

impl OwnedRow {
    fn borrow(&self) -> DepositRow<'_> {
        let home = match &self.home {
            OwnedHome::Member => DepositHome::Member,
            OwnedHome::Edition => DepositHome::Edition,
            OwnedHome::Addr(a) => DepositHome::Address(a),
        };
        DepositRow { home, kind: self.kind, ty: self.ty.borrow(), from: self.from.borrow(), to: self.to.borrow() }
    }
}

/// Returns one end of a `links` entry as the body spells it: the address
/// form's elements — a tag as the tag, an address as its unit span — the
/// I-span form's spans verbatim, the member-position form's row as spelled
/// — an I-span's width and a member span's ordinal and width each a natural
/// in either of the wire's spellings ([`natural`]).
///
/// # Errors
///
/// Returns a halt where the end is of no form, or an element does not read.
fn deposit_end(end: &Value, what: &str) -> Result<OwnedSlot, Halt> {
    if let Some(addrs) = end["addrs"].as_array() {
        check_wire_list(addrs, what)?;
        let elements = addrs
            .iter()
            .map(|a| match a.as_str() {
                Some("member") => Ok(OwnedElement::Member),
                Some("edition") => Ok(OwnedElement::Edition),
                Some(text) => Ok(OwnedElement::Span(unit_span(&addr(text, what)?))),
                None => Err(fault(format!("the frame's `{what}` names an element that is no address"), a.to_string())),
            })
            .collect::<Result<Vec<_>, Halt>>()?;
        return Ok(OwnedSlot::Stored(elements));
    }
    if let Some(spans) = end["spans"].as_array() {
        check_wire_list(spans, what)?;
        let elements = spans.iter().map(|s| Ok(OwnedElement::Span(iextent(s, what)?))).collect::<Result<Vec<_>, Halt>>()?;
        return Ok(OwnedSlot::Stored(elements));
    }
    if let Some(positions) = end["member"].as_array() {
        check_wire_list(positions, what)?;
        let rows = positions
            .iter()
            .map(|p| {
                let number = |k: &str| natural(&p[k]).ok_or_else(|| fault(format!("the frame's `{what}` member span names no natural `{k}`"), p.to_string()));
                Ok(MemberPositions { ordinal: number("ordinal")?, width: number("width")? })
            })
            .collect::<Result<Vec<_>, Halt>>()?;
        assert_canonical_member_end(&rows, what)?;
        return Ok(OwnedSlot::Member(rows));
    }
    Err(fault(format!("the frame's `{what}` end is of no form"), "an end is `{\"addrs\": […]}`, `{\"spans\": […]}` or `{\"member\": […]}` (wire.md §Arrangement, `publish`)"))
}

/// Asserts that a member-position end is CANONICAL before it is signed.
///
/// The form names "the lowest positions holding each value, consecutive
/// positions merged" (`tools.json`, `publish`; the link-sets design §5.7):
/// every span from a position of at least one, of a width of at least one,
/// each after the one before it and not adjacent to it — two spans that
/// touch would be one span merged. A row another spelling of the same
/// positions carries is not the row the board composes for the copy it
/// deposits, so the signature would not verify; the entry is refused here,
/// before the signing, naming it. The check reads the row and changes no
/// byte of any body.
///
/// # Errors
///
/// Returns a halt naming the entry (`what`) and the span that breaks the
/// form.
fn assert_canonical_member_end(rows: &[MemberPositions], what: &str) -> Result<(), Halt> {
    let mut reach: Option<u64> = None;
    for span in rows {
        let broken = |why: &str| {
            fault(
                format!("the frame's `{what}` member-position end is not canonical: the span at ordinal {} of width {} {why}", span.ordinal, span.width),
                "a member-position end names the lowest member positions holding each value, consecutive positions merged (tools.json, `publish`), so the signer's row is the board's",
            )
        };
        if span.ordinal == 0 {
            return Err(broken("starts before the member's first position"));
        }
        if span.width == 0 {
            return Err(broken("holds no position"));
        }
        if let Some(reach) = reach {
            if span.ordinal < reach {
                return Err(broken("overlaps or precedes the span before it"));
            }
            if span.ordinal == reach {
                return Err(broken("is adjacent to the span before it, and would be one span merged"));
            }
        }
        reach = Some(span.ordinal.checked_add(span.width).ok_or_else(|| broken("reaches past every member position"))?);
    }
    Ok(())
}

/// Returns the document a link address is homed in: the text before its
/// `.0.2.`.
fn home_of_link(link: &str) -> Option<&str> {
    link.rfind(".0.2.").map(|idx| &link[..idx])
}

/// The read-with type and the edition-claim type, as the board spells them.
const T_READ_WITH: &str = "1.1.0.1.0.1.0.3.71";
const T_EDITION: &str = "1.1.0.1.0.1.0.3.14";

/// Returns the halt where map and delivery disagree with an origin's extent.
fn disagree(origin: &str, how: &str) -> Halt {
    fault(format!("{origin}'s arrangement {how}"), "an origin's image and its delivery each cover its extent, position for position")
}

/// Returns a V-spec's span as `(from, width)` over the content subspace.
///
/// Its `start` is `1.<ordinal>` and its `width` `0.<count>`.
fn v_spec(span: &Value) -> Option<(u64, u64)> {
    let start = span["start"].as_str()?.strip_prefix("1.")?.parse().ok()?;
    let width = span["width"].as_str()?.strip_prefix("0.")?.parse().ok()?;
    Some((start, width))
}

#[cfg(test)]
mod tests;
