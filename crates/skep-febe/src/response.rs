//! The marshaled [`Response`], consolidated by shape.
//!
//! Every acknowledged write carries a committed `Seq` and every read answer
//! the snapshot `Seq` (ASN-0134 A1/A2/V1), while a rejection carries neither.

use std::collections::BTreeSet;

use skep_address::{Address, Nat, SpanSet, Tumbler};
use skep_arrangement::{Marker, Ispan, ShotTerms};
use skep_content::Val;
use skep_discovery::{Cursor, GoOn, LinkRow, LinkValueRow, OrphanReport, SupClaim, Window};
use skep_kernel::Seq;
use skep_links::{Endset, Invalid, Link, ReadPrice};
use skep_namespace::PrincipalId;
use skep_retrieval::{CompareGoOn, CompareReport, Deletions, Delivery, DeliveryItem, LineNumbers};

use crate::reject::Rejection;

/// One stretch of the read by identity's answer (AUTH-6.38–6.40).
///
/// It is an item of [`Response::IDelivery`]: `width` consecutive
/// I-positions from `at`, of one span of the request, and what M4 holds at
/// them ([`IValue`]) — a maximal stretch of single-byte values, one
/// composite value, or a stretch of positions that hold none. The address
/// of position `k` of the item is `at` with `k` added to its last
/// component, so a reader that wants one position's address or value
/// takes it by arithmetic. Its own shape and not M6's [`DeliveryItem`]:
/// that one names no content position's address — only a link position's
/// `Ref` carries one — and has no absent arm, its positions being the
/// arrangement's, where these are the request's. A value, with the
/// response's derives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IItem {
    /// The first I-address of the stretch.
    pub at: Address,
    /// How many positions the stretch holds: at least one, and exactly one
    /// for a composite value.
    pub width: Nat,
    /// What the positions hold.
    pub value: IValue,
}

/// What the positions of one [`IItem`] hold, as M4 holds them.
///
/// The read by identity answers at the granularity RETRIEVEV's delivery
/// does: single-byte values that follow one another are one item, whichever
/// stored entries hold them, a composite value is an item of its own, and
/// so is a stretch of positions holding nothing. `Debug` renders a value by
/// its byte length, as M4's `Val` does, never a byte.
#[derive(Clone, PartialEq, Eq)]
pub enum IValue {
    /// A maximal stretch of single-byte values: `bytes[k]` is the value at
    /// the item's `at ⊕ k`, an entry's own byte or a byte inside a stored
    /// stretch. As many bytes as the item is wide.
    Bytes(Vec<u8>),
    /// One composite value, at the item's one position: any value that is
    /// not a single byte.
    Atom(Val),
    /// One composite value, at the item's one position, given by its length:
    /// it is longer than the longest the request wants
    /// ([`Op::RetrieveI`](crate::Op::RetrieveI)).
    LongValue {
        /// The value's length, in bytes.
        bytes: u64,
    },
    /// No value at any position of the item: positions the document never
    /// minted, or link positions, M4 holding content-subspace elements
    /// alone.
    Absent,
}

/// Renders `Bytes(3 bytes)`, `Atom(5 bytes)`, `LongValue(5 bytes)` or
/// `Absent`: the kind and the length, never a byte.
impl std::fmt::Debug for IValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IValue::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            IValue::Atom(value) => write!(f, "Atom({} bytes)", value.len()),
            IValue::LongValue { bytes } => write!(f, "LongValue({bytes} bytes)"),
            IValue::Absent => f.write_str("Absent"),
        }
    }
}

/// One row of the audit-view edition-claim lookup (PUB-8.46).
///
/// It is a link of the edition-claim class whose `to` slot overlaps the
/// target's subtree, unsuperseded, with its retraction stated rather than
/// hidden — the client's PUB-3.19 admission test runs over the `home` this
/// row carries (one `doc_metadata` read of it), and nowhere in the engine.
///
/// Overlap is wider than denotation, so a row is no promise that `to` names
/// the target: asking about a document yields the claims on it and on its
/// versions, and a `to` slot spanning the subtree may denote no address in
/// it at all. `to` is the endset as deposited, which is what lets a client
/// tell those cases apart for itself.
///
/// `active` is M7's active-view membership: `false` names a claim the home
/// has nullified (retracted), which the audit view still lists (PUB-8.46,
/// PUB-6.32).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EditionClaim {
    /// The claim link's address.
    pub claim: Address,
    /// The link's home document — the edition.
    pub home: Address,
    /// The `to` endset, as deposited.
    ///
    /// It overlaps the target's subtree and need not denote the target.
    pub to: Endset,
    /// `true` unless the home has nullified the claim (the retraction).
    pub active: bool,
}

/// A document's birth version: the opening member `D.1` of its version chain.
///
/// It comes with the extent PUB-3.19's edition test images over (PUB-8.12).
/// One value rather than two fields, because the two are one fact: a document
/// whose chain has no member has neither, and a document with one has both.
/// `extent` is that member's birth content (PUB-3.19 as RES-276 reads it;
/// R2-kickoff D2): the content it was minted with, the leading ispans of its
/// arrangement, which a deposit never grows. It is not the member's arranged
/// content count — a birth version is the head until a second member exists,
/// and a head's arrangement takes every declared deposit (PUB-2.66) — so it
/// is served frozen at the mint, the same at every later position, and is
/// the birth extent a client measures an edition against, with nothing to
/// subtract.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BirthVersion {
    /// The chain's opening member, `D.1`.
    pub addr: Address,
    /// The content count that member was born with; a deposit is no part of it.
    pub extent: Nat,
}

/// One row of the any-principal discovery read (PUB-8.47; RES-224).
///
/// It is a covered content prefix and the issuers whose live universal grants
/// cover it, each an address, as a client is served it. Owned rather than
/// borrowed, because an answer outlives the snapshot it was read from.
///
/// M10 builds one only by narrowing what the world's index holds by the
/// compare [`Op::UniversalGrants`] states, so every issuer listed ω-owns
/// the prefix beside it, and the set a client is handed is the set the
/// fold's `grant_exists` answers from (RES-231, RES-264, RES-273, RES-298).
/// Rows come in prefix order. `issuers` is a set — address order and no
/// repeat are its type's — which the codec renders as the list RES-224's
/// shape rules: one row per content prefix with the issuers who granted it.
/// It holds exactly one, the prefix's owner (PUB-2082).
///
/// [`Op::UniversalGrants`]: crate::Op::UniversalGrants
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UniversalGrant {
    /// The covered content prefix — a document or an account address.
    pub prefix: Address,
    /// The issuing accounts, each ω-owning `prefix`.
    ///
    /// They are a set, so it iterates in address order and holds no issuer
    /// twice.
    pub issuers: BTreeSet<Address>,
}

/// One grant that an account wrote, as [`Op::IssuedGrants`] answers it
/// (PUB-3048).
///
/// It says what the record says and what the board makes of it, and of the
/// document it names nothing but the address (PUB-3049): a guest who reads the
/// record learns as much.
///
/// [`Op::IssuedGrants`]: crate::Op::IssuedGrants
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedGrant {
    /// The grant's own address, which a withdrawal of it names.
    pub at: Address,
    /// The document or the account that it names.
    pub prefix: Address,
    /// Where that is wider than the issuer's own account, that account: the
    /// documents the grant opens are those the issuer owns, and no others
    /// (PUB-2081). `None` where the two do not differ.
    pub opens: Option<Address>,
    /// Its one reader; `None` for every principal.
    pub grantee: Option<Address>,
    /// The withdrawal that it was written over; `None` where it names none.
    pub replaces: Option<Address>,
    /// What the board makes of it.
    pub state: IssuedState,
}

/// What the board makes of one grant that an account wrote (PUB-1289).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssuedState {
    /// It stands: its reader reads what it opens.
    Stands,
    /// It stood, and the withdrawal at `by` ended it: the first one that named
    /// it, the only one that counts.
    TakenBack {
        /// The withdrawal's address.
        by: Address,
    },
    /// It opens nothing, so there is nothing of it to take back: the state it
    /// names was not its key's (PUB-1270), or its issuer owns nothing of what
    /// it names (PUB-1236), and may have owned it once, before an account was
    /// seated there.
    CountsForNothing,
}

/// When a minted address's position committed: the daemon's testimony.
///
/// It rides the two reads that answer an address's age beside the position
/// the world keeps for it — each [`LinkRead`]'s and each
/// [`DocumentMetadata`]'s `time` — and it is the transport's to fill
/// ([`Response::mint_mut`]): M10 answers the position off the world, and the
/// daemon that holds the change feed and reads the time document adds the
/// clock, since a timestamp is transport metadata and never substrate state
/// (wire.md §The change feed). `millis` is unix milliseconds; `source` says
/// which testimony it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MintTime {
    /// The commit's wall-clock unix milliseconds.
    pub millis: u64,
    /// Where the reading came from.
    pub source: TimeSource,
}

/// Which testimony a [`MintTime`] is: the feed's line, or the hour record.
///
/// The wire spells it as `time_from`: `"feed"` where the change feed holds
/// the position's own line, exact to the minute; `"anchor"` where it does
/// not and the newest hourly `skep-time` record at or below the position
/// answers instead, exact to the hour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeSource {
    /// The change feed's recorded `time` for the position itself.
    Feed,
    /// The newest hourly time record at or below the position.
    Anchor,
}

/// One address of a `read_link` list, answered in its place: Σ.L(a)
/// verbatim (`None` = ⊥), with the link's age and its state.
///
/// It is an entry of [`Response::LinkValue`], the answer a read of the one
/// address answers. `at` is the position of the commit that minted the link,
/// kept in the world by M3's position map and answered where the link is —
/// `None` where the link reads as absent (never deposited, or homed where
/// the caller may not read, PUB-6.6, the two indistinguishable), and where a
/// build before the map minted it. `time` is the transport's testimony of
/// when that position committed ([`MintTime`]), filled through
/// [`Response::mint_mut`] and `None` until it is, or where no testimony
/// holds a reading.
///
/// `retracted_at` is the link's state: the position of its earliest
/// retraction, across every home that retracted it, and `None` for an
/// active link — the store's own tombstone read by the link's address (M8's
/// `retracted_at_on`), which is what the board's plan decides "already
/// retracted" by, so a reader asks it of this member and never of a search
/// for links of the retraction type. It is `None` wherever `link` is: the
/// home rule is asked of the link first and the state is read only for a
/// link that reader may read, so an entry for a retracted link homed where
/// the caller may not read is an absent address's in every member, and the
/// member says nothing a link's presence would (PUB-6.6). The position
/// crosses whatever home the retraction sits in; the retraction record's
/// address, its home and its bytes never do (PUB-6.47). It is a position
/// and is never dated: the transport's testimony is of `at` alone. `None`
/// too where a build before the position map minted every retraction of
/// the link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRead {
    /// The link at the address, `None` where none reads there.
    pub link: Option<Link>,
    /// The position of the commit that minted the link.
    pub at: Option<Seq>,
    /// The transport's testimony of when `at` committed.
    pub time: Option<MintTime>,
    /// The position of the link's earliest retraction; `None` where it is
    /// active, and wherever `link` is `None`.
    pub retracted_at: Option<Seq>,
}

// ── what an answer weighs ──
//
// M10 holds four answers to a budget in BYTES: a `read_link` list, a page of
// links' values, and the two deliveries, RETRIEVEV's and RETRIEVEI's. It
// fixes no byte format (the codec seam), so it counts an answer's WEIGHT: the
// text M1 writes its tumblers in — the one rendering a tumbler has, which a
// codec spells verbatim — a frame a span, a slot, an entry, an item and an
// answer, the most a transport may spend around that text, and a delivery's
// values at the most a transport may spend on a byte of one.
// `Response::weight` states the rule and what the transport owes it.

/// The frame of one span: the bytes a transport may spend rendering a span
/// beside its two tumblers' text, the separator after it among them.
const SPAN_FRAME: usize = 24;

/// The frame of one slot: its brackets and the separator after it.
const SLOT_FRAME: usize = 3;

/// The frame of one entry of a link list: its members' names and
/// punctuation, the three numbers it carries at their longest — the two
/// positions and the time the transport fills later — the time's source,
/// the link's own brackets, and the separator after the entry.
const ENTRY_FRAME: usize = 136;

/// The frame of one row of a page of links' values, beside its address's
/// text: its members' names and punctuation, its position at its longest,
/// the link's own brackets, and the separator after the row.
const ROW_FRAME: usize = 56;

/// The most a transport may spend on one byte of a composite value: hex
/// spells any byte in two characters, and a codec that spells a value as text
/// does so only where that is no longer (ENG-2341, DAEMON-1246).
const VALUE_BYTE: usize = 2;

/// The most a transport may spend on one byte of a run of single-byte values:
/// text's longest escape, `\u00XX`.
const RUN_BYTE: usize = 6;

/// The frame of a run of single-byte values: its kind and its punctuation.
const RUN_FRAME: usize = 14;

/// The frame of one composite value, in the longer-named of its two forms.
const VALUE_FRAME: usize = 15;

/// The frame of a value given by its length, beside the length's own digits:
/// its kind, its two members' names, and its width, which is one position.
const LONG_VALUE_FRAME: usize = 37;

/// The frame of a link position, beside its address's text.
const REF_FRAME: usize = 10;

/// The frame of a withheld ispan, beside its origin's text and its width's
/// digits: the mark it is, whatever it stands for (ENG-2475).
const WITHHELD_FRAME: usize = 37;

/// The separator after one item of a delivery by position.
const ITEM_SEPARATOR: usize = 1;

/// The frame of one item of a delivery by identity, beside its address's
/// text, its width's digits and its value: its three members' names and
/// punctuation, and the separator after the item.
const I_ITEM_FRAME: usize = 30;

/// The frame of one row of an account's grants: its seven members' names, a
/// state at its longest, the marks around six addresses, each of them counted
/// whether or not the row gives it, and the separator.
const ISSUED_ROW_FRAME: usize = 144;

/// The frame of one row of what is shared with every account: its two members'
/// names, the list around its one issuer, the marks around both addresses, and
/// the separator.
const UNIVERSAL_ROW_FRAME: usize = 32;

/// What stands for no value in an item of a delivery by identity: `null`.
const ABSENT_FRAME: usize = 4;

/// The frame of one answer: its envelope — the response's name, its
/// position, a page's cursor aside from the address it spells and its
/// terminal flag — and the head a transport sends before the body.
const ANSWER_FRAME: usize = 1024;

/// Returns the bytes M1 writes `t` in: each component in decimal, a dot
/// between two.
///
/// It is the length of `t`'s `Display`, counted off the components and
/// built nowhere.
fn text_bytes(t: &Tumbler) -> usize {
    t.iter().map(natural_bytes).sum::<usize>() + t.len() - 1
}

/// Returns how many decimal digits `n` is written in.
///
/// A number past a machine word is measured by its logarithm, off its two
/// highest words and the count of those below. To write it out takes a quarter
/// of a millisecond at 4,096 digits, and an address may have 256 such numbers.
/// The logarithm is right to far more than the sixth place at any length that a
/// request can carry, so where it is that near a whole one, as just before and
/// at a power of ten, the number is held against that power.
fn natural_bytes(n: &Nat) -> usize {
    const WORD: f64 = 18_446_744_073_709_551_616.0; // 2^64
    let mut words = n.iter_u64_digits();
    let below = words.len().saturating_sub(2);
    let (Some(high), Some(low)) = (words.next_back(), words.next_back()) else {
        return number_bytes(u64::try_from(n).expect("a number of one word at the most"));
    };
    let tens = (high as f64 + low as f64 / WORD).log10() + (below + 1) as f64 * WORD.log10();
    let whole = tens.round();
    if (tens - whole).abs() > 1e-6 {
        return tens as usize + 1;
    }
    let power = Nat::from(10u32).pow(whole as u32);
    whole as usize + usize::from(*n >= power)
}

/// Returns how many decimal digits `n` is written in.
fn number_bytes(n: u64) -> usize {
    n.checked_ilog10().map_or(1, |tens| tens as usize + 1)
}

/// What one item of a delivery weighs: a fixed part, and the single-byte
/// positions beside it that a budget may let by one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ItemWeight {
    /// What the item weighs whatever its positions, or whole where it has
    /// none a budget can part.
    fixed: usize,
    /// How many single-byte values the item is a run of, each at
    /// [`RUN_BYTE`]; 0 for an item that is no run.
    run: usize,
}

impl ItemWeight {
    fn whole(fixed: usize) -> ItemWeight {
        ItemWeight { fixed, run: 0 }
    }

    fn run(bytes: usize) -> ItemWeight {
        ItemWeight { fixed: RUN_FRAME, run: bytes }
    }

    /// Returns a stored value's weight whole: a single byte's as the run it
    /// is one of, and a composite's.
    fn value(bytes: usize) -> ItemWeight {
        if bytes == 1 {
            ItemWeight::run(1)
        } else {
            ItemWeight::whole(VALUE_FRAME + VALUE_BYTE * bytes)
        }
    }

    fn long_value(bytes: u64) -> ItemWeight {
        ItemWeight::whole(LONG_VALUE_FRAME + number_bytes(bytes))
    }

    /// Returns the weight with `more` added to its fixed part.
    fn beside(self, more: usize) -> ItemWeight {
        ItemWeight { fixed: self.fixed + more, ..self }
    }

    fn total(self) -> usize {
        self.fixed + RUN_BYTE * self.run
    }
}

/// Returns what an item of a delivery by position weighs.
///
/// A run is weighed as each stored piece of it is read, a frame a piece,
/// where a transport may join the pieces and spend one frame on them all.
pub(crate) fn delivery_item_weight(item: &DeliveryItem) -> ItemWeight {
    match item {
        DeliveryItem::Content(value) => ItemWeight::value(value.len()),
        DeliveryItem::Bytes(run) => ItemWeight::run(run.len()),
        DeliveryItem::Ref(link) => ItemWeight::whole(REF_FRAME + text_bytes(link.tumbler())),
        DeliveryItem::Withheld { origin, width } => {
            ItemWeight::whole(WITHHELD_FRAME + text_bytes(origin.tumbler()) + natural_bytes(width))
        }
        DeliveryItem::LongValue { bytes } => ItemWeight::long_value(*bytes),
    }
    .beside(ITEM_SEPARATOR)
}

/// Returns what an item of a delivery by identity weighs.
pub(crate) fn i_item_weight(item: &IItem) -> ItemWeight {
    match &item.value {
        IValue::Bytes(run) => ItemWeight::run(run.len()),
        IValue::Atom(value) => ItemWeight::value(value.len()),
        IValue::LongValue { bytes } => ItemWeight::long_value(*bytes),
        IValue::Absent => ItemWeight::whole(ABSENT_FRAME),
    }
    .beside(I_ITEM_FRAME + text_bytes(item.at.tumbler()) + natural_bytes(&item.width))
}

/// What a delivery may still weigh, as its items are admitted (ENG-2340).
///
/// It is the answer's budget, [`Response::MAX_ANSWER_BYTES`], counted as
/// [`Response::weight`] counts a delivery. The two deliveries ask it of each
/// item before they keep it.
#[derive(Debug)]
pub(crate) struct DeliveryBudget {
    /// The answer's frame and the items admitted so far.
    weight: usize,
    /// Whether an item was admitted.
    begun: bool,
}

impl DeliveryBudget {
    /// Returns the budget of a delivery with no item yet.
    pub(crate) fn new() -> DeliveryBudget {
        DeliveryBudget { weight: ANSWER_FRAME, begun: false }
    }

    /// Admits an item, counting it, or refuses it and counts nothing.
    ///
    /// The delivery's first position is let in whatever it weighs
    /// (ENG-2474), so a reader that asks for less and less ends; what it ends
    /// at, it can read. Past that, an item that would take the delivery past
    /// the budget is refused.
    ///
    /// # Errors
    ///
    /// How many of the item's positions, from its first, still fit: of a run,
    /// as many bytes as the budget has room for; of any other item, none.
    pub(crate) fn admit(&mut self, item: ItemWeight) -> Result<(), u64> {
        let with_item = self.weight.saturating_add(item.total());
        let first = !self.begun;
        if with_item > Response::MAX_ANSWER_BYTES && !(first && item.run <= 1) {
            let room = Response::MAX_ANSWER_BYTES.saturating_sub(self.weight.saturating_add(item.fixed)) / RUN_BYTE;
            return Err(room.min(item.run).max(usize::from(first)) as u64);
        }
        (self.weight, self.begun) = (with_item, true);
        Ok(())
    }
}

/// Returns what a link's value weighs: a frame a slot, and a span its frame
/// and its two tumblers' text.
fn link_weight(link: &Link) -> usize {
    link.slots()
        .map(|slot| SLOT_FRAME + slot.spans().map(|span| SPAN_FRAME + text_bytes(span.start()) + text_bytes(span.width())).sum::<usize>())
        .sum()
}

/// Returns what one row of a page of links' values weighs: its frame, its
/// address's text and its link's value.
pub(crate) fn row_weight(row: &LinkValueRow) -> usize {
    ROW_FRAME + text_bytes(row.a.tumbler()) + link_weight(&row.link)
}

/// Returns what a page's cursor adds to the answer's weight: the text of
/// the address it spells, none where it names none.
pub(crate) fn cursor_weight(next: Option<&Address>) -> usize {
    next.map_or(0, |a| text_bytes(a.tumbler()))
}

/// Returns what one row of an account's grants weighs: its frame, and the text
/// of each address it gives.
pub(crate) fn issued_row_weight(row: &IssuedGrant) -> usize {
    let IssuedGrant { at, prefix, opens, grantee, replaces, state } = row;
    let by = if let IssuedState::TakenBack { by } = state { Some(by) } else { None };
    ISSUED_ROW_FRAME + [Some(at), Some(prefix), opens.as_ref(), grantee.as_ref(), replaces.as_ref(), by].into_iter().map(cursor_weight).sum::<usize>()
}

/// Returns what one row of what is shared with every account weighs: its
/// frame, the text of its prefix, `prefix` bytes long, and that of each of its
/// issuers.
pub(crate) fn universal_row_weight<'a>(prefix: usize, issuers: impl IntoIterator<Item = &'a Address>) -> usize {
    UNIVERSAL_ROW_FRAME + prefix + issuers.into_iter().map(|issuer| cursor_weight(Some(issuer))).sum::<usize>()
}

impl LinkRead {
    /// Returns what this entry weighs in the answer that carries it
    /// ([`Response::weight`]): its frame, and its link's value where it
    /// holds one.
    pub fn weight(&self) -> usize {
        ENTRY_FRAME + self.link.as_ref().map_or(0, link_weight)
    }
}

/// One document of a `doc_metadata` list, answered in its place (PUB-8.12):
/// publication state, shot terms and fork source.
///
/// It is an entry of [`Response::DocMetadata`] that was read, the answer a
/// read of the one address answers. It carries the publication state a
/// client's own admission tests need, and — per signed-ops D25 — the shot
/// terms a verifier of a member's entry signature needs. `doc` is the trunk
/// document the argument projects to (a version member names its document's
/// state); `owner` is M3's effective owner account, carried rather than
/// recomputed client-side because ω is the store's word (`None` is
/// unreachable for a registered document and stands only so the shape never
/// invents an account); `birth` is the [`BirthVersion`] of a document whose
/// chain has a member, absent for one with none; `head` is the newest member
/// of that same chain — the trunk head a reader of the bare document floats
/// to (PUB-2.49, PUB-2.53; M5's `trunk_head`), read off M3's frontier at one
/// lookup — answered for the trunk whichever address of the document is
/// named, a version member and a daughter under one among them, and absent
/// while the trunk's chain has no member, as it is for every private
/// document; a client that wants a document's newest version reads it here
/// and probes no member for it; `terms` are the
/// [`ShotTerms`] of the address named — the count the shot that minted that
/// member placed, the base its request named, the base extent its copy
/// took, the stretches of that base its ispans replaced (none for a shot
/// that sent its whole arrangement) and the depth of the member's chain of
/// bases — answered for a version member the shot minted, and absent
/// otherwise: for the trunk document itself, and for a member an owned
/// `version` minted, a birth version among them. The base is the one the
/// board recorded at the shot (skep #1111), served as `shot_base`, which
/// the member's address does not always name: a draft begun from the
/// memberless document `D` and published once `D.1` stands lands as
/// `D.1.k`, its base `D`. `source` is the fork source of the address
/// named (the fork-source design record): the member or bare document
/// whose arrangement a `version` snapshotted into it — answered for every
/// document a `version` minted, an owned member and a cross-owner fork
/// alike, and absent for every other: a trunk no `version` minted, a shot
/// member, a `fork`-minted or created document. It is served to every
/// reader of the address named and gated by nothing of the source's: an
/// address is not secret, and the fork's readers already hold the
/// source's I-addresses through `image`. `source_copied` is beside it,
/// present exactly where `source` is: how many content positions of the
/// source the copy took, noted at the mint and never moved however the
/// source grows since (M5's `fork_source_copied`) — the fork's own count
/// at its mint, so it tells the fork's readers nothing of the source they
/// did not hold (PUB-1.13). For a staged draft it is the recorded base's
/// extent where the draft was staged from a published surface and the
/// source draft's count where it is an alternative, and it stays put when
/// the draft's publications or landings move `base_copied`. `at` is the
/// position of the commit that minted the address named — a member
/// answers its own mint, never its document's — kept in the world by
/// M3's position map, and `None` where a build before the map minted it;
/// `time` is the transport's testimony of when that position committed
/// ([`MintTime`]), filled through [`Response::mint_mut`]. Both are served
/// to whoever may read the address named, as `source` is. `base` and
/// `base_copied` are the draft base of the address named (the staging
/// act, B3-S10; M5's `draft_base`): the member or bare document the
/// draft's next publication lands after — recorded by the `stage` that
/// minted it and moved by every publication of the draft itself and
/// every landing that names a base, never by a shot keeping it
/// (`keep_base`) — and the extent the copy took of it, both absent where
/// the board records no base: a document minted by `create_new_document`
/// or `fork` and never published, an alternative of a draft the board
/// held no base for, a member, a trunk. `source` is
/// answered for a `stage`d draft as for a `version`'s: the surface it
/// was copied from. Both served to every reader of the draft, as `source`
/// is. `merge` is the marker of the merge the draft carries (the landing
/// lane; M5's [`Marker`]), beside the base it travels with — set by a
/// `set_arrangement` that recorded a base and a merge, its `at` that
/// write's own, or put back by one naming the position of a marker the
/// board stamped on the draft, its `at` kept (skep #870), inherited by a
/// `stage` of a marked draft at the stage's own position, cleared by the
/// shot that moves the base — and `None` where the draft carries none or
/// the board records no base at all; served as `base` is. `own_count` is
/// the content count of the ADDRESS NAMED's own arrangement, never
/// floated (M5's `content_count`, read off the address named): a version
/// member's, a draft's or a private document's own count, and for a bare
/// published document whose chain has a member the count of the
/// arrangement it held before its first version, frozen since that
/// version's mint (PUB-2.66) — what a draft begun before version 1 was
/// copied from, and which `image` and a `compare` region read as named
/// serve. `0` on most documents: a published document is born empty and
/// takes words of its own only by a declared deposit before its first
/// version. Served as `source` is. `arranged_at` is the position the
/// arrangement a reader of the address named reads last changed at —
/// M5's `arranged_at` of the `reading_surface` of the address named, the
/// one member of this shape that floats: a version member, a private
/// document and a memberless published document answer their own entry,
/// a bare published document whose chain has a member its trunk head's,
/// which a new head or a declared deposit landing in the head moves
/// (PUB-2.53, PUB-2.66). The entry is the commit position of the last
/// placement, removal, rearrangement or shot into that arrangement, or of
/// the `version` or `stage` that minted it, and a link write moves none:
/// a client holding a position `p` reads `arranged_at > p` as that text
/// changed since `p`, and `None` — a document never arranged since its
/// mint, a `fork`-minted one — as unchanged since its mint. It is the
/// position the typed-state check compares an edit's `as_of` with, for
/// an owner's in-place edit or `set_arrangement` of a draft and for a
/// declared deposit naming the bare document or its head (one naming an
/// older member is checked against the head): an edit typed below it
/// fails the check — refused `ArrangementMoved`, with it as the site's
/// `current`, unless a refusal standing ahead of the check answers first
/// — and `None` fails none. World data, as `at` is, so a front door that
/// restamps the answer's position ([`Response::as_of_mut`]) leaves it as
/// read. Served as `source` is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentMetadata {
    /// The trunk document the argument projects to.
    pub doc: Address,
    /// Whether that trunk document is published.
    pub published: bool,
    /// The trunk's effective owner account, as ω answers it.
    pub owner: Option<Address>,
    /// The trunk's birth version, absent while its chain has no member.
    pub birth: Option<BirthVersion>,
    /// The trunk's newest version member, absent while its chain has none.
    pub head: Option<Address>,
    /// The shot terms of the address named, where a shot minted it.
    pub terms: Option<ShotTerms>,
    /// Where a `version` or a `stage` minted the address named, its
    /// source.
    pub source: Option<Address>,
    /// Beside `source`, the count of it the copy took at the mint.
    pub source_copied: Option<Nat>,
    /// Where the board records the address named as a staged draft, the
    /// member or bare document its next publication lands after.
    pub base: Option<Address>,
    /// Beside `base`, the extent the draft's copy took of it.
    pub base_copied: Option<Nat>,
    /// Beside `base`, the merge the draft carries, where it carries one.
    pub merge: Option<Marker>,
    /// The content count of the address named's own arrangement.
    pub own_count: Nat,
    /// The position the arrangement a reader of the address named reads
    /// last changed at, where the board keeps one.
    pub arranged_at: Option<Seq>,
    /// The position of the commit that minted the address named.
    pub at: Option<Seq>,
    /// The transport's testimony of when `at` committed.
    pub time: Option<MintTime>,
}

/// The marshaled response.
///
/// Every variant but [`Response::Rejected`] carries one coordinate — `at` on
/// the three acknowledging shapes, `as_of` on every read answer, which
/// [`Response::as_of`] reads off whichever shape it is — and what a client
/// does with the pair is [the two coordinates](crate#the-two-coordinates).
///
/// A rejection carries none: it names the operation it refused and how, not a
/// position. So a client tracking the committed head across a refusal asks
/// [`OperationSurface::log_position`] or reissues.
///
/// [`OperationSurface::log_position`]: crate::OperationSurface::log_position
///
/// `Debug + PartialEq + Eq`, because the caller who holds one cannot supply
/// them (both trait and type are foreign to it) and every use of an answer
/// wants them: a transport logging what it is about to marshal, a test
/// asserting the shape an operation produced, a harness diagnosing the shape
/// it did not expect. Every payload carries all three, M6's [`DeliveryItem`]
/// by a hand-written `Debug` that reports its value's byte length and never
/// its bytes.
///
/// Not `Clone`, and not for a bound's sake — every payload clones. Nothing
/// needs to duplicate an answer: the one thing that outlives its request is
/// the small `CommittedAck` an acknowledged write yields, which the retry memo
/// holds in place of the whole `Response` (§7). Not `Hash`, on seven payload
/// leaves that lack it: the content store's `Val`, which an [`IItem`]
/// carries; M6's [`DeliveryItem`], [`Deletions`], [`CorrPair`] and
/// [`LineNumbers`]; and M7's [`Invalid`] and [`Link`]. M1's `Address` is not
/// among them — it carries a hand-written `Hash`, identity being the tumbler
/// — which is why [`EditionClaim`], [`BirthVersion`] and [`UniversalGrant`]
/// have one.
///
/// [`Deletions`]: skep_retrieval::Deletions
/// [`CorrPair`]: skep_retrieval::CorrPair
/// [`Invalid`]: skep_links::Invalid
/// [`Link`]: skep_links::Link
///
/// `#[must_use]` on the type rather than on `execute`, so it holds for every
/// producer: a `Response` that is built and dropped is a request that was
/// executed — possibly committed — and never answered, which is exactly the
/// silence the never-silent contract forbids. Not `#[non_exhaustive]`, for
/// [`Op`]'s reason.
///
/// [`Op`]: crate::Op
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum Response {
    /// delete/copy/reinstate/rearrange, and an edit that minted nothing —
    /// under either of its names, `edit` and `set_arrangement` — committed
    /// at `at` (A7).
    ///
    /// `head_moved` is the edit's tell (the landing lane; the
    /// owner's ruling R5 and its precision P1): where the request named a
    /// head the merge was composed on and the trunk's current head is no
    /// longer it, the trunk's current head — the write landed all the same,
    /// recorded on the head named, and the caller learns a newer version
    /// stands; `None` where the head named is the trunk's head, and on every
    /// other op's acknowledgment, which the wire then renders without the
    /// member.
    Ack { at: Seq, head_moved: Option<Address> },
    /// A write acknowledged with one address (A7).
    ///
    /// What `addr` names is the op's: the document minted
    /// (create_new_document, fork); the account's document at the
    /// well-known slot named — its mailbox, bio, link page or policy
    /// document (create_well_known_document); the draft `stage` minted; the document
    /// `version` minted — the next member of the source's chain where the
    /// caller owns the source, a fresh document in the caller's own account
    /// where it does not (PUB-2.14); the chain member `publish` appended
    /// (PUB-2.37); the account delegated (delegate); the node admitted
    /// (register_node); the I-address of the first value placed (insert, whose
    /// values M5 places as one ispan from there); the first address minted by
    /// an edit that minted any, under either of its names, the values of
    /// every change minted in the request's order from there; the record
    /// (make_link, with or without its `replaces` link); the tuple (emit),
    /// the retraction (nullify) or the claim (assert_sup) deposited.
    /// `head_moved` is the edit's tell, as [`Response::Ack`] carries it:
    /// `None` on every other op's acknowledgment, which the wire then
    /// renders without the member. `at` is the coordinate
    /// the write committed at, and `committed` is `true` — save that four ops
    /// may instead find their work done and commit nothing: emit, nullify and
    /// assert_sup on a dedup hit, answering the incumbent this principal can
    /// read (PUB-6.25, PUB-6.26), and create_well_known_document where the
    /// slot's document already stands, answering it. Each store says which it did
    /// (M7's `Deposited`, M3's `WellKnown`). Then `committed` is `false`,
    /// which the wire renders as `"committed": false` — the member absent on
    /// every ack that committed — and `at` is the coordinate of the base the
    /// incumbent was found in ([the two
    /// coordinates](crate#the-two-coordinates)): a position some other write
    /// took, which a client never counts as this write's.
    AckAddr { addr: Address, at: Seq, committed: bool, head_moved: Option<Address> },
    /// editlink: the successor link and its supersession claim.
    AckEdit { successor: Address, claim: Address, at: Seq },
    /// RETRIEVEV delivery.
    Delivery { items: Delivery, as_of: Seq },
    /// RETRIEVEI, the read by identity (AUTH-6.38–6.40).
    ///
    /// The positions of every span, in span order, as [`IItem`]s: one a
    /// maximal stretch of single-byte values, one a composite value and one
    /// a stretch holding no value, each with its first I-address and its
    /// width, none running from one span of the request into the next. The
    /// widths sum to the positions asked. Its own shape, not
    /// [`Response::Delivery`]'s, for the reason [`IItem`] states.
    IDelivery { items: Vec<IItem>, as_of: Seq },
    /// The content-frontier read's answer: `next`, the next unminted ordinal.
    ///
    /// It is the document's next unminted content ordinal — its mint count
    /// plus one, save on the ghost home document, whose content chain starts
    /// past its five ghost positions.
    Frontier { next: Nat, as_of: Seq },
    /// vspan/vspanset/project.
    SpanSet { set: SpanSet, as_of: Seq },
    /// line_numbers: the line read's numbers.
    ///
    /// They are M6's [`LineNumbers`], whose relations hold of `numbers` as
    /// that type states them: one answer for each listed position and each
    /// listed line, in request order, `None` in the place of a line that
    /// names none; the line count; and beside each number the flag that an
    /// ispan withheld from the caller lies at or before what it numbers
    /// (PUB-6.41).
    LineNumbers { numbers: LineNumbers, as_of: Seq },
    /// origins/docs-containing/findlinks.
    Addrs { addrs: Vec<Address>, as_of: Seq },
    /// next-account-prefix / principal-prefix (`None` = absent/ineligible).
    MaybeAddr { addr: Option<Address>, as_of: Seq },
    /// effective_owner (AUTH-6.37): ω unprojected, as `(prefix, principal)`.
    ///
    /// It is the longest registered prefix containing the address asked and
    /// the principal seated at it, off one walk of M3's registry. One optional
    /// value rather than two optional fields, because the two are one fact
    /// (the [`BirthVersion`] shape, and for its reason): they are M3's own
    /// registry entry, so a prefix without its principal is not something
    /// this shape can say, and `None` — no registered principal's prefix
    /// contains the address — takes both together. The address asked is a
    /// seat of its own iff `prefix` equals it; any other prefix names the
    /// nearest seat above it. For an account address that equality is the
    /// allocation test (AUTH-5.87) — allocating an account seats it, a
    /// `delegate` baptizing the prefix and registering its principal at once
    /// — and `Some` alone never is. At every other tier it says nothing about
    /// allocation: a document, an element and a node `register_node` admitted
    /// are allocated and seated nowhere.
    EffectiveOwner { owner: Option<(Address, PrincipalId)>, as_of: Seq },
    /// count_v / count_ftt.
    Count { n: usize, as_of: Seq },
    /// window_v / window_ftt.
    Page { window: Window, as_of: Seq },
    /// window_v / window_ftt with `values` set: one page of the links'
    /// values.
    ///
    /// `links` are M8's [`LinkValueRow`]s, a prefix of the batch the plain
    /// page answers the same request, in its order: each the link at its
    /// address with its whole value and the position of the commit that
    /// minted it — what a `read_link` of that address answers this caller at
    /// this `as_of`, less the transport's time. A row's link is a link and
    /// never absent: a link homed where the caller may not read is no row,
    /// so the page spells nothing of it and its rows' count tells nothing of
    /// how many were left out (PUB-6.6, PUB-6.13). `next` is the last row's
    /// address, or the cursor unchanged where there is none.
    ///
    /// `exhausted` is said, never derived from the rows' count: true where
    /// the walk ran out of links and nothing ended the page, false where a
    /// bound did — M8's row bound, its span budget, or the weight this
    /// surface holds the answer to ([`Response::weight`]) — and then the
    /// page carries at least one row and the next begins with the row the
    /// bound stopped at. So a page shorter than the `n` asked is the last
    /// only where it says so, the one place this page and [`Response::Page`]
    /// differ. M8's `LinkValuePage`, whose relations hold of the three as
    /// that type states them.
    LinkValuePage { links: Vec<LinkValueRow>, next: Cursor, exhausted: bool, as_of: Seq },
    /// count_v_by_home (the link-sets design §7, W10 (a)): the readable
    /// homes holding a link on the region, in ascending address order, each
    /// with the number of its distinct links there — M8's `HomeCounts`,
    /// whose relations hold of `homes` and `exhausted` as that type states
    /// them: the rows' sum is at least the budget where `exhausted` is
    /// false, the whole count where it is true.
    Homes { homes: Vec<(Address, usize)>, exhausted: bool, as_of: Seq },
    /// find_links_v_history (the link-sets design §7, lane 7): one window
    /// of the retracted-links read — the links whose endsets touch the
    /// region under the AUDIT view, active or retracted, homed where the
    /// caller may read, in ascending address order past the cursor, each
    /// M8's [`LinkRow`] with the link's commit position and its earliest
    /// retraction's, positions only; `next` and `exhausted` as a `page`'s,
    /// the cursor a link address. M8's `LinkRows`, whose relations hold of
    /// the three as that type states them.
    Links { links: Vec<LinkRow>, next: Cursor, exhausted: bool, as_of: Seq },
    /// RETRIEVEENDSETS pairs.
    Endsets { pairs: Vec<(usize, Endset)>, as_of: Seq },
    /// V→I image.
    Ispans { ispans: Vec<Ispan>, as_of: Seq },
    /// One page of a V→I image, and where the rest begins.
    ///
    /// It is the answer of an `image` whose region resolves more ispans than
    /// M8's ispan budget: `ispans` the page's, every one whole, and `next` M8's
    /// [`GoOn`] — the next page's first content ordinal, the arrangement the
    /// page was read from and that arrangement's `arranged_at` — which the
    /// continuation hands back whole. A shape of its own, never
    /// [`Response::Ispans`] with a member beside it: a reader that takes
    /// `Ispans` for the whole image cannot take a page for one. An image that
    /// fits, and a paged image's last page, answer `Ispans`.
    ImagePage { ispans: Vec<Ispan>, next: GoOn, as_of: Seq },
    /// One page of a projection, and where the rest begins.
    ///
    /// It is the answer of a `project` whose region resolves more ispans
    /// than one page of its join holds: `set` the footprint among the
    /// page's ispans, normalized, and `next` M8's [`GoOn`], which the
    /// continuation hands back whole. A shape of its own, never
    /// [`Response::SpanSet`] with a member beside it, for
    /// [`Response::ImagePage`]'s reason: a reader that takes `SpanSet` for
    /// the whole projection cannot take a page for one. A projection that
    /// fits, and a paged one's last page, answer `SpanSet`.
    ProjectPage { set: SpanSet, next: GoOn, as_of: Seq },
    /// discoverable_from.
    Bool { val: bool, as_of: Seq },
    /// One page of a discoverability read that found no touch, and where
    /// the rest begins.
    ///
    /// It is the answer of a `discoverable_from` whose region resolves more
    /// ispans than one page of its join holds, where the page found none:
    /// `next` is M8's [`GoOn`], which the continuation hands back whole. It
    /// carries no value: nothing is found yet, and the read's answer —
    /// [`Response::Bool`], `true` at the page that finds a touch and `false`
    /// after the last — is a later page's. A shape of its own, so a reader
    /// that takes `Bool` for the read's answer cannot take "nothing found
    /// yet" for `false`.
    DiscoverablePage { next: GoOn, as_of: Seq },
    /// readlink over a list: one [`LinkRead`] an address, in the request's
    /// order, each the answer a read of that address alone answers.
    ///
    /// Every address is answered in its place and none fails the list: one
    /// the caller may not see answers absent there, `link`, its age and its
    /// state `None` (PUB-6.6), exactly as an address no link occupies. One
    /// `as_of` for all of them, the one snapshot the list was read at.
    LinkValue { links: Vec<LinkRead>, as_of: Seq },
    /// followlink, the one response carrying a `Result` in-band, by design.
    ///
    /// ⟨⟩ ≠ ⊥ is a defined FOLLOWLINK answer (§2); `Invalid` is a query
    /// result, not a lifecycle failure, and is never lowered to a
    /// [`Rejection`].
    Follow { result: Result<SpanSet, Invalid>, as_of: Seq },
    /// SHOWDELETIONS report.
    Deletions { rep: Deletions, as_of: Seq },
    /// COMPARE report.
    Compare { rep: CompareReport, as_of: Seq },
    /// One page of a COMPARE, and where the rest begins.
    ///
    /// It is the answer of a `compare` an operand of which resolves more
    /// blocks than M6's operand budget: `rep` the correspondences between
    /// the call's page of each operand, in the one presentation, and `next`
    /// M6's [`CompareGoOn`] — one go-on an operand — which the continuation
    /// hands back whole beside both operands as first sent. The pages'
    /// pairs together, sorted by the presentation's key — the pair's five
    /// members — are the whole report. A shape of its own, never [`Response::Compare`]
    /// with a member beside it: a reader that takes `Compare` for the whole
    /// report cannot take a page for one. A compare that fits, and a paged
    /// one's last page, answer `Compare`.
    ComparePage { rep: CompareReport, next: CompareGoOn, as_of: Seq },
    /// delete_orphans preview.
    Orphans { report: OrphanReport, as_of: Seq },
    /// in_claims / out_claims: supersession claims on one link's lineage.
    ///
    /// They are M8's [`SupClaim`]s; the edition claims are
    /// [`Response::EditionClaims`]'s.
    Claims { claims: Vec<SupClaim>, as_of: Seq },
    /// doc_metadata over a list (PUB-8.12): one entry a document, in the
    /// request's order, each the answer a read of that document alone
    /// answers.
    ///
    /// A document read answers its [`DocumentMetadata`]; one refused answers
    /// its [`Rejection`] in its place — `Withheld` for a document the caller
    /// may not read, `DocNotRegistered` for an address no document holds —
    /// and the list is answered all the same: no entry fails it. One `as_of`
    /// for all of them, the one snapshot the list was read at.
    DocMetadata {
        /// One entry a document named, in the request's order.
        docs: Vec<Result<DocumentMetadata, Rejection>>,
        /// The coordinate of the snapshot the answer was read from.
        as_of: Seq,
    },
    /// edition_claims (PUB-8.46): the audit-view edition-claim lookup.
    ///
    /// It is the lookup of the edition-claim class over `target`,
    /// unsuperseded, retracted-or-not stated, homed where the caller can read
    /// (PUB-6.13), in link-address order — the order the class is answered
    /// in, preserved through the home filter, so dropping a row never
    /// reorders its neighbours.
    EditionClaims { claims: Vec<EditionClaim>, as_of: Seq },
    /// universal_grants (PUB-8.47): one page of the fold's live any-principal
    /// set.
    ///
    /// `rows` holds that set as a client may display it, past the cursor asked
    /// — one row per covered content prefix with the issuers who granted it,
    /// in prefix order, each row fold-filtered ([`UniversalGrant`]); none where
    /// the requester is the guest (PUB-5.109), an answer and never a refusal,
    /// and the same rows for every bound principal. `next` is the last address
    /// that the page looked at, a row or none, which the next page is asked
    /// past, or the request's own cursor where it looked at none; and
    /// `exhausted` says that nothing is answered past it, so that this page is
    /// the last. Where it is unset more may follow, however few rows the page
    /// has, none among them (PUB-3074). Nothing here decides what is *served* —
    /// the daemon applies the same live set itself at serve — so the answer
    /// changes what a client shows and never what it can read.
    UniversalGrants { rows: Vec<UniversalGrant>, next: Cursor, exhausted: bool, as_of: Seq },
    /// issued_grants (PUB-1289): one page of what an account has shared.
    ///
    /// `rows` holds the account's grants in address order, past the cursor
    /// asked, each with its state; `next` is the last link of the class that
    /// the page looked at, a grant or none, which the next page is asked past,
    /// or the request's own cursor where it looked at none; and `exhausted`
    /// says that no link of the class stands past it, so that this page is the
    /// last. Where it is unset more may follow, however few rows the page has,
    /// none among them (PUB-3051).
    IssuedGrants { rows: Vec<IssuedGrant>, next: Cursor, exhausted: bool, as_of: Seq },
    /// publish_cost: what a publication is priced at, before the act.
    ///
    /// `price` is M7's [`ReadPrice`] of the request as the caller, whole and
    /// as the transport's refusal ahead of its lock computes it — the
    /// caller's link-holding homes, those the caller may read, the entries
    /// read per home, the
    /// re-window's steps, the twin fence's stabs, the ispans placed by
    /// reference and the bytes the commit
    /// would stage — inside the budgets or past them: an answer, where the
    /// write past a budget is refused `publication_over_budget`; and the
    /// units the shot's re-insert comes to, M5's own count of them, which
    /// the store refuses a shot `too_many_values` past. It is the answer's
    /// whole content beside the position: the wire writes the price's seven
    /// figures and, off the same type, the five budgets — the three the
    /// first six are held to ([`ReadPrice::BUDGET`], the hold on the homes
    /// × the entries inside it, [`ReadPrice::ENTRY_BUDGET`], and
    /// [`ReadPrice::BYTE_BUDGET`]) and the two the store holds a re-insert
    /// to ([`ReadPrice::UNIT_BUDGET`], [`ReadPrice::POSITION_BUDGET`]) — so
    /// a figure added to the price is added to the answer in the one place
    /// the codec marshals it.
    PublishCost { price: ReadPrice, as_of: Seq },
    /// The never-silent surface: every failure of a parsed `Op` (Invariants).
    Rejected(Rejection),
}

/// A write's acknowledgment: any of the three acknowledging shapes.
///
/// It is the only thing a lost acknowledgment can duplicate, so the only
/// thing the retry memo holds (§1 step (d), §7) — the acknowledgment of a
/// write that committed, or of one answered with the incumbent it
/// deduplicated against — and [`Response::Ack`] is only the barest of its
/// shapes. Small — a `Seq` and at most two addresses — which is what lets
/// the memo hold and replay it in place of a whole `Response`. Small is not
/// free: cloning an `Address` allocates, which is the cost `to_ack`'s prefix
/// names.
///
/// The three shapes are the three acknowledging `Response` variants, and the
/// correspondence is stated in one place — [`Response::to_ack`] and the
/// `From` impl below — so a new acknowledging shape is a compile error at
/// `to_ack` rather than a memo silently dropped. An edit's tell
/// rides its memo as it rode its ack, whichever of the two shapes that ack
/// took: a retry answered from the memo is told
/// what the original was told, never a head read since. So does an
/// `AckAddr`'s `committed`: a retry of a write that found its work done is
/// told it committed nothing, as the original was.
#[derive(Clone)]
pub(crate) enum CommittedAck {
    /// [`Response::Ack`].
    At { at: Seq, head_moved: Option<Address> },
    /// [`Response::AckAddr`], whether it committed and the tell carried
    /// with it.
    Addr { addr: Address, at: Seq, committed: bool, head_moved: Option<Address> },
    /// [`Response::AckEdit`].
    Edit { successor: Address, claim: Address, at: Seq },
}

impl From<CommittedAck> for Response {
    fn from(ack: CommittedAck) -> Response {
        match ack {
            CommittedAck::At { at, head_moved } => Response::Ack { at, head_moved },
            CommittedAck::Addr { addr, at, committed, head_moved } => {
                Response::AckAddr { addr, at, committed, head_moved }
            }
            CommittedAck::Edit { successor, claim, at } => {
                Response::AckEdit { successor, claim, at }
            }
        }
    }
}

impl Response {
    /// Returns the snapshot coordinate a read answer reports (A2/V1).
    ///
    /// `Some` for every read shape, `None` for the three acknowledgments —
    /// which carry an `at` of their own — and for a rejection, which reports
    /// no position. What a client compares it against is [the two
    /// coordinates](crate#the-two-coordinates).
    ///
    /// Exhaustive with no `_` arm: a newly added shape fails to compile here,
    /// beside the catalogue it joins, until it is classified as a read answer
    /// or not — so a transport that stamps, logs or compares positions asks
    /// this one method rather than matching every read shape of its own.
    pub fn as_of(&self) -> Option<Seq> {
        // One catalogue, written here and in `as_of_mut`: the coordinate law
        // (`every_read_reports_the_committed_head_as_its_as_of`) asks both of
        // twenty-three of the twenty-nine read shapes — every one but the
        // read by identity's, the content frontier's and the four pages of
        // a read cut short, the image's, the projection's, the
        // discoverability read's and COMPARE's — and counts the shapes it
        // visits, so the two cannot come to classify one of those
        // twenty-three differently.
        match self {
            Response::Delivery { as_of, .. }
            | Response::IDelivery { as_of, .. }
            | Response::Frontier { as_of, .. }
            | Response::SpanSet { as_of, .. }
            | Response::LineNumbers { as_of, .. }
            | Response::Addrs { as_of, .. }
            | Response::MaybeAddr { as_of, .. }
            | Response::EffectiveOwner { as_of, .. }
            | Response::Count { as_of, .. }
            | Response::Page { as_of, .. }
            | Response::LinkValuePage { as_of, .. }
            | Response::Homes { as_of, .. }
            | Response::Links { as_of, .. }
            | Response::Endsets { as_of, .. }
            | Response::Ispans { as_of, .. }
            | Response::ImagePage { as_of, .. }
            | Response::ProjectPage { as_of, .. }
            | Response::Bool { as_of, .. }
            | Response::DiscoverablePage { as_of, .. }
            | Response::LinkValue { as_of, .. }
            | Response::Follow { as_of, .. }
            | Response::Deletions { as_of, .. }
            | Response::Compare { as_of, .. }
            | Response::ComparePage { as_of, .. }
            | Response::Orphans { as_of, .. }
            | Response::Claims { as_of, .. }
            | Response::DocMetadata { as_of, .. }
            | Response::EditionClaims { as_of, .. }
            | Response::UniversalGrants { as_of, .. }
            | Response::IssuedGrants { as_of, .. }
            | Response::PublishCost { as_of, .. } => Some(*as_of),
            Response::Ack { .. }
            | Response::AckAddr { .. }
            | Response::AckEdit { .. }
            | Response::Rejected(_) => None,
        }
    }

    /// Returns [`Response::as_of`]'s coordinate, mutable, for restamping.
    ///
    /// It is for a front door that answers off a kernel of its own and
    /// restamps the position the answer is *of* (skepd's historical door,
    /// whose throwaway kernel counts from 0). `None` wherever `as_of` is, so
    /// an acknowledgment's `at` and a rejection are never restamped.
    pub fn as_of_mut(&mut self) -> Option<&mut Seq> {
        match self {
            Response::Delivery { as_of, .. }
            | Response::IDelivery { as_of, .. }
            | Response::Frontier { as_of, .. }
            | Response::SpanSet { as_of, .. }
            | Response::LineNumbers { as_of, .. }
            | Response::Addrs { as_of, .. }
            | Response::MaybeAddr { as_of, .. }
            | Response::EffectiveOwner { as_of, .. }
            | Response::Count { as_of, .. }
            | Response::Page { as_of, .. }
            | Response::LinkValuePage { as_of, .. }
            | Response::Homes { as_of, .. }
            | Response::Links { as_of, .. }
            | Response::Endsets { as_of, .. }
            | Response::Ispans { as_of, .. }
            | Response::ImagePage { as_of, .. }
            | Response::ProjectPage { as_of, .. }
            | Response::Bool { as_of, .. }
            | Response::DiscoverablePage { as_of, .. }
            | Response::LinkValue { as_of, .. }
            | Response::Follow { as_of, .. }
            | Response::Deletions { as_of, .. }
            | Response::Compare { as_of, .. }
            | Response::ComparePage { as_of, .. }
            | Response::Orphans { as_of, .. }
            | Response::Claims { as_of, .. }
            | Response::DocMetadata { as_of, .. }
            | Response::EditionClaims { as_of, .. }
            | Response::UniversalGrants { as_of, .. }
            | Response::IssuedGrants { as_of, .. }
            | Response::PublishCost { as_of, .. } => Some(as_of),
            Response::Ack { .. }
            | Response::AckAddr { .. }
            | Response::AckEdit { .. }
            | Response::Rejected(_) => None,
        }
    }

    /// The most bytes an answer this surface weighs may weigh: 8 MiB and
    /// 64 KiB, the frame routes' request cap with room for a head beside it
    /// (wire.md §Transport), which is the most a client of this wire reads
    /// of one answer.
    ///
    /// Six answers are held to it, each as it is built ([`Response::weight`]):
    /// a `read_link` list is refused `TooManyItems` whole where its entries
    /// pass it; a page of links' values ends before the row that would, and a
    /// page of an account's grants and one of what is shared with every
    /// account too, the first row let in; and a
    /// delivery, by position or by identity, is refused `TooManyItems` whole
    /// at the item that would, saying how many of the positions asked fit
    /// ([`FaultSite::fits`](crate::FaultSite::fits)), its first position let
    /// in whatever that weighs (ENG-2340, ENG-2474). What that one position
    /// is sent in, a reader reads all the same: a composite value comes back
    /// no longer than it was sent, in a request the frame routes' cap held.
    pub const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024 + 64 * 1024;

    /// Returns what this answer weighs, where it is one M10 holds to
    /// [`Response::MAX_ANSWER_BYTES`]: a `read_link` list's, a page of links'
    /// values', a page of an account's grants', one of what is shared with every
    /// account and the two deliveries'; `None` for every other shape.
    ///
    /// **The weight is M10's count of an answer's bytes**, made without a
    /// byte format: the text M1 writes each tumbler in — the one rendering a
    /// tumbler has, components in decimal with a dot between — and a frame
    /// around it, the same for every answer of a shape. A span weighs its
    /// two tumblers' text and 24 bytes; a slot 3; an entry of a link list
    /// 136, a row of a page 56 and its address's text, a row of an account's
    /// grants 144 and the text of each address it gives, and one of what is
    /// shared with every account 32 and the text of both of its; and the answer 1,024,
    /// with a page's cursor's text beside it. An entry's frame holds its
    /// time at its longest whether or not the transport has filled it, so
    /// the weight an answer is admitted at is the weight it still has once
    /// it is dated.
    ///
    /// **A delivery's item weighs what it carries.** A composite value weighs
    /// two bytes for each of its own and 15, and a run of single-byte values
    /// six for each and 14; a value given by its length its length's digits
    /// and 37, a withheld ispan its origin's text, its width's digits and 37,
    /// each the mark it is and never what it stands for (ENG-2475); a link
    /// position its address's text and 10; and each with its separator, 1. An
    /// item by identity weighs its value as those do, 4 where it holds none,
    /// and its address's text, its width's digits and 30.
    ///
    /// **The transport owes the frames, and the value's bytes.** A codec that
    /// spells a tumbler as M1 writes it, and spends no more than these frames
    /// around the text — the envelope and the head it sends before the body
    /// inside the answer's 1,024 — and no more on a value than two characters
    /// a byte of a composite and six of a run (ENG-2341), renders an admitted
    /// answer in at most its weight, so in at most
    /// [`Response::MAX_ANSWER_BYTES`], but for a delivery of the one position
    /// let in. M10 checks none of it: a transport with a wider frame owes its
    /// own count. The production codec's suite holds its rendering inside the
    /// weight, a span, an entry and an item at a time.
    pub fn weight(&self) -> Option<usize> {
        match self {
            Response::Delivery { items, .. } => {
                Some(ANSWER_FRAME + items.iter().map(|item| delivery_item_weight(item).total()).sum::<usize>())
            }
            Response::IDelivery { items, .. } => {
                Some(ANSWER_FRAME + items.iter().map(|item| i_item_weight(item).total()).sum::<usize>())
            }
            Response::LinkValue { links, .. } => Some(ANSWER_FRAME + links.iter().map(LinkRead::weight).sum::<usize>()),
            Response::LinkValuePage { links, next, .. } => {
                Some(ANSWER_FRAME + cursor_weight(next.as_ref()) + links.iter().map(row_weight).sum::<usize>())
            }
            Response::UniversalGrants { rows, next, .. } => {
                Some(ANSWER_FRAME + cursor_weight(next.as_ref()) + rows.iter().map(|row| universal_row_weight(cursor_weight(Some(&row.prefix)), &row.issuers)).sum::<usize>())
            }
            Response::IssuedGrants { rows, next, .. } => {
                Some(ANSWER_FRAME + cursor_weight(next.as_ref()) + rows.iter().map(issued_row_weight).sum::<usize>())
            }
            _ => None,
        }
    }

    /// The weight an answer starts at before any entry or row is counted:
    /// its own frame.
    pub(crate) const EMPTY_WEIGHT: usize = ANSWER_FRAME;

    /// Returns every minted position an age read answered, each with its
    /// time slot, in the answer's order.
    ///
    /// It is the transport's door for dating the two reads that answer an
    /// address's age — each entry of [`Response::LinkValue`] and of
    /// [`Response::DocMetadata`] — the shape [`Response::as_of_mut`] has, for
    /// the reason it has it: which shapes carry an age is M10's
    /// classification, asked here rather than restated at the handler. One
    /// pair for each entry that carries a position, with the slot the caller
    /// fills from the testimony it holds (the change feed's line, the hour
    /// record), so an entry of a list is dated as the same address read
    /// alone is; none for an entry whose position is unknown, which carries
    /// no time either, for a refused document's entry, and for every other
    /// shape. M10 itself never fills a slot: a timestamp is the transport's
    /// testimony, never the world's.
    pub fn mint_mut(&mut self) -> Vec<(Seq, &mut Option<MintTime>)> {
        match self {
            Response::LinkValue { links, .. } => {
                links.iter_mut().filter_map(|read| Some((read.at?, &mut read.time))).collect()
            }
            Response::DocMetadata { docs, .. } => docs
                .iter_mut()
                .filter_map(|entry| entry.as_mut().ok())
                .filter_map(|meta| Some((meta.at?, &mut meta.time)))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Returns this response's committed-write acknowledgment, if it is one.
    ///
    /// `None` for every read answer and every rejection, neither of which may
    /// be replayed from the memo (a memoized read replays a stale snapshot; a
    /// Reorder/Retry reissue must re-execute). It builds an owned ack,
    /// cloning the acknowledged addresses, which is the work its `to_` prefix
    /// names (C-CONV).
    ///
    /// Exhaustive match with no `_` arm: a newly added `Response` variant
    /// fails to compile here, beside the catalogue it joins, and must be
    /// classified as acknowledging or not before it can ship.
    pub(crate) fn to_ack(&self) -> Option<CommittedAck> {
        match self {
            Response::Ack { at, head_moved } => {
                Some(CommittedAck::At { at: *at, head_moved: head_moved.clone() })
            }
            Response::AckAddr { addr, at, committed, head_moved } => Some(CommittedAck::Addr {
                addr: addr.clone(),
                at: *at,
                committed: *committed,
                head_moved: head_moved.clone(),
            }),
            Response::AckEdit { successor, claim, at } => Some(CommittedAck::Edit {
                successor: successor.clone(),
                claim: claim.clone(),
                at: *at,
            }),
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
            | Response::UniversalGrants { .. }
            | Response::IssuedGrants { .. }
            | Response::PublishCost { .. }
            | Response::Rejected(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long a number is written is told without writing it, and right at every length:
    /// at each power of ten, just before it and just past it, where the count turns, and at
    /// numbers between.
    #[test]
    fn a_number_is_measured_as_long_as_it_is_written() {
        let ten = Nat::from(10u32);
        for digits in (1..60u32).chain([308, 309, 1_000, 2_047, 4_094, 4_095, 4_096, 9_000]) {
            let power = ten.pow(digits);
            let near = [&power - 2u32, &power - 1u32, power.clone(), &power + 1u32, &power * 3u32, &power * 9u32 + 7u32];
            for n in near.iter().chain(&[Nat::from(2u32).pow(digits * 3), Nat::from(7u32).pow(digits)]) {
                assert_eq!(natural_bytes(n), n.to_string().len(), "{n}");
            }
        }
        for n in [0, 1, 9, 10, u64::MAX - 1, u64::MAX] {
            assert_eq!(natural_bytes(&Nat::from(n)), n.to_string().len());
        }
        assert_eq!(natural_bytes(&(Nat::from(u64::MAX) + 1u32)), 20);
    }
}
