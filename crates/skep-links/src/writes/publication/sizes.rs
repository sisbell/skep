//! THE WORST-CASE TABLE (the link-sets design §5.6, M6): the bytes the
//! kernel prices each kind of record a publication stages at, one constant
//! per entry kind; and the price of a request's staged bytes from it
//! ([`price_staged_bytes`], the bytes' term of the pre-lock price), over THE
//! PIECES each ispan is cut into ([`ispan_pieces`]), which the reads' price
//! prices the re-window's pieces by too.
//!
//! Every figure is the staged bytes AS THE KERNEL PRICES THEM: the journal
//! frame per record — its 12-byte header and the 28 bytes the frame payload
//! wraps around the record's encoding — summed over the records the kind
//! stages, the commit marker (one per transaction, outside every figure
//! here) aside. Each is measured by `tests/it/publication.rs` on a journaled
//! kernel as the difference two transactions' bytes make, and held to its
//! constant there, so the table moves when the record encodings do and a
//! figure that drifts is a red test, not a stale number.
//!
//! A number is written at no fixed width — M1's one spelling, seven bits a
//! byte for as long as it needs (`skep_address::written`) — so a record's
//! bytes turn on the magnitudes it holds as well as on its addresses'
//! depths, and the table states both. THE SHALLOW END is its depth and the
//! top of its addresses: a top-level document of an account
//! (`1.0.1.0.65`, five components), its content elements at eight, its
//! links at eight, its members at six — the depth `budget.rs`'s span
//! argument prices from — the node's, the account's and the document's own
//! number each under 128, a byte.
//! UNDER 2³² is everything beneath a document: every ordinal a figure
//! holds — a member's, a link's, a content position's, minted by the commit
//! or named by the request — and every count, width, extent and position
//! is priced at the five bytes the widest natural under 2³² is written in
//! (`WORD_BYTES`), so each figure bounds its kind's records at the shallow
//! end wherever those stay under 2³². The measurement is taken where each
//! of them is one byte, and is held to the figure by the naturals it
//! writes shorter, four bytes apiece.
//!
//! An address's own bytes are not a constant but its written length
//! ([`stored_tumbler_bytes`], [`stored_span_bytes`]: what M1 answers for
//! its spelling, restated nowhere here), measured too, so a slot is priced
//! at the spans the request spells and never at a depth or a magnitude it
//! does not have. So is every record that carries An ISPAN OF THE REQUEST: a
//! placed ispan, a kept place's ispan and a correspondence record are priced at
//! the bytes of the addresses they carry — the request's own ispan where the
//! record holds it, the fresh identity's at the depth of the document
//! published into, the link's at the depth of the draft it is homed in —
//! and the shot's two fixed records at the bytes of the address its member
//! is minted at, a daughter's one component longer than a trunk member's.
//! For each the table's constant is that price at the shallow end, where a
//! request of shallow addresses whose own ordinals and widths take five
//! bytes is priced exactly as the constant states. The codec admits
//! addresses of 256 components and components of thousands of digits, where
//! one placed ispan stores kilobytes: a figure held at the shallow end would
//! price it at eighteen bytes.
//!
//! So is every record that carries NO ispan — THE FLAT KINDS: a copy past
//! its spans, a claim, a retraction, a read-with, the edition's mint and
//! claim, and a re-inserted unit. Each holds its home's address, and its
//! ends', some number of times over, and a number has no upper bound: a
//! document numbered 128 writes a byte more than one numbered 65 wherever a
//! record carries its address, an account or a node numbered so a byte more
//! again, a deeper account a component more. Each kind is priced at its
//! constant and the bytes its own addresses write PAST the shallow end's
//! (`past`), address by address — the home the request names or the commit
//! mints under, each ordinal beneath a document at no fewer than five bytes
//! (`widened`) — so a figure states its kind at the shallow end and grows
//! with the addresses, never under what the commit stages and never under
//! the constant. The edition a mint form mints is priced at the number the
//! account's chain hands out next, read off M3 (`minted_of`); and a mint
//! form that names no draft is priced as a new module's publication is
//! written — through a draft minted first, the edition after it: the draft
//! at the number the chain hands out next, in the slot a named draft's
//! address takes, and the edition at the number after that — so a frame
//! priced before its draft exists answers the bytes the publication is
//! priced at once the draft is minted and named.
//!
//! What a panel prices from it (M6), and what [`price_staged_bytes`]
//! prices: a correspondence record per piece the shot mints
//! ([`CORRESPONDENCE_RECORD_BYTES`]), a copy and its claim per `links` entry
//! ([`COPY_FIXED_BYTES`] with its slots' spans at their own bytes —
//! [`COPY_BYTES`] is the copy with every slot at `MAX_SLOT_SPANS` spans of
//! the shallow depth — and [`CLAIM_BYTES`]), a retraction per `retract`
//! entry ([`RETRACTION_BYTES`]), a read-with per `read_with` entry
//! ([`READ_WITH_BYTES`]), a claim per `supersede` entry ([`CLAIM_BYTES`]
//! again — a claim over two version members spells shorter spans than one
//! over two links, so the link-ended figure bounds it), per `originals`
//! entry a retraction ([`RETRACTION_BYTES`]) and, over a rest, the fresh
//! mark — a copy's fixed part ([`COPY_FIXED_BYTES`]) with the rest's spans
//! and the original's stored type slot at their own bytes, the type read
//! only where the caller's visibility class admits the original's home and
//! priced as an absent link's where it does not — the re-window
//! per piece at a kept place ([`KEPT_PLACE_BYTES`], a change of one ispan in
//! the draft's one record) and once for each draft it re-windows
//! ([`REWINDOWED_DRAFT_BYTES`], that record past its changes, the draft's
//! address at its own bytes beside it), the shot's own
//! placement per ispan ([`PLACED_ISPAN_BYTES`]) and its re-insert per unit — an
//! atom, or a whole run of single bytes ([`REINSERTED_UNIT_BYTES`], the
//! unit's own bytes on top) — the shot's
//! fixed records ([`SHOT_BYTES`]), at the mint form the edition's mint
//! ([`EDITION_MINT_BYTES`]) and, where the deposits claim at either form,
//! the edition claim ([`EDITION_CLAIM_BYTES`]).

use skep_address::written::{natural_len, sequence_len};
use skep_address::{document_of, link_subspace, ordinal, subtree_of, Address, Nat, Span, Tumbler};
use skep_arrangement::{trunk_head, trunk_of, ReinsertWorld, Ispan, Shot, UnitTally, VPos};
use skep_namespace::FIRST_ORDINARY_DOCUMENT;

use super::plan::{EndArg, NamedAddress, PublishDeposits, PublishTarget};
use super::{also_places_by_draft, rewindows, stray, AlsoPlaces, Rewindow};
use crate::budget::MAX_SLOT_SPANS;
use crate::writes::Visibility;
use crate::LinkWorld;

/// The bytes one correspondence record stages: the link's mint, its deposit
/// — `from` one I-span, `to` one I-span, the correspondence type's unit span
/// — and its seat in the link subspace of the named draft whose identity
/// the piece was. One per piece of draft identity the shot mints, at the
/// shallow end: a draft of five components, its words and the published
/// ones at eight, the link's ordinal and each span's ordinal and width
/// under 2³². Two drafts at one depth cost alike, the rendering draft's
/// record and an `also` draft's. A record is priced at its own depth
/// (`correspondence_bytes`): the link's own address three times over, in
/// its mint, its deposit and its seat, the draft's once, in the seat, and
/// its two spans, `from` at the bytes of the request's ispan and `to` at
/// those of the fresh identity.
pub const CORRESPONDENCE_RECORD_BYTES: u64 = 296;

/// The bytes one `links` entry's copy stages at the worst case: the link's
/// mint, its deposit with EACH of the three slots at `MAX_SLOT_SPANS`
/// spans — `from` and `to` as content I-spans of the shallow depth, the type
/// as unit spans of ten-component commons addresses, every ordinal of the
/// three under 2³² — and its seat in its home's link subspace.
/// [`COPY_FIXED_BYTES`] plus the spans' own bytes.
pub const COPY_BYTES: u64 = COPY_FIXED_BYTES + 3 * MAX_SLOT_SPANS as u64 * SHALLOW_CONTENT_SPAN_BYTES;

/// The bytes one `links` entry's copy stages past its spans: the link's
/// mint, its deposit's three empty slots and its seat, homed in a trunk
/// member of the shallow end, the member's ordinal and the link's each
/// under 2³². A copy is this plus [`stored_span_bytes`] of every span of
/// its three slots, so a slot is priced at the spans the request spells;
/// [`COPY_BYTES`] is this at every slot's cap. A copy is priced at its
/// home's own bytes (`copy_fixed_bytes`): the link's address three times
/// over, in its mint, its deposit and its seat, and the home's once, as the
/// seat's document.
pub const COPY_FIXED_BYTES: u64 = 242;

/// The bytes one `links` entry's claim stages where the entry names an
/// original: the link's mint and its deposit — `from` the original's unit
/// span, `to` the copy's, the supersession class — unseated, as every claim
/// is, and homed beside the original; the claim's own ordinal, in both
/// records, the original's, and the copy's with its member's each under
/// 2³². A claim is priced at its own addresses' bytes (`claim_bytes`): its
/// link's twice, in its mint and its deposit, and its two ends' unit spans.
pub const CLAIM_BYTES: u64 = 225;

/// The bytes one `retract` entry stages: the retraction tuple's mint and
/// deposit — `from` the home's unit span, `to` the target's, the retraction
/// class — unseated, as `nullify` leaves it; homed in the trunk member its
/// target lies in, the member's ordinal — in the tuple's address in both
/// records, in the home's span and in the target's — the tuple's own, in
/// both, and the target's each under 2³². A retraction is priced at its
/// target's own bytes (`retraction_bytes`): the tuple's address twice, the
/// home's unit span and the target's.
pub const RETRACTION_BYTES: u64 = 231;

/// The bytes one `read_with` entry stages: the link's mint, its deposit —
/// `from` the edition's unit span, `to` the set's, the read-with type — and
/// its seat in the set's link subspace, the link's ordinal under 2³². A
/// read-with is priced at the set's and the edition's own bytes
/// (`read_with_bytes`): the link's address three times, the set's as the
/// seat's document, and the two unit spans.
pub const READ_WITH_BYTES: u64 = 266;

/// The bytes the re-window stages per piece at a kept place: one change of
/// the draft's one record (`ContentEdit`) — its ordinal, the width it
/// removes and its ispan count — placing one ispan, the published piece. A
/// place of several pieces is one change of as many ispans, so each piece
/// past a place's first stages an ispan's bytes ([`PLACED_ISPAN_BYTES`]) and is
/// priced at this figure all the same: an upper bound. The figure is the
/// change — its ordinal and its width each under 2³², and its ispan count —
/// around an ispan of the shallow end; a place is priced at the bytes
/// of the ispan it puts in — the fresh identity at the depth of the document
/// published into, or for a stray place the request's own ispan, the
/// published words it names.
pub const KEPT_PLACE_BYTES: u64 = 36;

/// The bytes the re-window stages once for each draft it re-windows,
/// whatever its places hold: its one record (`ContentEdit`) holding no
/// change. The draft's own address rides the record and is priced beside
/// this figure, at [`stored_tumbler_bytes`] of it.
pub const REWINDOWED_DRAFT_BYTES: u64 = 56;

/// The bytes one ispan of the shot's placement adds to the shot's
/// `ShotPlace` record: an ispan's start and width, at the shallow end — a
/// content element of eight components, its ordinal and the width each
/// under 2³². The record holds the ispans the shot placed and no ispan of its
/// base, so a shot's bytes follow its change. An ispan is priced at its own
/// bytes (`stored_ispan_bytes`): an ispan placed by reference at the start and
/// the width the request spells — ten bytes where its ordinal and its width
/// are under 128, kilobytes at the depth and the magnitudes the codec
/// admits — and a draft's words at the bytes of the fresh identity they are
/// placed as, under the document published into: this figure where that
/// document has five components.
pub const PLACED_ISPAN_BYTES: u64 = 18;

/// The bytes one stretch of a shot's stretch list adds to its `ShotPlace`
/// record: the stretch's start, its width and the positions placed in it,
/// three naturals each under 2³². A natural under 128 — a position near a
/// document's head, the width of a placement that removes none — is four
/// bytes fewer, so the figure is an upper bound for every stretch of a base
/// under 2³² positions.
pub const STRETCH_BYTES: u64 = 3 * WORD_BYTES;

/// The bytes the re-insert stages per UNIT, past the unit's own bytes: a
/// unit is what the commit stages as one mint and one content write
/// (M5's `Shot::reinserted_units` counts them) — a maximal run of
/// single-byte values, its range mint and its stretch, or an atom, its mint
/// and its write. The figure is measured at a shot's one unit, a run of
/// single bytes — of one byte and of four, a byte a position on top — its
/// first address's ordinal, in both records, and its count each under 2³²,
/// and bounds every other: an atom stages four bytes fewer, its mint
/// carrying a flag where a range's carries its count. So a unit holding `n`
/// bytes is priced `this + n`: an upper bound, within a few bytes a unit,
/// for every shot whose ordinals and counts are under 2³², and a megabyte
/// of typed text in one ispan costs this once. The unit's first address, in
/// its two records, is a content element of the document published into,
/// and is priced at that address's own bytes (`unit_bytes`).
pub const REINSERTED_UNIT_BYTES: u64 = 131;

/// The bytes the shot stages whatever it places: the member's mint and the
/// `ShotPlace` record holding no ispan, its terms carrying a count and a base
/// extent each under 2³², a base, a stretch list of no entry and the depth
/// of the chain, and its rendering-draft slot empty; the base's own address
/// is priced beside them, at [`stored_tumbler_bytes`] of it (skep #1111). A
/// count or an extent under 128 is four bytes fewer, and the birth shape,
/// with no base and no extent to carry, fewer again, so the figure bounds
/// every shot whose counts are under 2³² and whose member is minted on the
/// trunk of a document of five components, its ordinal under 2³², where it
/// is measured. The member's own address stands in both records, and the
/// two are priced at the bytes of the address the commit mints it at
/// (`member_address`): a member minted as a daughter of its base carries an
/// address one component longer, an ordinal's bytes more in its mint and in
/// its placing record, and is priced those. A shot
/// naming its rendering draft stages the draft's address in that slot
/// beside them, priced the same way, and one naming stretches each of
/// them at [`STRETCH_BYTES`].
pub const SHOT_BYTES: u64 = 156;

/// The bytes the mint form adds: the edition's mint under the account, the
/// edition's number a byte, as the shallow end's document's is. The mint is
/// priced at the address the account's chain hands out next
/// (`edition_mint_bytes`, `minted_of`), which the record holds once.
pub const EDITION_MINT_BYTES: u64 = 55;

/// The bytes the edition claim stages: its mint, its deposit — `from` the
/// edition's unit span, `to` the draft's, the edition class — and its seat.
/// One figure for either form: the edition the mint form mints and the
/// edition the document form names lie at one depth under the account, so
/// the claim's rows weigh the same (measured at both by
/// `tests/it/publication.rs`); the claim is homed in the edition, its
/// ordinal, in each of the three records, under 2³². The claim is priced at
/// the edition's and the draft's own bytes (`edition_claim_bytes`): its
/// link's address three times, the edition's as the seat's document, and
/// the two unit spans.
pub const EDITION_CLAIM_BYTES: u64 = 266;

/// The request-body cap of the frame routes, 8 MiB, as this crate states
/// it: the daemon's core owns the cap (`skep_core::limits::MAX_REQUEST_BODY`,
/// wire.md §Transport, "8 MiB on the frame routes") and pins the two equal.
/// No sum here reads it: a request well inside it can ask more staged bytes
/// than one transaction holds, which is why the bytes are priced
/// ([`price_staged_bytes`]) and never bounded by the body.
pub const REQUEST_BODY_BYTES: u64 = 8 * 1024 * 1024;

/// The bytes a natural under 2³² is written in at the most: what every
/// ordinal beneath a document, and every count, width, extent and position
/// a figure of the table holds, is priced at.
const WORD_BYTES: u64 = 5;

/// The bytes a ten-component commons address's unit span stores, the type
/// slot's span at the shallow end, as [`stored_span_bytes`] prices it.
const SHALLOW_TYPE_SPAN_BYTES: u64 = 22;

/// Returns the bytes `n` stores: its written length, as M1 answers it.
fn nat_bytes(n: &Nat) -> u64 {
    natural_len(n)
}

/// Returns the bytes `t` stores as the kernel encodes it: its written
/// length — its count of components and then each — as M1 answers it.
pub fn stored_tumbler_bytes(t: &Tumbler) -> u64 {
    sequence_len(t)
}

/// Returns the bytes `span` stores as the kernel encodes it: its start and
/// its width, each a tumbler ([`stored_tumbler_bytes`]).
///
/// The one spelling of a span's stored cost, which `tests/it/publication.rs`
/// holds to the journal's growth at two depths; the table's per-kind
/// figures carry their spans at this price, and a slot is priced at the
/// spans the request spells.
pub fn stored_span_bytes(span: &Span) -> u64 {
    stored_tumbler_bytes(span.start()) + stored_tumbler_bytes(span.width())
}

/// The bytes a trunk member's address stores at the shallow end, six
/// components (`1.0.1.0.65.k`), its ordinal under 2³²: what [`SHOT_BYTES`]
/// holds twice over.
const SHALLOW_MEMBER_BYTES: u64 = 11;

/// The bytes a document's address stores at the shallow end, five
/// components: what [`CORRESPONDENCE_RECORD_BYTES`] holds once, in its
/// seat.
const SHALLOW_DOCUMENT_BYTES: u64 = 6;

/// The bytes a link's address stores at the shallow end, eight components —
/// a document's five, the separator, the link subspace and the link's
/// ordinal, under 2³²: what [`CORRESPONDENCE_RECORD_BYTES`] holds three
/// times over, in its mint, its deposit and its seat.
const SHALLOW_LINK_BYTES: u64 = 13;

/// The bytes a content I-span stores at the shallow end, a start and a
/// width of eight components, the start's ordinal and the width's count
/// each under 2³²: what [`CORRESPONDENCE_RECORD_BYTES`] holds twice, its
/// `from` and its `to`.
const SHALLOW_CONTENT_SPAN_BYTES: u64 = 26;

/// Returns the bytes `ispan` stores in a record that carries it whole: its
/// start, a tumbler, and its width, a natural.
///
/// [`PLACED_ISPAN_BYTES`] at the shallow end where its ordinal and its width
/// each take five bytes; what an ispan placed by reference adds to the shot's
/// placing record at the depth and the magnitudes the request spells it.
fn stored_ispan_bytes(ispan: &Ispan) -> u64 {
    stored_tumbler_bytes(ispan.i_start().tumbler()) + nat_bytes(ispan.width())
}

/// Returns the most bytes the start of a piece of `ispan` stores: the ispan's
/// own start, its ordinal priced as the last the ispan reaches — a piece
/// opens at or past the ispan's start and before its reach, and a greater
/// ordinal is written in no fewer bytes.
fn piece_start_bytes(ispan: &Ispan) -> u64 {
    let start = ispan.i_start().tumbler();
    let first = ordinal(start);
    stored_tumbler_bytes(start) - nat_bytes(first) + nat_bytes(&(first + ispan.width()))
}

/// Returns the most bytes a piece of `ispan` stores as an ispan of its own: a
/// start within the ispan and a width no greater than the ispan's.
fn piece_ispan_bytes(ispan: &Ispan) -> u64 {
    piece_start_bytes(ispan) + nat_bytes(ispan.width())
}

/// Returns the most bytes a piece of `ispan` stores as an I-span: its start,
/// and a width as deep as the start — a zero for every component but the
/// last, then the count, no greater than the ispan's.
fn piece_span_bytes(ispan: &Ispan) -> u64 {
    let depth = ispan.i_start().tumbler().len();
    let zero = Nat::default();
    piece_start_bytes(ispan) + sequence_len(std::iter::repeat_n(&zero, depth - 1).chain([ispan.width()]))
}

/// Returns the bytes the address of a link homed in `home` stores: the
/// home's components, the separator, the link subspace and the link's
/// ordinal, which the commit mints, priced under 2³².
fn link_bytes(home: &Tumbler) -> u64 {
    let tail = [Nat::default(), link_subspace(), Nat::from(u32::MAX)];
    sequence_len(home.iter().chain(&tail))
}

/// The bytes a link's address stores homed in a trunk member of the shallow
/// end, nine components, the member's ordinal and the link's each under
/// 2³²: what [`COPY_FIXED_BYTES`] holds three times over and
/// [`RETRACTION_BYTES`] twice.
const SHALLOW_MEMBER_LINK_BYTES: u64 = 18;

/// The bytes a document's unit span stores at the shallow end: its address
/// and a width as deep. What [`READ_WITH_BYTES`] and
/// [`EDITION_CLAIM_BYTES`] each hold twice.
const SHALLOW_DOCUMENT_SPAN_BYTES: u64 = 12;

/// The bytes a trunk member's unit span stores at the shallow end, its
/// ordinal under 2³²: what [`RETRACTION_BYTES`] holds once, its `from`.
const SHALLOW_MEMBER_SPAN_BYTES: u64 = 18;

/// The bytes the unit span of a link homed in a document of the shallow end
/// stores, its ordinal under 2³²: what [`CLAIM_BYTES`] holds once, the
/// original's.
const SHALLOW_LINK_SPAN_BYTES: u64 = 22;

/// The bytes the unit span of a link homed in a trunk member of the shallow
/// end stores, the member's ordinal and the link's each under 2³²: what
/// [`CLAIM_BYTES`] holds once, the copy's, and [`RETRACTION_BYTES`] once,
/// the target's.
const SHALLOW_MEMBER_LINK_SPAN_BYTES: u64 = 28;

/// Returns the bytes `real` stores past the `shallow` ones a figure of the
/// table holds for the same address: none where it stores no more.
///
/// A flat kind's price is its constant and this for each address its
/// records carry, so the figure is the constant at the shallow end, grows
/// by exactly what a longer address writes, and is never under the
/// constant.
fn past(real: u64, shallow: u64) -> u64 {
    real.saturating_sub(shallow)
}

/// Returns `address` with each ordinal it holds beneath its document — a
/// version member's and a daughter's past the trunk, and an element's own —
/// no smaller than the widest natural under 2³², as the table prices every
/// such ordinal: the address a flat kind's figure is priced at for a home
/// or an end the request names.
///
/// A component above the document — the node's, the account's, the
/// document's own — stands as it is, at the bytes it writes; so do an
/// element's separator and its subspace, and an address of no document.
fn widened(address: &Address) -> Tumbler {
    let tumbler = address.tumbler();
    let Some(version) = document_of(address) else { return tumbler.clone() };
    let (trunk, version) = (trunk_of(&version).tumbler().len(), version.tumbler().len());
    let last = tumbler.len() - 1;
    let widest = Nat::from(u32::MAX);
    Tumbler::new(tumbler.iter().enumerate().map(|(at, component)| {
        let ordinal = (trunk..version).contains(&at) || (last >= version && at == last);
        if ordinal && *component < widest { widest.clone() } else { component.clone() }
    }))
    .expect("an address is nonempty")
}

/// Returns the bytes the unit span of `address` stores: the address and a
/// width as deep ([`stored_span_bytes`] of [`subtree_of`]).
fn unit_span_bytes(address: &Tumbler) -> u64 {
    stored_span_bytes(&subtree_of(address))
}

/// Returns the bytes a copy homed in `home` stages past its spans:
/// [`COPY_FIXED_BYTES`] at the home's own bytes.
///
/// The link's address stands in its mint, its deposit and its seat, and the
/// home's once, as the seat's document. `home` is the address the copy is
/// seated under as the commit writes it: the member's as minted, the
/// edition's, or a document's the request names.
fn copy_fixed_bytes(home: &Tumbler) -> u64 {
    COPY_FIXED_BYTES
        .saturating_add(past(link_bytes(home), SHALLOW_MEMBER_LINK_BYTES).saturating_mul(3))
        .saturating_add(past(stored_tumbler_bytes(home), SHALLOW_MEMBER_BYTES))
}

/// Returns the most bytes a link stages that is written into `home`, `spans`
/// being those of its three slots: its mint, its deposit and its seat.
///
/// It prices a link of a wider write as a publication's copy is priced: each
/// ordinal beneath the home's document counts at no fewer than five bytes,
/// and each span at its own.
pub fn price_link_bytes<'s>(home: &Address, spans: impl IntoIterator<Item = &'s Span>) -> u64 {
    spans.into_iter().map(stored_span_bytes).fold(copy_fixed_bytes(&widened(home)), u64::saturating_add)
}

/// Returns the bytes that the unit span of `address` stores, as
/// [`stored_span_bytes`] of the span built would answer, and builds none.
///
/// Its width is as deep as the address, a zero for each component but the
/// last and a one: a byte each.
pub fn stored_unit_span_bytes(address: &Tumbler) -> u64 {
    let one = Nat::from(1u32);
    stored_tumbler_bytes(address) + sequence_len(std::iter::repeat_n(&one, address.len()))
}

/// Returns the bytes the mint of the document at `document` stages, where the
/// document is made with nothing in it.
pub fn price_document_bytes(document: &Address) -> u64 {
    edition_mint_bytes(document.tumbler())
}

/// Returns the bytes a claim homed in `home` stages, `from` and `to` the
/// addresses its two ends name: [`CLAIM_BYTES`] at their own bytes.
///
/// The claim's link stands in its mint and its deposit, unseated, and each
/// end is a unit span. The constant's ends are two links' — an original
/// homed in a document and its copy homed in a member — so a claim between
/// two version members, a supersession's, spells shorter spans and is
/// priced at the constant until its members' addresses pass those.
fn claim_bytes(home: &Tumbler, from: &Tumbler, to: &Tumbler) -> u64 {
    CLAIM_BYTES
        .saturating_add(past(link_bytes(home), SHALLOW_LINK_BYTES).saturating_mul(2))
        .saturating_add(past(unit_span_bytes(from), SHALLOW_LINK_SPAN_BYTES))
        .saturating_add(past(unit_span_bytes(to), SHALLOW_MEMBER_LINK_SPAN_BYTES))
}

/// Returns the bytes the retraction of the link at `target` stages:
/// [`RETRACTION_BYTES`] at the target's own bytes.
///
/// The tuple is homed where its target is — the target's document, read off
/// the address — its address standing in its mint and its deposit, its
/// `from` the home's unit span and its `to` the target's. A target that
/// derives no document, which the plan refuses, is priced at the constant.
fn retraction_bytes(target: &Address) -> u64 {
    let Some(home) = document_of(target).map(|home| widened(&home)) else { return RETRACTION_BYTES };
    RETRACTION_BYTES
        .saturating_add(past(link_bytes(&home), SHALLOW_MEMBER_LINK_BYTES).saturating_mul(2))
        .saturating_add(past(unit_span_bytes(&home), SHALLOW_MEMBER_SPAN_BYTES))
        .saturating_add(past(unit_span_bytes(&widened(target)), SHALLOW_MEMBER_LINK_SPAN_BYTES))
}

/// Returns the bytes a read-with of `edition` with `set` stages:
/// [`READ_WITH_BYTES`] at the two documents' own bytes.
///
/// The link is homed in the set, its address in its mint, its deposit and
/// its seat and the set's as the seat's document; its `from` is the
/// edition's unit span and its `to` the set's.
fn read_with_bytes(set: &Address, edition: &Tumbler) -> u64 {
    let set = widened(set);
    READ_WITH_BYTES
        .saturating_add(past(link_bytes(&set), SHALLOW_LINK_BYTES).saturating_mul(3))
        .saturating_add(past(stored_tumbler_bytes(&set), SHALLOW_DOCUMENT_BYTES))
        .saturating_add(past(unit_span_bytes(edition), SHALLOW_DOCUMENT_SPAN_BYTES))
        .saturating_add(past(unit_span_bytes(&set), SHALLOW_DOCUMENT_SPAN_BYTES))
}

/// Returns the bytes the mint of `edition` stages: [`EDITION_MINT_BYTES`]
/// at the edition's own bytes, which the record holds once.
fn edition_mint_bytes(edition: &Tumbler) -> u64 {
    EDITION_MINT_BYTES.saturating_add(past(stored_tumbler_bytes(edition), SHALLOW_DOCUMENT_BYTES))
}

/// Returns the bytes the edition claim of `edition` over `draft` stages:
/// [`EDITION_CLAIM_BYTES`] at the two documents' own bytes.
///
/// The claim is homed in the edition, its link's address in its mint, its
/// deposit and its seat and the edition's as the seat's document; its
/// `from` is the edition's unit span and its `to` the draft's — the draft
/// the shot names, or the one a mint form naming none is priced as minting
/// first ([`minted_of`]). Where there is neither — the document form with
/// no draft, which the parse refuses beside a claim — the draft's span is
/// the constant's.
fn edition_claim_bytes(edition: &Tumbler, draft: Option<&Tumbler>) -> u64 {
    EDITION_CLAIM_BYTES
        .saturating_add(past(link_bytes(edition), SHALLOW_LINK_BYTES).saturating_mul(3))
        .saturating_add(past(stored_tumbler_bytes(edition), SHALLOW_DOCUMENT_BYTES))
        .saturating_add(past(unit_span_bytes(edition), SHALLOW_DOCUMENT_SPAN_BYTES))
        .saturating_add(draft.map_or(0, |draft| past(unit_span_bytes(draft), SHALLOW_DOCUMENT_SPAN_BYTES)))
}

/// Returns the bytes one unit of the re-insert stages past its own bytes:
/// [`REINSERTED_UNIT_BYTES`] at the bytes of `first`, the content element
/// the unit's first value is minted at, which its range mint and its
/// stretch each hold — an element of the document published into, its
/// ordinal priced under 2³².
fn unit_bytes(first: &Tumbler) -> u64 {
    REINSERTED_UNIT_BYTES.saturating_add(past(stored_tumbler_bytes(first), SHALLOW_LINK_BYTES).saturating_mul(2))
}

/// Returns the edition a publication writes under, and a new module's draft.
///
/// The edition is the trunk of the document the publication names; at the
/// mint form, the document the account's chain hands out next; and at the
/// mint form naming no draft, the edition at the number after that, with
/// the draft priced as minted ahead of it at that number — `None` at every
/// other form.
///
/// **The one read.** The mint form's edition is minted by the commit, and its
/// number is whatever the account's count has reached: no figure can hold
/// it at a byte. It is peeked off M3 as the mint itself computes it
/// (`M3State::mint_document`, which stages nothing), so every address the
/// commit writes under the edition — the member's, each fresh word's, each
/// record's — is priced at that number's own bytes. The peek tells a caller
/// nothing a probe does not: that a document stands at an address is
/// visible to every caller (PUB-1.14), and so is the next number of a
/// chain. Where the account is none — a mint the commit refuses — the
/// edition is priced as an account's first document. Read ahead of the
/// lock, as every figure of a price is: a mint landing between the read
/// and the commit moves the number on, and at the turn of a byte the
/// commit writes one more than priced wherever the edition's address
/// stands.
///
/// **A new module's frame.** A document's first publication is made
/// through a draft: the draft is minted, then its publication mints the
/// edition and names the draft, whose address the shot's placing record
/// holds ([`Shot::moves_base_of`]) and an edition claim's `to` names. A
/// mint form that names no draft is the frame of such a publication held before its
/// draft exists, which cannot name it, so it is priced at the addresses
/// that publication writes: the draft at the number the chain hands out
/// next — minted first — and the edition at the number after it
/// (`next_document_after`). The same frame naming the draft, once it is
/// minted there, and the draft's own publication priced from a panel then
/// answer these bytes, a mint landing between as above. A publication sent
/// with no draft at all — the commit mints the edition alone, at the
/// earlier number, and stages no draft's address — stages no more than
/// this: the price stays a bound, an address's bytes and at most a
/// number's turn of a byte above what such a commit writes.
fn minted_of<W: LinkWorld>(world: &W, target: &PublishTarget, shot: &Shot) -> (Tumbler, Option<Tumbler>) {
    let PublishTarget::Mint { account } = target else {
        return (target.term().tumbler().clone(), None);
    };
    let next = match world.m3().mint_document(account, true) {
        Ok((next, _)) => next.tumbler().clone(),
        Err(_) => Tumbler::new(account.tumbler().iter().cloned().chain([Nat::from(0u32), Nat::from(1u32)])).expect("an account is nonempty"),
    };
    if shot.draft.is_some() {
        return (next, None);
    }
    (next_document_after(&next), Some(next))
}

/// Returns the document an account's chain hands out after `document`.
///
/// It is `document`'s address with the last component the next ordinary
/// document's number. An account's documents are numbered densely from
/// [`FIRST_ORDINARY_DOCUMENT`] on, past its first document and the block of
/// well-known slots M3 reserves between the two, so the number after `n` is
/// `n + 1`, and after the first document's it is the first ordinary one.
fn next_document_after(document: &Tumbler) -> Tumbler {
    let last = document.len() - 1;
    let number = |n: &Nat| (n + 1u32).max(Nat::from(FIRST_ORDINARY_DOCUMENT));
    Tumbler::new(document.iter().enumerate().map(|(at, component)| if at == last { number(component) } else { component.clone() })).expect("a document's address is nonempty")
}

/// Returns the bytes one correspondence record of a piece of `ispan`, a
/// draft-native ispan, stages: [`CORRESPONDENCE_RECORD_BYTES`] at the depth
/// the record lies at.
///
/// The record's link is minted in the draft the ispan's identity is — the
/// ispan's origin document — so the link's own address, three components
/// past the draft's, stands in it three times, in its mint, its deposit and
/// its seat (`link_bytes`), and the draft's once, as the seat's document.
/// Its `from` is the piece's own I-span (`piece_span_bytes`) and its `to`
/// the fresh span it became, `fresh_span` bytes. The table's figure with
/// the shallow end's four addresses and two spans taken off, and these put
/// on: equal to it for a draft of five components whose words' ordinals and
/// widths take five bytes. An ispan whose start derives no document — which
/// the shot's admission refuses — is priced at the shallow draft's.
fn correspondence_bytes(ispan: &Ispan, fresh_span: u64) -> u64 {
    const PAST_ITS_ADDRESSES: u64 =
        CORRESPONDENCE_RECORD_BYTES - 3 * SHALLOW_LINK_BYTES - SHALLOW_DOCUMENT_BYTES - 2 * SHALLOW_CONTENT_SPAN_BYTES;
    let (link, draft) = document_of(ispan.i_start()).map_or((SHALLOW_LINK_BYTES, SHALLOW_DOCUMENT_BYTES), |home| {
        let draft = trunk_of(&home);
        (link_bytes(draft.tumbler()), stored_tumbler_bytes(draft.tumbler()))
    });
    PAST_ITS_ADDRESSES
        .saturating_add(link.saturating_mul(3))
        .saturating_add(draft)
        .saturating_add(piece_span_bytes(ispan))
        .saturating_add(fresh_span)
}

/// One ispan of a shot as the two prices read it (THE PIECES): the pieces the
/// commit can cut it into, by the family it lies in.
///
/// [`ispan_pieces`] answers it per ispan; [`price_staged_bytes`] prices each
/// piece's records from it, and the reads' price
/// (`price_publication_reads`) the re-window's splices, so the two read one
/// bound off one stab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IspanPieces {
    /// A draft-native ispan, of any named draft's identity, cut into at most
    /// this many pieces: one more than the endpoints of other draft-native
    /// ispans lying strictly inside its extent, since the pairing cuts an ispan
    /// only where an earlier ispan's minted piece begins or ends.
    Native(u64),
    /// An ispan of no named draft's identity that some list places — a STRAY,
    /// re-windowed through the records: one piece per correspondence record
    /// overlapping it that the caller may read, wherever homed, at least
    /// one.
    Stray(u64),
    /// An ispan of no named draft's identity that no list places: placed by
    /// reference, cut nowhere and re-windowed nowhere.
    Unplaced,
}

impl IspanPieces {
    /// Returns the pieces a list that places the ispan re-windows; none for an
    /// ispan no list places.
    pub(super) fn pieces(self) -> u64 {
        match self {
            IspanPieces::Native(pieces) | IspanPieces::Stray(pieces) => pieces,
            IspanPieces::Unplaced => 0,
        }
    }
}

/// Returns, for each of a request's `ispans` ispans, how many lists carry a
/// place at it: the rendering draft's `places` and each `also_places` entry
/// — one re-window per list that places the ispan.
///
/// Built once a request and read by every term that asks it — which ispans a
/// list places, for the pieces ([`ispan_pieces`]), and how many lists place
/// each, for the bytes (`staged_bytes`) — where asking the lists again for
/// every ispan costs a step an ispan for every entry, whatever the entries
/// carry. An entry of a list past the ispans is nothing's and is not read.
///
/// `steps` is charged one for every ispan, one for every entry of
/// `also_places` and one for every place of a list it reads: at most
/// `ispans + #entries + Σ min(#places of a list, ispans)` over the rendering
/// draft's list and each entry's, which is linear in what the request
/// carries. Request arithmetic: no world is read.
pub(super) fn placed_in(ispans: usize, places: &[Option<VPos>], also_places: &[AlsoPlaces], steps: &mut impl FnMut(u64)) -> Vec<u64> {
    steps(ispans as u64 + also_places.len() as u64);
    let mut placed = vec![0u64; ispans];
    for list in std::iter::once(places).chain(also_places.iter().map(|entry| entry.places.as_slice())) {
        let read = &list[..list.len().min(ispans)];
        steps(read.len() as u64);
        for (count, place) in placed.iter_mut().zip(read) {
            *count = count.saturating_add(u64::from(place.is_some()));
        }
    }
    placed
}

/// Returns each ispan of `shot`, in `ispans`' order, as [`IspanPieces`]: a
/// draft-native ispan's pieces bounded off the request, a stray's counted by
/// one stab at the caller's visibility class — `placed` answering whether
/// any list carries a place at an index, off the one count of them
/// ([`placed_in`]).
///
/// A draft-native ispan is one whose origin is a named draft's
/// ([`Shot::is_draft_native`] of its origin, the one test the commit's
/// placement asks); its pieces are bounded by the draft-native ispans'
/// endpoints, sorted — `O(n log n)` in them. An ispan of any other origin that
/// a list places is a stray, re-windowed through the records: one stab of
/// the TO slot by its span across every home, the correspondence records
/// overlapping it wherever homed that `readable` admits the home of
/// (`stray::readable_record_count` — the stab and the filter the commit's
/// own stray read makes), at least one. THE CLASS IS THE COMMIT's: a record
/// homed in a document the caller may not read is one the commit will not
/// read, so it is no piece — and counted, it would tell the caller how many
/// records in drafts it cannot read name a published span. Every other ispan
/// is [`IspanPieces::Unplaced`], and is read no further.
pub(super) fn ispan_pieces<W: LinkWorld>(
    world: &W,
    readable: &Visibility<'_, W>,
    shot: &Shot,
    placed: impl Fn(usize) -> bool,
) -> Vec<IspanPieces> {
    // The draft-native ispans' endpoints, sorted: the pieces bound reads them.
    let mut ends: Vec<Tumbler> = shot.reinserted_ispans().flat_map(|ispan| [ispan.i_start().tumbler().clone(), ispan.reach()]).collect();
    ends.sort();
    let pieces_bound = |ispan: &Ispan| -> u64 {
        let (start, reach) = (ispan.i_start().tumbler(), ispan.reach());
        let first = ends.partition_point(|end| end <= start);
        let past = ends.partition_point(|end| *end < reach);
        1 + past.saturating_sub(first) as u64
    };
    shot.ispans
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let origin = document_of(entry.ispan.i_start()).map(|d| trunk_of(&d));
            if origin.is_some_and(|origin| shot.is_draft_native(&origin)) {
                IspanPieces::Native(pieces_bound(&entry.ispan))
            } else if placed(index) {
                // The stray stab, across every home and at the caller's
                // visibility class: the records the commit may read, and
                // none it may not.
                IspanPieces::Stray(stray::readable_record_count(world, readable, &entry.ispan).max(1))
            } else {
                IspanPieces::Unplaced
            }
        })
        .collect()
}

/// Returns the units of `shot`'s re-insert as a price counts them: M5's
/// one count ([`Shot::reinserted_units`]) over `world`'s stored content
/// where `readable` admits EVERY draft the shot names, and nothing — no
/// unit, no byte, no stored piece read — where it does not admit one.
///
/// THE CLASS, for the count's reads. The count walks the stored pieces of
/// the named drafts' ispans, and what it answers says how each draft's
/// content is held: how many atoms, how many bytes, where a position holds
/// no value. A price is answered ahead of every other judgment of the
/// request — a transport's refusal ahead of its lock states its bytes before
/// the store has asked who owns a draft — so the count is asked only at the
/// caller's own class: of a draft the caller may not read it is told
/// nothing, whatever that draft holds. Nothing where one draft of several
/// is not admitted, the readable ones included, since the count is one walk
/// over all of them and such a shot stages nothing: the store refuses it at
/// its admission, ω of every named draft — an owner reads its own — ahead
/// of its count. So the price stays a bound on what the commit stages.
/// `steps` is the count's.
pub(super) fn reinsert_tally<W: ReinsertWorld>(
    world: &W,
    readable: &Visibility<'_, W>,
    shot: &Shot,
    steps: &mut impl FnMut(u64),
) -> UnitTally {
    if !shot.named_drafts().all(|draft| readable(world, &draft)) {
        return UnitTally::default();
    }
    shot.reinserted_units(world, steps).tally()
}

/// Prices the bytes a publication would stage, from the table: an UPPER
/// bound on what the kernel charges the transaction, read off the request,
/// one stab of every home's records per stray place, at the caller's
/// visibility class `readable`, one walk of the stored pieces its
/// re-insert reads (M5's count of its units), made only where that class
/// admits every draft the shot names, one read of the stored type of
/// each original a rest is named of, made only where that class admits the
/// original's home, one read of the head of the chain published into,
/// made only where that class admits the document, and, at the mint form,
/// one peek of the number the account's chain hands out next
/// (`minted_of`).
///
/// The terms, each at the table's figure, and those that carry an ispan of
/// the request or the member's address at the bytes of that ispan or address:
///
/// * the shot's fixed records ([`SHOT_BYTES`], the member's address in its
///   mint and in its placing record priced at the address the commit mints
///   it at — `member_address`: a trunk member's, the figure's own, or a
///   daughter's, one component longer in each), the address of the base the
///   shot names where it names one ([`stored_tumbler_bytes`] of its member,
///   in the terms' own slot), each stretch of that base the shot names
///   ([`STRETCH_BYTES`], the partition its placing record carries in place
///   of the base's ispans — so a shot that names its change is priced at the
///   ispans of the change, and one that sends its whole arrangement at every
///   ispan of it), the address of the draft whose base the shot
///   moves where it moves one ([`stored_tumbler_bytes`] of
///   [`Shot::moves_base_of`], in the placing record's own slot), the
///   edition's mint at the mint form (`edition_mint_bytes`, at the address
///   the account's chain hands out next, `minted_of`),
///   and the edition claim where the deposits claim, at either form
///   (`edition_claim_bytes`, at the edition's and the draft's addresses);
/// * per draft the commit re-windows — the rendering draft where `places`
///   carries a place, each `also` draft where its `also_places` entry does
///   — [`REWINDOWED_DRAFT_BYTES`] and [`stored_tumbler_bytes`] of the
///   draft's address: its one record, past the places it holds;
/// * per draft-native ispan — of any named draft, the rendering `draft`'s or
///   an `also` draft's — its PIECES (`IspanPieces::Native`) × (a placed ispan
///   and a correspondence record), and × a kept place beside PER LIST THAT
///   PLACES IT — the rendering draft's `places`, and each `also_places`
///   entry whose list carries a place at the entry, every such list
///   re-windowing its own draft at the ispan; an ispan overlapping no other is
///   one piece. Each of the three at its own depth: the ispan placed and the
///   ispan a kept place puts in are the fresh identity the words become, an
///   ispan under the document published into ([`PLACED_ISPAN_BYTES`] and
///   [`KEPT_PLACE_BYTES`] where that document has five components); the
///   record lies in the draft the ispan's identity is, the draft's address
///   in it four times, its `from` the request's ispan and its `to` the fresh
///   one (`correspondence_bytes`; [`CORRESPONDENCE_RECORD_BYTES`] where
///   draft and document both have five);
/// * the re-insert, per UNIT the commit would stage
///   ([`Shot::reinserted_units`], M5's one count of them over this world's
///   stored content — an atom, or a maximal run of single-byte values of an
///   unminted portion) [`REINSERTED_UNIT_BYTES`], at the bytes of the fresh
///   address it is minted at (`unit_bytes`), and the unit's own bytes: a
///   byte-run's its width, an atom's its length. A megabyte of typed text
///   in one run is one unit and its bytes; an atom of any length is priced
///   at its own. Where the store would refuse the re-insert the term prices
///   what the count counted to there, and the shot stages nothing: no unit
///   past the positions' budget, which the count reads nothing for; the
///   units' budget plus one, and the bytes of the units inside it, past the
///   units'; the units ahead of a position holding no value; and no unit
///   where `readable` does not admit a draft the shot names
///   (`reinsert_tally`), no stored piece of any draft read;
/// * per ispan of any other origin its own start and width as the request
///   spells them (`stored_ispan_bytes`: ten bytes for a start of eight
///   components whose ordinal, like the width, is under 128, kilobytes at
///   the depth and the magnitudes the codec admits), and per list that
///   places it — a STRAY ispan of published identity, the document's own or
///   another document's, re-windowed through the records in each draft
///   whose list carries a place at it — its pieces, one per record
///   overlapping it that the caller may read (`IspanPieces::Stray`, one
///   stab), × a kept place putting in a piece of that ispan
///   ([`KEPT_PLACE_BYTES`] at the same eight components);
/// * per `links` entry [`COPY_FIXED_BYTES`] at its home's own bytes
///   (`copy_fixed_bytes`: the member as minted, the edition, or the
///   document the entry names) + [`stored_span_bytes`] of
///   every span its three slots spell — an `addrs` element as its unit
///   span, a tag as the unit span of the member as minted, a `spans`
///   element as itself, and a member-position span as the fewer of its
///   width, the request's ispans and `MAX_SLOT_SPANS` content spans of the
///   edition's chain — and [`CLAIM_BYTES`] where it names an original, at
///   the original's address and the copy's (`claim_bytes`);
/// * per `retract` entry [`RETRACTION_BYTES`] at its target's address
///   (`retraction_bytes`), per `read_with` entry [`READ_WITH_BYTES`] at the
///   set's and the edition's (`read_with_bytes`), per `supersede` entry
///   [`CLAIM_BYTES`] — the daughter's claim, its two member-ended spans
///   shorter than the link-ended figure's until the members' own addresses
///   pass them;
/// * per `originals` entry [`RETRACTION_BYTES`], at the original's address,
///   and, where it names a rest, the fresh mark: [`COPY_FIXED_BYTES`], at
///   the original's home, + [`stored_span_bytes`] of every
///   rest span the request spells + [`stored_span_bytes`] of every span of
///   the original's type slot as stored, read by one `readlink` where
///   `readable` admits the original's home (`original_type_bytes`) — and
///   the shallow type span where it does not, as where no link stands at
///   the address: entries the plan refuses, priced alike, so the bytes do
///   not tell a link the caller may not read from no link at all.
///
/// An upper bound: the twin fence refuses before anything is staged, the
/// plan's skips (a retracted target, a standing read-with, a daughter
/// already claimed, an original already retracted) stage less, an
/// ispan named twice stages its identity once, a member-position end's
/// pieces merge where the member's ispans are I-adjacent, a place's pieces
/// past its first share its one change, and a unit past a shot's first, or
/// an atom, stages a few bytes under the unit's figure. A bound for every
/// address of the request's ispans, of its named drafts and of its base,
/// whatever their depth, with each ordinal the commit mints priced under
/// 2³². The figures that carry no ispan of the request are priced at the
/// addresses their records carry too, each at the bytes it writes past the
/// shallow end's (`past`): a unit's two records and the edition's mint and
/// claim under the document published into, a copy in the home it is
/// seated under — a member minted as a daughter among them, an ordinal
/// longer in each place the copy or a tag carries its address — a claim, a
/// retraction and a read-with between the links and the documents they
/// name; so a document, an account or a node numbered 128 or more, and an
/// account of any depth, is priced the byte or the component it adds
/// wherever a record carries it, each ordinal the request names beneath a
/// document at no fewer than five bytes. Request arithmetic — `ispan_pieces`'s,
/// and linear in the lists — plus the stray stabs, one `readlink` per rest
/// whose original's home the class admits, the head of the chain published
/// into where the class admits it, the next number of the account's chain
/// at the mint form (`minted_of`), and the count's walk of the
/// draft-native ispans' stored pieces, at most
/// M5's `MAX_REINSERTED_VALUES` of them and none past that budget;
/// saturating, so an absurd request prices at `u64::MAX`.
///
/// The caps alone do not bound these bytes — every list at its cap, and a
/// request well inside the body cap, can ask more than one transaction
/// holds — so this price, read ahead of the lock, and no sum of caps, is
/// what keeps a publication inside the transaction budget.
pub fn price_staged_bytes<W: LinkWorld + ReinsertWorld>(
    world: &W,
    readable: &Visibility<'_, W>,
    target: &PublishTarget,
    shot: &Shot,
    places: &[Option<VPos>],
    also_places: &[AlsoPlaces],
    deposits: &PublishDeposits,
) -> u64 {
    let placed = placed_in(shot.ispans.len(), places, also_places, &mut |_| {});
    let pieces = ispan_pieces(world, readable, shot, |index| placed[index] > 0);
    let by_draft = also_places_by_draft(also_places);
    let units = reinsert_tally(world, readable, shot, &mut |_| {});
    staged_bytes(world, readable, target, shot, deposits, &pieces, &placed, &rewindows(shot, places, &by_draft), units)
}

/// Returns the bytes the type slot of the fresh mark over a rest of the
/// original at `old` is priced at: the original's type slot as stored, read
/// at the class `readable`, and the shallow type span wherever that read is
/// not made or finds no link.
///
/// THE CLASS, for the rider's one read. A link's stored type says what kind
/// of link stands at an address, and a price is answered ahead of the plan's
/// own judgment of whose the original is, so the type is read only where
/// `readable` admits the original's home — the home read off the address by
/// [`document_of`], the link element's document, as the plan and the stray
/// read find a link's home. Where the class does not admit the home, where
/// the address derives no document, and where no link stands at it, the
/// figure is one, `SHALLOW_TYPE_SPAN_BYTES`: a link homed where the caller
/// may not read is priced as no link is, so the bytes answered do not tell
/// the two apart, and nothing of that link is read. The price stays a bound
/// on what the commit stages, since the plan refuses each of the three
/// (`plan_deposits`' (4′)): an address where no link stands is `Absent`,
/// and a link homed where the caller's class does not read is not the
/// caller's own — a principal's class admits every home it owns — and is
/// `NotOwner`; `Caller::System`, which passes ω, owns no home a claim onto
/// a mark could stand in, and is refused `Unclaimed`.
fn original_type_bytes<W: LinkWorld>(world: &W, readable: &Visibility<'_, W>, old: &Address) -> u64 {
    document_of(old)
        .filter(|home| readable(world, home))
        .and_then(|_| world.links().readlink(old))
        .map_or(SHALLOW_TYPE_SPAN_BYTES, |original| {
            original.type_slot().spans().map(stored_span_bytes).fold(0u64, u64::saturating_add)
        })
}

/// Returns [`price_staged_bytes`]'s figure over `pieces`, the shot's ispans
/// as [`ispan_pieces`] read them, `placed`, how many lists place each of them
/// ([`placed_in`]), `rewindows`, the documents the commit
/// re-windows, and `units`, the re-insert as M5's count tallied it — the
/// one body both prices share, so the reads' price stabs each stray once,
/// counts the lists' places once, groups the lists once for its two terms
/// and walks the draft's stored
/// pieces once for its units figure and these bytes. `readable` is the
/// class the rider's read is made at (`original_type_bytes`): the one read
/// of `world` this body makes, an original's stored type, is made only
/// where it admits the original's home.
#[allow(clippy::too_many_arguments)]
pub(super) fn staged_bytes<W: LinkWorld>(
    world: &W,
    readable: &Visibility<'_, W>,
    target: &PublishTarget,
    shot: &Shot,
    deposits: &PublishDeposits,
    pieces: &[IspanPieces],
    placed: &[u64],
    rewindows: &[Rewindow<'_>],
    units: UnitTally,
) -> u64 {
    // The shot's two fixed records, the member's address in each at the
    // bytes of the address it is minted at.
    let (edition, new_draft) = minted_of(world, target, shot);
    let member = member_address(world, readable, target, &edition, shot);
    let mut bytes = (SHOT_BYTES - 2 * SHALLOW_MEMBER_BYTES).saturating_add(stored_tumbler_bytes(&member).saturating_mul(2));
    if let Some(base) = &shot.base {
        bytes = bytes.saturating_add(stored_tumbler_bytes(base.member.tumbler()));
    }
    // The draft whose base the shot moves, in the placing record's own
    // slot: the one it names, or the one a new module's frame is priced as
    // minting first.
    if let Some(rendering) = shot.moves_base_of() {
        bytes = bytes.saturating_add(stored_tumbler_bytes(rendering.tumbler()));
    } else if let Some(draft) = &new_draft {
        bytes = bytes.saturating_add(stored_tumbler_bytes(draft));
    }
    // The partition a shot that names its change journals beside its ispans.
    bytes = bytes.saturating_add((shot.stretches.len() as u64).saturating_mul(STRETCH_BYTES));
    if target.mints() {
        bytes = bytes.saturating_add(edition_mint_bytes(&edition));
    }
    if deposits.claim {
        bytes = bytes.saturating_add(edition_claim_bytes(&edition, shot.draft.as_ref().map(Address::tumbler).or(new_draft.as_ref())));
    }
    // Per re-windowed draft its one record, past its places.
    for (draft, _) in rewindows {
        bytes = bytes.saturating_add(REWINDOWED_DRAFT_BYTES).saturating_add(stored_tumbler_bytes(draft.tumbler()));
    }
    // Per ispan its pieces' records, and a kept place's change per piece per
    // list that places it: the rendering draft's, and each `also` draft's —
    // every ispan at the bytes of the addresses it is journaled with. A
    // draft's words are placed, recorded and re-windowed as the fresh
    // identity they become, under the document published into; an ispan
    // placed by reference as the request spells it.
    let fresh = content_span_of(&edition);
    let content_span = stored_span_bytes(&fresh);
    let fresh_ispan = stored_tumbler_bytes(fresh.start()).saturating_add(WORD_BYTES);
    let change = KEPT_PLACE_BYTES - PLACED_ISPAN_BYTES;
    for ((entry, cut), &placed) in shot.ispans.iter().zip(pieces).zip(placed) {
        let ispan = &entry.ispan;
        match *cut {
            IspanPieces::Native(cut) => {
                bytes = bytes.saturating_add(cut.saturating_mul(fresh_ispan.saturating_add(correspondence_bytes(ispan, content_span))));
                bytes = bytes.saturating_add(placed.saturating_mul(cut.saturating_mul(change.saturating_add(fresh_ispan))));
            }
            IspanPieces::Stray(cut) => {
                bytes = bytes.saturating_add(stored_ispan_bytes(ispan));
                bytes = bytes.saturating_add(placed.saturating_mul(cut.saturating_mul(change.saturating_add(piece_ispan_bytes(ispan)))));
            }
            IspanPieces::Unplaced => bytes = bytes.saturating_add(stored_ispan_bytes(ispan)),
        }
    }
    // The re-insert: each unit's two records, at the bytes of the fresh
    // address it is minted at, and its own bytes.
    bytes = bytes.saturating_add(units.units.saturating_mul(unit_bytes(fresh.start()))).saturating_add(units.bytes);
    // The copies: their spans at the depth the request spells them at, a
    // tag's at the member's as the commit mints it.
    let tag_span = unit_span_bytes(&member);
    // The home a copy is seated under, as the commit writes it.
    let home_of = |named: &NamedAddress| match named {
        NamedAddress::Member => member.clone(),
        NamedAddress::Edition => edition.clone(),
        NamedAddress::Address(home) => widened(home),
    };
    let ispans = shot.ispans.len() as u64;
    let end_bytes = |end: &EndArg| -> u64 {
        match end {
            EndArg::Addrs(list) => list
                .iter()
                .map(|named| match named {
                    NamedAddress::Address(a) => stored_span_bytes(&subtree_of(a.tumbler())),
                    NamedAddress::Member | NamedAddress::Edition => tag_span,
                })
                .fold(0u64, u64::saturating_add),
            EndArg::Spans(list) => list.iter().map(stored_span_bytes).fold(0u64, u64::saturating_add),
            EndArg::Member(list) => list
                .iter()
                .map(|span| span.width.min(ispans).min(MAX_SLOT_SPANS as u64).saturating_mul(content_span))
                .fold(0u64, u64::saturating_add),
        }
    };
    for entry in &deposits.links {
        let home = home_of(&entry.home);
        bytes = bytes
            .saturating_add(copy_fixed_bytes(&home))
            .saturating_add(end_bytes(&entry.from))
            .saturating_add(end_bytes(&entry.to))
            .saturating_add(end_bytes(&entry.ty));
        if let Some(old) = &entry.old {
            // The claim, homed beside the original: the original's unit
            // span, and the copy's, a link of the copy's home.
            let beside = document_of(old).map_or_else(|| old.tumbler().clone(), |home| widened(&home));
            let copy = Tumbler::new(home.iter().cloned().chain([Nat::default(), link_subspace(), Nat::from(u32::MAX)])).expect("a home is nonempty");
            bytes = bytes.saturating_add(claim_bytes(&beside, &widened(old), &copy));
        }
    }
    for target in &deposits.retract {
        bytes = bytes.saturating_add(retraction_bytes(target));
    }
    for set in &deposits.read_with {
        bytes = bytes.saturating_add(read_with_bytes(set, &edition));
    }
    // A daughter's claim: homed in the document, from the daughter to the
    // member the commit mints.
    for daughter in &deposits.supersede {
        bytes = bytes.saturating_add(claim_bytes(&edition, &widened(daughter), &member));
    }
    // The rider: a retraction per original and, over a rest, the fresh mark
    // — the rest's spans as spelled and the original's type as stored, read
    // at the caller's class and priced as an absent link's where that class
    // does not admit the original's home.
    for entry in &deposits.originals {
        bytes = bytes.saturating_add(retraction_bytes(&entry.old));
        if entry.rest.is_empty() {
            continue;
        }
        // The fresh mark stands where the original does.
        let beside = document_of(&entry.old).map_or_else(|| entry.old.tumbler().clone(), |home| widened(&home));
        bytes = bytes
            .saturating_add(copy_fixed_bytes(&beside))
            .saturating_add(entry.rest.iter().map(stored_span_bytes).fold(0u64, u64::saturating_add))
            .saturating_add(original_type_bytes(world, readable, &entry.old));
    }
    bytes
}

/// Returns a content I-span of the chain of `edition`, as the
/// member-position form resolves to and as a draft's words are minted: the
/// edition's components then `0 · 1 · k` — the trunk's at the document
/// form, the minted edition's at the mint form ([`minted_of`]) — the depth
/// and the numbers the span's bytes turn on, the ordinal `k` and the span's
/// width the widest under 2³².
fn content_span_of(edition: &Tumbler) -> Span {
    const WIDEST: u32 = u32::MAX;
    let start = Tumbler::new(edition.iter().cloned().chain([0, 1, WIDEST].map(Nat::from))).expect("an edition's address is nonempty");
    let width = Tumbler::new(std::iter::repeat_n(Nat::from(0u32), start.len() - 1).chain([Nat::from(WIDEST)])).expect("nonempty");
    Span::new(start, width).expect("a displacement at the start's last component is T12-valid")
}

/// Returns a tumbler as long as the address the commit mints the member
/// at, each ordinal past the address it is minted under priced under 2³²:
/// what the shot's mint and its placing record each store of it.
///
/// The member is the next of the chain the shot's admission anchors it at
/// (M5's `publish`, the destination): the trunk's — the trunk's components
/// and one ordinal — for the birth shape, for a base that is still the
/// trunk's head, and for the bare document named as its base while no
/// member stands; the first member's daughter, two ordinals past the trunk,
/// for the bare document once a member stands; and THE BASE's OWN DAUGHTER,
/// the base's components and one ordinal, for a base the head has moved
/// past. At the mint form it is the first member of the edition the commit
/// mints, one ordinal past the edition's own address (`edition`,
/// [`minted_of`]).
///
/// THE CLASS, for the one read. Whether a member stands, and which is the
/// head, are read off M3 (`trunk_head`) only where `readable` admits the
/// document published into. Where it does not, the longer of the two
/// addresses the answer chooses between is priced — the base's daughter,
/// or the first member's — so the bytes tell nothing of a chain the caller
/// may not read, and stay a bound: such a shot is refused at its admission.
/// Where the head moves between this read and the commit the member may be
/// minted a component deeper than priced, an ordinal's bytes in each of its
/// two records, as every figure read ahead of the lock may move.
fn member_address<W: LinkWorld>(world: &W, readable: &Visibility<'_, W>, target: &PublishTarget, edition: &Tumbler, shot: &Shot) -> Tumbler {
    let under = |anchor: &Tumbler, ordinals: usize| {
        Tumbler::new(anchor.iter().cloned().chain(std::iter::repeat_n(Nat::from(u32::MAX), ordinals))).expect("an anchor is nonempty")
    };
    let PublishTarget::Document(doc) = target else { return under(edition, 1) };
    let trunk = trunk_of(doc);
    let Some(base) = &shot.base else { return under(trunk.tumbler(), 1) };
    // `Some(head)` where the chain may be read: the head, or none standing.
    let head = readable(world, &trunk).then(|| trunk_head(world.m3(), doc));
    if base.member == trunk {
        match head {
            Some(None) => under(trunk.tumbler(), 1),
            _ => under(trunk.tumbler(), 2),
        }
    } else {
        match head {
            Some(Some(head)) if head == base.member => under(trunk.tumbler(), 1),
            _ => under(base.member.tumbler(), 1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks the document after one is its account's next ordinary one.
    ///
    /// That is the number after it, and after an account's first document
    /// the first ordinary one, past the block of well-known slots; every
    /// component above the last stands, at any depth of account. It is the
    /// edition a mint form naming no draft is priced at, the draft priced
    /// where the chain hands out its next document.
    #[test]
    fn the_document_after_one_is_the_accounts_next_ordinary_document() {
        let t = |comps: &[u32]| Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty");
        for (document, after) in [
            (&[1, 0, 1, 0, 1][..], &[1, 0, 1, 0, FIRST_ORDINARY_DOCUMENT][..]),
            (&[1, 0, 1, 0, FIRST_ORDINARY_DOCUMENT], &[1, 0, 1, 0, FIRST_ORDINARY_DOCUMENT + 1]),
            (&[1, 0, 1, 0, 127], &[1, 0, 1, 0, 128]),
            (&[1, 200, 0, 300, 2, 0, 16_383], &[1, 200, 0, 300, 2, 0, 16_384]),
        ] {
            assert_eq!(next_document_after(&t(document)), t(after), "{document:?}");
        }
        let (at_127, at_128) = (t(&[1, 0, 1, 0, 127]), next_document_after(&t(&[1, 0, 1, 0, 127])));
        assert_eq!(stored_tumbler_bytes(&at_128), stored_tumbler_bytes(&at_127) + 1, "the turn of a byte is the edition's, where the draft takes the last number of one");
    }

    /// THE STORED BYTES ARE THE WRITTEN LENGTH. A tumbler's and a span's
    /// stored bytes are what the codec writes for them — at zero, at the
    /// edges of one byte and of a machine word, and far past a word, in a
    /// span at the shallow end and in a deep one — and the shallow figures
    /// the table is built from are what the functions price where every
    /// ordinal and width is the widest under 2³².
    #[test]
    fn the_stored_bytes_of_a_tumbler_and_a_span_are_their_written_length() {
        let t = |comps: &[u32]| Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty");
        let written = |value: &dyn erased::Written| value.written();
        let two_to = |bits: u32, more: u32| (Nat::from(1u32) << bits) + Nat::from(more);
        for part in [Nat::from(0u32), Nat::from(1u32), Nat::from(127u32), Nat::from(128u32), two_to(64, 0), two_to(64, 7), two_to(128, 9), two_to(12_288, 1)] {
            let tumbler = Tumbler::new([Nat::from(1u32), part.clone(), Nat::from(5u32)]).expect("nonempty");
            assert_eq!(stored_tumbler_bytes(&tumbler), written(&tumbler), "a component of {} bits", part.bits());
            assert_eq!(nat_bytes(&part) + 3, stored_tumbler_bytes(&tumbler), "its count, a one, the component and a five");
        }
        let content = Span::new(t(&[1, 0, 1, 0, 65, 0, 1, 1]), t(&[0, 0, 0, 0, 0, 0, 0, 1])).expect("a span");
        assert_eq!(stored_span_bytes(&content), written(&content));
        assert_eq!(stored_span_bytes(&content), (1 + 8) + (1 + 8), "a count and eight components of a byte each, twice");
        let wide = Span::new(t(&[1, 0, 1, 0, 65, 0, 1, 1]), t(&[0, 0, 0, 0, 0, 0, 0, 70_000])).expect("a span");
        assert_eq!(stored_span_bytes(&wide), 18 + 2, "a width of three bytes");
        let deep = Tumbler::new(std::iter::repeat_n(Nat::from(1u64 << 40), 200)).expect("nonempty");
        let deep_span = subtree_of(&deep);
        assert_eq!(stored_tumbler_bytes(&deep), 2 + 200 * 6, "a count of two bytes and six bytes a component");
        assert_eq!(stored_span_bytes(&deep_span), written(&deep_span));
        // The shallow figures: a natural under 2³² at its widest, a
        // document, and its member, its link and its content span with each
        // ordinal and width that wide.
        const WIDEST: u32 = u32::MAX;
        assert_eq!(nat_bytes(&Nat::from(WIDEST)), WORD_BYTES);
        assert_eq!(stored_tumbler_bytes(&t(&[1, 0, 1, 0, 65])), SHALLOW_DOCUMENT_BYTES);
        assert_eq!(stored_tumbler_bytes(&t(&[1, 0, 1, 0, 65, WIDEST])), SHALLOW_MEMBER_BYTES);
        assert_eq!(link_bytes(&t(&[1, 0, 1, 0, 65])), SHALLOW_LINK_BYTES);
        assert_eq!(link_bytes(&t(&[1, 0, 1, 0, 65])), stored_tumbler_bytes(&t(&[1, 0, 1, 0, 65, 0, 2, WIDEST])));
        let shallow = Span::new(t(&[1, 0, 1, 0, 65, 0, 1, WIDEST]), t(&[0, 0, 0, 0, 0, 0, 0, WIDEST])).expect("a span");
        assert_eq!(stored_span_bytes(&shallow), SHALLOW_CONTENT_SPAN_BYTES);
        assert_eq!(stored_tumbler_bytes(shallow.start()) + WORD_BYTES, PLACED_ISPAN_BYTES, "an ispan of the shallow end");
        assert_eq!(stored_span_bytes(&subtree_of(&t(&[1, 1, 0, 1, 0, 1, 0, 3, 23, 1]))), SHALLOW_TYPE_SPAN_BYTES);
        assert_eq!(STRETCH_BYTES, 15);
        // The flat kinds' shallow addresses: a link of a trunk member, and
        // the unit spans of a document, a member and a link of each.
        let (document, member) = (t(&[1, 0, 1, 0, 65]), t(&[1, 0, 1, 0, 65, WIDEST]));
        assert_eq!(link_bytes(&member), SHALLOW_MEMBER_LINK_BYTES);
        assert_eq!(unit_span_bytes(&document), SHALLOW_DOCUMENT_SPAN_BYTES);
        assert_eq!(unit_span_bytes(&member), SHALLOW_MEMBER_SPAN_BYTES);
        assert_eq!(unit_span_bytes(&t(&[1, 0, 1, 0, 65, 0, 2, WIDEST])), SHALLOW_LINK_SPAN_BYTES);
        assert_eq!(unit_span_bytes(&t(&[1, 0, 1, 0, 65, WIDEST, 0, 2, WIDEST])), SHALLOW_MEMBER_LINK_SPAN_BYTES);
    }

    /// A FLAT KIND IS ITS CONSTANT AT THE SHALLOW END, AND GROWS WITH ITS
    /// ADDRESSES ALONE. Each kind priced at the shallow end's addresses —
    /// a document numbered under 128 beneath a node and an account
    /// numbered so, its ordinals whatever they are — is its constant; a
    /// document numbered 128, an account numbered so and a deeper account
    /// each add what the address writes, once for each place the kind's
    /// records carry it; and an address shorter than the constant's — a
    /// copy homed in a document where the figure's is a member — is priced
    /// at the constant, never under it. An ordinal the request names
    /// beneath a document is priced at five bytes, and at its own past
    /// 2³².
    #[test]
    fn a_unit_spans_bytes_are_those_of_the_span_built() {
        for address in ["1", "1.0.1.0.65.0.2.300", "1.4294967295.0.1.0.7.3"] {
            let address = Tumbler::new(address.split('.').map(|n| n.parse::<Nat>().expect("a number"))).expect("nonempty");
            assert_eq!(stored_unit_span_bytes(&address), stored_span_bytes(&subtree_of(&address)));
        }
    }

    #[test]
    fn a_flat_kind_is_its_constant_at_the_shallow_end_and_grows_with_its_addresses() {
        let at = |comps: &[u32]| skep_address::validate(Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty")).expect("an address");
        const WIDEST: u32 = u32::MAX;
        // The numbers of a home — its node's, its account's and its
        // document's — and the bytes its address writes past the shallow
        // end's: one for a number of two bytes, and a sub-node numbered so
        // its component and two.
        let homes: [(&[u32], u32, u64); 6] = [(&[1, 0, 1], 65, 0), (&[1, 0, 1], 127, 0), (&[1, 0, 1], 128, 1), (&[1, 0, 1], 16_384, 2), (&[1, 0, 300], 65, 1), (&[1, 200, 0, 300], 65, 3)];
        for (account, number, grown) in homes {
            let under = |tail: &[u32]| at(&[account, &[0, number], tail].concat());
            let (document, member, link, member_link) = (under(&[]), under(&[3]), under(&[0, 2, 7]), under(&[3, 0, 2, 7]));
            let wide_member = widened(&member);
            // A unit span's width is as deep as its start: a component of
            // the node's adds a byte to it too.
            let deeper = (account.len() - 3) as u64;
            assert_eq!(copy_fixed_bytes(&wide_member), COPY_FIXED_BYTES + 4 * grown, "{account:?}, document {number}: a copy");
            assert_eq!(copy_fixed_bytes(document.tumbler()), COPY_FIXED_BYTES + (4 * grown).saturating_sub(4 * WORD_BYTES), "{account:?}, document {number}: a copy homed in a document is never under the constant");
            assert_eq!(claim_bytes(document.tumbler(), &widened(&link), &widened(&member_link)), CLAIM_BYTES + 4 * grown + 2 * deeper, "{account:?}, document {number}: a claim");
            assert_eq!(retraction_bytes(&member_link), RETRACTION_BYTES + 4 * grown + 2 * deeper, "{account:?}, document {number}: a retraction");
            assert_eq!(read_with_bytes(&document, document.tumbler()), READ_WITH_BYTES + 6 * grown + 2 * deeper, "{account:?}, document {number}: a read-with");
            assert_eq!(edition_mint_bytes(document.tumbler()), EDITION_MINT_BYTES + grown, "{account:?}, document {number}: the edition's mint");
            assert_eq!(edition_claim_bytes(document.tumbler(), Some(document.tumbler())), EDITION_CLAIM_BYTES + 6 * grown + 2 * deeper, "{account:?}, document {number}: the edition's claim");
            assert_eq!(unit_bytes(content_span_of(document.tumbler()).start()), REINSERTED_UNIT_BYTES + 2 * grown, "{account:?}, document {number}: a unit");
        }
        // An ordinal beneath a document: five bytes for any under 2³², its
        // own past that; the numbers above the document as they are.
        let member = at(&[1, 0, 1, 0, 128, 3]);
        assert_eq!(widened(&member), Tumbler::new([1, 0, 1, 0, 128, WIDEST].map(Nat::from)).expect("nonempty"));
        assert_eq!(widened(&at(&[1, 0, 1, 0, 128, 3, 9, 0, 2, 7])), Tumbler::new([1, 0, 1, 0, 128, WIDEST, WIDEST, 0, 2, WIDEST].map(Nat::from)).expect("nonempty"), "a daughter's link: both version ordinals and the link's");
        let huge: Nat = Nat::from(1u32) << 40u32;
        let far = skep_address::validate(Tumbler::new([1u32, 0, 1, 0, 65, 0, 2].map(Nat::from).into_iter().chain([huge.clone()])).expect("nonempty")).expect("an address");
        assert_eq!(widened(&far).iter().next_back(), Some(&huge), "an ordinal past 2³² at its own bytes");
        assert_eq!(widened(&at(&[1, 0, 300])), at(&[1, 0, 300]).tumbler().clone(), "an address of no document as it is");
    }

    /// What the codec writes for a value, in bytes.
    mod erased {
        pub(super) trait Written {
            fn written(&self) -> u64;
        }

        impl<T: serde::Serialize> Written for T {
            fn written(&self) -> u64 {
                bincode::serialized_size(self).expect("a value has a written size")
            }
        }
    }

    /// How many lists carry a place at `index`, as it was first spelled:
    /// every entry of `also_places` asked again for the one ispan. `steps` is
    /// charged one for the rendering list and one for each entry asked.
    fn placed_in_a_scan(places: &[Option<VPos>], also_places: &[AlsoPlaces], index: usize, steps: &mut impl FnMut(u64)) -> u64 {
        steps(1 + also_places.len() as u64);
        let rendering = u64::from(places.get(index).is_some_and(Option::is_some));
        let also = also_places.iter().filter(|entry| entry.places.get(index).is_some_and(Option::is_some)).count() as u64;
        rendering.saturating_add(also)
    }

    /// A request's two lists of places over `ispans` ispans: the rendering
    /// draft's, a place at every sixteenth ispan, and `entries` entries of
    /// `also_places`, each a short list with a place at its last ispan — or
    /// none, every fifth — the first of them one entry past the ispans.
    fn lists(ispans: usize, entries: usize) -> (Vec<Option<VPos>>, Vec<AlsoPlaces>) {
        let at = |ordinal: usize| VPos::content(Nat::from(ordinal as u64 + 1));
        let draft = skep_address::validate(Tumbler::new([1u32, 0, 1, 0, 70].map(Nat::from)).expect("nonempty")).expect("a document");
        let places = (0..ispans).map(|index| (index % 16 == 0).then(|| at(index))).collect();
        let also = (0..entries)
            .map(|j| {
                let length = if j == 0 { ispans + 1 } else { j % 8 + 1 };
                let places = (0..length).map(|index| (index + 1 == length && j % 5 != 0).then(|| at(index))).collect();
                AlsoPlaces { draft: draft.clone(), places }
            })
            .collect();
        (places, also)
    }

    /// THE LISTS' PLACES ARE COUNTED ONCE A REQUEST. How many lists place
    /// each ispan is the first spelling's answer at every ispan — asked of
    /// every ispan of a request of 4,096 ispans and 256 entries, and of an ispan in
    /// every seven of one of 65,536 ispans and 4,096 entries — and is counted
    /// in steps linear in what the request carries: within four steps an
    /// ispan and an entry at the larger, where asking the entries again for
    /// each ispan is a step an ispan for every entry, 268 million.
    #[test]
    fn the_lists_that_place_each_ispan_are_counted_once_a_request() {
        for (ispans, entries, every) in [(4_096usize, 256usize, 1usize), (1 << 16, 4_096, 7)] {
            let (places, also) = lists(ispans, entries);
            let mut counted = 0u64;
            let placed = placed_in(ispans, &places, &also, &mut |steps| counted += steps);
            assert_eq!(placed.len(), ispans, "a count an ispan, and none for an entry past the ispans");
            let carried: usize = also.iter().map(|entry| entry.places.len().min(ispans)).sum();
            assert_eq!(counted as usize, ispans + entries + ispans + carried, "{ispans} ispans, {entries} entries: a step an ispan, an entry and a place read");
            assert!(counted as usize <= 4 * (ispans + entries), "{ispans} ispans, {entries} entries: {counted} steps, past four an ispan and an entry");
            let mut scanned = 0u64;
            for index in (0..ispans).step_by(every) {
                assert_eq!(placed[index], placed_in_a_scan(&places, &also, index, &mut |steps| scanned += steps), "{ispans} ispans, {entries} entries: ispan {index}");
            }
            let scan_of_all = (ispans * (1 + entries)) as u64;
            assert_eq!(scanned, scan_of_all.div_ceil(every as u64 * (1 + entries) as u64) * (1 + entries) as u64, "the first spelling: a step an entry for every ispan asked");
            assert!(counted * 64 < scan_of_all, "{ispans} ispans, {entries} entries: {counted} steps where the scan of every ispan takes {scan_of_all}");
            assert!(placed.iter().any(|count| *count > 1) && placed.contains(&0), "the shapes reach an ispan two lists place and an ispan none does");
        }
    }
}
