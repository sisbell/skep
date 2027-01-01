//! The one concrete `World` and the one central `Record` enum.
//!
//! Beside them stand the `WorldState` implementation, the accessor-trait
//! implementations, and the record lifts — the Engine Composition Contract's
//! "The engine crate assembles" block, realized verbatim for the four
//! state-contributing stores (M3, M4, M5, M7) — plus the four things the
//! assembled world carries that no store does: its checkpoint format stamp,
//! the identity slice (AUTH's key table and claim, `identity`), the exception
//! set (`crate::publication`) and the grant fold (`crate::grants`).
//! M6/M8/M9/M10 contribute no slice and no record variant, so nothing of
//! theirs appears here but one role impl, M10's `PublicationWorld` seam.

// The identity slice's seat: the fold hook and the fold's seam over this
// world.
mod identity;

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use skep_address::{document_of, shift, Address, Nat};
use skep_arrangement::{HasM5, M5Rec, M5State};
use skep_content::{ContentStore, ContentStretch, ContentWrite, HasContent};
use skep_febe::EditionClaim;
use skep_identity::IdentityState;
use skep_kernel::{RebuildError, Seq, WorldState};
use skep_links::{HasLinks, LinkRec, LinkState};
use skep_namespace::{HasM3, M3Rec, M3State};

use crate::grants::{self, Grants, UniversalGrantIndexRow};
use crate::publication::{self, Drafts};

/// The one concrete world: every store's authoritative slice, composed.
///
/// It is composed per the contract (§The engine crate assembles), each field
/// named for the store whose slice it is. Fields are crate-private — every
/// reader outside this crate, the stores included, reaches a slice through
/// its accessor trait (contract hard rule: "Reach slices through accessor
/// traits, never field access on a concrete world"); the assembler's own
/// code, which is all of this crate, reads the fields directly.
///
/// Field order is the compatibility surface, not the field names: M2
/// checkpoints a world through bincode, which encodes a struct as its fields
/// in declaration order and carries no names, so a rename is byte-neutral for
/// recovery and a reordering is not. The `FormatStamp` leads, and that is
/// load-bearing: it is the first thing a decoder reads, so a checkpoint body
/// written under any other format count, or under none — the
/// pre-publication-bit layout above all (PUB-7.8) — is refused at byte 0 by a
/// value comparison, before any slice's bytes are read as another's. Which
/// bases reach that word at all, and what count 1 names for the rest, is
/// `FormatStamp`'s card. A body past that word that this build's layout does
/// not read is refused naming the slice its decode stopped in and the format
/// (`slice`). The two skip-serialized fields — `drafts` and `grants` — sit
/// outside the surface: neither occupies a byte. The identity slice is the
/// last serialized field and is read through the door the four store slices
/// are: a body that ends before it, or whose bytes there do not decode, is
/// refused naming it, and no body decodes to a world without its table.
///
/// **Canonical bytes.** This type's serialization *is* the checkpoint body
/// M2 hashes into its header (`body_hash`, which a published head names), so
/// it must be a function of the world's contents on any process and any
/// machine. The engine's part holds by construction: the stamp is a
/// constant, the five slices serialize in declaration order, the identity
/// slice's maps are ordered maps keyed by address and by fingerprint
/// (AUTH-1.40's shape, which `skep-identity`'s suite pins as bytes), and the
/// only hash-ordered structures the engine's own fields hold — the exception
/// set and the grant fold — are `#[serde(skip)]`. Each slice's part is its
/// store's, stated at its own `Serialize`. A field added here joins the
/// obligation: a derived one stays skipped, and an authoritative one
/// serializes in an order that is a function of its contents. M2's golden
/// suite holds it over this type across the dev edge
/// (`two_processes_write_one_history_to_one_checkpoint_byte_string`: two
/// processes, each with its own hashers, write one history to one checkpoint
/// byte string).
///
/// **Invariant.** A world's derived state agrees with its authoritative
/// state: concretely, M7's skip-serialized hints, M4's line-break counts and
/// the engine's own two derived indexes, the exception set and the grant
/// fold. M4's counts hold on every path and are no part of what follows:
/// each of its folds counts the entry it adds, and its slice's own decode
/// counts every entry it has read, so a decoded world answers the line
/// reads as the folded one does. Of the rest, two construction paths
/// establish it, and the third does not.
/// [`World::genesis`] establishes it, each slice arriving from its own
/// genesis constructor, the exception set seeded off M3's slice with the one
/// draft that slice registers, and the grant fold empty over a world with no
/// link; and
/// [`WorldState::rebuild_derived`] re-establishes it, which M2 runs over
/// every base it loads, before replay — at open, and again for every world
/// [`crate::Engine::world_at`] reconstructs from a base read from disk or
/// genesis, while one standing on a root M2 holds starts from a world the
/// invariant already holds of, a live root or one an open seeded — which is
/// why that method states the invariant as its own postcondition and why a
/// reconstruction is servable as it stands.
/// [`WorldState::apply`] preserves it: each arm folds
/// exactly the derived structures its records can move — a store's hints
/// inside that store's fold, and each engine index on the arm its doc names —
/// under the premise that doc states (no record publishes a document), so a
/// kernel whose root satisfies it satisfies it at every commit. Every
/// `Engine::check_hints` this crate's suite runs over a live engine checks
/// exactly that. The `Deserialize` derived below establishes none of the
/// rest — it leaves M7's hints empty, so every typed slice reads as absent,
/// no supersession edge exists, nullification is invisible, `Active` equals
/// `Audit` and `stab` — every region read and constrained descriptor —
/// matches nothing; it leaves the exception set empty, so every document reads
/// as published (the fail-open sign PUB-7.5 names, in the one place it is
/// reachable); and it leaves the grant fold empty, whose sign runs the other
/// way (PUB-7.68), so every grant reads as ungiven. The two therefore fail in
/// opposite directions over one unrebuilt world, and no single answer looks
/// wrong. So a world decoded from bytes is not one until the rebuild has run
/// over it. That gate cannot be closed here: `WorldState: DeserializeOwned`
/// forces the impl to exist, and this type is public, so the only defence is
/// the discipline of the one mode that skips the rebuild —
/// `Durability::InMemory` installs the passed world as the root exactly as
/// given, and [`crate::EngineStores::new`] states the precondition for the
/// kernels built that way. M7's type registry is outside the hazard: it is
/// that module's compiled format constant, not carried state, so nothing
/// about it can arrive unrebuilt.
///
/// **Three obligations.** They are the ones `WorldState` places on this type
/// that M2 cannot check, each discharged by a fact about the slices rather
/// than about this file. `Clone` must be cheap, because M2 clones a world per
/// `transact` while holding the applier lock: every collection in the world
/// that grows with it is `im`-persistent — the five slices', the exception
/// set's, and every one the grant fold holds (`Grants`' card lists them)
/// alike — and the rest is values that do not grow (the link slice's
/// per-slot index vector, which a link's arity bounds, and the identity
/// slice's claimant address), so the `..self.clone()` in
/// [`WorldState::apply`] copies a fixed handful of roots and small values and
/// no element of any collection that grows, whatever the world holds. `Drop`
/// must not unwind, because a world's destructor runs wherever its last
/// reference goes — the superseded root's as M2's `transact` returns, after
/// the commit, where an unwind hands the caller a panic in place of the `Ok`
/// it was owed: no type in the world's closure implements a `Drop` that can
/// panic. And this type's and [`Record`]'s `Deserialize` must terminate and
/// must not exhaust the stack on any byte string, and M2 names the two shapes
/// that break that. The closure holds no recursive type, so decode depth is a
/// property of the types and not of the bytes; and no sequence in it has an
/// element that decodes from zero bytes — every element carries bytes of its
/// own, a length prefix or the byte or digit it is — so a hostile length
/// prefix runs out of input instead of spinning the decoder. A slice that
/// moves to an eagerly-copied collection, grows a recursive value, or holds a
/// sequence of zero-sized elements breaks one of these where the obligation's
/// own text is a crate away.
#[derive(Clone, Serialize, Deserialize)]
pub struct World {
    /// The checkpoint format this layout is — first, so it is read first.
    pub(crate) format: FormatStamp,
    #[serde(deserialize_with = "namespace_slice")]
    pub(crate) namespace: M3State,
    #[serde(deserialize_with = "content_slice")]
    pub(crate) content: ContentStore,
    #[serde(deserialize_with = "arrangement_slice")]
    pub(crate) arrangement: M5State,
    #[serde(deserialize_with = "links_slice")]
    pub(crate) links: LinkState,
    /// The identity slice (AUTH-2.79): the board's key table and claim.
    ///
    /// It is AUTH's `IdentityState`, a fold over the credential deposits of
    /// the link slice above it, stepped by [`WorldState::apply`] at each such
    /// deposit's commit (AUTH-2.80, AUTH-2.66) and checkpointed with the
    /// world, which is what lets a reopen and every historical read answer
    /// the table the live fold answered: the fold's verdicts depend on the
    /// order the deposits committed in, and the journal is the one record of
    /// that order. Authoritative in the checkpoint sense — serialized, last
    /// of the serialized fields, and never rebuilt from the deposits (no
    /// order to rebuild by) — though derived in the fold's. Every world
    /// carries it: genesis holds the fold's own genesis table, and a
    /// checkpoint body holds the table's bytes as its last, read through the
    /// door every slice is read through (`slice`) — so a body that ends
    /// before them, or whose bytes there do not decode, is refused naming
    /// this slice and its base passed over, as for any slice, and
    /// [`skep_identity::HasIdentity`] reads a field that is always there.
    /// The field's serde form is AUTH-1.40's compatibility surface, which
    /// freezes with the first checkpoint a served board writes: the table's
    /// own bytes, nothing ahead of them.
    #[serde(deserialize_with = "identity_slice")]
    pub(crate) identity: IdentityState,
    /// The exception set (PUB-7.5): derived, never checkpointed.
    ///
    /// It is seeded by [`WorldState::rebuild_derived`] and folded by
    /// [`WorldState::apply`], so a decoded world holds it empty until the
    /// rebuild runs (the invariant note above).
    #[serde(skip)]
    pub(crate) drafts: Drafts,
    /// The grant fold (PUB-1.31): the second derived index.
    ///
    /// It is over the link slice — seeded by [`WorldState::rebuild_derived`],
    /// folded by [`WorldState::apply`] on the `Links` arm, with no checkpoint
    /// slice. Empty on a decoded world until the rebuild runs, exactly as
    /// `drafts` is; its failure sign is the exception set's the other way
    /// (PUB-7.68 — a seeded fold is empty only where no link is an admitted
    /// record of the grants class).
    #[serde(skip)]
    pub(crate) grants: Grants,
}

/// The opaque `Debug`: the type name and nothing of the state.
///
/// A world's rendering is a `WorldDump` (`crate::dump`, behind its feature):
/// deterministic, byte-comparable and asked for. This is what a caller's own
/// `#[derive(Debug)]` gets for holding a world, as `Engine`'s is for holding
/// an engine, and every public type in this crate answers one.
///
/// Opaque rather than structural for volume: the slices' own `Debug`s would
/// put every stored value (`content`, by address and byte length — `Val`
/// never renders a byte) and whole registries (`namespace`, `links`) into a
/// `dbg!`.
impl fmt::Debug for World {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("World").finish_non_exhaustive()
    }
}

/// The World checkpoint format: the version [`World`]'s byte layout is.
///
/// The high 32 bits spell `SKPW`; the low 32 are the layout count, and `1`
/// names every layout this crate has written (below). A slice's layout change
/// is a World layout change, and the count moves with it once a served board
/// exists: every older checkpoint then refuses at this word instead of
/// decoding one slice's bytes as another's. While no served board exists the
/// owner's no-stamp ruling holds instead: the change lands under the count
/// that stands, the dev boards are re-seeded and the kernel's golden
/// regenerated under the current stamps, and a body written before the change
/// is refused at decode rather than misread — named by the store slice the
/// decode stopped in and this format (`slice`), with the kernel's
/// no-migration remedy at the end of the line an exhausted fallback chain
/// writes (PUB-1.2). The author who changes a slice is a store's, with no
/// edge to this file, so the rule is held where it meets them:
/// `each_slice_serializes_the_fields_the_format_count_names` pins every
/// slice's top-level fields to the count, and a store that pins its slice's
/// bytes whole fails below that level: M4's map and M5's slice, each message
/// naming this card's debt, and the identity slice's encodings (AUTH-1.40).
///
/// `1` names eighteen layouts, each the one before it with one change: the
/// first carries M3's publication bit; the second appends M5's birth memo to
/// its slice, and the third the shot terms after it; the fourth appends the
/// identity slice after M7's (AUTH-2.79); the fifth holds each of M4's
/// entries as a value or a stretch — a tagged enum where a bare value stood —
/// and gains the stretch record, [`Record::ContentStretch`]; the sixth
/// appends the fork sources to the arrangement slice; the seventh appends
/// the position map to the namespace slice; the eighth appends the
/// arranged-at positions to the arrangement slice, and the ninth the draft
/// bases after them (B3-S10). The next three change an entry beneath the
/// arrangement slice's top level: the tenth gives each draft base the marker
/// of the merge its draft carries, the eleventh the markers stamped on that
/// draft since its base last moved at a shot, and the twelfth gives each
/// member's shot terms the base its shot was made against (skep #1111). The
/// thirteenth appends the copied counts — each forked or staged document's
/// count of its source the copy took — after the draft bases. The
/// fourteenth changes two entries beneath the arrangement slice's top
/// level again: each member's shot terms gain the shot's stretch list and
/// the depth of its chain of bases after the base, and the provenance
/// relation is two maps where one stood — the spans appended, then the
/// ispan-lists named for the documents a snapshot minted. The fifteenth
/// leads the arrangement slice with a table of the nodes its ispan-lists are
/// held as, each shared node once, and writes every list — a document's
/// content and link lists, and each list the provenance relation names —
/// as the id of its root in that table, where the fourteenth wrote each
/// list as its ispans. The sixteenth leads the arrangement slice with the
/// origins its ispans name — an ispan start's components but its ordinal, each
/// origin once, in the order the fold first placed an ispan of each — ahead of
/// the node table, and writes an ispan that fits two machine words as three:
/// its origin's place among those origins, its first ordinal and its width
/// — in a leaf of the node table and among the provenance relation's
/// appended spans alike — where the fifteenth wrote each ispan and each span
/// as its whole addresses; an ispan that does not fit two words is written
/// whole, as before. The seventeenth writes every number of no fixed width
/// in M1's one spelling (`skep_address::written`): every tumbler a slice
/// holds — each address, each span's two, each key, each origin of the
/// arrangement slice's leading table — as its count of components and then
/// each component, and every natural that stands outside one — a frontier's
/// count, an ispan's width, an extent, a shot's terms, a marker's count — each
/// number seven bits a byte for as long as it needs, where the sixteenth
/// wrote a tumbler as an eight-byte count of its components and each
/// natural as an eight-byte count of 32-bit digits and its digits. The
/// widths M2's codec lays — a collection's count, a tag, a position, a
/// place's three words — stand as they were. The eighteenth writes the
/// identity slice as the table's own bytes, where the seventeenth wrote one
/// byte ahead of them: the tag of an option, always the one that says a
/// value follows, which a build that read a body without the slice as a
/// world without its table wrote for the table it carried.
///
/// No base any build wrote in the first reaches this word through a header
/// this build loads: every one carries an M2 stamp older than this build's,
/// which M2 refuses at load by name, with the no-migration remedy (PUB-1.2).
/// A body in a later layout but the eighteenth, under a current header,
/// does reach the decoder and is not refused at this word, and each change
/// it predates meets it further in. One written before the eighteenth
/// meets the change at the identity slice's first count, the count of its
/// keyed accounts: the tag and the count's first seven bytes are read as a
/// count, one at the least, and the count's last byte — zero, short of 2^56
/// accounts — as the first account's address, a tumbler of no component,
/// which no tumbler is
/// (`a_base_written_before_the_identity_slice_lost_its_tag_fails_to_decode`
/// holds it on a table that holds no account and on one that holds some).
/// One written before the seventeenth as well
/// meets the spelling at the first tumbler the namespace slice holds, the
/// anchor of its first frontier: the eight-byte count that tumbler opened
/// with is read as a count of one byte, and the zero bytes after it as that
/// many components, zeros, which the anchor's own door refuses (T4)
/// (`a_base_written_before_the_one_spelling_of_a_number_fails_to_decode`
/// holds it; every world holds a frontier, genesis's among them). The
/// changes below it are each told of a body that differs by that change
/// alone. One written before the sixteenth meets
/// the origins where its node table begins, so that table's count is read
/// as the origins' and its first node as an origin — an address, whose
/// count of components is read off the node's kind, a leaf of places'
/// zero: no component, which no tumbler has — and one whose slice holds no
/// list is read whole, a count late, the slice's last count taken off M7's
/// first bytes and M7's own off the identity slice's, which is left a byte
/// where its count would stand and refused
/// (`a_base_written_before_the_origins_fails_to_decode` holds it
/// on a slice that holds a list and on one that holds none). One written
/// before the fifteenth as well meets the origins where its arrangement
/// map begins, so that map's count is read as theirs and its first key, a
/// document's address, as an origin, which no document is
/// (`a_base_written_before_the_node_table_fails_to_decode` holds it
/// on a slice that holds a list and on one that holds none); one written
/// before the fourteenth as well would meet the provenance relation's
/// second map where its birth extents begin, and each shot-terms entry
/// short of its last two fields; no test here holds that refusal to one
/// shape. A body whose content entries are bare
/// values fails at its first such entry, whose value's length prefix reads as
/// an entry tag no variant or an overlong stretch (skep-content's suite pins
/// both shapes); one that passes its content map — an empty one, or one of
/// tagged entries — meets the arrangement slice short of its fork sources,
/// its arranged-at positions, its draft bases or its copied counts, none of
/// which carries a default; a body written before the position map reads the
/// content slice's bytes as that map and every slice after it as the one
/// before, and runs off the body's end
/// (`a_base_written_before_the_position_map_fails_to_decode` holds it on
/// genesis and on worlds holding links). One holding a draft-base entry
/// written before the marker or the stamps reads the bytes after that
/// entry's last field — the next entry's key, or M7's slice — as the fields
/// it lacks. Where those are the stamps, the decode runs off the body's end
/// or meets an address T4 refuses
/// (`a_base_written_before_the_marker_stamps_fails_to_decode` holds each
/// shape); skep-arrangement's suite refuses a lone entry written before
/// either. One holding a shot-terms entry written before the base reads the
/// byte after that entry's extent — the next entry's key, or the fork
/// sources' count — as the base's option tag
/// (`a_base_written_before_the_shot_base_fails_to_decode` holds each
/// shape). Every such refusal names the slice the decode stopped in and this
/// format, and the board then opens from an older base, or from genesis
/// where its journal still reaches it, replaying its per-byte frames into
/// one-byte values the readers serve as they serve any value.
///
/// A body that ends where the identity slice would begin is refused there
/// as a body cut short in any slice is, naming the identity slice: no
/// layout this count names is read as a world without its table. So the
/// count names layouts beside the current one whose bodies reach the
/// decoder: the cost the no-stamp ruling accepts.
/// A body in the first layout under a current header — which only hand-built
/// bytes produce — still fails to decode, and not by chance:
/// `a_base_written_before_the_birth_memo_fails_to_decode` states why, in the
/// encodings of M5's and M7's slices, and pins the refusal on each shape it
/// branches on, so a change beneath a slice's top level that moved the
/// misreading fails there.
///
/// PUB-7.8: a pre-publication checkpoint must fail to decode rather than
/// resolve to everything-published. Two doors hold it. M2 refuses, by its own
/// stamp, every base written under an older M2 format, which is every
/// pre-publication one; and this stamp refuses such a body under a current
/// header at its first word — a pre-stamp body opens with M3's frontier-map
/// length, a small count, never this word. So this door's own job is the one
/// M2's stamps cannot do: a World layout that moves under an M2 stamp that
/// does not. A checkpoint either door refuses hands M2's fallback chain its
/// turn (PUB-7.9; `OpenError::BadCheckpoint` states the chain) — never a
/// decoded world with an empty set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FormatStamp;

/// The World's format stamp: the word `FormatStamp` writes and demands back.
///
/// It stands at the head of every checkpoint body. Public for the one caller
/// above that names it, the daemon's version line, which renders it as the
/// refusal below does (`{:#018x}`); re-exported at the crate root.
pub const WORLD_FORMAT: u64 = 0x534B_5057_0000_0001;

impl Serialize for FormatStamp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(WORLD_FORMAT)
    }
}

impl<'de> Deserialize<'de> for FormatStamp {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<FormatStamp, D::Error> {
        let found = u64::deserialize(deserializer)?;
        if found == WORLD_FORMAT {
            Ok(FormatStamp)
        } else {
            Err(serde::de::Error::custom(format!(
                "world checkpoint format {found:#018x} is not this build's {WORLD_FORMAT:#018x}: \
                 a base written under another World layout — the pre-publication-bit layout \
                 above all (PUB-7.8) — must fail to decode, never default"
            )))
        }
    }
}

/// Decodes one slice of a checkpoint body, naming it in a refusal.
///
/// Each of [`World`]'s five slices decodes through it — the four stores' and
/// the identity slice — past the format word, so the body it reads carries
/// this build's stamp — and M2 hands over
/// only bytes that passed their header's checksum and hash. A slice that does
/// not decode is therefore no damage: a build with another layout of this
/// format wrote the body, an older one most often, as the no-stamp ruling
/// lets it (`FormatStamp`'s card). The refusal says that first, then names
/// the slice the decode stopped in — where it stopped, which need not be the
/// slice whose layout moved, a misaligned body reading one slice's bytes as
/// the next one's — then gives the decoder's own words, which tell two
/// refusals in one slice apart. It names no remedy: the kernel writes the
/// no-migration remedy after it where the fallback chain is exhausted, and
/// keeps it off a base the open passed over (AUTH-2.86).
///
/// # Errors
///
/// The slice's own refusal, re-raised in those words as the codec's custom
/// error, so the kernel still reads it as a body that would not decode.
fn slice<'de, T, D>(name: &str, deserializer: D) -> Result<T, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    T::deserialize(deserializer).map_err(|refusal| {
        serde::de::Error::custom(format_args!(
            "a body in another layout of world format {WORLD_FORMAT:#018x}, an older build's \
             most often: its {name} slice does not decode under this build's layout (the \
             decoder's words: {refusal})"
        ))
    })
}

/// Decodes the namespace slice through [`slice`].
///
/// # Errors
///
/// [`slice`]'s refusal, naming `namespace`.
fn namespace_slice<'de, D: Deserializer<'de>>(deserializer: D) -> Result<M3State, D::Error> {
    slice("namespace", deserializer)
}

/// Decodes the content slice through [`slice`].
///
/// # Errors
///
/// [`slice`]'s refusal, naming `content`.
fn content_slice<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ContentStore, D::Error> {
    slice("content", deserializer)
}

/// Decodes the arrangement slice through [`slice`].
///
/// # Errors
///
/// [`slice`]'s refusal, naming `arrangement`.
fn arrangement_slice<'de, D: Deserializer<'de>>(deserializer: D) -> Result<M5State, D::Error> {
    slice("arrangement", deserializer)
}

/// Decodes the links slice through [`slice`].
///
/// # Errors
///
/// [`slice`]'s refusal, naming `links`.
fn links_slice<'de, D: Deserializer<'de>>(deserializer: D) -> Result<LinkState, D::Error> {
    slice("links", deserializer)
}

/// Decodes the identity slice through [`slice()`].
///
/// The last of a body's bytes: one that ends before them is refused here as
/// a slice cut short is, the decoder's words saying the input ran out.
///
/// # Errors
///
/// [`slice()`]'s refusal, naming `identity`.
fn identity_slice<'de, D: Deserializer<'de>>(deserializer: D) -> Result<IdentityState, D::Error> {
    slice("identity", deserializer)
}

/// The one central record enum: one variant per store record type.
///
/// It is the contract's (§The engine crate assembles), each variant named for
/// the store whose delta it carries.
///
/// Two store crates name their own slice and record types by module ordinal
/// — `M3State`/`M3Rec`/`apply_m3`, `M5State`/`M5Rec`/`apply_m5`, and the
/// accessor methods `m3()`/`m5()` with them — while a slice here is named for
/// what it holds. So the seam reads `Record::Namespace(x) => …apply_m3(x)`
/// and `HasM3::m3` returns the `namespace` field: the store's word on the
/// store's side of the seam, the slice's word on this one. Neither side is a
/// mis-transcription of the other.
///
/// The engine only `From`-lifts and folds these — it never constructs a
/// store's record (M4's `ContentWrite` fields and M5's `M5Rec` variants are
/// non-constructible here by design, so each store's sole-constructor
/// invariant survives assembly). Variant order carries the same bincode
/// obligation as `World`'s fields: variants encode by index, so a rename is
/// byte-neutral for replay and a reordering is not.
///
/// One variant per record kind of each state-contributing store — M3, M4, M5
/// and M7, M4 carrying two kinds, with M6/M8/M9/M10 contributing none — so
/// the set grows with the decomposition, which is why it is
/// `#[non_exhaustive]`: a store that starts carrying a slice, or a second
/// record kind, adds a variant here — appended, as the fifth is — and
/// `match` exhaustiveness over a public enum is a promise the assembler has
/// no reason to make to a caller that only ever lifts and folds.
///
/// `Debug` is the whole of what a holder can read a record by, and it is the
/// four stores' own: each gives its variant's account of itself, and M4's
/// two report a byte length where the value or the stretch is (`Val`'s own
/// `Debug`, and `ContentStretch`'s), so a content blob never renders into a
/// log. A journal inspector or a harness holding a central record has no
/// accessor to reach past it, by design, since a store's record is that
/// store's to describe.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Record {
    /// The namespace store's record, folded into the `namespace` slice.
    Namespace(M3Rec),
    /// The content store's value record, folded into the `content` slice.
    Content(ContentWrite),
    /// The arrangement store's record, folded into the `arrangement` slice.
    Arrangement(M5Rec),
    /// The link store's record, folded into the `links` slice.
    Links(LinkRec),
    /// M4's second record kind: a run of single-byte values held as one record.
    ///
    /// The run is of consecutive single-byte values written by one insert or
    /// one publish shot, held as one record and one map entry, folded by
    /// [`ContentStore::apply_stretch`]. Index 4, appended after `Links`, so
    /// the other four keep the indexes a journal written without it encodes
    /// them by.
    ContentStretch(ContentStretch),
}

/// Returns whether `stretch` lies within its document's content frontier.
///
/// The frontier is the content chain's, in `namespace` — the second site of
/// the one-number check M5's staging step makes (`a range mint and its
/// stretch carry one number`): the fold sees M3's slice and M4's together,
/// live and on replay, the one place a record decoded from bytes is held to
/// the chain. The stretch's reach, `first ⊕ len`, is at or below the next
/// address the chain would mint — `ordinal(first) + len − 1 ≤ the frontier`.
/// A home M3 never registered, or a key with no document, has no frontier to
/// hold the stretch to and is not judged here: the mint path never issues
/// one, and a release build's mis-routed key is the store card's own warning.
fn stretch_within_frontier(namespace: &M3State, stretch: &ContentStretch) -> bool {
    let Some(home) = document_of(stretch.addr()) else { return true };
    let Some(next) = namespace.next_content_address(&home) else { return true };
    shift(stretch.addr().tumbler(), &Nat::from(stretch.len())) <= *next.tumbler()
}

impl WorldState for World {
    type Record = Record;

    /// Folds `r` into this world: the one fold step (M2's `apply` obligation).
    ///
    /// It dispatches each variant into its store's own pure/total/deterministic
    /// fold, replacing that store's slice and the engine state that rides its
    /// arm (below; contract §The engine crate assembles). No semantics here —
    /// the folds own every decision. `at`, the position of the commit the
    /// record belongs to (DOCTRINE D1: a position is a fold input), goes to
    /// the two stores that keep one — M3, whose position map dates every
    /// document, member and link an `Allocate` mints, and M5, whose
    /// arranged-at map dates each document's last change of arrangement and
    /// whose base records stamp the marker they carry — and to no other: M4
    /// and M7 keep no position, so their arms do not read it, and neither
    /// does either index that rides an arm. [`WorldState::sealed`] rests on
    /// exactly that list.
    ///
    /// Two derived indexes ride these arms, one apiece, each on the arm whose
    /// records can move it (PUB-7.7's fold half). The exception set rides the
    /// M3 arm (`publication::fold`), folded beside M3's slice from M3's own
    /// answers about the record just folded, so the registration and the
    /// membership reach a reader in one snapshot. The grant fold rides the
    /// Links arm (`grants::fold`), from the deposit just folded, so a grant
    /// and the link carrying it likewise reach a reader together.
    ///
    /// Neither arm refolds the other's index, and for the grant fold that is
    /// a premise rather than an omission. Grant admission reads the exception
    /// set, which the M3 arm moves, so an M3 record could in principle turn
    /// an unadmitted grant into an admitted one. None can: M3 writes a
    /// document's publication bit once, at the record that registers it, so
    /// the set only ever gains entries and no later record publishes a home
    /// that was a draft when its grant landed. That is the same
    /// time-invariance `grants::seed` rests on and states in full — a publish
    /// transition would break both halves at once, under-granting live and
    /// over-granting at the next restart.
    ///
    /// The identity slice rides the Links arm too, after the link and the
    /// grant fold have landed (AUTH-2.80): `identity::fold` steps the slice
    /// from the deposit just folded, over this post-deposit world as the
    /// fold's ctx — so the record bytes the deposit names, the home's owner
    /// and account-hood and its birth state are read as of this very commit
    /// (AUTH-2.66's "evaluated at the deposit's commit"), live and on every
    /// replay alike — with the two fast exits that leave every non-credential
    /// deposit, which is nearly every link, un-folded at the cost of an arity
    /// test and at most three span comparisons.
    ///
    /// Every arm ends `..self.clone()`, which carries each unnamed field
    /// through as it is. So a derived index added to [`World`] is folded by
    /// exactly the arms that name it here, and — because
    /// [`WorldState::rebuild_derived`] destructures rather than updates — it
    /// cannot reach a load path unanswered.
    ///
    /// Total over what M2 hands it: a record a store's gate staged, or one
    /// replayed from a journal those gates wrote, folded over a world that
    /// satisfies [`World`]'s invariant.
    ///
    /// # Panics
    ///
    /// Panics over a record no gate could stage, where the `expect`s and the
    /// owner assertion reachable from its arms fail, and where M3's fold
    /// refuses, on every build, an allocation that is not its chain's next:
    /// they discharge facts M7's fold asserts first and M3's ops establish,
    /// and [`crate::Engine::open`] states where that lands. A debug build also
    /// fail-stops on a content stretch past its document's content frontier
    /// (`stretch_within_frontier`), and where the identity hook asserts
    /// (`identity::fold` states where).
    fn apply(&self, at: Seq, r: &Record) -> World {
        match r {
            Record::Namespace(x) => {
                let namespace = self.namespace.apply_m3(at, x);
                let drafts = publication::fold(&self.drafts, &namespace, x);
                World { namespace, drafts, ..self.clone() }
            }
            Record::Content(x) => World { content: self.content.apply_write(x), ..self.clone() },
            Record::ContentStretch(x) => {
                // The fold-side check of the one number two records carry
                // (`stretch_within_frontier`): a debug build fail-stops on a
                // stretch past its chain's frontier; a release build folds
                // it, the fold staying total and silent as M2 asks of
                // `apply` — the wedge it would leave is the staging site's to
                // refuse, and this site's to name.
                debug_assert!(
                    stretch_within_frontier(&self.namespace, x),
                    "a content stretch reaches past its document's content frontier: the range \
                     minted and the stretch written carry two numbers"
                );
                World { content: self.content.apply_stretch(x), ..self.clone() }
            }
            // The commit position rides into M5's fold as into M3's: the
            // arrangement slice keeps, per document, the position its
            // content arrangement last changed at (the arranged-at map), for
            // the five in-place edits' stale-edit check.
            Record::Arrangement(x) => {
                World { arrangement: self.arrangement.apply_m5(at, x), ..self.clone() }
            }
            Record::Links(x) => {
                // The grant fold rides the Links arm, from the record just
                // folded (PUB-7.7's fold half): a `t_grant` deposit that
                // admits joins the fold, a revoking one withdraws the grant
                // it names, a `t_replaces` pair re-decides the grant it
                // follows, and the link and the grant it carries reach a
                // reader in one snapshot. A link deposit changes neither M3
                // nor the exception set, so both are read as they stand.
                // Then the identity slice's step, over the world the deposit
                // has just entered (AUTH-2.80) — the one place a commit moves
                // the slice.
                let links = self.links.apply_link(x);
                let grants = grants::fold(&self.grants, &self.namespace, &self.drafts, x);
                identity::fold(World { links, grants, ..self.clone() }, x)
            }
        }
    }

    /// Returns the staged world of a transaction of more than one record at
    /// the transaction's own position: M2's seal, answered without folding
    /// any record a second time.
    ///
    /// `self` was folded record by record at each record's own place in the
    /// journal; what M2 installs is the world those records fold to from
    /// `base` each at `at`. The two differ in the positions the folds kept
    /// and in nothing else, by three facts about [`WorldState::apply`]'s
    /// arms. Two slices keep a position: M3's position map, and M5's
    /// arranged-at map with the markers its base records stamp. No fold
    /// reads one: M3's asks only whether an address has an entry, M5's
    /// copies a draft's stamps and compares none, and the Links arm's grant
    /// and identity folds read M3's owners and seats, the exception set and
    /// M4's values. And no arm branches on `at`. So the world sealed is
    /// `self` with those positions moved — each slice's own to move
    /// (`M3State::restamped`, `M5State::restamped`), over the records that
    /// are its own — and the content slice, the links slice, the identity
    /// slice and both derived indexes as the pushes left them. A slice that
    /// starts keeping a position, or a fold that starts reading one, joins
    /// this method or returns the transaction to M2's default, which folds
    /// every record again;
    /// `a_transaction_of_many_records_installs_the_world_a_replay_from_genesis_derives`
    /// holds the two equal over every record kind.
    ///
    /// The world is destructured rather than updated, as the rebuild below
    /// does it, so a field added to [`World`] cannot be sealed unanswered.
    ///
    /// **Cost.** One pass over the transaction's records, and per record
    /// that kept a position the lookups its slice's method states: no world
    /// is cloned, no record folded, and no node of a map copied that the
    /// transaction's own folds did not make.
    fn sealed(self, base: &World, records: &[Record], at: Seq) -> World {
        let World { format, namespace, content, arrangement, links, identity, drafts, grants } =
            self;
        let minted = records.iter().filter_map(|record| match record {
            Record::Namespace(minted) => Some(minted),
            _ => None,
        });
        let arranged = records.iter().filter_map(|record| match record {
            Record::Arrangement(arranged) => Some(arranged),
            _ => None,
        });
        World {
            format,
            namespace: namespace.restamped(&base.namespace, minted, at),
            content,
            arrangement: arrangement.restamped(arranged, at),
            links,
            identity,
            drafts,
            grants,
        }
    }

    /// Rebuilds the derived state at load: the one statement of the order.
    ///
    /// It is the recovery order — the one place the cross-store rebuild
    /// sequence at load is stated (it runs once, before replay; M2 §7).
    ///
    /// Order: M3 → M4 → M5 → M7, the stores' dependency (DAG) order, then the
    /// engine's two derived indexes — the exception set (PUB-7.7's seed half,
    /// `publication::seed`, which reads M3's slice), then the grant fold
    /// (`grants::seed`, which reads M3's slice, M7's rebuilt slice and the
    /// seeded exception set).
    ///
    /// The store half of that order is future-proofing, and no test can hold
    /// it. A store's hint rebuild may only ever read slices upstream of it (a
    /// downstream read would invert the module DAG), so dependency order is
    /// the one that stays right once a rebuild starts consulting another
    /// slice. As built none does — M3 is fully serialized, and M4's one
    /// derived structure, its line-break counts, is counted by its slice's
    /// own decode (M2's default identity for both; their docs say so), M5's
    /// `rebuild_derived` is the identity (no skip-serialized hints in v1),
    /// and M7's recomputes its hints from its own links map, under a
    /// registry that is a compiled constant rather than state — so every
    /// permutation of the four recovers the same world, and no test can tell
    /// one from another.
    ///
    /// The engine half is what the order rests on: two edges, each with its
    /// reason and the test that fails when it is crossed.
    ///
    /// * The grant seed runs after `links.rebuild_derived()`. It enumerates
    ///   the grants class through `LinkState::type_slice`, which answers off
    ///   M7's skip-serialized typed-slice hint, and a decoded slice holds that
    ///   hint empty — so over unrebuilt links the class reads empty, the seed
    ///   admits nothing, and a restart closes every grant. Only a real load
    ///   shows it: `Engine::check_hints` rebuilds a live world's clone, whose
    ///   hints are already current, so the tests that fail when this edge is
    ///   crossed are the ones that load a base holding a grant —
    ///   `the_fold_re_seeds_across_a_restart_and_an_empty_map_grants_nothing`
    ///   among them.
    /// * The grant seed runs after the exception set's, and is handed the
    ///   seeded set. Grant admission's published clause is a miss on that set,
    ///   and an empty one reads every home published — so the seed would
    ///   admit at load a draft-homed grant the live fold refused, and a
    ///   restart would open a private document. A load and
    ///   `Engine::check_hints` both show it, since the check's rebuild runs
    ///   this same order:
    ///   `a_restart_does_not_admit_a_grant_the_live_fold_refused` fails
    ///   across a restart, and `a_grant_homed_in_a_draft_doc_1_is_inert`
    ///   fails on the check.
    ///
    /// The exception set's own seed reads M3's slice alone, which M3's
    /// identity rebuild has restored verbatim, so it has no edge beyond
    /// coming after M3.
    ///
    /// The identity slice takes no part in the order: it is authoritative,
    /// carried by the body as the store slices are and refused with it at
    /// the decode where its bytes do not read (`slice`), so nothing of it is
    /// left for a rebuild to seed or to find missing.
    ///
    /// **Cost.** It is the two seeds', each stated at its own:
    /// `publication::seed` walks M3's documents and pays, per draft, one owner
    /// lookup — `M3State::account_seat`, one point lookup in the principal
    /// registry, never ω's walk of the whole of it — and `grants::seed` pays
    /// one per grant-typed link homed in a published document. So beside the
    /// two store rebuilds, which are M5's and M7's to state (M3's slice takes
    /// none), this recovery is linear in the documents and the grant-typed
    /// links, up to the logarithm of each lookup, and every factor is the
    /// store's size rather than a caller's. A walk of Π per draft or link
    /// would make it a product of two such sizes, each grown by one
    /// committed write, which whatever serves historical reads would pay per
    /// reconstruction it admits that reads its base from disk or genesis —
    /// one that stands on a base M2 holds runs no rebuild. This is what M2's
    /// `Kernel::world_at` means where its own cost names this method and
    /// does not size it — so a caller reading that figure for a historical
    /// reconstruction reads this one for the rest of it.
    ///
    /// # Errors
    ///
    /// None. M2's trait gives the method a refusal for a base it cannot seed
    /// from, and no arm here answers one: every slice a decoded world holds
    /// decoded, the identity slice among them, so a base that lacks one was
    /// refused before this ran. It answers `Ok` always.
    ///
    /// # Panics
    ///
    /// Panics, fail-stop, on every arm: the store rebuilds composed here
    /// run over state that was just deserialized, and M7's asserts what it
    /// needs of it — that every stored link key is T4-valid and element-level,
    /// and that every slot its fold classifies is level-uniform — as the seed
    /// asserts that every draft has an owner. With no error channel for those,
    /// a base that violates any of them panics rather than returning — inside
    /// `Kernel::open` and `Kernel::world_at` alike, after that checkpoint
    /// loaded, so M2's next-older-base fallback does not get its turn. A base
    /// that cannot load is the other case, and the one this method never sees:
    /// it is refused before any rebuild — at M2's header for a base under
    /// another M2 stamp, and at `FormatStamp`'s word or later in the decode
    /// for a body in another World layout (that card states which bases reach
    /// it) — and M2's fallback chain does get its turn.
    fn rebuild_derived(self) -> Result<Self, RebuildError> {
        let World {
            format,
            namespace,
            content,
            arrangement,
            links,
            identity,
            drafts: _,
            grants: _,
        } = self;
        // M3, then M4: neither rebuilds — M3's slice is fully serialized, and
        // M4's decode has counted its line breaks already — so M2's default
        // identity is the whole of their recovery, and their places in the
        // order are held open rather than skipped.
        let arrangement = arrangement.rebuild_derived();
        let links = links.rebuild_derived();
        // Then the engine's own indexes, in dependency order: the exception
        // set over the restored M3 slice, then the grant fold, which reads the
        // rebuilt link slice and the exception set it stands beside (a grant is
        // admitted only when its home is a published document).
        let drafts = publication::seed(&namespace);
        let grants = grants::seed(&namespace, &links, &drafts);
        // The identity slice is carried as it was decoded: authoritative,
        // and no part of the rebuild.
        Ok(World { format, namespace, content, arrangement, links, identity, drafts, grants })
    }
}

// The accessor-trait implementations — the read seam each store codes against
// (contract §What every store crate provides, item 3).

impl HasM3 for World {
    fn m3(&self) -> &M3State {
        &self.namespace
    }
}

impl HasContent for World {
    fn content(&self) -> &ContentStore {
        &self.content
    }
}

impl HasM5 for World {
    fn m5(&self) -> &M5State {
        &self.arrangement
    }
}

impl HasLinks for World {
    fn links(&self) -> &LinkState {
        &self.links
    }
}

// M10's two publication seams. `ReadableWorld` — the read predicate as a
// capability — forwards to one composition and sits beside it, in
// `crate::readable`. `PublicationWorld` forwards to two, and one impl block
// can sit beside only one of them, so it sits here with the World's other
// role impls.

/// M10's `PublicationWorld` seam: the three lookups its reads are built on.
///
/// M10 is generic over its world and names no `World`, so it reaches the
/// lookups its publication reads are built on through this trait, off
/// its own snapshot, and applies its own rules per row. Each method forwards
/// to the inherent read that is the real one — the edition-claim lookup in
/// `crate::editions`, the grant fold's any-principal index and its walk of
/// one account's grants in `crate::grants` — and none decides anything on this side of the seam.
impl skep_febe::PublicationWorld for World {
    /// Returns the edition-claim lookup as M10's capability.
    ///
    /// It forwards to [`World::edition_claims`], the inherent method being the
    /// real one, and M10 applies the home rule (PUB-6.13) per row.
    ///
    /// M10's `PublicationWorld` is where the contract this seam carries is
    /// stated: the two regimes the slots are judged by — overlap for the `to`
    /// slot, denotation for class membership — and the precondition that
    /// `target` is a registered document, which M10 checks before it asks. So
    /// through this seam `target` is one registered document, which bounds the
    /// caller's share of the hits and not the rows a claim naming the target's
    /// account or node contributes ([`World::edition_claims`]'s cost). The
    /// inherent method stays total over every tier for a direct caller.
    /// Membership and supersession are the whole of what a row is tested for
    /// — no home, issuer or publication test runs on this side of the seam.
    ///
    /// # Panics
    ///
    /// Panics where [`World::edition_claims`] does: on a store that breaks the
    /// link store's own postconditions.
    fn edition_claims(&self, target: &Address) -> Vec<EditionClaim> {
        World::edition_claims(self, target)
    }

    /// Returns the live any-principal set as M10's capability (PUB-8.47).
    ///
    /// It is [`World::universal_grants`]'s rows (RES-224) — the stored prefix
    /// and its issuers, the inherent read being the real one — cloned out of
    /// their borrow from the engine's [`UniversalGrantIndexRow`] into its
    /// owned twin, M10's `UniversalIndexRow`, one index row for another, in
    /// the order that read hands them back. Each row is destructured whole,
    /// so a field added to the engine's row fails to compile here until this
    /// seam accounts for it. Raw, as the lookup above is: the fold-filter that
    /// narrows a served row to the prefix its issuer ω-owns
    /// (RES-231/264/273/298) is M10's own, at the read's arm, and nothing
    /// about a row's coverage is decided on this side of the seam.
    ///
    /// M10's trait promises every content prefix an admitted, unrevoked
    /// any-principal grant names, and this seam keeps that promise: the fold
    /// honors one grant per (issuer, prefix) key at a time, so no two
    /// operative grants share an index entry and revoking one leaves no
    /// survivor unlisted, which
    /// `a_duplicate_any_principal_grant_shares_no_universal_entry` pins
    /// through this impl. Stated here, where M10 reads: the index holds no
    /// count and needs none (`crate::grants` states why).
    fn universal_grant_index(&self) -> Vec<skep_febe::UniversalIndexRow> {
        World::universal_grants(self)
            .into_iter()
            .map(|UniversalGrantIndexRow { content_prefix, issuers }| {
                skep_febe::UniversalIndexRow {
                    content_prefix: content_prefix.clone(),
                    issuers: issuers.into_iter().cloned().collect(),
                }
            })
            .collect()
    }

    /// Returns what one account has shared as M10's capability (PUB-1289).
    ///
    /// It is [`World::issued_grants`]'s walk, boxed: lazy on this side of the
    /// seam as on the other, since it is M10 that ends a page.
    fn issued_grants<'w>(&'w self, account: &Address, past: Option<&Address>) -> Box<dyn Iterator<Item = skep_febe::IssuedLink> + 'w> {
        Box::new(World::issued_grants(self, account, past))
    }
}

// The record lifts — the write-side mirror of the accessors: stores return
// their own record type and the caller lifts with `.into()` (contract hard
// rule: "Return your own XRec, never the central Record").

impl From<M3Rec> for Record {
    fn from(r: M3Rec) -> Record {
        Record::Namespace(r)
    }
}

impl From<ContentWrite> for Record {
    fn from(r: ContentWrite) -> Record {
        Record::Content(r)
    }
}

impl From<ContentStretch> for Record {
    fn from(r: ContentStretch) -> Record {
        Record::ContentStretch(r)
    }
}

impl From<M5Rec> for Record {
    fn from(r: M5Rec) -> Record {
        Record::Arrangement(r)
    }
}

impl From<LinkRec> for Record {
    fn from(r: LinkRec) -> Record {
        Record::Links(r)
    }
}

#[cfg(test)]
mod tests;
