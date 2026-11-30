//! M5's `WorldState` slice, its journal delta and the fold (§A / §3–§8 folds).
//!
//! It holds the slice ([`M5State`]), one document's arrangement and the
//! absent-⇒-empty convention every read of the map goes through
//! ([`M5State::arrangement_of`]), the sole journal delta ([`M5Rec`]), and the
//! pure fold ([`M5State::apply_m5`]), which reaches an arrangement through
//! this file's own accessors and calls nothing `reads.rs` or `shot.rs`
//! defines.

use std::fmt;
use std::sync::LazyLock;

use num_traits::One;
use serde::de::{Error as _, SeqAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use skep_address::{content_subspace, link_subspace, Address, Nat};
use skep_kernel::Seq;

use crate::chain::is_birth_version;
use crate::decode::entry_by_entry;
use crate::provenance::{InWhole, Provenance, ProvenanceShadow, Rooted, RootedShadow};
use crate::ispan::Ispan;
use crate::ispan_list::origins::{Origins, Section};
use crate::ispan_list::place::Held;
use crate::ispan_list::table::{Decoded, Keyed, Root, Within, Writer};
use crate::ispan_list::{InOrder, PlacedSplice, IspanList, IspansRead, Splice};

/// One document's POOM: the content and link ispan-lists (§Core data model).
///
/// Exactly these two subspaces exist, which is a fact about the arrangement
/// and so is answered by [`list`](DocArrangement::list) rather than restated
/// by each read that routes on a subspace numeral. The two lists are private
/// to this module: a read reaches one through `list` or through
/// [`M5State::content_list`]/[`M5State::link_list`], and only the fold
/// replaces one.
///
/// It has no written form of its own, a list being read beside its
/// state's table: a rendering of the slice by its ispan sequences writes a
/// document as its two lists, each its ispans in V-order ([`Lists`], through
/// [`M5State::as_ispan_sequences`]), and a checkpoint writes
/// [`ArrangementRoots`] in its place. Its equality is its two lists'
/// (`IspanList::same_ispans`), asked by the slice with both states' tables.
#[derive(Clone, Default)]
pub(crate) struct DocArrangement {
    content: IspanList,
    link: IspanList,
}

/// One document's arrangement as a rendering by ispan sequences writes it:
/// its two lists, each as its ispans in V-order.
#[derive(Debug, Serialize)]
#[serde(rename = "DocArrangement")]
struct Lists<'l> {
    content: InOrder<'l>,
    link: InOrder<'l>,
}

/// [`Lists`]' shadow: a document's two ispan sequences as read, not yet
/// placed in a state's table.
#[derive(Clone, Deserialize)]
#[serde(rename = "DocArrangement")]
struct ListsRead {
    content: IspansRead,
    link: IspansRead,
}

/// One document's arrangement as a checkpoint writes it: each of its two
/// lists the id of its root in the slice's node table.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename = "DocArrangement")]
struct ArrangementRoots {
    content: Root,
    link: Root,
}

impl DocArrangement {
    /// Returns the document's two lists beside `origins`, the table they
    /// are read by: each as its ispans in V-order, to write or to print.
    fn lists<'l>(&'l self, origins: &'l Origins) -> Lists<'l> {
        Lists { content: self.content.in_order(origins), link: self.link.in_order(origins) }
    }

    /// Returns the ispan-list `subspace` selects; `None` when it names neither.
    ///
    /// `s_C` and `s_L` (M1's numerals) are the only two that exist. Every
    /// subspace-routed read folds that `None` to its own empty answer.
    pub(crate) fn list(&self, subspace: &Nat) -> Option<&IspanList> {
        if *subspace == content_subspace() {
            Some(&self.content)
        } else if *subspace == link_subspace() {
            Some(&self.link)
        } else {
            None
        }
    }
}

/// The arrangement an absent document reads as.
///
/// It is the lazy convention stated on [`M5State`], made a value so
/// [`M5State::arrangement_of`] can hand back a borrow on either branch.
/// Once-only initialization of a `Default`.
static EMPTY_ARRANGEMENT: LazyLock<DocArrangement> = LazyLock::new(DocArrangement::default);

/// Authoritative folded state: the per-document POOM and R beside it.
///
/// R is the provenance relation (`Provenance`), co-located with the POOM
/// (ASN-0075). The arrangement is authoritative mutable state recovered by
/// replay — not a recomputable hint (ASN-0047 P3); provenance is the
/// append-only history housed next to it, and it is a type of its own whose
/// methods offer no removal, so the permanence R promises holds by
/// construction. R↾doc is kept in three parts, and a document may hold any
/// of them: the spans appended for it, one an ispan a placement or an edit
/// placed; the ispan-list a snapshot named for it, the list it was born
/// sharing as it stood at the mint; and, for a member a shot minted, its
/// arrangement itself, which only grows and so is its own record. The arrangement map is sparse: an absent doc reads as the
/// empty arrangement (the eager-lazy split with M3). v1 has no derived-hint
/// fields ⇒ [`rebuild_derived`](M5State::rebuild_derived) is the identity.
///
/// **The birth extents** (`birth_extents`; PUB-3.19 as RES-276 reads it,
/// frozen by R2-kickoff D2) are the third field, and the one that is derived:
/// per birth version — a trunk's opening member `D.1` — the content count
/// that version was born with, which [`birth_extent`](M5State::birth_extent)
/// answers and the doc-metadata read serves. They have no record of their
/// own and no op writes them: the fold notes each off the record that mints
/// the version — the shot's [`ShotPlace`](M5Rec::ShotPlace), or the snapshot
/// an owned VERSION stages — so replay re-derives them from the journal as it
/// stands and the journal carries nothing for them. They are not a
/// recomputable hint all the same, which is why the checkpoint carries them
/// and `rebuild_derived` has nothing to seed: while a birth version is the
/// head a declared deposit appends to its arrangement (PUB-2.66), the
/// ispan-list merges an I-adjacent deposit into the last birth ispan, and R keeps
/// spans and no record boundary, so nothing the arrangement holds afterwards
/// says where the birth content ended. Nothing reads them to decide a write.
///
/// **The shot terms** (`shot_terms`; signed-ops D25) are the fourth field,
/// and the one that is journaled per member: for every version member the
/// shot minted, the client terms of that shot which nothing else the
/// fold keeps answers — the count the client placed (Σ width of its ispans,
/// `placed`), the base's extent the staged copy took (`base_extent`) and the
/// base itself (`base`), the member or memberless document the shot was made
/// against (skep #1111), two options absent together, their absence the
/// birth bit — the birth shape's: a first shot with `base` absent, where the
/// count is `birth_extent(D.1)`; a birth version minted off its memberless
/// document as its base carries `Some` of that document and of the extent
/// that copy took, and its birth extent counts the tail carried past it —
/// and the shot's stretch list (`stretches`), which stretches of the base
/// its ispans replaced, empty for a shot that sent its whole arrangement;
/// beside them the depth of the member's chain of bases (`chain_depth`),
/// read off the base's own terms at the staging.
/// They ride the shot's own placing record ([`ShotPlace`](M5Rec::ShotPlace)),
/// so they are hashed into the commit chain, folded here, carried by every
/// checkpoint, replayed on every replica and read off the live snapshot by
/// anyone holding the member's address ([`shot_terms`](M5State::shot_terms))
/// — which is what a verifier of the shot's entry signature needs beyond the
/// member's own ispans: the signature binds the ispans the client placed in the
/// address form, `placed` and the stretches say where in the member they
/// lie ([`ShotTerms::images`]), and `base`, `base_extent` and the stretches
/// are the signed base group and stretch row. The
/// member's address does not name its base in every case: a draft begun
/// from the memberless document `D` and published once `D.1` stands lands as
/// `D.1`'s daughter `D.1.k`, its base `D` and never `D.1`. The ispan-list
/// erases the boundary between an ispan the client placed and the base's ispan
/// beside it whenever the two are I-adjacent, and many stretch lists yield
/// one member, so nothing the arrangement holds afterwards could re-derive
/// the terms. Nothing reads them to decide a write.
///
/// **The fork sources** (`fork_sources`; the fork-source design record) are
/// the fifth field, and the one that is noted off a record already
/// journaled: for every document a `version` or a `stage` minted — an owned
/// member, a cross-owner fork and a staged draft alike — the source it was
/// born sharing, the [`VersionSnapshot`](M5Rec::VersionSnapshot)'s `source`:
/// the reading surface the op resolved, a version member where the source
/// had a chain, the bare document otherwise. The record carries the fact and
/// the fold shares the arrangement it names, but in the journal alone the
/// address would not survive the reclaim floor. Noted here it is what every
/// other fact of a member's minting is — carried whole by every checkpoint,
/// answered the same at every position by
/// [`fork_source`](M5State::fork_source), which the doc-metadata read serves
/// as `source` to every reader of the fork and a merge takes as a cross-owner
/// fork's base. Nothing reads them to decide a write.
///
/// **The arranged-at positions** (`arranged_at`; skep #442) are the sixth
/// field, and the one a write reads: for every document whose content
/// arrangement a record has changed, the position of the last record that
/// changed it — the commit position M2 hands the fold, which is the `at`
/// that commit's write was acknowledged at. The fold notes it off the six
/// records that touch a content ispan-list ([`ContentPlace`](M5Rec::ContentPlace),
/// [`ShotPlace`](M5Rec::ShotPlace), [`ContentRemove`](M5Rec::ContentRemove),
/// [`ContentReorder`](M5Rec::ContentReorder) and
/// [`ContentEdit`](M5Rec::ContentEdit) for their `doc`, and
/// [`VersionSnapshot`](M5Rec::VersionSnapshot) for the `new` it mints an
/// arrangement for) and never off a [`LinkSeat`](M5Rec::LinkSeat), which
/// touches the link ispan-list alone: a link write homed in a draft is not a
/// change to the draft's arrangement. It is what the six in-place edits ask
/// through [`arranged_at`](M5State::arranged_at) to refuse an edit typed
/// against an older state of the document (`Vstream`'s `AsOf`) and what the
/// doc-metadata read serves as `arranged_at`, asked of the arrangement a
/// reader of the address named reads, and it is state the checkpoint must
/// carry: a journal replay re-derives it, but below the reclaim floor
/// nothing else holds the position.
///
/// **The draft bases** (`draft_bases`; the staging act, B3-S10) are the
/// seventh field, and the one two writes move: for every draft the
/// staging operation made ([`Vstream::stage`](crate::Vstream::stage)), the
/// member or bare document its next publication lands after (`base`), the
/// content count the copy took of it (`extent`), the surface the draft
/// was copied from (`source`), where the draft carries a merge, the
/// marker of it (`merge`, a [`Marker`]: the sides merged, the head the
/// merge was composed on at the extent read, and the position the marker
/// was put on this document), and every marker the fold stamped on the
/// draft since its base last moved at a shot (`stamped`) — a
/// [`DraftBase`]. The op journals the record
/// ([`DraftBase`](M5Rec::DraftBase)) beside the snapshot that shares the
/// source; the edit ([`Vstream::edit`](crate::Vstream::edit)), where it
/// lands a merge, journals
/// the same record to move the base and set or clear the marker (the
/// landing lane; skep #764), or the restore record
/// ([`MarkerRestore`](M5Rec::MarkerRestore)) to put a stamped marker back
/// as it stood (skep #870); and the placing record of a shot that is the
/// draft's own publication names the draft it rendered
/// ([`ShotPlace`](M5Rec::ShotPlace)'s `draft`,
/// [`Shot::moves_base_of`](crate::Shot::moves_base_of)), at which the fold
/// moves the draft's base to the member the shot minted and its extent to
/// that member's whole count, clearing the marker and the stamps — so a
/// draft staged from version 3 that publishes version 4 publishes version
/// 5 next, never a daughter of version 3. A shot that keeps its rendering
/// draft's base (skep #944) names no draft there. It is what the
/// doc-metadata read serves as `base`, `base_copied` and `merge` to every
/// reader of the draft, the stamps served to none, and state the checkpoint
/// must carry under the no-default rule, as the two fields before it are.
///
/// **The copied counts** (`source_copied`; skep #1111) are the eighth field,
/// and the one noted beside the fork sources by the same record: for every
/// document a [`VersionSnapshot`](M5Rec::VersionSnapshot) minted — an owned
/// member, a cross-owner fork and a staged draft alike — how many content
/// positions of its source the copy took, the width of the ispan-list the
/// fold shares, zero for an empty surface. A source keeps growing after the
/// copy where it is a trunk's head or a memberless edition, by declared
/// deposits (PUB-2.66), and once the fork is edited nothing it arranges
/// says where the copy ended, so the count is noted at the mint, where the
/// fold reads it. It is the fork's own count at its mint — the share copies
/// the source's whole content — so it tells the fork's readers nothing of
/// the source they did not hold (PUB-1.13). Answered by
/// [`fork_source_copied`](M5State::fork_source_copied), which the
/// doc-metadata read serves as `source_copied` beside `source`; state the
/// checkpoint must carry under the no-default rule, as the fields before it
/// are. Nothing reads them to decide a write.
///
/// **Class invariants**, relating the fields. The reads state what they
/// answer; these are what makes those answers mean it.
///
/// * **R is append-only.** Structural: `Provenance` offers `append` and
///   reads, and no removal, so no fold arm can shorten any document's R↾doc
///   however the variant set grows (ASN-0047 P2).
/// * **P4★ — present containment is recorded.** For every `doc`, the current
///   content image `⋃ r.iextent()` over `content_ispans(doc)` is contained in
///   what `doc` ever contained, R↾doc as the provenance reads take it
///   (`ever_contained`): the spans appended for `doc`, the ispan-list a
///   snapshot named for it, and — for a member a shot minted — its
///   arrangement. Established by the four arms that place:
///   [`ContentPlace`](M5Rec::ContentPlace) appends exactly the iextents it
///   splices in; [`ContentEdit`](M5Rec::ContentEdit) exactly the iextents
///   of the ispans its changes place — the values a text edit minted, the
///   ispans a landing placed by identity and the published ispans a re-window
///   put at a draft's kept places alike, none where its changes only
///   remove — while what its changes remove only contracts the image;
///   [`VersionSnapshot`](M5Rec::VersionSnapshot) names the ispan-list it
///   installs, whole, and appends no span; and
///   [`ShotPlace`](M5Rec::ShotPlace) appends nothing and holds by
///   construction, the member's arrangement being the record it is read
///   from. That last rests on one fact: no record takes a position out of
///   a member a shot minted. Such a member is born published and stays so,
///   every edit that removes or re-arranges refuses a published document
///   (PUB-2.11), and a deposit lands past the arranged extent — so the
///   image of a shot's member never contracts, and what it ever contained
///   is what it arranges. Preserved by the other three:
///   [`ContentRemove`](M5Rec::ContentRemove) only contracts the image,
///   [`ContentReorder`](M5Rec::ContentReorder) permutes the same arranged
///   addresses, and [`LinkSeat`](M5Rec::LinkSeat) touches the link
///   ispan-list, which is no part of the content image. Splitting and
///   coalescing move the boundaries between ispans and not the addresses they
///   cover, so the image is stable under both. On the decode path P4★ is
///   M2's integrity, not the type's: a checkpoint carries the fields whole
///   and no door re-establishes their relation — unlike R's span shape and
///   the ispan-list's maximal merge, which R's shadow and the node table's
///   door do — because
///   containment costs a per-class set difference over every document's
///   R↾doc at every load. A decoded state violating it faults nothing: it
///   answers `docs_ever_containing` with false negatives at once, and
///   `deletions` omits whatever unrecorded address the next delete removes.
/// * **D-SEQ★ — each subspace's arranged positions are the dense prefix.**
///   For every `doc` and each subspace `s`, the positions the arrangement
///   binds are exactly `{[s, k] : 1 ≤ k ≤ n_s}` — anchored at ordinal 1, no
///   holes. Structural rather than maintained: an ispan-list stores no
///   V-positions, so an ispan's V-start is a prefix sum (§1; ASN-0047 D-SEQ★, via
///   contiguity D-CTG★ and minimum-position D-MIN★), and no fold arm can open
///   a gap because there is nothing in which to open one.
/// * **BIRTH★ — a birth version's extent is noted once, by its mint, and
///   never moved.** `birth_extents` gains `m`'s entry at the record that
///   mints `m` — [`ShotPlace`](M5Rec::ShotPlace), which the shot journals
///   for every member it mints, an empty placement included, or
///   [`VersionSnapshot`](M5Rec::VersionSnapshot), a snapshot of an empty
///   source noting zero — and at no other: a
///   [`ContentPlace`](M5Rec::ContentPlace) mints nothing and notes nothing,
///   so a deposit that grows the head grows `content_count(m)` and not
///   `birth_extent(m)` once `m` is minted; a `ShotPlace` minting `m` after a
///   `ContentPlace` naming it, an order no op stages, counts that placement's
///   positions in the extent. On the op path the extent `e` noted for `m` is
///   at most `content_count(m)`, and positions `[1, e]` of `m` are the
///   arrangement it was minted with: a published member admits no removal
///   and no re-arrangement (PUB-2.11), and a deposit lands past the arranged
///   extent. On the decode path BIRTH★ is M2's integrity, as P4★ is: a
///   checkpoint carries `birth_extents` whole, and no door re-establishes
///   that each key is a birth version or each count its mint's. A decoded
///   state violating it faults nothing — no read does arithmetic on an
///   extent, and [`birth_extent`](M5State::birth_extent) answers the count
///   carried — but a consumer that takes the key set for version members, as
///   the engine's dump filter does, trusts the checkpoint for it.
/// * **TERMS★ — a member's shot terms are the terms of the shot that minted
///   it.** `shot_terms` gains `m`'s entry at `m`'s own
///   [`ShotPlace`](M5Rec::ShotPlace), the record the commit that minted `m`
///   pushed, and no other record on the op path names `m` there: a member is
///   minted once, and the shot is the one op that mints a member with a
///   placement of its own. So the positions the client placed are the
///   stretches' images in the arrangement `m` was minted with
///   ([`ShotTerms::images`]): each stretch's `placed` positions opening
///   where the stretches before it left its `start`, and between and past
///   them the base's own positions, its carried tail among them. For a
///   shot with no list the one image is the prefix `[1, placed(m)]`, and
///   `(placed(m), birth_extent(m)]` (or the count at the mint, for a later
///   member) is the base's carried tail.
///   [`address_form_of`](M5State::address_form_of) reads the images back,
///   image by image.
///   Its `base` and `base_extent` are the shot's own `base` — the member
///   and the extent the request named, set together by the one constructor
///   off it, so both are `None` exactly in the birth shape — and never a
///   reading of `m`'s address; its `stretches` are the request's list with
///   each count read as positions, empty exactly where the request carried
///   none; and its `chain_depth` is zero there and one more than the
///   base's elsewhere, as the staging read it. On the decode path, as
///   BIRTH★: carried whole, re-established by no door.
/// * **SOURCE★ — a document's fork source is the source of the `version`
///   that minted it, noted once and never moved.** `fork_sources` gains
///   `new`'s entry at `new`'s own [`VersionSnapshot`](M5Rec::VersionSnapshot)
///   — on both branches of that arm, an empty surface included, since the
///   fact is the source and not the content shared — and at no other record:
///   a [`ShotPlace`](M5Rec::ShotPlace) mints a member off no source and notes
///   none, a placement mints nothing, and a `fork`'s mint reaches this slice
///   with no record at all. A `version`-minted document is minted once, so
///   its entry is written once; `source` is the surface that record named at
///   its commit position and no later state of the source moves it. So
///   [`fork_source`](M5State::fork_source) answers exactly the documents a
///   `version` minted — an owned member and a cross-owner fork alike — and
///   `None` for every other address: a trunk no `version` minted, a shot
///   member, a `fork`-minted or created document. A fork of a fork answers
///   its own source and no further: one hop, the fact as journaled. The
///   count the copy took is noted with the source, by the same record and
///   on the same two branches: `source_copied` gains `new`'s entry beside
///   `fork_sources`' — the width of the ispan-list the record shares, zero for
///   an empty surface — and no other record writes or moves it, so a later
///   deposit into the source grows the source and leaves the count where
///   the copy ended, and [`fork_source_copied`](M5State::fork_source_copied)
///   answers `Some` exactly where `fork_source` does. On the decode path,
///   as BIRTH★: carried whole, re-established by no door — and a checkpoint
///   written without either field fails to decode rather than answering
///   `None` for a fork, neither map carrying a default (the engine's World
///   door states the rule).
/// * **MOVED★ — a document's arranged-at position is the position of the
///   last record that changed its content arrangement.** `arranged_at` gains
///   or moves `doc`'s entry at every [`ContentPlace`](M5Rec::ContentPlace),
///   [`ShotPlace`](M5Rec::ShotPlace), [`ContentRemove`](M5Rec::ContentRemove),
///   [`ContentReorder`](M5Rec::ContentReorder) and
///   [`ContentEdit`](M5Rec::ContentEdit) naming `doc`, and `new`'s
///   at the [`VersionSnapshot`](M5Rec::VersionSnapshot) that mints it — on
///   both branches of each arm that has two, an empty placement, an empty
///   source and an edit of no change included, since the fact is the record
///   and not the content it left — to the position the fold is handed for
///   that record; and at no
///   other: a [`LinkSeat`](M5Rec::LinkSeat) moves no entry, so a link write
///   homed in the draft never refuses the next edit typed before it, and
///   neither base record ([`DraftBase`](M5Rec::DraftBase),
///   [`MarkerRestore`](M5Rec::MarkerRestore)) moves one, the record
///   pushed before it having done so. The
///   position an entry holds is its record's commit position: a replay
///   folds every record of a transaction at the transaction's own (the
///   marker's `committed_at`), and live an entry a record wrote at its own
///   place in a longer transaction is moved there as the transaction is
///   sealed ([`restamped`](M5State::restamped), M2's `Staging::sealed`), so
///   an entry equals the `at` the commit that wrote it was acknowledged at
///   and never exceeds it — a writer typing after its own ack is never
///   refused for it. On the decode
///   path, as SOURCE★: carried whole, re-established by no door, and a
///   checkpoint written without the field fails to decode rather than
///   answering `None` — which would admit every stale edit — the map
///   carrying no default.
/// * **BASE★ — a draft's recorded base is the surface it was staged from,
///   moved to each member its own publications mint and to each base a
///   landing names, and its marker travels with it.** `draft_bases` gains
///   or replaces `draft`'s entry at every [`DraftBase`](M5Rec::DraftBase)
///   record — the staging operation's, journaled beside the snapshot that
///   shares the source, and the edit's, journaled beside the
///   [`ContentEdit`](M5Rec::ContentEdit) that lands the merge — the record's own
///   `base`, `extent` and `source`, and its `merge` with THIS commit's
///   position stamped as the marker's `at` (the fold's, never a member a
///   record carries: the position the marker was put on this document, a
///   landing's own or the stage's that copied it); replaces it at every
///   [`MarkerRestore`](M5Rec::MarkerRestore) — the edit's where the
///   request puts a stamped marker back (skep #870) — with the record's
///   `base`, `extent` and `source` and its marker as carried, the one
///   marker the fold does not stamp; and moves it at every
///   [`ShotPlace`](M5Rec::ShotPlace) whose `draft` names it: `base` to the
///   member the record mints, `extent` to the count the record leaves that
///   member holding, `source` kept, the marker CLEARED (the shot folds the
///   merge into the member). The shot names there the draft it is the
///   publication of ([`Shot::moves_base_of`](crate::Shot::moves_base_of))
///   and no other: no `also` draft, and no rendering draft whose shot keeps
///   its base (skep #944). A shot naming a draft the map holds no entry for
///   makes one — the member it rendered as its base and its source — so a
///   draft whose own first publication minted its edition stands on that
///   edition's first member. Three records move the map and no other: a
///   `version`'s snapshot notes a source and no base, a placement, a
///   removal and an edit's own record mint nothing and touch no entry — so
///   the publication's
///   re-window of an `also` draft, and of a rendering draft whose shot
///   keeps its base, leaves that draft's base and marker standing — and a
///   `fork` reaches this slice with no record. **The stamps** travel with
///   the entry: a `DraftBase` record keeps the standing entry's and appends
///   the marker it stamps, so an entry the staging record makes holds the
///   inherited marker alone and never its source's stamps; a
///   `MarkerRestore` keeps them; the `ShotPlace` that makes or moves the
///   entry empties them, the merge being the member's then. So every
///   marker a draft's entry has carried since its base last moved at a
///   shot is among its stamps, each at the position the fold stamped it,
///   and a restored marker is one of them, which is what keeps every
///   marker's `at` a position the fold stamped it at. On the decode path,
///   as SOURCE★: carried whole, re-established by no door, and a checkpoint
///   written without the field fails to decode rather than answering
///   `None` for every staged draft, the map carrying no default — and so
///   does a checkpoint holding an entry written before the marker or the
///   stamps, the entry carrying no default for either.
///
/// Two public reads mean what they say only under P4★:
/// [`deletions`](M5State::deletions) is the deleted set rather than an
/// arbitrary difference, and
/// [`docs_ever_containing`](M5State::docs_ever_containing) is a superset with
/// no false negatives — the property that makes narrowing it by
/// [`arranges_any`](M5State::arranges_any) sound.
///
/// Three things a caller may rely on under D-SEQ★, each restated where it is
/// answered so a reader need not come here for it:
///
/// * [`point`](M5State::point) answers `Some` at `[s, k]` exactly for
///   `1 ≤ k ≤ n_s` — the arranged positions are an interval, so one bound
///   settles membership;
/// * [`content_count`](M5State::content_count) is both the width sum of
///   [`content_ispans`](M5State::content_ispans) and the largest arranged content
///   ordinal, and
///   [`link_count`](M5State::link_count)/[`link_ispans`](M5State::link_ispans)
///   likewise — a count, not a total that some hole might over-report;
/// * the ispans [`resolve`](M5State::resolve) hands back tile V contiguously,
///   so a caller that needs their V-starts accumulates widths instead of
///   locating each ispan again.
///
/// **Every read here answers the address named.** `resolve`, `iter_resolve`,
/// `point`, `content_ispans`, `link_ispans`, `content_count`, `link_count`,
/// `content_ispan_count`, `link_ispan_count`, `project`, `arranges_any`,
/// `deletions` and `recorded_span_count` never float: asked of a bare
/// published document with members, they answer its own pre-chain
/// arrangement, which the chain has superseded, and its own R↾doc, not the
/// trunk head's. Head-float (PUB-2.49) is a composition the reader makes —
/// [`reading_surface`](crate::reading_surface) first, then the read — as
/// M6's and M8's arrangement readers do.
/// [`birth_extent`](M5State::birth_extent) answers the address named as
/// well: asked of a bare document it answers `None` — the document is no
/// birth version — and never its `D.1`'s extent.
///
/// Every field keys by the document `Address`, which is what every caller
/// holds and what every insertion site already has. Three consequences, and
/// the key form was chosen for the third: an `Address` orders by its tumbler
/// (M1's `Ord` delegates), so the map's iteration order — and with it the
/// determinism of [`docs_ever_containing`](M5State::docs_ever_containing) —
/// is the tumbler order; an `Address` serializes as its bare tumbler, so the
/// checkpoint encoding is a map of flat tumblers exactly as the data model
/// prescribes; and an `Address` re-validates on the way in (M1's `try_from`
/// shadow), so a key that is not T4-valid is a decode failure M2 reports as
/// corruption rather than a value some later read has to assert about.
#[derive(Clone, Default)]
pub struct M5State {
    // Private but for `provenance`, which the reads R answers reach, and
    // `fork_sources`, `draft_bases` and `source_copied` (below): only this
    // module builds an `M5State` — a default, a decoded checkpoint, or the
    // fold's output — and every other module reaches the arrangement map
    // through `arrangement_of` (ARCHITECTURE.md §The arrangement, "One
    // fold").
    // The slice's serde forms are written out below the type (`TableForm`,
    // `IspanSequences`), each field under the rule stated here.
    //
    // The origins the slice's ispans name, each once, by handle
    // (`ispan_list::origins`): what every list of `arrangements` and every
    // recorded span and named list of `provenance` is read by. A
    // persistent value, as every field here is, and added to by the four
    // placing arms of the fold alone, in the order their records place
    // ispans — so a state made from another shares the table, a state whose
    // record placed no new origin holds the very table it was made from,
    // and a handle's number is a function of the records folded. It leads
    // the checkpoint form, as it stands. No default in that form: a body
    // written without it meets its origins where another field stood and
    // fails to decode. Equality and `Debug` are of what the slice holds
    // and never of this numbering (below the type).
    pub(crate) origins: Origins,
    arrangements: im::OrdMap<Address, DocArrangement>,
    pub(crate) provenance: Provenance,
    birth_extents: im::OrdMap<Address, Nat>,
    shot_terms: im::OrdMap<Address, ShotTerms>,
    // Each `version`-minted document → the source it was born sharing
    // (SOURCE★). `pub(crate)` for the one read `reads.rs` holds; written by
    // the fold alone. No `#[serde(default)]`, by design: a checkpoint written
    // without this field must fail to decode and hand the open to the
    // journal, which recomputes the map — never decode as "no source" and
    // answer `None` for a fork.
    pub(crate) fork_sources: im::OrdMap<Address, Address>,
    // Each document whose content arrangement a record has changed → the
    // position of the last such record (MOVED★); written by the fold alone,
    // read by `arranged_at` for the in-place edits' check. Appended
    // after `fork_sources`, under the same no-default rule: a checkpoint
    // written without this field must fail to decode and hand the open to
    // the journal, which recomputes the map — never decode as "never
    // arranged" and admit every stale edit.
    arranged_at: im::OrdMap<Address, Seq>,
    // Each draft the staging operation made → its base, the extent the copy
    // took and its source (BASE★). `pub(crate)` for the one read `reads.rs`
    // holds; written by the fold alone. Appended after `arranged_at`, under
    // the same no-default rule: a checkpoint written without this field
    // must fail to decode and hand the open to the journal, which recomputes
    // the map — never decode as "no base" for every staged draft.
    pub(crate) draft_bases: im::OrdMap<Address, DraftBase>,
    // Each document a `VersionSnapshot` minted → the count of its source the
    // copy took (SOURCE★). `pub(crate)` for the one read `reads.rs` holds;
    // written by the fold alone. Appended last, after `draft_bases`, under
    // the same no-default rule: a checkpoint written without this field
    // must fail to decode and hand the open to the journal, which recomputes
    // the map — never decode as "no count" for every fork.
    pub(crate) source_copied: im::OrdMap<Address, Nat>,
}

/// The slice's equality: what it arranges and records, never how.
///
/// Two slices are equal where every document has the same two ispan
/// sequences, R records the same spans and names the same lists, and the
/// six maps beside them are equal. It is blind to the shape of each list's
/// tree and to the numbering of each slice's origins: a state a fold built
/// and the same state read back from its rendering by ispan sequences, whose
/// origins are numbered in the order that reading met them, are equal, as
/// two states either side of a record that changed nothing are. The
/// origins themselves are no part of it. Where two slices hold one
/// arrangement map, or one list, by identity, nothing beneath is read; a
/// list is otherwise compared ispan by ispan through each slice's own origins
/// (`IspanList::same_ispans`), as the two places stand where the slices share
/// one table.
impl PartialEq for M5State {
    fn eq(&self, other: &M5State) -> bool {
        self.birth_extents == other.birth_extents
            && self.shot_terms == other.shot_terms
            && self.fork_sources == other.fork_sources
            && self.arranged_at == other.arranged_at
            && self.draft_bases == other.draft_bases
            && self.source_copied == other.source_copied
            && self.same_arrangements(other)
            && self.provenance.same(&self.origins, &other.provenance, &other.origins)
    }
}

impl Eq for M5State {}

/// Formats what the slice holds: every list as its ispans, every recorded
/// span whole, the six maps as they stand.
///
/// A function of the slice's value, as its equality is: the origins'
/// numbering is not printed, and two equal slices print alike.
impl fmt::Debug for M5State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Arrangements<'l>(&'l M5State);
        impl fmt::Debug for Arrangements<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_map().entries(self.0.arrangements.iter().map(|(doc, arrangement)| (doc, arrangement.lists(&self.0.origins)))).finish()
            }
        }
        f.debug_struct("M5State")
            .field("arrangements", &Arrangements(self))
            .field("provenance", &self.provenance.in_whole(&self.origins))
            .field("birth_extents", &self.birth_extents)
            .field("shot_terms", &self.shot_terms)
            .field("fork_sources", &self.fork_sources)
            .field("arranged_at", &self.arranged_at)
            .field("draft_bases", &self.draft_bases)
            .field("source_copied", &self.source_copied)
            .finish()
    }
}

/// The slice as a checkpoint writes it: its origins, one node table, then
/// the fields.
///
/// `origins` leads: the table of origins as it stands
/// ([`Section`]), each origin once, in handle order — the order the fold
/// minted them in, so nothing is numbered or walked to write it. Every
/// place written after it, in a leaf's row or among R's recorded spans,
/// carries the handle it holds in memory. Leading, so a body written
/// before the slice held origins meets them where its node table began
/// and fails to decode.
///
/// `nodes` is the table ([`Writer`]): every ispan-list the slice holds — both
/// lists of every document, and every list R names for a snapshot — as a
/// root of it, each node the lists share written once. The fields follow in
/// the slice's own order, each list in them the id of its root: a
/// document's arrangement two ids ([`ArrangementRoots`]), R its appended
/// spans' map as it stands and then its named lists' ids ([`Rooted`]), and
/// the six maps after R exactly as the slice holds them.
///
/// **The roots are taken in the order the fields name them**: each
/// document's content list and then its link list, the documents in address
/// order, and then R's named lists in address order. That order, the
/// table's own rule for a node's place, the tree's shape and the origins'
/// handles — which follow the fold's records alone — are everything the
/// bytes are a function of,
/// which is what M2's canonical-body obligation asks of this slice. R's
/// named lists are roots in their own right: a named list outlives its
/// source's next edit, reached from R alone, so a walk from the
/// arrangements' roots would not write it.
///
/// **What writing it costs** is the distinct nodes, and for each leaf its
/// ispans: a node two lists share is opened once, so a slice of many versions
/// of one document writes the document once and each version's cut paths.
#[derive(Serialize)]
#[serde(rename = "M5State")]
struct TableForm<'w, 'l> {
    origins: Section<'l>,
    nodes: &'w Writer<'l>,
    arrangements: Keyed<'l, Address, DocArrangement, ArrangementRoots>,
    provenance: Rooted<'l>,
    #[serde(serialize_with = "skep_address::written::natural_values::serialize")]
    birth_extents: &'l im::OrdMap<Address, Nat>,
    shot_terms: &'l im::OrdMap<Address, ShotTerms>,
    fork_sources: &'l im::OrdMap<Address, Address>,
    arranged_at: &'l im::OrdMap<Address, Seq>,
    draft_bases: &'l im::OrdMap<Address, DraftBase>,
    #[serde(serialize_with = "skep_address::written::natural_values::serialize")]
    source_copied: &'l im::OrdMap<Address, Nat>,
}

/// The names of [`TableForm`]'s fields, in the order it writes them.
const TABLE_FIELDS: &[&str] = &[
    "origins",
    "nodes",
    "arrangements",
    "provenance",
    "birth_extents",
    "shot_terms",
    "fork_sources",
    "arranged_at",
    "draft_bases",
    "source_copied",
];

/// A map read through the slice's door for maps, an entry at a time
/// (`decode`): what a field of the checkpoint form decodes as where it is
/// read in order, with no field attribute to name the door.
struct ByEntry<K, V>(im::OrdMap<K, V>);

impl<'de, K, V> Deserialize<'de> for ByEntry<K, V>
where
    K: Deserialize<'de> + Ord + Clone,
    V: Deserialize<'de> + Clone,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<ByEntry<K, V>, D::Error> {
        entry_by_entry(deserializer).map(ByEntry)
    }
}

/// A map of counts read an entry at a time, as [`ByEntry`] reads a map:
/// each count in M1's written form of a natural, through the door that form
/// has for a map's values (`skep_address::written::natural_values`).
struct Counts(im::OrdMap<Address, Nat>);

impl<'de> Deserialize<'de> for Counts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Counts, D::Error> {
        skep_address::written::natural_values::deserialize(deserializer).map(Counts)
    }
}

/// Writes the slice in its checkpoint form (`TableForm`).
impl Serialize for M5State {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut nodes = Writer::new();
        let arrangements = Keyed::of(&self.arrangements, |arrangement| ArrangementRoots {
            content: nodes.root(&arrangement.content),
            link: nodes.root(&arrangement.link),
        });
        let provenance = self.provenance.rooted(&mut nodes);
        TableForm {
            origins: self.origins.section(),
            nodes: &nodes,
            arrangements,
            provenance,
            birth_extents: &self.birth_extents,
            shot_terms: &self.shot_terms,
            fork_sources: &self.fork_sources,
            arranged_at: &self.arranged_at,
            draft_bases: &self.draft_bases,
            source_copied: &self.source_copied,
        }
        .serialize(serializer)
    }
}

/// Reads the slice from its checkpoint form (`TableForm`'s).
///
/// The fields are read in the order written, each through its door. The
/// origins come first, an origin at a time (`Origins`' own door). The node
/// table is read beside them, a node at a time (`Within`), every place of
/// every row held to them as it is read. Each map is read entry by entry
/// (`decode`), never through `im`'s own visitor, which reserves room for
/// the count a checkpoint body declares; R's two maps decode the same way
/// behind their own shadow, and its recorded spans are then held to the
/// origins as a row's places were. Every list is taken off the decoded
/// table by its root, shared with every other list that names the same
/// nodes, and the table is then held to the balance rule, which needs every
/// root named first. No field carries a default: a body written without
/// one fails to decode and hands the open to the journal.
///
/// The form is positional — a struct's fields in order, as M2's codec
/// writes and reads one — and is read so.
///
/// # Errors
///
/// A field that does not decode or is not there, the origins' and the
/// table's own refusals (`table`'s `Refused`) and R's refusals of a
/// recorded span, each as the decoder's error, which M2 reads as a base
/// that will not decode.
impl<'de> Deserialize<'de> for M5State {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<M5State, D::Error> {
        struct Fields;

        impl<'de> Visitor<'de> for Fields {
            type Value = M5State;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("the arrangement slice's checkpoint form")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut fields: A) -> Result<M5State, A::Error> {
                let missing = |at: usize| A::Error::invalid_length(at, &"the arrangement slice's ten fields");
                let origins: Origins = fields.next_element()?.ok_or_else(|| missing(0))?;
                let mut nodes: Decoded = fields.next_element_seed(Within(&origins))?.ok_or_else(|| missing(1))?;
                let ByEntry::<Address, ArrangementRoots>(rooted) = fields.next_element()?.ok_or_else(|| missing(2))?;
                let provenance: RootedShadow = fields.next_element()?.ok_or_else(|| missing(3))?;
                let Counts(birth_extents) = fields.next_element()?.ok_or_else(|| missing(4))?;
                let ByEntry::<Address, ShotTerms>(shot_terms) = fields.next_element()?.ok_or_else(|| missing(5))?;
                let ByEntry::<Address, Address>(fork_sources) = fields.next_element()?.ok_or_else(|| missing(6))?;
                let ByEntry::<Address, Seq>(arranged_at) = fields.next_element()?.ok_or_else(|| missing(7))?;
                let ByEntry::<Address, DraftBase>(draft_bases) = fields.next_element()?.ok_or_else(|| missing(8))?;
                let Counts(source_copied) = fields.next_element()?.ok_or_else(|| missing(9))?;
                let mut arrangements = im::OrdMap::new();
                for (doc, roots) in rooted {
                    let content = nodes.list(roots.content).map_err(A::Error::custom)?;
                    let link = nodes.list(roots.link).map_err(A::Error::custom)?;
                    arrangements.insert(doc, DocArrangement { content, link });
                }
                let provenance = provenance.resolved(&mut nodes, &origins)?;
                nodes.balanced().map_err(A::Error::custom)?;
                Ok(M5State {
                    origins,
                    arrangements,
                    provenance,
                    birth_extents,
                    shot_terms,
                    fork_sources,
                    arranged_at,
                    draft_bases,
                    source_copied,
                })
            }
        }

        deserializer.deserialize_struct("M5State", TABLE_FIELDS, Fields)
    }
}

/// The slice with every ispan-list as its ispans in V-order: what
/// [`M5State::as_ispan_sequences`] writes.
///
/// Every field of the slice but its origins, eight, in their order: a
/// document's arrangement its two ispan sequences, R's recorded spans whole
/// and its named lists an ispan sequence each. It is a function of the slice's ispan
/// sequences alone — equal slices write equal forms whatever shapes their
/// lists' trees have and however their origins are numbered — where the
/// checkpoint form writes those shapes and those handles. It carries no
/// handle and no origins: every ispan and every span in it is whole.
#[derive(Serialize)]
#[serde(rename = "M5State")]
struct IspanSequences<'l> {
    arrangements: Arranged<'l>,
    provenance: InWhole<'l>,
    #[serde(serialize_with = "skep_address::written::natural_values::serialize")]
    birth_extents: &'l im::OrdMap<Address, Nat>,
    shot_terms: &'l im::OrdMap<Address, ShotTerms>,
    fork_sources: &'l im::OrdMap<Address, Address>,
    arranged_at: &'l im::OrdMap<Address, Seq>,
    draft_bases: &'l im::OrdMap<Address, DraftBase>,
    #[serde(serialize_with = "skep_address::written::natural_values::serialize")]
    source_copied: &'l im::OrdMap<Address, Nat>,
}

/// The arrangement map as a rendering by ispan sequences writes it: each
/// document beside its two ispan sequences, in address order.
struct Arranged<'l>(&'l M5State);

impl Serialize for Arranged<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.arrangements.len()))?;
        for (doc, arrangement) in &self.0.arrangements {
            map.serialize_entry(doc, &arrangement.lists(&self.0.origins))?;
        }
        map.end()
    }
}

/// [`IspanSequences`]' shadow: what [`M5State::from_ispan_sequences`] reads.
///
/// Each map decodes entry by entry and each list ispan by ispan, every ispan
/// whole and through `Ispan`'s own door; nothing is placed in a table until
/// the whole form is read.
#[derive(Deserialize)]
#[serde(rename = "M5State")]
struct IspanSequencesShadow {
    #[serde(deserialize_with = "entry_by_entry")]
    arrangements: im::OrdMap<Address, ListsRead>,
    provenance: ProvenanceShadow,
    #[serde(deserialize_with = "skep_address::written::natural_values::deserialize")]
    birth_extents: im::OrdMap<Address, Nat>,
    #[serde(deserialize_with = "entry_by_entry")]
    shot_terms: im::OrdMap<Address, ShotTerms>,
    #[serde(deserialize_with = "entry_by_entry")]
    fork_sources: im::OrdMap<Address, Address>,
    #[serde(deserialize_with = "entry_by_entry")]
    arranged_at: im::OrdMap<Address, Seq>,
    #[serde(deserialize_with = "entry_by_entry")]
    draft_bases: im::OrdMap<Address, DraftBase>,
    #[serde(deserialize_with = "skep_address::written::natural_values::deserialize")]
    source_copied: im::OrdMap<Address, Nat>,
}

/// Where a staged draft began and where its next publication lands (B3-S10),
/// and the merge it carries, where it carries one.
///
/// It is the record the staging operation keeps per draft it makes, kept
/// in [`M5State`]'s `draft_bases` under BASE★ and read by
/// [`M5State::draft_base`]: `base` the member — or the memberless document
/// — the draft's next publication lands after, `extent` the content count
/// the copy took of it, `source` the surface the draft was copied from,
/// `merge` the marker of the merge the draft carries or `None`, `stamped`
/// the markers stamped on the draft since its base last moved at a shot.
/// Journaled by the op's own record ([`M5Rec::DraftBase`]) at the staging
/// and at each landing that records a base — the landing op, an edit whose
/// request names one ([`Vstream::edit`](crate::Vstream::edit)) — by the
/// restore record ([`M5Rec::MarkerRestore`]) at each landing that puts a
/// stamped marker back, and moved by the shot's placing record
/// ([`M5Rec::ShotPlace`]) at each publication of the draft itself, as
/// [`M5State`] states.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DraftBase {
    /// The member or memberless document the draft's next publication lands
    /// after.
    ///
    /// At the staging it is the surface copied from — a version member, the
    /// trunk head of a bare published document, or the memberless document
    /// itself — or, for an alternative of another draft, that draft's own
    /// base, inherited; at each publication of the draft itself it moves to
    /// the member the shot minted, and a shot keeping the draft's base
    /// leaves it standing.
    pub base: Address,
    /// How many content positions of `base` the copy took.
    ///
    /// It is set beside `base`: the staging's measure of `base`'s whole
    /// count, or for an alternative its source draft's extent, inherited;
    /// the count a shot left the member it minted holding; or the extent a
    /// landing named — its head's as read at the compose, or an undo's old
    /// base's — which the landing refuses past `base`'s current count. So it
    /// is never past `base`'s count, at the commit that set it or after,
    /// since a published document's count never falls (PUB-2.43); and it is
    /// the `base_extent` a shot off this base carries.
    #[serde(with = "skep_address::written::natural")]
    pub extent: Nat,
    /// The surface the draft was copied from.
    ///
    /// It is the member or memberless document staged from, or the draft an
    /// alternative was made from; kept where a publication moves the base.
    /// A draft the board first recorded at its own publication — one whose
    /// first publication minted its edition — names the member it rendered.
    pub source: Address,
    /// The merge the draft carries, or `None` (the landing lane; skep #764).
    ///
    /// It travels with the base (the owner's ruling N3): set or cleared by
    /// the landing op's record where that record moves the base — a
    /// landing's stamped at its own commit, or one of `stamped` put back as
    /// it stood, its own position kept (skep #870) — copied by a stage of a
    /// marked draft beside the base it inherits — its `at` the stage's own
    /// commit, the position the marker was put on THIS document — cleared by
    /// the shot that moves the base, and untouched by every record that
    /// leaves the base untouched: the publication's re-window of an `also`
    /// draft among them, and a shot keeping the rendering draft's base.
    /// Served as `doc_metadata`'s `merge`.
    pub merge: Option<Marker>,
    /// The markers the fold stamped on this draft, in stamp order.
    ///
    /// They are those stamped since its base last moved at a shot (skep
    /// #870).
    ///
    /// Each is a marker the fold stamped here: a landing's at its own commit,
    /// or the marker a stage of a marked draft inherited at the stage's.
    /// They are the markers a landing may put back with their own positions
    /// ([`SetMerge::at`](crate::SetMerge::at)), so a merge taken out of the
    /// draft and put back stands as it stood, its `at` the landing's. A
    /// record moving the base keeps them and appends the marker it stamps, a
    /// restore keeps them, the shot that moves the base empties them, and a
    /// stage copies none of its source's (BASE★ on [`M5State`]). Read by the
    /// landing op alone, and served to no reader.
    pub stamped: Vec<Marker>,
}

/// The merge a draft carries: the marker the landing op puts beside the base
/// (the landing lane; the owner's rulings R2 and R6; skep #764).
///
/// Its content is the client's statement, as the shot's `base` is: the
/// store checks that the head is a registered member of the chain and
/// nothing against `ispans`.
/// `sides` are the sides merged, by address, possibly empty (the command's
/// draft-side shape names no daughter); `head` the head the merge was
/// composed on and `head_copied` that head's content count AS READ at the
/// compose, which is the extent the record beside it carries; `at` the
/// position of the commit that put the marker on this document, stamped by
/// the fold off its own commit position — a landing's own, or the stage's
/// for a marker inherited from a marked draft, so an undo that reads the
/// document at `at − 1` reads before the landing, or before this document's
/// mint. One record carries a marker whole, its `at` included: the restore
/// ([`M5Rec::MarkerRestore`]), whose marker the landing op found among the
/// markers the fold stamped on this document ([`DraftBase::stamped`]), so
/// its `at` is still a position the fold stamped it at (skep #870).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Marker {
    /// The sides merged, by address; empty for the draft-side shape.
    pub sides: Vec<Address>,
    /// The head the merge was composed on.
    pub head: Address,
    /// The head's content count as read at the compose.
    #[serde(with = "skep_address::written::natural")]
    pub head_copied: Nat,
    /// The position the marker was put on this document.
    pub at: Seq,
}

/// A marker as a record carries it: [`Marker`] without its position.
///
/// The landing op and the stage push it inside [`M5Rec::DraftBase`]; the
/// fold stamps the commit's own position on it ([`Marker::at`]), so no
/// record names the position of its own commit.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Merge {
    /// The sides merged, by address; empty for the draft-side shape.
    pub sides: Vec<Address>,
    /// The head the merge was composed on.
    pub head: Address,
    /// The head's content count as read at the compose.
    #[serde(with = "skep_address::written::natural")]
    pub head_copied: Nat,
}

impl From<&Marker> for Merge {
    /// Takes the marker's content, dropping the position it was put at.
    ///
    /// It is what a stage of a marked draft pushes: the content inherited,
    /// the position the fold's to stamp anew.
    fn from(marker: &Marker) -> Merge {
        Merge {
            sides: marker.sides.clone(),
            head: marker.head.clone(),
            head_copied: marker.head_copied.clone(),
        }
    }
}

impl Merge {
    /// Returns the marker this content makes at the commit position `at`.
    fn stamped(&self, at: Seq) -> Marker {
        Marker {
            sides: self.sides.clone(),
            head: self.head.clone(),
            head_copied: self.head_copied.clone(),
            at,
        }
    }
}

/// One stretch of a shot's stretch list, in the member's terms.
///
/// It is one entry of the partition a shot's placing record carries
/// ([`ShotTerms::stretches`]): `width` positions of the base from `start`
/// on are replaced by `placed` positions of the shot's own ispans. The
/// request spells the same stretch by a count of its `ispans`
/// ([`ShotStretch`](crate::ShotStretch)); this is that entry with the count
/// read as the positions those ispans hold, which is what the member can be
/// read back by — its ispan boundaries are the ispan-list's, never the
/// request's — and what the shot's signed body spells in its stretch row.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Stretch {
    /// The first position of the base the stretch replaces, 1-based.
    ///
    /// Where `width` is zero it is the base position the stretch's ispans are
    /// placed before, the boundary past the base's extent among them.
    #[serde(with = "skep_address::written::natural")]
    pub start: Nat,
    /// How many positions of the base the stretch replaces.
    #[serde(with = "skep_address::written::natural")]
    pub width: Nat,
    /// How many positions of the shot's ispans replace them.
    #[serde(with = "skep_address::written::natural")]
    pub placed: Nat,
}

/// The shot's client terms, per member the shot minted, with the depth of
/// its chain of bases.
///
/// They are signed-ops D25's terms: what a verifier of the member's entry
/// signature needs beside the member's own ispans, and what nothing the
/// arrangement holds afterwards re-derives. Journaled in the shot's placing record ([`M5Rec::ShotPlace`]),
/// folded into [`M5State`]'s `shot_terms`, read by [`M5State::shot_terms`].
/// `base` and `base_extent` are set together off the shot's own `base`, so
/// both are `None` exactly in the birth shape (TERMS★ on [`M5State`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShotTerms {
    /// The positions the client placed: Σ width of the shot's ispans.
    ///
    /// It is the count the shot's signed body leads with. For a shot with
    /// no stretch list, positions `[1, placed]` of the member are the
    /// client's ispans; at the mint what follows them is the base's carried
    /// tail, and a head member's later deposits land after it. For a shot
    /// with a list it is the sum of the stretches' `placed`, and the
    /// positions lie where [`images`](ShotTerms::images) says.
    #[serde(with = "skep_address::written::natural")]
    pub placed: Nat,
    /// The base's extent the staged copy took; `None` in the birth shape.
    ///
    /// It is the shot's `base_extent`, in its signed body. The birth shape is
    /// the base absent (PUB-2.34): the absence is the birth bit, and there the
    /// count is `birth_extent(D.1)`, no tail being carried. The bit is the
    /// birth shape's, not every birth version's: a birth version minted off
    /// its memberless document as its base carries `Some` of the extent that
    /// copy took, and a `placed` short of its birth extent by the tail it
    /// carried.
    #[serde(with = "skep_address::written::optional_natural")]
    pub base_extent: Option<Nat>,
    /// The member or memberless document the shot was made against.
    ///
    /// It is `None` in the birth shape. It is the shot's own `base` member,
    /// in its signed body beside `base_extent` (skep #1111): the base the
    /// staged copy was taken from, whose positions past `base_extent` the
    /// shot carried. It is the recorded base, which the member's address
    /// does not always name: a draft begun from the memberless document `D`
    /// and published once a member stands lands as the first member's
    /// daughter `D.1.k`, and its base is `D`.
    pub base: Option<Address>,
    /// The shot's stretch list, in the member's terms; empty for a shot
    /// that carried none.
    ///
    /// Each entry says which positions of the base its share of the shot's
    /// ispans replaced ([`Stretch`]), ascending and apart, in the base's own
    /// coordinates. Empty is the whole form, and the one way a verifier
    /// tells it: the shot named no list, its ispans are the member's
    /// positions `[1, placed]`, and its signed body carries no stretch row
    /// — the birth shape always, and a shot with a base that sent its whole
    /// arrangement. A shot with a list names at least one stretch, so the
    /// two never read alike.
    pub stretches: Vec<Stretch>,
    /// How many shots that carried a stretch list stand between the member
    /// and the nearest base no such shot minted.
    ///
    /// Zero for a member a shot with no list minted. For a member a shot
    /// with a list minted it is one more than its base's — the base's own
    /// terms' depth where a shot minted the base, zero where none did (a
    /// member a `version` minted, a memberless document). Read off the
    /// base's terms by the staging, in the transaction that mints the
    /// member, and never moved: a base is minted before every member staged
    /// against it, and its terms are written once. It is how many changes a
    /// verifier of the member's whole arrangement composes before it meets
    /// an arrangement spelled whole.
    pub chain_depth: u64,
}

impl ShotTerms {
    /// Returns where the positions the shot placed lie in the member.
    ///
    /// One entry a stretch, in order: the first position of the member the
    /// stretch's ispans hold, and how many they hold — its `placed`. A
    /// stretch's image opens at its `start` moved by what the stretches
    /// before it added and removed, `start + Σ placed − Σ width` over them,
    /// so the images are ascending and apart as the stretches are, and an
    /// image of no position (a stretch that only removed) names the place
    /// between two positions. For a shot with no list the one image is
    /// `(1, placed)`: the member's leading positions.
    ///
    /// Arithmetic on the terms alone. Over terms no staging wrote — a
    /// decoded state whose stretches are not ascending and apart — an image
    /// that would open below position 1 opens at 1.
    pub fn images(&self) -> Vec<(Nat, Nat)> {
        if self.stretches.is_empty() {
            return vec![(Nat::one(), self.placed.clone())];
        }
        let (mut added, mut removed) = (Nat::from(0u8), Nat::from(0u8));
        self.stretches
            .iter()
            .map(|stretch| {
                let opened = &stretch.start + &added;
                let at = if opened > removed { &opened - &removed } else { Nat::one() };
                added += &stretch.placed;
                removed += &stretch.width;
                (at, stretch.placed.clone())
            })
            .collect()
    }
}

/// M5's sole journal delta, effect-level (Conflicts #4).
///
/// It carries concrete addresses/ordinals so the fold needs no upstream
/// access and never re-mints.
///
/// **Two seals**, governing two different things. Each variant is
/// `#[non_exhaustive]`, so no foreign crate can build an `M5Rec` by struct
/// literal — `stage_seat_link` and the op bodies (all in M5's crate) are the
/// only constructors a foreign crate can name. They are not the only ones it
/// can reach: `M5Rec` derives `Deserialize`, as M2's journal requires, so a
/// foreign crate can decode any record and stage it, bypassing every op's
/// checks. What such a record cannot bypass is what it carries or the fold
/// does — each `Ispan` it names re-enters `Ispan`'s own door, the `LinkSeat`
/// fold mints through that door, and the fold keeps the M/R coupling — and
/// it is outside the input class [`apply_m5`](M5State::apply_m5) names. The
/// type is `#[non_exhaustive]` too, because the variant set may grow (the
/// explicit-ispans form of `VersionSnapshot`, Open decision #4, is one such
/// record): a foreign `match` must carry a `_` arm, and gains one variant
/// rather than a broken build when the set does grow. Neither seal touches
/// M5's own crate — [`M5State::apply_m5`] matches and destructures freely —
/// and the engine needs neither, `From`-lifting and folding the record whole.
///
/// The variant seal as a foreign crate meets it, a pair: the twin reaches a
/// record through the step that stages it and matches it; the refusal's one
/// difference is the struct literal. A bare `compile_fail` is satisfied by
/// any compile error, so the twin is what keeps the refusal a statement about
/// the seal. (The error code is checked on nightly only.)
///
/// ```
/// use skep_address::{validate, Nat, Tumbler};
/// use skep_arrangement::{stage_seat_link, M5Rec, M5State};
/// let address = |comps: &[u32]| {
///     validate(Tumbler::new(comps.iter().map(|&c| Nat::from(c))).unwrap())
///         .unwrap()
/// };
/// let (doc, link) =
///     (address(&[1, 0, 1, 0, 1]), address(&[1, 0, 1, 0, 1, 0, 2, 1]));
/// let rec = stage_seat_link(&M5State::genesis(), &doc, &link).unwrap();
/// assert!(matches!(rec, M5Rec::LinkSeat { .. }));
/// ```
/// ```compile_fail,E0639
/// use skep_address::{validate, Nat, Tumbler};
/// use skep_arrangement::{stage_seat_link, M5Rec, M5State};
/// let address = |comps: &[u32]| {
///     validate(Tumbler::new(comps.iter().map(|&c| Nat::from(c))).unwrap())
///         .unwrap()
/// };
/// let (doc, link) =
///     (address(&[1, 0, 1, 0, 1]), address(&[1, 0, 1, 0, 1, 0, 2, 1]));
/// let rec = M5Rec::LinkSeat { doc, link };
/// assert!(matches!(rec, M5Rec::LinkSeat { .. }));
/// ```
///
/// It grows at its end only: the journal writes a variant as its index and
/// its fields in order, with no framing (bincode), so a new variant is
/// appended after the last and no variant is ever inserted or reordered —
/// what keeps every other variant's records journaled decoding as they were
/// written (ARCHITECTURE.md's rule for this slice's format). A change to a
/// variant's own fields, or to a type one holds — [`ShotTerms`] beneath
/// `ShotPlace` — is a format change to that variant: each of its records
/// journaled before it fails to decode, and the kernel's replay refuses the
/// record rather than misreading it, a change the owner's no-stamp ruling
/// admits while no served board exists (the engine's `FormatStamp` card).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum M5Rec {
    /// The placement INSERT, COPY and REINSTATE stage (J1★).
    ///
    /// It splices `ispans` at content ordinal `at` and R-appends each placed
    /// ispan's iextent. It mints nothing, so it notes no birth extent, whatever
    /// document it names (BIRTH★). The shot's placement is
    /// [`ShotPlace`](M5Rec::ShotPlace), which carries terms this record has
    /// no place for.
    #[non_exhaustive]
    ContentPlace {
        doc: Address,
        #[serde(with = "skep_address::written::natural")]
        at: Nat,
        ispans: Vec<Ispan>,
    },
    /// DELETE's removal: contract + reseat (no C, no R — ASN-0117 P0/P2).
    #[non_exhaustive]
    ContentRemove {
        doc: Address,
        #[serde(with = "skep_address::written::natural")]
        from: Nat,
        #[serde(with = "skep_address::written::natural")]
        width: Nat,
    },
    /// REARRANGE's reorder: the cut sequence's 3|4 ordinals, tile-by-placement.
    ///
    /// It touches no C and no R. A cut is a V-position (ASN-0119); the record
    /// carries `ord(cⱼ)` for each, the subspace being fixed to s_C by the op's
    /// own validation.
    #[non_exhaustive]
    ContentReorder {
        doc: Address,
        #[serde(with = "skep_address::written::naturals")]
        cut_ordinals: Vec<Nat>,
    },
    /// MAKELINK seating (no R — J-LV).
    #[non_exhaustive]
    LinkSeat { doc: Address, link: Address },
    /// CREATENEWVERSION's snapshot (share + R-append).
    ///
    /// `new` receives `source`'s content ispan-list, and `source` names the
    /// arrangement shared: for a record
    /// [`Vstream::version`](crate::Vstream::version) stages, the reading
    /// surface ([`reading_surface`](crate::reading_surface)) of the address it
    /// was asked about — that address itself unless it is a bare published
    /// document with members, whose trunk head it then names.
    ///
    /// **Linearization-at-fold**: the fold reads `source`'s then-current
    /// arrangement at this record's commit/replay slot — the record's effect
    /// is defined against the state at its commit position, not a pre-staged
    /// value. Exact under v1's single-applier M2 realization (nothing lands
    /// between a transact's base and its commit); any future M2 concurrency
    /// realization that lets disjoint-key commits land in that window must
    /// re-examine this record first (or move to the explicit-ispans form, Open
    /// decision #4), and beside it the slice's origins, a third thing read
    /// at the fold: every record that places an ispan of an origin the slice
    /// does not hold gives it the next number, whatever document the
    /// record's keys name, so two folds at once could not both take it. The
    /// origins are one value all placing records add to, in journal order.
    ///
    /// **`source` is a fact the record must keep**, whatever form it takes
    /// (the fork-source design record, decision 9): the fold notes
    /// `new → source` in `fork_sources` (SOURCE★), beside the count it shares
    /// in `source_copied` — read at the fold, as the share is — and those
    /// maps are the one place the facts survive the reclaim floor. The
    /// explicit-ispans migration of Open decision #4 carries the ispans beside
    /// `source`, never in place of it — a record that named the ispans alone
    /// would leave every fork minted after it answering no source.
    #[non_exhaustive]
    VersionSnapshot { source: Address, new: Address },
    /// The publish shot's placing record (PUB-2.33; signed-ops D25).
    ///
    /// It carries the shot's change and not the member's arrangement:
    /// `ispans`, the client's ispans as the store placed them — in order, the
    /// draft-native ones re-inserted — and the shot's [`ShotTerms`], which
    /// say what of the base those ispans replace and which the fold notes for
    /// the member: `terms.base` and `terms.base_extent` the base the request
    /// named and the extent its copy took, `terms.placed` the positions
    /// `ispans` hold, and `terms.stretches` the partition — each stretch of
    /// the base the next `placed` positions of `ispans` replace. A shot that
    /// carried no stretch list is the one stretch over the base's positions
    /// `[1, base_extent]` — over nothing in the birth shape, which has no
    /// base — and its record spells none: `terms.stretches` is empty exactly
    /// there. So one record shape serves the whole form and the change, and
    /// its size follows the ispans the shot placed, never the member's.
    ///
    /// **The fold builds the member from its base.** The member's
    /// arrangement is the base's content ispan-list with every stretch
    /// replaced by its ispans, in one walk of that list
    /// (`IspanList::spliced`) — the empty list where the shot names no base —
    /// and nothing is appended to R: a published member's arrangement only
    /// grows, so what it ever contained is what it arranges (P4★). The
    /// base's positions past `base_extent` are touched by no stretch, so
    /// they stand in the member where the base holds them: the deposits the
    /// render post-dates, carried as the whole form carries them (PUB-2.42,
    /// PUB-2.45), by the fold's read and no ispan of the record's.
    ///
    /// **Stretch by stretch.** `ispans` hold each stretch's ispans after the
    /// last's, and an ispan never spans two stretches: the staging restarts its
    /// ispan accumulator at each stretch boundary, so two I-adjacent ispans of
    /// two stretches are two ispans here, and the positions each stretch
    /// placed partition `ispans` exactly. Only the fold's splice merges across
    /// a boundary, at the seams it makes in the member's list.
    ///
    /// **Linearization-at-fold**: the fold reads the base's then-current
    /// arrangement at this record's commit or replay slot, as
    /// [`VersionSnapshot`](M5Rec::VersionSnapshot) reads its source's — the
    /// record's effect is defined against the state at its commit position,
    /// not a value staged with it. Exact under v1's single-applier M2
    /// realization (nothing lands between a transaction's base and its
    /// commit), and deterministic at replay, records folding in journal
    /// order; any M2 concurrency realization that lets disjoint-key commits
    /// land in that window must re-examine this record first, beside the
    /// snapshot — and beside both the slice's origins, which this record's
    /// fold adds to as every placing record's does: an origin first placed
    /// takes the next number at the record's commit slot, and two folds at
    /// once could not both take it.
    ///
    /// Pushed for every member the shot mints, an empty placement included:
    /// the terms exist whatever the placement holds, and a birth version
    /// born empty is noted at its birth, zero, by this record (BIRTH★).
    ///
    /// `draft` is the draft whose recorded base the shot moves
    /// ([`Shot::moves_base_of`](crate::Shot::moves_base_of)): the document
    /// the rendering draft projects to, where the shot is that draft's own
    /// publication (B3-S10). The fold moves that draft's recorded base to the
    /// member this record mints and its extent to the count the record
    /// leaves the member holding, or makes the entry where the draft had none
    /// (BASE★), so the draft's next publication lands after the member it
    /// just made. `None` is a shot naming no draft, or one keeping its
    /// rendering draft's base (skep #944), which moves no base.
    #[non_exhaustive]
    ShotPlace { doc: Address, ispans: Vec<Ispan>, terms: ShotTerms, draft: Option<Address> },
    /// The record of where a draft stands: the staging operation's of where
    /// it began (B3-S10), and the landing op's of the base it moved to and
    /// the merge it carries (the landing lane; skep #764).
    ///
    /// `draft` is the document the record is about; `base`, `extent`,
    /// `source` and `merge` are the [`DraftBase`] the fold installs for it
    /// (BASE★), replacing any entry that stood. For the staging operation:
    /// the surface copied from with its content count at the commit,
    /// measured by the op — or, for an alternative of another draft, that
    /// draft's own base and extent with the draft as `source`, and that
    /// draft's marker inherited. Pushed after the
    /// [`VersionSnapshot`](M5Rec::VersionSnapshot) that shares the source,
    /// in the one commit the operation makes, and only where there is a base
    /// to record: an alternative of a draft the board holds no base for
    /// stages its snapshot alone and stays a free-standing draft. For the
    /// landing op: the base the frame told it to record, the source kept,
    /// and the frame's merge as the marker or `None` to clear one — pushed
    /// after the [`ContentEdit`](M5Rec::ContentEdit) that changed the
    /// draft's arrangement, and only where the frame names a base to
    /// record. `merge` carries no position: the
    /// fold stamps the commit's own on the marker it installs.
    #[non_exhaustive]
    DraftBase {
        draft: Address,
        base: Address,
        #[serde(with = "skep_address::written::natural")]
        extent: Nat,
        source: Address,
        merge: Option<Merge>,
    },
    /// The record of a stamped marker put back as it stood (skep #870).
    ///
    /// The landing op pushes it in place of [`DraftBase`](M5Rec::DraftBase)
    /// where the request's merge names a position
    /// ([`SetMerge::at`](crate::SetMerge::at)) and the draft's stamps
    /// ([`DraftBase::stamped`]) hold the marker of those sides, that head
    /// pair and that position — after the
    /// [`ContentEdit`](M5Rec::ContentEdit) that changed the draft's
    /// arrangement, in the one commit the op makes. `draft` is the document
    /// the record is about; `base`, `extent` and `source` are installed as
    /// a `DraftBase` record's are, and `marker` as the merge the draft
    /// carries as carried, its `at` the stamp's own and never this commit's:
    /// the one record whose marker the fold does not stamp. The draft's
    /// stamps stand (BASE★).
    #[non_exhaustive]
    MarkerRestore {
        draft: Address,
        base: Address,
        #[serde(with = "skep_address::written::natural")]
        extent: Nat,
        source: Address,
        marker: Marker,
    },
    /// The edit's record: a list of positional changes to one document's
    /// content arrangement, made in one fold.
    ///
    /// `changes` are in the coordinates of `doc`'s arrangement as it stood
    /// before the record — each a [`Splice`]: positions removed at an
    /// ordinal, ispans placed where they stood — ascending and apart, as the
    /// body that stages it judged them
    /// ([`Vstream::edit`](crate::Vstream::edit), or
    /// [`stage_substitute`](crate::stage_substitute) for a publication's
    /// kept places). The fold splices every one
    /// in one build of the list, which shares every node no change reaches,
    /// R-appends each placed ispan's iextent (J1★;
    /// P4★), and moves `doc`'s arranged-at entry to its commit whatever the
    /// list holds, an EMPTY list included (MOVED★): the record of a landing
    /// that changed no position — its base and marker in the base record
    /// pushed beside it — still refuses a frame typed before it.
    ///
    /// **What it appends to R, by surface.** One record serves two wire
    /// frames and the publication's re-window, and R gains the same thing
    /// under all three — a span for each ispan
    /// a change places, and nothing for what a change removes (P2: the
    /// removed addresses keep the pairs that placed them). For a text edit
    /// (`edit`) the placed ispans are the values the call minted, one ispan a
    /// change that mints, so every minted address enters R↾doc in the
    /// commit that mints it. For a landing, an undo, a withdrawal or a
    /// restore (`set_arrangement`) they are the ispans the frame names by
    /// identity, appended whether or not R↾doc holds them already, as a
    /// `reinstate`'s are: an ispan put back gains a second span, and a frame
    /// that names only the stretch it changes appends only that stretch's
    /// ispans, where one replacing the whole arrangement appends every ispan it
    /// re-places. For a publication's re-window of a draft at its kept
    /// places ([`stage_substitute`](crate::stage_substitute)) they are the
    /// published ispans put where the draft's own words stood: a change a
    /// place and an ispan a piece, never coalesced in the record, so R↾doc
    /// gains a span a piece — in the record's order, by place — where the
    /// ispan-list holds two I-adjacent pieces as one ispan.
    ///
    /// It mints nothing and notes no birth extent, as a
    /// [`ContentPlace`](M5Rec::ContentPlace) notes none (BIRTH★), and it
    /// moves no base: a landing's base rides the
    /// [`DraftBase`](M5Rec::DraftBase) or
    /// [`MarkerRestore`](M5Rec::MarkerRestore) pushed after it (BASE★).
    #[non_exhaustive]
    ContentEdit { doc: Address, changes: Vec<Splice> },
}

impl M5State {
    /// Returns Σ₀ for M5, every field empty.
    ///
    /// That is `{}` arrangements, `{}` provenance, `{}` birth extents, `{}`
    /// shot terms, `{}` fork sources, `{}` arranged-at positions, `{}` draft
    /// bases, `{}` copied counts. Deterministic, per M2's
    /// byte-identical-genesis caller contract.
    pub fn genesis() -> M5State {
        M5State::default()
    }

    /// Returns the slice in the form that writes every ispan-list as its ispans
    /// in V-order.
    ///
    /// The slice's own `Serialize` is its checkpoint form: one table of the
    /// nodes its lists are held as, each list a root of it. That form
    /// writes how each list's tree is grouped, which follows the records
    /// the list was folded from and not its ispan sequence alone, so two
    /// equal slices reached two ways write two tables. This form writes
    /// none of it: every field but the origins, eight, in their order, a
    /// document's arrangement its content ispans and then its link ispans,
    /// R's recorded spans whole and its named lists an ispan sequence each.
    /// No handle is written, and no origins: every ispan and span is its
    /// whole address and width, built from the place the slice holds. It
    /// is a function of the slice's value, which is what a rendering
    /// compared across histories needs — the engine's world dump renders
    /// the slice through it.
    pub fn as_ispan_sequences(&self) -> impl Serialize + '_ {
        IspanSequences {
            arrangements: Arranged(self),
            provenance: self.provenance.in_whole(&self.origins),
            birth_extents: &self.birth_extents,
            shot_terms: &self.shot_terms,
            fork_sources: &self.fork_sources,
            arranged_at: &self.arranged_at,
            draft_bases: &self.draft_bases,
            source_copied: &self.source_copied,
        }
    }

    /// Reads a slice from the form [`as_ispan_sequences`] writes.
    ///
    /// Each map is decoded entry by entry and each list ispan by ispan, every
    /// address, ispan and span through its own door; a list's ispans are merged
    /// as they are placed, so the slice holds the maximal merge whatever the
    /// form presented, and each list's tree comes out as a bulk build
    /// shapes it. The lists share no node with one another: this form
    /// writes each whole.
    ///
    /// **The origins are numbered as the form is read**: each document's
    /// content ispans and then its link ispans, the documents in address
    /// order, then R's recorded spans and its named lists' ispans — an origin
    /// minted where its first ispan stands in that order
    /// (`Origins::placing`), which is not the order a fold of the slice's
    /// records met them in. The slice read is equal to the one that wrote
    /// the form all the same: the slice's equality is of what it holds and
    /// never of that numbering.
    ///
    /// [`as_ispan_sequences`]: M5State::as_ispan_sequences
    ///
    /// # Errors
    ///
    /// Returns `D::Error` where a field does not decode, R's span-shape
    /// clause among the refusals.
    pub fn from_ispan_sequences<'de, D: Deserializer<'de>>(deserializer: D) -> Result<M5State, D::Error> {
        let IspanSequencesShadow {
            arrangements,
            provenance,
            birth_extents,
            shot_terms,
            fork_sources,
            arranged_at,
            draft_bases,
            source_copied,
        } = IspanSequencesShadow::deserialize(deserializer)?;
        let mut origins = Origins::default();
        let mut placed = |ispans: &IspansRead| {
            let (table, placed) = origins.placing(&ispans.0);
            origins = table;
            IspanList::placed_in_order(&origins, placed)
        };
        let arrangements: im::OrdMap<Address, DocArrangement> = arrangements
            .into_iter()
            .map(|(doc, lists)| {
                let content = placed(&lists.content);
                (doc, DocArrangement { content, link: placed(&lists.link) })
            })
            .collect();
        let (origins, provenance) = Provenance::placed(provenance, origins).map_err(D::Error::custom)?;
        Ok(M5State {
            origins,
            arrangements,
            provenance,
            birth_extents,
            shot_terms,
            fork_sources,
            arranged_at,
            draft_bases,
            source_copied,
        })
    }

    /// Returns `doc`'s arrangement, or the empty one when `doc` is absent.
    ///
    /// It is the absent-⇒-empty convention (the eager-lazy split with M3,
    /// stated on [`M5State`]) applied once, so no read decides for itself what
    /// an absent document answers and a new read inherits the convention
    /// rather than restating it. Every read of the map — the folds' included,
    /// which clone what they will update and read the content list a placement
    /// splices or a fork shares through [`content_list`](M5State::content_list)
    /// — comes through here, which leaves `arrangements` touched directly only
    /// by the writes that own it: the folds' `update`, and the three no-op
    /// branches that hand the map back whole. The field is private to this
    /// module, so outside it this is the compiler's rule and not a convention;
    /// a test that must see the map itself asks `arrangement_map`.
    pub(crate) fn arrangement_of(&self, doc: &Address) -> &DocArrangement {
        self.arrangements
            .get(doc)
            .unwrap_or_else(|| &*EMPTY_ARRANGEMENT)
    }

    /// Returns `doc`'s content ispan-list, empty for an absent document.
    pub(crate) fn content_list(&self, doc: &Address) -> &IspanList {
        &self.arrangement_of(doc).content
    }

    /// Returns `doc`'s link ispan-list, empty for an absent document.
    pub(crate) fn link_list(&self, doc: &Address) -> &IspanList {
        &self.arrangement_of(doc).link
    }

    /// Returns the state with `doc` holding `content` and `link`, for a
    /// test.
    ///
    /// A suite stands a document at a list no sequence of records it could
    /// afford builds — one at the list cap, its nodes shared
    /// (`IspanList::sharing`) — and drives the operations from there. No fold
    /// arm installs a list whole: every other field is left as it stands,
    /// the origins among them.
    ///
    /// **Precondition.** The two lists were built beside this state's
    /// origins (`IspanList::sharing` handed them): a place of theirs names a
    /// handle of this state's table. The seam adds no origin.
    #[cfg(test)]
    pub(crate) fn holding(&self, doc: &Address, content: IspanList, link: IspanList) -> M5State {
        M5State { arrangements: self.arrangements.update(doc.clone(), DocArrangement { content, link }), ..self.clone() }
    }

    /// Returns whether this slice and `other` hold the same arrangement
    /// map: the same documents, each with the same two ispan sequences.
    ///
    /// One map held twice is one map, by identity, no entry read.
    pub(crate) fn same_arrangements(&self, other: &M5State) -> bool {
        self.arrangements.ptr_eq(&other.arrangements)
            || (self.arrangements.len() == other.arrangements.len()
                && self.arrangements.iter().zip(other.arrangements.iter()).all(|((doc, mine), (other_doc, theirs))| {
                    doc == other_doc
                        && mine.content.same_ispans(&self.origins, &theirs.content, &other.origins)
                        && mine.link.same_ispans(&self.origins, &theirs.link, &other.origins)
                }))
    }

    /// Returns whether `doc` is arranged alike in this state and in
    /// `other`: the same content ispan sequence and the same link one.
    ///
    /// It is what comparing the two states'
    /// [`content_ispans`](M5State::content_ispans) and then their
    /// [`link_ispans`](M5State::link_ispans) with `Iterator::eq` answers, for
    /// a caller that wants the answer and no ispan — the question a reader of
    /// two states of one board asks of each document, the world before a
    /// commit and the world after it. Each list is first tested for
    /// identity: two states that hold one list for `doc`, as every state
    /// either side of a record that did not touch `doc` does, answer on a
    /// pointer comparison and read no ispan. Only where the two hold
    /// different lists are the ispan sequences compared, ispan by ispan, each
    /// through its own state's origins, so the answer is the same whatever
    /// each state numbers an origin — two states rebuilt apart included.
    ///
    /// Absent in both is alike; an absent document is the empty
    /// arrangement, as every read here takes it. Answers the address
    /// named, and never floats to a head.
    pub fn arranged_alike(&self, other: &M5State, doc: &Address) -> bool {
        let (mine, theirs) = (self.arrangement_of(doc), other.arrangement_of(doc));
        let alike = |a: &IspanList, b: &IspanList| a.same_ispans(&self.origins, b, &other.origins);
        alike(&mine.content, &theirs.content) && alike(&mine.link, &theirs.link)
    }

    /// Returns the arrangements map whole, for a test.
    ///
    /// A test asserts with it what a record left the map: every read applies
    /// the absent-⇒-empty convention, so none tells an absent entry from an
    /// empty one — the question `Provenance::is_recorded` answers for R.
    #[cfg(test)]
    pub(crate) fn arrangement_map(&self) -> &im::OrdMap<Address, DocArrangement> {
        &self.arrangements
    }

    /// Returns the map with `doc`'s content ispan-list replaced by `f` of it.
    ///
    /// An absent doc reads as the empty arrangement, asked of
    /// [`arrangement_of`](M5State::arrangement_of) as every read asks it.
    /// Stating the read-modify-write once leaves each editing fold arm showing
    /// only what distinguishes it: which ispan-list operation it performs, and
    /// what it does to R.
    #[must_use = "returns the updated arrangements map; it does not modify the receiver"]
    fn arrangements_with_content(
        &self,
        doc: &Address,
        f: impl FnOnce(&IspanList) -> IspanList,
    ) -> im::OrdMap<Address, DocArrangement> {
        let mut arr = self.arrangement_of(doc).clone();
        arr.content = f(&arr.content);
        self.arrangements.update(doc.clone(), arr)
    }

    /// Returns the map with `doc`'s link ispan-list replaced by `f` of it.
    ///
    /// It is the link-subspace twin of
    /// [`arrangements_with_content`](M5State::arrangements_with_content).
    #[must_use = "returns the updated arrangements map; it does not modify the receiver"]
    fn arrangements_with_link(
        &self,
        doc: &Address,
        f: impl FnOnce(&IspanList) -> IspanList,
    ) -> im::OrdMap<Address, DocArrangement> {
        let mut arr = self.arrangement_of(doc).clone();
        arr.link = f(&arr.link);
        self.arrangements.update(doc.clone(), arr)
    }

    /// Returns `birth_extents` with `doc`'s extent noted, where one is due.
    ///
    /// The extent is `born_with()`, asked only where it is wanted, and is due
    /// when `doc` is a birth version ([`is_birth_version`]) not yet noted;
    /// otherwise `birth_extents` come back as they stand. The two arms that
    /// mint a member call it — [`ShotPlace`](M5Rec::ShotPlace) and
    /// [`VersionSnapshot`](M5Rec::VersionSnapshot) — with the member their
    /// record mints and the count it leaves the member holding; a record that
    /// mints nothing never asks. BIRTH★ is this function's second test: an
    /// entry, once written, is what every later call hands back.
    #[must_use = "returns the updated birth extents; it does not modify the receiver"]
    fn birth_extents_noting(
        &self,
        doc: &Address,
        born_with: impl FnOnce() -> Nat,
    ) -> im::OrdMap<Address, Nat> {
        if !is_birth_version(doc) || self.birth_extents.contains_key(doc) {
            return self.birth_extents.clone();
        }
        self.birth_extents.update(doc.clone(), born_with())
    }

    /// Returns PUB-3.19's birth content, as a count: `member`'s minted extent.
    ///
    /// It is the content extent the birth version `member` — a trunk's `D.1`
    /// — was minted with (RES-276; R2-kickoff D2), the leading positions of
    /// its arrangement, which a deposit taken while it is the head never
    /// joins. `content_count(member)` is the live extent and follows every
    /// such deposit; this one is frozen at the mint, so positions
    /// `[1, birth_extent]` of the member are what an edition's claim was
    /// written over (PUB-3.10), and this extent answers the same as of every
    /// later `Seq`.
    ///
    /// Exact for a birth version born empty too: it answers a noted zero,
    /// frozen like any extent, however much the head has taken since —
    /// BIRTH★ on [`M5State`] states which records note an extent. No
    /// conforming mint is empty (PUB-3.11).
    ///
    /// `None` where no extent is noted — every address that is no birth
    /// version, and a birth version not yet minted — so a noted zero, a birth
    /// version born empty, and `None`, no birth at this address, are two
    /// answers. It answers the address named, as every read here does: a
    /// caller holding a document rather than its birth version asks the chain
    /// card's [`birth_version`](crate::birth_version) for that address first.
    /// One map lookup, reading no ispan; the extent is lent, as
    /// [`shot_terms`](M5State::shot_terms) lends the terms beside it, and a
    /// caller keeping it clones it.
    pub fn birth_extent(&self, member: &Address) -> Option<&Nat> {
        self.birth_extents.get(member)
    }

    /// Returns the shot terms of `member`: those of the shot that minted it.
    ///
    /// They are the client terms and the depth beside them ([`ShotTerms`]:
    /// `placed`, `base_extent`, `base`, `stretches`, `chain_depth`), which
    /// the doc-metadata read serves beside the
    /// birth version and a verifier of the member's entry signature composes
    /// its body from — the base the shot recorded, never one read off the
    /// member's address — or `None` for a member no shot's record names: a
    /// member an owned `version` minted, and every address that is no version
    /// member. Answers the address named — a trunk document answers `None`,
    /// never its head's — and reads no ispan. One map lookup.
    pub fn shot_terms(&self, member: &Address) -> Option<&ShotTerms> {
        self.shot_terms.get(member)
    }

    /// Returns the position `doc`'s content arrangement last changed at.
    ///
    /// It is the arranged-at map's entry (MOVED★ on [`M5State`]): the commit
    /// position of the last record that placed into, removed from, reordered
    /// or minted `doc`'s content arrangement — a placement's, a shot's, a
    /// removal's, a reorder's, an edit's, or the `version` snapshot's that
    /// minted `doc`
    /// — which is the `at` that commit's write was acknowledged at. `None`
    /// for a document never arranged: one created and not yet written, a
    /// `fork`-minted document, an address never minted, and a document
    /// whose only writes were link writes, since a seated link moves no
    /// entry. A read's `as_of` is never below the entry of a document it
    /// read, so an edit typed against that read passes the five in-place
    /// edits' check (`Vstream`'s `AsOf`), which refuses exactly a typed
    /// position below this one.
    ///
    /// Answers the address named, as every read here does: asked of a bare
    /// published document with members it answers that document's own
    /// entry, never its trunk head's; a declared deposit's check asks for
    /// the surface the deposit lands in, and the doc-metadata read, which
    /// serves the entry as `arranged_at`, for the
    /// [`reading_surface`](crate::reading_surface) of the address it names.
    /// One map lookup, reading no ispan; the position is `Copy`.
    pub fn arranged_at(&self, doc: &Address) -> Option<Seq> {
        self.arranged_at.get(doc).copied()
    }

    /// Folds `r` into a new state: the pure, deterministic M2 fold.
    ///
    /// It discharges M2's `apply` obligation (§3–§8 folds), dispatched by the
    /// engine's `World::apply` from the variant that carries `M5Rec` (the
    /// engine's `Record::Arrangement`) — on live commit and on replay alike —
    /// with `at` the position of the commit the record belongs to (M2's
    /// `WorldState::apply`), which the fold keeps for every document whose
    /// content arrangement the record changes (the arranged-at map, MOVED★)
    /// and stamps on the marker a base record carries (BASE★), and reads for
    /// nothing else. A position is a journal fact and never a clock
    /// (DOCTRINE D1), so the fold stays a pure function of the journal's
    /// content and order.
    ///
    /// **Totality domain** (§10): total over minted-or-validly-recovered
    /// records — an `M5Rec` an op staged after validating its preconditions
    /// (every op validates before `stg.push`), or one M2 recovered with its
    /// journal/checkpoint integrity. An out-of-contract record (a
    /// `ContentPlace.at` past the append boundary, a `ContentRemove`
    /// overrunning the ispan-list, a cut vector violating R-PRE, a
    /// `ContentEdit` whose changes overlap or run past the list) arises only
    /// from corruption or from a record staged past the ops ([`M5Rec`]'s
    /// seals say how), is outside the input class, and is not re-validated
    /// here; the ispan-list clamps keep the fold panic-free regardless.
    /// Determinism for `VersionSnapshot` holds because records replay in
    /// journal order, so `source`'s arrangement is reconstructed to its
    /// fork-point value before the snapshot reads it.
    #[must_use = "apply_m5 returns the folded state; it does not modify the receiver"]
    pub fn apply_m5(&self, at: Seq, r: &M5Rec) -> M5State {
        // The arranged-at map with `doc`'s entry moved to this record's
        // position (MOVED★): what every arm that changes a content
        // arrangement installs, and the `LinkSeat` arm alone does not.
        let moved = |doc: &Address| self.arranged_at.update(doc.clone(), at);
        match r {
            // §3/§5 fold: splice, merged at its two seams, and append each
            // placed ispan's iextent to R in the same fold — one new M5State,
            // one M2 root install, so a reader never observes
            // M-updated-without-R
            // (J1★ ⇒ P4★/P4a; with INSERT's composite, J0 ⇒ P7a).
            //
            // No birth extent is noted here: a placement mints nothing, and a
            // birth version's extent is its mint's to note (BIRTH★). A
            // `ContentPlace` naming one is a deposit the head took, and one
            // that names it before its mint's record — which no op stages —
            // notes nothing rather than its own count as the birth.
            //
            // The record's ispans are placed in the origins once, in the
            // record's order (`Origins::placing`): each ispan looked up, an
            // origin first met here minted, and the ispan then the place the
            // list holds — or the whole ispan, where it fits no place. The
            // splice and R are handed those very values, so R records each
            // span as the place its ispan was, with no second lookup.
            M5Rec::ContentPlace { doc, at: ordinal, ispans } => {
                let (origins, placed) = self.origins.placing(ispans);
                let provenance = self.provenance.append(doc, &placed);
                M5State {
                    arrangements: self.arrangements_with_content(doc, |c| c.splice_in(&origins, ordinal, placed)),
                    origins,
                    provenance,
                    birth_extents: self.birth_extents.clone(),
                    shot_terms: self.shot_terms.clone(),
                    fork_sources: self.fork_sources.clone(),
                    arranged_at: moved(doc),
                    draft_bases: self.draft_bases.clone(),
                    source_copied: self.source_copied.clone(),
                }
            }
            // The shot's placement (signed-ops D25): the member's list built
            // from its base's, read at this record's own slot, with every
            // stretch replaced by its ispans (`shot_member_list`) — the base's
            // tree read at the stretches' ends alone and shared wherever no
            // stretch reaches — and the member's terms noted beside its
            // birth extent. Nothing
            // is appended to R: a published member's arrangement only grows,
            // so R↾member is read off the arrangement itself (P4★). The birth
            // extent is noted here for a birth version (BIRTH★): this record
            // naming a birth version is its mint (PUB-3.11) and the count it
            // leaves is the birth extent — zero for a member born empty,
            // since the record is pushed whatever the placement holds. The
            // count is read off the list this record leaves the member
            // holding, built once and then installed, as the snapshot arm
            // below counts the list it shares. A list of no ispan leaves the
            // arrangement absent under the lazy convention (≡ empty), as the
            // snapshot arm leaves an empty source's `new`. No fork source is
            // noted: the shot mints its member off no source (SOURCE★).
            //
            // The named draft's base moves to the member (BASE★): the draft
            // the record names — the rendering draft of a shot that is its
            // own publication — now stands on the member it just made,
            // its extent that member's whole count — the spliced list's, the
            // same count the birth extent reads — its source kept and its
            // marker and stamps cleared, the merge it carried folded into the
            // member (the owner's ruling N3), so no marker of it is put back
            // past the shot (skep #870); a draft the map holds no entry for
            // gains one naming the member as its source too. A record naming
            // no draft moves nothing.
            M5Rec::ShotPlace { doc, ispans, terms, draft } => {
                let (origins, content) = self.shot_member_list(ispans, terms, &mut |_| {});
                let birth_extents = self.birth_extents_noting(doc, || content.total_width());
                let shot_terms = self.shot_terms.update(doc.clone(), terms.clone());
                let draft_bases = match draft {
                    Some(draft) => {
                        let source = self
                            .draft_bases
                            .get(draft)
                            .map_or_else(|| doc.clone(), |standing| standing.source.clone());
                        self.draft_bases.update(
                            draft.clone(),
                            DraftBase {
                                base: doc.clone(),
                                extent: content.total_width(),
                                source,
                                merge: None,
                                stamped: Vec::new(),
                            },
                        )
                    }
                    None => self.draft_bases.clone(),
                };
                // The member's arranged-at entry is noted on both branches
                // (MOVED★): the mint is the arrangement's first change, an
                // empty placement included.
                let arranged_at = moved(doc);
                M5State {
                    origins,
                    arrangements: if content.is_empty() {
                        self.arrangements.clone()
                    } else {
                        self.arrangements_with_content(doc, |_| content)
                    },
                    provenance: self.provenance.clone(),
                    birth_extents,
                    shot_terms,
                    fork_sources: self.fork_sources.clone(),
                    arranged_at,
                    draft_bases,
                    source_copied: self.source_copied.clone(),
                }
            }
            // §4 fold: cut at `from` and `from + width`, drop the middle,
            // join the two sides, merged at their one seam. C and R untouched
            // (NonDestruction is
            // structural — M5 has no content-reclamation path; P2 keeps every
            // R pair). A text delete never touches the link ispan-list (P4).
            M5Rec::ContentRemove { doc, from, width } => M5State {
                origins: self.origins.clone(),
                arrangements: self.arrangements_with_content(doc, |c| c.remove_range(&self.origins, from, width)),
                provenance: self.provenance.clone(),
                birth_extents: self.birth_extents.clone(),
                shot_terms: self.shot_terms.clone(),
                fork_sources: self.fork_sources.clone(),
                arranged_at: moved(doc),
                draft_bases: self.draft_bases.clone(),
                source_copied: self.source_copied.clone(),
            },
            // §6 fold: split at cut ordinals, tile by placement. Pure
            // permutation — C, L, R untouched (ASN-0119 RA1/RA6).
            M5Rec::ContentReorder { doc, cut_ordinals } => M5State {
                origins: self.origins.clone(),
                arrangements: self.arrangements_with_content(doc, |c| c.reorder(&self.origins, cut_ordinals)),
                provenance: self.provenance.clone(),
                birth_extents: self.birth_extents.clone(),
                shot_terms: self.shot_terms.clone(),
                fork_sources: self.fork_sources.clone(),
                arranged_at: moved(doc),
                draft_bases: self.draft_bases.clone(),
                source_copied: self.source_copied.clone(),
            },
            // §8 fold: append `link` after the link subspace's arranged
            // positions, coalescing with the prior link ispan if I-adjacent
            // (sequential A_L(d) allocations are — the maximally-merged link
            // list is a valid S8★ witness). No R append (J-LV).
            //
            // The seated address becomes an Ispan start, so it walks `Ispan`'s own
            // door rather than a struct literal: `stage_seat_link` establishes
            // the shape on the live path, but a record's `Address` re-enters
            // only M1's `validate` on the replay path, and T4-validity does
            // not imply a full element position. An address the door refuses
            // is a no-op here. The fold is infallible and runs inside
            // `Kernel::open`, so panicking is not the alternative; and placing
            // it is worse than dropping it, a link ispan whose I-extent covered a
            // whole document or a whole subspace refusing every later link of
            // that document for good, CL-UNIQ being I-extent membership.
            //
            // No arranged-at entry moves (MOVED★): the link ispan-list is no
            // part of the content arrangement, so a link write homed in the
            // draft never refuses an edit typed before it.
            //
            // The seated ispan is placed in the origins as a placement's ispans
            // are: a home's first seat mints its link subspace's origin.
            M5Rec::LinkSeat { doc, link } => {
                let (origins, arrangements) = match Ispan::new(link.clone(), Nat::one()) {
                    Ok(seated) => {
                        let (origins, placed) = self.origins.placing([&seated]);
                        let arrangements = self.arrangements_with_link(doc, |l| placed.into_iter().fold(l.clone(), |list, ispan| list.append(&origins, ispan)));
                        (origins, arrangements)
                    }
                    Err(_) => (self.origins.clone(), self.arrangements.clone()),
                };
                M5State {
                    origins,
                    arrangements,
                    provenance: self.provenance.clone(),
                    birth_extents: self.birth_extents.clone(),
                    shot_terms: self.shot_terms.clone(),
                    fork_sources: self.fork_sources.clone(),
                    arranged_at: self.arranged_at.clone(),
                    draft_bases: self.draft_bases.clone(),
                    source_copied: self.source_copied.clone(),
                }
            }
            // §7 fold: share `source`'s then-current content ispan-list into
            // `new` (one more handle on its tree's root — O(1)) and NAME
            // that list in R as what `new` contained at its mint
            // (`Provenance::named`): the same root, shared a second time,
            // and no span appended. This
            // copies the V→I map, not the I-range (ASN-0123 V2): the share
            // preserves multiplicity, so within-document transclusion
            // duplicates survive into the fork. When the source content
            // subspace is empty (n = 0) the fold names nothing and skips the
            // arrangements update, leaving `new` absent under the lazy
            // convention (≡ empty) — V1's zero-content footprint with no
            // redundant entry. Source is untouched (V3); the fork diverges
            // copy-on-write (V11).
            //
            // Both halves are O(1) at the fold, whatever the source holds:
            // the source's list, the new document's and R↾new's named list
            // are three handles on one tree, and replay pays the same. What
            // the naming keeps it keeps by the node: once `new` — or a
            // source that still moves, a trunk's head or a draft — changes
            // its own list, the named one holds alone the nodes that change
            // made anew in the other, the cut paths, and shares the rest
            // with it for as long as `new` is kept; a checkpoint writes the
            // three as roots of one node table, each shared node once, and
            // decodes them sharing as they stood.
            //
            // The birth extent is noted on this arm too (BIRTH★): an owned
            // VERSION of a memberless published document mints its birth
            // version by this record, and the count shared is what that
            // version is born with. The record is staged whatever the surface
            // holds, so an empty birth is noted here as zero — one of the two
            // entries the empty branch writes, beside the fork source — and
            // every birth version holds its entry however it was born. A
            // cross-owner fork's `new` is a fresh document, no birth version,
            // and notes no birth extent.
            //
            // The fork source is noted on both branches (SOURCE★): `new` was
            // born sharing `source`, whatever `source` held — an empty
            // surface shares nothing and is a source all the same — and this
            // record is the one that says so. The entry is `new → source` as
            // the record carries it: the surface the op resolved, a member or
            // a bare document, and never a reading of it made here. Beside it
            // the count the copy took, on both branches too: the width of the
            // list shared, zero for an empty surface, read once here off
            // the list's root and by the birth extent as well — no ispan of
            // the list it shares is read. The origins are shared as the
            // list is: the snapshot places no ispan, so the state it leaves
            // holds the very table this one does, and the three handles on
            // the one root read their places by it.
            //
            // The arranged-at entry is noted for `new` on both branches too
            // (MOVED★): the mint is the first change to the arrangement `new`
            // starts with, whatever `source` held, so a version minted by
            // `version` starts with a recorded position; `source`'s entry is
            // untouched (V3).
            M5Rec::VersionSnapshot { source, new } => {
                let content = self.content_list(source).clone();
                let copied = content.total_width();
                let birth_extents = self.birth_extents_noting(new, || copied.clone());
                let fork_sources = self.fork_sources.update(new.clone(), source.clone());
                let source_copied = self.source_copied.update(new.clone(), copied);
                let arranged_at = moved(new);
                if content.is_empty() {
                    M5State {
                        origins: self.origins.clone(),
                        arrangements: self.arrangements.clone(),
                        provenance: self.provenance.clone(),
                        birth_extents,
                        shot_terms: self.shot_terms.clone(),
                        fork_sources,
                        arranged_at,
                        draft_bases: self.draft_bases.clone(),
                        source_copied,
                    }
                } else {
                    let provenance = self.provenance.named(new, content.clone());
                    let arr = DocArrangement {
                        content,
                        link: IspanList::default(),
                    };
                    M5State {
                        origins: self.origins.clone(),
                        arrangements: self.arrangements.update(new.clone(), arr),
                        provenance,
                        birth_extents,
                        shot_terms: self.shot_terms.clone(),
                        fork_sources,
                        arranged_at,
                        draft_bases: self.draft_bases.clone(),
                        source_copied,
                    }
                }
            }
            // The base record (BASE★) — the staging operation's or the
            // landing op's: the draft's entry installed as the record carries
            // it — the base and the extent, the source, and the merge with
            // THIS commit's position stamped as the marker's `at`, the
            // position the marker was put on this document (a landing's own;
            // a stage's for the marker it inherited) — replacing any entry
            // that stood, its stamps kept and the marker stamped here
            // appended to them (skep #870). It touches no arrangement: the
            // records pushed before it did that work, the snapshot that
            // shared the source or the edit that changed the draft's
            // arrangement. No arranged-at entry moves for it, the fact being
            // no change to any content arrangement (MOVED★).
            M5Rec::DraftBase { draft, base, extent, source, merge } => {
                let marker = merge.as_ref().map(|m| m.stamped(at));
                let mut stamped = self.stamped_on(draft);
                stamped.extend(marker.clone());
                M5State {
                    origins: self.origins.clone(),
                    arrangements: self.arrangements.clone(),
                    provenance: self.provenance.clone(),
                    birth_extents: self.birth_extents.clone(),
                    shot_terms: self.shot_terms.clone(),
                    fork_sources: self.fork_sources.clone(),
                    arranged_at: self.arranged_at.clone(),
                    draft_bases: self.draft_bases.update(
                        draft.clone(),
                        DraftBase {
                            base: base.clone(),
                            extent: extent.clone(),
                            source: source.clone(),
                            merge: marker,
                            stamped,
                        },
                    ),
                    source_copied: self.source_copied.clone(),
                }
            }
            // The restore record (BASE★; skep #870): the draft's entry
            // installed as the record carries it, its marker as carried —
            // the stamp the landing op found among the draft's — and the
            // standing entry's stamps kept, the marker being one of them. No
            // arrangement and no arranged-at entry moves for it, as for the
            // base record above.
            M5Rec::MarkerRestore { draft, base, extent, source, marker } => M5State {
                origins: self.origins.clone(),
                arrangements: self.arrangements.clone(),
                provenance: self.provenance.clone(),
                birth_extents: self.birth_extents.clone(),
                shot_terms: self.shot_terms.clone(),
                fork_sources: self.fork_sources.clone(),
                arranged_at: self.arranged_at.clone(),
                draft_bases: self.draft_bases.update(
                    draft.clone(),
                    DraftBase {
                        base: base.clone(),
                        extent: extent.clone(),
                        source: source.clone(),
                        merge: Some(marker.clone()),
                        stamped: self.stamped_on(draft),
                    },
                ),
                source_copied: self.source_copied.clone(),
            },
            // The edit's fold: every change spliced in one pass over the
            // changes (`IspanList::spliced`), the list read at their cuts
            // alone, and each placed ispan's iextent appended
            // to R in the same fold, as the placement's arm appends them
            // (J1★ ⇒ P4★) — the values a text edit minted, the ispans a
            // landing placed by identity and the published ispans a
            // re-window put at its kept places alike; what a change removes
            // leaves R as it stands (P2). A record of no change leaves the
            // arrangement map as it stands, an absent document absent, and
            // one that places no ispan appends no entry to R.
            //
            // The arranged-at entry moves on every branch (MOVED★): the
            // fact is the record, so an edit of no change — a landing whose
            // words already stand, its base in the record beside it —
            // refuses the next frame typed before it all the same.
            //
            // Every ispan the record places is placed in the origins once,
            // the changes in their order and each change's ispans in theirs
            // (`Origins::placing`), and the splice and R are handed those
            // values, as the placement's arm hands them.
            M5Rec::ContentEdit { doc, changes } => {
                let (origins, placed, content) = self.content_edited(doc, changes, &mut |_| {});
                M5State {
                    arrangements: if changes.is_empty() { self.arrangements.clone() } else { self.arrangements_with_content(doc, |_| content) },
                    provenance: if placed.is_empty() { self.provenance.clone() } else { self.provenance.append(doc, &placed) },
                    origins,
                    birth_extents: self.birth_extents.clone(),
                    shot_terms: self.shot_terms.clone(),
                    fork_sources: self.fork_sources.clone(),
                    arranged_at: moved(doc),
                    draft_bases: self.draft_bases.clone(),
                    source_copied: self.source_copied.clone(),
                }
            }
        }
    }

    /// Returns the state with every position its folds of `records` kept
    /// moved to `at`: the state a transaction of more than one record
    /// installs.
    ///
    /// `self` is a state with a transaction's records folded in, each at the
    /// position it takes in the journal — its own for the transaction's last
    /// record and a provisional one for every record before it — and
    /// `records` those of them that are M5's, in order. The answer is the
    /// state those records fold to each at `at`, the transaction's own
    /// coordinate (M2's `WorldState::sealed`), reached by moving the three
    /// things the fold keeps a position in, no record folded again:
    ///
    /// * the arranged-at entry of every document a record moved (MOVED★) —
    ///   the `doc` of a placement, a shot, a removal, a reorder and an edit,
    ///   and the `new` of a snapshot — which the fold sets to its record's
    ///   position whatever stood there;
    /// * the marker a base record stamped (BASE★), where the draft's entry
    ///   still carries it: where the last record of the transaction to write
    ///   the draft's marker is a base record carrying a merge, and neither a
    ///   restore, whose marker stands as its record carries it, nor a shot
    ///   naming the draft, which clears it;
    /// * the stamps those base records appended to the draft's: the last of
    ///   the list, one for each base record carrying a merge since the last
    ///   shot of the transaction that named the draft and cleared them.
    ///
    /// Nothing else of the state moves. The fold reads a position nowhere —
    /// it copies a draft's stamps and compares none — so the state the
    /// pushes built differs from the one folded at `at` in those positions
    /// alone. One lookup a record that moves an entry, and no node of a map
    /// is copied that the transaction's own folds did not make.
    #[must_use = "restamped returns the state; it does not modify a receiver the caller keeps"]
    pub fn restamped<'r>(mut self, records: impl IntoIterator<Item = &'r M5Rec>, at: Seq) -> M5State {
        // Each draft whose base a record of the transaction wrote: how many
        // stamps its base records appended since a shot last cleared them,
        // and whether the marker its entry carries is the last of them.
        struct Stamped<'r> {
            draft: &'r Address,
            appended: usize,
            last_stands: bool,
        }
        fn of<'s, 'r>(drafts: &'s mut Vec<Stamped<'r>>, draft: &'r Address) -> &'s mut Stamped<'r> {
            let place = drafts.iter().position(|held| held.draft == draft).unwrap_or_else(|| {
                drafts.push(Stamped { draft, appended: 0, last_stands: false });
                drafts.len() - 1
            });
            &mut drafts[place]
        }
        let mut drafts: Vec<Stamped<'r>> = Vec::new();
        for record in records {
            let moved = match record {
                M5Rec::ContentPlace { doc, .. }
                | M5Rec::ContentRemove { doc, .. }
                | M5Rec::ContentReorder { doc, .. }
                | M5Rec::ContentEdit { doc, .. } => Some(doc),
                M5Rec::ShotPlace { doc, draft, .. } => {
                    if let Some(draft) = draft {
                        *of(&mut drafts, draft) = Stamped { draft, appended: 0, last_stands: false };
                    }
                    Some(doc)
                }
                M5Rec::VersionSnapshot { new, .. } => Some(new),
                M5Rec::LinkSeat { .. } => None,
                M5Rec::DraftBase { draft, merge, .. } => {
                    let stamped = of(&mut drafts, draft);
                    stamped.appended += usize::from(merge.is_some());
                    stamped.last_stands = merge.is_some();
                    None
                }
                M5Rec::MarkerRestore { draft, .. } => {
                    of(&mut drafts, draft).last_stands = false;
                    None
                }
            };
            if let Some(position) = moved.and_then(|doc| self.arranged_at.get_mut(doc)) {
                *position = at;
            }
        }
        for Stamped { draft, appended, last_stands } in drafts {
            if appended == 0 && !last_stands {
                continue;
            }
            let Some(base) = self.draft_bases.get_mut(draft) else { continue };
            if let Some(marker) = base.merge.as_mut().filter(|_| last_stands) {
                marker.at = at;
            }
            let standing = base.stamped.len().saturating_sub(appended);
            for marker in &mut base.stamped[standing..] {
                marker.at = at;
            }
        }
        self
    }

    /// Returns what an edit's record leaves of `doc`'s content ispan-list:
    /// the origins with every ispan the record places held, those ispans as
    /// the list holds them, and the list with every change made.
    ///
    /// The record's ispans are placed in the origins once, the changes in
    /// their order and each change's ispans in theirs (`Origins::placing`),
    /// and the list is spliced with each change's share of them
    /// ([`IspanList::spliced`]): as many as the change carries, in order. The
    /// placed ispans are handed back for R, which records each as it is held.
    ///
    /// `steps` is `spliced`'s; the fold hands it a count that compiles
    /// away, and a lookup in the origins is no step.
    pub(crate) fn content_edited(&self, doc: &Address, changes: &[Splice], steps: &mut impl FnMut(u64)) -> (Origins, Vec<Held>, IspanList) {
        let (origins, placed) = self.origins.placing(changes.iter().flat_map(|change| change.ispans.iter()));
        let mut rest = placed.as_slice();
        let shares: Vec<PlacedSplice<'_>> = changes
            .iter()
            .map(|change| {
                let (mine, later) = rest.split_at(change.ispans.len().min(rest.len()));
                rest = later;
                PlacedSplice { at: &change.at, width: &change.width, placed: mine }
            })
            .collect();
        let content = self.content_list(doc).spliced(&origins, &shares, steps);
        (origins, placed, content)
    }

    /// Returns the arrangement a shot's placing record leaves its member
    /// holding — its base's content ispan-list with every stretch replaced
    /// by its ispans — and the origins with every ispan the record places
    /// held.
    ///
    /// The record's ispans are placed in the origins first, in the record's
    /// order (`Origins::placing`), which is its stretches' order, each ispan
    /// then the place the list holds or the whole ispan. The base is
    /// `terms.base`'s list as this state holds it — the empty
    /// list in the birth shape — and the changes are the record's partition
    /// (`shot_stretches`): each stretch of the base and the ispans that replace
    /// it, ascending and apart, made together by [`IspanList::spliced`]. So a
    /// record of `k` stretches reads the base's tree at its stretches' ends
    /// alone, the member shares every node of its base no stretch reaches,
    /// and the ispan-list's seams merge what two neighbouring stretches, or a
    /// stretch and the base beside it, hold I-adjacent. A record with no
    /// stretch list is one change over the base's whole extent: it opens no
    /// node of the base, reads none of its ispans and shares none of its
    /// nodes, its member being the bulk build of the ispans the record
    /// carries — with the base's tail past the extent kept after them,
    /// where a deposit grew the base since the copy. No ispan of the record
    /// is copied on the way: an ispan that fits is placed as three words.
    ///
    /// `steps` is `spliced`'s: one for every stretch, one for every ispan
    /// placed, one for every node of the base's tree opened and one for
    /// every ispan of an opened leaf read. The fold hands it a count that
    /// compiles away. A lookup in the origins is no step.
    pub(crate) fn shot_member_list(&self, ispans: &[Ispan], terms: &ShotTerms, steps: &mut impl FnMut(u64)) -> (Origins, IspanList) {
        let (origins, placed) = self.origins.placing(ispans);
        let stretches = shot_stretches(ispans, terms);
        let changes: Vec<PlacedSplice<'_>> =
            stretches.iter().map(|stretch| PlacedSplice { at: &stretch.at, width: &stretch.width, placed: &placed[stretch.ispans.clone()] }).collect();
        let member = match &terms.base {
            Some(base) => self.content_list(base).spliced(&origins, &changes, steps),
            None => IspanList::default().spliced(&origins, &changes, steps),
        };
        (origins, member)
    }

    /// Returns the members a shot minted, in tumbler order.
    ///
    /// They are the keys of the shot terms (TERMS★): the documents whose
    /// R↾doc the provenance reads take off the arrangement, no span being
    /// stored for them.
    pub(crate) fn shot_members(&self) -> impl Iterator<Item = &Address> + '_ {
        self.shot_terms.keys()
    }

    /// Returns the markers stamped on `draft`'s standing entry.
    ///
    /// They are its [`DraftBase::stamped`], cloned for the entry a base
    /// record installs; empty where the map holds no entry for `draft`.
    fn stamped_on(&self, draft: &Address) -> Vec<Marker> {
        self.draft_bases.get(draft).map(|b| b.stamped.clone()).unwrap_or_default()
    }

    /// Returns `self`: the identity, M5 having no skip-serialized hints (§10).
    ///
    /// It is the default in v1; adding the inverse-arrangement or
    /// reverse-provenance hint (Open decisions #2/#3) obliges an override that
    /// reseeds exactly the fold-equivalent state.
    #[must_use = "rebuild_derived consumes the state and returns the seeded one"]
    pub fn rebuild_derived(self) -> M5State {
        self
    }
}

/// One change a shot's placing record makes to its base's list: the
/// positions removed, and which of the record's ispans replace them.
struct Stretched {
    /// The ordinal of the first position of the base removed.
    at: Nat,
    /// How many positions are removed from `at` on.
    width: Nat,
    /// The ispans placed where they stood, as a range of the record's ispans.
    ispans: std::ops::Range<usize>,
}

/// Returns a shot's placing record as the changes its fold makes to the
/// base's list: one a stretch, each with its share of the record's ispans.
///
/// Each stretch removes its `width` positions of the base from its `start`
/// on and places the next ispans of `ispans` that hold its `placed` positions;
/// the staging closes an ispan at every stretch boundary, so the positions
/// partition `ispans` exactly. A record with no stretch list is the one
/// change over the base's positions `[1, base_extent]` placing every ispan —
/// over nothing where it names no base, the birth shape. The ispans are
/// named by where they stand in the record and not copied.
///
/// Total over records no staging wrote, as the fold's panic-free promise
/// requires: an ispan that passes its stretch's count is placed whole in that
/// stretch, and the ispans left past the last stretch's count are placed with
/// it.
fn shot_stretches(ispans: &[Ispan], terms: &ShotTerms) -> Vec<Stretched> {
    if terms.stretches.is_empty() {
        return vec![Stretched { at: Nat::one(), width: terms.base_extent.clone().unwrap_or_default(), ispans: 0..ispans.len() }];
    }
    let mut next = 0usize;
    let last = terms.stretches.len() - 1;
    terms
        .stretches
        .iter()
        .enumerate()
        .map(|(index, stretch)| {
            let first = next;
            let mut held = Nat::default();
            while held < stretch.placed {
                let Some(ispan) = ispans.get(next) else { break };
                held += ispan.width();
                next += 1;
            }
            if index == last {
                next = ispans.len();
            }
            Stretched { at: stretch.start.clone(), width: stretch.width.clone(), ispans: first..next }
        })
        .collect()
}

#[cfg(test)]
mod tests;
