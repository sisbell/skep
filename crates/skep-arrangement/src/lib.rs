//! skep-arrangement — M5: Arrangements & Editing (Vstream).
//!
//! M5 owns every document's **mutable V→I arrangement** (the POOM — a content
//! subspace and a link subspace per document), the **append-only
//! content-provenance relation R**, each trunk's **birth extent** — the
//! content count its birth version `D.1` was minted with (PUB-3.19) — each
//! shot-minted member's **shot terms** — the count the client placed, the
//! base the shot was made against and the extent its copy took (signed-ops
//! D25; skep #1111) — each `version`- or `stage`-minted document's **fork
//! source** — the member or bare document it was born sharing (the
//! fork-source design record), with the count of it the copy took — and
//! each staged draft's **base** — where its next publication lands, the
//! extent the copy took, its source, the merge it carries and the markers
//! stamped on it, moved by each publication of the draft itself and each
//! landing that names a base (the staging act, B3-S10; the landing lane,
//! skep #764, #870) — and it is the *only*
//! place in the system where destructive change lives (ASN-0047 P3). It
//! provides the editing/versioning operations (INSERT [ASN-0116], DELETE
//! [ASN-0117], COPY [ASN-0118], REINSTATE [the write by identity, the
//! replacement act's record], REARRANGE [ASN-0119/0084], EDIT [a list of
//! positional changes to one draft in one commit, each minting values or
//! placing ispans by identity — the write a text edit and a merge's landing
//! are both sent as], CREATENEWVERSION [ASN-0123], STAGE [the staging act,
//! B3-S10], and the publish shot [PUB-2.33]), a
//! semantics-blind link-seating step for M7 (CL-OWN/CL-UNIQ), forward V→I
//! resolution and reverse I→V projection for readers, the R reads for
//! provenance queries, the birth-extent, shot-terms, fork-source and
//! draft-base reads the doc-metadata read serves ([`M5State::birth_extent`],
//! [`M5State::shot_terms`], [`M5State::fork_source`],
//! [`M5State::fork_source_copied`], [`M5State::draft_base`]), and the
//! address form a shot's entry signature
//! is made over, on both of its sides ([`Shot::address_form`] for the
//! request, [`M5State::address_form_of`] for the member it minted). Every
//! mutation funnels through one M2 composite, where the J-couplings (J0:
//! content-allocation ⇒ placement; J1★: placement ⇒ provenance; J-LV: link
//! placements uncoupled from R) are enforced and each content placement's
//! R-append is co-located with its M-edit, so a reader sees one consistent
//! `(M, R)` root (ASN-0075 atomic root-swap by co-location).
//!
//! The POOM is **authoritative mutable state, not a hint** (ASN-0047 P3): it
//! is the only component that loses information (`ContentRemove`,
//! `ContentReorder`, a `ContentEdit`'s removals), and it is recovered by replaying the one edit-delta
//! journal ([`M5Rec`]) onto [`M5State::genesis`], or onto a checkpoint of
//! that replay. R is authoritative and non-recomputable from the current
//! arrangement (a deleted address keeps its R pair — P2) but, like the POOM,
//! is recovered by replay. v1 has no skip-serialized hints, so
//! [`M5State::rebuild_derived`] is the identity. The birth extents are
//! derived by the fold from the records that mint a member — the shot's for
//! every member it mints, an empty placement included, and an owned
//! version's snapshot — the shot terms are journaled in the shot's own
//! record, the fork sources and the counts their copies took are noted off
//! the snapshot's `source` and the ispan-list it shares, and the draft bases
//! are journaled in the staging record and the landing's — its base record
//! or its restore record — and moved by the shot's record naming its draft;
//! all five are carried by the checkpoint, never rebuilt, and [`M5State`]
//! states why.
//!
//! ## Failure channels
//!
//! Every refusal an operation's contract anticipates arrives as a value:
//! `TxnError::Rejected(E)` carrying the op's own verdict, in the order that op
//! states, or one of M2's own `TxnError` variants (`OverBudget`,
//! `Unencodable`, `Durability`, `Poisoned`), whose effects M2 states. No
//! public item panics on an input its contract admits, whatever the wire can
//! spell: each `.expect` here guards an internal invariant and states its
//! proof beside it, every read is total, [`M5State::apply_m5`] answers a
//! record outside its input class without panicking, and the decode doors
//! refuse (`Ispan`, R, a place, an origin) or repair (the ispan-list) a
//! malformed value rather than admit one a later read would panic on. No collection the slice decodes
//! reserves room for the count its bytes declare (`decode.rs`, M2's
//! hostile-input obligation on `WorldState`): a checkpoint body counting more
//! entries than it carries runs out of input and is refused, where a
//! reservation sized by that count would panic, or abort the process on a
//! count the allocator cannot grant. The panics a caller can provoke are
//! its own broken preconditions, both M2's: calling a transacting entry point
//! here (a [`Vstream`] op, `seat_link`) from inside a `transact` closure on
//! the same kernel, or handing [`Vstream::publish`] a `readable` that calls
//! `transact` — M2's reentrancy panic, which names the obligation. A
//! `readable` that panics on its own account is the caller's panic, which M2
//! propagates with nothing of the shot surviving.
//!
//! ## Boundary — deliberately not owned here
//!
//! * content bytes (M4) and address minting (M3) — M5 *orchestrates* both at
//!   its composite boundary, owns neither;
//! * link values and link semantics (M7) — M5 seats an opaque,
//!   already-allocated home-link address and never reads M7; interior link
//!   withdrawal is not offered (Conflicts #1);
//! * link-to-link reverse discovery — [`M5State::project`] is content-subspace
//!   only; the link side is M7's BH3;
//! * document registration (M3, eager-lazy split) — a fresh document's
//!   arrangement stays implicit/empty until M5 first touches it;
//! * content/link *queries* (M6/M8) — M5 exposes the read primitives;
//!   RETRIEVEV/SHOWDELETIONS/FINDDOCSCONTAINING are M6's compositions;
//! * read permission — M5 knows no principal's read rights: `copy`,
//!   `reinstate`, `edit`, `version` and `stage` read any
//!   registered source and owe their source gate (PUB-6.23) to the caller,
//!   M10's pre-dispatch consult on the wire route; `publish` alone takes
//!   the gate's predicate as an argument —
//!   the caller's `readable`, which the composite asks per origin document
//!   inside its transaction (PUB-8.1) — and so does [`shot_admission`],
//!   `publish`'s checks through that gate, which asks it of the world it is
//!   given;
//! * ordering, durability, recovery (M2) — M5 stages [`M5Rec`]s through
//!   `transact` and is recovered by checkpoint-load + replay.
//!
//! ## The version-chain model's write-path refusals
//!
//! The three write-path refusals of the version-chain model run here
//! (PUB-kickoff D2b), at the transact, as typed errors beside the ownership
//! gate — the in-place advance refusal `PublishedTarget` on
//! `insert`/`copy`/`reinstate`/`delete`/`rearrange`/`edit` and on the
//! substitution's staging body
//! (PUB-2.11), the
//! private-member refusal `PrivateVersionOfPublished` and the versionless
//! sibling `PrivateSourceVersionless` on `version` (PUB-2.7, PUB-2.9), the
//! second on `publish` too — each evaluated inside its op's own transaction,
//! off the working state (PUB-6.36 slot 5 — where it falls in each op's check
//! order is stated on that op), reading M3's publication bit on registered
//! addresses alone (PUB-6.37) through [`published_target`], after
//! [`trunk_of`] has projected a version member to its document (PUB-2.15).
//! The refusals are enforced here, whatever runs ahead of the store. The one
//! exemption is the declared deposit (PUB-9.13's declared horn): an `insert`
//! carrying [`Deposit::Declared`] — the record class's type, one
//! [`deposit_class_types`] holds (PUB-2.11, PUB-2.64; RES-249, RES-261) — at
//! the one position a published chain admits — `n_C + 1` of the arrangement
//! [`deposit_surface`] names, the head, or the document's own while it has no
//! member (PUB-2.59, PUB-2.61, PUB-2.66). The declaration exempts nothing by
//! itself — the deposit class must hold its type and the shape must bear it
//! out — and is never a bypass; [`Vstream::insert`] states how every other
//! insert into a published document is refused. Link writes are outside the
//! rule (PUB-2.12): `stage_seat_link` is untouched.
//!
//! ## The publish shot and head-float
//!
//! A published document advances by the shot (PUB-2.33): [`Vstream::publish`]
//! appends the next member of the chain anchored at the base the draft was
//! staged from — the trunk's next member when the base is still the head,
//! the base's daughter when it is not (PUB-2.37, PUB-2.39, decided at
//! commit) — born published, in one commit, from client-supplied I-address
//! ispans ([`Shot`], PUB-8.1) and never from any draft's arrangement. The
//! document's own ispans stay by reference, the named drafts' — the rendering
//! `draft`'s and the family's other drafts' `also` names — are re-inserted
//! as fresh identity under the document's own I-space (each draft lying
//! outside the chain, as [`Shot`] requires; the caller owning each, the
//! shot's own door asks in the request's order), each draft identity once per shot, and any other
//! document's stay windows behind the source gate (PUB-2.40, PUB-6.23); the
//! base's post-render deposits are carried after them (PUB-2.42, PUB-2.45).
//! The shot's body is a staging function, [`stage_publish`], under the one
//! bound [`PublishWorld`], returning the member and the pairing of each
//! placed draft piece with the fresh ispan it stands as, the named draft its
//! identity was and its `ispans` entry ([`Pairing`]) — so a composite in the
//! link store stages the shot, its correspondence records in each named
//! draft and each named draft's re-window at its kept places under one
//! transaction: the re-window is [`stage_substitute`], the identity-checked
//! substitution, which checks every kept place of a draft on one cursor of
//! its ispan-list and stages them as one record. The
//! birth version is minted by the same composite in either of two shapes:
//! the birth shape, the base absent (PUB-2.34), with no tail to carry; or the
//! memberless document named as its own base, carrying the deposits it took
//! after the render (PUB-2.42, PUB-2.66).
//!
//! The readers that float — M6's and M8's arrangement readers, and
//! `version`'s snapshot, each composing [`reading_surface`] first — answer a
//! bare published address from its trunk head (PUB-2.49/2.53), a version
//! address from its own member forever (PUB-2.50), and a memberless or
//! private document from its own arrangement. M5's own reads ([`M5State`])
//! answer the address named, and so do COPY's source spans (wire.md pins
//! that seam). A declared deposit into a published chain appends to the head
//! member's arrangement alone (PUB-2.66), whichever address of the chain the
//! deposit names.
//!
//! Those reads — which document a member belongs to ([`trunk_of`]), which
//! member heads its chain ([`trunk_head`]), which member opens it
//! ([`birth_version`]), whether that document is published
//! ([`published_target`]), and the two surfaces built on them
//! ([`reading_surface`], [`deposit_surface`]) — are the version-chain
//! model's own card, kept in one file.
//!
//! ## Serialization key
//!
//! M5 contributes **no `Space` lock-key tag of its own**: every M5 mutation
//! serializes under an **M3** lock key for the touched document's allocation
//! domain — content edits under `M3State::content_lock_key(doc)`, VERSION
//! under `version_lock_key`/`document_lock_key`, STAGE under the caller's
//! account's `document_lock_key`, link seating under M7's held
//! `link_lock_key(doc)` — so a document's arrangement edits and their
//! R-appends are co-serialized under that one key.
//!
//! A published chain's frontier and the arrangement its declared deposits
//! land in — the head member's, or the document's own while it has no member
//! ([`deposit_surface`]) — serialize under the trunk's `version_lock_key`.
//! Every transaction that advances the one or lands content in the other
//! holds it — a declared deposit, which lands in that arrangement and reads
//! the frontier to find it (PUB-2.66), and the shot, which reads the frontier
//! to judge its base, advances it unless the member it mints is the base's
//! daughter, and carries its base's tail into that member — and so do
//! `version` and `stage`, whose snapshots take their source's reading
//! surface off that frontier. Each holds the key by arithmetic on its own
//! request, never by a read of the world. The shot also takes its document's `content_lock_key`
//! for the fresh-identity mints and, for a base that is a member, that
//! member's `version_lock_key`, the daughter chain's frontier; it writes only
//! the arrangement of the member it mints, which no other transaction can
//! name until this one commits.
//!
//! ## Composition
//!
//! Per the Engine Composition Contract, M5 never names the concrete
//! `World`/`Record`: the engine implements [`HasM5`] for its
//! `W: WorldState` (the read accessor), lifts M5's delta via
//! `impl From<M5Rec> for W::Record` (the write-side mirror), and dispatches
//! the variant that carries it (the engine's `Record::Arrangement`) into the
//! fold [`M5State::apply_m5`] — handing over the whole record, never
//! destructuring it (the `#[non_exhaustive]` variants forbid foreign
//! destructuring-construction anyway). Write-driving ops are generic over `W`
//! with **per-op trait bounds** (each impl block names the slices its ops read
//! and the records they stage — `version`'s names `HasM5` as well, which its
//! op does not read), so a minimal test world can drive `delete`/`rearrange`
//! with `HasM5 + HasM3` and `From<M5Rec>` alone.

#![forbid(unsafe_code)]

// The slice's collections decoded entry by entry: an `im` map or vector read
// one entry at a time, reserving nothing from the count a checkpoint body
// declares.
mod decode;
// The `Ispan`: one placed I-extent, its position arithmetic, its one Span
// lift, its constructor and decode door.
mod ispan;
// The union of an ispan set's I-extents, merged within each content chain in
// tumbler order, so that whether it holds every address of an ispan is one
// search.
mod ispan_union;
// The implicit-position ispan-list, held as a counted tree its versions
// share, each ispan a place in the slice's origins or, past a machine word,
// whole: splice, contract, reorder, the splice of several changes, the
// check of several places by identity, the merge condition and its one
// accumulator, the mapping blocks, the lazy walks and the view they lend,
// the origins the places name, and the node table a checkpoint writes the
// lists as.
mod ispan_list;
// R, the append-only provenance relation, each recorded span a place in
// the same origins, and its decode door.
mod provenance;
// Request-side V-space values: `VPos`, `VSpec`, the ordinal V-span shape.
mod vspace;
// The version-chain reads: trunk, head, birth version, publication, the two
// surfaces.
mod chain;
// The slice: `M5State`, one document's arrangement and the absent-⇒-empty
// convention, the journal delta `M5Rec`, the fold, and two reads
// (`birth_extent`, `shot_terms`) of the fields only the fold writes.
mod state;
// The reads on the slice: resolve, point, project, deletions, the counts,
// the fork source, and the admission predicates the ops ask.
mod reads;
// The publish shot: its request values, the ispans and values it re-inserts,
// and its address form, both sides.
mod shot;
// The deposit declaration and the deposit class's types.
mod deposit;
// `Caller` and `gate_write`, the ownership gate every gated write opens with,
// and its question answered as one boolean for a door ahead of the store.
mod ownership;
// The typed rejections, one enum per operation.
mod error;
// Link seating: the step M7's MAKELINK composes, and its test-only twin.
mod seat;
// `Vstream` and what its operations share; one file per operation beneath.
mod ops;

// The unit tests' fixtures: addresses, ispans, V-spans, the seeded M3 slice,
// the in-memory kernel and the typed-refusal unwrap.
#[cfg(test)]
pub(crate) mod testutil;

pub use chain::{
    birth_version, deposit_surface, published_target, reading_surface, trunk_head, trunk_of,
};
pub use deposit::{deposit_class_types, Deposit};
pub use error::{
    CopyError, DeleteError, EditError, InsertError, PublishError, RearrangeError, ReinstateError,
    SeatError, StageError, SubstituteError, VersionError,
};
pub use ops::{
    head_lock_key, mint_admission, shot_admission, stage_delete_at, stage_publish,
    stage_reinstate_at, stage_substitute, AsOf, Change, Edit, Edited, MintedIspan, Pairing, Placed,
    PublishWorld, ReinsertWorld, ReinsertedUnits, Replacement, SetMerge, Substitution, UnitParts,
    UnitTally, Vstream, MAX_PLACED_ISPANS, MAX_REINSERTED_UNITS, MAX_REINSERTED_VALUES,
};
pub use ownership::Caller;
pub use ispan::{Ispan, IspanError};
pub use ispan_list::{IspanView, Ispans, Splice, MAX_LIST_ISPANS};
#[cfg(feature = "test-hooks")]
pub use seat::seat_link;
pub use seat::stage_seat_link;
pub use shot::{Base, SegmentIspan, Shot, ShotIspan, ShotStretch, StretchFault};
pub use state::{DraftBase, M5Rec, M5State, Marker, Merge, ShotTerms, Stretch};
pub use vspace::{as_ordinal_vspan, is_ordinal_vspan, ordinal_vspan, OrdinalVSpan, VPos, VSpec};

/// The engine's **read accessor** for M5's slice.
///
/// Under the Engine Composition Contract the engine implements this for its
/// concrete world (`W: WorldState + HasM5`), and M5 — built before `W` exists
/// — codes against it, reaching its slice as `stg.working().m5()` inside a
/// composite and `snapshot.world().m5()` for a read. Read side only; its
/// write-side mirror is the engine's `impl From<M5Rec> for W::Record` lift.
pub trait HasM5 {
    /// Returns M5's slice of the world state.
    fn m5(&self) -> &M5State;
}
