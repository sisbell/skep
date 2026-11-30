//! The typed rejections of M5's operations (§Errors).
//!
//! Each variant names one verdict and says what it means; that is the whole
//! job of this file.
//!
//! **Which error wins** when several conditions fail at once is a property of
//! the operation, not of the enum: it is stated on each op of
//! [`Vstream`](crate::Vstream), which is where a caller reads it and where the
//! integration suite pins it. Declaration order here carries no contract.

use std::error::Error;
use std::fmt;

use skep_address::Address;
use skep_content::ContentError;
use skep_kernel::Seq;
use skep_namespace::MintError;

use crate::ispan_list::MAX_LIST_ISPANS;

/// INSERT rejection (ASN-0116; §3).
///
/// `NotContentSubspace`: `at.subspace ≠ s_C`. `OutOfBounds`: `at.ordinal ∉
/// [1, n_C + 1]` of the arrangement the insert lands in — the named
/// document's, or, for a declared deposit into a published chain with a
/// head, the head's ([`deposit_surface`](crate::deposit_surface)). (The two
/// split the interface document's `BadPosition` into precise verdicts,
/// aligned with DELETE's granularity, so M10 gets a self-describing
/// rejection.) `NotOwner` carries the document that failed the ω check.
///
/// `PublishedTarget` is the version-chain model's in-place advance refusal
/// (PUB-2.11; PUB-kickoff D2b): the target's document (a version member
/// projects to it, PUB-2.15) is published, and this insert is not the one
/// exemption: an insert declared under a type the deposit class holds
/// (PUB-2.64; RES-249, RES-261) and deposit-shaped (PUB-2.59, PUB-2.61,
/// PUB-9.13's declared horn). The face, verbatim from PUB-2.11's table:
/// "⟨D⟩ is published — it advances by versions. Stage your change in a
/// draft, then publish it as the next version."
///
/// `ArrangementMoved` is the stale-edit refusal (skep #442), the same on
/// all five in-place edits: the insert was typed against a state of the
/// arrangement it lands in older than that arrangement's last change
/// ([`AsOf`](crate::AsOf)), so its positions are true of a state the
/// document has moved past. It carries both positions — `as_of`, the typed
/// state, echoed; `current`, the position the arrangement last changed at
/// — and is judged ahead of every shape check, so a stale insert meets it
/// and never `OutOfBounds`.
///
/// `ListTooLong` is the list cap's refusal, the same on every write that
/// can grow an ispan list: the insert would leave the content list it lands in
/// longer than [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS). It is judged last,
/// on the list as the placement would leave it, and nothing is written; it
/// carries the document whose list that is — the surface the insert lands
/// in — and the count the write would have left. An insert that leaves the
/// list at the cap exactly lands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InsertError {
    /// `doc` is not a registered document.
    DocNotRegistered,
    /// The caller is not `doc`'s effective owner (ω); carries `doc`.
    NotOwner(Address),
    /// `doc`'s document is published and this insert is not the exemption.
    PublishedTarget,
    /// The insert was typed against a state older than the arrangement's
    /// last change: `as_of` the typed state, `current` that change's position.
    ArrangementMoved { as_of: Seq, current: Seq },
    /// `at` is not in the content subspace `s_C`.
    NotContentSubspace,
    /// `at.ordinal` is outside `[1, n_C + 1]` of the arrangement landed in.
    OutOfBounds,
    /// `values` is empty.
    EmptyContent,
    /// The write would leave an ispan list longer than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS): `doc` the document whose
    /// list, its content list, and `ispans` how many ispans the write would leave
    /// it holding.
    ListTooLong { doc: Address, ispans: usize },
    /// A content mint was refused.
    Mint(MintError),
    /// A content write was refused.
    Content(ContentError),
}

/// COPY rejection (ASN-0118; §5).
///
/// Destination `at` gets the same `NotContentSubspace`/`OutOfBounds` split as
/// INSERT; per-spec guards are `SourceNotRegistered`, `NotOrdinalVSpan`
/// (fails [`is_ordinal_vspan`](crate::is_ordinal_vspan) — the lossless
/// narrowing of Conflicts #7, and named for the predicate a caller runs to
/// pre-validate), `SourceNotContentSubspace` (content-residence,
/// `span.start().get(1) ≠ s_C`), `EmptySource` (registered-but-content-empty
/// source, ASN-0118 enabled(COPY)), `DanglingSource` (a resolved ispan start
/// ∉ dom(C) — S3★), `TooManyIspans` (the placement exceeds
/// [`MAX_PLACED_ISPANS`](crate::MAX_PLACED_ISPANS) — an ispan budget the caller
/// meets by splitting the copy), and
/// `EmptyResult` (net placement empty after clipping). `NotOwner` carries the
/// destination document, which is the only one COPY gates.
///
/// Why the residence and referential guards exist — what each protects, and
/// what widening it would oblige — and which document `NotOwner` names are
/// stated on [`Vstream::copy`](crate::Vstream::copy). An argument about an
/// invariant belongs with the operation that keeps it, so a widening reads
/// one statement rather than two that must be edited in step.
///
/// `PublishedTarget` is PUB-2.11's refusal on the destination (copy-into is
/// an in-place edit); the sources are not gated here — by ownership or by
/// publication — and their readability is the caller's
/// ([`Vstream::copy`](crate::Vstream::copy)). Same face as
/// [`InsertError::PublishedTarget`]; no deposit exemption — only a declared
/// `insert` rides it (PUB-2.59). `ArrangementMoved` is the stale-edit
/// refusal on the destination ([`InsertError::ArrangementMoved`]'s, skep
/// #442): the paste was typed against a state of the destination older than
/// its arrangement's last change; the sources are not judged for it.
///
/// `ListTooLong` is the list cap's refusal ([`InsertError::ListTooLong`]'s,
/// the same on every write that can grow an ispan list): the paste would leave
/// the destination's content list longer than
/// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS). It is another budget than
/// `TooManyIspans`': that one counts the ispans this copy places, this one the
/// ispans the destination would hold once they are placed, and it carries the
/// destination and that count. Judged last, and nothing is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CopyError {
    /// The destination `doc` is not a registered document.
    DocNotRegistered,
    /// The caller is not the destination's effective owner (ω); carries it.
    NotOwner(Address),
    /// The destination's document is published; copy-into edits in place.
    PublishedTarget,
    /// The copy was typed against a state older than the destination's last
    /// arrangement change: `as_of` the typed state, `current` that change's.
    ArrangementMoved { as_of: Seq, current: Seq },
    /// `at` is not in the content subspace `s_C`.
    NotContentSubspace,
    /// `at.ordinal` is outside the destination's `[1, n_C + 1]`.
    OutOfBounds,
    /// A spec's source is not a registered document.
    SourceNotRegistered,
    /// A spec's source arranges no content.
    EmptySource,
    /// A spec's span fails [`is_ordinal_vspan`](crate::is_ordinal_vspan).
    NotOrdinalVSpan,
    /// A spec's span does not lie in the content subspace `s_C`.
    SourceNotContentSubspace,
    /// A resolved ispan's start holds no value in the content store.
    DanglingSource,
    /// The placement, or the walk resolving the specs, exceeds its budget.
    TooManyIspans,
    /// The write would leave an ispan list longer than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS): `doc` the document whose
    /// list, its content list, and `ispans` how many ispans the write would leave
    /// it holding.
    ListTooLong { doc: Address, ispans: usize },
    /// Nothing survives clipping: the net placement is empty.
    EmptyResult,
}

/// REINSTATE rejection (the replacement act's record).
///
/// REINSTATE is the write by identity — `retrieve_i`'s twin as COPY is
/// `retrieve_v`'s. Destination `at` gets INSERT's
/// `NotContentSubspace`/`OutOfBounds` split and `PublishedTarget` is
/// PUB-2.11's refusal on the destination, as COPY's; `NotOwner` carries the
/// destination, the only document the op gates. Per ispan, the shot's own
/// verdicts on a client-supplied ispan: `BadIspan` (its start is no content
/// element, or the document the client's `origin` projects to is not the
/// trunk of the document that minted it — address arithmetic, disclosing
/// nothing), `SourceNotRegistered` (that origin document is not registered),
/// `DanglingSource` (an address the ispan names holds no value — every address
/// probed, as the shot probes a by-reference ispan, the ispan being the client's
/// I-extent and no arrangement's), `TooManyIspans` (the placement exceeds
/// [`MAX_PLACED_ISPANS`](crate::MAX_PLACED_ISPANS)), and `EmptyResult` (`ispans`
/// is empty). Which wins is stated on
/// [`Vstream::reinstate`](crate::Vstream::reinstate). No `Withheld`: the
/// origins' readability is the caller's, as COPY's sources' is, discharged
/// at M10's door. `ArrangementMoved` is the stale-edit refusal on the
/// destination ([`InsertError::ArrangementMoved`]'s, skep #442): the undo
/// was typed against a state of the destination older than its
/// arrangement's last change.
///
/// `ListTooLong` is the list cap's refusal ([`InsertError::ListTooLong`]'s):
/// the placement would leave the destination's content list longer than
/// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS). `TooManyIspans` counts the ispans
/// this reinstate places; this one the ispans the destination would hold once
/// they are placed, and it carries the destination and that count. Judged
/// last, and nothing is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReinstateError {
    /// The destination `doc` is not a registered document.
    DocNotRegistered,
    /// The caller is not the destination's effective owner (ω); carries it.
    NotOwner(Address),
    /// The destination's document is published; a re-placement edits in place.
    PublishedTarget,
    /// The re-placement was typed against a state older than the
    /// destination's last arrangement change: `as_of` the typed state,
    /// `current` that change's position.
    ArrangementMoved { as_of: Seq, current: Seq },
    /// `at` is not in the content subspace `s_C`.
    NotContentSubspace,
    /// `at.ordinal` is outside the destination's `[1, n_C + 1]`.
    OutOfBounds,
    /// A supplied ispan is not a content ispan of its stated origin.
    BadIspan,
    /// An ispan's origin document is not a registered document.
    SourceNotRegistered,
    /// An address a supplied ispan names holds no stored value.
    DanglingSource,
    /// The placement exceeds [`MAX_PLACED_ISPANS`](crate::MAX_PLACED_ISPANS).
    TooManyIspans,
    /// The write would leave an ispan list longer than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS): `doc` the document whose
    /// list, its content list, and `ispans` how many ispans the write would leave
    /// it holding.
    ListTooLong { doc: Address, ispans: usize },
    /// `ispans` is empty.
    EmptyResult,
}

/// DELETE rejection (ASN-0117; §4).
///
/// A delete is refused unless the doc is registered, the caller is its
/// owner, its document is not published (`PublishedTarget` — PUB-2.11's
/// refusal, the face of [`InsertError::PublishedTarget`]), it was typed
/// against the arrangement's current state (`ArrangementMoved` — the
/// stale-edit refusal, [`InsertError::ArrangementMoved`]'s, skep #442),
/// `subspace(p) = s_C`, `p` is arranged (`ordinal ∈ [1, n_C]`), the range is
/// contained (`ordinal + width − 1 ≤ n_C`), and `width ≥ 1`.
///
/// `ListTooLong` is the list cap's refusal ([`InsertError::ListTooLong`]'s):
/// a removal that begins and ends inside one ispan leaves that ispan two, and
/// where that would leave the document's content list longer than
/// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS) the delete is refused — judged
/// last, nothing written, carrying the document and the count the removal
/// would have left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteError {
    /// `doc` is not a registered document.
    DocNotRegistered,
    /// The caller is not `doc`'s effective owner (ω); carries `doc`.
    NotOwner(Address),
    /// `doc`'s document is published: a delete is an in-place edit.
    PublishedTarget,
    /// The delete was typed against a state older than the arrangement's
    /// last change: `as_of` the typed state, `current` that change's position.
    ArrangementMoved { as_of: Seq, current: Seq },
    /// `p` is not in the content subspace `s_C`.
    NotContentSubspace,
    /// `p.ordinal` names no arranged content position.
    NotArranged,
    /// The range overruns the arranged content: `ordinal + width − 1 > n_C`.
    OutOfBounds,
    /// `width` is zero.
    EmptyWidth,
    /// The write would leave an ispan list longer than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS): `doc` the document whose
    /// list, its content list, and `ispans` how many ispans the write would leave
    /// it holding.
    ListTooLong { doc: Address, ispans: usize },
}

/// REARRANGE rejection (ASN-0119/0084 R-PRE; §6).
///
/// A rearrange is refused unless the document is registered, the caller is
/// its owner, the document is not published (`PublishedTarget` — PUB-2.11's
/// refusal, the face of [`InsertError::PublishedTarget`]), it was typed
/// against the arrangement's current state (`ArrangementMoved` — the
/// stale-edit refusal, [`InsertError::ArrangementMoved`]'s, skep #442),
/// there are 3 or 4 cuts, strictly ascending, all subspace s_C, CS5 lower
/// bound `1 ≤ ord(c₀)` and upper bound `ord(c_last) ≤ n_C + 1` hold (both
/// `OutOfBounds`), and the content subspace is non-empty
/// (`EmptyContentSubspace`, R-PRE(ii)). Whether that last verdict can be
/// reached past the ones before it is
/// [`Vstream::rearrange`](crate::Vstream::rearrange)'s to say.
///
/// `ListTooLong` is the list cap's refusal ([`InsertError::ListTooLong`]'s):
/// a cut inside an ispan leaves that ispan two, and where the exchange would
/// leave the document's content list longer than
/// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS) the rearrange is refused — judged
/// last, nothing written, carrying the document and the count the exchange
/// would have left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RearrangeError {
    /// `doc` is not a registered document.
    DocNotRegistered,
    /// The caller is not `doc`'s effective owner (ω); carries `doc`.
    NotOwner(Address),
    /// `doc`'s document is published: a re-arrangement is an in-place edit.
    PublishedTarget,
    /// The rearrange was typed against a state older than the arrangement's
    /// last change: `as_of` the typed state, `current` that change's position.
    ArrangementMoved { as_of: Seq, current: Seq },
    /// `cuts` holds neither three cuts nor four.
    BadCutCount,
    /// The cuts' ordinals are not strictly ascending.
    NotAscending,
    /// A cut is not in the content subspace `s_C`.
    NotContentSubspace,
    /// The first cut's ordinal is below 1, or the last's past `n_C + 1`.
    OutOfBounds,
    /// The content subspace is empty.
    EmptyContentSubspace,
    /// The write would leave an ispan list longer than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS): `doc` the document whose
    /// list, its content list, and `ispans` how many ispans the write would leave
    /// it holding.
    ListTooLong { doc: Address, ispans: usize },
}

/// CREATENEWVERSION rejection (ASN-0123; §7).
///
/// `NodeTierCrossOwner`: the P-tier excludes a node-tier cross-owner fork —
/// rejected explicitly before any mint rather than surfacing obliquely as
/// `Mint(NotAnAccount)`.
///
/// The version-chain model's two refusals (PUB-kickoff D2b), both exact of
/// the own-source arm (PUB-2.14 — the cross-owner branch mints in the
/// caller's account off the source default plus the flag and is never
/// refused by either):
///
/// * `PrivateSourceVersionless` — PUB-2.9: the source the caller owns is
///   private, whatever the flag; private documents are versionless, private
///   history being the pool. One code; the face splits on the flag the
///   caller sent (PUB-8.3, RES-43) — absent or `false`: "⟨D⟩ is private —
///   private documents are versionless. Mint a sibling draft to hold the
///   alternative; the version chain is publication's own."; `true`: "⟨D⟩ is
///   private — publishing means minting a separate edition: select what to
///   publish and it is minted published-born, your draft re-windowing it;
///   private documents are versionless."
/// * `PrivateVersionOfPublished` — PUB-2.7: the source is published and the
///   resolved state is private (the explicit `false` arm alone — absent
///   inherits published and is legal, PUB-2.8). The face names both acts
///   (RES-189): "⟨D⟩ is published — its versions are published. To keep a
///   private copy of it, mint a sibling draft to hold it; the version chain
///   is publication's own. To change what the world reads, stage your change
///   in a draft, then publish it as the next version."
///
/// Both read the source's document (PUB-2.15): a version member is judged
/// as its trunk is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionError {
    /// `source` is not a registered document.
    SourceNotRegistered,
    /// `principal` names no registered principal.
    NotAPrincipal,
    /// A cross-owner fork whose forker's prefix is not a registered account.
    NodeTierCrossOwner,
    /// The owned source is private: private documents are versionless.
    PrivateSourceVersionless,
    /// The owned source is published and the resolved state is private.
    PrivateVersionOfPublished,
    /// The identity mint was refused.
    Mint(MintError),
}

/// STAGE rejection (the staging act, B3-S10; §7): the three pre-transaction
/// refusals `version`'s cross-owner arm answers, and the mint's.
///
/// `SourceNotRegistered`: `from` names no registered document, answered
/// ahead of everything else so a stage aimed at an address naming no
/// document discloses nothing about it. `NotAPrincipal`: the caller id
/// names no registered principal. `NodeTierCrossOwner`: the caller's prefix
/// is no registered account — the staging draft is minted in the caller's
/// own account, as `version`'s cross-owner arm mints, and the P-tier
/// excludes a node-tier stager (ASN-0123) — rejected explicitly before any
/// mint rather than obliquely as `Mint(NotAnAccount)`. The source's
/// readability is the caller's gate (PUB-6.23; M10's consult), as it is
/// `version`'s, and the version-chain refusals never read: the draft is
/// always private, the sibling draft those refusals point to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageError {
    /// `from` is not a registered document.
    SourceNotRegistered,
    /// `principal` names no registered principal.
    NotAPrincipal,
    /// The caller's prefix is not a registered account.
    NodeTierCrossOwner,
    /// The draft's identity mint was refused.
    Mint(MintError),
}

/// EDIT rejection: the verdicts of the write that makes a list of positional
/// changes to one draft in one commit.
///
/// One composition answers two wire frames — `edit`, whose changes mint
/// values, and `set_arrangement`, whose changes place ispans by identity (the
/// landing lane; skep #764) — and these are its verdicts under both.
/// Which one wins when several apply is stated on
/// [`Vstream::edit`](crate::Vstream::edit) and only there. The destination's
/// four are the in-place edits' own (`DocNotRegistered`, `NotOwner` carrying
/// the destination, `PublishedTarget` — PUB-2.11's refusal, the face of
/// [`InsertError::PublishedTarget`], with no deposit form — and
/// `ArrangementMoved`, the stale-edit refusal,
/// [`InsertError::ArrangementMoved`]'s, skep #442: the call was typed
/// against a state of the draft older than its arrangement's last change,
/// and nothing is changed). Then the head's three, the shot's
/// spellings over the head the merge was composed on: `SourceNotRegistered`
/// naming no change — the head names no registered document, asked first as
/// the shot asks its base's registration (PUB-6.37), and of every head —
/// then, only of a draft with a chain (the one its recorded base lies in, or
/// its fork's source's document), `BaseNotInChain` — the head lies off that
/// chain — and `BaseExtentTooLarge`, the head's extent as read past the
/// head's current count. Then the fork gate's `ForkBaseMoved`: the
/// destination is a fork (no recorded base, its source a published
/// surface) whose source is not the request's head — a landing would make
/// the source the board records false (the owner's ruling N4); it carries
/// the source, the refusal's `site.addr`. Then the base's four:
/// `NoBaseToRecord` — the request names a base to record and the board
/// records none for the draft, so there is no record to move — then the
/// head's three over the base to record, naming no registered document,
/// off the recorded base's chain or its extent past its member's current
/// count, so no record the landing writes names a member no mint made or
/// claims more of its base than the base holds (N4). Then
/// `MarkerNotRestorable` (skep #870): the request's merge names a position
/// and either stands without a `head` or a `base`, or names no marker the
/// fold stamped on the draft — the same sides, head pair and position —
/// since its base last moved at a shot, so the board would serve a
/// landing's position where nothing landed.
///
/// Then the call's own. `EmptyResult` naming no change: the request holds
/// no change and names neither a base nor a merge, so it would write
/// nothing. Then each change's shape, in the order given, the first
/// defective change deciding and every one of these naming it by its index
/// in the request: `NotContentSubspace` (its `at` is no content position),
/// `NotAscending` (its `at` is below the reach of the change before it:
/// the changes are in one state's coordinates, ascending and apart),
/// `NotArranged` and `OutOfBounds` as DELETE answers a removal — the first
/// position removed is not arranged, or the range runs past the arranged
/// content — `OutOfBounds` as INSERT answers a placement where it removes
/// nothing — `at` outside `[1, n_C + 1]` — and `EmptyResult` naming the
/// change where it removes nothing and places nothing. Then, per change and
/// per ispan it places by identity, as REINSTATE judges them and naming the
/// change: `BadIspan`, `SourceNotRegistered` and `DanglingSource`, with
/// `TooManyIspans` where the call's placed ispans pass
/// [`MAX_PLACED_ISPANS`](crate::MAX_PLACED_ISPANS). Last, `Mint` and `Content`,
/// the content mint's and the byte write's refusals, as INSERT wraps them.
/// No `Withheld`: the origins' readability is the caller's, discharged at
/// M10's door.
///
/// And `ListTooLong`, the list cap's refusal
/// ([`InsertError::ListTooLong`]'s), under both frames: the changes would
/// leave the draft's content list longer than
/// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS). It is judged after every other
/// verdict, on the list as all the changes together would leave it, so it
/// names no change; it carries the draft and that count, and nothing is
/// written. `TooManyIspans` counts the ispans the call places; this one the
/// ispans the draft would hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditError {
    /// The destination `doc` is not a registered document.
    DocNotRegistered,
    /// The caller is not the destination's effective owner (ω); carries it.
    NotOwner(Address),
    /// The destination's document is published; the op edits in place.
    PublishedTarget,
    /// The call was typed against a state older than the destination's
    /// last arrangement change: `as_of` the typed state, `current` that
    /// change's position.
    ArrangementMoved { as_of: Seq, current: Seq },
    /// The head, or the base to record, lies off the draft's chain.
    BaseNotInChain,
    /// The head's extent as read, or the base's to record, exceeds its
    /// member's current content count.
    BaseExtentTooLarge,
    /// The destination is a fork whose source is not the request's head;
    /// carries the source.
    ForkBaseMoved(Address),
    /// The request names a base to record and the board records none.
    NoBaseToRecord,
    /// The merge names a position the fold stamped no such marker at.
    ///
    /// Or it names a position beside no head or no base.
    MarkerNotRestorable,
    /// A document the request names is not a registered document.
    ///
    /// `change` is `None` for the head or the base to record, and the index
    /// of the change for the origin of an ispan it places.
    SourceNotRegistered { change: Option<usize> },
    /// The request would write nothing.
    ///
    /// `change` is `None` where it holds no change and names neither a base
    /// nor a merge, and the index of a change that removes nothing and
    /// places nothing.
    EmptyResult { change: Option<usize> },
    /// The change `change` names a position outside the content subspace.
    NotContentSubspace { change: usize },
    /// The change `change` begins below the reach of the change before it.
    NotAscending { change: usize },
    /// The change `change` removes from a position the draft does not
    /// arrange.
    NotArranged { change: usize },
    /// The change `change` reaches past the arranged content.
    ///
    /// Its removal runs past `n_C`, or it removes nothing and its `at` is
    /// outside `[1, n_C + 1]`.
    OutOfBounds { change: usize },
    /// An ispan the change `change` places is no content ispan of its stated
    /// origin.
    BadIspan { change: usize },
    /// An address an ispan of the change `change` names holds no stored value.
    DanglingSource { change: usize },
    /// The call's placed ispans exceed
    /// [`MAX_PLACED_ISPANS`](crate::MAX_PLACED_ISPANS).
    TooManyIspans,
    /// The write would leave an ispan list longer than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS): `doc` the document whose
    /// list, its content list, and `ispans` how many ispans the write would leave
    /// it holding.
    ListTooLong { doc: Address, ispans: usize },
    /// A content mint was refused.
    Mint(MintError),
    /// A content write was refused.
    Content(ContentError),
}

/// SUBSTITUTE rejection: the verdicts of the identity-checked substitution,
/// the staging body that replaces the ispans a draft arranges at each place
/// of a list by the ispans given for them.
///
/// The destination's three come first, ahead of every entry, as the
/// in-place edits judge them: `DocNotRegistered`, `NotOwner` carrying the
/// destination, and `PublishedTarget` — PUB-2.11's refusal, the face of
/// [`InsertError::PublishedTarget`], with no deposit form. There is no
/// `ArrangementMoved`: the body takes no typed state, its check by identity
/// being the stricter one.
///
/// Every other verdict is one entry's, and names it by the `index` the
/// caller gave it ([`Substitution::index`](crate::Substitution)): the
/// first check that entry fails, in this order — `NotContentSubspace` (its
/// place lies outside `s_C`), `Unrecorded` (the caller handed it no
/// pieces), `Moved` (the draft does not arrange exactly its pieces' ispans at
/// its place, or the place overlaps the place of an entry before it), then,
/// per ispan it puts in, REINSTATE's three on an ispan placed by identity:
/// `BadIspan` (its start is no content element), `SourceNotRegistered` (the
/// document that minted it is not registered) and `DanglingSource` (an
/// address it names holds no stored value, every address probed). Which
/// entry answers when several fail is stated on
/// [`stage_substitute`](crate::stage_substitute) and only there.
///
/// Last, `ListTooLong`, the list cap's refusal
/// ([`InsertError::ListTooLong`]'s), which names no entry: the substitution
/// would leave the draft's content list longer than
/// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS), judged on the list as every
/// entry together would leave it. It carries the draft and that count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubstituteError {
    /// `doc` is not a registered document.
    DocNotRegistered,
    /// The caller is not `doc`'s effective owner (ω); carries `doc`.
    NotOwner(Address),
    /// `doc`'s document is published: a substitution edits in place.
    PublishedTarget,
    /// The place of the entry `index` is not in the content subspace `s_C`.
    NotContentSubspace { index: usize },
    /// The entry `index` came with no pieces: the caller holds no record of
    /// what its place arranges.
    Unrecorded { index: usize },
    /// The draft does not arrange exactly the ispans of the entry `index` at
    /// its place, or that place overlaps the place of an entry before it.
    Moved { index: usize },
    /// An ispan the entry `index` puts in starts at no content element.
    BadIspan { index: usize },
    /// The document that minted an ispan the entry `index` puts in is not
    /// registered.
    SourceNotRegistered { index: usize },
    /// An address an ispan the entry `index` puts in names holds no stored
    /// value.
    DanglingSource { index: usize },
    /// The write would leave an ispan list longer than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS): `doc` the document whose
    /// list, its content list, and `ispans` how many ispans the write would leave
    /// it holding.
    ListTooLong { doc: Address, ispans: usize },
}

/// PUBLISH rejection (PUB-2.33, PUB-8.1): the shot's verdicts.
///
/// Which one wins when several apply is stated on
/// [`Vstream::publish`](crate::Vstream::publish) and only there.
///
/// Below, `doc` is the address the shot names and *the document* is the one
/// it projects to (PUB-2.15): registration and ω are judged on the address
/// named, and publication, the chain and the base on the document — the
/// shot is the document's, whichever member names it.
///
/// * `DocNotRegistered` / `NotOwner(doc)` — the registration and ω of the
///   address named; the payload is that address. `NotOwner` carries the
///   NAMED DRAFT's document instead where `draft`, or a draft `also` names,
///   is one the caller does not own — the link-sets design §5.7's
///   unowned-draft edge, asked of each named draft in the request's order
///   right after its registration and ahead of every readability question;
///   the records a publication keeps are homed in the named drafts, so the
///   shot refuses a draft the caller does not own, readable or not, carrying
///   the draft at fault.
/// * `SourceNotRegistered` — the base, the document a named draft projects
///   to (PUB-2.15; `draft` first, then each of `also` in order), or an ispan's
///   origin document is not a registered document.
/// * `BadStretches` — the shot's stretch list is no list of stretches of
///   its base ([`Shot::stretch_fault`](crate::Shot::stretch_fault)): it
///   rides no base, an entry starts at position 0 or below the reach of the
///   one before it, starts or reaches past the base's stated extent, or
///   the counts do not partition the ispans. Arithmetic on the request alone,
///   judged ahead of every registration; it discloses nothing about what
///   exists. The wire's door refuses such a frame before the store sees it,
///   so this is the verdict of a shot handed to the store another way.
/// * `BadIspan` — a supplied ispan is not a content ispan of its stated origin:
///   its start is not a content element, or its origin document — the trunk
///   (PUB-2.15) of the document that minted it — is not the document the
///   client's `origin` projects to. Address arithmetic on the request alone;
///   it discloses nothing about what exists.
/// * `BaseNotInChain` — `base` names a document that is neither the document
///   nor a member of its chain (PUB-2.37: a shot lands under its own base).
/// * `BaseSuperseded` — the base is absent while the document already has a
///   member: the birth shape (PUB-2.34) names nothing to land under once the
///   chain has opened; name the base the draft was staged from. The document
///   itself named as the base is no case of this — a draft begun before any
///   version lands as the first member's daughter.
/// * `BaseExtentTooLarge` — `base.extent` exceeds the base's current content
///   count: the render claims to have seen more than the member holds.
/// * `ClaimRefused(edition)` — the publication's own verdict (the link-sets
///   design §5.7; skep #692), raised by the publication composite above this
///   crate and never by the shot: the request carries the edition claim at
///   the document form and the document already holds a member. The claim
///   is a first version's alone, written in the commit that gives the
///   edition its first member — the mint form's, or the document form's
///   into an edition holding none yet. The payload is the edition, the
///   trunk, the refusal's `site.addr`.
/// * `PrivateSourceVersionless` — the document is private: private documents
///   are versionless (PUB-2.9), and a shot appends a version. One code with
///   `version`'s own (the wire's `private_source_versionless`); the face is
///   PUB-2.9's `true` arm, the intent being publication: "⟨D⟩ is private —
///   publishing means minting a separate edition: select what to publish
///   and it is minted published-born, your draft re-windowing it; private
///   documents are versionless."
/// * `Withheld(origin_doc)` — the source gate (PUB-6.23, PUB-8.1's second
///   constraint) refused an ispan: the payload is the origin document
///   (PUB-8.4's `site.addr`) of the first supplied ispan, in ispan order, that
///   the base does not already arrange — carried-ness is judged ispan by ispan
///   (PUB-6.24), not per origin document — whose origin document is not the
///   shot's own document and which the shooter may not read.
/// * `DanglingSource` — an I-address an ispan names has no stored value
///   (S3★): a by-reference ispan whose I-extent M4 does not hold whole, or a
///   draft-native ispan whose bytes are not all there to re-insert.
/// * `TooManyIspans` — the shot's placement — the ispans it places, each
///   stretch's accumulated apart — exceeds
///   [`MAX_PLACED_ISPANS`](crate::MAX_PLACED_ISPANS), the budget COPY, REINSTATE
///   and the shot share; a shot cannot be split to meet it.
/// * `TooManyValues` — the positions the shot re-inserts
///   ([`Shot::reinserted_values`](crate::Shot::reinserted_values): the
///   distinct positions the draft-native ispans name) exceed
///   [`MAX_REINSERTED_VALUES`](crate::MAX_REINSERTED_VALUES): each is
///   re-inserted as fresh identity, and the walks of the draft's stored
///   pieces are bounded by their count. Arithmetic on the request alone, it
///   discloses nothing about what exists; a shot cannot be split to meet
///   it. Its own verdict and not `TooManyIspans`'s, since the re-inserted
///   values are I-adjacent and coalesce: a shot refused here may place a
///   single ispan.
/// * `TooManyUnits` — the units the shot re-inserts
///   ([`Shot::reinserted_units`](crate::Shot::reinserted_units): the atoms
///   and the maximal runs of single-byte values of its unminted portions,
///   two staged records each) exceed
///   [`MAX_REINSERTED_UNITS`](crate::MAX_REINSERTED_UNITS). The second cause
///   of the one refusal a shot's re-insert can earn — the wire answers both
///   under `TooManyValues`' code, and this message tells them apart. It is
///   no arithmetic on the request: the count reads the stored pieces of the
///   named drafts, which tell an atom from a byte, so it says of a draft's
///   content that its positions are held as more units than the budget — to
///   a caller the admission's ω has just found to own every named draft,
///   and so one that may read them. Nothing is staged ahead of it, and a
///   shot cannot be split to meet it.
/// * `ListTooLong` — the list cap's refusal
///   ([`InsertError::ListTooLong`]'s): the member the shot would mint would
///   be born holding more ispans than
///   [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS) — its base's list with every
///   stretch spliced in, which no count of the shot's own ispans tells. It is
///   judged last, on that list, and nothing is minted; it carries the
///   address the shot names and the count. `TooManyIspans` is the budget on
///   the ispans the shot places, this one on the ispans its member would hold.
/// * `Mint` / `Content` — the identity mint, a content mint, or a content
///   write refused (M3/M4's own boundary refusals; defensive).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishError {
    /// `doc`, the address the shot names, is not a registered document.
    DocNotRegistered,
    /// The caller is not the effective owner (ω) of `doc`, or of a draft
    /// the shot names — `draft`, or one of `also`; carries the document that
    /// failed.
    NotOwner(Address),
    /// The base, a named draft's document or an ispan's origin is not
    /// registered.
    SourceNotRegistered,
    /// The stretch list is no list of stretches of the shot's base.
    BadStretches,
    /// A supplied ispan is not a content ispan of its stated origin.
    BadIspan,
    /// The base is neither the document nor a member of its chain.
    BaseNotInChain,
    /// The base is absent, and a member exists.
    BaseSuperseded,
    /// `base.extent` exceeds the base's current content count.
    BaseExtentTooLarge,
    /// The document form carries the edition claim and the document already
    /// holds a member; carries the edition.
    ClaimRefused(Address),
    /// The document is private: private documents are versionless.
    PrivateSourceVersionless,
    /// The source gate refused an ispan; carries that ispan's origin document.
    Withheld(Address),
    /// An I-address a supplied ispan names has no stored value.
    DanglingSource,
    /// The placement exceeds [`MAX_PLACED_ISPANS`](crate::MAX_PLACED_ISPANS).
    TooManyIspans,
    /// The positions the shot re-inserts exceed `MAX_REINSERTED_VALUES`.
    TooManyValues,
    /// The units the shot re-inserts exceed `MAX_REINSERTED_UNITS`.
    TooManyUnits,
    /// The shot would mint a member holding more ispans than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS): `doc` the address the shot
    /// names, and `ispans` how many ispans the member's content list would
    /// hold.
    ListTooLong { doc: Address, ispans: usize },
    /// The identity mint or a content mint was refused.
    Mint(MintError),
    /// A content write was refused.
    Content(ContentError),
}

/// Link-seating rejection (ASN-0047 CL-OWN/CL-UNIQ; §8).
///
/// `NotLinkAddress` — `link` is not a full element position
/// `doc·0·s_L·ordinal`, the shape a seated ispan's start must have;
/// `NotHomeLink` — `origin(link) ≠ doc` (via M1's `document_of`);
/// `AlreadySeated` — the link is already inside the doc's link-ispan
/// I-extents; `ListTooLong` — the list cap's refusal
/// ([`InsertError::ListTooLong`]'s) on the link list: seating the link would
/// leave `doc`'s link list longer than
/// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS), and it carries the home and the
/// count the seat would have left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeatError {
    /// `link` is not a full element position in the link subspace `s_L`.
    NotLinkAddress,
    /// `origin(link)` is not `doc`.
    NotHomeLink,
    /// `link` is already seated in `doc`'s link subspace.
    AlreadySeated,
    /// The write would leave an ispan list longer than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS): `doc` the document whose
    /// list, its link list, and `ispans` how many ispans the write would leave
    /// it holding.
    ListTooLong { doc: Address, ispans: usize },
}

// `?`-desugaring conversions the in-closure mint/write calls depend on:
// `allocate_for_placement`'s `mint_content(home)?` and `stage_write(…)?`, and
// `allocate_stretch_for_placement`'s `mint_content_range(home, n)?` and
// `stage_stretch(…)?` — whose `EmptyStretch` and `Overlap` ride the same
// `From<ContentError>` as `AlreadyStored` — the two steps INSERT and the shot
// share, whose bound (`E: From<MintError> + From<ContentError>`) these impls
// discharge — the shot's own `mint_version(…)?`, and VERSION's
// `mint_version`/`mint_document … ?`.

impl From<MintError> for InsertError {
    fn from(e: MintError) -> Self {
        InsertError::Mint(e)
    }
}

impl From<ContentError> for InsertError {
    fn from(e: ContentError) -> Self {
        InsertError::Content(e)
    }
}

impl From<MintError> for EditError {
    fn from(e: MintError) -> EditError {
        EditError::Mint(e)
    }
}

impl From<ContentError> for EditError {
    fn from(e: ContentError) -> EditError {
        EditError::Content(e)
    }
}

impl From<MintError> for VersionError {
    fn from(e: MintError) -> Self {
        VersionError::Mint(e)
    }
}

impl From<MintError> for StageError {
    fn from(e: MintError) -> Self {
        StageError::Mint(e)
    }
}

impl From<MintError> for PublishError {
    fn from(e: MintError) -> Self {
        PublishError::Mint(e)
    }
}

impl From<ContentError> for PublishError {
    fn from(e: ContentError) -> Self {
        PublishError::Content(e)
    }
}

/// Writes the list cap's refusal of `op`: the document, the ispans the write
/// would leave its list holding, and the cap.
///
/// One sentence for every operation that can grow a list, so a rendering of
/// the refusal names the same three facts whichever write met it.
fn list_too_long(f: &mut fmt::Formatter<'_>, op: &str, doc: &Address, ispans: usize) -> fmt::Result {
    write!(f, "{op}: the write would leave {doc}'s ispan list {ispans} ispans long, past the cap of {MAX_LIST_ISPANS} ispans on one list")
}

impl fmt::Display for PublishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PublishError::ListTooLong { doc, ispans } => list_too_long(f, "publish", doc, *ispans),
            PublishError::DocNotRegistered => {
                f.write_str("publish: doc is not a registered document")
            }
            PublishError::NotOwner(_) => {
                f.write_str("publish: the caller is not the document's effective owner (ω)")
            }
            PublishError::SourceNotRegistered => f.write_str(
                "publish: the base, the draft, or an ispan's origin is not a registered document",
            ),
            PublishError::BadStretches => f.write_str(
                "publish: the stretch list is no list of stretches of the shot's base — ascending and apart, inside the base's extent, their counts the ispans'",
            ),
            PublishError::BadIspan => f.write_str(
                "publish: a supplied ispan is not a content ispan of its stated origin",
            ),
            PublishError::BaseNotInChain => f.write_str(
                "publish: the base is neither the document nor a member of its chain",
            ),
            PublishError::BaseSuperseded => f.write_str(
                "publish: the document already has a member, so the shot must name a base — the member or the document the draft was staged from",
            ),
            PublishError::BaseExtentTooLarge => f.write_str(
                "publish: the base extent exceeds the base's current content count",
            ),
            PublishError::ClaimRefused(_) => f.write_str(
                "publish: the document already holds a member, so the edition claim is refused — the claim is a first version's alone; send the shot without it",
            ),
            PublishError::PrivateSourceVersionless => f.write_str(
                "publish: the document is private — publishing means minting a separate edition; private documents are versionless (PUB-2.9)",
            ),
            PublishError::Withheld(_) => f.write_str(
                "publish: a supplied ispan windows an origin the shooter may not read (withheld)",
            ),
            PublishError::DanglingSource => f.write_str(
                "publish: a supplied ispan names an I-address with no stored value (S3★)",
            ),
            PublishError::TooManyIspans => {
                f.write_str("publish: the placement exceeds the per-transaction ispan budget")
            }
            PublishError::TooManyValues => f.write_str(
                "publish: the distinct positions the shot re-inserts from its drafts exceed the re-insert's position budget",
            ),
            PublishError::TooManyUnits => f.write_str(
                "publish: the units the shot re-inserts from its drafts — atoms and whole runs of single bytes, two records each — exceed the re-insert's unit budget",
            ),
            // This layer only — the inner message is the `source`.
            PublishError::Mint(_) => f.write_str("publish: an identity or content mint failed"),
            PublishError::Content(_) => f.write_str("publish: a content write was rejected"),
        }
    }
}
impl Error for PublishError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            PublishError::Mint(e) => Some(e),
            PublishError::Content(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for InsertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InsertError::ListTooLong { doc, ispans } => list_too_long(f, "insert", doc, *ispans),
            InsertError::DocNotRegistered => f.write_str("insert: doc is not a registered document"),
            InsertError::NotOwner(_) => {
                f.write_str("insert: the caller is not the document's effective owner (ω)")
            }
            InsertError::PublishedTarget => f.write_str(
                "insert: the document is published — it advances by versions; stage the change in a draft, then publish it as the next version (an undeclared insert, one declared under a type the deposit class does not hold, and a declared insert at any position but a fresh content one are each an in-place edit)",
            ),
            InsertError::ArrangementMoved { .. } => f.write_str(
                "insert: typed against a state older than the document's last arrangement change (as_of is below it); read the document again and place the text against what it holds now",
            ),
            InsertError::NotContentSubspace => {
                f.write_str("insert: at.subspace is not the content subspace s_C")
            }
            InsertError::OutOfBounds => {
                f.write_str("insert: at.ordinal is outside the valid insertion range [1, n_C + 1]")
            }
            InsertError::EmptyContent => f.write_str("insert: values is empty"),
            // The wrapping variants describe this layer only; the inner
            // message is reachable through `source`, and a reporter that
            // walks the `source` chain would otherwise print it twice.
            InsertError::Mint(_) => f.write_str("insert: content mint failed"),
            InsertError::Content(_) => f.write_str("insert: content write rejected"),
        }
    }
}
impl Error for InsertError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            InsertError::Mint(e) => Some(e),
            InsertError::Content(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for CopyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CopyError::ListTooLong { doc, ispans } => return list_too_long(f, "copy", doc, *ispans),
            CopyError::DocNotRegistered => "copy: doc is not a registered document",
            CopyError::NotOwner(_) => {
                "copy: the caller is not the destination document's effective owner (ω)"
            }
            CopyError::PublishedTarget => {
                "copy: the destination document is published — it advances by versions; stage the change in a draft, then publish it as the next version"
            }
            CopyError::ArrangementMoved { .. } => {
                "copy: typed against a state older than the destination's last arrangement change (as_of is below it); read the destination again and place the copy against what it holds now"
            }
            CopyError::NotContentSubspace => "copy: at.subspace is not the content subspace s_C",
            CopyError::OutOfBounds => {
                "copy: at.ordinal is outside the valid insertion range [1, n_C + 1]"
            }
            CopyError::SourceNotRegistered => "copy: a spec's source is not a registered document",
            CopyError::EmptySource => "copy: a spec's source content subspace is empty",
            CopyError::NotOrdinalVSpan => {
                "copy: a spec's span is not an ordinal-level depth-2 V-span"
            }
            CopyError::SourceNotContentSubspace => {
                "copy: a spec's span does not lie in the content subspace s_C"
            }
            CopyError::DanglingSource => {
                "copy: a resolved ispan start is not present in the content store (S3★)"
            }
            CopyError::TooManyIspans => {
                "copy: the placement exceeds the per-transaction ispan budget"
            }
            CopyError::EmptyResult => "copy: the net placement is empty after clipping",
        })
    }
}
impl Error for CopyError {}

impl fmt::Display for ReinstateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ReinstateError::ListTooLong { doc, ispans } => return list_too_long(f, "reinstate", doc, *ispans),
            ReinstateError::DocNotRegistered => "reinstate: doc is not a registered document",
            ReinstateError::NotOwner(_) => {
                "reinstate: the caller is not the destination document's effective owner (ω)"
            }
            ReinstateError::PublishedTarget => {
                "reinstate: the destination document is published — it advances by versions; stage the change in a draft, then publish it as the next version"
            }
            ReinstateError::ArrangementMoved { .. } => {
                "reinstate: typed against a state older than the destination's last arrangement change (as_of is below it); read the destination again and place the ispans against what it holds now"
            }
            ReinstateError::NotContentSubspace => {
                "reinstate: at.subspace is not the content subspace s_C"
            }
            ReinstateError::OutOfBounds => {
                "reinstate: at.ordinal is outside the valid insertion range [1, n_C + 1]"
            }
            ReinstateError::BadIspan => {
                "reinstate: a supplied ispan is not a content ispan of its stated origin"
            }
            ReinstateError::SourceNotRegistered => {
                "reinstate: an ispan's origin is not a registered document"
            }
            ReinstateError::DanglingSource => {
                "reinstate: a supplied ispan names an I-address with no stored value (S3★)"
            }
            ReinstateError::TooManyIspans => {
                "reinstate: the placement exceeds the per-transaction ispan budget"
            }
            ReinstateError::EmptyResult => "reinstate: ispans is empty",
        })
    }
}
impl Error for ReinstateError {}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EditError::ListTooLong { doc, ispans } => return list_too_long(f, "edit", doc, *ispans),
            EditError::DocNotRegistered => "edit: doc is not a registered document",
            EditError::NotOwner(_) => {
                "edit: the caller is not the document's effective owner (ω)"
            }
            EditError::PublishedTarget => {
                "edit: the document is published — it advances by versions; stage the change in a draft, then publish it as the next version"
            }
            EditError::ArrangementMoved { .. } => {
                "edit: typed against a state older than the document's last arrangement change (as_of is below it); read the document again and place the changes against what it holds now — nothing was changed"
            }
            EditError::BaseNotInChain => {
                "edit: the head, or the base to record, is no member of the draft's chain"
            }
            EditError::BaseExtentTooLarge => {
                "edit: the extent of the head, or of the base to record, exceeds that member's current content count"
            }
            EditError::ForkBaseMoved(_) => {
                "edit: the document is a fork whose source is not the head named — fork afresh from the head and land there"
            }
            EditError::NoBaseToRecord => {
                "edit: the board records no base for the document, so there is none to move; send no base"
            }
            EditError::MarkerNotRestorable => {
                "edit: the merge names a position at which no marker of those sides and that head was put on the document since its base last moved, or names it without a head and a base — nothing was changed; send the merge without `at` to land it anew"
            }
            EditError::SourceNotRegistered { change: None } => {
                "edit: the head, or the base to record, is not a registered document"
            }
            EditError::SourceNotRegistered { change: Some(_) } => {
                "edit: an ispan's origin is not a registered document"
            }
            EditError::EmptyResult { change: None } => {
                "edit: the request holds no change and names neither a base nor a merge"
            }
            EditError::EmptyResult { change: Some(_) } => {
                "edit: a change removes nothing and places nothing"
            }
            EditError::NotContentSubspace { .. } => {
                "edit: a change's at.subspace is not the content subspace s_C"
            }
            EditError::NotAscending { .. } => {
                "edit: a change begins below the reach of the change before it; the changes are in one state's coordinates, ascending and apart"
            }
            EditError::NotArranged { .. } => {
                "edit: a change's at.ordinal names no arranged content position to remove from"
            }
            EditError::OutOfBounds { .. } => {
                "edit: a change reaches past the arranged content (at + width − 1 > n_C, or a placement outside [1, n_C + 1])"
            }
            EditError::BadIspan { .. } => {
                "edit: a supplied ispan is not a content ispan of its stated origin"
            }
            EditError::DanglingSource { .. } => {
                "edit: a supplied ispan names an I-address with no stored value (S3★)"
            }
            EditError::TooManyIspans => "edit: the placement exceeds the per-transaction ispan budget",
            // This layer only — the inner message is the `source`.
            EditError::Mint(_) => "edit: content mint failed",
            EditError::Content(_) => "edit: content write rejected",
        })
    }
}
impl Error for EditError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            EditError::Mint(e) => Some(e),
            EditError::Content(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for SubstituteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SubstituteError::ListTooLong { doc, ispans } => return list_too_long(f, "substitute", doc, *ispans),
            SubstituteError::DocNotRegistered => "substitute: doc is not a registered document",
            SubstituteError::NotOwner(_) => {
                "substitute: the caller is not the document's effective owner (ω)"
            }
            SubstituteError::PublishedTarget => {
                "substitute: the document is published — it advances by versions; stage the change in a draft, then publish it as the next version"
            }
            SubstituteError::NotContentSubspace { .. } => {
                "substitute: an entry's place is not in the content subspace s_C"
            }
            SubstituteError::Unrecorded { .. } => {
                "substitute: an entry came with no pieces — no record names what its place arranges"
            }
            SubstituteError::Moved { .. } => {
                "substitute: the document does not arrange an entry's ispans at its place, or the place overlaps an earlier entry's — nothing was changed"
            }
            SubstituteError::BadIspan { .. } => {
                "substitute: an ispan put in is not a content ispan"
            }
            SubstituteError::SourceNotRegistered { .. } => {
                "substitute: the document that minted an ispan put in is not registered"
            }
            SubstituteError::DanglingSource { .. } => {
                "substitute: an ispan put in names an I-address with no stored value (S3★)"
            }
        })
    }
}
impl Error for SubstituteError {}

impl fmt::Display for DeleteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DeleteError::ListTooLong { doc, ispans } => return list_too_long(f, "delete", doc, *ispans),
            DeleteError::DocNotRegistered => "delete: doc is not a registered document",
            DeleteError::NotOwner(_) => {
                "delete: the caller is not the document's effective owner (ω)"
            }
            DeleteError::PublishedTarget => {
                "delete: the document is published — it advances by versions; stage the change in a draft, then publish it as the next version"
            }
            DeleteError::ArrangementMoved { .. } => {
                "delete: typed against a state older than the document's last arrangement change (as_of is below it); read the document again and place the removal against what it holds now"
            }
            DeleteError::NotContentSubspace => "delete: p.subspace is not the content subspace s_C",
            DeleteError::NotArranged => "delete: p.ordinal names no arranged content position",
            DeleteError::OutOfBounds => "delete: the range overruns the arranged content (ordinal + width − 1 > n_C)",
            DeleteError::EmptyWidth => "delete: width must be ≥ 1",
        })
    }
}
impl Error for DeleteError {}

impl fmt::Display for RearrangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RearrangeError::ListTooLong { doc, ispans } => return list_too_long(f, "rearrange", doc, *ispans),
            RearrangeError::DocNotRegistered => "rearrange: doc is not a registered document",
            RearrangeError::NotOwner(_) => {
                "rearrange: the caller is not the document's effective owner (ω)"
            }
            RearrangeError::PublishedTarget => {
                "rearrange: the document is published — it advances by versions; stage the change in a draft, then publish it as the next version"
            }
            RearrangeError::ArrangementMoved { .. } => {
                "rearrange: typed against a state older than the document's last arrangement change (as_of is below it); read the document again and place the cuts against what it holds now"
            }
            RearrangeError::BadCutCount => "rearrange: exactly 3 or 4 cuts are required",
            RearrangeError::NotAscending => "rearrange: cut ordinals must be strictly ascending",
            RearrangeError::NotContentSubspace => {
                "rearrange: every cut must lie in the content subspace s_C"
            }
            RearrangeError::OutOfBounds => {
                "rearrange: cuts must satisfy 1 ≤ ord(c₀) and ord(c_last) ≤ n_C + 1"
            }
            RearrangeError::EmptyContentSubspace => {
                "rearrange: the content subspace is empty (R-PRE ii)"
            }
        })
    }
}
impl Error for RearrangeError {}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VersionError::SourceNotRegistered => {
                f.write_str("version: the source is not a registered document")
            }
            VersionError::NotAPrincipal => f.write_str("version: the caller id names no principal"),
            VersionError::NodeTierCrossOwner => f.write_str(
                "version: a cross-owner fork requires an account-tier forker (P-tier, ASN-0123)",
            ),
            VersionError::PrivateSourceVersionless => f.write_str(
                "version: the source is private — private documents are versionless; mint a sibling draft to hold the alternative, the version chain is publication's own (PUB-2.9)",
            ),
            VersionError::PrivateVersionOfPublished => f.write_str(
                "version: the source is published — its versions are published; to keep a private copy mint a sibling draft, and to change what the world reads stage the change in a draft and publish it as the next version (PUB-2.7)",
            ),
            // This layer only — the mint's own message is the `source`.
            VersionError::Mint(_) => f.write_str("version: identity mint failed"),
        }
    }
}
impl Error for VersionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            VersionError::Mint(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for StageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StageError::SourceNotRegistered => {
                f.write_str("stage: the source is not a registered document")
            }
            StageError::NotAPrincipal => f.write_str("stage: the caller id names no principal"),
            StageError::NodeTierCrossOwner => f.write_str(
                "stage: the staging draft is minted in an account, so an account-tier stager is required (P-tier, ASN-0123)",
            ),
            // This layer only — the mint's own message is the `source`.
            StageError::Mint(_) => f.write_str("stage: identity mint failed"),
        }
    }
}
impl Error for StageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            StageError::Mint(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for SeatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SeatError::ListTooLong { doc, ispans } => return list_too_long(f, "seat", doc, *ispans),
            SeatError::NotLinkAddress => {
                "seat: link is not a full element position in the link subspace s_L"
            }
            SeatError::NotHomeLink => "seat: origin(link) is not this document (CL-OWN)",
            SeatError::AlreadySeated => "seat: the link is already seated in this document (CL-UNIQ)",
        })
    }
}
impl Error for SeatError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{doc1, t};

    #[test]
    fn wrapping_errors_name_their_own_layer_and_delegate_the_cause() {
        // The terse `Display` on the wrapping variants is affordable only
        // because the cause is reachable through `source`, so a reporter
        // walking the `source` chain prints it exactly once. That chain is the
        // whole justification, and it is what this pins.
        let cause = MintError::HomeNotRegistered;
        let insert_mint = InsertError::Mint(cause);
        assert_eq!(insert_mint.to_string(), "insert: content mint failed");
        // Compared against the inner error's own message, never against M3's
        // literal text: M3 may reword freely, and the claim here is that the
        // cause arrives, not what it says.
        assert_eq!(
            insert_mint
                .source()
                .expect("the mint failure is the cause")
                .to_string(),
            cause.to_string()
        );

        let version_mint = VersionError::Mint(cause);
        assert_eq!(version_mint.to_string(), "version: identity mint failed");
        assert_eq!(
            version_mint
                .source()
                .expect("the mint failure is the cause")
                .to_string(),
            cause.to_string()
        );

        let refusal = ContentError::AlreadyStored(t(&[1, 0, 1, 0, 1, 0, 1, 1]));
        let insert_write = InsertError::Content(refusal.clone());
        assert_eq!(insert_write.to_string(), "insert: content write rejected");
        assert_eq!(
            insert_write
                .source()
                .expect("the write refusal is the cause")
                .to_string(),
            refusal.to_string()
        );

        // The unwrapped verdicts are the end of the `source` chain: they
        // describe themselves and wrap nothing.
        assert!(InsertError::EmptyContent.source().is_none());
        assert!(VersionError::NotAPrincipal.source().is_none());
        assert!(CopyError::EmptyResult.source().is_none());
        assert!(ReinstateError::DanglingSource.source().is_none());
        assert!(InsertError::PublishedTarget.source().is_none());
        assert!(VersionError::PrivateSourceVersionless.source().is_none());
        assert!(VersionError::PrivateVersionOfPublished.source().is_none());

        // The shot's wrappers take the same discipline as INSERT's.
        let publish_mint = PublishError::Mint(cause);
        assert_eq!(publish_mint.to_string(), "publish: an identity or content mint failed");
        assert_eq!(
            publish_mint
                .source()
                .expect("the mint failure is the cause")
                .to_string(),
            cause.to_string()
        );
        let publish_write = PublishError::Content(refusal.clone());
        assert_eq!(
            publish_write
                .source()
                .expect("the write refusal is the cause")
                .to_string(),
            refusal.to_string()
        );
        assert!(PublishError::Withheld(doc1()).source().is_none());
        assert!(PublishError::BaseSuperseded.source().is_none());
    }

    #[test]
    fn the_version_chain_refusals_name_the_act_that_clears_them() {
        // PUB-2.11's table pins the faces; the store's Display is the
        // operator-facing line, and what it must carry is the same act — the
        // next version by way of a draft — so a log line read without the
        // wire's face still points at the remedy rather than at nothing.
        for line in [
            InsertError::PublishedTarget.to_string(),
            CopyError::PublishedTarget.to_string(),
            ReinstateError::PublishedTarget.to_string(),
            DeleteError::PublishedTarget.to_string(),
            RearrangeError::PublishedTarget.to_string(),
            EditError::PublishedTarget.to_string(),
        ] {
            assert!(line.contains("published"), "{line}");
            assert!(line.contains("next version"), "{line}");
        }
        // INSERT's line also names each of the three things the one exemption
        // needs — a declaration, its type one the deposit class holds, a
        // fresh content position — since a published document refuses an
        // insert lacking any one of them.
        let insert_line = InsertError::PublishedTarget.to_string();
        for condition in ["undeclared", "deposit class", "fresh content"] {
            assert!(insert_line.contains(condition), "{condition}: {insert_line}");
        }
        assert!(VersionError::PrivateSourceVersionless.to_string().contains("versionless"));
        assert!(VersionError::PrivateVersionOfPublished.to_string().contains("sibling draft"));
    }
}
