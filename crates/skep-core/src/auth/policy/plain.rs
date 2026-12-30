//! The plain sequence's admission (AUTH-3.35).
//!
//! It holds its ordered producers ([`plain_admission`]) — the mint class, the
//! sole-writer fences of the two commons classes with one writer (the
//! `replaces` class's and the correspondence class's, one producer), the
//! claim-complementary board-state pair and the nullify class — with the
//! publish-class classification (PUB-6.43) the pair reads, the registrar's
//! gate on `register_node` its claimed arm holds (REG-2.1), and the
//! type-recognition input the nullify class reads. Beside them stand a
//! publication's two reads ahead of the lock, both off the snapshot the
//! daemon takes before its permit: its price against the in-lock budgets
//! ([`publication_read_refusal`]) and the words its base holds, set on the
//! request for both planners ([`publication_base`]).

use std::sync::LazyLock;

use skep_address::{document_of, validate, Address};
use skep_arrangement::{trunk_of, Caller, Deposit};
use skep_engine::types::{
    t_approval, t_binding, t_consumption_marker, t_correspondence, t_endorse, t_file_metadata,
    t_grant, t_journal_designation, t_judgment, t_landing_link, t_policy_link, t_rail_record,
    t_replaces, t_reply_approved, t_reply_denied, t_reply_refused, t_request_board_carries_on,
    t_request_fresh, t_steward_classification, t_successor_of, t_takedown, t_tree_state,
    IDENTITY_TYPES,
};
use skep_febe::Op;
use skep_identity::{
    single_address, AuditClass, Fingerprint, HasIdentity, TargetClass, WriteTypes,
};
use skep_kernel::Attestation;
use skep_links::{
    base_ispans, enc, is_correspondence_class, is_replaces_class, price_publication_reads,
    registry, EndArg, Endset, HasLinks, LinkView, NamedAddress, PublishTarget, ReadPrice,
    ShippedType, SlotArg, View,
};
use skep_namespace::{
    first_document_address, system_account, HasM3, PrincipalId, BOOTSTRAP_PRINCIPAL,
};

use super::attestation::attestation_check;
use super::{addr_spans, record_deposit_kind, registry_deposit_kind, CredentialRefusal};
use crate::auth::LockRead;
use skep_engine::World;

/// Returns the write path's type-recognition input (PUB-6.30, PUB-6.64).
///
/// It is the input PUB-kickoff D3 names: [`IDENTITY_TYPES`]'s sibling, the
/// same three credential kinds (a clone of the engine's one frozen
/// instance, so the fold and the write path cannot disagree about a
/// credential), widened beside them by the grants class and PUB-6.64's
/// members. Read by [`retraction_class_refusal`] — the target's
/// class, and through [`old_is_the_makers_own`] the class of a supersession
/// claim's `old` — and by [`keeps_in_public`], which tells a client that asks
/// what that refusal does; the fold and `deposits_credential_link` read
/// [`IDENTITY_TYPES`] (`kind_of`, the I2 rule, takes none of these classes —
/// a class here is never a credential there).
///
/// The class addresses are the engine's commons pins (`skep_engine::types`):
/// the grant `3.90`, `successor-of` `3.59`, `endorse` `3.42`, the consumption
/// marker `3.91`, the journal designation `3.22`, the rail record `3.60`, the
/// steward's classification link `3.61` — each cited to its commons row
/// there — the `replaces` link `3.12` (PUB-5.15, RES-310), and the
/// registry's audit-view members (REG-1.44, REG-1.46: "adds members to
/// that class list and no code") — the binding `3.55`, the takedown record
/// `3.57` and the policy link `3.58`, each at its kind's address so every
/// subtype row under the last two is a member by prefix (REG-1.21), and the
/// registration's records read on the audit view (REG-1.43), one class at
/// six addresses, each a leaf row's own and never a parent row's or the
/// kind's (REG-1.22): the request's kinds `3.54.1.1` and `3.54.1.2`, the
/// answers `3.54.2.1` to `3.54.2.3` and the approval link `3.54.4`. The
/// endpoint `3.56` is not listed, read on the active view with its org's own
/// `nullify` effective (REG-1.11), and neither is the registration's vouch
/// `3.54.3`, whose own `nullify` is its withdrawal (REG-1.45, REG-4.185) —
/// the reason the registration class sits at no address above its rows,
/// where a prefix would take the vouch with it. One member is no commons pin: the
/// supersession claim's type is M7's own reserved ghost tumbler
/// `1.1.0.1.0.1.0.1.4`, read from M7's registry ([`supersedes_type`]) and
/// spelled nowhere else. The last is the ledger's one two-ordinal pin
/// outside the registry's rows, the correspondence record `3.102.1` (the
/// link-sets design §5.7; the publish shot's own record class) — a subtype
/// under counterpart `3.102`, which is no class address, so the parent stays
/// an ordinary type and the prefix-free assertion below holds against every
/// other class (none is `3.102`). A file tree's two classes sit at their
/// families' parents, `3.31` and `3.27`, so a snapshot, a piece, and each kind
/// of name is a member by prefix; the tree's designation `3.28` is under
/// neither, and its retraction lands. A judgment's class sits at the
/// judgments' parent `3.63.8` and a landing's links' at theirs, `3.67`, so
/// every kind beneath each, numbered now or later, is a member by prefix
/// (CHANGE-SETS-1088, CHANGE-SETS-1298); `3.63`'s other kinds and the links
/// that lead from a change, `3.66`, are under neither.
///
/// Adding a member of PUB-6.64's class is one `AuditClass` arm and one
/// address in this list, and the refusal that reads them takes no edit where
/// it reads the class's keys already. A class with a key of its own brings
/// that key's read to the refusal, as the names of a file tree brought the
/// look for a snapshot in their home ([`holds_a_snapshot`]). The list order
/// is the recognition order and every address is pairwise prefix-free.
///
/// # Panics
///
/// Panics at the first call where `WriteTypes::new` refuses the list: it
/// asserts, once, here, that every audit-view class has an address, that no
/// class address is a credential type, and that the addresses are pairwise
/// prefix-free.
fn write_types() -> &'static WriteTypes {
    static TYPES: LazyLock<WriteTypes> = LazyLock::new(|| {
        WriteTypes::new(
            IDENTITY_TYPES.clone(),
            t_grant().clone(),
            [
                (AuditClass::SuccessorOf, t_successor_of().clone()),
                (AuditClass::DelegatorEndorsement, t_endorse().clone()),
                (AuditClass::ConsumptionMarker, t_consumption_marker().clone()),
                (AuditClass::JournalDesignation, t_journal_designation().clone()),
                (AuditClass::RailRecord, t_rail_record().clone()),
                (AuditClass::StewardClassification, t_steward_classification().clone()),
                (AuditClass::Replaces, t_replaces().clone()),
                (AuditClass::Binding, t_binding().clone()),
                (AuditClass::TakedownRecord, t_takedown().clone()),
                (AuditClass::PolicyLink, t_policy_link().clone()),
                (AuditClass::Supersession, supersedes_type()),
                (AuditClass::Correspondence, t_correspondence().clone()),
                (AuditClass::Registration, t_request_fresh().clone()),
                (AuditClass::Registration, t_request_board_carries_on().clone()),
                (AuditClass::Registration, t_reply_approved().clone()),
                (AuditClass::Registration, t_reply_refused().clone()),
                (AuditClass::Registration, t_reply_denied().clone()),
                (AuditClass::Registration, t_approval().clone()),
                (AuditClass::TreeState, t_tree_state().clone()),
                (AuditClass::TreeName, t_file_metadata().clone()),
                (AuditClass::Judgment, t_judgment().clone()),
                (AuditClass::LandingLink, t_landing_link().clone()),
            ],
        )
    });
    &TYPES
}

/// Returns whether this build refuses to take back any link typed `ty` alone
/// that stands in a published document.
///
/// It is what the board tells a client that asks before it writes for good
/// (CHANGE-SETS-1417, CHANGE-SETS-1298): `WriteTypes::keeps_in_public` over
/// the input the refusal itself reads ([`write_types`]), so the answer is
/// what [`retraction_class_refusal`] does and not a list beside it. It is a
/// fact of the build and reads no board: the rows a board holds say nothing
/// of it, since a board served by an older build keeps the rows and not the
/// refusal.
///
/// # Panics
///
/// Panics as [`write_types`] does.
pub fn keeps_in_public(ty: &Address) -> bool {
    write_types().keeps_in_public(ty)
}

/// Returns the supersession class's type address, M7's reserved ghost
/// tumbler `1.1.0.1.0.1.0.1.4`.
///
/// It is the one address every claim's type slot names
/// (`skep_links::supersession_claim`: `enc([supersedes])`, one unit span),
/// read off M7's registry — `reserved_type(Supersedes)`'s one denoted
/// address — rather than spelled again here, so the class the write path
/// refuses and the type the store deposits cannot part; the engine's ledger
/// pins no supersedes address (`skep_engine::types` holds the commons `3.x`
/// pins, and the five reserved tumblers are M7's format constants).
///
/// # Panics
///
/// Panics where the registry's supersedes endset denotes no one T4-valid
/// address, which it cannot: `ReservedAddrs::format` builds it from M3's
/// ghost position, one unit span.
fn supersedes_type() -> Address {
    let supersedes = registry().reserved_type(ShippedType::Supersedes);
    let denoted = supersedes.single_denoted().expect("the supersedes type is one unit span");
    validate(denoted.clone()).expect("the reserved ghost tumbler is T4-valid")
}

// ── nullify_refusal — the nullify class, read lock (AUTH-3.7–3.9; PUB-6.10,
//    PUB-6.30, PUB-6.64 — slot 5's three cells) ─────────────────────────────

/// Answers the nullify class (PUB-6.36 as RES-195 places it).
///
/// It holds slot 5's position in [`plain_admission`]'s order: `Some(token)`
/// iff `op` is a `Nullify` whose target's `readlink` type slot the write
/// path's recognition input ([`write_types`]) classifies, *and* that class's
/// token is the caller's to receive. The op-kind test is inside and first
/// (one match arm for the common case).
///
/// **Precondition.** `world` must be the snapshot taken under the read guard
/// for this request — the guard argument is that contract's cheap half.
///
/// **One read shape for every caller, the token chosen last** (PUB-6.10,
/// extended to the grant and audit-view cells): the target's link and its
/// class are read before entitlement is decided, so the arms are byte- and
/// timing-identical except the token — a non-owner's answer on a classified
/// target is `None` here, the op reaches `execute`, and ω answers `not_owner`
/// exactly as it would for a plain link (occupancy-blind: PUB-6.9's ω-first
/// order stands ahead of `bad_target` in M7's own gate). Three cells:
///
/// * credential-typed (PUB-6.10; RES-32) → `nullify_not_retraction`: on a
///   claimed board the token reaches only the owner of both the `home` the
///   retraction record is filed in and the target; anyone else falls
///   through. (A credential-typed link is never draft-homed — the credential
///   path refuses `unpublished` — so the home test alone admits no occupancy
///   oracle here.)
/// * grant-typed (PUB-6.30) → `nullify_not_revocation`: the grant fold reads
///   the audit view (PUB-6.31), so retraction is never a second revocation
///   path — a share is withdrawn by *revoking* it (a superseding grant
///   record, in the supersession shape).
/// * audit-view class (PUB-6.64) → `nullify_audit_view`, one code for the
///   class list: most members' state is read under the audit view, so a landed
///   retraction would drop the record from the active-view reads that serve
///   it (PUB-6.13, PUB-6.20) and make PUB-4.12's "a nullified marker still
///   consumes" false — and, at the `replaces` link a grant is deposited with
///   (PUB-5.15), would leave every active-view read of the pair naming the
///   empty state for a grant that named a revocation, the replay the link
///   closes re-opened to every reader that folds off those reads. The
///   steward's classification link is a member only where the link's own
///   home is published (RES-207, keyed on the type *and* on
///   `published(document_of(target))` — the same read the publish-class
///   gate takes one slot earlier, no read added); draft-homed it is an
///   ordinary link, admitted. A file tree's states — a snapshot, a piece —
///   are members on the same key: in a published home each later state rests
///   on them, and in a private one nothing does. The names a file tree gives
///   its files are members where that home is published *and* holds a
///   snapshot, the look [`holds_a_snapshot`] takes: a state names its names
///   by address, so one retracted would vanish from a state that still names
///   it, while the names of a tree that keeps no state are its owner's to
///   retract. Both are read under the active view; what a retraction would
///   break is what later links rest on. A judgment and a landing's links are
///   members on the home's key alone, in a published home and not in a private
///   one (CHANGE-SETS-1087, CHANGE-SETS-1088, CHANGE-SETS-1298). They too are
///   read under the active view: a landing may have gone by a judgment, and
///   what a landing did is read off its links. The supersession claim
///   (`assert_sup`'s and `edit_link`'s, typed M7's supersedes ghost) is a
///   member only where the claim's `new` — its `to`, single-denoted by the Df-DISC(ii) schema
///   every stored claim keeps — is homed in a PUBLISHED document (the
///   wire-lane decision 3, RES-207's shape on the other end) *and* its
///   `old` — its `from` — is the claim's maker's own: a credential-typed
///   `old` whose subject is the maker's account, any other `old` in an
///   account seated by the maker (PUB-6.64; the link-sets design's sweep-4
///   O6 (b); skep #677). A claim that its maker's public copy supersedes its
///   maker's own original records its maker's own past act — among them a
///   rotation's trail (AUTH-5.59 step 2) over the genesis enrollment that
///   seeded its maker, wherever that genesis is homed — which no act
///   legitimately retracts, and refusing its retraction keeps the active
///   view's claim reads (`in_claims`, `out_claims`) exact, a published copy
///   leaving that view by its own retraction alone. Failing either key the
///   claim is an ordinary link, its maker's retraction landing — one whose
///   `new` is private, a correction inside the owner's own notes, and one
///   its maker asserted over another account's ordinary link (M7 gates
///   ownership of the claim's home alone, so an agent may name its hirer's
///   public link `old`), retractable by its maker and by the hirer in a
///   session as the agent — `nullify` the one correction path M7 documents
///   for a wrong claim. The `new` key reads the target link this producer
///   already holds: `document_of(new)` is arithmetic, and `published()` on
///   it takes PUB-6.37's registered-only evaluation, since a `new` that a
///   stored claim names was resident when the claim was deposited and so its
///   home is registered. The `old` key reads `old`'s own link — one
///   `readlink`, its class, then its subject or its seat — beside the
///   claim's seat ([`old_is_the_makers_own`]).
///
/// **The grant and audit-view cells' entitlement** is the caller who could
/// otherwise open the path — M7's own v1 gate mirrored: ω of the record's
/// `home` and ω of the target — ω over the target link's own address, a
/// read of Π that needs no `readlink` and is never address arithmetic; the
/// target-home owner PUB-6.30 and PUB-6.64 name. The target half is
/// load-bearing here where it is not at the credential cell: a grant-typed
/// or audit-class link *can* sit in a draft's link subspace (an ordinary
/// `make_link`, nothing refuses it), so a token keyed on the record's home
/// alone would tell a stranger filing from a home of its own which addresses
/// in the draft hold one — the occupancy oracle PUB-6.9 forbids. Pre-claim
/// every producer's answer stands for every caller, but in
/// [`plain_admission`]'s order the pre-claim admission gate answers
/// `claim_first` ahead of this one (PUB-6.35, PUB-6.36 slot 4 before slot
/// 5), so over the wire a token is reached only once the board is claimed —
/// and once claimed, the publish-class gate's `nullify` row (PUB-6.43)
/// stands ahead too, so a bare owner's retraction landing in the published
/// world answers `signed_session_required` and never a token here.
fn nullify_refusal(
    _lock: &LockRead<'_>,
    world: &World,
    op: &Op,
    principal: PrincipalId,
) -> Option<CredentialRefusal> {
    let Op::Nullify { home, target } = op else { return None };
    retraction_class_refusal(world, home, target, principal)
}

/// Which list of a publication a retraction's target is named in.
///
/// The two lists whose entries the commit retracts: `retract`, the held
/// removals' marks, judged `retract_refused`; and `originals`, the private
/// rider's originals (the link-sets design §5.7 (vi′)), judged
/// `original_refused` — the daemon's reply chooses the code by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetractList {
    /// The `retract` list.
    Retract,
    /// The `originals` rider.
    Originals,
}

/// A `retract` or `originals` entry of a publication refused by its target's
/// class (the link-sets design §5.7; lane S3): the list, the entry's index
/// in it, and the cause as the rejection's `detail` token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetractClassRefusal {
    /// The list the entry is in.
    pub list: RetractList,
    /// The entry's position in its list.
    pub index: usize,
    /// The cause's token: `not_retraction` (a credential-typed target),
    /// `not_revocation` (a grant), `audit_view` (the audit-view class).
    pub cause: &'static str,
}

/// Returns the first entry of a publication's `retract` list, then of its
/// `originals` rider, whose target the `nullify` class refuses to retract —
/// the producer behind `retract_refused` and `original_refused` with their
/// class detail, the daemon's own cell.
///
/// It is [`nullify_refusal`]'s read over each entry of a `publish`'s
/// `retract` list in order, then over each original the rider names — the
/// one producer, [`retraction_class_refusal`],
/// asked with the target's own home as the record's home, which is where
/// the publication deposits the retraction — so an entry is judged
/// exactly as the `nullify` of the same target would be: the credential,
/// grant and audit-view cells, each to the record's owner alone, a
/// stranger's or a plain target's entry answering nothing here and the
/// store's own plan judging it. The rider is judged here because the plan
/// admits an original on a claim alone, which any owner may assert: a
/// correspondence record homed in the draft, the audit-view class, is a
/// private, active link of the owner's a hand-written claim could name,
/// and without this cell the rider would retract what every other route
/// refuses to. A target no link occupies answers nothing
/// here too (`absent` is the plan's). `None` for an
/// op that is no `publish`, or one carrying no refused entry.
///
/// **Its place in the write order:** after `plain_admission` — the
/// `nullify` class's own place, behind the board-state pair and the
/// write-path check — so a session that may not write here is never told
/// what a target link is, and ahead of the media door and the store.
///
/// **Precondition.** `world` must be the snapshot taken under the read guard
/// for this request; the guard argument is that contract's cheap half.
pub fn retract_class_refusal(
    _lock: &LockRead<'_>,
    world: &World,
    op: &Op,
    principal: PrincipalId,
) -> Option<RetractClassRefusal> {
    let Op::Publish { deposits, .. } = op else { return None };
    let judge = |target: &Address| -> Option<&'static str> {
        let home = document_of(target)?;
        Some(match retraction_class_refusal(world, &home, target, principal)? {
            CredentialRefusal::NullifyNotRetraction => "not_retraction",
            CredentialRefusal::NullifyNotRevocation => "not_revocation",
            CredentialRefusal::NullifyAuditView => "audit_view",
            // The producer answers the three class tokens and nothing else.
            other => unreachable!("the retraction class producer answers a class token, not {other:?}"),
        })
    };
    let retract = deposits.retract.iter().enumerate().find_map(|(index, target)| {
        judge(target).map(|cause| RetractClassRefusal { list: RetractList::Retract, index, cause })
    });
    retract.or_else(|| {
        deposits.originals.iter().enumerate().find_map(|(index, entry)| {
            judge(&entry.old).map(|cause| RetractClassRefusal { list: RetractList::Originals, index, cause })
        })
    })
}

/// A publication priced past a budget ahead of the lock (the link-sets
/// design §5.7, EVERY IN-LOCK READ IS BOUNDED BY A REFUSAL AHEAD OF THE
/// LOCK; §5.6, M6): the price's five read terms, their total and budget,
/// the budget the entries' reads are held to by themselves, and the staged
/// bytes with the transaction budget — for
/// the daemon's `publication_over_budget` refusal and its detail, which
/// names each bound passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicationReadRefusal {
    /// The caller's link-holding homes: the documents under its seat that
    /// hold a link and that the caller may read.
    pub homes: usize,
    /// The `links`, `originals`, `read_with` and `supersede` entries,
    /// summed: the entries whose read ranges over the caller's homes.
    pub entries: usize,
    /// The re-window's steps: per document the commit re-windows — the
    /// rendering draft where `places` carries a place, each `also` draft
    /// where its `also_places` entry does — a bound on what the commit
    /// reads at its places, off the places as the request states them and
    /// the height of the document's ispan-list's tree, that height read only
    /// where the caller may read the document and its pieces alone charged
    /// where not; `0` for a shot re-windowing none.
    pub rewindow: usize,
    /// The twin fence's stabs: one per re-inserted ispan.
    pub fence: usize,
    /// The ispans placed by reference, every ispan the shot does not re-insert:
    /// one lookup of the shot's existence walk each, at most.
    pub by_reference: usize,
    /// The reads' price:
    /// `homes × entries + rewindow + fence + by_reference`.
    pub total: usize,
    /// The reads' budget, M7's `MAX_PUBLICATION_READS`.
    pub budget: usize,
    /// The budget `homes × entries` is held to by itself, inside the reads':
    /// M7's `MAX_PUBLICATION_ENTRY_READS`.
    pub entry_budget: usize,
    /// The bytes the commit would stage, priced from M7's worst-case table.
    pub staged_bytes: u64,
    /// The staged bytes' budget, the kernel's `MAX_TXN_BYTES`.
    pub byte_budget: u64,
}

impl PublicationReadRefusal {
    /// Returns the refusal's terms as the price they are.
    ///
    /// The units are no term of the refusal, and none of the judgments
    /// below reads them.
    fn price(&self) -> ReadPrice {
        let PublicationReadRefusal { homes, entries, rewindow, fence, by_reference, staged_bytes, .. } = *self;
        ReadPrice { homes, entries, rewindow, fence, by_reference, staged_bytes, units: 0 }
    }

    /// Returns `homes × entries`, the entries' reads the hold bounds.
    pub fn entry_reads(&self) -> usize {
        self.price().entry_reads()
    }

    /// Returns whether the entries' reads passed their hold, as the price
    /// judges it ([`ReadPrice::entries_over_budget`]).
    pub fn entries_over(&self) -> bool {
        self.price().entries_over_budget()
    }

    /// Returns whether the reads passed their budget, as the price judges it
    /// ([`ReadPrice::reads_over_budget`]).
    pub fn reads_over(&self) -> bool {
        self.price().reads_over_budget()
    }

    /// Returns whether the staged bytes passed the transaction budget, as
    /// the price judges it ([`ReadPrice::bytes_over_budget`]).
    pub fn bytes_over(&self) -> bool {
        self.price().bytes_over_budget()
    }
}

/// Returns a publication priced past a budget — the producer behind
/// `publication_over_budget`, the daemon's own cell, asked AHEAD of the
/// serialization lock.
///
/// It is M7's [`price_publication_reads`] over `world` as the caller, at the
/// caller's own visibility class — the caller's link-holding homes ×
/// (`links` + `originals` + `read_with` + `supersede` entries), plus the
/// re-window's steps per document it
/// re-windows (a bound on what the commit reads at its places), the
/// twin fence's stab per re-inserted ispan and the existence walk's lookup
/// per ispan placed by reference,
/// the work of the composite's in-lock reads counted before any is made,
/// against M7's reads budget, the first of them — the homes × the entries —
/// against the hold M7 sets on it alone; and the bytes the commit would stage,
/// priced from M7's worst-case table off the request and the units its
/// re-insert comes to, against the kernel's
/// transaction budget, so no request reaches the kernel's `txn_over_budget`
/// with its records staged — [`ReadPrice::over_budget`], the one comparison,
/// answered with every term where a bound is passed. `None` for an op
/// that is no `publish`, or one inside every budget. The units themselves
/// are no term of it: a shot past M5's units budget is inside the budgets
/// here unless its bytes say otherwise, and is the store's own to refuse
/// `too_many_values`.
///
/// **Its place in the write order:** ahead of the plain sequence's permit
/// and both of its locks — a read of a lock-free snapshot and the frame, so
/// a refused request costs no permit and parks behind no writer — which is
/// why it takes no guard: the snapshot is one the daemon took before its
/// lock, and the counts may move before the composite reads them. The
/// budget is conservative by design (`MAX_PUBLICATION_READS`'s card, and the
/// bytes an upper bound): a request refused here would have cost at least
/// its price, and one admitted may cost a little more. The twin fence, the
/// plan's reads and the kept-place checks stay where the composite makes
/// them; this bounds them and reads nothing of theirs but one stab, per
/// stray place in either list, of the correspondence records across every
/// home, counting those the caller may read, wherever homed, and no other
/// — and, for the units, the stored pieces of the named drafts' ispans the
/// shot re-inserts, by M5's one count, the positions' arithmetic first;
/// for the re-window's term, the height of the ispan-list's tree of each
/// re-windowed draft the caller may read, one lookup; for the member's
/// address in the staged bytes, the head of the chain published into where
/// the caller may read the document; and, for a rest's fresh mark, the
/// stored type of its original where the caller may read the original's
/// home.
///
/// **The class** is the one the commit reads at: the write's own
/// visibility class, the engine's mapping of the caller
/// ([`World::visible_to`] at the principal — [`World::readable`] over it),
/// which is what M10 lends the store for the write this prices; bound here
/// once over the snapshot ([`World::reader_class`]), the same predicate
/// with the principal's seat looked up once for the whole price and not
/// once a consult. So the refusal's detail states no figure a record in a
/// document the caller may not read has moved, and no byte counted off a
/// draft the caller may not read: this refusal is answered ahead of the
/// store's own judgment of who owns a named draft and whose an original
/// is. The units are counted only where the class admits every draft the
/// shot names; a re-windowed draft's tree's height only where
/// it admits that draft, one it does not admit adding its placed pieces
/// and nothing read of it; and an
/// original's stored type is read only where it admits the original's
/// home, a link homed elsewhere priced as an address where no link stands
/// is. A request priced so is never staged past its price: the store
/// refuses the first two by the draft's ownership and the third by the
/// original's. And THE HOMES are counted at the class, home by home: a
/// link-holding home under the caller's seat counts only where the caller
/// may read it. That is every home under its account for a principal
/// seated at one, whose count does not move; for the node's own principal,
/// seated at the node above every account, it is the homes it may read —
/// the published ones, and a draft a grant opens to it — and no private
/// draft of another account's, whatever that draft holds: the count this
/// refusal states says nothing of them. The plan reads only the homes the
/// caller owns, each of which its class admits, so the price stays a
/// bound.
///
/// The read door answers the same price whole, inside the budgets or past
/// them, to a client that asks before it sends (`publish_cost`; M10's
/// `Op::PublishCost`): one function prices both.
pub fn publication_read_refusal(
    world: &World,
    op: &Op,
    principal: PrincipalId,
) -> Option<PublicationReadRefusal> {
    let Op::Publish { target, shot, places, also_places, deposits } = op else { return None };
    let caller = Caller::Principal(principal);
    // The caller's class, bound once over this snapshot — the one world the
    // price is handed, so the world a consult passes is this one.
    let reader = world.reader_class(Some(principal));
    let class = |_: &World, doc: &Address| reader.readable(doc);
    let price = price_publication_reads(world, caller, &class, target, shot, places, also_places, deposits, &mut |_| {});
    if !price.over_budget() {
        return None;
    }
    // Every field, by name: the units are no term of this refusal — past
    // their budget the store answers its own `too_many_values`.
    let ReadPrice { homes, entries, rewindow, fence, by_reference, staged_bytes, units: _ } = price;
    Some(PublicationReadRefusal {
        homes,
        entries,
        rewindow,
        fence,
        by_reference,
        total: price.total(),
        budget: ReadPrice::BUDGET,
        entry_budget: ReadPrice::ENTRY_BUDGET,
        staged_bytes,
        byte_budget: ReadPrice::BYTE_BUDGET,
    })
}

/// Sets a publication's BASE ISPANS — the words VERSION ⟨k⟩, the member its
/// shot's base names, holds — on its deposits, read off `world` ahead of the
/// serialization lock (§5.1's key (iii), as E4 2.1 re-says it; skep-links'
/// `base_ispans`).
///
/// It is the read THE VALIDATION's (3) applies the panel filter's rule
/// against: the composer under the lock and the composite inside the commit
/// both plan from the request's own deposits, so the two test one member by
/// one rule, and the panel tests the member the request's `base` names. Read
/// where a `links` entry names an `old` — key (iii)'s case — and set empty
/// for every other `publish`, which plans as it would without it. A
/// published member's positions `1 ..= base_extent` never change (PUB-2.43),
/// so the snapshot the price reads is the one this reads, and the in-lock
/// read price gains no term. An op that is no `publish` is left as it
/// stands.
pub fn publication_base(world: &World, op: &mut Op) {
    let Op::Publish { shot, deposits, .. } = op else { return };
    deposits.base_ispans = if deposits.links.iter().any(|entry| entry.old.is_some()) { base_ispans(world, shot) } else { Vec::new() };
}

/// Returns the `nullify` class's refusal of retracting `target` from `home`
/// — the one producer behind [`nullify_refusal`] and
/// [`retract_class_refusal`]: the target's link and its class, read the same
/// for every caller, then the token chosen last.
///
/// A class is a member under the keys it answers, each a fact of the target:
/// its own home published, a snapshot in that home, or its two ends
/// (`AuditClass`'s three answers). Where a key fails the link is an ordinary
/// one and this answers nothing. **What this costs:** the target's link, a
/// publication read for a class keyed on its home, and for a file tree's
/// names in a published home the look, two seeks at most whatever the home
/// holds; the ends' key reads one link more.
fn retraction_class_refusal(
    world: &World,
    home: &Address,
    target: &Address,
    principal: PrincipalId,
) -> Option<CredentialRefusal> {
    // The same reads for every caller: the target's link, then its class.
    let link = world.links().readlink(target)?;
    let class = write_types().target_class(link.type_slot())?;
    let m3 = world.m3();
    let claimed = world.identity().claimant().is_some();
    // The class's own token, chosen before entitlement is consulted. The
    // arms carrying keys of their own are three, each read off the class's
    // answer. The home's (RES-207, `AuditClass::requires_published_home` —
    // the classification link, a file tree's states and its names, a
    // judgment, a landing's links): the link's own home published. The
    // snapshot's (`AuditClass::requires_snapshot_in_home` — a file tree's
    // names alone): a snapshot held in that same home, looked for only once
    // the home is known to be published, so a private home costs no look. And the
    // endpoints' (`AuditClass::requires_published_new` — the
    // supersession claim alone, PUB-6.64): the home of the link the claim's
    // `to` denotes published, and the link its `from` denotes the claim's
    // maker's own — by its subject where it is a credential, by its seat
    // otherwise. A resident link's home is registered (M7's
    // HomeNotRegistered gate), and so is the home of a link a resident claim
    // names (the claim's schema held both endpoints resident at its deposit;
    // nothing unregisters a document), so `published()`'s registered-only
    // contract (PUB-6.37) holds on both, and every seat is read where M3's
    // seat read answers ω; outside its keys the link is an ordinary link and
    // this producer answers nothing. The keys are facts of the target, read
    // the same for every caller.
    let token = match class {
        TargetClass::Credential(_) => CredentialRefusal::NullifyNotRetraction,
        TargetClass::Grant => CredentialRefusal::NullifyNotRevocation,
        TargetClass::AuditView(audit_class)
            if audit_class.requires_published_home()
                && !document_of(target).as_ref().is_some_and(|d| published(world, d)) =>
        {
            return None
        }
        TargetClass::AuditView(audit_class)
            if audit_class.requires_snapshot_in_home()
                && !document_of(target).as_ref().is_some_and(|d| holds_a_snapshot(world, d)) =>
        {
            return None
        }
        TargetClass::AuditView(audit_class)
            if audit_class.requires_published_new()
                && !(published_new(world, link) && old_is_the_makers_own(world, link, target)) =>
        {
            return None
        }
        TargetClass::AuditView(_) => CredentialRefusal::NullifyAuditView,
    };
    // The entitlement, once and last, which is what makes "the token chosen
    // last" a fact about this function rather than three copies that agree:
    // ω of the home the record is filed in and ω of the target (PUB-6.10
    // names the target-home owner). Keyed on the record's home alone, a
    // stranger filing from a home of its own would be told the target's
    // class — the occupancy oracle PUB-6.9 forbids.
    if claimed
        && !(m3.is_effective_owner(principal, home) && m3.is_effective_owner(principal, target))
    {
        return None;
    }
    Some(token)
}

/// Returns whether the document `home` holds a file tree's snapshot, the key
/// of the class of a tree's names.
///
/// It asks the link store for the home's first link of each of two types
/// ([`SNAPSHOT_TYPES`]) and stops at the first there is: a snapshot, or a link
/// typed at the family's bare parent, which is a state of the tree by its
/// type and of no kind yet. A piece alone is no snapshot, being a part of a
/// state no link of the home names. A retracted snapshot counts: the look
/// reads the audit view, so it takes one key at most of each type, and a
/// home whose names were held once stays one whose names are held.
///
/// **What this costs:** two seeks at most, one a type, whatever the home
/// holds (`LinkState::first_typed_in`).
///
/// # Panics
///
/// Panics if `home` is not a document address, which `document_of` of a link
/// always is.
fn holds_a_snapshot(world: &World, home: &Address) -> bool {
    SNAPSHOT_TYPES.iter().any(|ty| world.links().first_typed_in(home, ty, View::Audit).is_some())
}

/// The types a file tree's snapshot stands under in the look for one: the
/// kind `snapshot`, and its family's parent.
///
/// The parent is the engine's pin. The kind is no pin, since it would stand
/// under the parent's prefix, so its address is read off the vocabulary's
/// table by the row's name ([`snapshot_type`]). Built once, at the first look.
static SNAPSHOT_TYPES: LazyLock<[Endset; 2]> =
    LazyLock::new(|| [enc([&snapshot_type()]), enc([t_tree_state()])]);

/// Returns the address of the type `snapshot`, a file tree's state, as the
/// vocabulary's table holds it.
///
/// # Panics
///
/// Panics where the table holds no row of that name, which this build's
/// does.
fn snapshot_type() -> Address {
    skep_registry::vocabulary()
        .iter()
        .find(|row| row.name == "snapshot")
        .map(|row| row.address.clone())
        .expect("the vocabulary's table holds a row named `snapshot`")
}

/// Returns whether the link a claim's `to` denotes is homed in a published
/// document — the supersession class's key on `new`.
///
/// The `to` of a stored claim denotes one address (the Df-DISC(ii) schema
/// `assert_sup` and `editlink` establish and the `[K_sup]` fences keep), the
/// successor; its document is address arithmetic (PUB-6.38), and the
/// publication read is the engine's one definition through [`published`].
/// A `to` that denotes no one address, or one with no document, is no claim
/// the fences admitted, and answers `false`: such a link is an ordinary one.
/// The class's key on `old` stands beside it ([`old_is_the_makers_own`]).
fn published_new(world: &World, claim: LinkView<'_>) -> bool {
    claim
        .to_slot()
        .single_denoted()
        .and_then(|new| validate(new).ok())
        .and_then(|new| document_of(&new))
        .is_some_and(|d| published(world, &d))
}

/// Returns whether the link a claim's `from` denotes is its maker's own —
/// the supersession class's key on `old` (PUB-6.64).
///
/// The class holds a claim that records its maker's own past act, and
/// `assert_sup` and `editlink` gate ownership of the claim's home alone, so
/// a claim may name a link another account owns as its `old`; over another
/// account's ordinary link, or a credential naming another account, such a
/// claim is an ordinary link, retractable by its maker (the link-sets
/// design's sweep-4 O6 (b)). The `from` of a stored claim denotes one
/// address, the superseded link (`skep_links::supersession_claim`), and the
/// maker is the account `at` lies in — the claim's own address, whose home
/// the asserter owned — read with its principal by M3's one-lookup seat
/// read, `account_seat`, which answers ω for a link resident in a registered
/// document.
///
/// What makes `old` the maker's own is read off `old`'s link, one
/// `readlink`, then the write path's classification ([`write_types`]):
///
/// * a credential-typed `old` is the maker's own where its subject — the
///   one address its `to` denotes ([`single_address`], AUTH-2.26) — is the
///   maker's account (skep #677). A genesis enrollment is homed in its
///   subject's genesis registry, the delegator's doc 1 or the claimant's
///   (AUTH-2.62, AUTH-2.127), so the first rotation's trail over it
///   (AUTH-5.59 step 2), homed in the subject's own doc 1, records the
///   subject's own act in a home another account owns — a hired agent's, a
///   handoff's recipient's, a bootstrap-delegated account's. A credential
///   naming another subject is no act of the maker's, wherever it is homed;
///   a claim-typed credential's `to` is empty and denotes no subject.
/// * every other `old` is the maker's own where its own account's seat is
///   the maker's.
///
/// A `from` that denotes no one address, an `at` with no seat, a
/// credential whose `to` denotes no one address and an ordinary `old` with
/// no seat answer `false`, as [`published_new`] answers for a `to` no claim
/// keeps: such a link is an ordinary one.
fn old_is_the_makers_own(world: &World, claim: LinkView<'_>, at: &Address) -> bool {
    let m3 = world.m3();
    let Some(old) = claim.from_slot().single_denoted().and_then(|old| validate(old).ok())
    else {
        return false;
    };
    let Some((maker_account, maker)) = m3.account_seat(at) else { return false };
    match world.links().readlink(&old) {
        Some(link)
            if matches!(
                write_types().target_class(link.type_slot()),
                Some(TargetClass::Credential(_))
            ) =>
        {
            single_address(&link.to_slot().to_endset()).as_ref() == Some(maker_account)
        }
        _ => m3.account_seat(&old).is_some_and(|(_, owner)| owner == maker),
    }
}

// ── mint_home_refusal — the mint class (AUTH-3.10–3.14) ──────────────────

/// Answers the mint class's refusal, `mint_home_first`.
///
/// `Some(MintHomeFirst)` where `op` would mint an account's first document
/// by a path other than `create_new_document` — whose commit is the one
/// that creates the account's mailbox beside its home (the mailbox design
/// §3) — and the subject account's chain is empty: AUTH-3.68's
/// `has_documents(account)`, which is M3's own read of its document chain
/// (PUB-1.18, PUB-8.22). Two forms:
///
/// * a `fork`, a `version` or a `stage`, the staging act minting its draft
///   in the caller's own account as `fork` does. The subject is
///   `principal_prefix(p)` *then* an account-hood test — never `key_subject`
///   (AUTH-3.11); a subject that is not an account answers `None` and no arm
///   fires. Reads the op's kind and the principal and nothing else — never a
///   fork/version/stage source (AUTH-3.13).
/// * a `publish` at its mint form (the link-sets design §5.7), whose edition
///   is minted under the account the request names: the subject is that
///   `account`, in [`well_known_mint_refusal`]'s form — the caller is its
///   effective owner, and it is registered. Ownership stands ahead (PUB-6.36
///   slot 1), so a caller who does not own the account falls through to the
///   gate's and the store's own answers and learns nothing of whether it is
///   empty.
///
/// **Precondition.** `world` must be the snapshot taken under the read guard
/// for this request; the guard argument is that contract's cheap half.
fn mint_home_refusal(
    _lock: &LockRead<'_>,
    world: &World,
    op: &Op,
    principal: PrincipalId,
) -> Option<CredentialRefusal> {
    let m3 = world.m3();
    let subject = match op {
        Op::Fork { .. } | Op::Version { .. } | Op::Stage { .. } => {
            m3.principal_prefix(principal)?
        }
        Op::Publish {
            target: PublishTarget::Mint { account, .. },
            ..
        } if m3.is_effective_owner(principal, account) => account,
        _ => return None,
    };
    if !m3.is_registered_account(subject) || m3.has_documents(subject) {
        None
    } else {
        Some(CredentialRefusal::MintHomeFirst)
    }
}

// ── first_mint_private_refusal — the first-mint publication door ─────────

/// Refuses an account's first `create_new_document` with `published: false`.
///
/// It is refused here (PUB-8.20 / PUB-kickoff D2c), at the daemon's door —
/// the only place this refusal exists. Its class is permanent.
///
/// The engine does not refuse it (PUB-kickoff D2c): `create_new_document`
/// mints a private home for an explicit `Some(false)` (not PUB-8.19's
/// letter, a typed `MintError` out of M3's own transaction), so a first mint
/// that reaches M3 with `Some(false)` commits a private document. This
/// producer is what a conforming board puts ahead of it; a build that skips
/// it serves a private "home", inverting PUB-1.17.
///
/// The face the client derives from `mint_home_public`, keyed on the token
/// (PUB-6.7), is PUB-8.20's verbatim (RES-207): "your home page is public
/// from birth — it is where this board keeps your name and your keys; create
/// it first, and every other document you make here is private by default."
///
/// Placed in the mint slot beside [`mint_home_refusal`] (PUB-8.22's seat),
/// so ownership stands ahead (PUB-6.36 slot 1): only the account's own owner
/// reaches this refusal — a non-owner falls through to execute's
/// `not_owner`, which never leaks whether the account is empty — and a
/// non-empty account is an ordinary private mint that refuses nothing. A
/// flagless or explicit-`true` first mint is honored, the home born
/// published (PUB-8.21), by this producer answering `None` for it.
///
/// **Precondition.** `world` must be the snapshot taken under the read guard
/// for this request; the guard argument is that contract's cheap half.
fn first_mint_private_refusal(
    _lock: &LockRead<'_>,
    world: &World,
    op: &Op,
    principal: PrincipalId,
) -> Option<CredentialRefusal> {
    let Op::CreateNewDocument { account, published: Some(false) } = op else {
        return None;
    };
    if world.m3().is_effective_owner(principal, account) && !world.m3().has_documents(account) {
        Some(CredentialRefusal::MintHomePublic)
    } else {
        None
    }
}

// ── well_known_mint_refusal — the well-known mint's door ─────────────────

/// Answers the well-known creation's two refusals ahead of the store.
///
/// They are a `create_well_known_document`'s alone, at every slot it names
/// (the mailbox design §2, §3):
///
/// 1. `system_account_no_well_known`, where the op's `account` is the system
///    account, whoever calls and whatever the slot. That account has no
///    well-known document to create: its slots are its own table — the head
///    document, the staging draft and the time document, which stand from
///    genesis, and nothing at 5. The store refuses the same request by a
///    guard of its own (M3's `CreateDocumentError::SystemAccountNoWellKnown`);
///    this arm answers first, under the credential family's shape. It reads
///    the op and no world, so what it discloses is a constant.
/// 2. `mint_home_first`, where the caller is the effective owner of
///    `account`, the account is registered, and it holds no document: the
///    home page stays every account's first document, its mailbox created
///    in the home's own commit (the mailbox design §3) and its bio, its link
///    page and its policy document after it. On such an account the store
///    would create the slot, holding no guard for it.
///
/// The second arm takes [`first_mint_private_refusal`]'s form, as
/// [`mint_home_refusal`]'s `publish` arm does, and not that producer's
/// `fork`/`version`/`stage` form, because this op names its account where
/// those three mint in the caller's own. Ownership
/// stands ahead (PUB-6.36 slot 1), so only the account's own owner reaches
/// it: a non-owner falls through to the store's `not_owner`, which never
/// leaks whether the account is empty, and the principal that owns the
/// space an address of no registered account names falls through to the
/// store's `not_an_account`.
///
/// Placed in the mint slot, ahead of the board-state pair: the system
/// account's token answers on claimed and unclaimed boards alike, and an
/// owner with no home page is told to mint it before being asked to claim.
/// The slot's two other producers read other ops, so its order against them
/// is inert.
///
/// **Precondition.** `world` must be the snapshot taken under the read guard
/// for this request; the guard argument is that contract's cheap half.
fn well_known_mint_refusal(
    _lock: &LockRead<'_>,
    world: &World,
    op: &Op,
    principal: PrincipalId,
) -> Option<CredentialRefusal> {
    let Op::CreateWellKnownDocument { account, .. } = op else {
        return None;
    };
    if *account == system_account() {
        return Some(CredentialRefusal::SystemAccountNoWellKnown);
    }
    let m3 = world.m3();
    if m3.is_effective_owner(principal, account)
        && m3.is_registered_account(account)
        && !m3.has_documents(account)
    {
        Some(CredentialRefusal::MintHomeFirst)
    } else {
        None
    }
}

// ── sole_writer_refusal — the two commons classes with one writer: the
//    `replaces` class (PUB-5.15) and the correspondence class (the link-sets
//    design §5.7) ────────────────────────────────────────────────────────────

/// Answers the sole-writer fences of the `replaces` type (PUB-5.15) and the
/// correspondence type (the link-sets design §5.7).
///
/// The first fence is RES-309's, its code RES-310's; the second is the
/// design's "a fence token, `replaces_not_standalone`'s shape". `Some(token)`
/// iff `op` is a link write whose own type slot lands in one of the two
/// classes — a `make_link`'s `ty`, an `emit`'s, an `edit_link` successor's —
/// and `principal` owns every home it would deposit into:
/// `ReplacesNotStandalone` for the `replaces` class, whose one writer is the
/// `make_link` that carries the `replaces` member, minting the link beside
/// its record in the record's own transaction (a link of the class deposited
/// by itself would sit where the grant fold reads a record's pair and name a
/// state for a record whose signed bytes named none);
/// `CorrespondenceNotStandalone` for the correspondence class, whose one
/// writer is the `publish` shot's own record mint (S1's, not yet built —
/// today nothing deposits the class at all; a record any other act deposited
/// would state a correspondence the shot never computed). ONE producer for
/// the two: the slot the store would deposit is read once — `enc(addrs)` for
/// the address form, and nothing for a `Resolve` or an I-span slot, which
/// name content and never a subspace-3 class — and asked M7's own two class
/// tests, [`skep_links::is_replaces_class`] and
/// [`skep_links::is_correspondence_class`], which are disjoint (two coverage
/// classes), so this refusal and the store's own fences fall on the same
/// slots, and the wire answers the class's token where the store would have
/// answered `dc_violation`. Neither class is a credential type, so the
/// fences are the plain sequence's alone. A slot naming the correspondence's
/// parent `counterpart` `3.102` is in neither class (coverage-class equality,
/// the `[K_sup]` fence's rule) and passes.
///
/// **Its place in the write order** (PUB-5.15: its "place in the write
/// path's order" is owed at the build; the correspondence takes the same
/// slot, one producer, so `plain_admission`'s order is unchanged): in the
/// plain path's admission, after
/// the mint class — which reads one link write, a `publish` minting into an
/// account that holds no document, and answers it `mint_home_first` (PUB-6.36
/// slot 2) ahead of a fenced entry it carries — and
/// *ahead* of the board-state pair: the pre-claim gate, the publish-class
/// gate and the write-path check behind it. So the home's owner is told the
/// act is never admitted before being asked to claim, to sign, or to attach
/// an attestation it could only spend on a refusal. And *after* the
/// destination's registration and ω, as PUB-6.36 puts the destination's
/// `not_owner` first everywhere: a caller who does not own every home the
/// write names — an `edit_link` names two — answers `None` here and meets,
/// on a claimed board, `execute`'s own `home_not_registered` or `not_owner`
/// (on an unclaimed one, the pre-claim gate's `claim_first`), M7's home gate
/// running ahead of its own fence exactly so. What the refusal discloses is
/// the op's own shape, to the one caller whose write it is.
///
/// **Precondition.** `world` must be the snapshot taken under the read guard
/// for this request; the guard argument is that contract's cheap half.
fn sole_writer_refusal(
    _lock: &LockRead<'_>,
    world: &World,
    op: &Op,
    principal: PrincipalId,
) -> Option<CredentialRefusal> {
    // The class a deposited slot lands in, read once: the two tests are
    // disjoint coverage classes, so at most one answers.
    let fenced = |ty: &Endset| -> Option<CredentialRefusal> {
        if is_replaces_class(ty) {
            Some(CredentialRefusal::ReplacesNotStandalone)
        } else if is_correspondence_class(ty) {
            Some(CredentialRefusal::CorrespondenceNotStandalone)
        } else {
            None
        }
    };
    // The two content forms never name a class: a `Resolve` slot resolves
    // to content, and an I-span slot is held by M7's content clause to
    // content-subspace starts, under which a subspace-3 type address has no
    // span.
    let in_class = |slot: &SlotArg| match slot {
        SlotArg::Addrs(addrs) => fenced(&enc(addrs.iter())),
        SlotArg::Resolve(_) | SlotArg::Spans(_) => None,
    };
    let (refusal, homes): (Option<CredentialRefusal>, Vec<Address>) = match op {
        Op::MakeLink { home, ty, .. } => (in_class(ty), vec![home.clone()]),
        Op::Emit { home, ty, .. } => (fenced(ty), vec![home.clone()]),
        Op::EditLink { successor, d_s, d_a, .. } => {
            (in_class(&successor.ty), vec![d_s.clone(), d_a.clone()])
        }
        // A publication's `links` entries (the link-sets design §5.7): each
        // entry's type slot in the address form over addresses alone is the
        // slot the store would deposit, read as a `make_link`'s; the first
        // fenced entry answers, over its own home — the entry's address, or
        // the frame's term where the entry is homed in the member the commit
        // mints (the trunk at the document form, the account at the mint
        // form, which ω answers for as the shot's own gate does). An entry
        // in the I-span form names content and never a class; a tag among
        // the addresses is a form the plan refuses on its own.
        Op::Publish { target, deposits, .. } => {
            let fenced_entry = deposits.links.iter().find_map(|entry| {
                let EndArg::Addrs(named) = &entry.ty else { return None };
                let addrs: Vec<&Address> = named
                    .iter()
                    .filter_map(|n| match n {
                        NamedAddress::Address(a) => Some(a),
                        NamedAddress::Member | NamedAddress::Edition => None,
                    })
                    .collect();
                if addrs.len() != named.len() {
                    return None;
                }
                let refusal = fenced(&enc(addrs))?;
                let home = match &entry.home {
                    NamedAddress::Address(home) => home.clone(),
                    NamedAddress::Member | NamedAddress::Edition => target.term(),
                };
                Some((refusal, home))
            });
            match fenced_entry {
                Some((refusal, home)) => (Some(refusal), vec![home]),
                None => return None,
            }
        }
        _ => return None,
    };
    let refusal = refusal?;
    let m3 = world.m3();
    let caller = Caller::Principal(principal);
    // ω over each home: the ownership gate's pair for a document, and for
    // the mint form's parent account — no document — registration as an
    // account beside ω.
    let owns = |home: &Address| {
        if m3.is_registered_account(home) {
            m3.is_effective_owner(principal, home)
        } else {
            caller.passes_ownership_gate(m3, home)
        }
    };
    homes.iter().all(owns).then_some(refusal)
}

// ── board_state_admission — the two claim-complementary gates (AUTH-3.78) ─

/// Returns the publish-class gate's publication read of `doc` (PUB-kickoff D1).
///
/// It is the engine's one definition: `published(trunk_of(doc))`, a
/// membership miss on the exception set (PUB-7.5), after the projection of a
/// version member to its document (PUB-2.15). The projection is M5's
/// `trunk_of` — the one spelling of it, shared with the write-path refusals
/// that run one crate below this gate (PUB-8.2, PUB-kickoff D2b), so the
/// daemon keeps no copy of its own. The gate reads `published()` on the
/// document, never on the member: a member's own bit is what its own mint
/// journaled (PUB-8.17's inheritance makes the two agree; the projection is
/// what keeps the gate exact of the document's state, which is the state the
/// gate is about). So doc 1's versions read published and a bare session
/// cannot write into them; the read is the set's, off M3's bit, and never
/// address arithmetic — neither a `prefix_contains` test nor a document read
/// as published because it *is* its account's doc 1.
///
/// The AUTH fold — the engine's, through its `FoldCtx for World` (AUTH-2.34)
/// — reads the same lookup *without* this projection, the one step the two
/// differ by; the fold's own card states the cell where that is observable.
///
/// **Precondition.** `doc` is a registered document (PUB-6.37): a membership
/// miss is also what an unregistered address answers, so every caller below
/// tests registration first and an unregistered argument takes the
/// registration refusal, never `signed_session_required`.
fn published(world: &World, doc: &Address) -> bool {
    world.published(&trunk_of(doc))
}

/// Answers the plain path's admission at the two board-state gates (AUTH-3.78).
///
/// It is dispatched on claimed-ness: once claimed, the registrar's gate for
/// a `register_node` ([`registrar_refusal`], REG-2.1) and, for every other
/// write, the publish-class gate (RES-26 — PUB's section "The
/// public-permanent gate" — `signed_session_required`) and — behind it, on
/// the same classification (signed ops; the design record §4.5 (1)–(2),
/// §5.5) — the write-path check; unclaimed, the pre-claim admission gate
/// (RES-27, `claim_first`), which refuses a `register_node` from every
/// session. Exact under the read guard: the claim commits only under
/// `credential_lock.write()`.
///
/// **The answer is what reaches the store.** `Ok(Some(a))` is an attestation
/// the check verified, to be written into this write's marker slot;
/// `Ok(None)` is a write that reaches the store with the marker slot empty —
/// no `attest` demanded, or one dropped, never verified and never written:
/// off the publish class (signed-ops D1), the registrar's `register_node`
/// among them, which no entry frame covers; on the unclaimed board (A5: the
/// ceremony's own span, where an `attest` a cautious client attached could
/// verify under no key); on the claimed board where the check stands aside
/// — outside the checked set, at a credential or registry record deposit's
/// atom (signed-ops D26: the record's own `sig` is its carrier), at a
/// system-owned home (A3); and where the check passes an attested write
/// through to a store refusal no signature changes (`attestation_check`'s
/// doc item 6), where nothing commits. The marker slot's producer set is
/// stated here in code: a dispatched publish-class write above the claim
/// whose presented `attest` this admission verified, and nothing else —
/// which holds because the codec hands the member over *beside* the request
/// and not inside it (`DaemonOp::Febe`'s `presented`), so the plain
/// sequence's assignment of this answer is `Request::attest`'s one writer.
/// The member arrives by value and leaves as the answer or not at all: what
/// the check admits is the presented `Attestation` itself, moved into
/// `Ok(Some(_))`, and every arm that drops it drops it here — so the
/// admitted value is the presented one by construction, not by a copy that
/// must match it.
///
/// **Precondition.** `world` must be the snapshot taken under the read guard
/// for this request — the key table it reads is that snapshot's own slice;
/// the guard argument is that contract's cheap half.
///
/// # Errors
///
/// On a claimed board, for a `register_node`, the registrar's gate's
/// `signed_session_required` or `not_registrar` ([`registrar_refusal`]) and
/// nothing behind it; for any other write, `signed_session_required` for a
/// publish-class write from a bare session, then the write-path check's
/// refusals ([`attestation_check`]). On an unclaimed board, the pre-claim
/// gate's `system_account_keyless` or `claim_first` ([`pre_claim_gate`]).
fn board_state_admission(
    _lock: &LockRead<'_>,
    world: &World,
    op: &Op,
    principal: PrincipalId,
    signer: Option<&Fingerprint>,
    presented: Option<Attestation>,
) -> Result<Option<Attestation>, CredentialRefusal> {
    if let Some(claimant) = world.identity().claimant() {
        // The registrar's gate (REG-2.1), ahead of the publish class, which
        // holds no row for the op: a `register_node` is judged here whole,
        // and the `attest` a client attached to one is dropped, unverified.
        if let Op::RegisterNode { .. } = op {
            return match registrar_refusal(world, claimant, principal, signer) {
                Some(r) => Err(r),
                None => Ok(None),
            };
        }
        // A1: the check runs on a claimed board — every write reaching this
        // arm is above the claim entry, the claim having committed before
        // the snapshot it reads was taken.
        if !publish_class(world, op, principal, signer.is_some()) {
            return Ok(None);
        }
        if signer.is_none() {
            return Err(CredentialRefusal::SignedSessionRequired);
        }
        attestation_check(world, op, principal, signer, presented)
    } else {
        // A5: the unclaimed board's span — the `attest` is dropped whole.
        match pre_claim_gate(world, op, principal) {
            Some(r) => Err(r),
            None => Ok(None),
        }
    }
}

/// Answers the registrar's gate on a claimed board's `register_node`.
///
/// The op admits a node address to the board, and only the registrar runs
/// it (REG-2.1). The registrar is the claimant account's own principal —
/// the one seated at `claimant`, M3's `principal_prefix` — in a signed
/// session, whichever key of that account's set opened it: an anchor, a
/// device key, or the labeled registrar device key an unattended console
/// signs with (REG-4.108, REG-4.109). No key is compared here. The session
/// layer keeps a signed binding live only while its key stands in the set
/// that opens the principal's account, and the claimant's own principal
/// opens under the claimant's own set. A content-scoped session of the
/// registrar's is admitted as a full one is: the scope bars credential
/// deposits and nothing else (AUTH-4.39).
///
/// The test is the principal's own seat, never the set that authenticated
/// the session. The bootstrap principal, and a principal of a keyless
/// account beneath the claimant's, both authenticate against the claimant's
/// set (AUTH-4.30 (i)), and neither is the registrar: REG-2.1 names the
/// binding-writing account's own session, and REG-4.110 tells the
/// claimant's session from the bootstrap principal's.
///
/// REG-2.1 names the registrar by role, the binding-writing account: the
/// registry board's claimant at the root, the delegating board's at depth,
/// a fork's seat on a forked lineage. A daemon serves one board, so at the
/// root and at every depth that role is this board's claimant, which is all
/// this gate reads; REG-1.59 leaves the depth bound owed, and none is kept
/// here. A fork's seat is known to the daemon as configuration alone, the
/// blocked-prefix list's header (`BlockedHeader::binding_writer`), which
/// this producer is not handed: on a forked lineage whose header names a
/// seat, the gate admits the claimant and answers the seat `not_registrar`.
///
/// `None` admits. A caller refused is answered by what it is:
///
/// 1. a bare session, whatever its principal: `signed_session_required`;
/// 2. a signed session of any principal but the registrar's:
///    `not_registrar`.
///
/// An unclaimed board's `register_node` never reaches this gate:
/// [`pre_claim_gate`] answers it `claim_first`.
fn registrar_refusal(
    world: &World,
    claimant: &Address,
    principal: PrincipalId,
    signer: Option<&Fingerprint>,
) -> Option<CredentialRefusal> {
    if signer.is_none() {
        return Some(CredentialRefusal::SignedSessionRequired);
    }
    if world.m3().principal_prefix(principal) == Some(claimant) {
        None
    } else {
        Some(CredentialRefusal::NotRegistrar)
    }
}

/// Returns whether the write is publish-class for this caller (RES-26).
///
/// On a claimed board (AUTH-3.79–3.81), an op whose write lands in the
/// published world is accepted only from a signed session — and is where the
/// write-path check runs (`board_state_admission`). This is the
/// classification oracle (PUB-6.43, the daemon's own). Domain per input form
/// (PUB-6.43's input table), `signed` the session's kind — the one input the
/// first mint's row takes beside the op (PUB-6.43; RES-311):
/// * an explicit flag — the argument itself, resolved pre-dispatch: a
///   `create`/`fork`/`version` carrying `published: Some(true)` publishes,
///   so a bare session is refused; `Some(false)` is a draft (outside). The
///   first mint is exempt from a bare session alone — the content-empty
///   mechanical home (PUB-6.43), so a first `create` with any flag is
///   accepted bare; from a signed session a first `create` is publish-class
///   whatever its flag — the flagless one is the home, born published
///   (PUB-8.21) — and takes the check like any mint born published;
/// * a flagless `version` reads `published(d_src)` (inherit);
/// * a homed write reads `published(home)` — both through [`published`], the
///   engine's exception set with the version-member projection (PUB-2.15).
///
/// * an `edit_link` reads `published(d_s) ∨ published(d_a)` — it deposits
///   twice, the successor link into `d_s` and the supersession claim into
///   `d_a` (M7's `editlink`: the claim's home is the caller's own `d_a`,
///   never the original's document), and PUB-6.43's row is per deposit —
///   "each of its two deposits takes the `published(home)` row on its own
///   home", the record's own home sufficing because supersession lands no
///   effect at the original (PUB-6.22). Registration and ω on both homes
///   stand ahead, mirroring M7's own `home_gate` over the pair.
///
/// * a `nullify` reads `published(home) ∨ published(document_of(target))` —
///   PUB-6.43's own row for the one op whose effect and record home part
///   (RES-3's owed input).
///
/// * a `create_well_known_document` reads the slot's own state — the input
///   PUB-6.43's table takes for a document created at a fixed slot, where a
///   mint's is its flag: a creation at a slot whose document is created
///   published (the bio, the link page, the account's policy document) lands
///   in the published world, so a bare session is refused and a signed one
///   takes the check; the mailbox's is private (outside). No first-mint
///   exemption reaches it: an account holding no document is refused
///   `mint_home_first` ahead of this gate, so a well-known creation is never
///   the mechanical home.
///
/// A flagless `create` into an account holding documents, and a flagless
/// `fork`, resolve draft (outside); `delegate` presents no input form here.
/// Neither does `register_node`, which never reaches this classification:
/// the registrar's gate judges it ahead (`registrar_refusal`, REG-2.1).
///
/// Registration and ω stand ahead (PUB-6.37, PUB-6.36 slot 1) on every arm
/// that reads a home or a target — the homed writes, `edit_link`'s two
/// homes, `nullify`'s home and `publish`'s document — so an unregistered or
/// foreign address there answers `execute`'s own code and is never told
/// whether it is published. (`nullify`'s target takes ω at the gate and its
/// document's registration one line later, at the publication read that
/// needs it.) The three minting arms take something else, each stated on the
/// arm: `create` tests ω of the account, `fork` that the caller *has* one,
/// and `version` registration of the source alone. An empty-account
/// `fork`, `version` or `stage`, and a `publish` minting into an empty
/// account its caller owns, are refused `mint_home_first` before this gate
/// is reached.
///
/// The projection reaches every arm that reads an address: `published(home)`
/// on a version member answers its document's bit, so a member minted
/// `Some(false)` under a published document — PUB-2.7's private-member
/// cell, which the write path refuses (PUB-8.2) and a fold can reach — is
/// gated as published, its own journaled bit notwithstanding. The explicit
/// flag on the `version` itself is the argument's own input (row 1 of the
/// table), which is why that mint is admitted from a bare session.
fn publish_class(world: &World, op: &Op, principal: PrincipalId, signed: bool) -> bool {
    // Registration and ω — the pair that stands ahead of this gate (PUB-6.37,
    // PUB-6.36 slot 1) on every home arm, in one spelling, the store's own
    // ownership-gate question (M5's `Caller::passes_ownership_gate`), so an
    // arm that means to take the pair cannot take half of it: an address
    // failing either falls through to execute's own code and is never told
    // whether it is published. A `nullify`'s target takes ω alone here, its
    // document's registration at the read that needs it. The three minting
    // arms below take something else and each says what.
    let m3 = world.m3();
    let owned = |a: &Address| Caller::Principal(principal).passes_ownership_gate(m3, a);
    let homed = |home: &Address| -> bool { owned(home) && published(world, home) };
    match op {
        // A mint's flag *is* the gate input (PUB-6.43): an explicit `true`
        // lands in the published world, and a flagless first mint resolves
        // published too — it is the home (PUB-8.21) — where a flagless later
        // one is a draft. The first mint into an empty account the caller
        // owns is the content-empty mechanical home, exempt from a BARE
        // session alone (PUB-6.43's enumerated exemption; RES-311): with no
        // chooser to check it answers `false` here (accepted). From a SIGNED
        // session the same mint is publish-class whatever its flag and takes
        // the check, so the home of an invited member, a hired agent or a
        // handoff recipient is born signed under its own key, never read as
        // the operator's. The explicit `false` first mint is the door's,
        // upstream (`mint_home_public`).
        Op::CreateNewDocument { account, published } => {
            let first = !m3.has_documents(account);
            let born_published = published.unwrap_or(first);
            m3.is_effective_owner(principal, account) && born_published && (signed || !first)
        }
        // `fork` mints into the caller's own account; an empty account is
        // refused `mint_home_first` ahead of this gate, so only a non-first
        // published fork reaches here.
        Op::Fork { published: Some(true) } => world
            .m3()
            .principal_prefix(principal)
            .is_some_and(|pfx| world.m3().is_registered_account(pfx)),
        // `version` with the flag: explicit `true` publishes; `false` is a
        // draft; absent inherits `published(d_src)`. Registration stands
        // ahead (PUB-6.37): an unregistered source answers `execute`'s own
        // `source_not_registered`, not this gate.
        //
        // Registration alone, and not the ω beside it that the homed arms
        // take: versioning a foreign document is a legitimate act, so ω of
        // the source is not this gate's to demand, and the gate's question
        // is where the minted member lands, which is `d_src`'s publication
        // whoever owns it. Nothing is disclosed by answering: a published
        // document is readable to every class, so `signed_session_required`
        // here tells a caller what `doc_metadata` already would.
        Op::Version { d_src, published: flag } => {
            world.m3().is_registered_document(d_src)
                && match flag {
                    Some(true) => true,
                    Some(false) => false,
                    None => published(world, d_src),
                }
        }
        // The shot is a mint resolving published by definition — every
        // member is published-born (PUB-2.5) — so it is this gate's
        // input whatever the document's own state: on a private document
        // the signed session then meets the store's
        // `private_source_versionless` (slot 5), exactly as a bare
        // `version(d, published:true)` does. Registration and ω stand ahead
        // (PUB-6.37, PUB-6.36 slot 1), as everywhere. The mint form (the
        // link-sets design §5.7) mints a published edition under the parent
        // account it names, so it takes the gate where the caller owns that
        // registered account — the `create` arm's pair, with no first-mint
        // exemption: an edition born by a shot is never the mechanical home,
        // nor any account's first document, a mint into an account holding
        // none being refused `mint_home_first` ahead of this gate.
        Op::Publish { target, .. } => match target {
            PublishTarget::Document(doc) => owned(doc),
            PublishTarget::Mint { account, .. } => {
                m3.is_registered_account(account) && m3.is_effective_owner(principal, account)
            }
        },
        // The five in-place edits (PUB-2.11), and the edit beside them under
        // both of its names: the write by identity among them — a
        // re-placement into an owned published document lands in the
        // published world exactly as a `copy` into it would, and so would
        // an edit's changes there, minted or placed.
        Op::Insert { doc, .. }
        | Op::Delete { doc, .. }
        | Op::Copy { doc, .. }
        | Op::Reinstate { doc, .. }
        | Op::Rearrange { doc, .. }
        | Op::SetArrangement { doc, .. }
        | Op::Edit { doc, .. } => homed(doc),
        Op::MakeLink { home, .. } | Op::Emit { home, .. } | Op::AssertSup { home, .. } => {
            homed(home)
        }
        // `edit_link` deposits twice: the successor into `d_s`, the
        // supersession claim into `d_a` — M7's `editlink` files the claim in
        // the caller's own `d_a`, so that, not the original's document, is
        // the claim's home — and PUB-6.43's row is per deposit, so the gate
        // fires where *either* deposit lands in a published home.
        // Registration and ω stand ahead on both homes (PUB-6.37, PUB-6.36
        // slot 1 — M7's own `home_gate` runs P0 then ω over the pair): a
        // caller owning either alone, or naming an unregistered home, falls
        // through to execute's own code and is never told whether the other
        // home is published. So with `d_s` a draft and `d_a` the published
        // doc 1, a bare session is refused here and nothing is deposited.
        Op::EditLink { d_s, d_a, .. } => {
            owned(d_s) && owned(d_a) && (published(world, d_s) || published(world, d_a))
        }
        // PUB-6.43's `nullify` row (RES-3): a retraction lands at its target
        // (PUB-6.20), so the gate keys on the target link's home beside the
        // record's — `published(home) ∨ published(document_of(target))`. A
        // draft-homed record against a published-homed link takes the gate
        // exactly as a published-homed write does; a draft-homed record
        // against a draft-homed target stays a bare-writable draft write.
        // Registration and ω stand ahead on the home, and ω on the target
        // (PUB-6.37; PUB-6.9's target ω beside slot 1's home ω — M7's own v1
        // self-retraction gate, mirrored): a caller owning neither, or the
        // home alone, or naming an unregistered home, falls through to
        // execute's own code and is never told whether either is published.
        // `document_of(target)` is address arithmetic (PUB-6.38);
        // `published()` on it takes PUB-6.37's registered-only evaluation.
        // What this row hides behind the gate is occupancy too: a bare
        // owner's `nullify` of an empty address in its published doc 1
        // answers here, never `bad_target`.
        Op::Nullify { home, target } => {
            owned(home)
                && m3.is_effective_owner(principal, target)
                && (published(world, home)
                    || document_of(target)
                        .as_ref()
                        .is_some_and(|d| m3.is_registered_document(d) && published(world, d)))
        }
        // The staging act (B3-S10) mints PRIVATE whatever `from`'s state —
        // the sibling draft the version-chain refusals point to — so it
        // never lands in the published world and is never this gate's
        // input: admitted from a bare session on a claimed-permissive board
        // as a private `fork` is, and refused `mint_home_first` ahead of
        // this gate into an empty account as a `fork` is. Spelled out rather
        // than left to the wildcard, so the decision is read here.
        Op::Stage { .. } => false,
        // The well-known creation's input is the slot's own state, M3's
        // table and no member of the request: the bio, the link page and the
        // account's policy document are created published, so their
        // creation lands in the published world and takes the gate where
        // the caller owns the account — ω first, as the `create` arm takes
        // it, so a caller who does not falls through to execute's own
        // `not_owner` and is told nothing here. The mailbox is created
        // private (the mailbox design §3), so its creation never lands in
        // the published world and is never this gate's input: admitted from
        // a bare session on a claimed board as a `stage` is, an `attest` it
        // carries dropped unverified. Every slot's creation is refused ahead
        // of this gate, in the mint slot, for the system account and for an
        // account holding no home page — so none is a first mint, and the
        // bare session's first-mint exemption never reaches one.
        Op::CreateWellKnownDocument { account, slot } => {
            m3.is_effective_owner(principal, account) && slot.born_published()
        }
        // `fork` with a non-`true` flag — a draft — and every op with no
        // input form here.
        _ => false,
    }
}

/// Answers the pre-claim admission gate (RES-27/27a; AUTH-3.82–3.83).
///
/// An unclaimed daemon admits only the claim ceremony's own op shapes — per
/// op, by shape, no ceremony state machine: the `delegate` from principal
/// 0, the mechanical home mint, and an `insert` into the depositing
/// account's own doc 1 — the record atom's shape, admitted by its address
/// whatever it carries — but never a record atom into the system account's
/// (SO-I2 (g)(iv)): a declared record-kind `insert` — a credential kind's,
/// or a registry kind's (REG-1.32: the system account's doc 1 takes no
/// registry record either, the only registry rows below the claim being the
/// seeded pins) — into `1.1.0.1`'s doc 1 is refused `system_account_keyless`,
/// since that account holds no key and the plant it would seed is the one
/// `claim_residue` cannot count. The credential deposits' pre-claim cells
/// are the precheck's slot (8), never this producer's. Everything else
/// refuses `claim_first`, bare and signed sessions alike — a `register_node`
/// among them, the registrar's gate's answer on a board that has no
/// registrar yet (REG-2.1).
fn pre_claim_gate(world: &World, op: &Op, principal: PrincipalId) -> Option<CredentialRefusal> {
    let admitted = match op {
        Op::Delegate { .. } => principal == BOOTSTRAP_PRINCIPAL,
        // The ceremony's home mint (flagged or not); an owner's explicit
        // `false` first mint is refused by the door in the mint slot, ahead
        // of this gate, so it never reaches admission — a non-owner's falls
        // through to `execute`'s `not_owner`.
        Op::CreateNewDocument { account, .. } => !world.m3().has_documents(account),
        Op::Insert { doc, deposit, .. } => {
            let own_doc_one = world
                .m3()
                .principal_prefix(principal)
                .and_then(first_document_address)
                .is_some_and(|first| first == *doc);
            let record_kind = match deposit {
                Deposit::Declared(ty) => {
                    let slot = addr_spans(std::slice::from_ref(ty));
                    record_deposit_kind(&slot).is_some() || registry_deposit_kind(&slot).is_some()
                }
                Deposit::Undeclared => false,
            };
            if own_doc_one
                && record_kind
                && world.m3().effective_owner_prefix(doc) == Some(&system_account())
            {
                return Some(CredentialRefusal::SystemAccountKeyless);
            }
            own_doc_one
        }
        // An unclaimed board has no registrar, so no session admits a node
        // (REG-2.1): `claim_first`, as the wildcard below would answer.
        // Spelled out rather than left to it, so the decision is read here.
        Op::RegisterNode { .. } => false,
        // Fail-closed, which is why this arm may be a wildcard where
        // `deposits_credential_link`'s may not: a new op defaults to
        // `claim_first` and costs its author one decision, rather than
        // defaulting to admission on an unclaimed board.
        _ => false,
    };
    if admitted {
        None
    } else {
        Some(CredentialRefusal::ClaimFirst)
    }
}

// ── plain_admission — the plain path's ordered producers (AUTH-3.35) ─────

/// Runs the plain path's admission: its producers, in their pinned order.
///
/// The order is the pin, so it lives here with the producers rather than at
/// the call site — the same treatment [`precheck`](super::precheck) gives
/// the credential path's slots (3)–(8).
///
/// `first_mint_private_refusal` (PUB-8.20's door) shares the mint slot with
/// `mint_home_refusal` and `well_known_mint_refusal`, and the three are
/// pairwise disjoint — the door reads a `create` with an explicit `false`,
/// mint-first a `fork`, a `version`, a `stage` or a `publish` at its mint
/// form, the well-known mint's producer a `create_well_known_document` — so
/// their relative order is inert; all stand ahead of the board-state pair
/// (PUB-6.36 slot 2 before slot 4), which is why a `fork` or `version` by a
/// principal whose account holds no document, and an owner's mint-form
/// `publish` into an account holding none, answer `mint_home_first` and
/// never the pre-claim `claim_first`, and why a well-known mint naming the
/// system account answers `system_account_no_well_known` on an unclaimed
/// board as on a claimed one. An explicit-`false` home mint answers
/// `mint_home_public` in either order: the pre-claim gate admits a `create`
/// into an empty account.
///
/// The order is PUB-6.36's write-side order as RES-195 places the
/// `nullify` cells: mint-first is slot 2; the board-state pair stands in
/// slot 4's position (the publish-class gate once claimed, the pre-claim
/// admission gate before); the `nullify` class's three cells — the
/// credential-typed (PUB-6.10), the grant-typed (PUB-6.30) and the
/// audit-view class (PUB-6.64) — take slot 5's position, *after* the gate
/// and never before it, "a session that may not write here never being told
/// what the target link is". The order is observable on both sides of the
/// claim. Post-claim, `publish_class` holds PUB-6.43's `nullify` row, so a
/// bare owner's retraction of a grant record in its own published doc 1
/// answers `signed_session_required`, never the grant-typed token — the
/// cell skepd's `nullify_class.rs` pins. Pre-claim: an unclaimed board
/// admits no `nullify` at all, so the admission gate (PUB-6.35; RES-27)
/// answers `claim_first` first and no token is reached, for the home's own
/// owner as for anyone else.
///
/// Re-ordering moves no input: all three are pure functions of the same
/// `(world, op, principal, signer)` — the board-state pair's of the
/// presented attestation too — under the same guard, and
/// `mint_home_refusal` fires only on `fork`, `version`, `stage` and a
/// mint-form `publish`, never on a `nullify`, so its position relative to
/// the `nullify` cell is inert either way.
///
/// **The sole-writer fences' place** is this build's (PUB-5.15 leaves the
/// `replaces` fence's owed; the correspondence fence takes the same
/// producer, so the order gained no slot): it reads link writes alone, and
/// the mint class reads one link write, a `publish` minting into an account
/// that holds no document, which the mint class answers first —
/// `mint_home_first`, slot 2's — where its entries name a fenced class too;
/// it stands ahead of the
/// board-state pair, so a write that can never be admitted is refused as
/// such before the pair asks its owner to claim, to sign or to attach an
/// attestation; and it answers the owner of every home the write names
/// alone, so for everyone else PUB-6.36's destination `not_owner` still
/// stands first, at `execute` — on a claimed board; on an unclaimed one the
/// pre-claim gate's `claim_first` answers them.
///
/// **Precondition.** `world` must be the snapshot taken under the read guard
/// for this request; the guard argument each producer takes is that
/// contract's cheap half.
///
/// # Errors
///
/// The order is the mint class — the first-mint publication door's
/// `mint_home_public`, then mint-first's `mint_home_first`, then the
/// well-known mint's `system_account_no_well_known` and `mint_home_first`
/// (`well_known_mint_refusal`); then the sole-writer fences,
/// `replaces_not_standalone` and `correspondence_not_standalone`
/// (`sole_writer_refusal`, PUB-5.15 and the link-sets design §5.7); then the
/// claim-complementary board-state pair (`board_state_admission`); then the
/// nullify class (`nullify_refusal`).
///
/// Named an admission and not a refusal because both sides of its answer
/// are load-bearing: `Err` is the refusal the first producer to fire names,
/// and `Ok` carries the attestation the write-path check verified — the
/// value this write's commit marker will hold — or `None`. The `*_refusal`
/// producers it composes answer `Option<CredentialRefusal>` and nothing on
/// success.
pub fn plain_admission(
    lock: &LockRead<'_>,
    world: &World,
    op: &Op,
    principal: PrincipalId,
    signer: Option<&Fingerprint>,
    presented: Option<Attestation>,
) -> Result<Option<Attestation>, CredentialRefusal> {
    if let Some(r) = first_mint_private_refusal(lock, world, op, principal) {
        return Err(r);
    }
    if let Some(r) = mint_home_refusal(lock, world, op, principal) {
        return Err(r);
    }
    if let Some(r) = well_known_mint_refusal(lock, world, op, principal) {
        return Err(r);
    }
    if let Some(r) = sole_writer_refusal(lock, world, op, principal) {
        return Err(r);
    }
    // The board-state pair — and, inside its claimed arm, the write-path
    // check (signed ops), whose admitted attestation is this function's
    // answer. It stands ahead of the `nullify` class, so a signed `nullify`
    // into the published world is judged by the check first —
    // `attestation_required` with no `attest`, its signature verified with
    // one — and its class token speaks last: a session that may not write
    // here is never told what the target link is.
    let admitted = board_state_admission(lock, world, op, principal, signer, presented)?;
    if let Some(r) = nullify_refusal(lock, world, op, principal) {
        return Err(r);
    }
    Ok(admitted)
}

#[cfg(test)]
mod tests;
