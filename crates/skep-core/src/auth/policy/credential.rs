//! The credential sequence's producers (AUTH-3.37).
//!
//! They are slots (1)–(2), lock-free and ahead of the credential write lock
//! ([`op_shape_refusal`] — with the credential deposit's `replaces` fence
//! beside them), and the precheck's slots (3)–(8) under it ([`precheck`]),
//! with the caps slot (5) applies, the address tests slot (6) and the
//! claim's own admission read, and — inside slot (7)'s claimed arm — the
//! record grade's check ([`record_grade_check`]; signed ops, 2a): the
//! record's own `sig`, verified at its `make_link` under the set that opens
//! its home.

use skep_address::{checked_inc, ordinal, parent, Address, Nat, Span};
use skep_febe::Op;
use skep_identity::{
    parse_record_value, record_bytes, single_address, Effect, Enrolled, Enrollment, Fingerprint,
    HasIdentity, HybridBlob, IdentityState, Inert, LinkDeposit, PublicKey, RecordEntry, Verdict,
    ALG_FNDSA512_PREVIEW_ED25519,
};
use skep_links::SlotArg;
use skep_namespace::{system_account, HasM3};

use skep_engine::types::IDENTITY_TYPES;

use super::{addr_spans, deposits_credential_link, AttestFault, CredentialRefusal};
use crate::auth::entry;
use crate::auth::session::{keyed_above, opening_account, Scope};
use crate::auth::LockWrite;
use skep_engine::World;

/// The enrolled-set cap (RES-57, AUTH-3.57).
///
/// It is daemon policy — a daemon constant, never a fold constant, which no
/// setting moves or echoes — `Enroll` arm only, `Genesis` exempt. Raisable
/// later without format consequence (AUTH-3.57), by a rebuild — but not
/// without CPU consequence: the enrolled set is what
/// [`crate::auth::session::handshake`] walks on a signed `POST /session`
/// attempt, in full where no key verifies, so raising this raises that
/// unauthenticated route's per-attempt work linearly. The budget is written
/// on [`MAX_GENESIS_KEYS`], which bounds the same quantity on the arm this
/// cap exempts.
const MAX_ENROLLED_KEYS: usize = 16;

/// The seeding hand's own bound, daemon policy as [`MAX_ENROLLED_KEYS`] is.
///
/// RES-57 exempts `Genesis` from the enrolled set's cap — an account seeded
/// past it keeps its keys — and what is bounded here is one record's key
/// count, which is a different quantity: it is what `session::find_signer`
/// walks on a signed `POST /session` attempt, in full where no key
/// verifies, and that route is unauthenticated and reachable from any page.
///
/// The budget is N hybrid verifies — both halves, `skep_signature::verify`
/// under each key's own row — against the two cheap requests that buy it: one
/// `GET /challenge`, one `POST /session`, neither carrying a credential. At
/// [`MAX_ENROLLED_KEYS`] the bill is order 2 ms (sixteen tag-1 verifies at
/// the design record's ~134 µs each), commensurate with the frame parse
/// beside it; at the record's own [`skep_identity::MAX_RECORD_BYTES`] bound —
/// 128 KiB, 32 tag-1 key entries or 68 tag-3 — it is order 4–5 ms, which the
/// worker pool would rather not absorb per unauthenticated request. "No
/// cutoff, ever" (AUTH-4.33) is what makes the cap belong *here*, at the
/// deposit, rather than at the verification.
///
/// The pre-claim window is the reachable one and the exposure is
/// permanent: slot (7) is arm-blind, so a bare genesis plant on a claimed
/// board dies there, while anything seeded before the claim can be retired
/// only by a signed session of that account — an anchor's, for an anchor
/// key — whose keys the planter chose.
const MAX_GENESIS_KEYS: usize = MAX_ENROLLED_KEYS;

/// The most keys slot (4) decodes: one past the cap slot (5) applies.
///
/// A record past that cap is refused whatever the rest decode to, so every
/// decode beyond it is work an over-cap frame buys and never spends — up to
/// 68 tag-3 (32 tag-1) all-halves decodes at the record's own upstream
/// [`skep_identity::MAX_RECORD_BYTES`] of 128 KiB, an Ed25519 point
/// decompression and a lattice-key decode each, held under
/// `credential_lock.write()` and the serialization lock, bought by a
/// 150-byte deposit naming one pre-inserted atom.
///
/// The two caps are equal by definition. If they ever diverge this must be
/// the larger, or an over-cap record on the larger arm re-opens the same
/// bill.
const MAX_DECODED_KEYS: usize = MAX_GENESIS_KEYS + 1;

// ── op_shape_refusal — slots (1)–(2), lock-free (AUTH-3.4–3.6) ───────────

/// Answers slots (1) `emit_not_make_link` then (2) `resolved_from`.
///
/// It reads the op's own slots and nothing else — evaluated beside
/// `deposits_credential_link` and *ahead* of `credential_lock.write()`
/// (AUTH-3.5): a refusal here never takes the write lock. Behind (2), the
/// credential deposit's `replaces` fence (signed ops): a credential-typed
/// `make_link` carrying a `replaces` member is `replaces_not_credential` —
/// the record's `replaces` row is empty by kind, so the member names a
/// state no credential record replaces and the record's `sig`, made over
/// the empty row, could cover no link it would deposit. A shape fact of the
/// frame, so it sits here with the other two.
///
/// # Panics
///
/// Panics in a debug build where its precondition fails:
/// `deposits_credential_link(op)` holds — the credential sequence's route,
/// this function's one caller (`credential_sequence`, in skepd's
/// `server/op.rs`). The arms read no type slot: every `emit` and every
/// `edit_link` is refused unconditionally, which is true of a
/// credential-typed one alone, so on any other op this answers a refusal no
/// rule gives it. The debug assert is what makes the premise loud where a
/// test can see it; the route is the one place it is discharged.
pub fn op_shape_refusal(op: &Op) -> Option<CredentialRefusal> {
    debug_assert!(
        deposits_credential_link(op),
        "op_shape_refusal's precondition: a credential-typed deposit, the credential route's"
    );
    match op {
        // (1) — every credential-typed emit, unconditionally: M7's dedup
        // could hand a phantom ack for an act key_set never shows.
        Op::Emit { .. } => Some(CredentialRefusal::EmitNotMakeLink),
        // (2) — a credential deposit whose from or to entity slot is not the
        // address form — a Resolve, or the I-span form, which names content
        // positions as a Resolve resolves to them and is refused with it
        // (W6 (a): "refused on the credential and registry paths as V-specs
        // are") — either of them, regardless of emptiness; then the
        // `replaces` fence on the member's presence alone.
        Op::MakeLink { from, to, replaces, .. } => {
            let content_form = |slot: &SlotArg| matches!(slot, SlotArg::Resolve(_) | SlotArg::Spans(_));
            if content_form(from) || content_form(to) {
                Some(CredentialRefusal::ResolvedFrom)
            } else if replaces.is_some() {
                Some(CredentialRefusal::ReplacesNotCredential)
            } else {
                None
            }
        }
        // (2) — every credential edit_link, unconditionally: the successor's
        // ends are content-shaped as built, V-specs or I-spans, never the
        // address form (AUTH-3.18's dead rule stands recorded there; the op
        // never reaches deposit construction).
        Op::EditLink { .. } => Some(CredentialRefusal::ResolvedFrom),
        _ => None,
    }
}

// ── claim_residue_refusal — the claim's own admission (PUB-6.63; RES-24) ──

/// Refuses the claim over residue (PUB-6.63; PUB-6.35 clause (b)).
///
/// The claim — the ceremony's step 5 — is admitted only where the top-level
/// account space holds exactly one principal minted by `delegate` above the
/// genesis floor — the one this ceremony's own `delegate` minted — and is
/// refused `claim_residue` otherwise, from every hand, bare and signed
/// alike: unrefused, a second hand's keyed partial or the operator's own
/// abandoned partial beside its lost-state retry survives the claim as a
/// keyed top-level principal no act removes (PUB-1.44, PUB-1.45), inside
/// every any-principal grant the board ever issues. The cure is the one
/// PUB-6.63 pins, verbatim in the face: "this board carries pre-claim
/// residue — re-genesis before claiming."
///
/// **The input** is the daemon's own top-level frontier, read *at* the claim
/// off the snapshot the write guard pinned — the same fact
/// `next_account_prefix` answers principal-free (PUB-6.52), so a door can
/// face the residue ahead of the ceremony's step 1 from the same read.
/// Cardinality, never provenance (provenance is AUTH's: the latch,
/// AUTH-3.82/3.83, is what makes the one counted principal claimable by its
/// minter alone). "Top-level" is the claimant's own tier — the node its
/// account was delegated under (`parent`, the same M1 step the fold's
/// delegator test takes; a claim reaching this producer has already passed
/// `claimant_not_top_level`).
///
/// **The floor** is what the daemon's own genesis writes seeded, computed
/// from [`World::genesis`] and never hard-coded: every account genesis mints
/// under that node stands below the count. Genesis seeds none, so the floor
/// is zero and the two frontiers coincide — counted from the live frontier
/// alone, a board whose genesis seeded a top-level account would refuse
/// every honest claim and its named cure would re-seed it (PUB-6.63's own
/// cycle warning).
///
/// Placed at the claim's own admission in the pre-claim path — slot (8)'s
/// claim arm in [`precheck`], behind the fold's verdict (an `already_claimed`
/// or `claimant_keyless` claim never reaches this) and ahead of the claim's
/// `make_link` ever reaching the store — so a refused claim commits nothing
/// and the board stays unclaimed. The honest single-principal ceremony is
/// exactly the admitted case: one top-level principal above the floor.
/// Fail-closed on the two unreachable shapes (an account with no parent, a
/// node with no frontier): a claim whose count cannot be read is refused,
/// which is the spec's direction ("admitted only where … and refused
/// otherwise").
///
/// **Precondition.** `world` must be the snapshot taken under the write
/// guard for this request — the frontier is read at the claim, off the
/// snapshot that guard pinned — and the guard argument is that contract's
/// cheap half, as it is on [`precheck`].
fn claim_residue_refusal(
    _lock: &LockWrite<'_>,
    world: &World,
    account: &Address,
) -> Option<CredentialRefusal> {
    let Some(node) = parent(account) else {
        return Some(CredentialRefusal::ClaimResidue);
    };
    let Some(count) = accounts_under(world, &node) else {
        return Some(CredentialRefusal::ClaimResidue);
    };
    let floor = accounts_under(&World::genesis(), &node).unwrap_or_else(|| Nat::from(0u32));
    if count == floor + Nat::from(1u32) {
        None
    } else {
        Some(CredentialRefusal::ClaimResidue)
    }
}

/// Returns the number of accounts minted under `node` (PUB-6.52).
///
/// It is read off the frontier exactly as `next_account_prefix` publishes
/// it: the next delegable prefix under a node is `node·0·(n+1)`, so its
/// ordinal less one is `n`. `None` where the node anchors no account chain —
/// not a registered node, or a frontier whose ordinal is not the positive
/// number that arithmetic needs.
///
/// The ordinal is ≥ 1 twice over: `next_account_prefix` publishes
/// `node·0·(n+1)`, and T4 refuses a trailing zero on every `Address`, which
/// is what `ordinal` reads. Checked rather than trusted, because `Nat` is a
/// `BigUint` and its subtraction panics on underflow — and this runs under
/// `credential_lock.write()` and the write-serialization lock, so a zero
/// here would be a 500 on the claim path where a refusal is available.
/// Fail-closed, joining the two unreachable shapes
/// [`claim_residue_refusal`] already refuses: a claim whose count cannot be
/// read is refused.
fn accounts_under(world: &World, node: &Address) -> Option<Nat> {
    let next = world.m3().next_account_prefix(node)?;
    let ord = ordinal(next.tumbler());
    (ord > &Nat::from(0u32)).then(|| ord.clone() - Nat::from(1u32))
}

// ── precheck — slots (3)–(8), under the write lock (AUTH-3.15–3.19) ──────

/// The owned span form of one would-be deposit (AUTH-3.17).
///
/// It is built from the frame verbatim: `home` verbatim, `from`/`to`/`ty`
/// as address-form spans via M7's `enc`, in endset order. The fields are
/// private and [`DepositSpans::of`] is the one constructor, so the spans the
/// precheck classifies are always the frame's own, read through
/// `addr_spans` — the spelling [`super::deposits_credential_link`]
/// classified the same frame by.
pub struct DepositSpans {
    home: Address,
    from: Vec<Span>,
    to: Vec<Span>,
    ty: Vec<Span>,
}

impl DepositSpans {
    /// Returns the span form of `op`'s deposit.
    ///
    /// `Some` only for a `MakeLink` whose three slots are all address-form
    /// — the one op that reaches deposit construction (`Emit` dies at slot
    /// (1), `EditLink` at slot (2), a `Nullify` is `nullify_refusal`'s; a
    /// `Resolve` or I-span `from`/`to` dies at slot (2) too, `resolved_from`).
    pub fn of(op: &Op) -> Option<DepositSpans> {
        let Op::MakeLink { home, from, to, ty, .. } = op else { return None };
        let slot = |s: &SlotArg| -> Option<Vec<Span>> {
            match s {
                SlotArg::Addrs(a) => Some(addr_spans(a)),
                SlotArg::Resolve(_) | SlotArg::Spans(_) => None,
            }
        };
        Some(DepositSpans {
            home: home.clone(),
            from: slot(from)?,
            to: slot(to)?,
            ty: slot(ty)?,
        })
    }

    /// Returns the spans as a borrowed [`LinkDeposit`].
    pub fn deposit(&self) -> LinkDeposit<'_> {
        LinkDeposit { home: &self.home, from: &self.from, to: &self.to, ty: &self.ty }
    }
}

/// What the precheck established about the record's own `sig` (signed ops, 2a).
///
/// It is the one thing the precheck hands forward, for the change feed's
/// row: whether the record grade's check ran and verified the `sig` (the
/// claimed arm's slot (7)), so the deposit's row testifies its entry signed
/// by its record and serves no `key` (signed-ops D12); or whether the record
/// went unjudged (the pre-claim arm, A5: at or below the claim nothing is
/// signed, so the ceremony's own record goes unjudged, `sig` or not, and its
/// row serves its `key`). Never the previewed effect (below).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordSig {
    /// The record's `sig` verified at `record_grade_check`.
    Verified,
    /// No record grade ran: at or below the claim.
    Unjudged,
}

/// Runs the precheck's slots (3)–(8) over one credential deposit.
///
/// It runs under the write guard. Its answer is the refusal, or what it
/// established about the record's `sig` ([`RecordSig`]). The previewed
/// effect is deliberately not returned — the engine's fold hook re-derives
/// it from the same deposit at the commit itself (`World::apply`,
/// AUTH-2.80), so handing it forward would be a second path to one state
/// change, and a signature that offers it invites exactly that.
///
/// **Precondition.** `world` must be the snapshot taken under the write
/// guard for this request — its key table is that snapshot's own slice; the
/// guard argument is that contract's cheap half.
///
/// **The actor** is narrowed to what the session's opening fixed (AUTH-3.16):
/// the key that established it and, beside it, the scope it declared
/// (AUTH-4.39; RES-63) — still no principal, so the forbidden ω check stays
/// unwritable here. `scope` is read at the head of slot (6) and nowhere
/// else.
///
/// `seat` *is* AUTH-3.21's seat carve's one input (AUTH-3.15; RES-195): the
/// blocked-prefix list header's second field, the board's binding-writing
/// account as issued — the header the handshake compares at step 4b — read
/// at slot (6) beside the claimant, by `forked_seat` alone. And
/// `allow_preview_keys` *is* the setting slot (4) reads (AUTH-1.44; the
/// `preview_key` refusal, AUTH-3.56; AUTH-3.15 as RES-206 amends it) — and
/// nothing else: the whole of [`crate::auth::AuthConfig`] is deliberately
/// out of reach — no configured origin, the local-trust flag, list entry or
/// node prefix can be read from here, because none of them is an argument —
/// and no address, content, cone, document or role rides in on either one.
///
/// # Errors
///
/// The refusal of the first check to fire, in this order:
/// `system_account_keyless` where the deposit names the system account
/// (`names_system_account`), ahead of the fold's verdict; slot (3), the
/// fold's own verdict ([`CredentialRefusal::Inert`]); slot (4),
/// `preview_key` then `undecodable_key`; slot (5), `too_many_enrolled`;
/// slot (6), `content_session` then `anchor_session_required`. Then, on a
/// claimed board, slot (7)'s `signed_session_required`, a claim's
/// `already_claimed`, and the record grade's refusals
/// (`record_grade_check`); on an unclaimed board, slot (8)'s
/// `claim_residue` for a claim and `claim_first` for an enrollment or a
/// retirement.
///
/// # Panics
///
/// Panics in a debug build where the classify answers `NotCredential`. The
/// `Ok` taken at the classify line is AUTH-3.19's defect arm —
/// `NotCredential` there is unreachable by construction (the classifier
/// that chose this path reads the same spans through the same
/// `addr_spans`). If reached, a debug build stops at this assert, ahead of
/// `AuthState::commit_tail`'s E4 assert; a release build passes the write
/// with no slot (4)–(8), and the caller runs the committed tail like any
/// other, where the engine's fold hook (AUTH-2.80) reads the same type slot
/// and folds nothing — so AUTH-3.19's "no fold feed" holds of the *outcome*
/// and not of the *call*.
pub fn precheck(
    lock: &LockWrite<'_>,
    world: &World,
    dep: &DepositSpans,
    signer: Option<&Fingerprint>,
    scope: Scope,
    seat: Option<&Address>,
    allow_preview_keys: bool,
) -> Result<RecordSig, CredentialRefusal> {
    let identity = world.identity();
    // The system account takes no credential deposit (SO-I2 (g)(iv),
    // SO-I4 (c)) — ahead of the fold's verdict and on both arms of the
    // board state, so it is the first thing said of such a deposit (P13) and
    // reachable from the wire: behind slot (3) the fold's own home pin would
    // answer it `not_genesis_registry` or `not_doc_one` first, and the
    // claimed arm's record grade and the pre-claim gate's genesis arm would
    // be reached by no wire sequence.
    if names_system_account(world, dep) {
        return Err(CredentialRefusal::SystemAccountKeyless);
    }
    // (3) — the classify preview's verdict (AUTH-2.57): the fold's own
    // order — kind, home account, publication, the per-kind arm.
    let verdict = identity.classify(&IDENTITY_TYPES, world, &dep.deposit());
    let effect = match verdict {
        Verdict::NotCredential => {
            debug_assert!(false, "classify answered NotCredential on a classified deposit");
            return Ok(RecordSig::Unjudged);
        }
        Verdict::Inert(i) => return Err(CredentialRefusal::Inert(i)),
        Verdict::Honored(e) => e,
    };
    // (4) — two tokens in this order (AUTH-3.44 as RES-206 amends it), over
    // one set of keys: every enrolment record's, `Genesis` inside (the cap's
    // genesis exemption is slot (5)'s and is not inherited here: a
    // genesis-planted key is as much a key), none for a retirement or a
    // claim. Exhaustive, so a new `Effect` decides here whether it carries
    // keys.
    let enrolling: &[Enrolled] = match &effect {
        Effect::Enroll { added, .. } => added,
        Effect::Genesis { keys, .. } => keys,
        Effect::Retire { .. } | Effect::Claim { .. } => &[],
    };
    // First `preview_key`: an enrolment record naming any key of the preview
    // row, tag 3 (`fndsa512-preview-ed25519`), unless the daemon's setting
    // allows it (AUTH-1.44). The test reads each key entry's `alg` and
    // decodes nothing, so a preview key that also fails to decode is told this
    // fault first — the one the same act clears, a key made with a released
    // client (AUTH-3.46). Tag-3 verification stays compiled in (the
    // frozen-tag rule) and the fold admits the row as syntax; this refuses
    // enrollment alone. Unbounded over the record's key entries: a token
    // compare per key entry, and the record is the read's cap's (AUTH-2.43).
    if !allow_preview_keys
        && enrolling.iter().any(|e| e.key.alg() == ALG_FNDSA512_PREVIEW_ED25519)
    {
        return Err(CredentialRefusal::PreviewKey);
    }
    // Then `undecodable_key`: a valid-hex key any half of which does not
    // decode — the Ed25519 half's point and the post-quantum half (the
    // FN-DSA header byte among that half's checks) — can never sign; the
    // fold accepts syntax, the daemon extends the courtesy. The decodes are
    // the very two `skep_signature::verify` runs before its arithmetic
    // (`skep_signature::key_decodes` calls them), so the courtesy cannot
    // disagree with the verify about what decodes. It is bounded by
    // [`MAX_DECODED_KEYS`] — the discipline [`crate::codec`]'s `room`
    // states, applied to the one slot whose input this module cannot cap.
    //
    // Consequence: a record that is both over-cap and carries an
    // undecodable key past [`MAX_DECODED_KEYS`] answers `too_many_enrolled`
    // where the slot order alone would say `undecodable_key`. The boundary
    // is the scan's and not slot (5)'s: the scan reaches one key past the
    // cap slot (5) applies, so an undecodable key *at* that one-past
    // position is still seen and still answers `undecodable_key`. It is
    // refused either way, permanently, in the same vocabulary and by the
    // same function; what changes is which of two true things it is told.
    if !enrolling.iter().take(MAX_DECODED_KEYS).all(|e| skep_signature::key_decodes(&e.key)) {
        return Err(CredentialRefusal::UndecodableKey);
    }
    // (5) — the enrolled-set cap (RES-57): Enroll arm only, Genesis exempt
    // from the set's cap.
    if let Effect::Enroll { account, added } = &effect {
        if identity.key_set(account).enrolled().count() + added.len() > MAX_ENROLLED_KEYS {
            return Err(CredentialRefusal::TooManyEnrolled);
        }
    }
    // (5, second arm) — the seeding hand's own record ([`MAX_GENESIS_KEYS`]):
    // a different quantity from the set's cap, and the one a signed
    // handshake attempt walks. Refused in the same vocabulary, which is
    // honest for it and adds no wire code.
    if let Effect::Genesis { keys, .. } = &effect {
        if keys.len() > MAX_GENESIS_KEYS {
            return Err(CredentialRefusal::TooManyEnrolled);
        }
    }
    // (6) — two tokens, in this order (AUTH-3.44; RES-63). The head is
    // `content_session`: a content-scoped session deposits no credential —
    // every deposit the dispatch routes here, whatever key opened the
    // session and whether or not the act is an anchor act, so an anchor
    // key's content session is refused here and never reaches the gate
    // below. Behind slots (3)–(5): a content session's retry of an act
    // another session committed still answers the head's preview token.
    // The scope's one read (AUTH-4.39).
    if scope == Scope::Content {
        return Err(CredentialRefusal::ContentSession);
    }
    // (6) — the anchor gate (AUTH-3.20–3.23): an anchor retirement or a
    // post-genesis anchor-flagged enrollment needs a session an anchor of
    // that account established; a bare session never satisfies it; the
    // record is refused whole. Genesis is exempt (the seeding hand records
    // the initial set, flags included) — except at a handoff (AUTH-3.21),
    // which [`handoff_giver`] tells by address: there the gate reads the
    // set that opens the account, the giver's, and only where that set
    // holds an anchor — an anchorless giver's handoff stays device-grade
    // (AUTH-5.16's standing price).
    //
    // The account whose anchors grade this act, answered from two different
    // places: a retirement's and an enrollment's own account, and — at a
    // handoff — the giver, which is never the genesis's subject. "Subject" is
    // deliberately unspent on it: the word is live in two senses in this
    // subsystem — the account whose set is *consulted*
    // ([`crate::auth::session::key_subject`], AUTH-4.30 (i)) and the
    // account being *acted on* ([`handoff_giver`]'s own parameter) — and the
    // Genesis arm holds both in one expression, where only the first would
    // be true of this value.
    let anchor_account = match &effect {
        Effect::Retire { account, removed } => {
            let set = identity.key_set(account);
            removed.iter().any(|fp| set.is_anchor(fp)).then(|| account.clone())
        }
        Effect::Enroll { account, added } => {
            added.iter().any(|e| e.anchor).then(|| account.clone())
        }
        Effect::Genesis { account, .. } => handoff_giver(identity, seat, account)
            .filter(|giver| identity.key_set(giver).enrolled().any(|(_, e)| e.anchor)),
        Effect::Claim { .. } => None,
    };
    // The grade of the act (AUTH-3.20–3.22), read here and nowhere else: the
    // gate's own input, and the record grade's below — an anchor-grade act
    // admits an anchor's `sig` alone.
    let anchor_grade = anchor_account.is_some();
    if let Some(anchor_account) = anchor_account {
        let set = identity.key_set(&anchor_account);
        if !signer.is_some_and(|fp| set.is_anchor(fp)) {
            return Err(CredentialRefusal::AnchorSessionRequired);
        }
    }
    // (7)/(8) — the claim-disjoint board-state slots.
    let claimed = identity.claimant().is_some();
    if claimed {
        // (7) — arm-blind: Genesis is not exempt here; a bare genesis
        // plant on a claimed board dies at this slot.
        if signer.is_none() {
            return Err(CredentialRefusal::SignedSessionRequired);
        }
        // (7), the record grade (signed ops, 2a; the design record §4.5 (4)):
        // above the claim, the record's own `sig` — verified at this, its
        // `make_link` (signed-ops D26), under the set that opens its home, at
        // the grade the act needs; a record carrying none is refused. The
        // kind is the fold's verdict's — the link's type slot as the fold
        // parsed it at slot (3), which is the record-deposit set's answer,
        // that set being the fold's kinds (`record_deposit_kind`'s card) —
        // narrowed to the two kinds that carry a record: the fold honors no
        // claim on a claimed board (AUTH I5/I6 — a second claim is
        // `already_claimed` at slot (3)), so the claim arm has no population,
        // and were it ever reached the fold's own verdict is the one true
        // answer — never `attestation_required`, an act a record with no
        // payload cannot take (AUTH-2.48).
        let kind = match &effect {
            Effect::Genesis { .. } | Effect::Enroll { .. } => RecordKind::Enroll,
            Effect::Retire { .. } => RecordKind::Retire,
            Effect::Claim { .. } => return Err(CredentialRefusal::Inert(Inert::AlreadyClaimed)),
        };
        record_grade_check(world, dep, kind, anchor_grade)?;
        Ok(RecordSig::Verified)
    } else {
        // (8) — the pre-claim admission gate's deposit cell, evaluated on
        // the slot-(3) preview: only the ceremony's own deposits pass — and
        // the claim passes only where its *own* admission admits it
        // (PUB-6.63's residue test, [`claim_residue_refusal`]): behind the
        // fold's verdict, ahead of the store, so a refused claim commits
        // nothing and the board stays unclaimed. The ceremony's genesis arm
        // admits no genesis whose subject or home is the system account —
        // refused ahead of slot (3), above: the one pre-claim plant
        // `claim_residue` cannot count, the account sitting at the genesis
        // floor under `1.1`.
        match &effect {
            Effect::Genesis { .. } => {}
            Effect::Claim { account } => {
                if let Some(r) = claim_residue_refusal(lock, world, account) {
                    return Err(r);
                }
            }
            _ => return Err(CredentialRefusal::ClaimFirst),
        }
        Ok(RecordSig::Unjudged)
    }
}

/// Returns whether the deposit names the system account (PUB-6.65).
///
/// The system account holds no key (signed ops; SO-I2 (g)(iv); SO-I4 (c)):
/// `true` iff the deposit's subject — the enrolled principal, the one
/// address the link's `to` slot names (the same read the fold makes of it,
/// [`single_address`]; a claim's `to` is empty and names none) — or the
/// owner of its home by ω (a read of Π) is the system account `1.1.0.1`.
/// Read at the head of [`precheck`], ahead of the fold's verdict and on
/// both arms of the board state, so no key is ever enrolled in that account:
/// no credential's link comes in but by this sequence, a publication or a
/// landing that carries one being refused, and the claimed board's record
/// grade and the unclaimed board's genesis arm stand behind this test. A3's
/// exemption of the head writer's own writes keys on the same account and
/// this test leaves it alone: those are no credential deposits.
fn names_system_account(world: &World, dep: &DepositSpans) -> bool {
    let system = system_account();
    single_address(&dep.to).as_ref() == Some(&system)
        || world.m3().effective_owner_prefix(&dep.home) == Some(&system)
}

/// The record grade's own kind (SO-I7).
///
/// It is one of the two kinds whose record carries a `sig` — enroll (a
/// genesis's or a holder's enrolment, both an `Enrollment` record) and
/// retire (a `Fingerprint` record). A claim carries no record (AUTH-2.48)
/// and reaches no claimed board's record grade, so it is *unrepresentable*
/// here rather than asserted away: a `Claim` arm, and an
/// `attestation_required` answered for one, cannot be written. The
/// disavowal's kind joins at its RES; the registry's kinds are their own
/// sequence's (`policy/registry.rs`), whose trial is [`verify_record_sig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordKind {
    Enroll,
    Retire,
}

/// Runs the record grade's check (signed ops, 2a; signed-ops D26; AUTH-2.94).
///
/// It is the design record §4.5 (4) and its table clauses (a)–(c) — a
/// write-path check, never a fold input: above the claim on a claimed
/// board, a credential record the fold would honor carries its own `sig`,
/// verified here, at the deposit's `make_link` — the position the fold
/// honors and the record's `sig` covers, its atom's `insert` having taken no
/// entry check (signed-ops D26).
///
/// The check reads the fold's key table — no second table at the daemon —
/// on the equality this very check establishes above the claim: every
/// record the fold honors there passed it at this daemon's own write path,
/// so the fold's table and a verifier's filtered table hold one record set.
/// A record *lifted* into a stranger's doc 1 fails at step 6 (at step 5
/// where the stranger's opening set holds no candidate): the frame names
/// *that* home and its account, and the `sig` was made over another's. At
/// or below the claim nothing runs here (A5): the ceremony's own records go
/// unjudged, `sig` or not, and this function is reached only from the
/// claimed arm.
///
/// **Precondition.** `world` must be the snapshot taken under the write
/// guard for this request, as `precheck`'s is; `dep` the deposit slot (3)
/// classified `Honored`, and `kind` its kind.
///
/// # Errors
///
/// In order:
///
/// 1. The record value — the atom's bytes off the link's `from`, the one
///    pinned read ([`record_bytes`]), parsed ([`parse_record_value`]) by the
///    kind the fold's verdict names for the link's type — the record-deposit
///    set's answer, that set being the fold's kinds, narrowed to the two that
///    carry a record ([`RecordKind`]; a claim is unrepresentable here): the
///    entries and the `sig` as it stands. The fold read and parsed these same
///    bytes at slot (3), so a failure here is unreachable and is answered
///    fail-closed, as a record no `sig` can be read off.
/// 2. No `sig` → `attestation_required` (§4.5 (4): "refuse a body that
///    carries no `sig` at all"). Above the claim a sig-less atom that is a
///    record of its declared kind is refused at its `insert`,
///    `record_sig_required`, permanent, and lands nowhere
///    (`policy/attestation.rs`'s step 2). So the atoms this reaches came in
///    another way: below the claim, declared under a kind they are no record
///    of, among a publication's words, or past the check by the operator's
///    hand. The class `Reorder`, the act that exists being a new
///    record composed with its `sig`, inserted and linked.
///
/// Steps 3 to 6 are [`verify_record_sig`], the trial the registry arm calls
/// too (`policy/registry.rs`), so the two grades verify one way:
///
/// 3. The blob — the `sig` is the hybrid blob in hex, no `alg` beside it,
///    parsed by the one parse both doors share ([`HybridBlob::parse_hex`],
///    skep-identity's, case-free) into a width-validated blob that names no
///    row (SO-I6 (i)): row identity comes from each candidate key alone at
///    step 6, and where two rows share a width both rows' keys enter the
///    trial; hex of no row's width is `attestation_invalid:malformed`,
///    permanent.
/// 4. The frame — the `record` grammar over the link and the atom
///    ([`entry::compose_record`]): `H.1`'s pair (none →
///    `board_unavailable`), the home's account (ω over the home, the fold's
///    own H) and the home, the link's type and target addresses read off the
///    deposit's slots as a mirror reads them off the stored link, the
///    `replaces` and lineage rows empty, and the sig-less projection
///    `canonical_record(entries, None)`. The home's account and the type
///    address are both read, ahead of step 3, off what slot (3) established
///    — the fold's classify found the home an owner, and its `kind_of` read
///    the type slot as the one span `single_address` reads — so an absence
///    is a premise broken, answered fail-closed and asserted: a home with no
///    owner `attestation_invalid:not_enrolled_at_position`, a type slot that
///    reads as no address `attestation_invalid:signature`.
/// 5. The candidates (clause (a), at which state clause (b)): the enrolled
///    keys of the set that opens the home's account — [`opening_account`]'s
///    walk, the one `key_subject` takes: the home's own set where it is not
///    empty, else the nearest keyed account above (a hire's genesis is homed
///    in `X.1`'s doc 1, and `X.1` holds no set of its own) — as of this base,
///    the snapshot under the write guard, the deposit's own effects not yet
///    posted (a rotation's retire-old is signed by the key it retires);
///    filtered to the grade the act needs (AUTH-3.20–3.22): where the act is
///    anchor-grade — slot (6)'s own reading, `anchor_grade` — the anchors
///    among them alone; and of those, the keys whose row's blob is the
///    blob's width. None → `attestation_invalid:not_enrolled_at_position`,
///    permanent.
/// 6. The trial — each candidate, the frame under *its* row's token as
///    `alg`, both halves ([`skep_signature::verify`]); any verifying admits,
///    none → `attestation_invalid:signature`, permanent.
///
/// # Panics
///
/// Panics in a debug build where a premise slot (3) established is broken:
/// the record value reads as no record (step 1), the home has no owner or
/// the type slot reads as no address (step 4).
fn record_grade_check(
    world: &World,
    dep: &DepositSpans,
    kind: RecordKind,
    anchor_grade: bool,
) -> Result<(), CredentialRefusal> {
    let invalid = CredentialRefusal::AttestationInvalid;
    // 1 — the record value, by the kind's parse.
    let value = match kind {
        RecordKind::Enroll => record_value::<Enrollment>(world, dep),
        RecordKind::Retire => record_value::<Fingerprint>(world, dep),
    };
    let Some((canonical, sig)) = value else {
        debug_assert!(
            false,
            "the record grade read no record value for a {kind:?} deposit slot (3) honored: an \
             enrollment's or retirement's bytes the fold just parsed cannot fail to parse here"
        );
        return Err(CredentialRefusal::AttestationRequired);
    };
    // 2 — no `sig` at all: the fence for an atom that met no gate of the
    // insert's, as one that a publication brought among its words.
    let Some(sig) = sig else {
        return Err(CredentialRefusal::AttestationRequired);
    };
    // 3–6 — the trial, shared with the registry arm. The home's account is
    // ω's answer, the fold's own H (slot (3) found one, so this is `Some`),
    // borrowed off the snapshot as every read here is; the slots are read as
    // a mirror reads a stored link's: one address each, the `to` slot empty
    // at a targetless kind. The type slot is the one `kind_of` read at
    // slot (3) — one span, a type's own subtree — so it reads as an address:
    // both premises of slot (3)'s verdict, answered fail-closed and asserted,
    // as step 1's is.
    let Some(home_account) = world.m3().effective_owner_prefix(&dep.home) else {
        debug_assert!(false, "slot (3) honored a deposit whose home has no owner");
        return Err(invalid(AttestFault::NotEnrolledAtPosition));
    };
    let Some(ty) = single_address(&dep.ty) else {
        debug_assert!(false, "slot (3) classified a type slot single_address cannot read");
        return Err(invalid(AttestFault::Signature));
    };
    let to = single_address(&dep.to);
    verify_record_sig(
        world,
        RecordTrial {
            home: &dep.home,
            home_account,
            ty: &ty,
            to: to.as_slice(),
            canonical: canonical.as_bytes(),
            sig: &sig,
            anchor_grade,
        },
    )
    .map_err(invalid)
}

/// The record grade's trial, its inputs by name.
///
/// They are what [`verify_record_sig`] takes: the deposit's home and the
/// home's account (ω over the home, the frame's `account`), the link's type
/// address and its target as stored (none at a targetless kind), the
/// sig-less canonical projection of the record (the frame's body-bytes
/// row), the record's `sig` as found, and whether the act is anchor-grade
/// (AUTH-3.20–3.22: the credential arm's slot (6) reading; false for a
/// registry record, no rule naming an anchor grade for one). By field, as
/// [`RecordRows`](skep_identity::RecordRows) takes the frame's rows: the two
/// arms that compose one name each input.
pub(super) struct RecordTrial<'a> {
    pub home: &'a Address,
    pub home_account: &'a Address,
    pub ty: &'a Address,
    pub to: &'a [Address],
    pub canonical: &'a [u8],
    pub sig: &'a str,
    pub anchor_grade: bool,
}

/// Runs the record grade's trial: steps 3 to 6 of [`record_grade_check`].
///
/// It is the one function the credential arm and the registry arm
/// (`policy/registry.rs`; the record grade for registry records, 2b) both
/// call, so the two grades verify one way: the blob, the frame, the
/// candidates, the trial.
///
/// # Errors
///
/// Each fault is the `attestation_invalid` cause the caller joins to its own
/// family's code: [`AttestFault::Malformed`] for a `sig` that is no hybrid
/// blob's hex, [`AttestFault::BoardUnavailable`] where the board has no
/// `H.1`, [`AttestFault::NotEnrolledAtPosition`] where no candidate key
/// stands, and [`AttestFault::Signature`] where none verifies.
pub(super) fn verify_record_sig(world: &World, trial: RecordTrial<'_>) -> Result<(), AttestFault> {
    // 3 — the blob, width-validated, naming no row.
    let blob = HybridBlob::parse_hex(trial.sig).ok_or(AttestFault::Malformed)?;
    let blob = blob.as_bytes();
    // 4 — the frame, every member but `alg`: the `record` grammar over the
    // link and the atom, `H.1`'s pair (none → `board_unavailable`), the
    // home's account and the home, the type and target as stored, the
    // `replaces` and lineage rows empty, the sig-less projection.
    let Some(frame) = entry::compose_record(
        world,
        trial.home_account,
        trial.home,
        trial.ty,
        trial.to,
        trial.canonical,
    ) else {
        return Err(AttestFault::BoardUnavailable);
    };
    // 5 — the candidates: the set that opens the home's account, at the
    // grade the act needs, of the blob's row — off `world`'s own key table.
    let identity = world.identity();
    let opening = opening_account(identity, trial.home_account);
    let candidates: Vec<&PublicKey> = identity
        .key_set(&opening)
        .enrolled()
        .filter(|(_, e)| !trial.anchor_grade || e.anchor)
        .map(|(_, e)| &e.key)
        .filter(|key| key.sig_alg_row().sig_len() == blob.len())
        .collect();
    if candidates.is_empty() {
        return Err(AttestFault::NotEnrolledAtPosition);
    }
    // 6 — the trial, the frame under each candidate's own token.
    if candidates.iter().any(|key| {
        let bytes = frame.to_bytes(key.alg());
        skep_signature::verify(key.sig_alg_row().tag, key, &bytes, blob).is_ok()
    }) {
        Ok(())
    } else {
        Err(AttestFault::Signature)
    }
}

/// Returns the record value a deposit's atom carries, for the record grade.
///
/// It is the sig-less canonical projection and the `sig` as it stands —
/// read by the one pinned read over the world as the fold's ctx (the
/// engine's `FoldCtx for World`) and parsed by the kind `T` names, as the
/// fold reads and parses it (`None` where either refuses, which the fold's
/// own verdict at slot (3) makes unreachable).
fn record_value<T: RecordEntry>(world: &World, dep: &DepositSpans) -> Option<(String, Option<String>)> {
    let bytes = record_bytes(world, &dep.home, &dep.from).ok()?;
    let value = parse_record_value::<T>(&bytes).ok()?;
    Some((value.sigless_canonical_record(), value.sig))
}

/// Answers AUTH-3.21's address test: the giver of a handoff genesis, or `None`.
///
/// It is what slot (6) tells of one previewed `Honored(Genesis)` by address,
/// the one fact the precheck holds (one authority, AUTH-2.109): `Some(S)`
/// iff the genesis is a handoff, `S` the giver — the account whose set opens
/// `subject` and so grades the act; `None` for every genesis the gate is
/// silent on. No document is read and no cone: `has_documents` stays
/// mint-first's.
///
/// The rule's one sentence (RES-175): *a genesis is measured at the nearest
/// keyed account above its address: beneath that account's agent space it
/// is a hire's, beneath an agent it is a spawn's, into a direct child of a
/// forked lineage's seat it is an admission's — each device-grade —
/// anywhere else beneath a party's keys it is that party's handoff, and a
/// top-level account's own genesis enters no cone.* Arm by arm:
///
/// * `S` is the walk's terminus ([`keyed_above`] — AUTH-4.30 (i)'s walk, the
///   one `key_subject` takes), read once and at no keyed account further up
///   the chain (RES-172); where no keyed account stands above `subject` the
///   genesis lies in no cone — a bootstrap-tier account's own, the invite's,
///   an org door's top-level mint, a never-keyed chain's;
/// * a hire (AUTH-5.58 step 4) lands beneath `S`'s agent space — a child of
///   its first sub-account `inc(S, 1)`, the rule's own words, and never a
///   deeper address: beneath an unseeded agent's slot nothing is a hire;
/// * a spawn (AUTH-5.63) lands beneath an agent: `S` itself stands at
///   `inc(inc(P, 1), n)` beneath *its own* nearest keyed ancestor `P`, and a
///   keyed account at any other position is no agent — so a handed-off
///   account standing elsewhere never reads as one. `P` is read to place `S`,
///   never to grade the act;
/// * an admission (RES-175's seat carve) lands in a direct child of the
///   board's binding-writing account where that account is not the claimant
///   ([`forked_seat`]) — the seat's own first sub-account, `inc(seat, 1)`
///   itself, is no admission and stays a handoff;
/// * any other genesis into a by-reference descendant of `S` — `S`'s own
///   first sub-account `inc(S, 1)`, the agents' home, included; `S` a
///   person's account, an org root's or a node account's alike, the address
///   read and never the role — is `S`'s handoff.
///
/// The caller grades a handoff at `S`'s set: anchor-grade wherever that set
/// holds an anchor, device-grade where it holds none.
fn handoff_giver(
    identity: &IdentityState,
    seat: Option<&Address>,
    subject: &Address,
) -> Option<Address> {
    let giver = keyed_above(identity, subject)?;
    let subject_parent = parent(subject);
    let first_sub_account = |of: &Address| checked_inc(of, 1).ok();
    // The hire's: a child of the giver's first sub-account, its agent space.
    if subject_parent == first_sub_account(&giver) {
        return None;
    }
    // The spawn's: the giver is itself an agent.
    let giver_is_agent = keyed_above(identity, &giver)
        .is_some_and(|holder| parent(&giver) == first_sub_account(&holder));
    if giver_is_agent {
        return None;
    }
    // The admission's: a direct child of a forked lineage's seat, the seat's
    // own first sub-account apart.
    if let Some(seat) = forked_seat(seat, identity) {
        if subject_parent.as_ref() == Some(seat)
            && first_sub_account(seat).as_ref() != Some(subject)
        {
            return None;
        }
    }
    Some(giver)
}

/// Returns a forked lineage's seat (AUTH-3.15, AUTH-3.21; RES-175, RES-195).
///
/// This is the seat carve's comparison: the seat of a forked lineage — the
/// list header's second field, the board's binding-writing account
/// (AUTH-4.36 step 4b; REG-3.52), where it is *not* the claimant. `None` —
/// the carve silent — where the header omits the field (the claimant is
/// then the binding-writing account) or names the claimant: on every
/// unforked lineage the two are one account, so the carve reaches no
/// notebook and no unforked org board.
///
/// `seat` is the field as issued
/// ([`crate::auth::BlockedPrefixes::header`]), never as the install resolved
/// its comparand (b): that one is live only where the operator is off-board,
/// which is the block's question and not the carve's. It arrives as an
/// argument rather than as a config this reads for itself, so the whole of
/// [`crate::auth::AuthConfig`] — every configured origin, flag, list entry
/// and the node prefix — is out of reach of this gate by construction.
/// Compared against `identity.claimant()`: the daemon derives nothing and
/// reads no record for it.
///
/// Silent on an unclaimed board too: there is no claimant for the field to
/// differ from and no lineage to have forked. The rule does not speak to the
/// cell, and the carve only ever *widens* — so where its comparison has no
/// referent the gate keeps its grade.
fn forked_seat<'a>(seat: Option<&'a Address>, identity: &IdentityState) -> Option<&'a Address> {
    let claimant = identity.claimant()?;
    let seat = seat?;
    (claimant != seat).then_some(seat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::policy::addr_of;

    /// Checks the seat carve's silence wherever its comparison has no referent.
    ///
    /// It is silent with no header field, and — the cell the rule does not
    /// speak to — on an unclaimed board, whose header can differ from no
    /// claimant. The claimed cells (the field naming the claimant; naming
    /// another account) are `auth_wire`'s, over the wire.
    #[test]
    fn the_seat_carve_is_silent_with_no_header_and_on_an_unclaimed_board() {
        let unclaimed = IdentityState::genesis();
        assert_eq!(forked_seat(None, &unclaimed), None, "the header omits the field");
        let seat = addr_of(&[1, 0, 7]);
        assert_eq!(
            forked_seat(Some(&seat), &unclaimed),
            None,
            "no claimant for the field to differ from"
        );
    }

    /// Checks that `op_shape_refusal`'s precondition is monitored.
    ///
    /// Its arms read no type slot, so on an op the credential route never
    /// sends it — a grant-typed `emit`, which its arm would refuse
    /// unconditionally — it would answer a refusal no rule gives, and a debug
    /// build stops instead. The route is the one place the premise is
    /// discharged; this pins that it is loud.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "op_shape_refusal's precondition")]
    fn op_shape_refusal_stops_on_an_op_the_credential_route_never_sends() {
        let doc = addr_of(&[1, 0, 1, 0, 1]);
        let grant_type = addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 90]);
        let grant_emit = Op::Emit {
            home: doc.clone(),
            ty: skep_links::enc([&grant_type]),
            from: doc,
            to: Vec::new(),
        };
        let _ = op_shape_refusal(&grant_emit);
    }

    /// Checks the record grade's answer on a claimed board with no `H.1`.
    ///
    /// The answer is `attestation_invalid:board_unavailable` — `Reorder`, the
    /// board's state and never the record's (the record grade's step 4:
    /// `compose_record`'s one refusal, `board_term`'s states). The ceremony is
    /// run through M10 alone, so no head writer runs: the world is claimed and
    /// holds no `H.1`, and a retirement whose record carries a well-formed
    /// `sig` passes slots (3)–(6) and meets the record grade with no board
    /// term to compose over. The wire reaches this only through a first head
    /// the driver refused, which skepd's suites produce at the test seam
    /// `refuse_the_next_head_once`.
    #[test]
    fn a_claimed_board_with_no_h1_answers_the_record_grade_board_unavailable() {
        use serde_json::json;
        use skep_febe::{Codec, OperationSurface, Response};
        use skep_identity::{canonical_record, encode_enroll};
        use skep_kernel::{CheckpointPolicy, Durability, KernelConfig, SaltSource};
        use skep_namespace::PrincipalId;
        use skep_signature::{HybridSigner, TAG_MLDSA65_ED25519};

        use skep_engine::types::{t_claim, t_enroll, t_retire};

        use crate::auth::CredentialLock;
        use crate::codec::JsonCodec;
        use crate::commits::board_term;

        let engine = skep_engine::Engine::open(KernelConfig {
            durability: Durability::InMemory,
            checkpoint: CheckpointPolicy::Manual,
            salt: SaltSource::Seeded(0),
        })
        .expect("in-memory genesis cannot fail");
        let febe = OperationSurface::new(Box::new(engine.stores()), std::num::NonZeroUsize::MIN);
        let ty = |t: &Address| t.tumbler().to_string();
        let key = |n: u8| {
            let signer = HybridSigner::from_seed(TAG_MLDSA65_ED25519, &[n; 32]).expect("tag 1");
            signer.public_key().clone()
        };
        let (anchor, device) = (key(1), key(2));
        let exec = |sid, frame: serde_json::Value| -> String {
            let req = JsonCodec
                .parse(frame.to_string().as_bytes())
                .unwrap_or_else(|e| panic!("{frame}: {:?}", e.detail));
            match febe.execute(sid, req) {
                Response::AckAddr { addr, .. } => addr.tumbler().to_string(),
                other => panic!("{frame}: {}", String::from_utf8_lossy(&JsonCodec.marshal(&other))),
            }
        };
        // The ceremony, through M10: the account, its doc 1, the genesis, the
        // claim.
        let delegate = json!({"op": "delegate", "new_prefix": "1.0.1", "new_id": 900});
        exec(febe.bootstrap_session(), delegate);
        let sid = febe.open_session(PrincipalId(900));
        let doc1 = exec(sid, json!({"op": "create_new_document", "account": "1.0.1"}));
        let atom = |ordinal: u64, text: String, t: &Address| {
            json!({"op": "insert", "doc": doc1,
                   "at": {"subspace": "1", "ordinal": ordinal.to_string()},
                   "values": [{"atom": text}], "deposit": ty(t),
                   "as_of": febe.log_position().0})
        };
        let link = |from: &str, to: &[&str], t: &Address| {
            json!({"op": "make_link", "home": doc1, "from": {"addrs": [from]},
                   "to": {"addrs": to}, "ty": {"addrs": [ty(t)]}})
        };
        let genesis = encode_enroll(&[
            Enrollment::new(anchor, true, None).expect("no label"),
            Enrollment::new(device.clone(), false, None).expect("no label"),
        ]);
        let genesis_atom = exec(sid, atom(1, genesis, t_enroll()));
        exec(sid, link(&genesis_atom, &["1.0.1"], t_enroll()));
        exec(sid, link("1.0.1", &[], t_claim()));
        // A retirement of the device key, its record carrying a tag-1-width
        // `sig`.
        let retire = canonical_record(&[Fingerprint::of(&device)], Some(&"ab".repeat(3373)));
        let retire_atom = exec(sid, atom(2, retire, t_retire()));
        let op = JsonCodec
            .parse(link(&retire_atom, &["1.0.1"], t_retire()).to_string().as_bytes())
            .unwrap_or_else(|e| panic!("{:?}", e.detail))
            .op;
        let dep = DepositSpans::of(&op).expect("an address-form make_link");

        let snap = engine.kernel().snapshot();
        let world = snap.world();
        assert!(board_term(world).is_none(), "the premise: no head writer ran, so no H.1");
        // The slice the World carries, stepped at each of the ceremony's
        // deposits by the engine's own fold hook.
        assert!(
            world.identity().claimant().is_some(),
            "the premise: the ceremony claimed the board"
        );
        let lock = CredentialLock::new();
        assert_eq!(
            precheck(
                &lock.write(),
                world,
                &dep,
                Some(&Fingerprint::of(&device)),
                Scope::Full,
                None,
                false
            ),
            Err(CredentialRefusal::AttestationInvalid(AttestFault::BoardUnavailable)),
            "no board term to compose the record frame over: the state's REORDER cause"
        );
    }
}
