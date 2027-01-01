//! The registry sequence's producers: the record grade for registry records.
//!
//! Its parts (signed ops, 2b; REG-1.86 (e); SO-I4, SO-I2) are the
//! registry's record-deposit kinds ([`RegistryKind`],
//! [`registry_deposit_kind`]) — the binding, the endpoint and the
//! registration kind's six deposit-carrying rows (REG-1.23), and beside them
//! the owner's line past the check for secrets, which is no record of the
//! registry's and is judged as an endpoint is (PUB-2915) — the route of
//! their links ([`deposits_registry_link`], the credential route's sibling,
//! the two sets disjoint by construction), the sequence's ordered admission
//! ([`registry_admission`]) and its refusal vocabulary ([`RegistryRefusal`])
//! — and, beside them, the seeding check as the genesis hand runs it
//! ([`genesis_seeding_check`]), over the parent's whole domain as this
//! daemon alone can see it.
//!
//! A registry record is two positions (signed-ops D26): the atom's
//! `insert`, exempt from the entry check where it parses as a record of its
//! declared kind, carries its `sig` and lands in a doc 1
//! (`policy/attestation.rs`'s `declared_record_atom`, widened to these
//! kinds), and its `make_link`, routed here, where the record's own `sig` is
//! verified under the set that opens its home — the claimant's for a binding
//! in the registrar's doc 1, the node account's own for an endpoint in its
//! doc 1, the writing hand's own for a request, an answer or a vouch in its
//! doc 1, as the owner of an account does for a line in theirs — and the link
//! commits with its marker slot empty by route
//! (REG-1.86 (e): "at both of the deposit's positions"). `replaces` rides
//! *inside* the signed body where a kind carries one (REG-1.86 (g)) and no
//! `replaces` link is written by any: the link's own `replaces` member is a
//! form fault.
//!
//! The sequence does for each registration row what it does for a binding
//! (REG-1.23): the home is a doc 1, the body's `type` agrees with the slot,
//! the body is canonical and under its row's cap, and the `sig` verifies
//! under the set that opens the home's account. What differs is the `to`
//! and one check more. A request's and a vouch's `to` is the board's own
//! binding-writing account — this board's claimant, as the registrar's gate
//! reads it (`plain.rs`'s `registrar_refusal`) — and an answer's is one
//! address, of which the board checks no more: whether it names a request
//! is the reader's (REG-4.78, REG-4.81, REG-4.185). And of a request the
//! board checks that the row its link is typed is the row its signed
//! `shape` names (REG-4.104), since a link's type is the writing hand's and
//! the applicant's signature does not cover it. The registration's approval
//! link, a link alone, is no kind here: it deposits no atom and takes the
//! plain path at the entry grade. Whether a request's home is an admitted
//! one, and the shape guard ahead of its bytes, stay the console's
//! (REG-4.78).

use skep_address::{Address, Span};
use skep_engine::types::{t_allow_line, t_binding, t_endpoint};
use skep_febe::{Disposition, Op};
use skep_identity::{record_bytes, single_address, Fingerprint, HasIdentity, Inert, PayloadError};
use skep_links::SlotArg;
use skep_namespace::HasM3;
use skep_registry::{BodyKind, RegistrationKind, SeedingRefusal};

use super::credential::{verify_record_sig, RecordTrial};
use super::{addr_spans, homed_in_doc_one, AttestFault, CredentialRefusal};
use crate::auth::LockRead;
use skep_engine::World;

/// The registry's record-deposit kinds: the binding, the endpoint and the
/// registration's deposit-carrying rows.
///
/// They are the kinds whose body the daemon parses and whose record carries
/// a `sig` (REG-1.23): REG-1.14's first two, and the six rows a
/// registration's records ride — a request's two kinds, the three answers
/// and the vouch — each a member of the insert door's deposit class. The
/// five other body-bearing rows and the link-alone rows answer no kind
/// here, nor do the rows that carry no deposit — the bare ordinals of the
/// kinds that read more than one way and the registration's parent rows
/// `request` and `reply`: a declared `insert` under one of them into a
/// published document is refused `published_target` at M5's door, as a
/// declaration under any type outside the deposit class is, and a bare
/// `make_link` typed one — the registration's approval among them — is an
/// ordinary link write on the plain path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RegistryKind {
    /// The binding.
    Binding,
    /// The endpoint.
    Endpoint,
    /// A deposit-carrying row of the registration kind.
    Registration(RegistrationKind),
    /// The owner's line past the check for secrets: no kind of the registry's,
    /// and a member here because its record is judged by this sequence. A kind
    /// the insert door takes and no set holds would be let in on its entry's
    /// signature, its own `sig` unread.
    AllowLine,
}

impl RegistryKind {
    /// Parses the record `bytes` spell under this kind, the parse's own.
    ///
    /// # Errors
    ///
    /// The parser's refusal, its cause the one the daemon joins to
    /// `malformed_record`: the binding's and the endpoint's parse for those
    /// two, the registration's for its six, the owner's line's for it.
    pub(super) fn parse(self, bytes: &[u8]) -> Result<ParsedRecord, skep_registry::ParseRefusal> {
        match self {
            RegistryKind::Binding => {
                skep_registry::parse(BodyKind::Binding, bytes).map(ParsedRecord::Plain)
            }
            RegistryKind::Endpoint => {
                skep_registry::parse(BodyKind::Endpoint, bytes).map(ParsedRecord::Plain)
            }
            RegistryKind::Registration(kind) => {
                skep_registry::parse_registration(kind, bytes).map(ParsedRecord::Registration)
            }
            RegistryKind::AllowLine => {
                skep_registry::parse_allow_line(bytes).map(ParsedRecord::AllowLine)
            }
        }
    }
}

/// A registry record as its kind's parse answered it.
///
/// It is what the two readers of a registry record's bytes take: the entry
/// check's exemption of the record's atom reads whether it carries a `sig`,
/// and the registry sequence the `sig`, the sig-less projection it was made
/// over, and a request's signed `shape`.
pub(super) enum ParsedRecord {
    /// A binding or an endpoint.
    Plain(skep_registry::Record),
    /// A record of a registration row.
    Registration(skep_registry::RegistrationRecord),
    /// An owner's line.
    AllowLine(skep_registry::AllowLineRecord),
}

impl ParsedRecord {
    /// Returns the `sig` member, where the record carries one.
    pub(super) fn sig(&self) -> Option<&str> {
        match self {
            ParsedRecord::Plain(record) => record.sig.as_deref(),
            ParsedRecord::Registration(record) => record.sig.as_deref(),
            ParsedRecord::AllowLine(record) => record.sig.as_deref(),
        }
    }

    /// Returns the sig-less canonical projection the `sig` ranges over.
    fn canonical_sigless(&self) -> String {
        match self {
            ParsedRecord::Plain(record) => record.canonical_sigless(),
            ParsedRecord::Registration(record) => record.canonical_sigless(),
            ParsedRecord::AllowLine(record) => record.canonical_sigless(),
        }
    }

    /// Returns a request's signed `shape` member, for a request of either
    /// kind; `None` for every other record.
    fn shape(&self) -> Option<&str> {
        match self {
            ParsedRecord::Plain(_) | ParsedRecord::AllowLine(_) => None,
            ParsedRecord::Registration(record) => record.body.request().map(|r| r.shape),
        }
    }
}

/// Returns the registry's record-deposit kind that `ty` names, if any.
///
/// `Some(kind)` where `ty` — a type slot in M7's deposited form — names one
/// of the kinds by exact unit-subtree equality on the row's own address
/// (REG-1.21: a row is recognized at the type slot as a kind is, and the
/// precheck matches by unit-subtree equality, AUTH-2.22): one span, `Equal`
/// to the subtree of the row's own address, [`single_address`]'s reading —
/// the binding's, the endpoint's or the owner's line's bare ordinal, or a
/// registration row that carries a body, at whatever depth it sits
/// (`RegistrationKind::at`). A row
/// above one of those — the registration's kind row, its parent rows — a
/// row beneath one, and any other row answer `None`. Read by every arm that
/// tells a registry deposit apart: the entry check's exemption of the
/// record's atom, the pre-claim gate's refusal of a registry-kind deposit
/// into the system account, and the route of its link to the registry
/// sequence — stated once so the readers cannot part.
pub(super) fn registry_deposit_kind<'s>(
    ty: impl IntoIterator<Item = &'s Span>,
) -> Option<RegistryKind> {
    let named = single_address(ty)?;
    if named == *t_binding() {
        Some(RegistryKind::Binding)
    } else if named == *t_endpoint() {
        Some(RegistryKind::Endpoint)
    } else if named == *t_allow_line() {
        Some(RegistryKind::AllowLine)
    } else {
        RegistrationKind::at(&named).map(RegistryKind::Registration)
    }
}

/// Returns the registry kind a slot names, read in M7's own deposited form.
///
/// The address form is read through [`addr_spans`]; `Resolve` and `Spans`
/// answer `None`, since neither can name a commons row — a resolved slot
/// names content, and an I-span slot is held by M7's content clause to
/// content-subspace starts, under which no subspace-3 row has a span.
fn slotarg_kind(s: &SlotArg) -> Option<RegistryKind> {
    match s {
        SlotArg::Addrs(addrs) => registry_deposit_kind(&addr_spans(addrs)),
        SlotArg::Resolve(_) | SlotArg::Spans(_) => None,
    }
}

/// Returns whether `op` deposits a registry-typed link: the registry route.
///
/// It is [`super::deposits_credential_link`]'s sibling: the op's own type
/// slot, no world read, so the sequence is chosen before any lock is taken.
/// True for the three deposit-shaped ops whose type slot names a registry
/// kind; the sequence then refuses every shape but an address-form
/// `make_link` ([`RegistryRefusal::Form`]), as the credential sequence's
/// shape slots refuse theirs. Disjoint from the credential route by
/// construction: the two sets name different rows, and the credential route
/// is asked first. Exhaustive with no `_` arm, for the reason the credential
/// route's card gives: a new `Op` decides here whether it can carry a type
/// slot.
pub fn deposits_registry_link(op: &Op) -> bool {
    match op {
        Op::MakeLink { ty, .. } => slotarg_kind(ty).is_some(),
        Op::Emit { ty, .. } => registry_deposit_kind(ty).is_some(),
        Op::EditLink { successor, .. } => slotarg_kind(&successor.ty).is_some(),
        Op::CreateNewDocument { .. }
        | Op::Delegate { .. }
        | Op::RegisterNode { .. }
        | Op::Fork { .. }
        | Op::CreateWellKnownDocument { .. }
        | Op::NextAccountPrefix { .. }
        | Op::PrincipalPrefix { .. }
        | Op::EffectiveOwner { .. }
        | Op::PublishCost { .. }
        | Op::UniversalGrants
        | Op::IssuedGrants { .. }
        | Op::Insert { .. }
        | Op::Delete { .. }
        | Op::Copy { .. }
        | Op::Reinstate { .. }
        | Op::Rearrange { .. }
        | Op::SetArrangement { .. }
        | Op::Edit { .. }
        | Op::Version { .. }
        | Op::Stage { .. }
        | Op::Publish { .. }
        | Op::Nullify { .. }
        | Op::AssertSup { .. }
        | Op::ReadLink { .. }
        | Op::FollowLink { .. }
        | Op::RetrieveV { .. }
        | Op::RetrieveI { .. }
        | Op::ContentFrontier { .. }
        | Op::RetrieveDocVSpan { .. }
        | Op::RetrieveDocVSpanSet { .. }
        | Op::LineNumbers { .. }
        | Op::ShowOrigin { .. }
        | Op::ShowDeletions { .. }
        | Op::Compare { .. }
        | Op::FindDocsContaining { .. }
        | Op::Image { .. }
        | Op::FindLinksV { .. }
        | Op::FindLinksFtt { .. }
        | Op::CountV { .. }
        | Op::CountFtt { .. }
        | Op::WindowV { .. }
        | Op::WindowFtt { .. }
        | Op::CountVByHome { .. }
        | Op::FindLinksVHistory { .. }
        | Op::RetrieveEndsets { .. }
        | Op::Project { .. }
        | Op::DiscoverableFrom { .. }
        | Op::DeleteOrphans { .. }
        | Op::InClaims { .. }
        | Op::OutClaims { .. }
        | Op::DocMetadata { .. }
        | Op::EditionClaims { .. } => false,
    }
}

/// The registry sequence's refusal vocabulary.
///
/// Every one marshals as `code: registry_refused, detail: token(),
/// disposition: disposition()` (`codec/marshal.rs`'s
/// `registry_refused_reply`, through `registry_refused` in skepd's
/// `server/reply.rs`) — the credential family's shape under a code of its
/// own, so a client tells the two families apart; no token of the
/// credential family is renamed, the tokens this sequence shares with it
/// are spelled through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryRefusal {
    /// At or below the claim: token `claim_first`, the pre-claim gate's own.
    ///
    /// The only registry rows below the claim are the seeded pins (REG-1.32),
    /// and no registry record is deposited there.
    ClaimFirst,
    /// A bare session above the claim: token `signed_session_required`.
    ///
    /// A published write takes a signed session (RES-26), as the credential
    /// sequence's slot (7) demands of a credential deposit.
    SignedSessionRequired,
    /// The home pin: the link's home is no doc 1.
    ///
    /// A doc 1 is the one home a registry deposit can name (REG-2.18,
    /// REG-1.9), the credential path's own test (`homed_in_doc_one`). Token
    /// `not_doc_one`, the fold's own.
    NotDocOne,
    /// The form (REG-2.18 to REG-2.21, REG-2.23, REG-2.26).
    ///
    /// The deposit is no address-form `make_link`, or carries a `replaces`
    /// member (the member rides the signed body, REG-1.86 (g)), or its `from`
    /// names other than one atom in the home's own space, or its `to` names
    /// more than one address — or, for a binding, one that is no registered
    /// account on this board (REG-2.20; a targetless binding is the one
    /// spelling of "no account", REG-2.21), or, for an endpoint, any address
    /// at all (its carriage: a link from the atom, no target); for a
    /// registration request or a vouch, anything but the board's own
    /// binding-writing account (REG-4.78, REG-4.185); for an answer, no
    /// address at all (REG-4.81). And a request whose link is typed another
    /// row than its signed `shape` names (REG-4.104). Token `registry_form`,
    /// permanent.
    Form,
    /// The record value: the atom's bytes are no record of the slot's kind.
    ///
    /// The bytes are read under the canonical rule, the parser's cause
    /// joined. Token `malformed_record:<cause>`, permanent.
    MalformedRecord(skep_registry::ParseRefusal),
    /// No `sig` at all (§4.5 (4)).
    ///
    /// It is the credential's fence, which the insert's own gate narrows: a
    /// sig-less atom that parses as a record of its declared kind is refused
    /// at its `insert` above the claim, so an atom this reaches was inserted
    /// below the claim, declared under another kind, or placed past the
    /// check. Token `attestation_required`, `Reorder`.
    AttestationRequired,
    /// The trial's causes over the record's `sig`, each with its class.
    ///
    /// They are the credential record grade's own ([`AttestFault`]).
    AttestationInvalid(AttestFault),
}

impl RegistryRefusal {
    /// Returns the wire `detail` token.
    pub fn token(&self) -> String {
        match self {
            RegistryRefusal::ClaimFirst => CredentialRefusal::ClaimFirst.token(),
            RegistryRefusal::SignedSessionRequired => {
                CredentialRefusal::SignedSessionRequired.token()
            }
            RegistryRefusal::NotDocOne => Inert::NotDocOne.detail(),
            RegistryRefusal::Form => "registry_form".into(),
            RegistryRefusal::MalformedRecord(cause) => {
                format!("malformed_record:{}", cause.token())
            }
            RegistryRefusal::AttestationRequired => CredentialRefusal::AttestationRequired.token(),
            RegistryRefusal::AttestationInvalid(fault) => {
                CredentialRefusal::AttestationInvalid(*fault).token()
            }
        }
    }

    /// Returns the wire `disposition`.
    ///
    /// The attestation codes take their own classes, `Permanent` the rest.
    pub fn disposition(&self) -> Disposition {
        match self {
            RegistryRefusal::AttestationRequired => Disposition::Reorder,
            RegistryRefusal::AttestationInvalid(fault) => fault.disposition(),
            RegistryRefusal::ClaimFirst
            | RegistryRefusal::SignedSessionRequired
            | RegistryRefusal::NotDocOne
            | RegistryRefusal::Form
            | RegistryRefusal::MalformedRecord(_) => Disposition::Permanent,
        }
    }
}

/// The registry deposit the sequence reads off an address-form `make_link`.
///
/// It is borrowed from the op: the kind the type slot names, the home, the
/// `from` slot's spans (the record read's input, the one member built), the
/// one target or none, and the type address the frame names.
struct RegistryDeposit<'a> {
    kind: RegistryKind,
    home: &'a Address,
    from: Vec<Span>,
    to: Option<&'a Address>,
    ty: &'a Address,
}

/// Returns a routed op's home, for the home pin ahead of the form.
///
/// It is a `make_link`'s or an `emit`'s home, an `edit_link`'s successor
/// home.
fn home_of(op: &Op) -> Option<&Address> {
    match op {
        Op::MakeLink { home, .. } | Op::Emit { home, .. } => Some(home),
        Op::EditLink { d_s, .. } => Some(d_s),
        _ => None,
    }
}

/// Returns the deposit where `op` has the form's shape half, else `None`.
///
/// The shape is an address-form `make_link` with no `replaces` member,
/// `from` one address, `to` empty or one address, typed a registry kind —
/// one address, the row's own, so the frame names it.
fn deposit_of(op: &Op) -> Option<RegistryDeposit<'_>> {
    let Op::MakeLink { home, from, to, ty, replaces: None } = op else { return None };
    let (SlotArg::Addrs(from), SlotArg::Addrs(to), SlotArg::Addrs(ty)) = (from, to, ty) else {
        return None;
    };
    let kind = registry_deposit_kind(&addr_spans(ty))?;
    let [ty] = ty.as_slice() else { return None };
    let [_atom] = from.as_slice() else { return None };
    let to = match to.as_slice() {
        [] => None,
        [one] => Some(one),
        _ => return None,
    };
    Some(RegistryDeposit { kind, home, from: addr_spans(from), to, ty })
}

/// Runs the registry admission: the sequence's ordered producers.
///
/// They run under the serialization lock and the credential lock's read arm
/// (the key set is read and never stepped: no credential commits here), on
/// the snapshot taken under them.
///
/// **Precondition.** `world` must be the snapshot taken under the guards for
/// this request — its key table is that snapshot's own slice; the guard
/// argument is that contract's cheap half.
///
/// # Errors
///
/// In order:
///
/// 0. Above the claim only: on an unclaimed board `claim_first` (REG-1.32),
///    and from a bare session `signed_session_required` (RES-26).
/// 1. The home pin — the link's home is a doc 1 (`homed_in_doc_one`), else
///    `not_doc_one`.
/// 2. The form — an address-form `make_link` with no `replaces` member, its
///    `from` one atom (REG-2.23), its `to` empty or one address, and the
///    `to` the row's: a binding's a registered account on this board, M3's
///    seat read answering exactly it (REG-2.20) or none (REG-2.21); an
///    endpoint's and an owner's line's none (REG-2.26's carriage); a
///    registration request's and a vouch's the board's own binding-writing
///    account, this board's claimant, and no other (REG-4.78, REG-4.185); an
///    answer's one address
///    — the board checks that it is one and no more, whether it names a
///    request being the reader's (REG-4.81) — else `registry_form`.
/// 3. The record value — the atom's bytes off the link's `from`, the record
///    grade's one read ([`record_bytes`]), parsed by the kind the slot names
///    under the canonical rule and under that kind's cap; a refusal
///    `malformed_record:<cause>` — a `type` that is not the slot's row among
///    them. A `from` the read cannot walk — a position outside the home, an
///    unoccupied one — is the form's fault; bytes past the read's own cap
///    are the parser's.
/// 4. A request's shape — the row its link is typed is the row its signed
///    `shape` names, by the row's ordinal path (REG-4.104; REG-1.86 (c)),
///    else `registry_form`: a payload a transcribing hand typed another row
///    is refused here, ahead of every approval.
/// 5. No `sig` → `attestation_required`.
/// 6. The trial — the blob, the frame, the candidates and the trial, the
///    credential record grade's own steps (`verify_record_sig`), each fault
///    answered `attestation_invalid:<cause>`: the `record` frame over the
///    home's account (ω over the home), the home, the type address and the
///    target as stored, the `replaces` and lineage rows empty, the sig-less
///    canonical projection the parser's; the candidates the set that opens
///    the home's account, anchor grade false (no rule names an anchor grade
///    for a registry record). The system account's doc 1 refuses here —
///    `1.1.0.1` holds no key set, so
///    `attestation_invalid:not_enrolled_at_position` (SO-I2 (g)(iv)); a home
///    with no owner, a premise broken, answers the same, fail-closed.
///
/// # Panics
///
/// Panics in a debug build where the home the pin found as a doc 1 has no
/// owner, a premise broken (step 6).
pub fn registry_admission(
    _lock: &LockRead<'_>,
    world: &World,
    op: &Op,
    signer: Option<&Fingerprint>,
) -> Result<(), RegistryRefusal> {
    // 0 — above the claim, from a signed session.
    let Some(claimant) = world.identity().claimant() else {
        return Err(RegistryRefusal::ClaimFirst);
    };
    if signer.is_none() {
        return Err(RegistryRefusal::SignedSessionRequired);
    }
    // 1 — the home pin.
    let home = home_of(op).ok_or(RegistryRefusal::Form)?;
    if !homed_in_doc_one(world, home) {
        return Err(RegistryRefusal::NotDocOne);
    }
    // 2 — the form: the shape, then the target by kind.
    let dep = deposit_of(op).ok_or(RegistryRefusal::Form)?;
    let target_is_the_rows = match (dep.kind, dep.to) {
        (RegistryKind::Binding, None) => true,
        (RegistryKind::Binding, Some(account)) => {
            world.m3().account_seat(account).is_some_and(|(prefix, _)| prefix == account)
        }
        // An owner's line speaks of a value, which no address names.
        (RegistryKind::Endpoint | RegistryKind::AllowLine, to) => to.is_none(),
        // A request of either kind and a vouch name the board's own
        // binding-writing account, which a daemon knows as its claimant.
        (
            RegistryKind::Registration(
                RegistrationKind::Fresh | RegistrationKind::BoardCarriesOn | RegistrationKind::Vouch,
            ),
            to,
        ) => to == Some(claimant),
        // An answer names one address, the request's link's: that it is one
        // is all the board checks.
        (
            RegistryKind::Registration(
                RegistrationKind::Approved | RegistrationKind::Refused | RegistrationKind::Denied,
            ),
            to,
        ) => to.is_some(),
    };
    if !target_is_the_rows {
        return Err(RegistryRefusal::Form);
    }
    // 3 — the record value, by the kind the slot names, read over the world
    // as the fold's ctx (the engine's `FoldCtx for World`).
    let bytes = match record_bytes(world, dep.home, &dep.from) {
        Ok(bytes) => bytes,
        Err(PayloadError::TooLarge) => {
            return Err(RegistryRefusal::MalformedRecord(skep_registry::ParseRefusal::PastCap))
        }
        Err(_) => return Err(RegistryRefusal::Form),
    };
    let record = dep.kind.parse(&bytes).map_err(RegistryRefusal::MalformedRecord)?;
    // 4 — a request's signed `shape` names the row its link is typed.
    if let (RegistryKind::Registration(kind), Some(shape)) = (dep.kind, record.shape()) {
        if shape != kind.row().ordinal_path() {
            return Err(RegistryRefusal::Form);
        }
    }
    // 5 — no `sig` at all.
    let Some(sig) = record.sig() else {
        return Err(RegistryRefusal::AttestationRequired);
    };
    // 6 — the trial under the set that opens the home's account. The home
    // has an owner — the home pin found its doc 1 by ω — so an absence is a
    // premise broken, answered fail-closed and asserted.
    let Some(home_account) = world.m3().effective_owner_prefix(dep.home) else {
        debug_assert!(false, "the home pin found a doc 1 under an owner");
        return Err(RegistryRefusal::AttestationInvalid(AttestFault::NotEnrolledAtPosition));
    };
    let canonical = record.canonical_sigless();
    verify_record_sig(
        world,
        RecordTrial {
            home: dep.home,
            home_account,
            ty: dep.ty,
            to: dep.to.map(std::slice::from_ref).unwrap_or(&[]),
            canonical: canonical.as_bytes(),
            sig,
            anchor_grade: false,
        },
    )
    .map_err(RegistryRefusal::AttestationInvalid)
}

// ── the seeding check, the genesis hand's (REG-1.28 to REG-1.32) ─────────

/// Returns the parent's domain as the daemon sees it (REG-1.31).
///
/// It is every commons row the build holds that the registry does not
/// itself allocate: the build's one commons table,
/// [`skep_registry::vocabulary`], less the registry's rows, each
/// entry borrowed from the table. The table holds the rows a second time,
/// at the addresses `rows.rs` spells and under their own names, and holds
/// each address once (its unit suite), so the filter — equality on a
/// registry row, [`skep_registry::row_at`] — sets apart that second
/// spelling and nothing else, as [`skep_registry::seeding_check`]'s
/// contract asks. The mail type `3.15` (REG-1.31's sharpest non-credential
/// case), the credential kinds, the engine ledger's class pins and the
/// media cell kinds `3.88` and `3.89` are rows of the table, so each meets
/// the arms. A pin a crate spells as a value outside the table — the
/// ledger's, the credential kinds, M5's deposit-class members outside the
/// registry, the picture cell's kind — is held by the unit suite beside it
/// to be an entry of this domain itself, so one moved onto a registry row's
/// address, which the filter sets apart, fails there.
fn seeding_domain() -> Vec<&'static Address> {
    skep_registry::vocabulary()
        .iter()
        .map(|d| &d.address)
        .filter(|a| skep_registry::row_at(a).is_none())
        .collect()
}

/// Runs the seeding check at the board's genesis (REG-1.28, REG-1.32).
///
/// This daemon is its hand. Its three arms run over the registry's rows and
/// `seeding_domain`, run by the open ahead of the engine on every open — a
/// fresh data dir's genesis and a reopen's re-genesis alike. The rows and the
/// domain are compiled constants, so no hook mutates them: the arms are
/// proved on lists the suites build, the shipped lists pass here.
///
/// # Errors
///
/// The [`SeedingRefusal`] of an arm that refuses, so a refusal is a genesis
/// that does not complete: no claim, no session and no board record,
/// nothing written.
pub fn genesis_seeding_check() -> Result<(), SeedingRefusal> {
    skep_registry::seeding_check(skep_registry::rows(), seeding_domain())
}

#[cfg(test)]
mod tests {
    use skep_arrangement::deposit_class_types;
    use skep_engine::types::{pins_outside_the_registry, t_claim, t_enroll, t_retire};
    use skep_febe::Disposition::{Permanent, Reorder};

    use super::*;
    use crate::auth::policy::addr_of;
    use crate::auth::policy::{deposits_credential_link, record_deposit_kind};

    /// Checks that the registry set and the credential set are disjoint.
    ///
    /// They are disjoint by construction: over every registry row, the three
    /// credential pins and the ordinal `…3.4`, no type slot answers both
    /// `record_deposit_kind` and `registry_deposit_kind`; the registry set
    /// holds the binding, the endpoint and the registration's six
    /// deposit-carrying rows, each at its own address — and no row above
    /// one, the registration's kind row and its parent rows `request` and
    /// `reply`, nor its approval, a link alone, nor a row beneath a member;
    /// and a `make_link` so typed is routed to exactly one sequence.
    #[test]
    fn the_registry_set_and_the_credential_set_are_disjoint() {
        use skep_engine::types::{
            t_reply_approved, t_reply_denied, t_reply_refused, t_request_board_carries_on,
            t_request_fresh, t_vouch,
        };
        let doc = addr_of(&[1, 0, 1, 0, 1]);
        let members = [
            (t_binding(), RegistryKind::Binding),
            (t_endpoint(), RegistryKind::Endpoint),
            (t_request_fresh(), RegistryKind::Registration(RegistrationKind::Fresh)),
            (
                t_request_board_carries_on(),
                RegistryKind::Registration(RegistrationKind::BoardCarriesOn),
            ),
            (t_reply_approved(), RegistryKind::Registration(RegistrationKind::Approved)),
            (t_reply_refused(), RegistryKind::Registration(RegistrationKind::Refused)),
            (t_reply_denied(), RegistryKind::Registration(RegistrationKind::Denied)),
            (t_vouch(), RegistryKind::Registration(RegistrationKind::Vouch)),
            (t_allow_line(), RegistryKind::AllowLine),
        ];
        let mut types: Vec<Address> =
            skep_registry::rows().iter().map(|r| r.address.clone()).collect();
        types.extend([
            t_enroll().clone(),
            t_retire().clone(),
            t_claim().clone(),
            t_allow_line().clone(),
            addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 64, 1]),
            addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 4]),
            addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 54, 1, 1, 1]),
            addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 54, 1, 3]),
            addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 55, 1]),
        ]);
        let mut routed = 0;
        for ty in types {
            let slot = addr_spans(std::slice::from_ref(&ty));
            let (credential, registry) = (record_deposit_kind(&slot), registry_deposit_kind(&slot));
            assert!(!(credential.is_some() && registry.is_some()), "{}", ty.tumbler());
            let expected = members.iter().find(|(member, _)| **member == ty).map(|(_, kind)| *kind);
            assert_eq!(registry, expected, "{}", ty.tumbler());
            let link = Op::MakeLink {
                home: doc.clone(),
                from: SlotArg::Addrs(Vec::new()),
                to: SlotArg::Addrs(Vec::new()),
                ty: SlotArg::Addrs(vec![ty.clone()]),
                replaces: None,
            };
            assert_eq!(deposits_registry_link(&link), registry.is_some(), "{}", ty.tumbler());
            assert!(!(deposits_registry_link(&link) && deposits_credential_link(&link)));
            routed += registry.is_some() as usize;
        }
        assert_eq!(routed, members.len(), "every member is a row of the table, and routed");
        // The registry set is the insert door's set less the credential
        // pair: a type the door admits an atom under is a type whose link the
        // sequence takes, and no other. A kind that joined the door's set and
        // neither of these would be let in with its own `sig` unread.
        let door: Vec<&Address> = deposit_class_types()
            .iter()
            .filter(|ty| ![t_enroll(), t_retire()].contains(ty))
            .collect();
        assert_eq!(door.len(), members.len());
        for (member, _) in members {
            assert!(door.contains(&member), "{member} is a member of the insert door's set");
        }
    }

    /// Checks that the shipped domain passes the seeding check.
    ///
    /// The domain is every row of the commons table but the registry's
    /// own, and holds no registry row (REG-1.31); the mail type `3.15` and
    /// the media cell kinds `3.88` and `3.89`, each read off the table by its
    /// name, stand in it; and the check over it passes, so a daemon opens
    /// (REG-1.32).
    #[test]
    fn the_shipped_domain_passes_the_seeding_check() {
        let domain = seeding_domain();
        assert_eq!(
            domain.len(),
            skep_registry::vocabulary().len() - skep_registry::rows().len(),
            "the table's rows less the registry's own"
        );
        assert!(domain.iter().all(|a| skep_registry::row_at(a).is_none()));
        for (ordinal, name) in [(15, "mail"), (88, "blind-cell"), (89, "picture-cell")] {
            let row = skep_registry::commons_type(&[ordinal]);
            assert_eq!(skep_registry::definition_at(&row).map(|d| d.name), Some(name), "{row}");
            assert!(domain.contains(&&row), "{name} meets the arms");
        }
        assert_eq!(genesis_seeding_check(), Ok(()));
    }

    /// Checks that every pin spelled outside the table is in the domain.
    ///
    /// The engine ledger's pins outside the registry, the three credential
    /// pins, M5's deposit-class members that are no registry row and the
    /// picture cell's kind (`skep_cell::KIND`) are each an entry of
    /// the domain itself, not only a row of the table: a pin with no row
    /// fails here, and so does one moved onto a registry row's address,
    /// which the domain's filter sets apart (REG-1.30, REG-1.31).
    #[test]
    fn every_pin_spelled_outside_the_table_stands_in_the_domain() {
        let domain = seeding_domain();
        let picture = crate::codec::wire_address(skep_cell::KIND).expect("an address");
        let mut pins: Vec<&Address> = pins_outside_the_registry().to_vec();
        pins.extend([t_enroll(), t_retire(), t_claim(), &picture]);
        pins.extend(deposit_class_types().iter().filter(|ty| skep_registry::row_at(ty).is_none()));
        for pin in pins {
            assert!(domain.contains(&pin), "{pin} meets the arms");
        }
    }

    /// Checks every refusal's token and class.
    ///
    /// The tokens shared with the credential family are spelled through it.
    #[test]
    fn every_refusal_answers_its_token_and_class() {
        let cases = [
            (RegistryRefusal::ClaimFirst, "claim_first", Permanent),
            (RegistryRefusal::SignedSessionRequired, "signed_session_required", Permanent),
            (RegistryRefusal::NotDocOne, "not_doc_one", Permanent),
            (RegistryRefusal::Form, "registry_form", Permanent),
            (
                RegistryRefusal::MalformedRecord(skep_registry::ParseRefusal::WrongType),
                "malformed_record:wrong_type",
                Permanent,
            ),
            (RegistryRefusal::AttestationRequired, "attestation_required", Reorder),
            (
                RegistryRefusal::AttestationInvalid(AttestFault::Signature),
                "attestation_invalid:signature",
                Permanent,
            ),
            (
                RegistryRefusal::AttestationInvalid(AttestFault::BoardUnavailable),
                "attestation_invalid:board_unavailable",
                Reorder,
            ),
        ];
        for (refusal, token, class) in cases {
            assert_eq!(
                (refusal.token(), refusal.disposition()),
                (token.to_string(), class),
                "{refusal:?}"
            );
        }
    }
}
