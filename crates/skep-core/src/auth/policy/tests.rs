//! The write-path policy's own suite: which sequence a write takes, which
//! publication is refused for a record's link, and the refusals' tokens.

use skep_address::{subtree_of, Nat};
use skep_arrangement::Shot;
use skep_febe::{Request, SuccessorSpec};
use skep_links::PublishTarget;

use super::*;
use skep_engine::types::{t_claim, t_enroll, t_retire};

/// Checks that the record-deposit set is the fold's kinds.
///
/// Every arm reads it: over the three credential kinds, the ordinal
/// `…3.4` (which the fold does not fold) and the registry's kinds — the
/// binding, the endpoint and two of the registration's rows (a second
/// set, never this one), [`record_deposit_kind`] answers what the
/// engine's [`IDENTITY_TYPES`] answers, and a `make_link`, an `emit` and
/// an `edit_link` successor so typed are routed to the credential
/// sequence exactly where it answers `Some`. The route rests on that
/// equality — the credential sequence classifies what it is routed
/// through the fold — so an edit adding a kind to the set alone, the join
/// its card rules out, fails here.
#[test]
fn every_arm_of_the_route_reads_the_one_set_the_fold_folds() {
    let doc = addr_of(&[1, 0, 1, 0, 1]);
    let disavowal = addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 4]);
    let binding = addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 55]);
    let endpoint = addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 56]);
    let fresh = addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 54, 1, 1]);
    let vouch = addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 54, 3]);
    let registry = [disavowal, binding, endpoint, fresh, vouch];
    for ty in [t_enroll().clone(), t_retire().clone(), t_claim().clone()].into_iter().chain(registry) {
        let slot = addr_spans(std::slice::from_ref(&ty));
        let folded = IDENTITY_TYPES.kind_of(&slot);
        assert_eq!(
            record_deposit_kind(&slot),
            folded,
            "{}: the set is the fold's kinds",
            ty.tumbler()
        );
        let typed = || SlotArg::Addrs(vec![ty.clone()]);
        let empty = || SlotArg::Addrs(Vec::new());
        let make_link = Op::MakeLink {
            home: doc.clone(),
            from: empty(),
            to: empty(),
            ty: typed(),
            replaces: None,
        };
        let emit =
            Op::Emit { home: doc.clone(), ty: enc([&ty]), from: doc.clone(), to: Vec::new() };
        let edit_link = Op::EditLink {
            original: doc.clone(),
            successor: SuccessorSpec { from: Vec::new().into(), to: Vec::new().into(), ty: typed() },
            d_s: doc.clone(),
            d_a: doc.clone(),
        };
        for (op, name) in [(make_link, "make_link"), (emit, "emit"), (edit_link, "edit_link")] {
            assert_eq!(
                deposits_credential_link(&op),
                folded.is_some(),
                "{}: a {name} so typed is routed exactly where the set answers",
                ty.tumbler()
            );
        }
    }
}

/// Checks that each `attestation_invalid` cause answers its own class.
///
/// The class stands beside its token. [`AttestFault::disposition`] is the
/// one place a cause is classed: `Reorder` where a later committed state
/// may satisfy it, `Permanent` where reissuing the same request cannot.
/// `attestation_required` beside them is `Reorder`, and the family's
/// other refusals are `Permanent`.
#[test]
fn every_attestation_invalid_cause_answers_its_own_class() {
    use skep_febe::Disposition::{Permanent, Reorder};
    for (fault, token, class) in [
        (AttestFault::Malformed, "malformed", Permanent),
        (AttestFault::BoardUnavailable, "board_unavailable", Reorder),
        (AttestFault::NotEnrolledAtPosition, "not_enrolled_at_position", Permanent),
        (AttestFault::Signature, "signature", Permanent),
        (AttestFault::Withheld, "withheld", Reorder),
        (AttestFault::FrameTooLarge, "frame_too_large", Permanent),
    ] {
        let refusal = CredentialRefusal::AttestationInvalid(fault);
        assert_eq!(
            (refusal.token(), refusal.disposition()),
            (format!("attestation_invalid:{token}"), class),
            "{fault:?}"
        );
    }
    assert_eq!(CredentialRefusal::AttestationRequired.disposition(), Reorder);
    assert_eq!(CredentialRefusal::ClaimFirst.disposition(), Permanent);
    // A sig-less record atom and the system account's credential
    // deposit are `Permanent` — no committed state admits the same bytes
    // (SO-I7 (f)) — and so is the system account's well-known creation,
    // which no state admits either (the mailbox design §2), and a
    // `register_node` from a signed session that is not the registrar's,
    // whose principal no state makes the claimant's (REG-2.1).
    for refusal in [
        CredentialRefusal::RecordSigRequired,
        CredentialRefusal::SystemAccountKeyless,
        CredentialRefusal::SystemAccountNoWellKnown,
        CredentialRefusal::NotRegistrar,
    ] {
        assert_eq!(refusal.disposition(), Permanent, "{}", refusal.token());
    }
    assert_eq!(CredentialRefusal::NotRegistrar.token(), "not_registrar");
    assert_eq!(CredentialRefusal::RecordSigRequired.token(), "record_sig_required");
    assert_eq!(CredentialRefusal::SystemAccountKeyless.token(), "system_account_keyless");
    assert_eq!(
        CredentialRefusal::SystemAccountNoWellKnown.token(),
        "system_account_no_well_known"
    );
}

/// Checks each identity type's kind, and that a shipped type has none.
///
/// The identity types live in subspace 3 while the shipped classes sit at
/// content positions 1..=5 — the first of them pinned here, so an
/// identity type allocated at that span fails here rather than in a fold.
/// The table is the engine's one instance, which the fold hook and this
/// daemon's classifiers all read.
#[test]
fn identity_types_are_distinct_and_recognized() {
    let enroll_span = subtree_of(t_enroll().tumbler());
    assert_eq!(IDENTITY_TYPES.kind_of(&[enroll_span]), Some(CredentialKind::Enroll));
    let retire_span = subtree_of(t_retire().tumbler());
    assert_eq!(IDENTITY_TYPES.kind_of(&[retire_span]), Some(CredentialKind::Retire));
    let claim_span = subtree_of(t_claim().tumbler());
    assert_eq!(IDENTITY_TYPES.kind_of(&[claim_span]), Some(CredentialKind::Claim));
    // A shipped reserved type (ghost position 1, the content subspace)
    // is not a credential type.
    let shipped_span = subtree_of(addr_of(&[1, 1, 0, 1, 0, 1, 0, 1, 1]).tumbler());
    assert_eq!(IDENTITY_TYPES.kind_of(&[shipped_span]), None);
}

/// Checks AUTH-3.70's conformance expression in miniature.
///
/// A content-I-span type slot answers no credential kind — a resolved
/// span's start is a mintable content position, never a subspace-3 name.
#[test]
fn a_content_span_ty_is_never_credential() {
    // Content position 1 of some ordinary doc: <doc>.0.1.1.
    let content = subtree_of(addr_of(&[1, 0, 1, 0, 1, 0, 1, 1]).tumbler());
    assert_eq!(IDENTITY_TYPES.kind_of(&[content]), None);
}

/// Checks that the two spellings of the deposit class types are equal.
///
/// The class types a `deposit` field can usefully carry are spelled
/// twice — M5's set, which its insert door tests a declaration against
/// and which sits below this crate and the engine, and the engine's
/// credential pins, which the fold hook classifies the pair's
/// `make_link` by — and the two are pinned equal here, member for member
/// in the set's order, enroll then retire (PUB-2.11, PUB-2.63; RES-249,
/// RES-261), the set's further members being the registry's parsed rows
/// — the registration's six deposit-carrying rows, the binding and the
/// endpoint, then the owner's line — the engine ledger's rows, which the
/// registry sequence
/// classifies by (REG-1.23; REG-1.37 as the record grade for registry
/// records re-reads it). The engine's own ledger holds the same
/// equality; this is the daemon's reading of it, at the door where a
/// declared type enters: if this fails, an enrollment a client declares
/// as the fold will classify it is refused `published_target` at the
/// store — or admitted there and typed as nothing the fold honors.
#[test]
fn the_deposit_class_types_are_the_engines_enroll_and_retire_pins() {
    use skep_engine::types::{
        t_allow_line, t_binding, t_endpoint, t_reply_approved, t_reply_denied,
        t_reply_refused, t_request_board_carries_on, t_request_fresh, t_vouch,
    };
    let spelled: Vec<Vec<Nat>> = skep_arrangement::deposit_class_types()
        .iter()
        .map(|ty| ty.tumbler().iter().cloned().collect())
        .collect();
    let row = |a: &Address| -> Vec<Nat> { a.tumbler().iter().cloned().collect() };
    assert_eq!(
        spelled,
        [
            row(t_enroll()),
            row(t_retire()),
            row(t_request_fresh()),
            row(t_request_board_carries_on()),
            row(t_reply_approved()),
            row(t_reply_refused()),
            row(t_reply_denied()),
            row(t_vouch()),
            row(t_binding()),
            row(t_endpoint()),
            row(t_allow_line()),
        ]
    );
    assert_eq!(t_enroll().tumbler().to_string(), "1.1.0.1.0.1.0.3.1");
    assert_eq!(t_retire().tumbler().to_string(), "1.1.0.1.0.1.0.3.2");
    assert_eq!(t_claim().tumbler().to_string(), "1.1.0.1.0.1.0.3.3");
}

/// Checks that the types whose link a record's sequence judges are the types
/// that no publication may link, over every type the board knows.
///
/// The publication is read as its frame came. Nothing lists the types here:
/// one that joins a sequence is refused in a publication from then on, and
/// one that is refused and has no sequence fails. The count holds that the
/// sweep meets them.
#[test]
fn a_publication_may_link_every_type_but_those_a_sequence_of_their_own_judges() {
    let empty = || SlotArg::Addrs(Vec::new());
    let doc = addr_of(&[1, 0, 1, 0, 1]);
    let mut judged = 0;
    let types = skep_registry::vocabulary().iter().map(|row| row.address.clone());
    for ty in types.chain([addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 54, 1, 1, 1]), addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 1, 1])]) {
        let alone = Op::MakeLink {
            home: doc.clone(),
            from: empty(),
            to: empty(),
            ty: SlotArg::Addrs(vec![ty.clone()]),
            replaces: None,
        };
        let found = record_in_links(&publication(&[EndArg::Addrs(vec![NamedAddress::Address(ty.clone())])]));
        let expected = record_sequence(&alone).map(|_| RecordInLinks { index: 0, ty: ty.clone() });
        assert_eq!(found, expected, "{}", ty.tumbler());
        judged += usize::from(found.is_some());
    }
    assert_eq!(judged, 12, "the three of keys, the eight of a registry, and the owner's line");
}

/// Checks that a record's type is found wherever a slot names it, in the
/// first entry that does, and that its span is found as its address is.
#[test]
fn a_records_type_is_found_wherever_a_slot_names_it() {
    let harmless = addr_of(&[1, 0, 1, 0, 1, 0, 3, 6, 1]);
    let addrs = |types: &[&Address]| {
        EndArg::Addrs(types.iter().map(|ty| NamedAddress::Address((*ty).clone())).collect())
    };
    let (enroll, retire) = (t_enroll(), t_retire());
    let plain = || addrs(&[&harmless]);
    for (slot, named) in [
        (addrs(&[enroll]), enroll),
        (addrs(&[enroll, enroll]), enroll),
        (addrs(&[&harmless, retire]), retire),
        (addrs(&[retire, &harmless]), retire),
        (addrs(&[&harmless, retire, enroll]), retire),
        (EndArg::Spans(vec![subtree_of(harmless.tumbler()), subtree_of(enroll.tumbler())]), enroll),
    ] {
        for index in 0..3 {
            let mut entries = vec![plain(), plain(), plain()];
            entries[index] = slot.clone();
            entries.push(addrs(&[t_claim()]));
            let found = record_in_links(&publication(&entries));
            assert_eq!(found, Some(RecordInLinks { index, ty: named.clone() }), "{slot:?}");
        }
    }
    assert_eq!(record_in_links(&publication(&[plain(), plain()])), None);
}

/// Returns a publication whose `links` are typed `types`, one entry each.
fn publication(types: &[EndArg]) -> DaemonOp {
    let links = types.iter().map(|ty| LinkEntry {
        home: NamedAddress::Member,
        from: EndArg::Addrs(Vec::new()),
        to: EndArg::Addrs(Vec::new()),
        ty: ty.clone(),
        old: None,
    });
    let op = Op::Publish {
        target: PublishTarget::Document(addr_of(&[1, 0, 1, 0, 1])),
        shot: Shot {
            base: None,
            draft: None,
            also: Vec::new(),
            keep_base: false,
            ispans: Vec::new(),
            stretches: Vec::new(),
        },
        places: Vec::new(),
        also_places: Vec::new(),
        deposits: PublishDeposits { links: links.collect(), ..PublishDeposits::default() },
    };
    DaemonOp::Febe { request: Box::new(Request::from(op)), presented: None }
}
