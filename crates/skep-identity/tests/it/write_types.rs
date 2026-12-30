//! The write path's type-recognition input (PUB-6.30, PUB-6.64; owner ruling
//! D3, 2026-09-05): `WriteTypes` beside `TypeAddrs` — precedence (the
//! credential kinds first; the classes prefix-free, so their own order
//! decides nothing), a complete class list, the one-span `Equal`-to-subtree
//! discipline, a subtype by prefix, the home-conditional member, and `kind_of`
//! unchanged. The class addresses are test placeholders in the commons doc's
//! link subspace, exactly as `common`'s credential types are: this crate is
//! parametric over them, the engine pins the real ones.

use crate::common;

use common::{addr, panics_past_two, tum, unit, width_at_last, T_CLAIM, T_ENROLL, T_RETIRE};
use skep_address::{subtree_of, Span};
use skep_identity::{AuditClass, CredentialKind, TargetClass, TypeAddrs, WriteTypes};

// Placeholder class addresses, prefix-free among themselves and distinct
// from the three credential placeholders.
const T_GRANT: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 90];
const T_SUCCESSOR_OF: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 59];
const T_ENDORSE: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 42];
const T_CONSUMPTION_MARKER: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 91];
const T_JOURNAL_DESIGNATION: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 22];
const T_RAIL_RECORD: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 60];
const T_STEWARD_CLASSIFICATION: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 61];
const T_REPLACES: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 12];
const T_BINDING: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 55];
const T_TAKEDOWN_RECORD: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 57];
const T_POLICY_LINK: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 58];
// The supersession claim's placeholder sits in the commons doc's CONTENT
// subspace, as the real one does (M7's reserved ghost tumbler, not a
// commons pin): prefix-free against every `…0.2.x` placeholder above.
const T_SUPERSESSION: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 1, 4];
// The correspondence record's placeholder is a SUBTYPE row's shape, two
// ordinals deep, as the real one is (`3.102.1` under counterpart): no
// placeholder above sits at `…0.2.102`, so it is prefix-free against all.
const T_CORRESPONDENCE: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 102, 1];
// The registration class's placeholders are its LEAF rows' shapes, as the
// real ones are (REG-1.22, REG-1.46): the request's two kinds and the
// reply's three answers, each a row under a parent row, three ordinals
// deep, and the approval, two deep. No placeholder sits at the kind
// `…0.2.54`, at a parent row `…0.2.54.1` or `…0.2.54.2`, or at the vouch
// `…0.2.54.3`, so the six are prefix-free against all and one another.
const T_REGISTRATION_ROWS: [&[u32]; 6] = [
    &[1, 1, 0, 1, 0, 1, 0, 2, 54, 1, 1],
    &[1, 1, 0, 1, 0, 1, 0, 2, 54, 1, 2],
    &[1, 1, 0, 1, 0, 1, 0, 2, 54, 2, 1],
    &[1, 1, 0, 1, 0, 1, 0, 2, 54, 2, 2],
    &[1, 1, 0, 1, 0, 1, 0, 2, 54, 2, 3],
    &[1, 1, 0, 1, 0, 1, 0, 2, 54, 4],
];

// A file tree's two classes sit at their families' parents, one ordinal
// deep, as the real ones do (`3.31` and `3.27`), so every kind beneath each
// is its member by prefix.
const T_TREE_STATE: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 31];
const T_FILE_METADATA: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 27];

// A judgment's class sits at the judgments' parent, a subtype row's shape
// (`3.63.8` under the code-link family), and a landing's links' at theirs
// (`3.67`), so every kind beneath each is its member by prefix.
const T_JUDGMENT: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 63, 8];
const T_LANDING_LINK: &[u32] = &[1, 1, 0, 1, 0, 1, 0, 2, 67];

fn credential() -> TypeAddrs {
    TypeAddrs::new(addr(T_ENROLL), addr(T_RETIRE), addr(T_CLAIM))
}

/// The list in PUB-6.64's order, then the registration class, one pair a
/// leaf row, a file tree's two, and a judgment and a landing's links last.
fn audit_list() -> Vec<(AuditClass, skep_address::Address)> {
    let mut list = vec![
        (AuditClass::SuccessorOf, addr(T_SUCCESSOR_OF)),
        (AuditClass::DelegatorEndorsement, addr(T_ENDORSE)),
        (AuditClass::ConsumptionMarker, addr(T_CONSUMPTION_MARKER)),
        (AuditClass::JournalDesignation, addr(T_JOURNAL_DESIGNATION)),
        (AuditClass::RailRecord, addr(T_RAIL_RECORD)),
        (AuditClass::StewardClassification, addr(T_STEWARD_CLASSIFICATION)),
        (AuditClass::Replaces, addr(T_REPLACES)),
        (AuditClass::Binding, addr(T_BINDING)),
        (AuditClass::TakedownRecord, addr(T_TAKEDOWN_RECORD)),
        (AuditClass::PolicyLink, addr(T_POLICY_LINK)),
        (AuditClass::Supersession, addr(T_SUPERSESSION)),
        (AuditClass::Correspondence, addr(T_CORRESPONDENCE)),
    ];
    list.extend(T_REGISTRATION_ROWS.map(|row| (AuditClass::Registration, addr(row))));
    list.push((AuditClass::TreeState, addr(T_TREE_STATE)));
    list.push((AuditClass::TreeName, addr(T_FILE_METADATA)));
    list.push((AuditClass::Judgment, addr(T_JUDGMENT)));
    list.push((AuditClass::LandingLink, addr(T_LANDING_LINK)));
    list
}

fn write_types() -> WriteTypes {
    WriteTypes::new(credential(), addr(T_GRANT), audit_list())
}

/// Every address answers its own arm: the three credential kinds through
/// the same rule the fold reads, the grant, and each audit-view member.
#[test]
fn every_class_address_answers_its_own_arm() {
    let t = write_types();
    assert_eq!(
        t.target_class(&[unit(T_ENROLL)]),
        Some(TargetClass::Credential(CredentialKind::Enroll))
    );
    assert_eq!(
        t.target_class(&[unit(T_RETIRE)]),
        Some(TargetClass::Credential(CredentialKind::Retire))
    );
    assert_eq!(
        t.target_class(&[unit(T_CLAIM)]),
        Some(TargetClass::Credential(CredentialKind::Claim))
    );
    assert_eq!(t.target_class(&[unit(T_GRANT)]), Some(TargetClass::Grant));
    for (class, a) in audit_list() {
        let span = skep_address::subtree_of(a.tumbler());
        assert_eq!(
            t.target_class(&[span]),
            Some(TargetClass::AuditView(class)),
            "{} is {class:?}",
            a.tumbler()
        );
    }
}

/// An address under no class is an ORDINARY link: a ghost type of some
/// document's own, a content position, an unrelated subspace-3 name — and the
/// classes' common PARENT. Membership is AT OR UNDER a class, one direction,
/// so an address ABOVE every class belongs to none of them.
#[test]
fn an_unclassified_address_is_ordinary() {
    let t = write_types();
    assert_eq!(t.target_class(&[unit(&[1, 1, 0, 5, 0, 65, 0, 3, 6, 1])]), None, "a ghost type");
    assert_eq!(t.target_class(&[unit(&[1, 1, 0, 5, 0, 65, 0, 1, 1])]), None, "a content position");
    assert_eq!(t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 14])]), None, "another name");
    assert_eq!(
        t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2])]),
        None,
        "the classes' parent, above every class"
    );
    // A subtype-row class is exact upward too: the type its row nests under
    // (the correspondence's `counterpart`) is above the class, so ordinary.
    assert_eq!(
        t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 102])]),
        None,
        "the parent of a subtype-row class, above it"
    );
}

/// PRECEDENCE: the credential kinds answer FIRST and win, so a class address
/// that is a credential type would be unreachable — refused at construction,
/// exactly as `TypeAddrs::new` refuses a repeated credential address.
#[test]
#[should_panic(expected = "credential type address")]
fn a_class_at_a_credential_address_is_refused_at_construction() {
    let _ = WriteTypes::new(credential(), addr(T_ENROLL), audit_list());
}

/// PREFIX-FREEDOM within the list: two prefix-related class addresses put
/// one address under two classes, which the declared order would then decide
/// — refused at construction (here the later class, under the earlier, would
/// be unreachable for every slot).
#[test]
#[should_panic(expected = "prefix-related")]
fn prefix_related_class_addresses_are_refused_at_construction() {
    let mut list = audit_list();
    // A rail "subtype" pinned as its own class beneath the rail's address.
    list.push((AuditClass::StewardClassification, addr(&[1, 1, 0, 1, 0, 1, 0, 2, 60, 1])));
    let _ = WriteTypes::new(credential(), addr(T_GRANT), list);
}

/// The grant is held to the list's rule: a list address under the grant's
/// prefix puts one address under two classes, refused the same way.
#[test]
#[should_panic(expected = "prefix-related")]
fn a_list_address_under_the_grant_is_refused_at_construction() {
    let mut list = audit_list();
    list.push((AuditClass::RailRecord, addr(&[1, 1, 0, 1, 0, 1, 0, 2, 90, 7])));
    let _ = WriteTypes::new(credential(), addr(T_GRANT), list);
}

/// PREFIX-FREEDOM runs BOTH ways: an EARLIER class address under a LATER one
/// is the same mis-wiring as the reverse. The two vectors above each put the
/// later address under the earlier, so a check that tested only that
/// direction passes both; here the grant sits under a list address.
#[test]
#[should_panic(expected = "prefix-related")]
fn a_grant_under_a_list_address_is_refused_at_construction() {
    let mut list = audit_list();
    list.push((AuditClass::RailRecord, addr(T_GRANT)));
    let _ = WriteTypes::new(credential(), addr(&[1, 1, 0, 1, 0, 1, 0, 2, 90, 7]), list);
}

/// The credential refusal covers EVERY class address, the audit list's as
/// well as the grant's: an audit class at a credential address would be
/// unreachable, its slots answering `Credential` first.
/// `a_class_at_a_credential_address_is_refused_at_construction` places only
/// the GRANT there, so a check that read the grant alone passes it.
#[test]
#[should_panic(expected = "credential type address")]
fn an_audit_class_at_a_credential_address_is_refused_at_construction() {
    let mut list = audit_list();
    list.push((AuditClass::RailRecord, addr(T_RETIRE)));
    let _ = WriteTypes::new(credential(), addr(T_GRANT), list);
}

/// COMPLETENESS: a builder that leaves ANY audit-view class out is refused at
/// construction — a class with no address would answer every one of its slots
/// as an ordinary link, and the `nullify` PUB-6.64 refuses would be admitted.
/// Each omission is tried in turn and must meet the completeness assertion
/// itself, so a class the crate's own list of classes forgot is the one this
/// names.
#[test]
fn an_audit_list_missing_any_class_is_refused_at_construction() {
    for (omitted, _) in audit_list() {
        let list: Vec<_> = audit_list().into_iter().filter(|(class, _)| *class != omitted).collect();
        let refusal =
            std::panic::catch_unwind(move || WriteTypes::new(credential(), addr(T_GRANT), list))
                .err()
                .unwrap_or_else(|| panic!("admitted an audit list without {omitted:?}"));
        let message = refusal
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| refusal.downcast_ref::<String>().map(String::as_str));
        assert!(
            message.is_some_and(|m| m.contains("has no address")),
            "omitting {omitted:?} was refused by {message:?}, not the completeness assertion"
        );
    }
}

/// PREFIX-FREEDOM is what makes the classes' declared order decide nothing:
/// no address is under two classes, so the same classes listed in REVERSE
/// classify every class address, and a subtype under each, exactly as the
/// declared order does. The one order that decides is the credential kinds
/// answering first.
#[test]
fn the_declared_order_of_the_classes_decides_nothing() {
    let declared = write_types();
    let mut list = audit_list();
    list.reverse();
    let reversed = WriteTypes::new(credential(), addr(T_GRANT), list);
    for class_addr in [
        T_GRANT,
        T_SUCCESSOR_OF,
        T_ENDORSE,
        T_CONSUMPTION_MARKER,
        T_JOURNAL_DESIGNATION,
        T_RAIL_RECORD,
        T_STEWARD_CLASSIFICATION,
        T_REPLACES,
        T_BINDING,
        T_TAKEDOWN_RECORD,
        T_POLICY_LINK,
        T_SUPERSESSION,
        T_CORRESPONDENCE,
        T_TREE_STATE,
        T_FILE_METADATA,
        T_JUDGMENT,
        T_LANDING_LINK,
    ]
    .into_iter()
    .chain(T_REGISTRATION_ROWS)
    {
        let subtype: Vec<u32> = class_addr.iter().copied().chain([1]).collect();
        for slot in [vec![unit(class_addr)], vec![unit(&subtype)]] {
            let answer = declared.target_class(&slot);
            assert!(answer.is_some(), "{class_addr:?}: the fixture's address is at or under a class");
            assert_eq!(reversed.target_class(&slot), answer, "{class_addr:?}");
        }
    }
}

/// RES-207/PUB-6.64 — which classes are members only where the link's own
/// home is published: the steward's classification link, a file tree's
/// two, its states and its names, a judgment and a landing's links, and no
/// other. The whole table, so a flipped
/// answer is discovered here rather than as a permanent refusal the spec does
/// not make.
#[test]
fn the_classification_a_file_trees_two_a_judgment_and_a_landings_links_require_a_published_home() {
    for (class, _) in audit_list() {
        assert_eq!(
            class.requires_published_home(),
            [
                AuditClass::StewardClassification,
                AuditClass::TreeState,
                AuditClass::TreeName,
                AuditClass::Judgment,
                AuditClass::LandingLink,
            ]
            .contains(&class),
            "{class:?}"
        );
    }
}

/// Checks which classes are members only where the link's home holds a
/// snapshot.
///
/// A tree's names, and no other: its states need no snapshot beside them. The
/// whole table, as the home key's test is, so a flipped answer is discovered
/// here rather than as a name nobody may correct in a home that keeps no
/// state.
#[test]
fn only_a_trees_names_require_a_snapshot_in_their_home() {
    for (class, _) in audit_list() {
        assert_eq!(class.requires_snapshot_in_home(), class == AuditClass::TreeName, "{class:?}");
    }
}

/// The link-sets wire-lane decision 3 — which audit-view classes are members
/// only where the home of the link's `to` is published: the supersession
/// claim, and no other. The whole table, as the home key's test is, so a
/// flipped answer is discovered here rather than as a permanent refusal of
/// a correction the ruling leaves open.
#[test]
fn only_the_supersession_claim_requires_a_published_new() {
    for (class, _) in audit_list() {
        assert_eq!(
            class.requires_published_new(),
            class == AuditClass::Supersession,
            "{class:?}"
        );
    }
}

/// `Equal` ONLY (AUTH-2.22's discipline): a slot of two spans, a span that
/// CONTAINS the class's subtree, and a span that merely overlaps it answer
/// nothing — a member is exactly one span `Equal` to a class subtree (or a
/// subtype's, below).
#[test]
fn only_a_single_span_equal_to_a_class_subtree_is_a_member() {
    let t = write_types();
    // Two spans, both members on their own: not a member as a slot.
    assert_eq!(t.target_class(&[unit(T_GRANT), unit(T_RAIL_RECORD)]), None);
    assert_eq!(t.target_class(&[]), None);
    // A span covering the grant's subtree AND its sibling: Containment, not
    // Equal — and not the unit subtree of its own start either.
    let start = tum(T_GRANT);
    let len = start.len();
    let wide = Span::new(start, width_at_last(len, 2)).expect("a positive width");
    assert_eq!(t.target_class(&[wide]), None);
    // A span starting one BELOW the grant, two wide: ProperOverlap of the
    // grant's subtree, no member of anything.
    let below = tum(&[1, 1, 0, 1, 0, 1, 0, 2, 89]);
    let len = below.len();
    let straddle = Span::new(below, width_at_last(len, 2)).expect("a positive width");
    assert_eq!(t.target_class(&[straddle]), None);
}

/// Arity once, in at most TWO steps: a many-span slot is an ordinary link
/// without its walk being counted or collected, so the store's own endset is
/// classified in place. Both spans are the grant's own unit subtree, so a
/// rule that read only the first span would answer `Grant` here.
#[test]
fn a_many_span_slot_is_ordinary_in_two_steps() {
    let span = unit(T_GRANT);
    assert_eq!(write_types().target_class(panics_past_two(&span)), None);
}

/// A SUBTYPE BY PREFIX is its class's member (L10: hierarchy is prefix — one
/// subtree span matches a type and its subtypes): `endorse.trust` is in the
/// delegator endorsement's class, a grant subtype is a grant, two levels down
/// too; the registry's subtype rows — LIFTED under the takedown record, the
/// disavowal under the policy link — are their kinds' members (REG-1.21,
/// REG-1.46), and a file tree's kinds are their families' parents'. A
/// "subtype" of a CREDENTIAL type is nothing: `kind_of` is `Equal`-only (the
/// fold's frozen rule) and the classes do not reach it.
#[test]
fn a_subtype_by_prefix_is_a_member_of_its_class() {
    let t = write_types();
    assert_eq!(
        t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 57, 2])]),
        Some(TargetClass::AuditView(AuditClass::TakedownRecord)),
        "lifted"
    );
    assert_eq!(
        t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 58, 2])]),
        Some(TargetClass::AuditView(AuditClass::PolicyLink)),
        "the disavowal"
    );
    assert_eq!(
        t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 42, 2])]),
        Some(TargetClass::AuditView(AuditClass::DelegatorEndorsement)),
        "endorse.trust"
    );
    assert_eq!(
        t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 31, 2])]),
        Some(TargetClass::AuditView(AuditClass::TreeState)),
        "a piece of a tree's state"
    );
    assert_eq!(
        t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 27, 2, 1])]),
        Some(TargetClass::AuditView(AuditClass::TreeName)),
        "a mode's value, two levels down"
    );
    assert_eq!(t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 90, 3])]), Some(TargetClass::Grant));
    assert_eq!(
        t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 59, 1, 4])]),
        Some(TargetClass::AuditView(AuditClass::SuccessorOf)),
        "two levels down"
    );
    assert_eq!(t.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 1, 7])]), None, "no credential subtypes");
}

/// REG-1.22, REG-1.43, REG-1.46 — THE REGISTRATION CLASS SITS AT ITS LEAF
/// ROWS: one class given several addresses, a pair apiece — each request
/// kind, each answer and the approval link answers it, and so does an
/// address beneath one — while the kind's own row, the parent rows
/// `request` and `reply`, a row under a parent that the class was given no
/// address for, and THE VOUCH answer none: the vouch is read on the active
/// view and its `nullify` lands, which is why the class sits at no address
/// above its rows, where a prefix would take the vouch with it.
#[test]
fn the_registration_class_sits_at_its_leaf_rows_and_never_takes_the_vouch() {
    let t = write_types();
    let registration = Some(TargetClass::AuditView(AuditClass::Registration));
    for row in T_REGISTRATION_ROWS {
        assert_eq!(t.target_class(&[unit(row)]), registration, "{row:?}");
        let beneath: Vec<u32> = row.iter().copied().chain([1]).collect();
        assert_eq!(t.target_class(&[unit(&beneath)]), registration, "beneath {row:?}");
    }
    for (ordinary, what) in [
        (&[1u32, 1, 0, 1, 0, 1, 0, 2, 54][..], "the kind's own row"),
        (&[1, 1, 0, 1, 0, 1, 0, 2, 54, 1], "the parent row `request`"),
        (&[1, 1, 0, 1, 0, 1, 0, 2, 54, 2], "the parent row `reply`"),
        (&[1, 1, 0, 1, 0, 1, 0, 2, 54, 3], "the vouch"),
        (&[1, 1, 0, 1, 0, 1, 0, 2, 54, 3, 1], "beneath the vouch"),
        (&[1, 1, 0, 1, 0, 1, 0, 2, 54, 1, 3], "a row under `request` no lane has landed"),
        (&[1, 1, 0, 1, 0, 1, 0, 2, 54, 2, 4], "a row under `reply` no lane has landed"),
        (&[1, 1, 0, 1, 0, 1, 0, 2, 54, 5], "a fifth row under the kind"),
    ] {
        assert_eq!(t.target_class(&[unit(ordinary)]), None, "{what}");
    }
    // A class is complete with one address: a list short one of the six
    // still builds, and that row's slot is then an ordinary link — the
    // builder's list is what holds each row, the completeness assertion
    // holding only that the class has an address at all.
    let short: Vec<_> =
        audit_list().into_iter().filter(|(_, a)| *a != addr(T_REGISTRATION_ROWS[3])).collect();
    let short = WriteTypes::new(credential(), addr(T_GRANT), short);
    assert_eq!(short.target_class(&[unit(T_REGISTRATION_ROWS[3])]), None);
    assert_eq!(short.target_class(&[unit(T_REGISTRATION_ROWS[2])]), registration);
    // And the class at the kind's own row would take the vouch: refused at
    // no construction, since nothing else sits under it here, which is the
    // reason the builder gives the leaf rows.
    let mut at_the_kind: Vec<_> = audit_list()
        .into_iter()
        .filter(|(class, _)| *class != AuditClass::Registration)
        .collect();
    at_the_kind.push((AuditClass::Registration, addr(&[1, 1, 0, 1, 0, 1, 0, 2, 54])));
    let at_the_kind = WriteTypes::new(credential(), addr(T_GRANT), at_the_kind);
    assert_eq!(
        at_the_kind.target_class(&[unit(&[1, 1, 0, 1, 0, 1, 0, 2, 54, 3])]),
        registration,
        "a class at the kind takes the vouch by prefix"
    );
}

/// `kind_of` UNCHANGED: on every slot — a credential unit, a credential
/// "subtype" (`None`), a two-span slot (`None`), a class address (`None`) —
/// the target classifier's `Credential` arm is exactly the answer `kind_of`
/// gives on the `TypeAddrs` the input was built from, in both directions.
#[test]
fn kind_of_is_unchanged_and_is_the_credential_arm() {
    let t = write_types();
    let plain = credential();
    for slot in [
        vec![unit(T_ENROLL)],
        vec![unit(T_RETIRE)],
        vec![unit(T_CLAIM)],
        vec![unit(&[1, 1, 0, 1, 0, 1, 0, 2, 1, 7])],
        vec![unit(T_ENROLL), unit(T_RETIRE)],
        vec![unit(T_GRANT)],
    ] {
        match plain.kind_of(&slot) {
            Some(kind) => assert_eq!(t.target_class(&slot), Some(TargetClass::Credential(kind))),
            None => assert!(!matches!(t.target_class(&slot), Some(TargetClass::Credential(_)))),
        }
    }
}

/// Checks that a slot that names one type twice is a member of two classes
/// alone.
///
/// A judgment's and a landing's link's, at the parent and at a kind: such a
/// slot names no other type. Every other class, a credential and a grant are
/// known by one span alone. A slot of two kinds of one class, or of a kind
/// and its parent, names two types and is in no class.
#[test]
fn a_type_named_twice_is_known_for_a_judgment_and_a_landings_link_alone() {
    let t = write_types();
    for (class, a) in audit_list() {
        let own = [AuditClass::Judgment, AuditClass::LandingLink].contains(&class);
        assert_eq!(class.known_by_a_repeated_type(), own, "{class:?}");
        let span = subtree_of(a.tumbler());
        let answer = own.then_some(TargetClass::AuditView(class));
        assert_eq!(t.target_class(&[span.clone(), span.clone()]), answer, "{class:?} twice");
        assert_eq!(t.target_class(&[span.clone(), span.clone(), span]), answer, "{class:?} thrice");
    }
    for ty in [T_GRANT, T_ENROLL] {
        assert_eq!(t.target_class(&[unit(ty), unit(ty)]), None);
    }
    let kind = |n: u32| unit(&T_JUDGMENT.iter().copied().chain([n]).collect::<Vec<_>>());
    assert_eq!(t.target_class(&[kind(1), kind(1)]), Some(TargetClass::AuditView(AuditClass::Judgment)));
    assert_eq!(t.target_class(&[kind(1), kind(2)]), None);
    assert_eq!(t.target_class(&[kind(1), unit(T_JUDGMENT)]), None);
    assert_eq!(t.target_class(&[kind(1), kind(1), unit(T_LANDING_LINK)]), None);
}

/// Checks what a client that asks is told of each type.
///
/// A type is kept in public where a published home alone makes its link a
/// member: a judgment and a landing's links, at the parent and at a type
/// beneath it, a tree's state, the grant, and a credential, exactly at its own
/// address. A class that waits on more than its home, the supersession claim
/// and a tree's names, is not, and neither is a type of no class: one beside a
/// judgment, one above it, and one beneath a credential.
#[test]
fn a_type_is_kept_in_public_only_where_a_published_home_alone_keeps_its_links() {
    let t = write_types();
    for (class, a) in audit_list() {
        let conditional = [AuditClass::Supersession, AuditClass::TreeName].contains(&class);
        assert_eq!(class.kept_wherever_public(), !conditional, "{class:?}");
        assert_eq!(t.keeps_in_public(&a), !conditional, "{class:?} at {}", a.tumbler());
    }
    let beneath = |ty: &[u32], n: u32| addr(&ty.iter().copied().chain([n]).collect::<Vec<_>>());
    for (kept, a) in [
        (true, beneath(T_JUDGMENT, 1)),
        (true, beneath(T_JUDGMENT, 9)),
        (true, beneath(T_LANDING_LINK, 1)),
        (true, addr(T_GRANT)),
        (true, addr(T_ENROLL)),
        (false, beneath(T_ENROLL, 1)),
        (false, addr(&[1, 1, 0, 1, 0, 1, 0, 2, 63])),
        (false, addr(&[1, 1, 0, 1, 0, 1, 0, 2, 63, 1])),
        (false, addr(&[1, 1, 0, 1, 0, 1, 0, 2, 66, 1])),
        (false, addr(&[1, 1, 0, 1, 0, 1, 0, 2])),
    ] {
        assert_eq!(t.keeps_in_public(&a), kept, "{}", a.tumbler());
    }
}
