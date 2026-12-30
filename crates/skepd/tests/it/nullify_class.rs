//! H1 — THE `nullify` CLASS CELLS (PUB round 2, lane 3.5): slot 5's three
//! refusals in PUB-6.36's order as RES-195 places them — the credential-typed
//! cell lane 3.3c built (PUB-6.10), and the two this lane adds: the
//! GRANT-TYPED target (PUB-6.30, `nullify_not_revocation`) and the
//! AUDIT-VIEW class (PUB-6.64, `nullify_audit_view` — the succession pair,
//! the consumption marker, the journal designation, the rail record, the
//! steward's classification link where its home is published, the `replaces`
//! link a re-share is deposited with, PUB-5.15; the correspondence
//! record, the link-sets design §5.7, that a publish shot mints; and, on the
//! ground that a published file tree's later states rest on them and not on
//! the view they are read under, a tree's snapshots and pieces where their
//! home is published, and the names it gives its files where that home holds
//! a snapshot too; a judgment and a landing's links, on a ground of their
//! own, are `kept_links.rs`'s). Each cell ×
//! the caller classes the pack names: the OWNER (signed), a STRANGER (signed,
//! non-entitled), the GUEST, and the BARE OWNER on a published home — plus
//! the negative cell (the edition claim's owner retraction ADMITTED) and the
//! ordering pins: `not_owner` ahead of every occupancy test (PUB-6.9), the
//! publish-class gate (slot 4) ahead of the class cells (slot 5), and the
//! byte-identity of a stranger's answers across every target class.
//!
//! The class addresses are the engine's commons pins (`skep_engine::types`),
//! spelled here as a client names them.

use crate::common;

use common::*;
use serde_json::Value;

/// The GRANTS class is `common::T_GRANT` (3.90). The audit-view members, as
/// pinned in `skep_engine::types` (each confirmed by the owner 2026-09-07).
const T_SUCCESSOR_OF: &str = "1.1.0.1.0.1.0.3.59";
const T_ENDORSE: &str = "1.1.0.1.0.1.0.3.42";
const T_CONSUMPTION_MARKER: &str = "1.1.0.1.0.1.0.3.91";
const T_JOURNAL_DESIGNATION: &str = "1.1.0.1.0.1.0.3.22";
const T_RAIL_RECORD: &str = "1.1.0.1.0.1.0.3.60";
const T_STEWARD_CLASSIFICATION: &str = "1.1.0.1.0.1.0.3.61";
/// The R20 edition class (3.14) and one descriptive subtype — read under the
/// ACTIVE view (PUB-6.32), so OUTSIDE PUB-6.64 by its own test.
const T_EDITION: &str = "1.1.0.1.0.1.0.3.14";
const T_EDITION_EXPANDED: &str = "1.1.0.1.0.1.0.3.14.2";
/// The registry's two link-alone subtype rows (REG-1.15, REG-2.26) — the
/// policy link's own reading under its kind `3.58`, LIFTED under the
/// takedown record's kind `3.57` — members of the audit-view class by
/// prefix of their kinds (REG-1.21, REG-1.46).
const T_POLICY_LINK_OWN: &str = "1.1.0.1.0.1.0.3.58.1";
const T_TAKEDOWN_LIFTED: &str = "1.1.0.1.0.1.0.3.57.2";
/// A file tree's states — the family's parent, which nothing writes, and its
/// two kinds — and its designation, which is no member.
const T_TREE_STATE: &str = "1.1.0.1.0.1.0.3.31";
const T_SNAPSHOT: &str = "1.1.0.1.0.1.0.3.31.1";
const T_PIECE: &str = "1.1.0.1.0.1.0.3.31.2";
const T_TREE_DESIGNATION: &str = "1.1.0.1.0.1.0.3.28";
/// The names a tree gives its files: a path, a mode's value and a symlink.
const T_PATH: &str = "1.1.0.1.0.1.0.3.27.1";
const T_EXECUTABLE: &str = "1.1.0.1.0.1.0.3.27.2.1";
const T_SYMLINK: &str = "1.1.0.1.0.1.0.3.27.3";

/// A rejection's verdict: the code, or `credential_refused:<token>` for the
/// daemon-originated family (the `auth_wire` convention).
fn rejection_verdict(v: &Value) -> String {
    let rej = expect_resp(v, "rejected");
    match (rej["code"].as_str().unwrap_or("?"), rej["detail"].as_str()) {
        ("credential_refused", Some(d)) => format!("credential_refused:{d}"),
        (c, _) => c.to_string(),
    }
}

/// `not_owner` (permanent), `site.addr` naming the address that failed ω.
fn assert_not_owner(v: &Value, failing: &str) {
    assert_eq!(rejection_verdict(v), "not_owner", "{v}");
    assert_eq!(v["disposition"].as_str(), Some("permanent"), "{v}");
    assert_eq!(v["site"]["addr"].as_str(), Some(failing), "the address that failed ω: {v}");
}

fn nullify(port: u16, token: Option<&str>, home: &str, target: &str) -> Value {
    op(port, token, &nullify_frame(home, target))
}

fn typed_link_addr(port: u16, token: &str, home: &str, from: &[&str], to: &[&str], ty: &str) -> String {
    acked_addr(&typed_link(port, token, home, from, to, ty))
}

/// A SIGNED stranger: a bootstrap-delegated account the claimant keys through
/// the hire (its genesis registry is the claimant's doc 1, AUTH-2.62) — the
/// NON-ENTITLED signed caller. `(account, signed session)`.
fn signed_stranger(port: u16, claimant_signed: &str, id: u64, seed: u8) -> (String, String) {
    let (account, _bare) = bootstrap_delegate(port, id);
    let signed = hire(port, claimant_signed, CLAIMANT_DOC1, &account, id, &distinct_key(seed));
    (account, signed)
}

/// A private draft of `account`'s, from its own session — the second mint,
/// after the MINT-FIRST home.
fn own_draft(port: u16, session: &str, account: &str) -> String {
    let create = || {
        acked_addr(&op(
            port,
            Some(session),
            &format!(r#"{{"op":"create_new_document","account":"{account}"}}"#),
        ))
    };
    create();
    create()
}

/// One credential-typed link in the claimant's published doc 1: an enroll
/// record atom deposited at the next free position, then the `T_ENROLL`
/// deposit naming it — through the credential path, from the SIGNED session,
/// the record signed for the deposit (2a).
fn credential_link(port: u16, signed: &str, seed: u8) -> String {
    enroll_link(port, signed, CLAIMANT_DOC1, CLAIMANT_ACCOUNT, seed)
}

/// One enroll-typed credential link in `doc1` naming `subject`, enrolling
/// `distinct_key(seed)`: the record atom deposited at the next free position
/// and the `T_ENROLL` deposit naming it, from the SIGNED session `signed`,
/// the record signed by that session's key for the deposit (2a). A genesis
/// where `doc1` is the subject's genesis registry (AUTH-2.62, AUTH-2.127);
/// an enrollment of the subject's own where `doc1` is the subject's.
fn enroll_link(port: u16, signed: &str, doc1: &str, subject: &str, seed: u8) -> String {
    let ordinal = next_content_ordinal(port, Some(signed), doc1);
    let atom =
        signed_atom(port, signed, doc1, T_ENROLL, &[subject], &enroll_atom(&[&distinct_key(seed)]));
    let v = op(
        port,
        Some(signed),
        &format!(
            r#"{{"op":"insert","doc":"{doc1}","at":{{"subspace":"1","ordinal":"{ordinal}"}},"values":[{{"atom":{atom}}}],"deposit":"{T_ENROLL}"}}"#
        ),
    );
    let atom = acked_addr(&v);
    typed_link_addr(port, signed, doc1, &[atom.as_str()], &[subject], T_ENROLL)
}

fn link_resident(port: u16, token: Option<&str>, a: &str) -> bool {
    let v = op(port, token, &format!(r#"{{"op":"read_link","links":["{a}"]}}"#));
    !expect_resp(&v, "link_value")["links"][0]["link"].is_null()
}

/// H1 cell 1 — the GRANT-TYPED target (PUB-6.30), every caller class, and
/// the two order pins that run through it. PRE-CLAIM the row's probe surface
/// is EMPTY (PUB-6.10's mode-disjointness): the admission gate refuses the
/// grant's own deposit and any `nullify` alike, `claim_first`, so no
/// grant-typed link can exist on an unclaimed board. CLAIMED: the ISSUER's
/// signed session is refused `nullify_not_revocation` — retraction is never
/// a second revocation path; the BARE issuer meets the publish-class gate
/// first (PUB-6.36 slot 4 before slot 5; PUB-6.43's `nullify` row — the
/// record lands in the published doc 1), `signed_session_required`, never
/// the grant code; a signed STRANGER answers `not_owner`, occupancy-blind;
/// the GUEST is `unauthenticated` at slot 0. Nothing is retracted and
/// nothing commits.
///
/// Spawned CONFIGURED and unclaimed (`spawn`'s first half, the shape a
/// production claimed board is launched in): the signed STRANGER is hired
/// AFTER the claim, and a claimed board's signed arm accepts only the
/// configured origins (AUTH-4.3's claim-time drop) — on `spawn_unclaimed`'s
/// origin-less board every post-claim signed handshake is `session_rejected`.
#[test]
fn a_grant_typed_nullify_is_refused_to_the_issuer_and_masked_for_everyone_else() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_configured(dir.path(), true);
    let port = sd.port();

    // The ceremony's first four steps (AUTH-5.55 1–4), the signed claim
    // WITHHELD: delegate from 0, the home mint, the genesis atom and its
    // deposit — the unclaimed window with a keyed claimant in it.
    let boot = open_session(port, 0);
    let v = op(port, Some(&boot), r#"{"op":"next_account_prefix","parent":"1"}"#);
    let prefix = expect_resp(&v, "maybe_addr")["addr"].as_str().expect("prefix").to_string();
    assert_eq!(prefix, CLAIMANT_ACCOUNT, "the ceremony must be the board's first delegate");
    expect_resp(
        &op(port, Some(&boot), &format!(r#"{{"op":"delegate","new_prefix":"{prefix}","new_id":{CLAIMANT_PRINCIPAL}}}"#)),
        "ack_addr",
    );
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let v = op(port, Some(&bare), &format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}"}}"#));
    assert_eq!(acked_addr(&v), CLAIMANT_DOC1, "the home mint is doc 1");
    let v = op(
        port,
        Some(&bare),
        &format!(
            r#"{{"op":"insert","doc":"{CLAIMANT_DOC1}","at":{{"subspace":"1","ordinal":"1"}},"values":[{{"atom":{}}}],"deposit":"{T_ENROLL}"}}"#,
            enroll_atom_flagged(&[(&anchor_key(), true), (&device_key(), false)])
        ),
    );
    expect_resp(&v, "ack_addr");
    let genesis_atom = format!("{CLAIMANT_DOC1}.0.1.1");
    typed_link_addr(port, &bare, CLAIMANT_DOC1, &[genesis_atom.as_str()], &[CLAIMANT_ACCOUNT], T_ENROLL);
    assert!(!claimed(port), "the genesis deposit alone claims nothing");
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());

    // PRE-CLAIM: the grant's deposit is refused by the admission gate — no
    // grant-typed link can exist here — and so is every `nullify`, from the
    // bare and the signed session alike, `claim_first` in the pinned shape.
    let grant_frame = format!(
        r#"{{"op":"make_link","home":"{CLAIMANT_DOC1}","from":{{"addrs":["{CLAIMANT_DOC1}"]}},"to":{{"addrs":[]}},"ty":{{"addrs":["{T_GRANT}"]}}}}"#
    );
    assert_eq!(rejection_verdict(&op(port, Some(&signed), &grant_frame)), "credential_refused:claim_first");
    let probe = format!("{CLAIMANT_DOC1}.0.2.9"); // an address in doc 1's link subspace
    for token in [&bare, &signed] {
        let v = nullify(port, Some(token), CLAIMANT_DOC1, &probe);
        assert_eq!(rejection_verdict(&v), "credential_refused:claim_first", "pre-claim, slot 4 answers first: {v}");
        assert_eq!(v["disposition"].as_str(), Some("permanent"));
    }

    // Step 5 — the signed claim.
    let v = typed_link(port, &signed, CLAIMANT_DOC1, &[CLAIMANT_ACCOUNT], &[], T_CLAIM);
    expect_resp(&v, "ack_addr");
    assert!(claimed(port), "the claim link flips the board claimed");
    // The board's `H.1` (signed ops, s1): the claim's own step wrote it, and
    // every attested write above the claim names it — the grant below is one.
    assert!(board_term(port).is_some(), "the claim wrote H.1");

    // The issuer grants a draft of its own to a grantee, from its published
    // doc 1 (the residence the fold admits, PUB-5.17).
    let draft = owner_draft(port, &bare);
    let (grantee, _) = bootstrap_delegate(port, 941);
    let grant = deposit_grant(port, &signed, CLAIMANT_DOC1, &draft, Some(&grantee));
    let (_, stranger_signed) = signed_stranger(port, &signed, 942, 42);
    let before = head_position(port);

    // OWNER, signed: the grant-typed cell, in the credential family's shape.
    let v = nullify(port, Some(&signed), CLAIMANT_DOC1, &grant);
    assert_eq!(rejection_verdict(&v), "credential_refused:nullify_not_revocation");
    assert_eq!(v["disposition"].as_str(), Some("permanent"), "{v}");
    assert_eq!(v["op"].as_str(), Some("nullify"), "{v}");
    // BARE OWNER: the publish-class gate first — the retraction lands in the
    // published doc 1 — never the grant code (slot 4 before slot 5).
    let v = nullify(port, Some(&bare), CLAIMANT_DOC1, &grant);
    assert_eq!(rejection_verdict(&v), "credential_refused:signed_session_required", "{v}");
    // STRANGER, signed and non-entitled: ω's own answer, naming the home it
    // does not own — indistinguishable from its answer on any link there.
    let v = nullify(port, Some(&stranger_signed), CLAIMANT_DOC1, &grant);
    assert_not_owner(&v, CLAIMANT_DOC1);
    // GUEST: slot 0.
    assert_eq!(rejection_verdict(&nullify(port, None, CLAIMANT_DOC1, &grant)), "unauthenticated");

    // Nothing committed, nothing retracted: the grant stands, resident and
    // active to its own discovery.
    assert_eq!(head_position(port), before, "four refusals commit nothing");
    assert!(link_resident(port, None, &grant), "the grant record stands (a doc-1 link is guest-readable)");
    let v = op(
        port,
        Some(&signed),
        &format!(
            r#"{{"op":"find_links_ftt","q":{{"home":"any","from":"any","to":"any","ty":[{{"start":"{T_GRANT}","width":"0.0.0.0.0.0.0.0.1"}}]}}}}"#
        ),
    );
    let addrs = expect_resp(&v, "addrs")["addrs"].as_array().expect("addrs").clone();
    assert!(addrs.iter().any(|a| a.as_str() == Some(grant.as_str())), "still ACTIVE: {v}");
    sd.shutdown();
}

/// The `replaces` LINK (PUB-5.15 (iii), (iv); PUB-6.64's member as RES-308
/// lists it) — the link a RE-SHARE is deposited with, naming the revocation
/// it follows — takes the audit-view cell as the class's other members do:
/// `nullify_audit_view`, permanent, to its own ω owner; the bare owner meets
/// the publish-class gate first (the pair is homed in the published doc 1,
/// with its grant); a stranger, signed or bare, answers `not_owner` naming
/// the home; the guest, `unauthenticated`. Nothing commits: the pair stays
/// resident, and the re-share it names the state for stays honored — a
/// retraction admitted here would leave the active-view reads naming the
/// EMPTY state for it, the replay the link closes.
#[test]
fn a_replaces_link_nullify_is_refused_to_the_owner_and_masked_for_strangers() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let (_, stranger_signed) = signed_stranger(port, &signed, 954, 54);
    let (_, stranger_bare) = bootstrap_delegate(port, 955);
    let draft = owner_draft(port, &bare);
    let grant = deposit_grant(port, &signed, CLAIMANT_DOC1, &draft, None);
    let revocation = deposit_grant(port, &signed, CLAIMANT_DOC1, &grant, None);
    let again = deposit_re_share(port, &signed, CLAIMANT_DOC1, &draft, None, &revocation);
    let pair = next_link_address(&again);
    assert!(link_resident(port, None, &pair), "the re-share's replaces link stands beside it");
    let row = vec![(draft.clone(), vec![CLAIMANT_ACCOUNT.to_string()])];
    assert_eq!(universal_grants(port, Some(&bare)), row, "the re-share is honored");

    let before = head_position(port);
    // OWNER, signed: the class code.
    let v = nullify(port, Some(&signed), CLAIMANT_DOC1, &pair);
    assert_eq!(rejection_verdict(&v), "credential_refused:nullify_audit_view", "{v}");
    assert_eq!(v["disposition"].as_str(), Some("permanent"), "{v}");
    // BARE OWNER: slot 4 first — the pair lands in the published doc 1.
    let v = nullify(port, Some(&bare), CLAIMANT_DOC1, &pair);
    assert_eq!(rejection_verdict(&v), "credential_refused:signed_session_required", "{v}");
    // STRANGERS, signed or bare: ω's own answer, naming the home.
    assert_not_owner(&nullify(port, Some(&stranger_signed), CLAIMANT_DOC1, &pair), CLAIMANT_DOC1);
    assert_not_owner(&nullify(port, Some(&stranger_bare), CLAIMANT_DOC1, &pair), CLAIMANT_DOC1);
    // GUEST: slot 0.
    assert_eq!(rejection_verdict(&nullify(port, None, CLAIMANT_DOC1, &pair)), "unauthenticated");
    assert_eq!(head_position(port), before, "the refusals commit nothing");
    assert!(link_resident(port, None, &pair), "nothing was retracted");
    assert_eq!(universal_grants(port, Some(&bare)), row, "and the re-share stands");
    sd.shutdown();
}

/// THE CORRESPONDENCE RECORD (PUB-6.64's member; the link-sets design §5.7)
/// has ONE WRITER, the publish shot: a drafted shot from the owner's draft
/// mints one record of the class `3.102.1` in the draft, in its own commit
/// (`publish.rs` pins the records' slots), while every request-typed door
/// refuses the class to its owner — `correspondence_not_standalone`,
/// permanent, bare and signed alike — so no record is deposited by itself.
/// The record's `nullify` is refused `nullify_audit_view`, permanent, to the
/// draft's owner, bare and signed alike (a draft-homed record against a
/// draft-homed target takes no publish gate): the records are read on the
/// ACTIVE view, and a retraction would un-correspond an ispan the version
/// holds; a stranger answers `not_owner`, occupancy-blind — byte-identical
/// to its answer for an EMPTY address of the draft's link subspace — and
/// the guest `unauthenticated`; the record stands. The class is
/// subtype-exact: a link typed the PARENT `counterpart` `3.102` is an
/// ordinary link, admitted into the owner's draft, its owner's `nullify`
/// LANDING, bare and signed alike.
#[test]
fn the_correspondence_record_a_shot_minted_is_refused_retraction_to_its_owner_and_masked_for_strangers() {
    const T_COUNTERPART: &str = "1.1.0.1.0.1.0.3.102";

    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let (_, stranger_signed) = signed_stranger(port, &signed, 962, 62);
    let draft = owner_draft(port, &bare);
    let before = head_position(port);
    for token in [&bare, &signed] {
        let v = typed_link(port, token, &draft, &[], &[draft.as_str()], T_CORRESPONDENCE);
        assert_eq!(rejection_verdict(&v), "credential_refused:correspondence_not_standalone", "{v}");
        assert_eq!(v["disposition"].as_str(), Some("permanent"), "{v}");
    }
    assert_eq!(head_position(port), before, "the request-typed doors commit nothing of the class");

    // THE ONE WRITER: the owner's draft holding `ab`, published into the
    // owner's doc 1 from the signed session — the shot's one commit mints
    // the record in the draft, its first link.
    let v = op(
        port,
        Some(&bare),
        &format!(r#"{{"op":"insert","doc":"{draft}","at":{{"subspace":"1","ordinal":"1"}},"values":["ab"]}}"#),
    );
    expect_resp(&v, "ack_addr");
    let extent = next_content_ordinal(port, Some(&signed), CLAIMANT_DOC1) - 1;
    let shot = format!(
        r#"{{"op":"publish","doc":"{CLAIMANT_DOC1}","base":"{CLAIMANT_DOC1}","base_extent":"{extent}","draft":"{draft}","ispans":[{{"origin":"{draft}","i_start":"{draft}.0.1.1","width":"2"}}]}}"#
    );
    let member = acked_addr(&op(port, Some(&signed), &shot));
    assert_eq!(member, format!("{CLAIMANT_DOC1}.1"), "doc 1's first member");
    let record = format!("{draft}.0.2.1");
    let link = read_link(port, Some(&bare), &record);
    assert_eq!(
        link["slots"][2][0]["start"].as_str(),
        Some(T_CORRESPONDENCE),
        "the shot's record, typed the class, is the draft's first link: {link}"
    );
    let before = head_position(port);
    // THE OWNER, bare and signed alike: the class cell answers.
    for token in [&bare, &signed] {
        let v = nullify(port, Some(token), &draft, &record);
        assert_eq!(rejection_verdict(&v), "credential_refused:nullify_audit_view", "{v}");
        assert_eq!(v["disposition"].as_str(), Some("permanent"), "{v}");
    }
    assert!(link_resident(port, Some(&bare), &record), "the record stands");
    // A STRANGER: `not_owner`, occupancy-blind — the bytes of an empty
    // address of the same link subspace.
    let empty = format!("{draft}.0.2.99");
    let (_, on_record) = http(port, "POST", "/op", Some(&stranger_signed), nullify_frame(&draft, &record).as_bytes());
    let (_, on_empty) = http(port, "POST", "/op", Some(&stranger_signed), nullify_frame(&draft, &empty).as_bytes());
    assert_not_owner(&json(&on_empty), &draft);
    assert_eq!(on_record, on_empty, "the record's occupancy is invisible to a stranger");
    assert_eq!(rejection_verdict(&nullify(port, None, &draft, &record)), "unauthenticated");
    assert_eq!(head_position(port), before, "the refusals commit nothing");

    // The parent type: an ordinary link, retractable by its owner.
    for token in [&bare, &signed] {
        let counterpart = typed_link_addr(port, token, &draft, &[draft.as_str()], &[draft.as_str()], T_COUNTERPART);
        expect_resp(&nullify(port, Some(token), &draft, &counterpart), "ack_addr");
        assert!(link_resident(port, Some(&bare), &counterpart), "retracted, the link stays resident (R3)");
    }
    sd.shutdown();
}

/// H1 cells 2 and 3 — the AUDIT-VIEW classes (PUB-6.64): the succession pair
/// (both members, PUB-7.63), the rail record (PUB-5.76) and the steward's
/// classification link (PUB-5.43) in the owner's PUBLISHED doc 1; the
/// consumption marker and the journal designation (PUB-4.12) in the owner's
/// private DRAFT journal (PUB-4.1). ONE code for the class, `nullify_audit_view`,
/// to the record's own ω owner; a stranger answers `not_owner`,
/// occupancy-blind — the same bytes as for a plain link at an EMPTY address of
/// the same home; the bare owner on a published home meets the publish-class
/// gate first; and a classification link with a DRAFT home is an ordinary
/// link, its owner's retraction ADMITTED (RES-207's keying).
#[test]
fn an_audit_view_class_nullify_is_refused_to_the_owner_and_masked_for_strangers() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let (sub_account, _) = bootstrap_delegate(port, 951); // a subject for the pair's slots
    let (_, stranger_signed) = signed_stranger(port, &signed, 952, 52);
    let (_, stranger_bare) = bootstrap_delegate(port, 953);

    // PUBLISHED-HOME members, deposited from the owner's signed session into
    // its doc 1: the succession pair, the rail, the classification link.
    let successor =
        typed_link_addr(port, &signed, CLAIMANT_DOC1, &[CLAIMANT_ACCOUNT], &[sub_account.as_str()], T_SUCCESSOR_OF);
    let endorsement =
        typed_link_addr(port, &signed, CLAIMANT_DOC1, &[CLAIMANT_ACCOUNT], &[successor.as_str()], T_ENDORSE);
    let rail = typed_link_addr(port, &signed, CLAIMANT_DOC1, &[sub_account.as_str()], &[CLAIMANT_DOC1], T_RAIL_RECORD);
    let classification =
        typed_link_addr(port, &signed, CLAIMANT_DOC1, &[CLAIMANT_DOC1], &[CLAIMANT_DOC1], T_STEWARD_CLASSIFICATION);
    let before = head_position(port);
    for (what, target) in [
        ("successor-of", &successor),
        ("delegator endorsement", &endorsement),
        ("rail record", &rail),
        ("steward classification (published home)", &classification),
    ] {
        // OWNER, signed: the class code.
        let v = nullify(port, Some(&signed), CLAIMANT_DOC1, target);
        assert_eq!(rejection_verdict(&v), "credential_refused:nullify_audit_view", "{what}: {v}");
        assert_eq!(v["disposition"].as_str(), Some("permanent"), "{what}: {v}");
        // BARE OWNER: slot 4 first — the record lands in the published doc 1.
        let v = nullify(port, Some(&bare), CLAIMANT_DOC1, target);
        assert_eq!(rejection_verdict(&v), "credential_refused:signed_session_required", "{what}: {v}");
        // STRANGERS, signed or bare: ω's own answer, naming the home.
        assert_not_owner(&nullify(port, Some(&stranger_signed), CLAIMANT_DOC1, target), CLAIMANT_DOC1);
        assert_not_owner(&nullify(port, Some(&stranger_bare), CLAIMANT_DOC1, target), CLAIMANT_DOC1);
        // GUEST: slot 0.
        assert_eq!(rejection_verdict(&nullify(port, None, CLAIMANT_DOC1, target)), "unauthenticated", "{what}");
        assert!(link_resident(port, None, target), "{what}: nothing was retracted");
    }
    assert_eq!(head_position(port), before, "the refusals commit nothing");

    // DRAFT-HOME members: the owner's journal is a private draft (PUB-4.1);
    // the marker names an offer link, the designation is the journal's own
    // typed self-link (PUB-4.3). Deposited bare — a draft write.
    let journal = owner_draft(port, &bare);
    let offer = format!("{CLAIMANT_DOC1}.0.2.7"); // any address in the marker's TO slot
    let accepted = format!("{CLAIMANT_DOC1}.0.1.1"); // stands in for the well-known value address
    let marker = typed_link_addr(port, &bare, &journal, &[accepted.as_str()], &[offer.as_str()], T_CONSUMPTION_MARKER);
    let designation =
        typed_link_addr(port, &bare, &journal, &[journal.as_str()], &[journal.as_str()], T_JOURNAL_DESIGNATION);
    let before = head_position(port);
    for (what, target) in [("consumption marker", &marker), ("journal designation", &designation)] {
        // The OWNER, bare and signed alike: a draft-homed record against a
        // draft-homed target takes no publish gate, so the class cell answers.
        for token in [&bare, &signed] {
            let v = nullify(port, Some(token), &journal, target);
            assert_eq!(rejection_verdict(&v), "credential_refused:nullify_audit_view", "{what}: {v}");
        }
        assert!(link_resident(port, Some(&bare), target), "{what}: PUB-4.12 — the record stands");
    }
    // A STRANGER naming the journal as home: `not_owner`, occupancy-blind —
    // byte-identical to its answer for a plain link at an EMPTY address of
    // that same link subspace.
    let empty = format!("{journal}.0.2.99");
    let (_, on_marker) = http(port, "POST", "/op", Some(&stranger_signed), nullify_frame(&journal, &marker).as_bytes());
    let (_, on_designation) = http(port, "POST", "/op", Some(&stranger_signed), nullify_frame(&journal, &designation).as_bytes());
    let (_, on_empty) = http(port, "POST", "/op", Some(&stranger_signed), nullify_frame(&journal, &empty).as_bytes());
    assert_not_owner(&json(&on_empty), &journal);
    assert_eq!(on_marker, on_empty, "the marker's occupancy is invisible to a stranger");
    assert_eq!(on_designation, on_empty, "the designation's occupancy is invisible to a stranger");
    assert_eq!(head_position(port), before, "the refusals commit nothing");

    // The classification link's second key (RES-207): a DRAFT-homed one is
    // OUTSIDE the class — an ordinary link the steward corrects by, its
    // owner's retraction ADMITTED.
    let working = owner_draft(port, &bare);
    let draft_classification =
        typed_link_addr(port, &bare, &working, &[working.as_str()], &[working.as_str()], T_STEWARD_CLASSIFICATION);
    expect_resp(&nullify(port, Some(&bare), &working, &draft_classification), "ack_addr");
    sd.shutdown();
}

/// Checks that a published tree's states are refused retraction, and a
/// private tree's land.
///
/// A snapshot, a piece and a link typed at the family's bare parent, homed in
/// a published document of the owner's: the signed owner is answered
/// `nullify_audit_view`, permanent, the bare one the publish-class gate, a
/// stranger `not_owner`; nothing commits and each link stands. The tree's
/// designation beside them is no member, and its owner's retraction lands.
/// The same three homed in a private draft are ordinary links: a stranger is
/// answered `not_owner` still, and the owner's retraction of each lands.
#[test]
fn a_published_trees_states_are_refused_retraction_and_a_private_trees_land() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let (_, stranger) = signed_stranger(port, &signed, 954, 54);
    let states = |token: &str, tree: &str| -> Vec<(&'static str, String)> {
        [("a tree state", T_TREE_STATE), ("a snapshot", T_SNAPSHOT), ("a piece", T_PIECE)]
            .map(|(what, ty)| (what, typed_link_addr(port, token, tree, &[], &[tree], ty)))
            .to_vec()
    };

    let tree = published_edition(port, &signed);
    let designation =
        typed_link_addr(port, &signed, &tree, &[CLAIMANT_DOC1], &[&tree], T_TREE_DESIGNATION);
    let published = states(&signed, &tree);
    let before = head_position(port);
    for (what, target) in &published {
        let v = nullify(port, Some(&signed), &tree, target);
        assert_eq!(rejection_verdict(&v), "credential_refused:nullify_audit_view", "{what}: {v}");
        assert_eq!(v["disposition"].as_str(), Some("permanent"), "{what}: {v}");
        let v = nullify(port, Some(&bare), &tree, target);
        assert_eq!(
            rejection_verdict(&v),
            "credential_refused:signed_session_required",
            "{what}: {v}"
        );
        assert_not_owner(&nullify(port, Some(&stranger), &tree, target), &tree);
        assert!(link_resident(port, None, target), "{what}: nothing was retracted");
    }
    assert_eq!(head_position(port), before, "the refusals commit nothing");
    expect_resp(&nullify(port, Some(&signed), &tree, &designation), "ack_addr");

    let look = owner_draft(port, &bare);
    for (what, target) in &states(&bare, &look) {
        assert_not_owner(&nullify(port, Some(&stranger), &look, target), &look);
        let v = nullify(port, Some(&bare), &look, target);
        assert_eq!(v["resp"].as_str(), Some("ack_addr"), "{what} in a private tree: {v}");
    }
    sd.shutdown();
}

/// Checks that a tree's names are refused retraction only where their
/// published home holds a snapshot.
///
/// A path, a mode's value and a symlink, each homed in a document of the
/// owner's. Beside a snapshot, or a state typed at the family's bare parent,
/// in a published home, the owner is answered `nullify_audit_view` and a
/// stranger `not_owner`. In a published home that holds no state, though
/// others of the owner's do, or a piece alone, and in a private home that
/// holds a snapshot, each is an ordinary link and its owner's retraction
/// lands.
#[test]
fn a_trees_names_are_refused_retraction_only_beside_a_snapshot_in_a_published_home() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let (_, stranger) = signed_stranger(port, &signed, 955, 55);
    for (what, tree, state, refused) in [
        ("a snapshot", published_edition(port, &signed), Some(T_SNAPSHOT), true),
        ("a state typed at the parent", published_edition(port, &signed), Some(T_TREE_STATE), true),
        ("no state", published_edition(port, &signed), None, false),
        ("a piece alone", published_edition(port, &signed), Some(T_PIECE), false),
        ("a snapshot, in a private home", owner_draft(port, &bare), Some(T_SNAPSHOT), false),
    ] {
        if let Some(ty) = state {
            typed_link_addr(port, &signed, &tree, &[], &[&tree], ty);
        }
        for ty in [T_PATH, T_EXECUTABLE, T_SYMLINK] {
            let name = typed_link_addr(port, &signed, &tree, &[], &[CLAIMANT_DOC1], ty);
            assert_not_owner(&nullify(port, Some(&stranger), &tree, &name), &tree);
            let v = nullify(port, Some(&signed), &tree, &name);
            if refused {
                assert_eq!(
                    rejection_verdict(&v),
                    "credential_refused:nullify_audit_view",
                    "{ty} beside {what}: {v}"
                );
                assert!(link_resident(port, None, &name), "{ty} beside {what}: it stands");
            } else {
                assert_eq!(v["resp"].as_str(), Some("ack_addr"), "{ty} beside {what}: {v}");
            }
        }
    }
    sd.shutdown();
}

/// REG-1.44, REG-1.46 — THE REGISTRY'S AUDIT-VIEW CLASSES: the routed entry
/// adds three members to the class list and no code. A committed BINDING's
/// `nullify` by its owner — the claimant, the binding-writing account — is
/// refused `nullify_audit_view`, permanent, the binding standing; a link
/// typed the policy link's own reading `3.58.1` and one typed LIFTED
/// `3.57.2` — link-alone rows, ordinary attested link writes from the
/// signed session into doc 1 — are refused the same by prefix of their
/// kinds (REG-1.21). And the ENDPOINT's `nullify` by the org COMMITS
/// (REG-1.11): the deposit leaves the active view and the one before it
/// stands — the endpoint is no member, its org's own retraction effective.
#[test]
fn the_registry_classes_refuse_a_nullify_and_the_endpoints_commits() {
    let (_dir, sd, port) = claimed_board();
    let console = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let (node_account, _) = bootstrap_delegate(port, 971);
    let node_signed = hire(port, &console, CLAIMANT_DOC1, &node_account, 971, &distinct_key(71));
    let binding = deposit_binding(port, &console, "1.2", Some(&node_account), None);
    let own_reading = typed_link_addr(port, &console, CLAIMANT_DOC1, &[CLAIMANT_DOC1], &[], T_POLICY_LINK_OWN);
    let lifted = typed_link_addr(port, &console, CLAIMANT_DOC1, &[CLAIMANT_DOC1], &[], T_TAKEDOWN_LIFTED);
    let before = head_position(port);
    for (what, target) in [
        ("the binding", &binding),
        ("the policy link's own reading", &own_reading),
        ("lifted", &lifted),
    ] {
        let v = nullify(port, Some(&console), CLAIMANT_DOC1, target);
        assert_eq!(rejection_verdict(&v), "credential_refused:nullify_audit_view", "{what}: {v}");
        assert_eq!(v["disposition"].as_str(), Some("permanent"), "{what}: {v}");
        assert!(link_resident(port, None, target), "{what}: nothing was retracted");
    }
    assert_eq!(head_position(port), before, "the refusals commit nothing");

    // THE ENDPOINT (REG-1.11): the org's own `nullify` of its latest deposit
    // commits, and the active view answers the deposit before it.
    let doc1 = create_doc(port, &node_signed, &node_account);
    let first = deposit_endpoint(port, &node_signed, &doc1, &["https://acme.example"], None);
    let second = deposit_endpoint(port, &node_signed, &doc1, &["https://acme.example.net"], Some(&first));
    let active = |port: u16| -> Vec<String> {
        let v = op(
            port,
            None,
            &format!(
                r#"{{"op":"find_links_ftt","q":{{"home":"any","from":"any","to":"any","ty":[{{"start":"{T_ENDPOINT}","width":"0.0.0.0.0.0.0.0.1"}}]}}}}"#
            ),
        );
        expect_resp(&v, "addrs")["addrs"]
            .as_array()
            .expect("addrs")
            .iter()
            .map(|a| a.as_str().expect("an address").to_string())
            .collect()
    };
    assert_eq!(active(port), [first.clone(), second.clone()]);
    expect_resp(&nullify(port, Some(&node_signed), &doc1, &second), "ack_addr");
    assert_eq!(active(port), std::slice::from_ref(&first), "the deposit before it stands current");
    sd.shutdown();
}

/// THE OWNER'S LINE IS ITS OWNER'S TO TAKE BACK (PUB-2992): the `nullify` of
/// it by the account it is homed in commits, and one by another account's
/// session is refused, the link standing.
#[test]
fn an_owners_line_is_taken_back_by_its_owner_and_by_nobody_else() {
    let (_dir, sd, port) = claimed_board();
    let console = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let (other_account, _) = bootstrap_delegate(port, 973);
    let other = hire(port, &console, CLAIMANT_DOC1, &other_account, 973, &distinct_key(73));
    let other_doc1 = create_doc(port, &other, &other_account);
    let (_, v) = deposit_registry_record(port, &console, CLAIMANT_DOC1, T_ALLOW_LINE, &[], &allow_line_body("1.0.1.0.64.0.1.1", None));
    let line = acked_addr(expect_resp(&v, "ack_addr"));
    let v = nullify(port, Some(&other), &other_doc1, &line);
    assert_eq!(v["code"].as_str(), Some("not_owner"), "{v}");
    let stands = || op(port, None, &format!(r#"{{"op":"read_link","links":["{line}"]}}"#))["links"][0]["retracted_at"].is_null();
    assert!(stands(), "nothing was retracted");
    expect_resp(&nullify(port, Some(&console), CLAIMANT_DOC1, &line), "ack_addr");
    assert!(!stands(), "its owner's own retraction lands");
    sd.shutdown();
}

/// REG-1.43 to REG-1.46 — THE REGISTRATION's RECORDS REST ON THE AUDIT VIEW,
/// AND ITS VOUCH ON THE ACTIVE ONE. A `nullify` of a REQUEST of either kind
/// by its writer, of each of the three ANSWERS and of the APPROVAL link by
/// the registrar — each by the owner of its own home — is refused
/// `nullify_audit_view`, permanent, the link standing and nothing
/// committed: they are read at their own positions with the attestations,
/// and a correction is a further answer. THE VOUCH's `nullify` from its own
/// home COMMITS — it is its voucher's withdrawal (REG-4.185) — which is why
/// the class sits at each row's own address and at no address above them,
/// where a prefix would take the vouch with it. And the rows that carry no
/// deposit are no members (REG-1.22, REG-1.46): a link typed the kind's own
/// row or a parent row, which names no record, is retracted by its owner.
#[test]
fn the_registration_rows_refuse_a_nullify_and_the_vouchs_lands() {
    let (_dir, sd, port) = claimed_board();
    let console = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let (writer_account, _) = bootstrap_delegate(port, 972);
    let writer = hire(port, &console, CLAIMANT_DOC1, &writer_account, 972, &distinct_key(72));
    let writer_doc1 = create_doc(port, &writer, &writer_account);
    let record = |signed: &str, home: &str, ty: &str, to: &str, body: String| -> String {
        let (_, v) = deposit_registry_record(port, signed, home, ty, &[to], &body);
        acked_addr(expect_resp(&v, "ack_addr"))
    };
    let shape = |ty: &str| ty.strip_prefix("1.1.0.1.0.1.0.").expect("a commons type").to_string();
    let request = |ty: &str| record(&writer, &writer_doc1, ty, CLAIMANT_ACCOUNT, request_body(ty, &shape(ty)));
    let fresh = request(T_REQUEST_FRESH);
    let carries_on = request(T_REQUEST_BOARD_CARRIES_ON);
    let answer = |ty: &str| record(&console, CLAIMANT_DOC1, ty, &fresh, answer_body(ty));
    let (approved, refused, denied) =
        (answer(T_REPLY_APPROVED), answer(T_REPLY_REFUSED), answer(T_REPLY_DENIED));
    let vouch = record(&writer, &writer_doc1, T_VOUCH, CLAIMANT_ACCOUNT, vouch_body(None));
    let approval = typed_link_addr(port, &console, CLAIMANT_DOC1, &[&approved], &[&fresh], T_APPROVAL);

    let before = head_position(port);
    for (what, owner, home, target) in [
        ("a fresh request", &writer, writer_doc1.as_str(), &fresh),
        ("a board-carries-on request", &writer, writer_doc1.as_str(), &carries_on),
        ("the approved answer", &console, CLAIMANT_DOC1, &approved),
        ("the refused answer", &console, CLAIMANT_DOC1, &refused),
        ("the denied answer", &console, CLAIMANT_DOC1, &denied),
        ("the approval link", &console, CLAIMANT_DOC1, &approval),
    ] {
        let v = nullify(port, Some(owner), home, target);
        assert_eq!(rejection_verdict(&v), "credential_refused:nullify_audit_view", "{what}: {v}");
        assert_eq!(v["disposition"].as_str(), Some("permanent"), "{what}: {v}");
        assert!(link_resident(port, None, target), "{what}: nothing was retracted");
    }
    assert_eq!(head_position(port), before, "the refusals commit nothing");

    // The links of one type standing on the ACTIVE view, as a guest finds
    // them.
    let active = |ty: &str| -> Vec<String> {
        let v = op(
            port,
            None,
            &format!(
                r#"{{"op":"find_links_ftt","q":{{"home":"any","from":"any","to":"any","ty":[{{"start":"{ty}","width":"0.0.0.0.0.0.0.0.0.1"}}]}}}}"#
            ),
        );
        expect_resp(&v, "addrs")["addrs"]
            .as_array()
            .expect("addrs")
            .iter()
            .map(|a| a.as_str().expect("an address").to_string())
            .collect()
    };

    // THE VOUCH: its own `nullify` from its own home lands, its withdrawal —
    // the vouch leaves the active view, where it is read.
    assert_eq!(active(T_VOUCH), std::slice::from_ref(&vouch));
    expect_resp(&nullify(port, Some(&writer), &writer_doc1, &vouch), "ack_addr");
    assert!(active(T_VOUCH).is_empty(), "the vouch is withdrawn");

    // No member by the leaf row's grain: a link typed the kind's own row or
    // a parent row names no record, and its owner's `nullify` lands.
    for row in [T_REGISTRATION, T_REQUEST, T_REPLY] {
        let plain = typed_link_addr(port, &console, CLAIMANT_DOC1, &[CLAIMANT_DOC1], &[], row);
        expect_resp(&nullify(port, Some(&console), CLAIMANT_DOC1, &plain), "ack_addr");
    }
    sd.shutdown();
}

/// THE SUPERSESSION CLAIM (PUB-6.64; the link-sets wire-lane decision 3 and
/// sweep-4 O6 (b)): a claim whose `new` is homed in a PUBLISHED document and
/// whose `old` is its maker's OWN joins PUB-6.64's class — a fact of its
/// maker's own past act that no act legitimately retracts, refused so the
/// ACTIVE view's claim reads stay exact — and a claim whose
/// `new` is PRIVATE stays an ordinary link, its retraction the one
/// correction path for a wrong claim. Every claim here names the claimant's
/// own link as `old`; one over another's link is the next test's. The
/// accept's pair (`accept_originals.rs`): `L` in the private notes `N` on P
/// in the published `E`, its copy `L′` in `E`, the claim `C` in `N`. The
/// OWNER's `nullify` of `C`, bare and signed alike — `N` is a draft, so no
/// publish gate stands ahead — is `nullify_audit_view`, permanent; a
/// STRANGER, signed or bare, answers `not_owner` naming the home,
/// occupancy-blind; the GUEST `unauthenticated`; nothing commits and `C`
/// stays active. A claim homed in `E` itself meets the publish gate first
/// (bare) and the class (signed). And a notes-internal claim — `L2`
/// superseded by `L3`, both in `N` — is RETRACTED by its owner's `nullify`:
/// it leaves the active view and stays on the audit view. M7's own
/// engine-direct claim retractions stand: the refusal is the daemon's.
#[test]
fn a_supersession_claims_nullify_is_refused_where_its_new_is_published_and_lands_where_private() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let (_, stranger_signed) = signed_stranger(port, &signed, 981, 81);
    let (_, stranger_bare) = bootstrap_delegate(port, 982);
    let citation = addrs_slot(&["1.1.0.1.0.1.0.3.13"]);
    let none = r#"{"addrs":[]}"#;

    // E published with P; N private with Z; L in N citing P; L′ the copy in
    // E (signed, attested); C the claim in N (bare: N is a draft).
    let e = edition_with(port, &signed, "the quick brown fox");
    let n = draft_with(port, &bare, "a note on the fox");
    let original = acked_addr(&op(port, Some(&bare), &link_frame(&n, &vspec(&e, 1, 9), &vspec(&n, 1, 6), &citation)));
    let copy = acked_addr(&op(port, Some(&signed), &link_frame(&e, &vspec(&e, 1, 9), &vspec(&n, 1, 6), &citation)));
    let claim = acked_addr(&op(port, Some(&bare), &assert_sup_frame(&n, &original, &copy)));
    assert_eq!(claims_in(port, Some(&bare), &original, "active"), vec![claim.clone()], "the claim stands");
    let before = head_position(port);

    // THE OWNER, bare and signed: the class cell — the claim's home is a
    // draft (no publish gate), its `new` is homed in the published E.
    for token in [&bare, &signed] {
        let v = nullify(port, Some(token), &n, &claim);
        assert_eq!(rejection_verdict(&v), "credential_refused:nullify_audit_view", "{v}");
        assert_eq!(v["disposition"].as_str(), Some("permanent"), "{v}");
        assert_eq!(v["op"].as_str(), Some("nullify"), "{v}");
    }
    // STRANGERS: ω's own answer naming the home, byte-identical to their
    // answer for an EMPTY address of the same link subspace; the GUEST: slot 0.
    let empty = format!("{n}.0.2.99");
    for token in [&stranger_signed, &stranger_bare] {
        let (_, on_claim) = http(port, "POST", "/op", Some(token), nullify_frame(&n, &claim).as_bytes());
        let (_, on_empty) = http(port, "POST", "/op", Some(token), nullify_frame(&n, &empty).as_bytes());
        assert_not_owner(&json(&on_empty), &n);
        assert_eq!(on_claim, on_empty, "the claim's class is invisible to a stranger");
    }
    assert_eq!(rejection_verdict(&nullify(port, None, &n, &claim)), "unauthenticated");
    assert_eq!(head_position(port), before, "the refusals commit nothing");
    assert_eq!(claims_in(port, Some(&bare), &original, "active"), vec![claim.clone()], "the claim stays active");
    assert!(link_resident(port, Some(&bare), &claim), "and resident");

    // A claim homed in the PUBLISHED E, its `new` a second copy in E: the
    // bare owner meets the publish-class gate first (slot 4 before slot 5),
    // the signed owner the class.
    let second = acked_addr(&op(port, Some(&signed), &link_frame(&e, &vspec(&e, 1, 9), none, &citation)));
    let claim_in_e = acked_addr(&op(port, Some(&signed), &assert_sup_frame(&e, &copy, &second)));
    assert_eq!(rejection_verdict(&nullify(port, Some(&bare), &e, &claim_in_e)), "credential_refused:signed_session_required");
    assert_eq!(rejection_verdict(&nullify(port, Some(&signed), &e, &claim_in_e)), "credential_refused:nullify_audit_view");
    assert_eq!(claims_in(port, Some(&signed), &copy, "active"), vec![claim_in_e], "the published-homed claim stands too");

    // THE PRIVATE `new`: a notes-internal edit's claim is an ordinary link —
    // its owner's retraction LANDS, the claim leaves the active view and
    // stays on the audit view (R3: `readlink` and the audit view keep it).
    let l2 = acked_addr(&op(port, Some(&bare), &link_frame(&n, &vspec(&n, 1, 3), none, &citation)));
    let l3 = acked_addr(&op(port, Some(&bare), &link_frame(&n, &vspec(&n, 1, 6), none, &citation)));
    let private_claim = acked_addr(&op(port, Some(&bare), &assert_sup_frame(&n, &l2, &l3)));
    assert_eq!(claims_in(port, Some(&bare), &l2, "active"), vec![private_claim.clone()]);
    let retraction = acked_addr(&nullify(port, Some(&bare), &n, &private_claim));
    assert_eq!(retraction, format!("{n}.0.2.6"), "the retraction, N's next link");
    assert!(claims_in(port, Some(&bare), &l2, "active").is_empty(), "retracted: the claim leaves the active view");
    assert_eq!(claims_in(port, Some(&bare), &l2, "audit"), vec![private_claim], "and stays on the audit view");
    sd.shutdown();
}

/// THE SUPERSESSION CLAIM OVER ANOTHER's LINK (PUB-6.64's owner key on an
/// ordinary `old`; the link-sets design's sweep-4 O6 (b)): `assert_sup`
/// gates the claim's home alone, so the claimant may name a STRANGER's public
/// link as `old` beside its own published copy as `new`. That claim records
/// no act of its maker's own and stays an ordinary link: the stranger, owner
/// of the `old` endpoint and not of the claim, answers `not_owner` naming the
/// claim, and the claim's MAKER retracts it — the claim leaves the active
/// view and stays on the audit view. Its twin over the maker's own link
/// stays refused (the test above), and so does a trail over a credential
/// naming its maker, homed in another account's doc 1 (the test below).
#[test]
fn a_supersession_claim_over_anothers_link_is_retracted_by_its_maker() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let (s_account, s_signed) = signed_stranger(port, &signed, 983, 83);
    let s_home = create_doc(port, &s_signed, &s_account);
    let s_draft = create_doc(port, &s_signed, &s_account);
    let citation = addrs_slot(&["1.1.0.1.0.1.0.3.13"]);
    let none = r#"{"addrs":[]}"#;

    // E published, N private; `copy` the claimant's link in E; `foreign` the
    // stranger's link in its own published home; the claim in N, from the
    // bare owner (N is a draft), `foreign` superseded by `copy`.
    let e = edition_with(port, &signed, "the quick brown fox");
    let n = draft_with(port, &bare, "a note on the fox");
    let copy = acked_addr(&op(port, Some(&signed), &link_frame(&e, &vspec(&e, 1, 9), none, &citation)));
    let foreign = acked_addr(&op(port, Some(&s_signed), &link_frame(&s_home, &vspec(&e, 1, 9), none, &citation)));
    let claim = acked_addr(&op(port, Some(&bare), &assert_sup_frame(&n, &foreign, &copy)));
    assert_eq!(claims_in(port, Some(&bare), &foreign, "active"), vec![claim.clone()], "the claim stands");

    // The `old` endpoint's owner, filing from a home of its own: ω on the
    // claim, `not_owner` naming it — the claim is not its to retract.
    assert_not_owner(&nullify(port, Some(&s_signed), &s_draft, &claim), &claim);
    assert_eq!(claims_in(port, Some(&bare), &foreign, "active"), vec![claim.clone()], "the claim stays active");

    // The MAKER's retraction lands: the claim leaves the active view and
    // stays on the audit view.
    expect_resp(&nullify(port, Some(&bare), &n, &claim), "ack_addr");
    assert!(claims_in(port, Some(&bare), &foreign, "active").is_empty(), "retracted: the claim leaves the active view");
    assert_eq!(claims_in(port, Some(&bare), &foreign, "audit"), vec![claim], "and stays on the audit view");
    sd.shutdown();
}

/// THE FIRST ROTATION's TRAIL (PUB-6.64's key on a credential-typed `old`;
/// AUTH-5.59 step 2; skep #677): a genesis enrollment is homed in its
/// subject's genesis registry — the claimant's doc 1 for a bootstrap-delegated
/// account, the delegator's for a hired agent (AUTH-2.62, AUTH-2.127) — so the
/// trail of the subject's first rotation, homed in the subject's own doc 1,
/// names as `old` a link in another account's home. The genesis names the
/// subject, so the trail records the subject's own act: for a REGISTRAR-KEYED
/// account (the claimant keys `R`, bootstrap-delegated) and a HIRED AGENT (`R`
/// keys `A`, a later child of its own), T2 enrolls a fresh key from the old
/// key's session and T3 writes the trail, and every session as the subject —
/// the old key's full session, the fresh key's full and content sessions — is
/// refused `nullify_audit_view`, permanent: nothing commits, and the trail
/// stays the active claim over the genesis, the read a resumed rotation finds
/// it by. A claim over another account's ordinary link stays retractable by
/// its maker (the test above).
#[test]
fn a_first_rotations_trail_over_a_genesis_another_account_wrote_is_refused_retraction() {
    let (_dir, sd, port) = claimed_board();
    let claimant = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());

    // R, bootstrap-delegated: its genesis written by the claimant into the
    // claimant's doc 1, its home minted from its own signed session.
    let (r, _) = bootstrap_delegate(port, 984);
    let r_genesis = enroll_link(port, &claimant, CLAIMANT_DOC1, &r, 84);
    let r_signed = open_signed_session(port, 984, &distinct_key(84));
    let r_doc1 = create_doc(port, &r_signed, &r);
    // A, a later child of R's — R's first is the agent space, which takes no
    // genesis (RES-80) — its genesis written by R into R's doc 1.
    reserve_agent_space(port, &r_signed, &r, 100_985);
    let (a, _) = delegate_under(port, &r_signed, &r, 985);
    let a_genesis = enroll_link(port, &r_signed, &r_doc1, &a, 85);
    let a_signed = open_signed_session(port, 985, &distinct_key(85));
    let a_doc1 = create_doc(port, &a_signed, &a);

    for (account, principal, doc1, genesis, old, fresh) in [
        (&r, 984, &r_doc1, &r_genesis, &r_signed, 86),
        (&a, 985, &a_doc1, &a_genesis, &a_signed, 87),
    ] {
        // T2, then T3: the trail from the genesis to the fresh key's
        // enrollment, homed in the subject's own doc 1.
        let new = enroll_link(port, old, doc1, account, fresh);
        let trail = acked_addr(&op(port, Some(old), &assert_sup_frame(doc1, genesis, &new)));
        assert_eq!(
            claims_in(port, Some(old), genesis, "active"),
            vec![trail.clone()],
            "{account}'s trail stands"
        );
        let fresh_full = open_signed_session(port, principal, &distinct_key(fresh));
        let fresh_content = open_content_session(port, principal, &distinct_key(fresh));
        let before = head_position(port);
        for (session, which) in [
            (old, "the old key's full session"),
            (&fresh_full, "the fresh key's full session"),
            (&fresh_content, "the fresh key's content session"),
        ] {
            let v = nullify(port, Some(session), doc1, &trail);
            assert_eq!(
                rejection_verdict(&v),
                "credential_refused:nullify_audit_view",
                "{account}, {which}: {v}"
            );
            assert_eq!(v["disposition"].as_str(), Some("permanent"), "{account}, {which}: {v}");
        }
        assert_eq!(head_position(port), before, "{account}: the refusals commit nothing");
        assert_eq!(
            claims_in(port, Some(old), genesis, "active"),
            vec![trail],
            "{account}: the trail stays active"
        );
    }
    sd.shutdown();
}

/// H1 cell 4 — the NEGATIVE cell that keeps the classifier honest (PUB-6.32,
/// PUB-6.64's exclusion): the R20 edition claim is read under the ACTIVE
/// view, so its owner's `nullify` clears the state its faces read and is
/// ADMITTED — for the class address and for a descriptive subtype alike.
#[test]
fn the_edition_claim_s_owner_retraction_is_admitted() {
    let (_dir, sd, port, signed) = claimant_signed();
    let edition = acked_addr(&op(
        port,
        Some(&signed),
        &format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}","published":true}}"#),
    ));
    let claim = typed_link_addr(port, &signed, &edition, &[edition.as_str()], &[CLAIMANT_DOC1], T_EDITION);
    let expanded =
        typed_link_addr(port, &signed, &edition, &[edition.as_str()], &[CLAIMANT_DOC1], T_EDITION_EXPANDED);
    for target in [&claim, &expanded] {
        expect_resp(&nullify(port, Some(&signed), &edition, target), "ack_addr");
    }
    // …and a BARE owner's retraction in the published edition meets the
    // publish-class gate, as any published-homed write does — the gate's
    // `nullify` row, not a class refusal.
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let third = typed_link_addr(port, &signed, &edition, &[edition.as_str()], &[CLAIMANT_DOC1], T_EDITION);
    assert_eq!(
        rejection_verdict(&nullify(port, Some(&bare), &edition, &third)),
        "credential_refused:signed_session_required"
    );
    sd.shutdown();
}

/// H1 cell 5 — the ORDERING PINS. (a) PUB-6.9: ω on the TARGET fires ahead of
/// every occupancy test — a stranger's `nullify` of an EMPTY address in a
/// draft's link subspace, filed from a home of its own, answers `not_owner`
/// naming the target, never `bad_target`. (b) PUB-6.36 slot 4 ahead of slot
/// 5 and of occupancy: a bare owner's `nullify` of an EMPTY address in its own
/// published doc 1 answers `signed_session_required`, where the signed owner
/// reaches the store's `bad_target`. (c) PUB-6.10's byte-identity, extended
/// to the two new cells: a stranger's answers on a grant-typed, an
/// audit-class, a credential-typed and a plain target in the owner's doc 1
/// are ONE body — the same bytes, one assertion over the four.
#[test]
fn the_ordering_pins_hold_across_every_target_class() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let (s_account, s_bare) = bootstrap_delegate(port, 961);
    let s_home = own_draft(port, &s_bare, &s_account);

    // (a) An EMPTY address in the OWNER's draft, from the stranger's own home.
    // Past the draft's NEXT link address (`.0.2.1`, which a retraction filed
    // there would itself occupy — M7's born-nullified case), so the address
    // is empty AND not this call's own fresh emitter.
    let draft = owner_draft(port, &bare);
    let empty_in_draft = format!("{draft}.0.2.5");
    assert_not_owner(&nullify(port, Some(&s_bare), &s_home, &empty_in_draft), &empty_in_draft);
    // …and the owner itself, naming the same empty address, reaches the
    // store's occupancy test: the order is ω, then occupancy.
    assert_eq!(rejection_verdict(&nullify(port, Some(&bare), &draft, &empty_in_draft)), "bad_target");

    // (b) An EMPTY address in the owner's PUBLISHED doc 1: the bare owner is
    // told to sign, never what occupies the address; the signed owner meets
    // the store's `bad_target`.
    let empty_in_home = format!("{CLAIMANT_DOC1}.0.2.99");
    assert_eq!(
        rejection_verdict(&nullify(port, Some(&bare), CLAIMANT_DOC1, &empty_in_home)),
        "credential_refused:signed_session_required"
    );
    assert_eq!(rejection_verdict(&nullify(port, Some(&signed), CLAIMANT_DOC1, &empty_in_home)), "bad_target");

    // (c) Four targets in the owner's doc 1, one stranger, one body.
    let (grantee, _) = bootstrap_delegate(port, 962);
    let grant = deposit_grant(port, &signed, CLAIMANT_DOC1, &draft, Some(&grantee));
    let rail = typed_link_addr(port, &signed, CLAIMANT_DOC1, &[grantee.as_str()], &[CLAIMANT_DOC1], T_RAIL_RECORD);
    let credential = credential_link(port, &signed, 63);
    let ghost = format!("{CLAIMANT_DOC1}.0.3.6.1");
    let plain = typed_link_addr(port, &signed, CLAIMANT_DOC1, &[], &[], &ghost);
    let (_, s_signed) = signed_stranger(port, &signed, 964, 64);
    let bodies: Vec<Vec<u8>> = [&grant, &rail, &credential, &plain]
        .iter()
        .map(|target| {
            let frame = nullify_frame(CLAIMANT_DOC1, target.as_str());
            http(port, "POST", "/op", Some(&s_signed), frame.as_bytes()).1
        })
        .collect();
    assert_not_owner(&json(&bodies[3]), CLAIMANT_DOC1);
    assert!(
        bodies.iter().all(|b| *b == bodies[3]),
        "a stranger's answer is one body across every target class:\n grant:      {}\n audit:      {}\n credential: {}\n plain:      {}",
        String::from_utf8_lossy(&bodies[0]),
        String::from_utf8_lossy(&bodies[1]),
        String::from_utf8_lossy(&bodies[2]),
        String::from_utf8_lossy(&bodies[3])
    );
    // The same four from the OWNER's signed session: three tokens and one
    // ack — the plain link's retraction lands — which is what the stranger's
    // one body is masking.
    assert_eq!(rejection_verdict(&nullify(port, Some(&signed), CLAIMANT_DOC1, &grant)), "credential_refused:nullify_not_revocation");
    assert_eq!(rejection_verdict(&nullify(port, Some(&signed), CLAIMANT_DOC1, &rail)), "credential_refused:nullify_audit_view");
    assert_eq!(rejection_verdict(&nullify(port, Some(&signed), CLAIMANT_DOC1, &credential)), "credential_refused:nullify_not_retraction");
    // The credential cell is scoped on the TARGET's owner too (PUB-6.10):
    // a signed stranger filing from a home IT OWNS against the claimant's
    // credential link answers ω's `not_owner` naming the target — never the
    // shape token, which would tell it the target's class.
    let (s_account2, s_signed2) = signed_stranger(port, &signed, 965, 65);
    let s_own = own_draft(port, &s_signed2, &s_account2);
    assert_not_owner(&nullify(port, Some(&s_signed2), &s_own, &credential), &credential);
    expect_resp(&nullify(port, Some(&signed), CLAIMANT_DOC1, &plain), "ack_addr");
    sd.shutdown();
}

/// THE SUPERSESSION CLAIM OVER TWO VERSION MEMBERS (the merge bridge lane,
/// brief A; skep #805): a publication's `supersede` entry deposits, in the
/// edition `E`, the claim that the daughter `E.1.1` is superseded by the
/// member it mints — `new` a published member, `old` a member of the
/// claimant's own chain — so the claim joins PUB-6.64's class as a fact of a
/// past act no act retracts: the OWNER's signed `nullify` is
/// `nullify_audit_view`, permanent (the bare owner meets the publish-class
/// gate first, `E` being published); a STRANGER, signed or bare, answers
/// `not_owner` naming the home, byte-identical to its answer for an empty
/// address of the same subspace; the GUEST `unauthenticated`; nothing
/// commits, the claim stays active and `in_claims` at the daughter still
/// answers it.
#[test]
fn a_merged_versions_claim_over_its_daughter_is_refused_retraction() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let (_, stranger_signed) = signed_stranger(port, &signed, 983, 83);
    let (_, stranger_bare) = bootstrap_delegate(port, 984);
    // E's chain: E.1 from D1, the head E.2 from D2, the daughter E.1.1 from
    // D3 shot off E.1 once the head had moved; then the merged version E.3
    // from D4, naming the daughter.
    let e = published_edition(port, &signed);
    let text_ispan = |d: &str| ispan(d, &format!("{d}.0.1.1"), 3);
    let d1 = draft_with(port, &bare, "abc");
    let e1 = shot(port, &signed, &e, None, Some(&d1), &[text_ispan(&d1)]);
    let d2 = draft_with(port, &bare, "def");
    let e2 = shot(port, &signed, &e, Some((&e1, 3)), Some(&d2), &[text_ispan(&d2)]);
    let d3 = draft_with(port, &bare, "ghi");
    let e11 = shot(port, &signed, &e, Some((&e1, 3)), Some(&d3), &[text_ispan(&d3)]);
    assert_eq!((e1.as_str(), e2.as_str(), e11.as_str()), (format!("{e}.1").as_str(), format!("{e}.2").as_str(), format!("{e}.1.1").as_str()));
    let d4 = draft_with(port, &bare, "jkl");
    let mut frame: Value = serde_json::from_str(&publish_frame(&e, Some((&e2, 3)), Some(&d4), &[text_ispan(&d4)])).expect("a frame");
    frame["supersede"] = serde_json::json!([e11]);
    let member = acked_addr(&op(port, Some(&signed), &frame.to_string()));
    assert_eq!(member, format!("{e}.3"));
    let claim = format!("{e}.0.2.1");
    assert_eq!(claims_in(port, None, &e11, "active"), vec![claim.clone()], "the claim stands at the daughter");
    let before = head_position(port);

    // THE OWNER: the class, signed; the publish-class gate first, bare.
    let v = nullify(port, Some(&signed), &e, &claim);
    assert_eq!(rejection_verdict(&v), "credential_refused:nullify_audit_view", "{v}");
    assert_eq!(v["disposition"].as_str(), Some("permanent"), "{v}");
    assert_eq!(v["op"].as_str(), Some("nullify"), "{v}");
    assert_eq!(rejection_verdict(&nullify(port, Some(&bare), &e, &claim)), "credential_refused:signed_session_required");
    // STRANGERS: ω's own answer naming the home, byte-identical to their
    // answer for an EMPTY address of the same link subspace; the GUEST: slot 0.
    let empty = format!("{e}.0.2.99");
    for token in [&stranger_signed, &stranger_bare] {
        let (_, on_claim) = http(port, "POST", "/op", Some(token), nullify_frame(&e, &claim).as_bytes());
        let (_, on_empty) = http(port, "POST", "/op", Some(token), nullify_frame(&e, &empty).as_bytes());
        assert_not_owner(&json(&on_empty), &e);
        assert_eq!(on_claim, on_empty, "the claim's class is invisible to a stranger");
    }
    assert_eq!(rejection_verdict(&nullify(port, None, &e, &claim)), "unauthenticated");
    assert_eq!(head_position(port), before, "the refusals commit nothing");
    assert_eq!(claims_in(port, None, &e11, "active"), vec![claim.clone()], "the claim stays active");
    assert!(link_resident(port, Some(&signed), &claim), "and resident");
    sd.shutdown();
}
