//! THE PUBLICATION READS AND THE PER-CLASS DUMP over the wire (PUB round
//! 2, lane 3.4): `doc_metadata` (PUB-8.12) and `edition_claims` (PUB-8.46)
//! answered through the read predicate, the `/dump` filter at the presented
//! token's class (§4), and the cache headers the four class-varying routes
//! carry (§5). The engine's own suites hold the class the world answers and
//! the filter's tree shape; this file holds the WIRE — the shapes, the
//! consult, the home filter, the two-world `/dump?at`, and the headers.
//! And the price read, `publish_cost`: its answer's members, the consult
//! over the drafts it names and the originals' homes, the guest's answer,
//! the claim a `supersede` entry is priced at, and that it writes nothing.

use crate::common;

use common::*;
use serde_json::{json, Value};

/// The EDITION class type address (commons-seeding.md `3.14 | edition`) as a
/// client names it — the type an edition claim's link carries.
const T_EDITION: &str = "1.1.0.1.0.1.0.3.14";

/// What the bytes' price holds an ispan of the request's own at, where the
/// table's figure for its kind holds every number at five bytes: the price
/// reads the request's numbers as the request spells them.
mod spelled {
    use skep_address::written::natural_len;
    use skep_address::{shift, Nat, Tumbler};
    use skep_arrangement::Ispan;
    use skep_links::{stored_tumbler_bytes, CORRESPONDENCE_RECORD_BYTES, KEPT_PLACE_BYTES, PLACED_ISPAN_BYTES};

    /// The ispan of `doc`'s content from ordinal `first`, `width` positions.
    pub fn ispan(doc: &str, first: u64, width: u64) -> Ispan {
        let start = skep_core::codec::wire_address(&format!("{doc}.0.1.{first}")).expect("a content position");
        Ispan::new(start, Nat::from(width)).expect("an ispan")
    }

    /// An ispan placed by reference, in its shot's placing record: its start
    /// and its width.
    pub fn placed(ispan: &Ispan) -> u64 {
        stored_tumbler_bytes(ispan.i_start().tumbler()) + natural_len(ispan.width())
    }

    /// The start of a piece of `ispan` at the most it is written in: the
    /// ispan's start, its ordinal the last the ispan reaches.
    fn piece_start(ispan: &Ispan) -> u64 {
        stored_tumbler_bytes(&shift(ispan.i_start().tumbler(), ispan.width()))
    }

    /// A kept place on a piece of a stray ispan: the table's change around
    /// the piece, an ispan of the request's own.
    pub fn stray_place(ispan: &Ispan) -> u64 {
        KEPT_PLACE_BYTES - PLACED_ISPAN_BYTES + piece_start(ispan) + natural_len(ispan.width())
    }

    /// A correspondence record of a piece of the draft-native `ispan`, its
    /// draft and the document published into both of the shallow end: the
    /// table's figure with `from` at a piece of the request's ispan, where
    /// the figure holds the widest a shallow span is written.
    pub fn record(ispan: &Ispan) -> u64 {
        // A tumbler with its last component the greatest under 2³².
        let widest = |tumbler: &Tumbler| {
            let comps = tumbler.iter().take(tumbler.len() - 1).cloned().chain([Nat::from(u32::MAX)]);
            stored_tumbler_bytes(&Tumbler::new(comps).expect("nonempty"))
        };
        let extent = ispan.iextent();
        let table = widest(ispan.i_start().tumbler()) + widest(extent.width());
        CORRESPONDENCE_RECORD_BYTES - table + piece_start(ispan) + stored_tumbler_bytes(extent.width())
    }
}

/// A stranger account under node 1, delegated from the bootstrap principal,
/// with its own session. Returns `(account, session)`.
fn stranger(port: u16, id: u64) -> (String, String) {
    let boot = open_session(port, 0);
    let v = op(port, Some(&boot), r#"{"op":"next_account_prefix","parent":"1"}"#);
    let account =
        expect_resp(&v, "maybe_addr")["addr"].as_str().expect("a delegable prefix").to_string();
    let v = op(
        port,
        Some(&boot),
        &format!(r#"{{"op":"delegate","new_prefix":"{account}","new_id":{id}}}"#),
    );
    expect_resp(&v, "ack_addr");
    (account.clone(), open_session(port, id))
}

/// A private draft under the claimant's account holding `text` from ordinal 1.
fn private_draft(port: u16, owner: &str, text: &str) -> String {
    let d = acked_addr(&op(
        port,
        Some(owner),
        &format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}"}}"#),
    ));
    expect_resp(
        &op(
            port,
            Some(owner),
            &format!(
                r#"{{"op":"insert","doc":"{d}","at":{{"subspace":"1","ordinal":"1"}},"values":["{text}"]}}"#
            ),
        ),
        "ack_addr",
    );
    d
}

/// A PUBLISHED edition under the claimant's account — an explicit
/// `published:true` mint from the SIGNED session (the published-mint gate).
fn published_edition(port: u16, signed: &str) -> String {
    acked_addr(&op(
        port,
        Some(signed),
        &format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}","published":true}}"#),
    ))
}

/// Deposit an edition claim in `home` denoting `target`: a `make_link` with
/// address-form slots, from `token` — the SIGNED session for a published
/// home, a bare owner session for a private-draft home. Returns the claim's
/// address.
fn claim(port: u16, token: &str, home: &str, target: &str) -> String {
    acked_addr(&op(
        port,
        Some(token),
        &format!(
            r#"{{"op":"make_link","home":"{home}","from":{{"addrs":["{home}"]}},"to":{{"addrs":["{target}"]}},"ty":{{"addrs":["{T_EDITION}"]}}}}"#
        ),
    ))
}

fn edition_claims(port: u16, token: Option<&str>, target: &str) -> Value {
    op(port, token, &format!(r#"{{"op":"edition_claims","target":"{target}"}}"#))
}

/// The claim addresses in an `edition_claims` answer, with each row's active
/// flag, as `(claim, active)` pairs in the order returned.
fn rows(v: &Value) -> Vec<(String, bool)> {
    expect_resp(v, "edition_claims")["claims"]
        .as_array()
        .expect("claims")
        .iter()
        .map(|c| {
            (
                c["claim"].as_str().expect("claim addr").to_string(),
                c["active"].as_bool().expect("active flag"),
            )
        })
        .collect()
}

fn assert_withheld(v: &Value, doc: &str) {
    let rej = expect_resp(v, "rejected");
    assert_eq!(rej["code"].as_str(), Some("withheld"), "{v}");
    assert_eq!(rej["disposition"].as_str(), Some("reorder"), "{v}");
    assert_eq!(rej["site"]["addr"].as_str(), Some(doc), "the withheld document: {v}");
    assert!(rej.get("detail").is_none(), "withheld carries no detail: {v}");
}

fn head(port: u16) -> u64 {
    json(&get(port, "/health").1)["log_position"].as_u64().expect("log_position")
}

/// §7 item 1 — the doc-metadata read over four reader classes. The published
/// home is readable by all; a private draft takes the doc-argument consult,
/// so the guest and a stranger are withheld and the owner and a grantee read
/// it. The owner account is CARRIED, exact.
#[test]
fn doc_metadata_serves_the_publication_state_per_class() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let (b_account, b) = stranger(port, 910);

    // The published home: every class reads its state, owner carried exact.
    for token in [Some(owner.as_str()), None, Some(b.as_str())] {
        let v = doc_entry(port, token, CLAIMANT_DOC1);
        let meta = &v;
        assert_eq!(meta["doc"].as_str(), Some(CLAIMANT_DOC1), "the trunk document: {v}");
        assert_eq!(meta["published"].as_bool(), Some(true), "born published: {v}");
        assert_eq!(meta["owner"].as_str(), Some(CLAIMANT_ACCOUNT), "ω carried: {v}");
        assert!(meta.get("birth").is_some(), "the field is present (null before a member): {v}");
    }

    // A private draft: withheld to the guest and the stranger, read by the
    // owner (subtree) and — once granted — by the grantee (PUB-6.13's twin on
    // the read's own argument).
    let draft = private_draft(port, &owner, "s");
    assert_eq!(
        doc_entry(port, Some(&owner), &draft)["published"].as_bool(),
        Some(false),
        "the owner reads its draft's state"
    );
    assert_withheld_entry(&doc_entry(port, None, &draft), &draft);
    assert_withheld_entry(&doc_entry(port, Some(&b), &draft), &draft);
    deposit_grant(port, &signed, CLAIMANT_DOC1, &draft, Some(&b_account));
    let v = doc_entry(port, Some(&b), &draft);
    assert_eq!(
        v["owner"].as_str(),
        Some(CLAIMANT_ACCOUNT),
        "the grantee now reads it, owner carried: {v}"
    );

    // An UNREGISTERED address is fail-open at the consult and takes the
    // store's own registration code, never `withheld`.
    let v = doc_entry(port, Some(&owner), "1.0.1.0.71.0.1.7");
    assert_eq!(
        v["code"].as_str(),
        Some("doc_not_registered"),
        "an unregistered document answers its own code: {v}"
    );
    sd.shutdown();
}

/// §7 item 1 (the version-member row) — a version member answers its
/// DOCUMENT's state (PUB-2.15): the `doc` field is the trunk, and the birth
/// version with its base extent is what PUB-3.19's edition test images over.
#[test]
fn doc_metadata_projects_a_version_member_to_its_document() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());

    // Before any member: the birth fields are null.
    let v = doc_entry(port, Some(&signed), CLAIMANT_DOC1);
    let meta = &v;
    assert!(meta["birth"].is_null(), "no chain member yet: {v}");
    assert!(meta["birth_extent"].is_null(), "…and no extent: {v}");

    // The published home has one content element (the ceremony atom), so its
    // birth version snapshots an extent of 1.
    let member = acked_addr(&op(
        port,
        Some(&signed),
        &format!(r#"{{"op":"version","d_src":"{CLAIMANT_DOC1}"}}"#),
    ));
    assert_eq!(member, "1.0.1.0.1.1", "the birth version is the chain's first member D.1");

    // doc_metadata on the MEMBER: the doc field is the trunk, and the birth
    // version and its base extent are named.
    let v = doc_entry(port, Some(&signed), &member);
    let meta = &v;
    assert_eq!(meta["doc"].as_str(), Some(CLAIMANT_DOC1), "the member projects to its document: {v}");
    assert_eq!(meta["published"].as_bool(), Some(true), "the document's state: {v}");
    assert_eq!(meta["birth"].as_str(), Some(member.as_str()), "the birth version: {v}");
    assert_eq!(meta["birth_extent"].as_str(), Some("1"), "the ceremony atom's one element: {v}");

    // The trunk now reports the same birth, so a client images one edition's
    // content over `birth` for the edition test whichever address it holds.
    let v = doc_entry(port, Some(&signed), CLAIMANT_DOC1);
    assert_eq!(
        v["birth"].as_str(),
        Some(member.as_str()),
        "the trunk and the member name one birth version: {v}"
    );
    sd.shutdown();
}

/// THE FORK SOURCE (the fork-source design record's arm A, its ten decisions
/// owner-ruled 2026-10-17): `doc_metadata`'s `source` is the member or bare
/// document the address named was born sharing — the `version` snapshot's
/// own source, kept in the board's state — answered OF THE ADDRESS NAMED to
/// whoever may read it. An owned version answers the surface its `version`
/// took (the bare document for `D.1`, the head member for `D.2`); a
/// cross-owner fork answers the member it was taken from; the trunk, a
/// `fork`-minted document and a shot member answer `null`; `/op-at` at the
/// mint's position and after answer the same, and before it the fork is no
/// document; and a reader who may read the fork but NOT its source still
/// gets the address (decision 2): the forker, its share of the source since
/// revoked, reads its own fork's source and is withheld the source itself.
#[test]
fn doc_metadata_serves_the_source_a_fork_was_born_sharing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let (b_account, b) = stranger(port, 914);
    // The stranger's HOME first: a mint into an account without one — the
    // fork's included — is refused `mint_home_first`.
    let b_home = acked_addr(&op(
        port,
        Some(&b),
        &format!(r#"{{"op":"create_new_document","account":"{b_account}"}}"#),
    ));
    assert_eq!(b_home, format!("{b_account}.0.1"));
    let source_of = |entry: &Value| -> Value {
        assert!(entry.get("code").is_none(), "refused in its place: {entry}");
        entry["source"].clone()
    };
    let version = |token: &str, d_src: &str, flag: &str| -> String {
        acked_addr(&op(port, Some(token), &format!(r#"{{"op":"version","d_src":"{d_src}"{flag}}}"#)))
    };

    // The trunk: minted by no `version`, so the member is present and null.
    let v = doc_entry(port, Some(&signed), CLAIMANT_DOC1);
    assert!(source_of(&v).is_null(), "the trunk answers null: {v}");

    // An OWNED version of the memberless home is born sharing the bare
    // document — what its snapshot took; a second one, the chain having a
    // head, is born sharing that member. Each keeps its own for good, and
    // the trunk answers null still, never a member's.
    let d1 = version(&signed, CLAIMANT_DOC1, "");
    assert_eq!(d1, "1.0.1.0.1.1");
    assert_eq!(source_of(&doc_entry(port, Some(&signed), &d1)), json!(CLAIMANT_DOC1));
    let d2 = version(&signed, CLAIMANT_DOC1, "");
    assert_eq!(d2, "1.0.1.0.1.2");
    assert_eq!(
        source_of(&doc_entry(port, Some(&signed), &d2)),
        json!(d1),
        "an owned version answers the member it was minted against"
    );
    assert_eq!(source_of(&doc_entry(port, Some(&signed), &d1)), json!(CLAIMANT_DOC1), "noted once");
    let v = doc_entry(port, Some(&signed), CLAIMANT_DOC1);
    assert!(source_of(&v).is_null(), "the trunk still answers null: {v}");

    // A `fork` mints empty and shares nothing; a shot member is minted off
    // no source: each null.
    let forked = acked_addr(&op(port, Some(&owner), r#"{"op":"fork"}"#));
    let v = doc_entry(port, Some(&owner), &forked);
    assert!(source_of(&v).is_null(), "a `fork`-minted document: {v}");
    let staged = private_draft(port, &owner, "ab");
    let edition = published_edition(port, &signed);
    let e1 = acked_addr(&op(
        port,
        Some(&signed),
        &format!(
            r#"{{"op":"publish","doc":"{edition}","draft":"{staged}","ispans":[{{"origin":"{staged}","i_start":"{staged}.0.1.1","width":"2"}}]}}"#
        ),
    ));
    assert_eq!(e1, format!("{edition}.1"));
    let v = doc_entry(port, Some(&signed), &e1);
    assert_eq!(v["placed"].as_str(), Some("2"), "a shot member: {v}");
    assert!(source_of(&v).is_null(), "…minted off no source: {v}");

    // A CROSS-OWNER fork of the published home by the stranger — a private
    // document of its own account — is born sharing the chain's head `D.2`,
    // and says so to its reader: `doc` the fork itself, `source` the member.
    let before = head(port);
    let f = version(&b, CLAIMANT_DOC1, r#","published":false"#);
    assert!(f.starts_with(&format!("{b_account}.0.")), "a fresh document of the forker's: {f}");
    let born_at = head(port);
    let v = doc_entry(port, Some(&b), &f);
    let meta = &v;
    assert_eq!(meta["doc"].as_str(), Some(f.as_str()), "the fork is its own trunk: {v}");
    assert_eq!(meta["owner"].as_str(), Some(b_account.as_str()), "{v}");
    assert_eq!(meta["source"], json!(d2), "born sharing the head member at the mint: {v}");
    assert!(meta["birth"].is_null() && meta["placed"].is_null(), "no member, no shot: {v}");
    // The same at every position from the mint on — the trunk's chain
    // moving afterwards moves nothing — and before it, no document.
    let d3 = version(&signed, CLAIMANT_DOC1, "");
    assert_eq!(d3, "1.0.1.0.1.3");
    let after = head(port);
    assert!(after > born_at, "the third version committed");
    let frame = format!(r#"{{"op":"doc_metadata","docs":["{f}"]}}"#);
    for at in [born_at, after] {
        let v = op_at_ok(port, Some(&b), at, &frame);
        assert_eq!(source_of(&sole(&v)), json!(d2), "as of {at}: {v}");
    }
    let (st, v) = op_at(port, Some(&b), before, &frame);
    assert_eq!(st, 200, "{v}");
    assert_eq!(sole(&v)["code"].as_str(), Some("doc_not_registered"), "before the mint the fork is no document, in its place: {v}");
    assert_eq!(source_of(&doc_entry(port, Some(&b), &f)), json!(d2), "live, the trunk moved on");
    // The fork's OWN gate decides who reads it: the guest is withheld the
    // private fork, source and all.
    assert_withheld_entry(&doc_entry(port, None, &f), &f);

    // DECISION 2 — served to every reader of the fork, ungated by the
    // source's readability. A private draft of the claimant's, shared with
    // the stranger, forked by the stranger — a private source has no member,
    // so the source is the bare draft — and the share then REVOKED: the
    // forker is withheld the source and still reads its own fork's source.
    let secret = private_draft(port, &owner, "s");
    let grant = deposit_grant(port, &signed, CLAIMANT_DOC1, &secret, Some(&b_account));
    let f2 = version(&b, &secret, "");
    assert_eq!(source_of(&doc_entry(port, Some(&b), &f2)), json!(secret), "the bare draft");
    revoke_grant(port, &signed, &grant);
    assert_withheld_entry(&doc_entry(port, Some(&b), &secret), &secret);
    let v = doc_entry(port, Some(&b), &f2);
    assert_eq!(source_of(&v), json!(secret), "the fact is the fork's own, kept past the revoke: {v}");
    sd.shutdown();
}

/// THE STAGED DRAFT's SOURCE (the staging act, B3-S10): `source` is widened
/// from a `version`'s snapshot to a `stage`'s copy — a draft staged off a
/// member answers the member, one staged off the memberless home the home,
/// an alternative staged off a draft that draft — one hop, kept past the
/// source's own moves, answered to whoever may read the draft; and beside it
/// the draft's `base` and `base_copied`, which a `fork`-minted document, a
/// shot member and a `version`'s fork answer `null`.
#[test]
fn doc_metadata_serves_the_source_a_staged_draft_was_copied_from() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let read = |token: &str, doc: &str| -> (Value, Value, Value) {
        let v = doc_entry(port, Some(token), doc);
        let m = &v;
        (m["source"].clone(), m["base"].clone(), m["base_copied"].clone())
    };
    // Off the memberless home: the home, its atom counted.
    let of_home = stage_of(port, &owner, CLAIMANT_DOC1);
    let atoms = content_extent(port, &owner, CLAIMANT_DOC1).to_string();
    assert_eq!(read(&owner, &of_home), (json!(CLAIMANT_DOC1), json!(CLAIMANT_DOC1), json!(atoms)));
    // Off a member: the member.
    let d1 = acked_addr(&op(port, Some(&signed), &format!(r#"{{"op":"version","d_src":"{CLAIMANT_DOC1}"}}"#)));
    let of_member = stage_of(port, &owner, &d1);
    assert_eq!(read(&owner, &of_member), (json!(d1), json!(d1), json!(atoms)));
    // Off the bare home once it has a member: its head, as a version takes it.
    let of_bare = stage_of(port, &owner, CLAIMANT_DOC1);
    assert_eq!(read(&owner, &of_bare), (json!(d1), json!(d1), json!(atoms)), "the head, pinned at the stage");
    // An alternative: the source draft, the base inherited.
    let of_draft = stage_of(port, &owner, &of_member);
    assert_eq!(read(&owner, &of_draft), (json!(of_member), json!(d1), json!(atoms)));
    // The others answer no base: a `fork`-minted document, the member, the
    // trunk.
    let forked = acked_addr(&op(port, Some(&owner), r#"{"op":"fork"}"#));
    assert_eq!(read(&owner, &forked), (Value::Null, Value::Null, Value::Null));
    assert_eq!(read(&signed, &d1), (json!(CLAIMANT_DOC1), Value::Null, Value::Null));
    assert_eq!(read(&signed, CLAIMANT_DOC1), (Value::Null, Value::Null, Value::Null));
    // The guest is withheld the private draft, base and all.
    assert_withheld_entry(&doc_entry(port, None, &of_member), &of_member);
    sd.shutdown();
}

/// The content extent `doc` answers — `retrieve_doc_v_span_set`'s content
/// span width, `0` when the set carries none.
fn content_extent(port: u16, token: &str, doc: &str) -> u64 {
    next_content_ordinal(port, Some(token), doc) - 1
}

/// The `birth_extent` a `doc_metadata` entry carries, as the wire spells it.
fn birth_extent(entry: &Value) -> Option<&str> {
    assert!(entry.get("code").is_none(), "refused in its place: {entry}");
    entry["birth_extent"].as_str()
}

/// PUB-3.19 as RES-276 reads it, under the owner's D2 (the pack's member-state
/// row 1 — the ONE-MEMBER EDITION AS HEAD): `birth_extent` is the content the
/// home was BORN with, FROZEN at the mint. A home born with N positions, then
/// a declared deposit into `D.1` while `D.1` is still the head: the head's
/// arrangement grows (PUB-2.66) and `doc_metadata` still answers
/// `birth_extent == N`, on the trunk and on the member, on `/op` and — as of a
/// position before the deposit and one after it — on `/op-at`, the same value.
#[test]
fn birth_extent_stays_at_the_birth_content_when_the_head_takes_a_deposit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());

    // The home holds the ceremony atom, so its birth version is born with 1.
    let member = acked_addr(&op(
        port,
        Some(&signed),
        &format!(r#"{{"op":"version","d_src":"{CLAIMANT_DOC1}"}}"#),
    ));
    let born_at = head(port);
    assert_eq!(birth_extent(&doc_entry(port, Some(&signed), &member)), Some("1"));
    assert_eq!(content_extent(port, &signed, &member), 1);

    // Two declared deposits into the bare address while `D.1` is the head:
    // each lands in `D.1` (PUB-2.66) and neither joins the birth content.
    // The byte is prose — PUB-2.60's residue, the very atom RES-276 is about
    // — declared under a MEMBER type, ENROLL's (PUB-2.11, PUB-2.64).
    for (ordinal, grown) in [(2u64, 2u64), (3, 3)] {
        expect_resp(
            &op(
                port,
                Some(&signed),
                &format!(
                    r#"{{"op":"insert","doc":"{CLAIMANT_DOC1}","at":{{"subspace":"1","ordinal":"{ordinal}"}},"values":["z"],"deposit":"{T_ENROLL}"}}"#
                ),
            ),
            "ack_addr",
        );
        assert_eq!(content_extent(port, &signed, &member), grown, "the head's arrangement grew");
        for named in [CLAIMANT_DOC1, member.as_str()] {
            let v = doc_entry(port, Some(&signed), named);
            assert_eq!(birth_extent(&v), Some("1"), "the birth content did not, asked of {named}: {v}");
        }
    }

    // `/op-at`: as of the mint (before either deposit) and as of the head
    // (after both), the same value — a historical world folds the same memo.
    let after = head(port);
    assert!(after > born_at, "the deposits committed");
    let frame = format!(r#"{{"op":"doc_metadata","docs":["{CLAIMANT_DOC1}"]}}"#);
    for at in [born_at, after] {
        let v = op_at_ok(port, Some(&signed), at, &frame);
        assert_eq!(birth_extent(&sole(&v)), Some("1"), "as of {at}: {v}");
    }
    sd.shutdown();
}

/// T5(b) (iii)'s daemon half and T6(b)'s VECTOR (PUB-3.19, PUB-3.106; RES-276,
/// RES-284, RES-286's claimed half): a ONE-MEMBER edition whose claim was
/// written over its complete content (PUB-3.10), which then takes a declared
/// deposit. The claim read images the edition over `birth` / `birth_extent`:
/// the image is ADDRESS FOR ADDRESS what it was at the mint — and so byte for
/// byte, a content address naming its bytes for good — and still EQUALS the
/// claim's FROM, so the edition stays in the selection domain and the fill's
/// edition side does not fire MISMATCH — while the image over the member's
/// WHOLE arrangement is one ispan longer, which is the extent a read that
/// compared the live count would have used.
#[test]
fn a_deposited_one_member_edition_still_images_its_birth_content_under_the_claim_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let owner = open_session(port, CLAIMANT_PRINCIPAL);

    // The edition E, born by ONE shot over a staging draft's two positions
    // (PUB-3.11): its birth version E.1 holds exactly the confirmed ispans.
    let staged = private_draft(port, &owner, "ab");
    let edition = published_edition(port, &signed);
    let birth = acked_addr(&op(
        port,
        Some(&signed),
        &format!(
            r#"{{"op":"publish","doc":"{edition}","draft":"{staged}","ispans":[{{"origin":"{staged}","i_start":"{staged}.0.1.1","width":"2"}}]}}"#
        ),
    ));
    assert_eq!(birth, format!("{edition}.1"));
    // The I-addresses positions `1 ..= extent` of the birth version image to,
    // one per position — the form the claim's FROM is compared in.
    let image_over = |extent: &str| -> Vec<String> {
        let v = op(
            port,
            Some(&signed),
            &format!(
                r#"{{"op":"image","d":"{birth}","region":[{{"start":"1.1","width":"0.{extent}"}}]}}"#
            ),
        );
        expect_resp(&v, "ispans")["ispans"]
            .as_array()
            .expect("ispans")
            .iter()
            .flat_map(|ispan| {
                addresses(
                    ispan["i_start"].as_str().expect("i_start"),
                    ispan["width"].as_str().expect("width"),
                )
            })
            .collect()
    };
    let meta = doc_entry(port, Some(&signed), &edition);
    assert_eq!(meta["birth"].as_str(), Some(birth.as_str()));
    assert_eq!(birth_extent(&meta), Some("2"));
    // The edition's claim, written over its COMPLETE content at the mint
    // (PUB-3.10): its FROM names exactly the addresses the birth images to,
    // the draft's text re-minted under the edition's own I-space.
    let born_with = image_over("2");
    assert_eq!(born_with, vec![format!("{edition}.0.1.1"), format!("{edition}.0.1.2")]);
    let claim_addr = acked_addr(&op(
        port,
        Some(&signed),
        &format!(
            r#"{{"op":"make_link","home":"{edition}","from":{{"addrs":["{}","{}"]}},"to":{{"addrs":["{CLAIMANT_DOC1}"]}},"ty":{{"addrs":["{T_EDITION}"]}}}}"#,
            born_with[0], born_with[1]
        ),
    ));
    // The claim's FROM as deposited, read back off the link: one address per
    // position its spans cover.
    let claim_from = || -> Vec<String> {
        let v = op(port, Some(&signed), &format!(r#"{{"op":"read_link","links":["{claim_addr}"]}}"#));
        expect_resp(&v, "link_value")["links"][0]["link"]["slots"][0]
            .as_array()
            .expect("the FROM slot")
            .iter()
            .flat_map(|span| {
                let width = span["width"].as_str().expect("width");
                addresses(
                    span["start"].as_str().expect("start"),
                    width.rsplit('.').next().expect("a span width ends in its count"),
                )
            })
            .collect()
    };
    assert_eq!(claim_from(), born_with, "at the mint FROM and extent are equal");

    // A declared deposit into the edition while its birth version is the head
    // — prose under a MEMBER type, ENROLL's, as above.
    expect_resp(
        &op(
            port,
            Some(&signed),
            &format!(
                r#"{{"op":"insert","doc":"{edition}","at":{{"subspace":"1","ordinal":"3"}},"values":["z"],"deposit":"{T_ENROLL}"}}"#
            ),
        ),
        "ack_addr",
    );
    assert_eq!(content_extent(port, &signed, &birth), 3, "the head's arrangement grew");

    // The claim read, run as a client runs it: the class lookup names the
    // claim and its home, `doc_metadata` of the home names `birth` and
    // `birth_extent`, and the image over that extent is compared with the
    // claim's FROM. `birth_extent` is unmoved, the image is what it was at the
    // mint, and FROM still EQUALS it — the selection domain is not emptied
    // (T5(b) (iii)) and the byte check compares the birth content (T6(b)'s
    // vector).
    let listed = edition_claims(port, Some(&signed), CLAIMANT_DOC1);
    assert_eq!(rows(&listed), vec![(claim_addr.clone(), true)], "the claim stands: {listed}");
    assert_eq!(listed["claims"][0]["home"].as_str(), Some(edition.as_str()));
    let meta = doc_entry(port, Some(&signed), &edition);
    let extent = birth_extent(&meta).expect("a born edition carries its extent").to_string();
    assert_eq!(extent, "2", "frozen at the mint: {meta}");
    assert_eq!(image_over(&extent), born_with, "the birth content, address for address");
    assert_eq!(claim_from(), image_over(&extent), "and the claim still matches it");
    // The extent a live-count read would have compared is one position wider:
    // its image holds the deposit, and EQUALS against the claim's FROM fails —
    // the permanent MISMATCH, and the emptied domain, RES-276 closed.
    let whole = image_over("3");
    assert_eq!(whole.len(), 3, "the whole arrangement holds the deposit too");
    assert_eq!(whole[..2], born_with[..], "the birth content is its LEADING ispans");
    assert_ne!(claim_from(), whole);
    sd.shutdown();
}

/// The `count` I-addresses from `start` on, one per position: `start` with its
/// last component advanced. How an ispan (`i_start`, `width`) and a link span
/// (`start`, the count its `width` ends in) are brought to one form.
fn addresses(start: &str, count: &str) -> Vec<String> {
    let (prefix, first) = start.rsplit_once('.').expect("an element address has an ordinal");
    let first: u64 = first.parse().expect("a decimal ordinal");
    let count: u64 = count.parse().expect("a decimal count");
    (first..first + count).map(|k| format!("{prefix}.{k}")).collect()
}

/// §7 item 2 — the audit-view edition-claim lookup: two editions claim the
/// published home, one claim is then RETRACTED, and the audit view lists BOTH
/// with the retraction stated where an active-view result set (`find_links_ftt`)
/// returns one.
#[test]
fn edition_claims_lists_admitted_claims_retracted_or_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let owner = open_session(port, CLAIMANT_PRINCIPAL);

    let e1 = published_edition(port, &signed);
    let e2 = published_edition(port, &signed);
    let c1 = claim(port, &signed, &e1, CLAIMANT_DOC1);
    let c2 = claim(port, &signed, &e2, CLAIMANT_DOC1);
    // Retract c2: the home nullifies its own claim.
    expect_resp(
        &op(port, Some(&signed), &format!(r#"{{"op":"nullify","home":"{e2}","target":"{c2}"}}"#)),
        "ack_addr",
    );

    // The audit view lists both — the retraction STATED, not hidden.
    let mut got = rows(&edition_claims(port, Some(&owner), CLAIMANT_DOC1));
    got.sort();
    let mut want = vec![(c1.clone(), true), (c2.clone(), false)];
    want.sort();
    assert_eq!(got, want, "both claims, the retraction stated");

    // An ACTIVE-view result set returns the one live claim: find_links_ftt of
    // the edition class over its subtree span (active view by default).
    let ty_span = format!(
        r#"[{{"start":"{T_EDITION}","width":"0.0.0.0.0.0.0.0.1"}}]"#
    );
    let v = op(
        port,
        Some(&owner),
        &format!(r#"{{"op":"find_links_ftt","q":{{"home":"any","from":"any","to":"any","ty":{ty_span}}}}}"#),
    );
    let active: Vec<String> = expect_resp(&v, "addrs")["addrs"]
        .as_array()
        .expect("addrs")
        .iter()
        .map(|a| a.as_str().expect("addr").to_string())
        .collect();
    assert!(active.contains(&c1), "the live claim is in the active view: {v}");
    assert!(!active.contains(&c2), "the retracted claim is not: {v}");
    sd.shutdown();
}

/// §7 item 2 (the home filter, PUB-6.13) — a claim homed in a DRAFT edition
/// is returned to a reader whose class reads that home and dropped for a
/// stranger; the target itself (the published home) is readable by both, so
/// the difference is the HOME rule, not the target consult.
#[test]
fn edition_claims_filters_rows_by_readable_home() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let (_b_account, b) = stranger(port, 911);

    // A claim from a PUBLISHED edition (readable by all) and one from a DRAFT
    // edition (readable only within the owner's subtree), both denoting the
    // published home.
    let e_pub = published_edition(port, &signed);
    let c_pub = claim(port, &signed, &e_pub, CLAIMANT_DOC1);
    let e_draft = private_draft(port, &owner, "d"); // a private draft, its own home
    let c_draft = claim(port, &owner, &e_draft, CLAIMANT_DOC1);

    // The owner reads both editions, so both claims are returned.
    let owner_claims: Vec<String> =
        rows(&edition_claims(port, Some(&owner), CLAIMANT_DOC1)).into_iter().map(|(c, _)| c).collect();
    assert!(owner_claims.contains(&c_pub), "the owner sees the published edition's claim");
    assert!(owner_claims.contains(&c_draft), "…and its draft edition's claim");

    // The stranger reads the target (published) but NOT the draft edition, so
    // its claim drops while the published edition's stays (PUB-6.13).
    let b_claims: Vec<String> =
        rows(&edition_claims(port, Some(&b), CLAIMANT_DOC1)).into_iter().map(|(c, _)| c).collect();
    assert!(b_claims.contains(&c_pub), "the stranger sees the published edition's claim");
    assert!(!b_claims.contains(&c_draft), "a draft edition's claim is invisible to the stranger");

    // An unreadable TARGET is the consult's own withheld (the H1 row), where
    // the home filter above is the H4/result-set row: a private draft target
    // withholds from the guest.
    let secret_target = private_draft(port, &owner, "t");
    assert_withheld(&edition_claims(port, None, &secret_target), &secret_target);
    sd.shutdown();
}

/// §7 item 5 — the four class-varying routes carry `Cache-Control: no-store`
/// and `Vary: Skepd-Session`; `/health` and `/chain` (class-invariant) carry
/// neither.
#[test]
fn the_four_class_varying_routes_carry_the_cache_headers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let at = head(port);

    let carries = |headers: &[(String, String)], route: &str| {
        assert_eq!(
            header(headers, "Cache-Control"),
            Some("no-store"),
            "{route} must forbid caching a class-varying answer"
        );
        assert_eq!(
            header(headers, "Vary"),
            Some("Skepd-Session"),
            "{route} must vary on the session token"
        );
    };

    let (_s, h, _b) =
        http_full(port, "POST", "/op", Some(&owner), br#"{"op":"doc_metadata","docs":["1.0.1.0.1"]}"#);
    carries(&h, "/op");
    let envelope = format!(r#"{{"at":{at},"frame":{{"op":"doc_metadata","docs":["{CLAIMANT_DOC1}"]}}}}"#);
    let (_s, h, _b) = http_full(port, "POST", "/op-at", Some(&owner), envelope.as_bytes());
    carries(&h, "/op-at");
    let (_s, h, _b) = http_full(port, "GET", "/changes?since=0", Some(&owner), b"");
    carries(&h, "/changes");
    #[cfg(feature = "observe")]
    {
        let (_s, h, _b) = http_full(port, "GET", "/dump", Some(&owner), b"");
        carries(&h, "/dump");
    }

    // /health is class-invariant: it carries neither header.
    let (_s, h, _b) = http_full(port, "GET", "/health", None, b"");
    assert_eq!(header(&h, "Cache-Control"), None, "/health carries no Cache-Control");
    assert_eq!(header(&h, "Vary"), None, "/health carries no Vary");
    // /chain is class-invariant too (wire.md §Reading history), presented
    // WITH a token, so the negative is about the route and not a missing one.
    let (s, h, b) = http_full(port, "GET", &format!("/chain?at={at}"), Some(&owner), b"");
    assert_eq!(s, 200, "/chain answers at the head: {}", String::from_utf8_lossy(&b));
    assert_eq!(header(&h, "Cache-Control"), None, "/chain carries no Cache-Control");
    assert_eq!(header(&h, "Vary"), None, "/chain carries no Vary");
    sd.shutdown();
}

/// §7 item 3 (H4) — the wire `/dump` equals the post-filter of the
/// harness-only walk byte for byte, the guest's publication slice is EMPTY,
/// and an owner's lists its drafts.
#[cfg(feature = "observe")]
#[test]
fn dump_is_per_class_over_the_wire() {
    use skep_namespace::PrincipalId;

    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let draft = private_draft(port, &owner, "z");

    // The wire body equals the daemon's own per-class dump, byte for byte.
    let (st, body) = http(port, "GET", "/dump", Some(&owner), b"");
    assert_eq!(st, 200);
    let expected = sd.daemon().dump_visible_to(Some(PrincipalId(CLAIMANT_PRINCIPAL)));
    assert_eq!(body, expected.as_bytes(), "the wire dump is the post-filter of the walk");

    let owner_text = String::from_utf8(body).expect("utf-8 dump");
    assert!(owner_text.starts_with("skep-world-dump v5"), "the v5 banner: {owner_text:.32}");
    assert!(
        owner_text.contains(&format!("{:?}", draft)),
        "the owner's dump lists its draft in the publication slice"
    );

    // The guest's dump: the publication slice is EMPTY and the draft's own
    // address is absent from it (the identity section may still name it).
    let guest = String::from_utf8(get(port, "/dump").1).expect("utf-8 dump");
    assert!(guest.contains("\"publication\": []"), "the guest's publication slice is empty:\n{guest}");
    assert_eq!(
        String::from_utf8(get(port, "/dump").1).expect("utf-8"),
        guest,
        "two guest dumps of one world are byte-equal"
    );
    assert_ne!(guest, owner_text, "the guest and the owner read different worlds");
    sd.shutdown();
}

/// §7 item 4 — the two-world `/dump?at=N`: a grant committed AFTER N makes a
/// draft readable at `/dump?at=N` (the HEAD predicate), while a stranger
/// without the grant does not see it, so the STATE is the position's and the
/// PREDICATE is the head's.
#[cfg(feature = "observe")]
#[test]
fn dump_at_filters_the_position_at_the_head_class() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let (b_account, b) = stranger(port, 912);
    let (_c_account, c) = stranger(port, 913);

    // A draft, then the as-of position N — the draft exists at N.
    let draft = private_draft(port, &owner, "q");
    let n = head(port);
    let dotted = format!("{:?}", draft);

    // A grant to B lands AFTER N.
    deposit_grant(port, &signed, CLAIMANT_DOC1, &draft, Some(&b_account));

    // B's /dump?at=N: the draft is in the as-of-N publication slice AND
    // readable to B at the head (the grant), so its address appears.
    let b_at_n =
        String::from_utf8(http(port, "GET", &format!("/dump?at={n}"), Some(&b), b"").1).expect("utf-8");
    assert!(b_at_n.contains(&dotted), "a grant after N opens the draft at /dump?at=N:\n{b_at_n}");

    // C, with no grant, does not read the draft at the head, so it is filtered
    // out of C's /dump?at=N — the predicate is the head's, per class.
    let c_at_n =
        String::from_utf8(http(port, "GET", &format!("/dump?at={n}"), Some(&c), b"").1).expect("utf-8");
    assert!(!c_at_n.contains(&dotted), "an ungranted stranger does not see the draft:\n{c_at_n}");

    // The guest never does, and `at` = head is byte-equal to plain /dump.
    let guest_at_head =
        String::from_utf8(http(port, "GET", &format!("/dump?at={}", head(port)), None, b"").1)
            .expect("utf-8");
    assert_eq!(
        guest_at_head,
        String::from_utf8(get(port, "/dump").1).expect("utf-8"),
        "at=head equals plain /dump at one class"
    );
    sd.shutdown();
}

// ── THE PRICE READ ───────────────────────────────────────────────────────

/// A `publish_cost` of `draft`'s first `width` positions into `doc`, the
/// ispan's place its first position, with `extra`'s members beside them.
fn publish_cost(doc: &str, draft: &str, width: u64, extra: Value) -> String {
    let mut frame = json!({
        "op": "publish_cost",
        "doc": doc,
        "draft": draft,
        "ispans": [{"origin": draft, "i_start": format!("{draft}.0.1.1"), "width": width.to_string()}],
        "places": [{"subspace": "1", "ordinal": "1"}],
    });
    for (k, v) in extra.as_object().expect("an object of members") {
        frame[k] = v.clone();
    }
    frame.to_string()
}

/// The feed's entries past `since`, as `token`'s class.
fn changes_since(port: u16, token: &str, since: u64) -> Vec<Value> {
    let (st, body) = http(port, "GET", &format!("/changes?since={since}"), Some(token), b"");
    assert_eq!(st, 200, "/changes: {}", String::from_utf8_lossy(&body));
    json(&body)["changes"].as_array().expect("changes").clone()
}

/// THE PRICE READ's ANSWER. A publication of a draft's three bytes with
/// their kept place answers `publish_cost`: thirteen members and the tag, each
/// figure a JSON integer — the claimant's one link-holding home, its home
/// page, where the claim ceremony left its credential links; no entry; the
/// draft's one place, at the bound for a list of one leaf; one re-inserted
/// ispan; no ispan placed by reference; the
/// staged bytes from the table; the draft's three typed bytes as the one
/// unit the commit would stage them as — beside the three budgets the refusal
/// ahead of the lock holds the reads, the entries' reads among them and the
/// bytes to, and the two the store
/// holds the re-insert to, M5's own, read at the head.
/// It moves no
/// position and leaves no row in the feed. An `id` rides as on any frame;
/// an `attest` is an unknown field; and a frame the codec refuses as a
/// `publish` is refused the same.
#[test]
fn publish_cost_answers_the_seven_figures_and_the_five_budgets_and_writes_nothing() {
    use skep_links::{
        stored_tumbler_bytes, ReadPrice, CORRESPONDENCE_RECORD_BYTES, KEPT_PLACE_BYTES, PLACED_ISPAN_BYTES, REINSERTED_UNIT_BYTES, REWINDOWED_DRAFT_BYTES, SHOT_BYTES,
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let e = published_edition(port, &signed);
    let d = private_draft(port, &bare, "abc");
    let before = head(port);
    let v = op(port, Some(&bare), &publish_cost(&e, &d, 3, json!({})));
    let cost = expect_resp(&v, "publish_cost");
    let keys: Vec<&str> = cost.as_object().expect("an object").keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["as_of", "by_reference", "byte_budget", "entries", "entry_budget", "fence", "homes", "position_budget", "read_budget", "resp", "rewindow", "staged_bytes", "unit_budget", "units"],
        "{v}"
    );
    // The draft's address rides the placing record's slot and the
    // re-window's one record; both drafts of the claimant lie at one depth.
    let draft_addr = stored_tumbler_bytes(&skep_core::codec::wire_address(&d).expect("an address").tumbler().clone());
    // The draft's ispan is placed as the fresh identity, the table's figure,
    // and recorded with a piece of the request's own ispan as the record's
    // `from`, at the bytes the request spells it in.
    let record = spelled::record(&spelled::ispan(&d, 1, 3));
    assert!(record < CORRESPONDENCE_RECORD_BYTES, "{record}");
    let staged = SHOT_BYTES + draft_addr + (PLACED_ISPAN_BYTES + record) + (REINSERTED_UNIT_BYTES + 3) + (REWINDOWED_DRAFT_BYTES + draft_addr) + KEPT_PLACE_BYTES;
    assert_eq!(
        *cost,
        json!({
            "resp": "publish_cost",
            "homes": 1,
            "entries": 0,
            "rewindow": 60,
            "fence": 1,
            "by_reference": 0,
            "staged_bytes": staged,
            "units": 1,
            "read_budget": ReadPrice::BUDGET,
            "entry_budget": ReadPrice::ENTRY_BUDGET,
            "byte_budget": ReadPrice::BYTE_BUDGET,
            "unit_budget": skep_arrangement::MAX_REINSERTED_UNITS,
            "position_budget": skep_arrangement::MAX_REINSERTED_VALUES,
            "as_of": before,
        }),
        "the home page; the draft's one place, in a list of one leaf; one fence stab; no ispan placed by reference; the table's bytes; the three typed bytes one unit; the store's own two budgets"
    );
    assert_eq!((cost["read_budget"].as_u64(), cost["entry_budget"].as_u64()), (Some(708_608), Some(65_536)), "the reads' budget and the entries' hold inside it, as the wire states them");
    assert_eq!((cost["unit_budget"].as_u64(), cost["position_budget"].as_u64()), (Some(1 << 17), Some(1 << 20)), "the two numbers, as the wire states them");
    assert_eq!(head(port), before, "a read moves no position");
    assert!(changes_since(port, &bare, before).is_empty(), "and leaves no row in the feed");
    // An `id` rides as on any frame, and the answer is the same.
    let keyed = op(port, Some(&bare), &publish_cost(&e, &d, 3, json!({"id": "price-1"})));
    assert_eq!(expect_resp(&keyed, "publish_cost"), cost);
    // No `attest`: the read is outside the checked set.
    let (st, body) = http(port, "POST", "/op", Some(&bare), publish_cost(&e, &d, 3, json!({"attest": {"alg": "mldsa65-ed25519", "sig": "00"}})).as_bytes());
    let refused = json(&body);
    assert_eq!((st, refused["code"].as_str()), (200, Some("malformed")), "{refused}");
    assert!(refused["detail"].as_str().is_some_and(|d| d.contains("unknown field 'attest'")), "{refused}");
    // A frame the codec refuses as a `publish` is refused here the same: a
    // place past the ispans' length is no place.
    let long = json(&http(port, "POST", "/op", Some(&bare), publish_cost(&e, &d, 3, json!({"places": [null, {"subspace": "1", "ordinal": "1"}]})).as_bytes()).1);
    let as_publish = json(&http(port, "POST", "/op", Some(&bare), publish_cost(&e, &d, 3, json!({"places": [null, {"subspace": "1", "ordinal": "1"}]})).replace("publish_cost", "publish").as_bytes()).1);
    assert_eq!((long["code"].as_str(), long["detail"].as_str()), (Some("malformed"), as_publish["detail"].as_str()), "{long} against {as_publish}");
    assert_eq!(head(port), before);
    sd.shutdown();
}

/// THE CONSULT, AND THE GUEST. The price states the ispan count of each draft
/// a list re-windows, so a draft the caller may not read answers `withheld`
/// naming it — the rendering draft, then an `also` draft — to a stranger
/// and to the guest; and the home of an `originals` entry is consulted by
/// derivation. A frame naming no draft is answered: the guest, holding no
/// account, with no homes, and the owner with its own two — its home page
/// and the notes document.
#[test]
fn publish_cost_withholds_a_draft_the_caller_may_not_read_and_prices_a_guest_with_no_homes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let (_, other) = stranger(port, 9);
    let e = published_edition(port, &signed);
    let d = private_draft(port, &bare, "abc");
    let d2 = private_draft(port, &bare, "xy");
    // One link in a private notes document: a link-holding home of the
    // claimant's, and an original a rider could name.
    let notes = private_draft(port, &bare, "n");
    let original = acked_addr(&op(
        port,
        Some(&bare),
        &format!(r#"{{"op":"make_link","home":"{notes}","from":{{"addrs":["{d}"]}},"to":{{"addrs":[]}},"ty":{{"addrs":["{notes}.0.3.6.1"]}}}}"#),
    ));
    for reader in [Some(other.as_str()), None] {
        assert_withheld(&op(port, reader, &publish_cost(&e, &d, 3, json!({}))), &d);
        assert_withheld(&op(port, reader, &publish_cost(&e, &d, 3, json!({"also": [d2]}))), &d);
    }
    // A draft the stranger reads, an `also` draft it does not.
    let (st, body) = http(port, "POST", "/op", Some(&other), br#"{"op":"create_new_document","account":"1.0.2"}"#);
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let theirs = acked_addr(&json(&body));
    let naming_also = json!({
        "op": "publish_cost",
        "doc": e,
        "draft": theirs,
        "also": [d2],
        "ispans": [],
    });
    assert_withheld(&op(port, Some(&other), &naming_also.to_string()), &d2);
    // An original in a home the stranger may not read, by derivation.
    let naming_original = json!({"op": "publish_cost", "doc": e, "ispans": [], "originals": [{"old": original}], "retract": [original]});
    assert_withheld(&op(port, Some(&other), &naming_original.to_string()), &notes);
    // No draft named: an answer for every caller, the homes the caller's own.
    let draftless = json!({"op": "publish_cost", "doc": e, "ispans": []}).to_string();
    let mine = op(port, Some(&bare), &draftless);
    assert_eq!(expect_resp(&mine, "publish_cost")["homes"].as_u64(), Some(2), "the claimant's home page and its notes: {mine}");
    for reader in [Some(other.as_str()), None] {
        let v = op(port, reader, &draftless);
        assert_eq!(expect_resp(&v, "publish_cost")["homes"].as_u64(), Some(0), "no home of this caller's holds a link: {v}");
    }
    sd.shutdown();
}

/// A `supersede` ENTRY IS PRICED: each daughter the request names is an
/// entry read over the caller's homes and a claim the commit would stage,
/// so the price read counts it in `entries` and its claim in the staged
/// bytes — the figures a `publish` of the same members is refused on.
#[test]
fn publish_cost_counts_each_supersede_entry_and_the_claim_it_stages() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let e = published_edition(port, &signed);
    let d = private_draft(port, &bare, "abc");
    let priced = |extra: Value| -> Value { expect_resp(&op(port, Some(&bare), &publish_cost(&e, &d, 3, extra)), "publish_cost").clone() };
    let plain = priced(json!({}));
    let daughters = priced(json!({"supersede": [format!("{e}.1.1"), format!("{e}.1.2")]}));
    assert_eq!((plain["entries"].as_u64(), daughters["entries"].as_u64()), (Some(0), Some(2)), "a daughter an entry: {daughters}");
    assert_eq!(
        daughters["staged_bytes"].as_u64().expect("bytes") - plain["staged_bytes"].as_u64().expect("bytes"),
        2 * (skep_links::CLAIM_BYTES + 2),
        "and a claim each, at the daughter's own address — two ordinals beneath the document, two bytes past the link's the figure holds: {daughters}"
    );
    for member in ["homes", "rewindow", "fence", "units", "read_budget", "entry_budget", "byte_budget", "unit_budget", "position_budget"] {
        assert_eq!(daughters[member], plain[member], "{member} stands");
    }
    sd.shutdown();
}

/// THE UNITS THE READ ANSWERS ARE THE UNITS THE COMMIT STAGES. A draft
/// holds `abc`, an atom, and `de`, typed in one insert: six positions the
/// caller counts, three units the board counts off the stored values — two
/// runs of typed bytes and the atom between them — and the staged bytes
/// price each unit at the table's figure and its own bytes. The publication
/// of the same members then lands the member as those three stored pieces:
/// its delivery reads the first ispan, the atom, the second ispan, each one
/// item.
#[test]
fn publish_cost_answers_the_units_the_publication_then_stages() {
    use skep_links::{stored_tumbler_bytes, CORRESPONDENCE_RECORD_BYTES, PLACED_ISPAN_BYTES, REINSERTED_UNIT_BYTES, SHOT_BYTES};
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let e = published_edition(port, &signed);
    let d = owner_draft(port, &bare);
    let typed = format!(r#"{{"op":"insert","doc":"{d}","at":{{"subspace":"1","ordinal":"1"}},"values":["abc",{{"atom":"XY"}},"de"]}}"#);
    expect_resp(&op(port, Some(&bare), &typed), "ack_addr");
    let ispans = [ispan(&d, &format!("{d}.0.1.1"), 6)];
    let asked = publish_frame(&e, None, Some(&d), &ispans).replace(r#""op":"publish""#, r#""op":"publish_cost""#);
    let v = op(port, Some(&bare), &asked);
    let cost = expect_resp(&v, "publish_cost");
    assert_eq!(cost["units"].as_u64(), Some(3), "two runs of typed bytes and the atom between them, where the positions are six: {v}");
    let draft_addr = stored_tumbler_bytes(&skep_core::codec::wire_address(&d).expect("an address").tumbler().clone());
    assert_eq!(
        cost["staged_bytes"].as_u64(),
        Some(SHOT_BYTES + draft_addr + (PLACED_ISPAN_BYTES + spelled::record(&spelled::ispan(&d, 1, 6))) + 3 * REINSERTED_UNIT_BYTES + (3 + 2 + 2)),
        "a unit at the table's figure and its own bytes — three, two and two: {v}"
    );
    assert!(spelled::record(&spelled::ispan(&d, 1, 6)) < CORRESPONDENCE_RECORD_BYTES, "the record's `from` a piece of the request's own ispan");
    let member = shot(port, &signed, &e, None, Some(&d), &ispans);
    let delivered = op(port, None, &format!(r#"{{"op":"retrieve_v","specs":[{{"doc":"{member}","span":{{"start":"1.1","width":"0.6"}}}}]}}"#));
    let items = expect_resp(&delivered, "delivery")["items"].as_array().expect("items").clone();
    assert_eq!(items.len() as u64, cost["units"].as_u64().expect("units"), "the member's six positions are three stored pieces, one a unit: {delivered}");
    assert_eq!((items[0]["content"].as_str(), items[2]["content"].as_str()), (Some("abc"), Some("de")), "{delivered}");
    sd.shutdown();
}

/// NO COUNT FROM A DRAFT THE CALLER CANNOT READ. The claimant's private
/// draft is published into its edition: its first three words as three
/// ispans, which leaves THREE correspondence records in the draft naming the
/// edition's first three words, and its last four as one ispan, ONE record
/// naming the next four; the first value of the claimant's home, a deposit,
/// is published content NO record names. A frame placing a stray ispan of
/// such words in a published document every caller reads is priced for
/// each of them: the guest, another account, and a principal seated at no
/// account, none of whom may read the draft, are each answered the SAME
/// figures whichever words the ispan names — the stray one piece — where the
/// claimant, who reads its draft, is priced one piece for the home's value
/// and for the one record's words and three for the three records'. And a
/// `publish` of the other account's past the transaction budget is refused
/// with the same detail, byte for byte, whichever words its stray names —
/// and, where it names the claimant's draft itself to re-insert from,
/// whichever of that draft's positions it names, held or not: no unit of a
/// draft it may not read is counted. Nor is a link's stored type: a
/// `publish` past the transaction budget whose `originals` entry names a
/// link of that draft with a rest is refused with the same detail, byte
/// for byte, to the other account and to the principal seated at no
/// account, whether the address holds no link, a link typed one span or a
/// link typed three. Nor the draft's ispan count, nor how tall its list's
/// tree stands: a `publish` of the other account's past the reads' budget
/// that names the draft and places an ispan in it is refused with the same
/// detail while the draft holds one content ispan and once it holds
/// seventeen.
#[test]
fn publish_cost_and_the_refusal_count_no_record_homed_in_a_draft_the_caller_may_not_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let (their_account, other) = stranger(port, 9);
    let unseated = open_session(port, 4242);
    let e = published_edition(port, &signed);
    let d = private_draft(port, &bare, "abcdefg");
    let word = |ordinal: u64, width: u64| ispan(&d, &format!("{d}.0.1.{ordinal}"), width);
    shot(port, &signed, &e, None, Some(&d), &[word(1, 1), word(3, 1), word(2, 1), word(4, 4)]);
    // A published document of the claimant's, empty, to place the stray in.
    let p = published_edition(port, &signed);
    // The stray ispans, by how many records in the draft name their words.
    let strays = [(0u64, ispan(CLAIMANT_DOC1, &format!("{CLAIMANT_DOC1}.0.1.1"), 1)), (1, ispan(&e, &format!("{e}.0.1.4"), 2)), (3, ispan(&e, &format!("{e}.0.1.1"), 3))];
    let placing = |name: &str, doc: &str, draft: &str, stray: &str, extra: &str| {
        format!(r#"{{"op":"{name}","doc":"{doc}","draft":"{draft}","ispans":[{stray}{extra}],"places":[{{"subspace":"1","ordinal":"1"}}]}}"#)
    };
    let figures = |v: &Value| -> Vec<u64> {
        let cost = expect_resp(v, "publish_cost");
        ["homes", "entries", "rewindow", "fence", "staged_bytes", "units"].iter().map(|member| cost[member].as_u64().unwrap_or_else(|| panic!("{member}: {v}"))).collect()
    };
    let priced = |token: Option<&str>| -> Vec<Vec<u64>> { strays.iter().map(|(_, stray)| figures(&op(port, token, &placing("publish_cost", &p, &p, stray, "")))).collect() };
    for (reader, token) in [("the guest", None), ("another account", Some(other.as_str())), ("a principal seated at no account", Some(unseated.as_str()))] {
        let answers = priced(token);
        assert_eq!(answers[1], answers[0], "{reader}: one record in a draft it may not read moves no figure");
        assert_eq!(answers[2], answers[0], "{reader}: nor do three");
        assert_eq!((answers[0][0], answers[0][2]), (0, 60), "{reader}: no home, and the stray's one place of one piece in a document of no ispans");
    }
    // The claimant reads its draft: a piece a record, in the one place.
    let mine = priced(Some(&bare));
    assert_eq!(mine.iter().map(|answer| answer[2]).collect::<Vec<_>>(), [60, 60, 70], "the records the caller may read are its pieces: one, one and three, five steps a piece");
    // Each stray is the request's own ispan, placed by reference, and each
    // of its pieces a kept place's change around a piece of that ispan: the
    // third's three pieces against the second's one.
    let (one_record, three_records) = (spelled::ispan(&e, 4, 2), spelled::ispan(&e, 1, 3));
    assert_eq!(
        mine[2][4] - mine[1][4],
        (spelled::placed(&three_records) + 3 * spelled::stray_place(&three_records)) - (spelled::placed(&one_record) + spelled::stray_place(&one_record)),
        "and a kept place's change a piece"
    );
    assert!(spelled::stray_place(&three_records) < skep_links::KEPT_PLACE_BYTES);
    // The refusal ahead of the lock: the other account's own publication,
    // past the transaction budget on seven hundred wide `links` entries over a
    // shot of 4,096 ispans — the stray its first and its one placed ispan, then
    // one ispan a byte of a burst typed into a draft of its own.
    let create = format!(r#"{{"op":"create_new_document","account":"{their_account}"}}"#);
    let (their_home, their_draft) = (acked_addr(&op(port, Some(&other), &create)), acked_addr(&op(port, Some(&other), &create)));
    expect_resp(&op(port, Some(&other), &format!(r#"{{"op":"insert","doc":"{their_draft}","at":{{"subspace":"1","ordinal":"1"}},"values":["{}"]}}"#, "x".repeat(4095))), "ack_addr");
    let burst: String = (1..=4095).map(|k| format!(",{}", ispan(&their_draft, &format!("{their_draft}.0.1.{k}"), 1))).collect();
    let wide = r#"{"home":"member","from":{"member":[{"ordinal":"1","width":"4096"}]},"to":{"addrs":[]},"ty":{"addrs":["1.1.0.1.0.1.0.3.13"]}}"#;
    let links = format!(r#","links":[{}]}}"#, vec![wide; 700].join(","));
    let details: Vec<String> = strays
        .iter()
        .map(|(_, stray)| {
            let frame = placing("publish", &their_home, &their_draft, stray, &burst);
            let frame = format!("{}{links}", frame.strip_suffix('}').expect("an object"));
            let v = op_as_written(port, Some(&other), &frame);
            let rej = expect_resp(&v, "rejected");
            assert_eq!(rej["code"].as_str(), Some("publication_over_budget"), "{}", rej["detail"]);
            rej["detail"].as_str().expect("the bound passed, with its figures").to_string()
        })
        .collect();
    assert!(details[0].contains("bytes would be staged against the transaction budget"), "premise: the bytes speak: {}", details[0]);
    assert_eq!(details[1], details[0], "one record it may not read moves no figure of the detail");
    assert_eq!(details[2], details[0], "nor do three");
    // NO UNIT EITHER. The same account names the claimant's private draft
    // beside its own, among `also`, and re-inserts three of its positions
    // ahead of the burst: the first three, which hold typed bytes, or three
    // far past its end, which hold nothing. It may not read that draft, and
    // this refusal stands ahead of the store's own judgment of who owns it,
    // so no unit of either draft is counted: the detail is the same, byte
    // for byte, whichever positions the ispan names. The two ispans spell their
    // ordinals in as many bytes, a hundred being one as one is: the price
    // reads the request's own numbers at the bytes the request spells them
    // in, and tells nothing else apart.
    let naming = |first: u64| {
        let theirs = ispan(&d, &format!("{d}.0.1.{first}"), 3);
        let frame = format!(r#"{{"op":"publish","doc":"{their_home}","draft":"{their_draft}","also":["{d}"],"ispans":[{theirs}{burst}]{links}"#);
        let v = op_as_written(port, Some(&other), &frame);
        let rej = expect_resp(&v, "rejected");
        assert_eq!(rej["code"].as_str(), Some("publication_over_budget"), "{}", rej["detail"]);
        rej["detail"].as_str().expect("the bound passed, with its figures").to_string()
    };
    let (held, missing) = (naming(1), naming(100));
    assert!(held.contains("bytes would be staged against the transaction budget"), "premise: the bytes speak: {held}");
    assert_eq!(held, missing, "a draft it may not read moves no byte of the detail, whatever its positions hold");
    // NO STORED TYPE EITHER. The claimant's private draft takes two links
    // of its own, their type slots one span and three, and the address
    // past them holds no link. A `publish` past the transaction budget —
    // 1,024 ispans placed by reference, under 3,200 `links` entries whose
    // `from` names the member's 1,024 positions — names one of the three in
    // `originals` with a rest, whose fresh mark is priced at the
    // original's stored type, read off the link. Neither the other account
    // nor the principal seated at no account may read that draft, and this
    // refusal stands ahead of the plan's own judgment of whose the original
    // is: each is answered ONE detail, byte for byte, whichever address its
    // entry names — the figure of an address where no link stands. The
    // claimant, who reads its draft, is refused with each link's own type
    // priced.
    let link_typed = |types: u64| {
        let ty: Vec<String> = (1..=types).map(|k| format!(r#""{d}.0.3.6.{k}""#)).collect();
        acked_addr(&op(port, Some(&bare), &format!(r#"{{"op":"make_link","home":"{d}","from":{{"addrs":["{d}"]}},"to":{{"addrs":[]}},"ty":{{"addrs":[{}]}}}}"#, ty.join(","))))
    };
    let (one_span, three_spans) = (link_typed(1), link_typed(3));
    let olds = [next_link_address(&three_spans), one_span, three_spans];
    let by_reference = (1..=1_024).map(|k| ispan(CLAIMANT_DOC1, &format!("{CLAIMANT_DOC1}.0.1.{k}"), 1)).collect::<Vec<_>>().join(",");
    let entry = r#"{"home":"member","from":{"member":[{"ordinal":"1","width":"1024"}]},"to":{"addrs":[]},"ty":{"addrs":["1.1.0.1.0.1.0.3.13"]}}"#;
    let many = vec![entry; 3200].join(",");
    let ending = |token: &str, old: &str| {
        let frame = format!(r#"{{"op":"publish","doc":"{their_home}","ispans":[{by_reference}],"originals":[{{"old":"{old}","rest":[{{"start":"{d}.0.1.1","width":"1"}}]}}],"links":[{many}]}}"#);
        let v = op_as_written(port, Some(token), &frame);
        let rej = expect_resp(&v, "rejected");
        assert_eq!(rej["code"].as_str(), Some("publication_over_budget"), "{}", rej["detail"]);
        rej["detail"].as_str().expect("the bound passed, with its figures").to_string()
    };
    let staged = |detail: &str| -> u64 { detail.split(' ').next().and_then(|bytes| bytes.parse().ok()).unwrap_or_else(|| panic!("the bytes lead the detail: {detail}")) };
    let theirs: Vec<String> = olds.iter().map(|old| ending(&other, old)).collect();
    let unseated_theirs: Vec<String> = olds.iter().map(|old| ending(&unseated, old)).collect();
    for (reader, answers) in [("another account", &theirs), ("a principal seated at no account", &unseated_theirs)] {
        assert!(answers[0].contains("bytes would be staged against the transaction budget") && !answers[0].contains("in-lock reads"), "{reader}: premise: the bytes speak, alone: {}", answers[0]);
        assert_eq!(answers[1], answers[0], "{reader}: a link in a draft it may not read moves no byte of the detail");
        assert_eq!(answers[2], answers[0], "{reader}: nor does the width of its type");
    }
    let mine: Vec<u64> = olds.iter().map(|old| staged(&ending(&bare, old))).collect();
    let type_span = skep_links::stored_span_bytes(&skep_address::subtree_of(skep_core::codec::wire_address(&format!("{d}.0.3.6.1")).expect("an address").tumbler()));
    assert_eq!(mine[2] - mine[1], 2 * type_span, "the claimant reads its draft: its link's three type spans against its one");
    assert_eq!(mine[0], staged(&theirs[0]), "and where no link stands, the one figure every caller is answered");
    assert_ne!(mine[1], mine[0], "which the link's one type span is not");
    // NO ISPAN COUNT EITHER, NOR THE HEIGHT OF ITS TREE. The other account
    // takes 173 link-holding homes — 173 drafts of its own, a link in each
    // — and sends a `publish` that names the claimant's private draft as
    // its `draft`, one stray ispan placed in it, beside a full `read_with`
    // list: 173 homes times 4,096 entries are the reads' budget exactly — and
    // past the entries' own hold inside it — so
    // the one placed piece and the ispan's one lookup are past it and the
    // refusal states the re-window's steps beside the hold, ahead of the
    // store's own judgment of who owns the draft. The claimant then fragments that
    // draft from one content ispan into seventeen, a second level of its
    // list's tree. The detail is the same, byte for byte, before and after:
    // the one piece, and nothing of a draft the caller may not read — where
    // the claimant's own price of the same place grows by the level.
    for _ in 0..173 {
        let home = acked_addr(&op(port, Some(&other), &create));
        expect_resp(&op(port, Some(&other), &format!(r#"{{"op":"make_link","home":"{home}","from":{{"addrs":["{home}"]}},"to":{{"addrs":[]}},"ty":{{"addrs":["{home}.0.3.6.1"]}}}}"#)), "ack_addr");
    }
    let entries = vec![format!(r#""{their_home}""#); 4096].join(",");
    let stepping = || {
        let frame = format!(r#"{{"op":"publish","doc":"{their_home}","draft":"{d}","ispans":[{}],"places":[{{"subspace":"1","ordinal":"1"}}],"read_with":[{entries}]}}"#, strays[0].1);
        let v = op_as_written(port, Some(&other), &frame);
        let rej = expect_resp(&v, "rejected");
        assert_eq!(rej["code"].as_str(), Some("publication_over_budget"), "{}", rej["detail"]);
        rej["detail"].as_str().expect("the bound passed, with its figures").to_string()
    };
    let own_steps = || expect_resp(&op(port, Some(&bare), &placing("publish_cost", &p, &d, &strays[0].1, "")), "publish_cost")["rewindow"].as_u64();
    let (in_one_ispan, own_in_one_ispan) = (stepping(), own_steps());
    for _ in 0..16 {
        expect_resp(&op(port, Some(&bare), &format!(r#"{{"op":"insert","doc":"{d}","at":{{"subspace":"1","ordinal":"1"}},"values":["z"]}}"#)), "ack_addr");
    }
    let (in_seventeen_ispans, own_in_seventeen_ispans) = (stepping(), own_steps());
    assert_eq!((own_in_one_ispan, own_in_seventeen_ispans), (Some(60), Some(101)), "premise: the one place, as its owner is priced it in a list of one leaf and of two levels");
    let (budget, entry_budget) = (skep_links::MAX_PUBLICATION_READS, skep_links::MAX_PUBLICATION_ENTRY_READS);
    assert_eq!(173 * 4096, budget, "premise: 173 homes under one full list are the reads' budget");
    assert_eq!(
        in_one_ispan,
        format!(
            "173 link-holding homes × 4096 links, originals, read-with and supersede entries are {budget} entry reads priced over the budget of {entry_budget}; {} in-lock reads priced over the budget of {budget}: 173 link-holding homes × 4096 links, originals, read-with and supersede entries + 1 re-window steps + 0 re-inserted ispans + 1 ispans placed by reference; narrow the request",
            budget + 2
        ),
        "the entries past their hold; and of the reads, the one placed piece and the ispan's one lookup, and nothing of the draft"
    );
    assert_eq!(in_seventeen_ispans, in_one_ispan, "sixteen more ispans in a draft it may not read move no figure of the detail");
    sd.shutdown();
}

/// NO HOME THE CALLER CANNOT READ, over the wire. A publication's price
/// counts the caller's link-holding homes, and the node's own principal is
/// seated at the node, under which every account's documents lie. The
/// claimant publishes editions holding a link each until the node's
/// principal, which reads every published document, is priced seventeen
/// homes: enough that a `publish` of its own under one full `read_with`
/// list passes the entries' hold, so the refusal ahead of the lock states
/// its home count. Another account then takes sixteen private drafts, a
/// link in each, none of which the node's principal may read. Its
/// `publish_cost` answers the SAME `homes`, and its `publish` is refused
/// with the SAME detail, byte for byte, before those drafts stand and
/// after — seventeen homes, where that account's own price counts sixteen
/// more. The claimant's own count does not move, and the guest, holding no
/// account, is priced none.
#[test]
fn publish_cost_and_the_refusal_count_no_home_the_caller_may_not_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let node = open_session(port, 0);
    let (their_account, other) = stranger(port, 9);
    let e = published_edition(port, &signed);
    let draftless = json!({"op": "publish_cost", "doc": e, "ispans": []}).to_string();
    let homes = |token: Option<&str>| -> u64 {
        let v = op(port, token, &draftless);
        expect_resp(&v, "publish_cost")["homes"].as_u64().unwrap_or_else(|| panic!("homes: {v}"))
    };
    let link_in = |token: &str, home: &str| {
        let frame = format!(r#"{{"op":"make_link","home":"{home}","from":{{"addrs":["{home}"]}},"to":{{"addrs":[]}},"ty":{{"addrs":["{home}.0.3.6.1"]}}}}"#);
        expect_resp(&op(port, Some(token), &frame), "ack_addr");
    };
    // The other account's first document, born published and holding no
    // link, so that every document it mints after is a private draft.
    let create = format!(r#"{{"op":"create_new_document","account":"{their_account}"}}"#);
    acked_addr(&op(port, Some(&other), &create));
    // Published homes holding a link, until the node's principal reads
    // seventeen of them: one home past the hold's sixteen at a full list.
    let standing = homes(Some(&node));
    assert!(standing <= 17, "premise: a new board's published link-holding homes are few: {standing}");
    for _ in standing..17 {
        link_in(&signed, &published_edition(port, &signed));
    }
    let entries = vec![format!(r#""{e}""#); 4096].join(",");
    let refusal = || {
        let frame = format!(r#"{{"op":"publish","doc":"{e}","ispans":[],"read_with":[{entries}]}}"#);
        let v = op_as_written(port, Some(&node), &frame);
        let rej = expect_resp(&v, "rejected");
        assert_eq!(rej["code"].as_str(), Some("publication_over_budget"), "{}", rej["detail"]);
        rej["detail"].as_str().expect("the bound passed, with its figures").to_string()
    };
    let before = (homes(Some(&node)), refusal(), homes(Some(&bare)), homes(Some(&other)), homes(None));
    assert_eq!((before.0, before.3, before.4), (17, 0, 0), "premise: the published homes the node's principal reads; the other account and the guest hold none");
    let entry_budget = skep_links::MAX_PUBLICATION_ENTRY_READS;
    assert_eq!(
        before.1,
        format!(
            "17 link-holding homes × 4096 links, originals, read-with and supersede entries are {} entry reads priced over the budget of {entry_budget}; narrow the request",
            17 * 4096
        ),
        "seventeen homes under one full list are past the entries' hold, with the reads a tenth of their budget"
    );
    // Sixteen private drafts of the other account's, a link in each.
    let drafts: Vec<String> = (0..16).map(|_| acked_addr(&op(port, Some(&other), &create))).collect();
    for draft in &drafts {
        link_in(&other, draft);
        assert_withheld_entry(&doc_entry(port, Some(&node), draft), draft);
    }
    let after = (homes(Some(&node)), refusal(), homes(Some(&bare)), homes(Some(&other)), homes(None));
    assert_eq!(after.3, 16, "premise: each draft holds a link, and counts for the account that reads it");
    assert_eq!(after.0, before.0, "sixteen private drafts holding a link move the node's principal's count not at all");
    assert_eq!(after.1, before.1, "nor one byte of its refusal's detail");
    assert_eq!((after.2, after.4), (before.2, before.4), "the claimant's own homes and the guest's none stand");
    sd.shutdown();
}

/// THE ENTRIES' HOLD, over the wire. The reads of a publication's entries
/// over the caller's link-holding homes are held to a budget of their own
/// inside the reads' budget, and `publish_cost` answers it as
/// `entry_budget`. An account holding sixteen homes prices one full list
/// of 4,096 entries at the hold exactly, and its `publish` is not refused
/// for its price; one entry more — a daughter beside the full list — is
/// refused `publication_over_budget` ahead of the lock, the detail naming
/// the homes, the entries, their product and the hold and no other bound,
/// and so is the full list once a seventeenth home stands. Four homes price
/// four lists at their cap, 16,384 entries, at the hold, and a fifth home
/// takes the same request past it. No refusal moves the head or leaves a
/// row in the feed.
#[test]
fn a_publications_entries_past_their_hold_are_refused_ahead_of_the_lock_and_at_it_are_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let (their_account, other) = stranger(port, 9);
    let create = format!(r#"{{"op":"create_new_document","account":"{their_account}"}}"#);
    // The account's first document, born published and holding no link:
    // the document its publications name. Every document after is a
    // private draft, a home of its own once it holds a link.
    let home = acked_addr(&op(port, Some(&other), &create));
    let link_holding_home = || {
        let draft = acked_addr(&op(port, Some(&other), &create));
        expect_resp(&op(port, Some(&other), &format!(r#"{{"op":"make_link","home":"{draft}","from":{{"addrs":["{draft}"]}},"to":{{"addrs":[]}},"ty":{{"addrs":["{draft}.0.3.6.1"]}}}}"#)), "ack_addr");
        draft
    };
    let hold = skep_links::MAX_PUBLICATION_ENTRY_READS as u64;
    let list = |entry: &str, count: usize| vec![entry; count].join(",");
    // The four lists whose entries read over the homes, each at `count`.
    let lists = |first: &str, read_with: usize, supersede: usize, links: usize, originals: usize| {
        let link = r#"{"home":"member","from":{"addrs":[]},"to":{"addrs":[]},"ty":{"addrs":["1.1.0.1.0.1.0.3.13"]}}"#;
        format!(
            r#""read_with":[{}],"supersede":[{}],"links":[{}],"originals":[{}]"#,
            list(&format!(r#""{home}""#), read_with),
            list(&format!(r#""{home}.1.1""#), supersede),
            list(link, links),
            list(&format!(r#"{{"old":"{first}.0.2.1"}}"#), originals)
        )
    };
    let priced = |members: &str| {
        let v = op_as_written(port, Some(&other), &format!(r#"{{"op":"publish_cost","doc":"{home}","ispans":[],{members}}}"#));
        let cost = expect_resp(&v, "publish_cost").clone();
        let figure = |member: &str| cost[member].as_u64().unwrap_or_else(|| panic!("{member}: {cost}"));
        (figure("homes"), figure("entries"), figure("entry_budget"), figure("homes") * figure("entries") + figure("rewindow") + figure("fence") + figure("by_reference"), figure("read_budget"))
    };
    let published = |members: &str| op_as_written(port, Some(&other), &format!(r#"{{"op":"publish","doc":"{home}","ispans":[],{members}}}"#));
    let over_the_hold = |members: &str, homes: u64, entries: u64| {
        let before = head(port);
        let v = published(members);
        let rej = expect_resp(&v, "rejected");
        assert_eq!(rej["code"].as_str(), Some("publication_over_budget"), "{homes} homes × {entries} entries: {rej}");
        assert_eq!(
            rej["detail"].as_str(),
            Some(format!("{homes} link-holding homes × {entries} links, originals, read-with and supersede entries are {} entry reads priced over the budget of {hold}; narrow the request", homes * entries).as_str()),
            "the hold and no other bound"
        );
        assert_eq!(head(port), before, "{homes} homes × {entries} entries: nothing committed");
    };
    let not_for_its_price = |members: &str, what: &str| {
        let v = published(members);
        assert!(v["resp"] != "rejected" || v["code"] != "publication_over_budget", "{what}: at the hold the price refuses nothing: {v}");
    };
    // FOUR HOMES, four lists at their cap: the hold exactly.
    let drafts: Vec<String> = (0..4).map(|_| link_holding_home()).collect();
    let four_lists = lists(&drafts[0], 4_096, 4_096, 4_096, 4_096);
    let (homes, entries, entry_budget, reads, read_budget) = priced(&four_lists);
    assert_eq!((homes, entries, homes * entries, entry_budget), (4, 16_384, hold, hold), "four homes × 16,384 entries are the hold, which the price answers");
    assert!(reads < read_budget / 10, "and a tenth of the reads' budget: {reads}");
    let since = head(port);
    not_for_its_price(&four_lists, "four homes × 16,384 entries");
    // A fifth home: the same request is past the hold.
    link_holding_home();
    over_the_hold(&four_lists, 5, 16_384);
    // SIXTEEN HOMES, one full list: the hold exactly; one entry more is past it.
    for _ in 5..16 {
        link_holding_home();
    }
    let full_list = lists(&drafts[0], 4_096, 0, 0, 0);
    let (homes, entries, _, _, _) = priced(&full_list);
    assert_eq!((homes, entries, homes * entries), (16, 4_096, hold), "sixteen homes × 4,096 entries are the hold");
    not_for_its_price(&full_list, "sixteen homes × 4,096 entries");
    over_the_hold(&lists(&drafts[0], 4_096, 1, 0, 0), 16, 4_097);
    // A seventeenth home: the full list is past it.
    link_holding_home();
    over_the_hold(&full_list, 17, 4_096);
    assert!(changes_since(port, &other, since).iter().all(|row| row["op"] != "publish"), "no refused publication left a row in the feed");
    sd.shutdown();
}

/// The journal's bytes under `dir`: its segment files' lengths, summed.
fn journal_bytes(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .expect("the data dir")
        .map(|entry| entry.expect("an entry"))
        .filter(|entry| entry.file_name().to_str().is_some_and(|name| name.starts_with("seg-") && name.ends_with(".wal")))
        .map(|entry| entry.metadata().expect("metadata").len())
        .sum()
}

/// A ONE-WORD CHANGE TO A DOCUMENT OF 5,000 ISPANS IS PRICED, SIGNED AND
/// JOURNALED AS ONE WORD. The edition's first member arranges 5,000 ispans.
/// A draft's one word is published into it BY ITS CHANGE: one ispan, one
/// stretch placing it before the base's position 2,500, and a link of the
/// member's on the new word, its end in the member-position form.
///
/// THE PRICE READ prices the request as it stands: one placed ispan and one
/// stretch entry beside the shot's fixed part, never an ispan's bytes for each
/// of the base's 5,000 — the figure is the table's — and the commit then
/// journals no more than that price and, beside it, its own marker and
/// attestation, under 8 KiB together where the document's ispans would be
/// half a megabyte. The same change in the whole form is priced, and
/// journals, an ispan's bytes more for every ispan of the document.
///
/// THE MEMBER-POSITION END COUNTS THE CHANGE'S POSITIONS: ordinal 1 is the
/// first position of the request's own ispans — the new word — and the copy
/// the commit stores holds the I-address the member arranges at ITS position
/// 2,500, where the stretch's image stands; the whole form's request, whose
/// ispans are the whole arrangement, spells that word at ordinal 2,500, and
/// its copy holds its own member's address there the same (an end read as
/// the minted member's own position 1 would store the base's first word).
#[test]
fn publish_cost_prices_a_change_by_its_ispans_and_a_member_end_counts_the_changes_positions() {
    use skep_links::{stored_tumbler_bytes, CORRESPONDENCE_RECORD_BYTES, PLACED_ISPAN_BYTES, REINSERTED_UNIT_BYTES, SHOT_BYTES, STRETCH_BYTES};
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let count = 5_000u64;
    let e = edition_with(port, &signed, &"x".repeat(2 * count as usize + 2));
    let base_ispans: Vec<String> = (1..=count).map(|k| ispan(&e, &format!("{e}.0.1.{}", 2 * k), 1)).collect();
    let first = shot(port, &signed, &e, None, None, &base_ispans);
    let citation = "1.1.0.1.0.1.0.3.13";
    // The link on the new word, its end counted at `ordinal` of the ispans.
    let link = |ordinal: u64| json!([{"home": "member", "from": {"member": [{"ordinal": ordinal.to_string(), "width": "1"}]}, "to": {"addrs": [e]}, "ty": {"addrs": [citation]}}]);
    let stored_tumbler = |address: &str| stored_tumbler_bytes(&skep_core::codec::wire_address(address).expect("an address").tumbler().clone());
    // The one-word publication of `draft` off the first member: by its
    // change, or whole.
    let request = |draft: &str, by_change: bool| -> Value {
        let word = ispan(draft, &format!("{draft}.0.1.1"), 1);
        let mut frame: Value = if by_change {
            serde_json::from_str(&publish_frame_by_stretches(&e, (&first, count), Some(draft), &[(2_500, 0, 1)], &[word])).expect("a frame")
        } else {
            let mut ispans = base_ispans.clone();
            ispans.insert(2_499, word);
            serde_json::from_str(&publish_frame(&e, Some((&first, count)), Some(draft), &ispans)).expect("a frame")
        };
        frame["links"] = link(if by_change { 1 } else { 2_500 });
        frame
    };
    let priced = |frame: &Value| -> u64 {
        let mut asked = frame.clone();
        asked["op"] = json!("publish_cost");
        let v = op(port, Some(&bare), &asked.to_string());
        expect_resp(&v, "publish_cost")["staged_bytes"].as_u64().expect("staged_bytes")
    };
    // What a commit journals: the journal's growth across it. The signer
    // is handed the words the frame copies in, in order — the edition's own
    // address floats to a head of 5,000 ispans, more than it reads back in
    // one image answer.
    let journaled = |frame: &Value| -> (String, u64) {
        let draft = frame["draft"].as_str().expect("the draft");
        let words: Vec<&[u8]> = frame["ispans"].as_array().expect("ispans").iter().map(|ispan| if ispan["origin"] == draft { &b"w"[..] } else { &b"x"[..] }).collect();
        let before = journal_bytes(dir.path());
        let member = acked_addr(&op_with_publish_values(port, &signed, &frame.to_string(), &words));
        (member, journal_bytes(dir.path()) - before)
    };
    // The address the copy homed in `member` holds as its `from`, and the
    // one `member` arranges at its position 2,500.
    let copy_from = |member: &str| -> (String, String) {
        let copy = read_link(port, Some(&signed), &format!("{member}.0.2.1"));
        let from = copy["slots"][0][0]["start"].as_str().unwrap_or_else(|| panic!("the copy's from: {copy}")).to_string();
        (from, image_ispans(port, None, member, 2_500, 1)[0].0.clone())
    };

    // BY ITS CHANGE.
    let by_change_draft = draft_with(port, &bare, "w");
    let by_change = request(&by_change_draft, true);
    let change_price = priced(&by_change);
    let (member, change_journaled) = journaled(&by_change);
    assert_eq!(member, format!("{e}.2"));
    assert_eq!(content_extent(port, &signed, &member), count + 1, "the member is the whole arrangement");
    let (stored, arranged) = copy_from(&member);
    assert_eq!(stored, arranged, "the end's ordinal 1 is the change's first position: the new word, at the member's position 2,500");
    assert_eq!(origin_of(&stored), e, "the word re-minted under the edition");
    // BY THE WHOLE FORM, off the same base: another draft's word, the
    // member the base's daughter.
    let whole_draft = draft_with(port, &bare, "w");
    let whole = request(&whole_draft, false);
    let whole_price = priced(&whole);
    let (daughter, whole_journaled) = journaled(&whole);
    assert_eq!(daughter, format!("{first}.1"));
    let (stored, arranged) = copy_from(&daughter);
    assert_eq!(stored, arranged, "the whole form spells the same word at ordinal 2,500, and stores the same end");

    // THE PRICE: the change's, by the table; the whole form's an ispan's bytes
    // more for every ispan of the base, less the one stretch entry.
    // The draft's one word is placed as the fresh identity, the table's
    // figure, and recorded with the request's own ispan as its record's
    // `from`.
    let fixed = |draft: &str| SHOT_BYTES + stored_tumbler(&first) + stored_tumbler(draft) + spelled::record(&spelled::ispan(draft, 1, 1)) + REINSERTED_UNIT_BYTES + 1;
    assert!(fixed(&by_change_draft) < SHOT_BYTES + stored_tumbler(&first) + stored_tumbler(&by_change_draft) + CORRESPONDENCE_RECORD_BYTES + REINSERTED_UNIT_BYTES + 1);
    let deposit = change_price - fixed(&by_change_draft) - PLACED_ISPAN_BYTES - STRETCH_BYTES;
    assert!(deposit > 0 && deposit < 4_096, "what is left is the one link's copy: {deposit}");
    // The whole form is priced once the change has landed, so its base is
    // no longer the head and its member is minted the base's daughter: an
    // address one component longer, a byte in its mint and a byte in its
    // placing record.
    let daughter_bytes = 2 * (stored_tumbler(&daughter) - stored_tumbler(&member));
    assert_eq!(daughter_bytes, 2);
    // The copy is homed in that member, and carries its address too: in
    // its link's, three times over, and once as its seat's document.
    let daughter_copy = 4 * (stored_tumbler(&daughter) - stored_tumbler(&member));
    // The base's ispans ride the whole form by reference, each at the bytes
    // the request spells it in.
    let by_reference: u64 = (1..=count).map(|k| spelled::placed(&spelled::ispan(&e, 2 * k, 1))).sum();
    assert!(by_reference > count * 10 && by_reference < count * PLACED_ISPAN_BYTES, "ten to twelve bytes an ispan of the base: {by_reference}");
    assert_eq!(
        whole_price,
        fixed(&whole_draft) + PLACED_ISPAN_BYTES + by_reference + deposit + daughter_bytes + daughter_copy,
        "the whole form: every ispan of the arrangement, and the daughter's longer address in the shot's records and in the copy homed in her"
    );
    assert_eq!(whole_price - change_price, by_reference - STRETCH_BYTES + daughter_bytes + daughter_copy);
    // THE JOURNAL follows the change: the two commits differ by the base's
    // ispans, an ispan's bytes each, and the change's commit journals no more
    // than its price and, beside it, its marker and its attestation — under
    // 8 KiB together. (The whole form lands here as a daughter of the base,
    // whose longer address its mint and its placing record carry and the
    // price charges; the copy homed in it carries that address too, and is
    // priced at it.)
    let beside = change_journaled.checked_sub(change_price).expect("the price bounds no more than the commit journals with its marker and attestation");
    assert!(beside < 8 * 1024, "the marker and the attestation: {beside}");
    println!("a one-word change into {count} ispans: priced {change_price} B, journaled {change_journaled} B; the whole form priced {whole_price} B, journaled {whole_journaled} B");
    assert!(change_journaled < 16 * 1024, "the change's commit, not the document's: {change_journaled}");
    let more = whole_journaled - change_journaled;
    assert!(
        more + PLACED_ISPAN_BYTES >= by_reference && more <= by_reference + PLACED_ISPAN_BYTES,
        "the whole form journals an ispan's bytes for every ispan of the document: {more} against {by_reference}"
    );
    sd.shutdown();
}

/// TYPED WORDS ARE PRICED AT THEIR PLACES, WHATEVER THEIR DRAFT HOLDS. Three
/// drafts hold one typed word among windows onto an edition's words: one
/// ispan, 4,096 ispans and 65,536. Each publishes its word into the edition's
/// first member, 65,535 ispans, by its change, the word's kept place beside
/// it. THE PRICE READ answers the re-window of each: a bound on what the
/// commit reads at the place — 60 steps in the draft of one leaf, 108 and
/// 115 in the long ones, a level of the draft's tree apart — and no step
/// for an ispan of the draft. So the longest draft's word is far inside the
/// reads' budget, and its publication lands: the member one position longer
/// than its base, the draft's word re-windowed onto the edition's identity.
/// MANY WORDS, each a place apart among the windows of a draft of 65,536
/// ispans, published whole: three hundred are priced at their three hundred
/// places, 93 steps a word in a tree of four levels, their fence stabs
/// and a lookup a window, and land; and so do 6,903, the most the reads'
/// budget holds among so many windows, which the bound as it was first
/// drawn — 247 steps a word — priced past it.
#[test]
fn a_typed_word_is_priced_at_its_place_whatever_its_draft_holds_and_its_publication_lands() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let longest = 65_536u64;
    let e = edition_with(port, &signed, &"x".repeat(2 * longest as usize));
    let window = |k: u64| ispan(&e, &format!("{e}.0.1.{}", 2 * k), 1);
    let base_ispans: Vec<String> = (1..longest).map(window).collect();
    let first = shot(port, &signed, &e, None, None, &base_ispans);
    // A draft of `ispans` ispans: its typed word, with windows onto the
    // edition's words before it and after it. Answers the draft and the
    // word's place in it.
    let draft = |ispans: u64| -> (String, u64) {
        let d = draft_with(port, &bare, "w");
        let (windows, before) = (ispans - 1, (ispans - 1) / 2);
        if windows > 0 {
            let placed = |from: u64, count: u64| (from..from + count).map(window).collect::<Vec<_>>().join(",");
            let frame = format!(
                r#"{{"op":"set_arrangement","doc":"{d}","changes":[{{"at":{{"subspace":"1","ordinal":"1"}},"width":"0","ispans":[{}]}},{{"at":{{"subspace":"1","ordinal":"2"}},"width":"0","ispans":[{}]}}],"as_of":{}}}"#,
                placed(1, before),
                placed(1 + before, windows - before),
                head(port)
            );
            expect_resp(&op(port, Some(&bare), &frame), "ack");
        }
        assert_eq!(content_extent(port, &bare, &d), ispans, "the premise: a position an ispan");
        (d, before + 1)
    };
    // The word's publication off the first member, by its change.
    let request = |d: &str, place: u64| -> Value {
        let word = ispan(d, &format!("{d}.0.1.1"), 1);
        let mut frame: Value = serde_json::from_str(&publish_frame_by_stretches(&e, (&first, longest - 1), Some(d), &[(place.min(longest - 1), 0, 1)], &[word])).expect("a frame");
        frame["places"] = json!([{"subspace": "1", "ordinal": place.to_string()}]);
        frame
    };
    let priced = |frame: &Value| -> Value {
        let mut asked = frame.clone();
        asked["op"] = json!("publish_cost");
        expect_resp(&op(port, Some(&bare), &asked.to_string()), "publish_cost").clone()
    };
    let figure = |cost: &Value, member: &str| cost[member].as_u64().unwrap_or_else(|| panic!("{member}: {cost}"));
    let reads = |cost: &Value| figure(cost, "homes") * figure(cost, "entries") + figure(cost, "rewindow") + figure(cost, "fence") + figure(cost, "by_reference");
    let mut terms = Vec::new();
    let mut last = None;
    for ispans in [1u64, 4_096, longest] {
        let (d, place) = draft(ispans);
        let frame = request(&d, place);
        let cost = priced(&frame);
        assert_eq!((figure(&cost, "homes") * figure(&cost, "entries"), figure(&cost, "fence"), figure(&cost, "by_reference")), (0, 1, 0), "{ispans} ispans: no entry, one fence stab, no ispan placed by reference: {cost}");
        terms.push(figure(&cost, "rewindow"));
        last = Some((d, place, frame, cost));
    }
    assert_eq!(terms, [60, 108, 115], "the place in a draft of one leaf, in one of 4,096 ispans and in one of 65,536, a level of the tree apart");
    let (d, place, frame, cost) = last.expect("the longest draft");
    let budget = figure(&cost, "read_budget");
    assert_eq!((budget, reads(&cost)), (skep_links::MAX_PUBLICATION_READS as u64, 115 + 1), "inside the reads' budget, at its place: {cost}");
    let member = acked_addr(&op_with_publish_values(port, &signed, &frame.to_string(), &[b"w"]));
    assert_eq!(member, format!("{e}.2"));
    assert_eq!(content_extent(port, &signed, &member), longest, "the member: its base and the word");
    assert_eq!(origin_of(&image_ispans(port, Some(&bare), &d, place, 1)[0].0), e, "the draft's word re-windowed onto the edition's identity");

    // MANY TYPED WORDS: a draft of 65,536 ispans holding `own` of them, a
    // word after every stretch of windows, published whole — every ispan of
    // it sent, a kept place beside each word.
    let many = |own: u64| -> (String, Value, Vec<u64>) {
        let d = draft_with(port, &bare, &"w".repeat(own as usize));
        let between = (longest - own) / own;
        let (mut ispans, mut places, mut at_words) = (Vec::with_capacity(longest as usize), Vec::with_capacity(longest as usize), Vec::with_capacity(own as usize));
        let mut windows = 0u64;
        for word in 0..own {
            let before = if word + 1 == own { longest - own - windows } else { between };
            for k in windows..windows + before {
                ispans.push(window(k + 1));
                places.push(Value::Null);
            }
            windows += before;
            ispans.push(ispan(&d, &format!("{d}.0.1.{}", word + 1), 1));
            at_words.push(windows + word + 1);
            places.push(json!({"subspace": "1", "ordinal": (windows + word + 1).to_string()}));
        }
        let arranged = format!(
            r#"{{"op":"set_arrangement","doc":"{d}","changes":[{{"at":{{"subspace":"1","ordinal":"1"}},"width":"{own}","ispans":[{}]}}],"as_of":{}}}"#,
            ispans.join(","),
            head(port)
        );
        expect_resp(&op(port, Some(&bare), &arranged), "ack");
        assert_eq!(content_extent(port, &bare, &d), longest, "the premise: a position an ispan");
        let mut frame: Value = serde_json::from_str(&publish_frame(&e, Some((&first, longest - 1)), Some(&d), &ispans)).expect("a frame");
        frame["places"] = Value::Array(places);
        (d, frame, at_words)
    };
    for own in [300u64, 6_903] {
        let (d, frame, at_words) = many(own);
        let cost = priced(&frame);
        // A place a word, each apart from the one before it, in a tree of
        // four levels; a fence stab a word; a lookup a window.
        let at_the_places = 93 * own + own.div_ceil(7) + 21;
        assert_eq!((figure(&cost, "rewindow"), figure(&cost, "fence"), figure(&cost, "by_reference")), (at_the_places, own, longest - own), "{own} words: {cost}");
        assert!(reads(&cost) <= budget, "{own} words: inside the reads' budget: {cost}");
        if own == 6_903 {
            assert!(budget - reads(&cost) < 93, "the most the budget holds: one word more is past it: {cost}");
            let as_first_drawn = own * (14 * 4 + 183) + 12 * 4 + 162 + 8 * own;
            assert!(as_first_drawn + own + (longest - own) > budget, "the bound as it was first drawn priced them past the budget: {as_first_drawn}");
        }
        let words: Vec<&[u8]> = frame["ispans"].as_array().expect("ispans").iter().map(|ispan| if ispan["origin"] == d.as_str() { &b"w"[..] } else { &b"x"[..] }).collect();
        let member = acked_addr(&op_with_publish_values(port, &signed, &frame.to_string(), &words));
        assert_eq!(content_extent(port, &signed, &member), longest, "{own} words: the member is the draft's whole arrangement");
        for at in [at_words[0], at_words[own as usize / 2], at_words[own as usize - 1]] {
            assert_eq!(origin_of(&image_ispans(port, Some(&bare), &d, at, 1)[0].0), e, "{own} words: the word at {at} re-windowed onto the edition's identity");
        }
    }
    sd.shutdown();
}

/// MANY DOCUMENTS' METADATA, COUNTED: the requests a reader sends for the
/// metadata of 1 and 1,000 private drafts of one account, in `doc_metadata`
/// lists of up to the wire's 4,096 entries — and, with
/// `SKEP_LIST_READS_MEASURE_ALONE=1`, of 100,000, which mints too many
/// documents for the gate: run it alone, in release,
/// `SKEP_LIST_READS_MEASURE_ALONE=1 cargo nextest run -p skepd --release -E
/// 'test(=publication_reads::measure_the_requests_many_documents_metadata_costs)'`.
/// Figures only, printed; the reads' own cells hold their answers.
#[test]
#[ignore = "a measurement: counts printed, nothing judged; run by name"]
fn measure_the_requests_many_documents_metadata_costs() {
    let alone = std::env::var_os("SKEP_LIST_READS_MEASURE_ALONE").is_some();
    let sizes: &[usize] = if alone { &[1, 1_000, 100_000] } else { &[1, 1_000] };
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let create = format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}"}}"#);
    let docs: Vec<String> = (0..sizes[sizes.len() - 1]).map(|_| acked_addr(&op(port, Some(&owner), &create))).collect();
    for &n in sizes {
        let (mut requests, mut entries) = (0u64, 0usize);
        for list in docs[..n].chunks(4_096) {
            let names: Vec<&str> = list.iter().map(String::as_str).collect();
            let v = op(port, Some(&owner), &doc_list(&names));
            requests += 1;
            entries += v["docs"].as_array().map_or(0, Vec::len);
        }
        eprintln!("documents n={n}: {requests} requests, {entries} entries answered");
    }
    sd.shutdown();
}

/// A `doc_metadata` list of the given documents.
fn doc_list(docs: &[&str]) -> String {
    let docs: Vec<String> = docs.iter().map(|doc| format!(r#""{doc}""#)).collect();
    format!(r#"{{"op":"doc_metadata","docs":[{}]}}"#, docs.join(","))
}

/// MANY DOCUMENTS' METADATA IN ONE READ, over the wire: over one board read
/// at one position, a list mixing the claimant's published home, a draft
/// the guest may not read and an address no document holds answers,
/// document for document and in order, what a list of each one alone
/// answers — the home its metadata, the draft `withheld` and the address
/// `doc_not_registered`, each in its place, the rest of the list answered —
/// and the owner's list of the same answers the draft its metadata in the
/// place the guest's answered `withheld`. A list past the wire's list cap is
/// refused at the parse, as every over-long wire list is, naming `docs`.
#[test]
fn a_metadata_list_over_the_wire_answers_each_document_in_its_place() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let draft = private_draft(port, &owner, "kept");
    let ghost = nth_document(CLAIMANT_ACCOUNT, 99);
    let list = [CLAIMANT_DOC1, draft.as_str(), ghost.as_str(), CLAIMANT_DOC1];
    let entries = |v: &Value| expect_resp(v, "doc_metadata")["docs"].clone();
    let listed = entries(&op(port, None, &doc_list(&list)));
    let alone: Vec<Value> = list.iter().map(|doc| doc_entry(port, None, doc)).collect();
    assert_eq!(listed, Value::Array(alone), "document for document, in order, what a list of one answers");
    assert_eq!((listed[0]["doc"].as_str(), listed[0]["published"].as_bool()), (Some(CLAIMANT_DOC1), Some(true)), "{listed}");
    assert_withheld_entry(&listed[1], &draft);
    assert_eq!(listed[2], json!({"code": "doc_not_registered", "disposition": "reorder"}), "no site, as the single read refuses it: {listed}");
    assert_eq!(listed[3], listed[0], "a document named twice, answered twice");
    let owned = entries(&op(port, Some(&owner), &doc_list(&list)));
    let alone: Vec<Value> = list.iter().map(|doc| doc_entry(port, Some(&owner), doc)).collect();
    assert_eq!(owned, Value::Array(alone), "the owner's list, document for document");
    assert_eq!(owned[1]["doc"].as_str(), Some(draft.as_str()), "the owner reads its draft in the same place: {owned}");
    let past: Vec<&str> = std::iter::repeat_n(CLAIMANT_DOC1, 4_097).collect();
    let refused = op(port, None, &doc_list(&past));
    assert_eq!((expect_resp(&refused, "rejected")["op"].as_str(), refused["code"].as_str()), (Some("unparseable"), Some("malformed")), "{refused}");
    assert!(refused["detail"].as_str().is_some_and(|d| d.contains("field 'docs': array has 4097 elements, past the 4096-element wire cap")), "{refused}");
    sd.shutdown();
}

/// A DRAFT'S RECORDS' VALUES IN ONE REQUEST: for drafts of 1, 100 and 1,613
/// correspondence records — the draft's words published as one-word ispans,
/// the last first, so each re-mints as a piece and homes a record — the
/// records' link values are one `read_link` list a draft, each entry the
/// value a list of that one record answers.
#[test]
fn a_drafts_records_values_are_one_list_each_entry_as_its_list_of_one_answers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    for n in [1u64, 100, 1_613] {
        let e = published_edition(port, &signed);
        let d = private_draft(port, &bare, &"x".repeat(n as usize));
        let words: Vec<String> = (1..=n).rev().map(|k| ispan(&d, &format!("{d}.0.1.{k}"), 1)).collect();
        shot(port, &signed, &e, None, Some(&d), &words);
        let found = op(
            port,
            Some(&bare),
            &format!(r#"{{"op":"find_links_ftt","q":{{"home":[{{"start":"{d}","width":"0.0.0.0.1"}}],"from":"any","to":"any","ty":[{{"start":"{T_CORRESPONDENCE}","width":"0.0.0.0.0.0.0.0.0.1"}}]}}}}"#),
        );
        let records = addrs_of(&found);
        assert_eq!(records.len() as u64, n, "a record a piece: {found}");
        let names: Vec<&str> = records.iter().map(String::as_str).collect();
        let mut requests = 0;
        let mut values = Vec::new();
        for list in names.chunks(4_096) {
            let links: Vec<String> = list.iter().map(|a| format!(r#""{a}""#)).collect();
            let v = op(port, Some(&bare), &format!(r#"{{"op":"read_link","links":[{}]}}"#, links.join(",")));
            requests += 1;
            values.extend(expect_resp(&v, "link_value")["links"].as_array().expect("entries").clone());
        }
        assert_eq!((requests, values.len() as u64), (1, n), "the values of {n} records, one request");
        for (k, (a, value)) in names.iter().zip(&values).enumerate() {
            assert_eq!(value["link"]["slots"][2][0]["start"].as_str(), Some(T_CORRESPONDENCE), "a correspondence record: {value}");
            if n < 1_000 || k % 97 == 0 {
                assert_eq!(*value, sole(&op(port, Some(&bare), &read_link_frame(a))), "as its list of one answers it");
            }
        }
    }
    sd.shutdown();
}

/// `doc_metadata` answers a document's head over the wire: the newest
/// member of its trunk, `null` while the chain has none, the same member
/// whichever address of the document is named; at a past position the head
/// as it stood there; and never on a refused entry, which carries no such
/// member at all.
#[test]
fn doc_metadata_answers_the_trunks_head_at_the_head_and_as_it_stood() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    assert!(doc_entry(port, Some(&signed), CLAIMANT_DOC1)["head"].is_null(), "no member, no head");
    // A commit ahead of the first member's: a position to read below it.
    let before = acked_at(&op(port, Some(&owner), &format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}","published":false}}"#)));
    let version = |published: &str| op(port, Some(&signed), &format!(r#"{{"op":"version","d_src":"{published}"}}"#));
    let first = version(CLAIMANT_DOC1);
    let (m1, at1) = (acked_addr(&first), acked_at(&first));
    for named in [CLAIMANT_DOC1, m1.as_str()] {
        assert_eq!(doc_entry(port, Some(&signed), named)["head"].as_str(), Some(m1.as_str()), "{named}: one member, the head");
    }
    let second = version(CLAIMANT_DOC1);
    let m2 = acked_addr(&second);
    for named in [CLAIMANT_DOC1, m1.as_str(), m2.as_str()] {
        assert_eq!(doc_entry(port, None, named)["head"].as_str(), Some(m2.as_str()), "{named}: the trunk's newest member, never the address named");
    }
    // As it stood: at the first member's position, and just below it.
    let at = |position: u64, doc: &str| sole(&op_at_ok(port, Some(&signed), position, &doc_metadata_frame(doc)));
    for named in [CLAIMANT_DOC1, m1.as_str()] {
        assert_eq!(at(at1, named)["head"].as_str(), Some(m1.as_str()), "{named}: at the first member's position the head is that member, the second not yet minted");
    }
    assert!(at(before, CLAIMANT_DOC1)["head"].is_null(), "below the first member's position the chain is empty");
    // A refused entry is no metadata: it carries no `head` member.
    let draft = create_doc(port, &owner, CLAIMANT_ACCOUNT);
    for (refused, code) in [(doc_entry(port, None, &draft), "withheld"), (doc_entry(port, Some(&owner), "1.0.1.0.71.0.1.7"), "doc_not_registered")] {
        assert_eq!(refused["code"].as_str(), Some(code), "{refused}");
        assert!(refused.get("head").is_none(), "a refused entry carries no head: {refused}");
    }
    assert!(doc_entry(port, Some(&owner), &draft)["head"].is_null(), "a draft has no member to head it");
    sd.shutdown();
}

/// A pass of a window's pages of values reads one state at a position, and
/// at the head answers a link minted mid-pass in its cursor's home once.
///
/// Five links are minted in a draft and the first retracted. At the
/// position of the third link's commit, through `/op-at`, a pass of
/// two-row pages over the draft answers, on every page, that position as
/// its `as_of`, and its rows are — address for address, link for link and
/// position for position — the find and the list read at that position:
/// the three links that stood there, the first among them. At the head a
/// pass of one-row pages is interrupted after its first page by a new link
/// in the same draft, and reads every link standing once, in address
/// order, the new one last: a continuation is cut past its cursor and
/// never begun again from its home's first link.
#[test]
fn a_pass_of_values_reads_one_state_at_a_position_and_a_link_minted_mid_pass_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let draft = create_doc(port, &owner, CLAIMANT_ACCOUNT);
    let mint = |n: u64| {
        let v = op(port, Some(&owner), &link_frame(&draft, &addrs_slot(&[]), &addrs_slot(&[]), &ghost_ty(&draft, n)));
        (acked_addr(&v), acked_at(&v))
    };
    let links: Vec<(String, u64)> = (1..=5).map(mint).collect();
    let retraction = acked_addr(&op(port, Some(&owner), &format!(r#"{{"op":"nullify","home":"{draft}","target":"{}"}}"#, links[0].0)));
    let q = format!(r#"{{"from":"any","home":{},"to":"any","ty":"any"}}"#, unit_span(&draft));
    let window = |cur: Option<&str>, n: u64, values: bool| {
        let cur = cur.map_or("null".to_string(), |c| format!(r#""{c}""#));
        format!(r#"{{"cur":{cur},"n":{n},"op":"window_ftt","q":{q}{}}}"#, if values { r#","values":true"# } else { "" })
    };
    // At the third link's position.
    let position = links[2].1;
    let (mut cur, mut rows): (Option<String>, Vec<Value>) = (None, Vec::new());
    loop {
        let page = op_at_ok(port, Some(&owner), position, &window(cur.as_deref(), 2, true));
        let page = expect_resp(&page, "link_value_page");
        assert_eq!(page["as_of"].as_u64(), Some(position), "every page is of the position asked");
        rows.extend(page["links"].as_array().expect("rows").iter().cloned());
        if page["exhausted"] == json!(true) {
            break;
        }
        cur = page["next"].as_str().map(str::to_string);
    }
    let found = op_at_ok(port, Some(&owner), position, &format!(r#"{{"op":"find_links_ftt","q":{q}}}"#));
    let addrs: Vec<&str> = expect_resp(&found, "addrs")["addrs"].as_array().expect("addrs").iter().filter_map(Value::as_str).collect();
    assert_eq!(addrs, links[..3].iter().map(|(a, _)| a.as_str()).collect::<Vec<_>>(), "the three links that stood at the position, the one retracted since among them");
    let listed = op_at_ok(port, Some(&owner), position, &format!(r#"{{"op":"read_link","links":[{}]}}"#, addrs.iter().map(|a| format!(r#""{a}""#)).collect::<Vec<_>>().join(",")));
    let entries = expect_resp(&listed, "link_value")["links"].as_array().expect("entries").clone();
    assert_eq!(rows.len(), addrs.len(), "a row a link the find answers");
    for ((row, a), entry) in rows.iter().zip(&addrs).zip(&entries) {
        assert_eq!(row, &json!({"a": a, "at": entry["at"], "link": entry["link"]}), "the row is the list read's entry at that position, under its address");
    }
    // At the head, a link minted in the cursor's home after the first page.
    let first = op(port, Some(&owner), &window(None, 1, true));
    let first = expect_resp(&first, "link_value_page");
    let mut read: Vec<String> = first["links"].as_array().expect("rows").iter().filter_map(|row| row["a"].as_str().map(str::to_string)).collect();
    assert_eq!(read, [links[1].0.clone()], "the first link standing: the retracted one is no row");
    let late = mint(6).0;
    let mut cur = first["next"].as_str().map(str::to_string);
    loop {
        let page = op(port, Some(&owner), &window(cur.as_deref(), 1, true));
        let page = expect_resp(&page, "link_value_page");
        read.extend(page["links"].as_array().expect("rows").iter().filter_map(|row| row["a"].as_str().map(str::to_string)));
        if page["exhausted"] == json!(true) {
            break;
        }
        cur = page["next"].as_str().map(str::to_string);
    }
    let standing: Vec<String> = links[1..].iter().map(|(a, _)| a.clone()).chain([retraction, late]).collect();
    assert_eq!(read, standing, "every link standing once, in address order, the one minted mid-pass last");
    sd.shutdown();
}
