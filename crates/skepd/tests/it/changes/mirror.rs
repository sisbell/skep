//! The change feed as THE MIRROR'S WHOLE INPUT (wire v7.11; signed ops —
//! the design record §7.3 (i), D12, D25, r6-2a): one end-to-end walk over
//! every kind of row, Π and the claim boundary read off the feed alone, the
//! attest store's crash honesty and its keep below the reclaim floor, and
//! D12 on a record deposit's rows — its two above the claim, its atom below
//! it, where nothing is signed, and an atom past the record cap, which is no
//! record. The seeded flow, the feed readers, the per-kind term checks and
//! the reclaim helpers are the parent's.

use std::collections::BTreeMap;

use skep_identity::{canonical_record, Enrollment, Fingerprint, MAX_RECORD_BYTES};

use super::*;

/// The whole feed from the floor as `token` (`None` = the guest), one page
/// — the boards here are far under the page cap.
fn all_entries(port: u16, token: Option<&str>) -> Vec<Value> {
    let v = changes_ok(port, token, "since=0&limit=4096");
    assert_eq!(v["more"], Value::Bool(false), "one page holds the whole feed: {v}");
    v["changes"].as_array().expect("changes").clone()
}

/// The entry at `at` among `entries`.
fn entry_at(entries: &[Value], at: u64) -> &Value {
    entries
        .iter()
        .find(|e| e["at"].as_u64() == Some(at))
        .unwrap_or_else(|| panic!("no entry at {at} in {entries:?}"))
}

/// The fingerprint hex a seed carrier's hybrid key enrols under — what a
/// signed session's unsigned writes testify as their `key`.
fn fingerprint_of(sk: &skep_signature::Seed) -> String {
    Fingerprint::of(&public_key_of(sk)).to_hex()
}

/// THE FEED IS THE MIRROR'S WHOLE INPUT (wire v7.11; the design record
/// §7.3 (i), D12, D25, r6-2a): one end-to-end walk over the wire on a
/// claimed board, every kind of row the fence names —
///
/// * a signed-session `publish` presenting `attest`: its row carries
///   `attest` byte-equal to the request's (the `alg` token, the `sig` hex),
///   `placed` and `base_extent` exactly as `doc_metadata` serves them for
///   the member, and NO `key`;
/// * a signed-session `insert` presenting none: `key` the fingerprint, no
///   `attest`;
/// * a bare draft mint: `key: "bare"`; the head writer's rows: `key:
///   "system"`, the publish with its terms;
/// * a `delegate`: `new_prefix` and `new_id` equal to the ack's and to
///   `effective_owner`'s answer; a `make_link`: `link` equal to its
///   `ack_addr`;
/// * a credential record deposit above the claim (lane D's signed form):
///   its ATOM row with `key` — the daemon's testimony of the writing
///   session (as7-E2 (a); SO-I7 (e)) — and its LINK row, the one the
///   record's `sig` signs, without; neither with `attest`; the ceremony's
///   rows below the claim: `key` served, no `attest` —
///
/// and the same page byte-identical across a restart (PUB-8.26) with every
/// new member.
#[test]
fn the_feed_is_the_mirrors_whole_input() {
    let dir = tempfile::tempdir().expect("tempdir");
    let before_restart: Vec<u8>;
    {
        let sd = spawn(dir.path());
        let port = sd.port();
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        let device_fp = fingerprint_of(&device_key());
        let at_of = |e: &Value| e["at"].as_u64().expect("at");

        // A `delegate` from the bootstrap principal: the minted pair.
        let boot = open_session(port, 0);
        let prefix = next_prefix_under(port, Some(&boot), "1");
        let v = op(
            port,
            Some(&boot),
            &format!(r#"{{"op":"delegate","new_prefix":"{prefix}","new_id":1}}"#),
        );
        let (delegate_at, delegate_addr) = (acked_at(&v), acked_addr(&v));

        // A credential record deposit ABOVE the claim, lane D's signed form:
        // the hire of principal 1 — the record's atom, signed at the record
        // grade, then the enroll link the daemon verifies the `sig` at.
        let hire_from = head(port);
        let _agent = hire(port, &signed, CLAIMANT_DOC1, &prefix, 1, &distinct_key(1));
        let hire_rows = changes_ok(port, Some(&signed), &format!("since={hire_from}"))["changes"]
            .as_array()
            .expect("changes")
            .clone();
        assert_eq!(hire_rows.len(), 2, "the hire is two writes: {hire_rows:?}");

        // A signed `publish` presenting `attest` over doc 1's whole extent,
        // posted AS COMPOSED so the request's own member is in hand.
        let extent = content_extent(port, None, CLAIMANT_DOC1);
        let ispans = shot_ispans(port, Some(&signed), CLAIMANT_DOC1, 1, extent);
        let frame = publish_frame(CLAIMANT_DOC1, Some((CLAIMANT_DOC1, extent)), None, &ispans);
        let sent: Value =
            serde_json::from_str(&attach_attest(port, &signed, &frame)).expect("a JSON frame");
        assert!(sent["attest"].is_object(), "the suite's signer signed the shot: {sent}");
        let v = op_as_written(port, Some(&signed), &sent.to_string());
        let (publish_at, member) = (acked_at(&v), acked_addr(&v));

        // A signed-session `insert` presenting none — a private draft's own
        // edit, and the draft's mint before it, both outside the checked set.
        let v = op_as_written(port, Some(&signed), &create_frame(CLAIMANT_ACCOUNT, None));
        let (draft_at, draft) = (acked_at(&v), acked_addr(&v));
        let v = op_as_written(port, Some(&signed), &insert_frame(&draft, 1, "x", false, head_position(port)));
        let insert_at = acked_at(&v);

        // A bare draft mint, and a bare `make_link` into it.
        let bare = open_session(port, CLAIMANT_PRINCIPAL);
        let v = op(port, Some(&bare), &create_frame(CLAIMANT_ACCOUNT, None));
        let (bare_mint_at, bare_doc) = (acked_at(&v), acked_addr(&v));
        let v = op(
            port,
            Some(&bare),
            &link_frame(&bare_doc, r#"{"addrs":[]}"#, r#"{"addrs":[]}"#, &ghost_ty(&bare_doc, 1)),
        );
        let (link_at, link_addr) = (acked_at(&v), acked_addr(&v));

        // THE WALK, as the claimant — whose class sees every row above but
        // the system account's two private draft writes.
        let entries = all_entries(port, Some(&signed));
        // The registry seed's rows first — the publish and the links every
        // class sees — then the ceremony's.
        let mut want_ats: Vec<u64> = seed_ats();
        want_ats.extend(CEREMONY_ATS);
        want_ats.push(H1_PUBLISH_AT);
        want_ats.push(delegate_at);
        want_ats.extend(hire_rows.iter().map(at_of));
        want_ats.extend([publish_at, draft_at, insert_at, bare_mint_at, link_at]);
        assert_eq!(entries.iter().map(at_of).collect::<Vec<_>>(), want_ats);
        for e in &entries {
            assert_terms_by_op(e, "the walk");
        }
        // `attest` rides exactly one row, the shot's; `key` is absent on
        // exactly the signed rows — the shot's and the deposit's LINK row
        // (as7-E2 (a): the atom row keeps its `key`).
        let attested: Vec<u64> =
            entries.iter().filter(|e| e.get("attest").is_some()).map(at_of).collect();
        assert_eq!(attested, vec![publish_at], "attest rides the marker-signed row alone");
        let signed_ats: Vec<u64> = vec![at_of(&hire_rows[1]), publish_at];
        let keyless: Vec<u64> =
            entries.iter().filter(|e| e.get("key").is_none()).map(at_of).collect();
        assert_eq!(keyless, signed_ats, "key is absent on the signed rows and served on every other");

        // The signed publish.
        let e = entry_at(&entries, publish_at);
        assert_eq!(e["op"].as_str(), Some("publish"));
        assert_eq!(e["docs"], serde_json::json!([member]));
        assert_eq!(e["attest"], sent["attest"], "byte-equal to the request's: {e}");
        let md = doc_metadata(port, None, &member);
        assert_eq!(e["placed"], md["placed"], "the count, as the member read serves it: {e}");
        assert_eq!(e["base_extent"], md["base_extent"], "the base extent, as the member read serves it: {e}");
        assert_eq!(e["base"], md["shot_base"], "the recorded base, as the member read serves it: {e}");
        assert!(e["base"].is_string(), "the shot named a base: {e}");
        assert_eq!(e["placed"].as_str(), Some(extent.to_string().as_str()), "Σ width of the ispans");
        assert_eq!(e["base_extent"].as_str(), Some(extent.to_string().as_str()), "the extent the shot named");

        // The signed-session writes that presented none: the fingerprint.
        for (what, at) in [("the draft's mint", draft_at), ("the draft's insert", insert_at)] {
            let e = entry_at(&entries, at);
            assert_eq!(e["key"].as_str(), Some(device_fp.as_str()), "{what}: {e}");
            assert_absent(e, &["attest"], what);
        }

        // The bare session's writes.
        assert_eq!(entry_at(&entries, bare_mint_at)["key"].as_str(), Some("bare"));
        let e = entry_at(&entries, link_at);
        assert_eq!(e["key"].as_str(), Some("bare"));
        assert_eq!(e["link"].as_str(), Some(link_addr.as_str()), "the minted link, the ack's: {e}");

        // The head writer's row every class sees: `H.1`'s publish, with the
        // shot's terms as `doc_metadata` serves them for the member.
        let e = entry_at(&entries, H1_PUBLISH_AT);
        assert_eq!((e["key"].as_str(), e["op"].as_str()), (Some("system"), Some("publish")));
        let md = doc_metadata(port, None, HEAD_MEMBER_1);
        assert_eq!(e["placed"], md["placed"], "H.1's count: {e}");
        assert_eq!(e["base_extent"], md["base_extent"], "H.1's base extent: {e}");
        assert_eq!(e["base"], md["shot_base"], "H.1's recorded base: {e}");
        assert_absent(e, &["attest"], "the head writer's row");

        // The delegate: the pair is the ack's, and ω's.
        let e = entry_at(&entries, delegate_at);
        assert_eq!(e["new_prefix"].as_str(), Some(delegate_addr.as_str()));
        assert_eq!(delegate_addr, prefix, "the ack names the prefix the request asked");
        assert_eq!(e["new_id"].as_u64(), Some(1));
        assert_eq!(
            effective_owner(port, None, &prefix),
            Some((prefix.clone(), 1)),
            "ω at the head agrees with the row"
        );
        assert_eq!(e["key"].as_str(), Some("bare"));

        // The record deposit's two rows (D26; e-Q2 re-cut at the atom row,
        // as7-E2 (a)): the atom's insert carries `key` — the daemon's
        // testimony of the writing session — and no `attest`; its credential
        // link, the position the record's `sig` signs, carries neither; the
        // link row names its link.
        let (atom_row, link_row) = (&hire_rows[0], &hire_rows[1]);
        assert_eq!(atom_row["op"].as_str(), Some("insert"), "{atom_row}");
        assert_eq!(atom_row["docs"], serde_json::json!([CLAIMANT_DOC1]));
        assert_eq!(atom_row["key"].as_str(), Some(device_fp.as_str()), "the atom row's key: {atom_row}");
        assert_absent(atom_row, &["attest"], "the record's atom");
        assert_terms_by_op(atom_row, "the record's atom");
        assert_eq!(link_row["op"].as_str(), Some("make_link"), "{link_row}");
        assert_absent(link_row, &["key", "attest"], "the record's link");
        assert_terms_by_op(link_row, "the record's link");
        assert!(
            link_row["link"].as_str().is_some_and(|l| l.starts_with(&format!("{CLAIMANT_DOC1}.0.2."))),
            "the enroll link, minted in the registry's link subspace: {link_row}"
        );

        // The ceremony's rows below the claim: `key` served, no `attest`.
        for at in CEREMONY_ATS {
            let e = entry_at(&entries, at);
            assert!(e["key"].is_string(), "a ceremony row serves its key: {e}");
            assert_absent(e, &["attest"], "a ceremony row");
        }
        let e = entry_at(&entries, CEREMONY_ATS[0]);
        assert_eq!(
            (e["new_prefix"].as_str(), e["new_id"].as_u64()),
            (Some(CLAIMANT_ACCOUNT), Some(CLAIMANT_PRINCIPAL)),
            "the ceremony's delegate: {e}"
        );
        assert_eq!(
            entry_at(&entries, CEREMONY_ATS[2])["key"].as_str(),
            Some("bare"),
            "the genesis record's atom, unsigned below the claim, from a bare session"
        );
        assert!(entry_at(&entries, CEREMONY_ATS[3])["link"].is_string(), "the genesis link");
        let claim = entry_at(&entries, CLAIM_POSITION);
        assert_eq!(
            claim["key"].as_str(),
            Some(device_fp.as_str()),
            "the claim, from the signed device session, unjudged at the record grade: {claim}"
        );
        assert!(claim["link"].is_string(), "the claim link's address rides its row: {claim}");

        before_restart = changes_raw(port, Some(&bare), "since=0&limit=4096").1;
        sd.shutdown();
    }

    // DETERMINISM PER CLASS across a restart (PUB-8.26), every member included.
    let sd = spawn(dir.path());
    let port = sd.port();
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    assert_eq!(
        changes_raw(port, Some(&bare), "since=0&limit=4096").1,
        before_restart,
        "the same query answers byte-identically across a restart"
    );
    sd.shutdown();
}

/// Π FROM THE FEED ALONE (AUTH-6.36 consumer (1); r6-2a, m3): a walk of
/// `/changes` from the floor, paging, taking every `delegate` row's pair,
/// equals `effective_owner`'s answer for every minted prefix at the head —
/// the mirror recipe's ω derivation from the board's own records, never the
/// node registry.
#[test]
fn pi_from_the_feed_alone_is_effective_owners_answer_for_every_minted_prefix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let boot = open_session(port, 0);
    let (a, s_a) = delegate_under(port, &boot, "1", 1);
    let (b, _) = delegate_under(port, &boot, "1", 2);
    let (a1, _) = delegate_under(port, &s_a, &a, 3);

    // THE MIRROR RECIPE: page from the floor, `delegate` rows alone.
    let mut pi: BTreeMap<String, u64> = BTreeMap::new();
    let mut since = 0;
    loop {
        let page = changes_ok(port, None, &format!("since={since}&limit=3"));
        for e in page["changes"].as_array().expect("changes") {
            if e["op"].as_str() == Some("delegate") {
                let prefix = e["new_prefix"].as_str().expect("a delegate row names its prefix");
                let id = e["new_id"].as_u64().expect("…and the principal it seated");
                assert!(pi.insert(prefix.to_string(), id).is_none(), "one row per mint: {e}");
            }
        }
        if !page["more"].as_bool().expect("more") {
            break;
        }
        since = page["last"].as_u64().expect("last");
    }
    let want: BTreeMap<String, u64> =
        [(CLAIMANT_ACCOUNT.to_string(), CLAIMANT_PRINCIPAL), (a.clone(), 1), (b.clone(), 2), (a1.clone(), 3)]
            .into_iter()
            .collect();
    assert_eq!(pi, want, "Π off the feed is every account the board minted, with its principal");
    for (prefix, id) in &pi {
        assert_eq!(
            effective_owner(port, None, prefix),
            Some((prefix.clone(), *id)),
            "ω at the head agrees with the feed's pair for {prefix}"
        );
    }
    // ω over an address BENEATH a prefix is the longest of Π's prefixes —
    // the derivation a mirror makes from these rows, checked against the
    // board's own: a document under A.1 is A.1's, not A's.
    assert_eq!(effective_owner(port, None, &format!("{a1}.0.1")), Some((a1.clone(), 3)));
    assert_eq!(effective_owner(port, None, &format!("{a}.0.71")), Some((a.clone(), 1)));
    sd.shutdown();
}

/// THE BOUNDARY FROM THE FEED ALONE (the design record §5.2's owed read):
/// the claim link's address, as `find_links` answers it, equals the `link`
/// of exactly one `make_link` row, whose `at` is the claim's position —
/// `H.1`'s own — so a reader maps the link to its commit position off the
/// feed, with no `H.1` to name it.
#[test]
fn the_claim_boundary_is_read_off_the_feed_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let claim_at = board_term(port).expect("H.1").log_position;
    assert_eq!(claim_at, CLAIM_POSITION);

    let claims = addrs_of(&op(port, None, &class_scan_frame("find_links_ftt", T_CLAIM)));
    assert_eq!(claims.len(), 1, "one claim link on the board: {claims:?}");
    let entries = all_entries(port, None);
    let rows: Vec<&Value> = entries
        .iter()
        .filter(|e| e["op"].as_str() == Some("make_link"))
        .filter(|e| e["link"].as_str() == Some(claims[0].as_str()))
        .collect();
    assert_eq!(rows.len(), 1, "exactly one make_link row names the claim link: {entries:?}");
    assert_eq!(rows[0]["at"].as_u64(), Some(claim_at), "…at the claim's position: {}", rows[0]);
    sd.shutdown();
}

/// ABSENCE IS A VERDICT, SO THE STORE IS HONEST — above the floor (D11, the
/// operations design §3.3 step 2): a lost or torn `feed-attest.log` is
/// rebuilt at open from the journal's markers in ONE scan —
/// `Kernel::boundaries_above` the file's fence, every boundary above it with
/// its slot from one base — and the feed serves the SAME `attest` bytes the
/// per-position mirror wrote; each rebuilt line is compared with the
/// per-position read `Kernel::attestation_at`, the oracle the one scan
/// answers value for value. With `commits.log` lost beside it, the rows
/// come back bare and the slot rides the bare row — the journal's own fact
/// beside the lost testimony.
///
/// THE CUT IS SAID, REBUILT (`operations.md` §1.1 row 9; §4 row 17): the
/// torn store's open says, once, under `failure:`, the last trusted
/// position — the first signed write, the only whole line left — the
/// bytes, and the side: nothing reclaimed on this board, the floor is
/// genesis, so `every cut line lies above the reclaim floor at position 0
/// and is rebuilt from the journal`; a lost store, read whole as empty,
/// says no cut.
#[test]
fn a_lost_or_torn_attest_store_is_rebuilt_from_the_journal_and_serves_the_same_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("feed-attest.log");
    let (before, signed_ats, attests) = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        let (a1, attest1) = signed_ghost_link(port, &signed, 1);
        let (a2, attest2) = signed_ghost_link(port, &signed, 2);
        let bare = open_session(port, CLAIMANT_PRINCIPAL);
        expect_resp(&op(port, Some(&bare), &create_frame(CLAIMANT_ACCOUNT, None)), "ack_addr");
        let before = changes_raw(port, Some(&bare), "since=0&limit=4096").1;
        // The store's own lines: `{"alg":T,"at":N,"sig":"<hex>"}`, one per
        // attested position, the tag and the blob as the marker holds them.
        let lines = attest_store_lines(dir.path());
        assert_eq!(lines.keys().copied().collect::<Vec<_>>(), vec![a1, a2]);
        for (at, attest) in [(a1, &attest1), (a2, &attest2)] {
            let (alg, sig) = &lines[&at];
            assert_eq!(*alg, u64::from(FIXTURE_TAG));
            assert_eq!(sig, attest["sig"].as_str().expect("sig"));
            let slot = sd.daemon().attestation_at(Seq(at)).expect("a boundary").expect("filled");
            assert_eq!(*sig, hex(slot.sig()), "the line mirrors the marker");
        }
        sd.shutdown();
        (before, vec![a1, a2], vec![attest1, attest2])
    };
    let judge = |ctx: &str, cut: Option<String>| {
        let sd = spawn(dir.path());
        let port = sd.port();
        let bare = open_session(port, CLAIMANT_PRINCIPAL);
        assert_eq!(
            changes_raw(port, Some(&bare), "since=0&limit=4096").1,
            before,
            "{ctx}: the feed serves the same bytes, attest included"
        );
        assert_eq!(
            attest_store_lines(dir.path()).keys().copied().collect::<Vec<_>>(),
            signed_ats,
            "{ctx}: the store is rebuilt whole"
        );
        let said: Vec<String> =
            sd.daemon().lines_said().into_iter().filter(|l| l.contains("trust ends at")).collect();
        assert_eq!(
            said,
            cut.into_iter().collect::<Vec<_>>(),
            "FINDING (row 9): {ctx}: the cut as said:\n{}",
            sd.daemon().lines_said().join("\n")
        );
        sd.shutdown();
    };
    // Deleted after commit: rebuilt from the journal, and no cut to say.
    std::fs::remove_file(&store).expect("lose the store");
    judge("the store deleted", None);
    // Torn: the last line cut into — the fence line and the second signed
    // write's line — truncated at open, its position re-derived; the cut
    // said with the first signed write as the last trusted position, the
    // bytes, and REBUILT above a floor at genesis.
    let (trusted, valid_end, len) = tear_the_last_line(&store, 37);
    assert_eq!(trusted, signed_ats[0], "the first signed write's line is the last whole one");
    judge(
        "the store torn",
        Some(format!(
            "failure: feed-attest.log: trust ends at position {trusted} (byte {valid_end} of \
             {len}); the {} bytes after it are cut; every cut line lies above the reclaim floor \
             at position 0 and is rebuilt from the journal",
            len - valid_end
        )),
    );
    // The testimony gone too: bare rows, the slot riding them.
    std::fs::remove_file(dir.path().join("commits.log")).expect("lose the testimony");
    std::fs::remove_file(&store).expect("lose the store");
    let sd = spawn(dir.path());
    let port = sd.port();
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let entries = all_entries(port, Some(&bare));
    for (at, attest) in signed_ats.iter().zip(&attests) {
        let e = entry_at(&entries, *at);
        assert!(e["op"].is_null() && e["key"].is_null(), "a bare row: {e}");
        assert_eq!(e["attest"], *attest, "the slot is the journal's fact, served on the bare row: {e}");
    }
    for e in entries.iter().filter(|e| !signed_ats.contains(&e["at"].as_u64().expect("at"))) {
        assert_absent(e, &["attest"], "a bare row whose marker is empty");
    }
    sd.shutdown();
}

/// ROW 10, ONCE PER OPEN WITH A COUNT (`operations.md` §1.1 row 10): a store
/// holding THREE lines this daemon cannot read — a tag of no signature, a
/// blob of none, hex not in the store's own lowercase, one at each of three
/// attested positions — opens with ONE line, `feed-attest.log: 3 slots this
/// daemon cannot read, the first at position {p}`, under `failure:`, no
/// line per position; the three rows render `attest: null` — LOST, never an
/// invented slot — and nothing is rebuilt below the file's coverage.
#[test]
fn three_unreadable_slots_are_said_once_with_the_count_and_the_rows_render_null() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("feed-attest.log");
    let ats = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        let ats: Vec<u64> = (1..=3).map(|n| signed_ghost_link(port, &signed, n).0).collect();
        sd.shutdown();
        ats
    };
    // The store rewritten as three lines in its own shape, none a slot.
    std::fs::write(
        &store,
        format!(
            "{{\"alg\":0,\"at\":{},\"sig\":\"ab01\"}}\n{{\"alg\":1,\"at\":{},\"sig\":\"\"}}\n\
             {{\"alg\":1,\"at\":{},\"sig\":\"AB01\"}}\n",
            ats[0], ats[1], ats[2]
        ),
    )
    .expect("three unreadable lines");
    let sd = spawn(dir.path());
    let port = sd.port();
    let said: Vec<String> =
        sd.daemon().lines_said().into_iter().filter(|l| l.contains("cannot read")).collect();
    assert_eq!(
        said,
        [format!(
            "failure: feed-attest.log: 3 slots this daemon cannot read, the first at position {}; \
             their rows serve attest: null, the lines kept as written",
            ats[0]
        )],
        "FINDING (row 10): one line with the count and the first position:\n{}",
        sd.daemon().lines_said().join("\n")
    );
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let entries = all_entries(port, Some(&bare));
    for at in &ats {
        let e = entry_at(&entries, *at);
        assert!(
            e.get("attest").is_some_and(Value::is_null),
            "recorded signed, the line unreadable: attest is null, LOST: {e}"
        );
        assert_absent(e, &["key"], "a signed row");
    }
    // The three lines stand as written — the store is never rewritten over
    // a line it holds, and the rebuild covers only above the file's
    // coverage, which the three themselves set.
    let lines = attest_store_lines(dir.path());
    assert_eq!(
        ats.iter().map(|at| lines[at].1.as_str()).collect::<Vec<_>>(),
        ["ab01", "", "AB01"],
        "nothing rebuilt over the unreadable lines: {lines:?}"
    );
    sd.shutdown();
}

/// ABSENCE IS A VERDICT — at and below the floor (BW-01; D11's floor arm):
/// after a reclamation puts `commits.log`'s entries below the floor — kept,
/// the feed being whole from genesis — `feed-attest.log` holds its line
/// there, the row BELOW the floor serves its slot off that line, and the
/// row AT the floor — whose marker the journal refuses `Reclaimed`, the
/// segment holding it gone — serves its slot off the kept line; with the line lost, that row
/// renders `attest: null`, LOST, never absent, and still no `key`: the
/// rebuild's one scan, asked above the fence, meets the same refusal — the
/// fence's base is gone — and asks again AT the floor the refusal names,
/// where the list is empty, the floor being the head. Then, with two
/// attested commits above the floor and the store lost again, the same arm
/// has a tail: the two are rebuilt from the base at the floor and served as
/// before, the floor's own slot stays LOST, and the reopen loads ONE base
/// more than the reopen after it — the refusal loads none, the floor's
/// list one.
///
/// THE ABSENCE IS SAID: each open over the lost store says it was begun
/// afresh, with the floor and the count rebuilt, every signature LOST from
/// the position before the early signed write — the first commit
/// `commits.log` records attested above the board term's position, the
/// claim's, no write before `H.1` being attested — to the floor, and the two
/// attested commits it records there, the early write's and the floor's own;
/// and its report names the store's size, its slots resident and the
/// positions rebuilt.
///
/// THE CUT IS SAID, LOST (`operations.md` §1.1 row 9; §3.6 step 3; §4 row
/// 17): the store torn into the line AT the floor, trust ends at the early
/// signed write, below the floor the external checkpoint set, and the torn
/// line names the floor's own position — the open says, once, under
/// `failure:`, the last trusted position, the bytes, and `the lines between
/// position {e} and the reclaim floor at position {f} are LOST unless the
/// board directory's backup is restored`, `{f}` the floor `/changes` names
/// and `{e}` the position before the one the torn line names, the edge it
/// witnesses, then `; commits.log records 1 attested commits there,
/// positions {f}–{f}`: the floor's own slot, which no retained base answers
/// and `commits.log` records filled, is the one lost; the row at the floor
/// renders `attest: null`.
#[test]
fn the_attest_store_keeps_below_the_floor_and_serves_a_lost_slot_at_the_floor_as_null() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("feed-attest.log");
    let (early_at, early_attest, last_at, last_attest, doc) = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let doc = seed_flow(port);
        let s1 = open_session(port, 1);
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        let (early_at, early_attest) = signed_ghost_link(port, &signed, 1);
        rotate_a_segment(port, &s1, &doc);
        let (last_at, last_attest) = signed_ghost_link(port, &signed, 2);
        assert_eq!(last_at, head(port), "the signed write is the head");
        sd.shutdown();
        (early_at, early_attest, last_at, last_attest, doc)
    };
    reclaim_below_the_head(dir.path(), last_at);

    // The store kept: the line below the floor survives in the file, the
    // row at the floor serves its slot off the kept line, and so does the
    // row below the floor — `commits.log` keeps its entry, and the feed
    // serves it.
    {
        let sd = spawn(dir.path());
        let port = sd.port();
        let bare = open_session(port, CLAIMANT_PRINCIPAL);
        let floor = op_at_floor(port);
        assert_eq!(floor, last_at, "the floor is the checkpoint's own position, the head");
        assert!(early_at < floor);
        let commits = std::fs::read_to_string(dir.path().join("commits.log")).expect("commits.log");
        assert!(
            commits.contains(&format!("{{\"at\":{early_at},")),
            "commits.log keeps the early signed write's entry below the floor: {commits}"
        );
        let lines = attest_store_lines(dir.path());
        assert!(lines.contains_key(&early_at), "the store KEEPS its line below the floor: {lines:?}");
        assert!(lines.contains_key(&last_at), "…and the line at the floor: {lines:?}");
        assert!(
            matches!(sd.daemon().attestation_at(Seq(last_at)), Err(skepd::HistoryError::Reclaimed { .. })),
            "the journal refuses the marker at the floor: its segment is reclaimed"
        );
        let page = changes_ok(port, Some(&bare), "since=0");
        let rows = page["changes"].as_array().expect("changes");
        let e = entry_at(rows, last_at);
        assert_eq!(e["attest"], last_attest, "the row at the floor serves its slot off the kept line: {e}");
        assert_absent(e, &["key"], "a signed row");
        let e = entry_at(rows, early_at);
        assert_eq!(e["attest"], early_attest, "the row below the floor serves its slot too: {e}");
        assert_absent(e, &["key"], "a signed row");
        assert!(
            !sd.daemon().lines_said().iter().any(|l| l.contains("trust ends at")),
            "a whole store says no cut:\n{}",
            sd.daemon().lines_said().join("\n")
        );
        sd.shutdown();
    }
    // The store CUT AT THE FLOOR: the line at the floor torn into, so trust
    // ends at the early signed write, below the floor — said as LOST, naming
    // the last trusted position, the edge the torn line witnesses and the
    // floor; nothing is rebuilt between the two, and the row at the floor
    // renders null.
    {
        let (trusted, valid_end, len) = tear_the_last_line(&store, 37);
        assert_eq!(trusted, early_at, "the early signed write's line is the last whole one");
        let sd = spawn(dir.path());
        let port = sd.port();
        let bare = open_session(port, CLAIMANT_PRINCIPAL);
        let floor = op_at_floor(port);
        assert_eq!(floor, last_at);
        let lost = format!(
            "failure: feed-attest.log: trust ends at position {trusted} (byte {valid_end} of \
             {len}); the {} bytes after it are cut; the lines between position {} and the \
             reclaim floor at position {floor} are LOST unless the board directory's backup is \
             restored; commits.log records 1 attested commits there, positions {floor}–{floor}",
            len - valid_end,
            floor - 1
        );
        let said: Vec<String> =
            sd.daemon().lines_said().into_iter().filter(|l| l.contains("trust ends at")).collect();
        assert_eq!(
            said,
            [lost],
            "FINDING (row 9): the cut below the floor, said LOST with the floor:\n{}",
            sd.daemon().lines_said().join("\n")
        );
        let page = changes_ok(port, Some(&bare), &format!("since={}", floor - 1));
        let e = entry_at(page["changes"].as_array().expect("changes"), last_at);
        assert!(
            e.get("attest").is_some_and(Value::is_null),
            "the row at the floor, its line cut: attest is null, LOST: {e}"
        );
        assert_absent(e, &["key"], "a signed row");
        let lines = attest_store_lines(dir.path());
        assert!(
            lines.contains_key(&early_at) && !lines.contains_key(&last_at),
            "the early line kept, the floor's not rebuilt: {lines:?}"
        );
        sd.shutdown();
    }
    // The store lost: the journal refuses the slot, nothing is rebuilt, and
    // the row — recorded signed — renders LOST.
    {
        std::fs::remove_file(&store).expect("lose the store");
        let sd = spawn(dir.path());
        let port = sd.port();
        let bare = open_session(port, CLAIMANT_PRINCIPAL);
        let page = changes_ok(port, Some(&bare), &format!("since={}", last_at - 1));
        let e = entry_at(page["changes"].as_array().expect("changes"), last_at);
        assert!(
            e.get("attest").is_some_and(Value::is_null),
            "recorded signed, the store silent, the journal refusing: attest is null — LOST, never absent: {e}"
        );
        assert_absent(e, &["key"], "the entry IS signed; only its hand is out of reach");
        assert!(attest_store_lines(dir.path()).is_empty(), "nothing was rebuilt: the journal refused the slot");
        // The open says the absence and what it costs, once: the store is the
        // only copy below the floor.
        let afresh: Vec<String> = sd
            .daemon()
            .lines_said()
            .into_iter()
            .filter(|l| l.contains("was absent at this open"))
            .collect();
        assert_eq!(
            afresh,
            [format!(
                "failure: feed-attest.log was absent at this open and is begun afresh: the \
                 attested commits above the reclaim floor at position {last_at} are rebuilt from \
                 the journal (0 lines); every signature this board kept between position {} and \
                 position {last_at} is LOST unless the board directory's backup is restored; \
                 commits.log records 2 attested commits there, positions {early_at}–{last_at}",
                early_at - 1
            )],
            "FINDING: an absent store at a reclaimed journal is said, from the first attested \
             commit commits.log records above the board term's position to the floor:\n{}",
            sd.daemon().lines_said().join("\n")
        );
        sd.shutdown();
    }
    // The floor arm with a tail to rebuild: two attested commits above the
    // floor, then the store lost again — its fence at 0, below the floor,
    // so the read above the fence refuses `Reclaimed` naming the floor, and
    // asked again AT the floor lists the two from the base embodying it.
    let (above, above_attests) = {
        let sd = spawn(dir.path());
        let port = sd.port();
        // The reclaim's checkpoint made a head due (the head writer's
        // trigger (b)): a bare commit takes it, with the head's own commit
        // riding it, so each signed write below is one entry.
        small_commit(port, &open_session(port, 1), &doc);
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        let (b1, attest1) = signed_ghost_link(port, &signed, 3);
        let (b2, attest2) = signed_ghost_link(port, &signed, 4);
        sd.shutdown();
        (vec![b1, b2], vec![attest1, attest2])
    };
    std::fs::remove_file(&store).expect("lose the store again");
    let through_the_floor = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let bare = open_session(port, CLAIMANT_PRINCIPAL);
        assert_eq!(
            attest_store_lines(dir.path()).keys().copied().collect::<Vec<_>>(),
            above,
            "the two above the floor are rebuilt — the list asked again at the floor the refusal \
             named — and the floor's own slot is not"
        );
        // The open says the absence with the count rebuilt, and its report of
        // the store: the size, never compacted, the positions rebuilt.
        let said = sd.daemon().lines_said();
        let afresh = format!(
            "failure: feed-attest.log was absent at this open and is begun afresh: the attested \
             commits above the reclaim floor at position {last_at} are rebuilt from the journal (2 \
             lines); every signature this board kept between position {} and position {last_at} \
             is LOST unless the board directory's backup is restored; commits.log records 2 \
             attested commits there, positions {early_at}–{last_at}",
            early_at - 1
        );
        assert!(said.contains(&afresh), "the absence said, the two counted:\n{}", said.join("\n"));
        let bytes = std::fs::metadata(&store).expect("the store").len();
        let report = format!(
            "open: feed-attest.log: {bytes} bytes, never compacted, 2 slots resident; 2 lines \
             rebuilt from the journal's markers (positions {}–{}), in ",
            above[0], above[1]
        );
        assert!(
            said.iter().any(|l| l.starts_with(&report) && l.ends_with(" ms")),
            "the store's report, its size and the positions rebuilt:\n{}",
            said.join("\n")
        );
        let page = changes_ok(port, Some(&bare), &format!("since={}", last_at - 1));
        let rows = page["changes"].as_array().expect("changes");
        let e = entry_at(rows, last_at);
        assert!(
            e.get("attest").is_some_and(Value::is_null),
            "the row at the floor stays LOST: {e}"
        );
        for (at, attest) in above.iter().zip(&above_attests) {
            let e = entry_at(rows, *at);
            assert_eq!(e["attest"], *attest, "a row above the floor serves its rebuilt slot: {e}");
        }
        let loaded = sd.daemon().bases_loaded();
        sd.shutdown();
        loaded
    };
    let at_the_head = {
        let sd = spawn(dir.path());
        let loaded = sd.daemon().bases_loaded();
        sd.shutdown();
        loaded
    };
    assert_eq!(
        through_the_floor - at_the_head,
        1,
        "the floor arm loads ONE base: the refusal above the fence loads none, the list at the \
         floor one"
    );
}

/// Checks that a line torn above the floor is rebuilt, the last trusted below.
///
/// It holds wherever the last trusted line lies (`operations.md` §1.1 row
/// 9; §3.6 step 3; §4 row 17): an early signed write, then a segment
/// rotated and a checkpoint that carries the reclaim floor past it, then a
/// signed write above the floor — the store's coverage still at the early
/// write, where a board of few attested writes leaves it — and the store
/// torn into that last line, as a crash during its synced append tears it.
/// The last trusted position lies below the floor, and the torn line names
/// its own position above it: the open says the cut is rebuilt, and the
/// torn position's row serves its slot again, rebuilt from the journal's
/// marker, byte-equal to what the write's row served before the tear.
#[test]
fn a_line_torn_above_the_floor_is_rebuilt_though_the_last_trusted_lies_below_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("feed-attest.log");
    let (early_at, torn_at, torn_attest) =
        signed_writes_on_each_side_of_a_landed_checkpoint(dir.path());
    let (trusted, valid_end, len) = tear_the_last_line(&store, 37);
    assert_eq!(trusted, early_at, "the early signed write's line is the last whole one");
    let sd = spawn(dir.path());
    let port = sd.port();
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let floor = op_at_floor(port);
    assert!(
        trusted < floor && floor < torn_at,
        "the premise: the last trusted {trusted} below the floor {floor}, the torn {torn_at} above"
    );
    let rebuilt = format!(
        "failure: feed-attest.log: trust ends at position {trusted} (byte {valid_end} of {len}); \
         the {} bytes after it are cut; every cut line lies above the reclaim floor at position \
         {floor} and is rebuilt from the journal",
        len - valid_end
    );
    let said: Vec<String> =
        sd.daemon().lines_said().into_iter().filter(|l| l.contains("trust ends at")).collect();
    assert_eq!(
        said,
        [rebuilt],
        "FINDING (row 9): a line torn above the floor was said LOST by the last trusted position \
         alone:\n{}",
        sd.daemon().lines_said().join("\n")
    );
    let page = changes_ok(port, Some(&bare), &format!("since={}", torn_at - 1));
    let e = entry_at(page["changes"].as_array().expect("changes"), torn_at);
    assert_eq!(e["attest"], torn_attest, "the torn position's slot, rebuilt: {e}");
    let lines = attest_store_lines(dir.path());
    assert!(
        lines.contains_key(&early_at) && lines.contains_key(&torn_at),
        "the early line kept below the floor, the torn one written back: {lines:?}"
    );
    sd.shutdown();
}

/// Checks that a cut `commits.log` clears up to the floor reads rebuilt.
///
/// It is the board of the test above (`operations.md` §1.1 row 9; §3.6 step
/// 3; signed-ops D12), its store torn five bytes into the last line, before
/// that line's position stands whole: the store's own witnesses — the early
/// signed write, the last trusted line, below the floor; no torn position;
/// the board term below that — leave the edge below the floor, and alone they
/// would say the lines between the early write and the floor LOST. But
/// `commits.log` records every commit between them — the segment's bulk
/// prepends, unsigned — with its slot empty, so no signature lay there: the
/// edge rises to the floor, the open says the cut is rebuilt, and the torn
/// position's row serves its slot again, rebuilt from the journal.
#[test]
fn a_line_torn_before_its_position_stands_whole_reads_rebuilt_where_commits_log_records_no_attested_commit_below_the_floor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("feed-attest.log");
    let (early_at, torn_at, torn_attest) =
        signed_writes_on_each_side_of_a_landed_checkpoint(dir.path());
    let (trusted, valid_end, len) = tear_into_the_last_line(&store, 5);
    assert_eq!(trusted, early_at, "the early signed write's line is the last whole one");
    assert_eq!(len - valid_end, 5, "the tear keeps `{{\"alg` of the last line, and no `at`");
    let sd = spawn(dir.path());
    let port = sd.port();
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let floor = op_at_floor(port);
    assert!(
        trusted < floor && floor < torn_at,
        "the premise: the last trusted {trusted} below the floor {floor}, the torn {torn_at} above"
    );
    let rebuilt = format!(
        "failure: feed-attest.log: trust ends at position {trusted} (byte {valid_end} of {len}); \
         the 5 bytes after it are cut; every cut line lies above the reclaim floor at position \
         {floor} and is rebuilt from the journal"
    );
    let said: Vec<String> =
        sd.daemon().lines_said().into_iter().filter(|l| l.contains("trust ends at")).collect();
    assert_eq!(
        said,
        [rebuilt],
        "FINDING (row 9): a cut was said LOST over a span commits.log records no attested commit \
         in:\n{}",
        sd.daemon().lines_said().join("\n")
    );
    let page = changes_ok(port, Some(&bare), &format!("since={}", torn_at - 1));
    let e = entry_at(page["changes"].as_array().expect("changes"), torn_at);
    assert_eq!(e["attest"], torn_attest, "the torn position's slot, rebuilt: {e}");
    let lines = attest_store_lines(dir.path());
    assert!(
        lines.contains_key(&early_at) && lines.contains_key(&torn_at),
        "the early line kept below the floor, the torn one written back: {lines:?}"
    );
    sd.shutdown();
}

/// Checks that an absent store whose span `commits.log` clears says no loss.
///
/// The board is claimed, and every write on it unattested — the registry
/// seed, the ceremony, `H.1`, the seeded flow and a segment's bulk prepends,
/// each `commits.log` line naming its slot empty (signed-ops D12) — then
/// reclaimed below its head, and `feed-attest.log` deleted. Below the floor
/// the store would hold a signature's only copy, but `commits.log`, read
/// between the board term's position and the floor, records no attested
/// commit and nothing it cannot tell of: the store held no line there to
/// lose, so the open says no loss — and its report of the store agrees, the
/// journal not asked, no line of `commits.log` above the store's empty
/// coverage recording a filled slot.
#[test]
fn an_absent_store_on_a_board_that_attested_nothing_below_the_floor_says_no_loss() {
    let dir = tempfile::tempdir().expect("tempdir");
    let reclaimed_at = an_unattested_board_reclaimed_below_its_head(dir.path());
    std::fs::remove_file(dir.path().join("feed-attest.log")).expect("lose the store");
    let sd = spawn(dir.path());
    assert_eq!(op_at_floor(sd.port()), reclaimed_at, "the premise: the floor is the old head");
    let said = sd.daemon().lines_said();
    assert!(
        !said.iter().any(|l| l.contains("was absent at this open")),
        "FINDING: an absent store was said LOST over a span commits.log records no attested \
         commit in:\n{}",
        said.join("\n")
    );
    let not_asked = "; the journal not asked: no line of commits.log above position 0 records a \
                     filled slot, in ";
    assert!(
        said.iter().any(|l| l.starts_with("open: feed-attest.log: ") && l.contains(not_asked)),
        "the open's report of the store says the same of the same file:\n{}",
        said.join("\n")
    );
    assert!(attest_store_lines(dir.path()).is_empty(), "begun afresh, with nothing to rebuild");
    sd.shutdown();
}

/// Checks that an absent store beside a lost `commits.log` is said lost.
///
/// It is the board of the test above, `commits.log` deleted beside the
/// store: where that file is lost, the region its open did not cover runs
/// from genesis, so between the board term's position and the floor it
/// cannot tell which commits were attested, and its silence clears nothing.
/// The open says the absence LOST from the board term's position, naming
/// the positions `commits.log` cannot tell of — a witness that looked for
/// marker lines alone would find none in an empty file and say no loss.
#[test]
fn an_absent_store_beside_a_lost_commits_log_is_said_lost_with_what_commits_log_cannot_tell() {
    let dir = tempfile::tempdir().expect("tempdir");
    let reclaimed_at = an_unattested_board_reclaimed_below_its_head(dir.path());
    std::fs::remove_file(dir.path().join("feed-attest.log")).expect("lose the store");
    std::fs::remove_file(dir.path().join("commits.log")).expect("lose the testimony");
    let sd = spawn(dir.path());
    let floor = op_at_floor(sd.port());
    assert_eq!(floor, reclaimed_at, "the premise: the floor is the old head");
    let afresh: Vec<String> = sd
        .daemon()
        .lines_said()
        .into_iter()
        .filter(|l| l.contains("feed-attest.log was absent at this open"))
        .collect();
    assert_eq!(
        afresh,
        [format!(
            "failure: feed-attest.log was absent at this open and is begun afresh: the attested \
             commits above the reclaim floor at position {floor} are rebuilt from the journal (0 \
             lines); every signature this board kept between position {CLAIM_POSITION} and \
             position {floor} is LOST unless the board directory's backup is restored; \
             commits.log cannot tell which commits there were attested, positions {}–{floor}",
            CLAIM_POSITION + 1
        )],
        "FINDING: an absent store beside a lost commits.log was not said lost:\n{}",
        sd.daemon().lines_said().join("\n")
    );
    sd.shutdown();
}

/// A claimed board with a signed write on each side of a landed checkpoint.
///
/// An early signed write, a segment rotated and a checkpoint landed that
/// carries the reclaim floor past it, a bare commit to take the head the
/// landing made due, then a second signed write above the floor — the head,
/// and the store's last line, the store's coverage still at the early write.
/// Answers the two writes' positions and the second's `attest` as the feed
/// served it.
fn signed_writes_on_each_side_of_a_landed_checkpoint(dir: &Path) -> (u64, u64, Value) {
    let sd = spawn(dir);
    let port = sd.port();
    let doc = seed_flow(port);
    let s1 = open_session(port, 1);
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let (early_at, _) = signed_ghost_link(port, &signed, 1);
    rotate_a_segment(port, &s1, &doc);
    sd.daemon().service_the_checkpoint_now();
    // The landed checkpoint made a head due (the head writer's trigger (b)):
    // a bare commit takes it, so the signed write below is the head and the
    // store's last line.
    small_commit(port, &s1, &doc);
    let (last_at, last_attest) = signed_ghost_link(port, &signed, 2);
    assert_eq!(last_at, head(port), "the signed write is the head");
    sd.shutdown();
    (early_at, last_at, last_attest)
}

/// A claimed board whose every write is unattested, reclaimed below its head.
///
/// The seeded flow and a segment's bulk prepends, every one a bare session's
/// write, then an external checkpoint at the head reclaiming the journal
/// below it ([`reclaim_below_the_head`]). Answers the head, where the
/// reclaim floor stands.
fn an_unattested_board_reclaimed_below_its_head(dir: &Path) -> u64 {
    let head_at = {
        let sd = spawn(dir);
        let port = sd.port();
        let doc = seed_flow(port);
        rotate_a_segment(port, &open_session(port, 1), &doc);
        let head_at = head(port);
        sd.shutdown();
        head_at
    };
    reclaim_below_the_head(dir, head_at);
    head_at
}

/// Tear `path` `kept` bytes into its last line, answering what a tear says.
///
/// It keeps the first `kept` bytes of the file's last line and drops the
/// rest of it, newline and all — a tear before the line's own position
/// stands whole, where `kept` stops short of its `at` — and answers what
/// [`tear_the_last_line`] answers of the file it leaves.
fn tear_into_the_last_line(path: &Path, kept: u64) -> (u64, u64, u64) {
    let bytes = std::fs::read(path).expect("read the file");
    let body = bytes.strip_suffix(b"\n").expect("the file ends with a whole line");
    let start = body.iter().rposition(|&b| b == b'\n').map_or(0, |i| i as u64 + 1);
    tear_the_last_line(path, bytes.len() as u64 - start - kept)
}

/// D11, THE ONE SCAN COUNTED (the operations design §3.3 step 2): the
/// rebuild asks the kernel ONCE — `Kernel::boundaries_above` the file's
/// fence — so a lost store with `k` attested positions above the fence costs
/// the open ONE base load, where a read per position cost `k`; and where the
/// fence is AT the head — the last commit attested, so the fence moved with
/// it; or a board reopened twice in a row — it costs NONE, the read
/// answering its head's own position without the journal. The kernel's
/// count of the bases its history reads loaded (`Daemon::bases_loaded`, the
/// `test-hooks` door) is read after each open, and the open's own reads load
/// bases too (the feed's floor probe), so what is pinned is the DIFFERENCE
/// between opens of one board, never an absolute: the reopen before the loss
/// and the reopen after the rebuild — the fence at the head in both — read
/// alike, and the rebuilding reopen reads exactly one more. The lines the
/// rebuild writes are the lines the loss took.
#[test]
fn a_lost_attest_store_is_rebuilt_in_one_scan_loading_one_base_and_none_at_the_head() {
    const ATTESTED: u64 = 8;
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("feed-attest.log");
    let head_at = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        let ats: Vec<u64> = (1..=ATTESTED).map(|n| signed_ghost_link(port, &signed, n).0).collect();
        let head_at = head(port);
        assert_eq!(
            ats.last(),
            Some(&head_at),
            "the last commit is attested: the fence moved with it"
        );
        sd.shutdown();
        head_at
    };
    let lines_before = attest_store_lines(dir.path());
    assert!(
        lines_before.len() >= ATTESTED as usize,
        "a line per attested link, at least: {lines_before:?}"
    );
    // One reopen, its base-load count read: the reopen commits nothing and
    // syncs the store through the head before any write (SO-I5 (d)).
    let reopen = |ctx: &str| -> u64 {
        let sd = spawn(dir.path());
        assert_eq!(head(sd.port()), head_at, "{ctx}: the reopen commits nothing");
        assert_eq!(
            sd.daemon().attest_store_synced_through(),
            head_at,
            "{ctx}: synced through the head"
        );
        let loaded = sd.daemon().bases_loaded();
        sd.shutdown();
        loaded
    };
    let at_the_head = reopen("the fence at the head, the last commit attested");
    assert_eq!(attest_store_lines(dir.path()), lines_before, "nothing to rebuild, nothing written");
    std::fs::remove_file(&store).expect("lose the store");
    let rebuilding = reopen("the store lost");
    assert_eq!(
        attest_store_lines(dir.path()),
        lines_before,
        "the store is rebuilt whole, line for line"
    );
    let again = reopen("the store rebuilt, the fence at the head again");
    assert_eq!(
        again, at_the_head,
        "the common case twice — the fence moved with the last attested commit, and a board \
         reopened twice in a row — loads what the open's own reads load, and nothing for the store"
    );
    assert_eq!(
        rebuilding - at_the_head,
        1,
        "the rebuild of {ATTESTED} attested positions loaded ONE base — the one scan; a read per \
         position loads {ATTESTED}"
    );
}

/// THE REOPEN TRAP CLOSED (the operations design §3.3 step 2; SO-I5 (d)
/// kept): the store's fence moves only at an attested commit and at an
/// open's end, so after `k` UNATTESTED commits a plain reopen — the store
/// intact, its fence below the head — has `k` served positions above the
/// fence, each with an empty slot, and each `commits.log` line among them
/// names its slot empty (no `marker` carrier, no bare line). The open asks
/// the journal nothing for the store — where one scan would load and seed a
/// whole base only to find every slot empty — so the reopen loads what the
/// reopen after it loads, the fence then at the head. The open says so,
/// naming the fence it measured from; the lines are what they were — no
/// slot is filled, so none is written — and the fence closes over the tail
/// at the head, synced before the first commit.
#[test]
fn a_reopen_after_unattested_commits_loads_no_base_for_the_store() {
    const UNATTESTED: u64 = 30;
    let dir = tempfile::tempdir().expect("tempdir");
    let head_at = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let doc = seed_flow(port);
        let s1 = open_session(port, 1);
        for _ in 0..UNATTESTED {
            small_commit(port, &s1, &doc);
        }
        let head_at = head(port);
        sd.shutdown();
        head_at
    };
    let lines_before = attest_store_lines(dir.path());
    assert!(
        lines_before.keys().all(|at| *at + UNATTESTED <= head_at),
        "every attested line lies below the unattested run: {lines_before:?}"
    );
    // One reopen, its base-load count and its report of the store read.
    let reopen = |ctx: &str| -> (u64, Vec<String>) {
        let sd = spawn(dir.path());
        assert_eq!(head(sd.port()), head_at, "{ctx}: the reopen commits nothing");
        assert_eq!(
            sd.daemon().attest_store_synced_through(),
            head_at,
            "{ctx}: the fence at the head, synced"
        );
        let loaded = sd.daemon().bases_loaded();
        let reports = sd
            .daemon()
            .lines_said()
            .into_iter()
            .filter(|l| l.starts_with("open: feed-attest.log: "))
            .collect();
        sd.shutdown();
        (loaded, reports)
    };
    let (below_the_head, reports) = reopen("the fence below the head");
    assert_eq!(
        attest_store_lines(dir.path()),
        lines_before,
        "no slot above the fence is filled: no line written"
    );
    let not_asked = "; the journal not asked: no line of commits.log above position ";
    let fence: u64 = match reports.as_slice() {
        [report] => report
            .split(not_asked)
            .nth(1)
            .and_then(|rest| rest.strip_suffix(" ms"))
            .and_then(|rest| rest.split_once(" records a filled slot, in "))
            .and_then(|(fence, _)| fence.parse().ok()),
        _ => None,
    }
    .unwrap_or_else(|| panic!("the open says it asked nothing, once: {reports:?}"));
    assert!(
        fence + UNATTESTED <= head_at,
        "the fence it measured from lies below the unattested run: {fence}, the head {head_at}"
    );
    let (at_the_head, _) = reopen("the fence at the head");
    assert_eq!(
        below_the_head, at_the_head,
        "{UNATTESTED} unattested positions above the fence: NO base loaded for the store, as at \
         the head"
    );
}

/// D12 ON A RECORD DEPOSIT'S TWO ROWS — e-Q2 RE-CUT AT THE ATOM ROW (SO-I7
/// (e); round 7's as7-E2 ARM (a), owner 2026-10-01): the atom's `insert`
/// ALWAYS carries `key`, the daemon's testimony of the writing session, and
/// no `attest`; the credential `make_link` that names it — the one position
/// the record's own `sig` signs, at the record grade — carries neither. A
/// record deposited ABOVE the claim carrying NO `sig` lands NOWHERE: refused
/// at its `insert`, `record_sig_required`, PERMANENT (bu7-E1 ARM (a); SO-I4),
/// the journal unmoved — e-Q2's "a sig-less record's atom keeps its `key`"
/// has no population on a conforming daemon. And THE ORPHAN ATOM (the
/// register's SO-I7 *Test:* line, l7-R3): a record with a GARBAGE `sig` —
/// well-formed, the row's width, verifying under nothing — passes the
/// narrowed exemption (it parses, into doc 1), its link is refused
/// `attestation_invalid:signature`, and the atom's row keeps the one
/// asserted hand, `key`, with no `attest` — D12's audit diagnostic.
#[test]
fn the_atom_row_carries_key_the_link_row_none_a_sig_less_record_is_refused_and_an_orphan_keeps_its_hand() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let device_fp = fingerprint_of(&device_key());
    let boot = open_session(port, 0);
    let (a, _) = delegate_under(port, &boot, "1", 1);

    let from = head(port);
    hire(port, &signed, CLAIMANT_DOC1, &a, 1, &distinct_key(1));
    let rows = changes_ok(port, Some(&signed), &format!("since={from}"))["changes"]
        .as_array()
        .expect("changes")
        .clone();
    assert_eq!(rows.len(), 2, "the atom's insert and its link: {rows:?}");
    assert_eq!((rows[0]["op"].as_str(), rows[1]["op"].as_str()), (Some("insert"), Some("make_link")));
    assert_eq!(rows[0]["key"].as_str(), Some(device_fp.as_str()), "the atom row's key: {}", rows[0]);
    assert_absent(&rows[0], &["attest"], "a record deposit's atom row");
    assert_absent(&rows[1], &["key", "attest"], "a record deposit's link row");
    for row in &rows {
        assert_terms_by_op(row, "a record deposit's row");
    }

    // The sig-less record: refused at its insert, nothing landed.
    let (b, _) = delegate_under(port, &boot, "1", 2);
    let ordinal = next_content_ordinal(port, Some(&signed), CLAIMANT_DOC1);
    let atom = enroll_atom(&[&distinct_key(2)]);
    let before = head(port);
    let v = op_as_written(
        port,
        Some(&signed),
        &format!(
            r#"{{"op":"insert","doc":"{CLAIMANT_DOC1}","at":{{"subspace":"1","ordinal":"{ordinal}"}},"values":[{{"atom":{atom}}}],"deposit":"{T_ENROLL}"}}"#
        ),
    );
    assert_eq!(verdict(&v), "credential_refused:record_sig_required", "{v}");
    assert_eq!(v["disposition"].as_str(), Some("permanent"), "{v}");
    assert_eq!(head(port), before, "no orphan: the journal's position is unmoved");

    // The orphan: a garbage `sig` of the row's width — the atom lands exempt,
    // its link is refused, and its row keeps the daemon's one asserted hand.
    let entries = [Enrollment::new(public_key_of(&distinct_key(2)), false, None).expect("no label")];
    let garbage = json_atom(&canonical_record(&entries, Some(&hex(&[0xab; 3373]))));
    let (ack, e) = feed_entry_as_written(
        port,
        &signed,
        "an orphan atom: a record with a garbage sig",
        &format!(
            r#"{{"op":"insert","doc":"{CLAIMANT_DOC1}","at":{{"subspace":"1","ordinal":"{ordinal}"}},"values":[{{"atom":{garbage}}}],"deposit":"{T_ENROLL}"}}"#
        ),
    );
    let v = typed_link(port, &signed, CLAIMANT_DOC1, &[&acked_addr(&ack)], &[&b], T_ENROLL);
    assert_eq!(verdict(&v), "credential_refused:attestation_invalid:signature", "{v}");
    assert_eq!(e["key"].as_str(), Some(device_fp.as_str()), "the orphan's row keeps its hand: {e}");
    assert_absent(&e, &["attest"], "the orphan atom's row");
    sd.shutdown();
}

/// Π FROM A FEED WITH BARE `delegate` ROWS (SO-I5 (e); round 7's as7-F3 —
/// bare feed rows served from the journal): with `commits.log` gone, every
/// position comes back BARE, and a bare `delegate` row still carries its
/// `op` and its pair — `new_prefix`, `new_id` — answered from the journal's
/// own records, so the mirror recipe's Π over the bare feed equals
/// `effective_owner`'s answer for every minted prefix, as it does over the
/// recorded one (`pi_from_the_feed_alone_is_effective_owners_answer_for_every_minted_prefix`).
#[test]
fn pi_from_a_feed_with_bare_delegate_rows_is_effective_owners_answer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let prefixes = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let boot = open_session(port, 0);
        let (a, s_a) = delegate_under(port, &boot, "1", 1);
        let (b, _) = delegate_under(port, &boot, "1", 2);
        let (a1, _) = delegate_under(port, &s_a, &a, 3);
        sd.shutdown();
        vec![(CLAIMANT_ACCOUNT.to_string(), CLAIMANT_PRINCIPAL), (a, 1), (b, 2), (a1, 3)]
    };
    // The testimony gone: the open re-covers every position as bare, the
    // journal answering each row's class and terms.
    std::fs::remove_file(dir.path().join("commits.log")).expect("delete the testimony");
    let sd = spawn(dir.path());
    let port = sd.port();
    let mut pi: BTreeMap<String, u64> = BTreeMap::new();
    let mut since = 0;
    loop {
        let page = changes_ok(port, None, &format!("since={since}&limit=3"));
        for e in page["changes"].as_array().expect("changes") {
            assert!(e["docs"].is_null() && e["key"].is_null() && e["time"].is_null(), "bare: {e}");
            if e["op"].as_str() == Some("delegate") {
                let prefix = e["new_prefix"].as_str().expect("a bare delegate row names its prefix");
                let id = e["new_id"].as_u64().expect("…and the principal it seated");
                assert!(pi.insert(prefix.to_string(), id).is_none(), "one row per mint: {e}");
            }
        }
        if !page["more"].as_bool().expect("more") {
            break;
        }
        since = page["last"].as_u64().expect("last");
    }
    let want: BTreeMap<String, u64> = prefixes.into_iter().collect();
    assert_eq!(pi, want, "Π off the bare feed is every account the board minted, with its principal");
    for (prefix, id) in &pi {
        assert_eq!(effective_owner(port, None, prefix), Some((prefix.clone(), *id)), "ω agrees for {prefix}");
    }
    sd.shutdown();
}

/// AT OR BELOW THE CLAIM NOTHING IS SIGNED (A5; `record_deposit_carries_sig`:
/// "the ceremony's own record, `sig` or not, keeps its row's `key`"): on an
/// UNCLAIMED board a declared enrolment atom whose record CARRIES a `sig` —
/// the record grade's shape, a hybrid blob in hex — lands, and its row serves
/// the session's `key` with no `attest`. The ceremony's own records carry no
/// `sig`, so every other row below the claim keeps its `key` whatever this arm
/// says; above the claim the same shape drops it
/// (`both_rows_of_a_record_deposit_carry_neither_key_nor_attest_and_a_sig_less_atom_keeps_its_key`).
#[test]
fn below_the_claim_a_record_carrying_a_sig_keeps_its_rows_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_unclaimed(dir.path());
    let port = sd.port();
    ceremony_before_the_claim(port);
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let entries = [Enrollment::new(public_key_of(&distinct_key(3)), false, None).expect("no label")];
    let carrying = json_atom(&canonical_record(&entries, Some(&hex(&[0xab; 3373]))));
    let ordinal = next_content_ordinal(port, Some(&signed), CLAIMANT_DOC1);
    let (_, e) = feed_entry(
        port,
        &signed,
        "a record carrying a sig, below the claim",
        &format!(
            r#"{{"op":"insert","doc":"{CLAIMANT_DOC1}","at":{{"subspace":"1","ordinal":"{ordinal}"}},"values":[{{"atom":{carrying}}}],"deposit":"{T_ENROLL}"}}"#
        ),
    );
    assert_eq!(
        e["key"].as_str(),
        Some(fingerprint_of(&device_key()).as_str()),
        "nothing is signed below the claim: {e}"
    );
    assert_absent(&e, &["attest"], "a row below the claim");
    sd.shutdown();
}

/// A RECORD ATOM PAST THE RECORD CAP IS NO RECORD (AUTH-1.18; the narrowed
/// exemption's one parse, `declared_record_atom`, as7-E1 ARM (a)): above
/// the claim, a declared enrolment atom spelling a canonical record WITH a
/// `sig` but past `MAX_RECORD_BYTES` parses as no record — the parse refuses
/// it `too_large` at its own head, as the read refuses its link — so the
/// exemption does not reach it and it takes the entry check like any insert
/// (s2's third case): unattested, `attestation_required`; attested, it
/// commits SIGNED, its row carrying `attest` and no `key`. The same shape
/// under the cap is the record deposit's own atom, exempt, its row serving
/// its `key`
/// (`the_atom_row_carries_key_the_link_row_none_a_sig_less_record_is_refused_and_an_orphan_keeps_its_hand`).
#[test]
fn above_the_claim_a_record_atom_past_the_cap_takes_the_entry_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    // Thirty-one label-free tag-1 entries and a tag-1 `sig` member spell
    // 124,589 + 6,755 = 131,344 bytes, past the 131,072 the cap admits.
    let entries: Vec<Enrollment> = (100u8..131)
        .map(|n| Enrollment::new(public_key_of(&distinct_key(n)), false, None).expect("no label"))
        .collect();
    let record = canonical_record(&entries, Some(&hex(&[0xab; 3373])));
    assert!(record.len() > MAX_RECORD_BYTES, "fixture: past the cap");
    let past = json_atom(&record);
    let ordinal = next_content_ordinal(port, Some(&signed), CLAIMANT_DOC1);
    let frame = format!(
        r#"{{"op":"insert","doc":"{CLAIMANT_DOC1}","at":{{"subspace":"1","ordinal":"{ordinal}"}},"values":[{{"atom":{past}}}],"deposit":"{T_ENROLL}"}}"#
    );
    let v = op_as_written(port, Some(&signed), &frame);
    assert_eq!(
        verdict(&v),
        "credential_refused:attestation_required",
        "an atom past the cap is no record: unattested, the check's (1): {v}"
    );
    let (_, e) = feed_entry(port, &signed, "a record atom past the cap, attested", &frame);
    assert!(e["attest"].is_object(), "attested: committed SIGNED, its row carrying attest: {e}");
    assert_absent(&e, &["key"], "a marker-signed row");
    sd.shutdown();
}
