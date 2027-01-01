use std::sync::{Arc, Mutex};

use super::*;
use crate::leak_gate::{look, Judged, Matter, OwnSecrets};

/// Returns `ispans` as the check for secrets judged them, over a word in which
/// it finds nothing.
fn judged(ispans: Vec<Value>) -> Judged {
    let own = OwnSecrets::none();
    let answer = look(Matter::of_text("a word", b"word", &own)).expect("no secret in it");
    answer.over_text(b"word", ispans).expect("the word looked through")
}

#[test]
fn a_token_is_thirty_two_lowercase_hex() {
    assert!(Token::parse("9f3a6c21d4b8e07a5c1b2d4e6f708192").is_some());
    assert!(Token::parse("9F3A6C21D4B8E07A5C1B2D4E6F708192").is_none());
    assert!(Token::parse("9f3a6c21d4b8e07a5c1b2d4e6f70819").is_none());
    assert_eq!(format!("{:?}", Token::parse("9f3a6c21d4b8e07a5c1b2d4e6f708192").unwrap()), "Token(…)");
}

#[test]
fn a_key_set_answer_decodes_and_not_an_account_is_an_answer() {
    let v = json!({"as_of": 9, "resp": "key_set", "enrolled": [], "retired": [{"anchor": false, "fingerprint": "ab".repeat(32)}]});
    match key_set_of(&v).unwrap() {
        KeySetAnswer::Set(set) => {
            assert!(set.enrolled.is_empty() && set.retired.len() == 1 && !set.is_empty());
        }
        KeySetAnswer::NotAnAccount => panic!(),
    }
    let rej = json!({"code": "not_an_account", "disposition": "reorder", "op": "key_set", "resp": "rejected"});
    assert_eq!(key_set_of(&rej).unwrap(), KeySetAnswer::NotAnAccount);
}

/// AUTH-1.7 at the decode: an enrolled entry is admitted only where its
/// fingerprint is its key's hash, so a lookup by fingerprint finds the
/// key it names; an entry whose two disagree is no `key_set` answer.
#[test]
fn an_enrolled_entry_is_admitted_only_where_its_fingerprint_is_its_keys() {
    let key = skep_signature::HybridSigner::from_seed(skep_signature::TAG_MLDSA65_ED25519, &[7; 32]).expect("tag 1").public_key().clone();
    let answer = |fingerprint: String| json!({"as_of": 9, "resp": "key_set", "retired": [], "enrolled": [{"alg": key.alg(), "key": key.to_hex(), "fingerprint": fingerprint, "anchor": true}]});
    let fp = Fingerprint::of(&key);
    match key_set_of(&answer(fp.to_hex())).unwrap() {
        KeySetAnswer::Set(set) => assert!(set.enrolled(&fp).is_some_and(|e| e.anchor && e.key == key)),
        KeySetAnswer::NotAnAccount => panic!(),
    }
    let err = key_set_of(&answer("ab".repeat(32))).expect_err("a fingerprint its key does not hash to");
    assert!(err.to_string().contains("not a key_set answer"), "{err}");
}

#[test]
fn the_frames_spell_the_wire() {
    assert_eq!(frames::unit_span("1.0.1"), json!([{"start": "1.0.1", "width": "0.0.1"}]));
    let f = frames::insert_atom("1.0.1.0.1", 1, "{}", T_ENROLL, 7, Some("x"));
    assert_eq!(f["deposit"], T_ENROLL);
    assert_eq!(f["id"], "x");
    assert_eq!(f["at"]["ordinal"], "1");
    assert_eq!(f["as_of"], 7, "the typed state rides as a position (wire.md §Arrangement)");
    assert_eq!(frames::insert_plain_atom("1.0.1.0.64", 3, "{}", 11, None)["as_of"], 11);
    assert_eq!(frames::delete("1.0.1.0.64", 3, 1, 12, None)["as_of"], 12);
    assert_eq!(frames::reinstate("1.0.1.0.64", 3, &[], 13, None)["as_of"], 13);
    let r = Rejection::of(&json!({"code":"credential_refused","detail":"content_session","disposition":"permanent","op":"make_link","resp":"rejected"})).unwrap();
    assert_eq!(r.token(), "credential_refused:content_session");
    // The two list reads, a single address a list of one.
    assert_eq!(frames::read_link(&["1.0.1.0.1.0.2.1"]).to_string(), r#"{"links":["1.0.1.0.1.0.2.1"],"op":"read_link"}"#);
    assert_eq!(frames::doc_metadata(&["1.0.1.0.1".to_string(), "1.0.1.0.64".to_string()]).to_string(), r#"{"docs":["1.0.1.0.1","1.0.1.0.64"],"op":"doc_metadata"}"#);
    // A link whose ends its caller made: wire.md's own path link, byte for
    // byte, its `from` an I-span with the width a plain natural; an address
    // end in either slot, which is `make_link`'s frame; and an id.
    let words = frames::spans_end(&[frames::end_span("1.0.1.0.67.0.1.8", 11)]);
    assert_eq!(
        frames::make_link_ends("1.0.1.0.66", words.clone(), frames::addrs_end(&["1.0.1.0.68"]), frames::T_PATH, None).to_string(),
        r#"{"from":{"spans":[{"start":"1.0.1.0.67.0.1.8","width":"11"}]},"home":"1.0.1.0.66","op":"make_link","to":{"addrs":["1.0.1.0.68"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.27.1"]}}"#
    );
    assert_eq!(
        frames::make_link_ends("1.0.1.0.1", frames::addrs_end(&["1.0.1.0.64"]), frames::addrs_end(&["1.0.2"]), frames::T_GRANT, Some("x")),
        frames::make_link("1.0.1.0.1", &["1.0.1.0.64"], &["1.0.2"], frames::T_GRANT, Some("x")),
        "address ends in both slots are the address-form link"
    );
    assert_eq!(frames::make_link_ends("1.0.1.0.66", words.clone(), words, frames::T_SYMLINK, Some("x"))["id"], "x");
}

/// Checks the builders against wire.md's own request examples.
///
/// Each is the line
/// under its `<!-- wire: request … -->` marker — `find_links_v` over one
/// span (§Link discovery reads), `find_links_ftt`'s four-set with a `from`
/// list and an `empty` type, `window_ftt`'s all-`any` four-set past a cursor
/// (and beside it, with no example of the wire's own, the mail search's
/// paged form at the start), the mailbox's mint,
/// `create_well_known_document` (§Namespace) at slot 2, whose frame
/// serializes to the example's line byte for byte, and the same op at
/// another slot, `count_v_by_home` with its `except`, `line_numbers`
/// (§Content & provenance reads) with both its lists, byte for byte,
/// `image` and a `compare` region reading a document's own arrangement
/// (`own`; §Link discovery reads, §Content & provenance reads), byte for
/// byte,
/// `rearrange` (§Arrangement) over three cuts, byte for byte,
/// `copy` (§Arrangement) of one source span, byte for byte, the `insert`
/// that mixes text, bytes and an atom (§Arrangement), `nullify` (§Links
/// (writes)), byte for byte, `find_docs_containing` (§Content & provenance
/// reads) of one region, `make_link`
/// (§Links (writes)) with its `from` in the V-spec form, byte for byte,
/// and with an empty one, `retrieve_i` (§Content & provenance reads), byte
/// for byte,
/// `find_links_v_history` at the start, `project`, `edition_claims`,
/// `out_claims` (the example's view is `audit`; this crate reads the active
/// view, the one member that differs) and the `publish` example with every
/// optional member (§Arrangement). A region of several spans is one array.
#[test]
fn the_builders_spell_the_wires_own_examples() {
    assert_eq!(frames::find_links_v("1.0.1.0.1", &[(1, 5)]), json!({"d":"1.0.1.0.1","op":"find_links_v","region":[{"start":"1.1","width":"0.5"}]}));
    assert_eq!(frames::find_links_v("1.0.1.0.1", &[(1, 5), (9, 2)])["region"], json!([{"start":"1.1","width":"0.5"},{"start":"1.9","width":"0.2"}]));
    let from = [frames::i_span("1.0.1.0.1.0.1.1", 5)];
    assert_eq!(
        frames::find_links_four(frames::Slot::Any, frames::Slot::Spans(&from), frames::Slot::Any, frames::Slot::Empty),
        json!({"op":"find_links_ftt","q":{"from":[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],"home":"any","to":"any","ty":"empty"}})
    );
    assert_eq!(
        frames::window_four(frames::Slot::Any, frames::Slot::Any, frames::Slot::Any, frames::Slot::Any, Some("1.0.1.0.1.0.2.1"), 16),
        json!({"cur":"1.0.1.0.1.0.2.1","n":16,"op":"window_ftt","q":{"from":"any","home":"any","to":"any","ty":"any"}})
    );
    // The mail search in pages: the start's cursor is spelled `null`, never
    // left out, and the query is the unpaged read's own.
    let mailbox = crate::address::mailbox_of("1.0.5");
    let paged = frames::window_ftt(frames::T_MAIL, &mailbox, None, 16);
    assert_eq!(paged, json!({"cur":null,"n":16,"op":"window_ftt","q":{"from":"any","home":"any","to":[{"start":"1.0.5.0.2","width":"0.0.0.0.1"}],"ty":[{"start":"1.1.0.1.0.1.0.3.15","width":"0.0.0.0.0.0.0.0.1"}]}}));
    assert_eq!(paged["q"], frames::find_links_ftt(frames::T_MAIL, &mailbox)["q"], "the paged search asks the unpaged read's query");
    assert_eq!(frames::window_ftt(frames::T_MAIL, &mailbox, Some("1.0.7.0.64.0.2.1"), 16)["cur"], "1.0.7.0.64.0.2.1");
    // The mailbox's mint: the example's own line, as the frame serializes.
    assert_eq!(frames::create_mailbox("1.0.1", None).to_string(), r#"{"account":"1.0.1","op":"create_well_known_document","slot":2}"#);
    assert_eq!(frames::create_mailbox("1.0.1", None), frames::create_well_known_document("1.0.1", crate::address::MAILBOX_SLOT, None, None), "the mailbox's frame is the creation's at slot 2, with no attest");
    assert_eq!(frames::create_well_known_document("1.0.1", 4, None, Some("x")).to_string(), r#"{"account":"1.0.1","id":"x","op":"create_well_known_document","slot":4}"#);
    let attest = json!({"alg": "mldsa65-ed25519", "sig": "00"});
    assert_eq!(
        frames::create_well_known_document("1.0.1", 5, Some(attest), None).to_string(),
        r#"{"account":"1.0.1","attest":{"alg":"mldsa65-ed25519","sig":"00"},"op":"create_well_known_document","slot":5}"#,
        "the policy document's creation, as wire.md's attested example spells it"
    );
    assert_eq!(frames::count_v_by_home("1.0.1.0.1", &[(1, 5)], 64, &["1.0.1.0.64"]), json!({"d":"1.0.1.0.1","except":["1.0.1.0.64"],"n":64,"op":"count_v_by_home","region":[{"start":"1.1","width":"0.5"}]}));
    assert!(frames::count_v_by_home("1.0.1.0.1", &[(1, 5)], 64, &[]).get("except").is_none(), "no `except` where none is named");
    // The line read: the example's own line, as the frame serializes, and
    // the canonical empty lists where nothing is asked but the count.
    assert_eq!(frames::line_numbers("1.0.1.0.1", &[3], &[2, 9]).to_string(), r#"{"doc":"1.0.1.0.1","lines":["2","9"],"op":"line_numbers","positions":[{"ordinal":"3","subspace":"1"}]}"#);
    assert_eq!(frames::line_numbers("1.0.1.0.1", &[], &[]).to_string(), r#"{"doc":"1.0.1.0.1","lines":[],"op":"line_numbers","positions":[]}"#);
    // The reads of a document's own arrangement (PUB-2.66): `image` and a
    // `compare` region carrying `own`, each the example's own line, as the
    // frame serializes; the plain forms carry no `own`.
    assert_eq!(frames::image_own("1.0.1.0.1", 1, 3).to_string(), r#"{"d":"1.0.1.0.1","op":"image","own":true,"region":[{"start":"1.1","width":"0.3"}]}"#);
    assert_eq!(
        frames::compare(&[frames::region_own("1.0.1.0.1", 1, 3)], &[frames::region("1.0.1.0.64", 1, 3)]).to_string(),
        r#"{"op":"compare","rho1":[{"doc":"1.0.1.0.1","own":true,"spans":[{"start":"1.1","width":"0.3"}]}],"rho2":[{"doc":"1.0.1.0.64","spans":[{"start":"1.1","width":"0.3"}]}]}"#
    );
    assert!(frames::image("1.0.1.0.1", 1, 3).get("own").is_none() && frames::region("1.0.1.0.1", 1, 3).get("own").is_none(), "no `own` where none is asked");
    // The move by identity: the example's own line, as the frame serializes.
    assert_eq!(
        frames::rearrange("1.0.1.0.1", &[1, 3, 6], 7, None).to_string(),
        r#"{"as_of":7,"cuts":[{"ordinal":"1","subspace":"1"},{"ordinal":"3","subspace":"1"},{"ordinal":"6","subspace":"1"}],"doc":"1.0.1.0.1","op":"rearrange"}"#
    );
    assert_eq!(frames::rearrange("1.0.1.0.1", &[1, 2, 3, 4], 7, Some("x"))["id"], "x");
    // The copy by identity, the link whose `from` is content and the read by
    // identity: each the example's own line, as the frame serializes.
    assert_eq!(
        frames::copy("1.0.1.0.1", 6, &[("1.0.1.0.64", 1, 5)], 7, None).to_string(),
        r#"{"as_of":7,"at":{"ordinal":"6","subspace":"1"},"doc":"1.0.1.0.1","op":"copy","specs":[{"source":"1.0.1.0.64","span":{"start":"1.1","width":"0.5"}}]}"#
    );
    // One insert of the three kinds of content: the example's own line but
    // for its last value, the atom spelled in hex, which this crate writes none
    // of; and the retraction, the example's own line whole.
    let mixed = [frames::Content::Text("per-byte text "), frames::Content::Atom("one indivisible value"), frames::Content::Bytes(&[0xc3, 0x28])];
    assert_eq!(
        frames::insert_values("1.0.1.0.1", 1, &mixed, 7, None).to_string(),
        r#"{"as_of":7,"at":{"ordinal":"1","subspace":"1"},"doc":"1.0.1.0.1","op":"insert","values":["per-byte text ",{"atom":"one indivisible value"},{"hex":"c328"}]}"#
    );
    assert_eq!(frames::insert_values("1.0.1.0.1", 1, &mixed, 7, Some("x"))["id"], "x");
    assert_eq!(frames::nullify("1.0.1.0.1", "1.0.1.0.1.0.2.1", None).to_string(), r#"{"home":"1.0.1.0.1","op":"nullify","target":"1.0.1.0.1.0.2.1"}"#);
    assert_eq!(frames::nullify("1.0.1.0.1", "1.0.1.0.1.0.2.1", Some("x"))["id"], "x");
    assert_eq!(frames::find_docs_containing("1.0.1.0.1", 1, 5).to_string(), r#"{"op":"find_docs_containing","regions":[{"doc":"1.0.1.0.1","spans":[{"start":"1.1","width":"0.5"}]}]}"#);
    assert_eq!(frames::copy("1.0.1.0.1", 6, &[("1.0.1.0.64", 1, 5), ("1.0.1.0.65", 3, 2)], 7, Some("x"))["specs"][1], json!({"source":"1.0.1.0.65","span":{"start":"1.3","width":"0.2"}}));
    assert_eq!(
        frames::make_link_spec("1.0.1.0.1", &[("1.0.1.0.1", 1, 5)], &["1.0.1.0.1.0.2.1"], "1.0.1.0.65.0.3.6.1", None).to_string(),
        r#"{"from":[{"source":"1.0.1.0.1","span":{"start":"1.1","width":"0.5"}}],"home":"1.0.1.0.1","op":"make_link","to":{"addrs":["1.0.1.0.1.0.2.1"]},"ty":{"addrs":["1.0.1.0.65.0.3.6.1"]}}"#
    );
    let empty = frames::make_link_spec("1.0.1.0.66", &[], &["1.0.1.0.64"], frames::T_MARKS, Some("x"));
    assert_eq!(
        empty.to_string(),
        r#"{"from":[],"home":"1.0.1.0.66","id":"x","op":"make_link","to":{"addrs":["1.0.1.0.64"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.25"]}}"#,
        "an empty `from` is the empty list"
    );
    assert_ne!(
        frames::make_link_spec("1.0.1.0.66", &[("1.0.1.0.66", 1, 5)], &["1.0.1.0.64"], frames::T_MARKS, None)["from"],
        frames::make_link("1.0.1.0.66", &["1.0.1.0.66"], &["1.0.1.0.64"], frames::T_MARKS, None)["from"],
        "content, never the document's name"
    );
    assert_eq!(frames::retrieve_i(&[("1.0.1.0.1.0.1.1", 5)]).to_string(), r#"{"op":"retrieve_i","spans":[{"start":"1.0.1.0.1.0.1.1","width":"5"}]}"#);
    assert_eq!(frames::retrieve_i(&[("1.0.1.0.1.0.1.1", 5), ("1.0.1.0.64.0.1.9", 2)])["spans"][1], json!({"start":"1.0.1.0.64.0.1.9","width":"2"}));
    assert_eq!(frames::find_links_v_history("1.0.1.0.1", &[(1, 5)], None, 16), json!({"cur":null,"d":"1.0.1.0.1","n":16,"op":"find_links_v_history","region":[{"start":"1.1","width":"0.5"}]}));
    assert_eq!(frames::find_links_v_history("1.0.1.0.1", &[(1, 5)], Some("1.0.1.0.1.0.2.2"), 16)["cur"], "1.0.1.0.1.0.2.2");
    assert_eq!(
        frames::project("1.0.1.0.1.0.2.1", 2, "1.0.1.0.64", 1, 5),
        json!({"a":"1.0.1.0.1.0.2.1","d":"1.0.1.0.64","op":"project","region":[{"start":"1.1","width":"0.5"}],"slot":2})
    );
    assert_eq!(frames::edition_claims("1.0.1.0.1"), json!({"op":"edition_claims","target":"1.0.1.0.1"}));
    let out = frames::out_claims("1.0.1.0.1.0.2.2");
    assert_eq!((out["op"].as_str(), out["x"].as_str(), out["view"].as_str()), (Some("out_claims"), Some("1.0.1.0.1.0.2.2"), Some("active")));
    let ispans = [frames::shot_ispan("1.0.1.0.1", "1.0.1.0.1.0.1.1", 3), frames::shot_ispan("1.0.1.0.69", "1.0.1.0.69.0.1.1", 2)];
    let places = [Value::Null, frames::place(4)];
    // Two `also` drafts' own places: one carrying a place, one all null —
    // dropped, as a `places` list of nulls is.
    let also_places = [frames::AlsoPlacesFrame { draft: "1.0.1.0.70", places: &[Value::Null, frames::place(9)] }, frames::AlsoPlacesFrame { draft: "1.0.1.0.71", places: &[Value::Null, Value::Null] }];
    let links = [frames::link_entry("member", frames::member_end(&[(4, 2)]), frames::addrs_end(&["1.0.1.0.64"]), frames::addrs_end(&["1.1.0.1.0.1.0.3.13"]), Some("1.0.1.0.69.0.2.1"))];
    let frame = frames::publication(&frames::PublishFrame { judged: &judged(ispans.to_vec()), members: frames::PublishMembers { doc: Some("1.0.1.0.1"), base: Some(("1.0.1.0.1.2", 3)), require_head: true, draft: Some("1.0.1.0.69"), also: &["1.0.1.0.70", "1.0.1.0.71"], places: &places, also_places: &also_places, links: &links, retract: &["1.0.1.0.1.0.2.1"], read_with: &["1.0.1.0.64"], ..frames::PublishMembers::default() }, attest: None, id: None });
    assert_eq!(
        frame,
        json!({"also":["1.0.1.0.70","1.0.1.0.71"],"also_places":[{"draft":"1.0.1.0.70","places":[null,{"ordinal":"9","subspace":"1"}]}],"base":"1.0.1.0.1.2","base_extent":"3","doc":"1.0.1.0.1","draft":"1.0.1.0.69","links":[{"from":{"member":[{"ordinal":"4","width":"2"}]},"home":"member","old":"1.0.1.0.69.0.2.1","to":{"addrs":["1.0.1.0.64"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.13"]}}],"op":"publish","places":[null,{"ordinal":"4","subspace":"1"}],"read_with":["1.0.1.0.64"],"require_head":true,"retract":["1.0.1.0.1.0.2.1"],"ispans":[{"i_start":"1.0.1.0.1.0.1.1","origin":"1.0.1.0.1","width":"3"},{"i_start":"1.0.1.0.69.0.1.1","origin":"1.0.1.0.69","width":"2"}]})
    );
    // A frame carrying no optional member is the bare shot — byte for byte.
    let bare = frames::publication(&frames::PublishFrame { judged: &judged(ispans.to_vec()), members: frames::PublishMembers { doc: Some("1.0.1.0.1"), base: Some(("1.0.1.0.1.2", 3)), draft: Some("1.0.1.0.69"), ..frames::PublishMembers::default() }, attest: None, id: Some("k") });
    assert_eq!(bare, json!({"base":"1.0.1.0.1.2","base_extent":"3","doc":"1.0.1.0.1","draft":"1.0.1.0.69","id":"k","op":"publish","ispans":ispans}));
    // The mint form: `account` with `mint` and `claim`, no `doc`; a list of
    // nulls is no `places` member, and `also_places` entries all null are
    // no member either.
    let mint = frames::publication(&frames::PublishFrame { judged: &judged(ispans[1..].to_vec()), members: frames::PublishMembers { account: Some("1.0.1"), mint: true, claim: true, draft: Some("1.0.1.0.69"), also: &["1.0.1.0.71"], places: &[Value::Null], also_places: &also_places[1..], ..frames::PublishMembers::default() }, attest: None, id: None });
    assert_eq!(mint, json!({"account":"1.0.1","also":["1.0.1.0.71"],"claim":true,"draft":"1.0.1.0.69","mint":true,"op":"publish","ispans":ispans[1..]}));
    // `require_head` is written only where the caller asks: beside the base
    // it is judged by, no member where it is false, and the price's frame
    // carries it as given.
    let off = |require_head| frames::publication(&frames::PublishFrame { judged: &judged(ispans[..1].to_vec()), members: frames::PublishMembers { doc: Some("1.0.1.0.1"), base: Some(("1.0.1.0.1.2", 3)), require_head, ..frames::PublishMembers::default() }, attest: None, id: None });
    let asked = json!({"base":"1.0.1.0.1.2","base_extent":"3","doc":"1.0.1.0.1","op":"publish","require_head":true,"ispans":ispans[..1]});
    assert_eq!(off(true), asked);
    assert_eq!(off(false), json!({"base":"1.0.1.0.1.2","base_extent":"3","doc":"1.0.1.0.1","op":"publish","ispans":ispans[..1]}), "false: no member");
    assert_eq!(frames::publish_cost(off(true))["require_head"], true, "the price's frame is the publication's");
}

/// THE PRICE ASKS FOR NO ANSWER OF THE CHECK'S AND PRICES WHAT IS SENT: for
/// each shape a publication takes, the price's frame has the publication's
/// members, every one, but for the op's name, the `id` and the `attest`; and a
/// member the price's frame is made with is one the publication's has too.
#[test]
fn the_prices_frame_has_every_member_of_the_publications() {
    let ispans = vec![frames::shot_ispan("1.0.1.0.1", "1.0.1.0.1.0.1.1", 3), frames::shot_ispan("1.0.1.0.69", "1.0.1.0.69.0.1.1", 2)];
    let places = [Value::Null, frames::place(4)];
    let also_places = [frames::AlsoPlacesFrame { draft: "1.0.1.0.70", places: &places }];
    let links = [frames::link_entry("member", frames::member_end(&[(4, 2)]), frames::addrs_end(&["1.0.1.0.64"]), frames::addrs_end(&["1.1.0.1.0.1.0.3.13"]), Some("1.0.1.0.69.0.2.1"))];
    let originals = [frames::original_entry("1.0.1.0.69.0.2.1", &[])];
    let bare = || frames::PublishMembers { doc: Some("1.0.1.0.1"), draft: Some("1.0.1.0.69"), ..frames::PublishMembers::default() };
    let based = || frames::PublishMembers { base: Some(("1.0.1.0.1.2", 3)), ..bare() };
    let shapes: [(&str, frames::PublishMembers<'_>, &[&str]); 6] = [
        ("the bare shot", bare(), &["doc", "draft"]),
        ("the change against a base", frames::PublishMembers { stretches: &[(1, 2, 1)], require_head: true, ..based() }, &["base", "base_extent", "stretches", "require_head"]),
        ("the mint", frames::PublishMembers { doc: None, account: Some("1.0.1"), mint: true, claim: true, ..bare() }, &["account", "mint", "claim"]),
        ("a family", frames::PublishMembers { also: &["1.0.1.0.70"], places: &places, also_places: &also_places, ..based() }, &["also", "places", "also_places"]),
        ("the lists of links", frames::PublishMembers { links: &links, retract: &["1.0.1.0.1.0.2.1"], originals: &originals, read_with: &["1.0.1.0.64"], ..based() }, &["links", "retract", "originals", "read_with"]),
        ("a merge's shot", frames::PublishMembers { supersede: &["1.0.1.0.1.1.1"], keep_base: true, ..based() }, &["supersede", "keep_base"]),
    ];
    for (shape, members, held) in shapes {
        let price = frames::price(&frames::PriceFrame { ispans: &ispans, members: members.clone() });
        let mut sent = frames::publication(&frames::PublishFrame { judged: &judged(ispans.clone()), members, attest: Some(json!({"alg": "a", "sig": "b"})), id: Some("k") });
        assert_eq!((sent["op"].take(), price["op"].as_str()), (json!("publish"), Some("publish_cost")), "{shape}");
        sent["op"] = json!("publish_cost");
        for apart in ["id", "attest"] {
            assert!(sent.as_object_mut().unwrap().remove(apart).is_some() && price.get(apart).is_none(), "{shape}: `{apart}` is the publication's alone");
        }
        assert_eq!(price, sent, "{shape}");
        assert!(held.iter().all(|member| price.get(*member).is_some()), "{shape}: {held:?} in {price}");
    }
}

/// The merge marker read (the merge bridge lane): `merge_marker` decodes
/// the board's `merge` member off a `doc_metadata` entry — the sides by
/// address, the head, its count as read and the landing's position —
/// answers no marker where the board serves `null`, an absent member, or an
/// object naming no head, and no answer at all for an entry that is no
/// document's metadata, a refused document's among them, or for a document
/// that is no `doc_metadata` answer (the mutant that reads a refusal as no
/// marker lets a withheld draft's open claim nothing and say so as a fact).
#[test]
fn the_marker_read_decodes_the_boards_merge_member_and_absent_where_it_serves_none() {
    let listed = |entry: Value| json!({"as_of": 9, "docs": [entry], "resp": "doc_metadata"});
    let marker_of = |entry: Value| sole_entry(&listed(entry)).and_then(merge_marker);
    let marker = marker_of(json!({"at": 8, "base": "1.0.1.0.1.3", "base_copied": "7", "doc": "1.0.1.0.64", "merge": {"sides": ["1.0.1.0.1.2.1", "1.0.1.0.66"], "head": "1.0.1.0.1.3", "head_copied": "7", "at": 8}, "owner": "1.0.1", "published": false})).expect("a doc_metadata entry").expect("a marker");
    assert_eq!(marker, MergeMarker { sides: vec!["1.0.1.0.1.2.1".into(), "1.0.1.0.66".into()], head: "1.0.1.0.1.3".into(), head_copied: Some(7), at: Some(8) });
    let bare = json!({"at": 8, "base": "1.0.1.0.1.3", "base_copied": "7", "doc": "1.0.1.0.64", "merge": null, "owner": "1.0.1", "published": false});
    assert_eq!(marker_of(bare), Some(None), "a draft carrying no marker");
    let absent = json!({"doc": "1.0.1.0.64", "owner": "1.0.1", "published": false});
    assert_eq!(marker_of(absent), Some(None), "an older board serving no member");
    let headless = json!({"doc": "1.0.1.0.64", "merge": {"sides": []}, "owner": "1.0.1", "published": false});
    assert_eq!(marker_of(headless), Some(None), "an object naming no head is no marker");
    let empty_sides = json!({"doc": "1.0.1.0.64", "merge": {"sides": [], "head": "1.0.1.0.1.3"}, "owner": "1.0.1", "published": false});
    assert_eq!(marker_of(empty_sides).flatten().map(|m| (m.sides.len(), m.head_copied, m.at)), Some((0, None, None)), "the draft-side form's marker names no daughter");
    let refused = json!({"code": "withheld", "disposition": "reorder", "site": {"addr": "1.0.1.0.64"}});
    assert_eq!(marker_of(refused), None, "a refused entry is no answer, never no marker");
    let rejected = json!({"code": "malformed", "disposition": "permanent", "op": "doc_metadata", "resp": "rejected"});
    assert_eq!(sole_entry(&rejected).and_then(merge_marker), None, "a rejection of the whole request carries no entry");
    assert_eq!(sole_entry(&json!({"as_of": 9, "resp": "span_set", "set": []})), None);
}

/// The two list answers' readers: `list_entries` hands a `link_value`'s
/// `links` and a `doc_metadata`'s `docs` in the request's order, none for
/// any other document; `sole_entry` the one entry of a list of one, none for
/// a list of two or of none; a refused entry reads as the rejection the read
/// of its one document answers, under `doc_metadata`, and a read entry as
/// no refusal; a whole rejection stays the whole answer's.
#[test]
fn the_list_answers_hand_their_entries_and_a_refused_entry_reads_as_its_documents_refusal() {
    let read = json!({"at": 7, "link": {"slots": [[], [{"start": "1.0.1.0.64", "width": "0.0.0.0.1"}], []]}, "time": null, "time_from": null});
    let absent = json!({"at": null, "link": null, "time": null, "time_from": null});
    let two = json!({"as_of": 9, "links": [read, absent], "resp": "link_value"});
    let entries = list_entries(&two).expect("a link_value answer");
    assert_eq!(entries.len(), 2, "an entry an address");
    assert_eq!(link_value(&entries[1]), Some(None), "the absent link in its place");
    assert!(matches!(link_value(&entries[0]), Some(Some(_))), "the link read in its place");
    assert_eq!((sole_entry(&two), sole_entry(&json!({"as_of": 9, "links": [], "resp": "link_value"}))), (None, None), "a list of two, and of none, is no list of one");
    assert_eq!(list_entries(&json!({"as_of": 9, "link": null, "resp": "link_value"})), None, "a list answer carries its list");
    let withheld = json!({"as_of": 9, "docs": [{"code": "withheld", "disposition": "reorder", "site": {"addr": "1.0.1.0.64"}}], "resp": "doc_metadata"});
    let refused = Rejection::of_one(&withheld).expect("the entry's refusal");
    assert_eq!((refused.code(), refused.op(), refused.site().addr.as_deref(), refused.detail()), ("withheld", Some("doc_metadata"), Some("1.0.1.0.64"), None));
    assert_eq!(Rejection::of(&withheld), None, "no rejection of the whole request");
    let unregistered = json!({"as_of": 9, "docs": [{"code": "doc_not_registered", "disposition": "permanent"}], "resp": "doc_metadata"});
    assert_eq!(Rejection::of_one(&unregistered).map(|r| r.key().to_string()), Some("doc_not_registered".into()));
    let metadata = json!({"as_of": 9, "docs": [{"doc": "1.0.1.0.64", "owner": "1.0.1", "published": false}], "resp": "doc_metadata"});
    assert_eq!(Rejection::of_one(&metadata), None, "a document read is no refusal");
    let mixed = json!({"as_of": 9, "docs": [{"code": "withheld", "disposition": "reorder", "site": {"addr": "1.0.1.0.64"}}, {"doc": "1.0.1.0.65", "owner": "1.0.1", "published": false}], "resp": "doc_metadata"});
    assert_eq!(Rejection::of_one(&mixed), None, "a list of two refuses no read whole");
    assert_eq!(list_entries(&mixed).map(|docs| docs.iter().map(|entry| Rejection::of_entry(entry, "doc_metadata").map(|r| r.code().to_string())).collect::<Vec<_>>()), Some(vec![Some("withheld".to_string()), None]));
    let rejected = json!({"code": "malformed", "detail": "field 'docs': missing", "disposition": "permanent", "op": "doc_metadata", "resp": "rejected"});
    assert_eq!(Rejection::of_one(&rejected), Rejection::of(&rejected), "the whole answer's rejection");
}

/// A read at a past position of one document whose one entry is the load's
/// refusal in its place answers that refusal's arm — `history_busy` the
/// busy arm, `history_reclaimed` the reclaimed arm with its floor — as the
/// read of the one document meets it; a list of more, or an entry of
/// another refusal, is the document as served.
#[test]
fn a_past_reads_load_refusal_in_a_list_of_ones_place_is_that_refusals_answer() {
    let listed = |docs: Value| json!({"as_of": 4, "docs": docs, "resp": "doc_metadata"});
    let busy = json!({"code": "history_busy", "detail": "all reconstruction permits are in use; retry shortly"});
    let reclaimed = json!({"code": "history_reclaimed", "floor": 6});
    let withheld = json!({"code": "withheld", "disposition": "reorder", "site": {"addr": "1.0.1.0.64"}});
    let cases = [
        (listed(json!([busy.clone()])), AtAnswer::Busy),
        (listed(json!([reclaimed.clone()])), AtAnswer::HistoryReclaimed { floor: Some(6) }),
        (listed(json!([withheld.clone()])), AtAnswer::Document(listed(json!([withheld.clone()])))),
        (listed(json!([withheld.clone(), busy.clone()])), AtAnswer::Document(listed(json!([withheld, busy])))),
    ];
    for (answer, expected) in cases {
        let served = answer.clone();
        let fake = fake::Fake::new(move |_| fake::json(200, served.clone()));
        assert_eq!(fake::board(&fake).op_at(None, 4, &frames::doc_metadata(&["1.0.1.0.64"])).unwrap(), expected, "{answer}");
    }
}

/// Checks the type constants against the wire's own spellings.
///
/// The four the publication reads by are each the wire's own
/// spelling (a literal, with its line): the correspondence class the
/// publish shot's records are typed (wire.md §The publish shot and
/// head-float: "`1.1.0.1.0.1.0.3.102.1`"), the held removal (the
/// vocabulary's `3.24`), the read-with ("typed `3.71`") and the edition
/// claim ("typed `3.14`"); the retraction class, the format's fifth
/// reserved tumbler, beside them, the mail type the paged mail search
/// asks by (the vocabulary's `3.15`), the type of a mark's link (the
/// vocabulary's `3.25`), and an issue's three records, the code-link
/// family's `fixes`, `concerns` and `found-while` (the vocabulary's
/// `3.63.1`, `3.63.2` and `3.63.6`).
#[test]
fn the_type_constants_are_the_wires_spellings() {
    assert_eq!(frames::T_CORRESPONDENCE, "1.1.0.1.0.1.0.3.102.1");
    assert_eq!(frames::T_HELD_REMOVAL, "1.1.0.1.0.1.0.3.24");
    assert_eq!(frames::T_READ_WITH, "1.1.0.1.0.1.0.3.71");
    assert_eq!(frames::T_EDITION, "1.1.0.1.0.1.0.3.14");
    assert_eq!(frames::T_MAIL, "1.1.0.1.0.1.0.3.15");
    assert_eq!(frames::T_MARKS, "1.1.0.1.0.1.0.3.25");
    assert_eq!(frames::T_FIXES, "1.1.0.1.0.1.0.3.63.1");
    assert_eq!(frames::T_CONCERNS, "1.1.0.1.0.1.0.3.63.2");
    assert_eq!(frames::T_FOUND_WHILE, "1.1.0.1.0.1.0.3.63.6");
    assert_eq!(T_RETRACTION, "1.1.0.1.0.1.0.1.5");
    assert_eq!(frames::REGISTRY_DOCUMENT, "1.1.0.1.0.1");
    assert_eq!(frames::i_span("1.0.1.0.1.0.1.4", 2), json!({"start":"1.0.1.0.1.0.1.4","width":"0.0.0.0.0.0.0.2"}), "a slot's span: the width a displacement");
    assert_eq!(frames::end_span("1.0.1.0.1.0.1.4", 2), json!({"start":"1.0.1.0.1.0.1.4","width":"2"}), "a request end's span: the width a natural");
}

/// Checks that each type constant names the vocabulary's row it is said to.
///
/// Every public constant of the client that names a commons type is held to
/// the row of its name in `skep-registry`'s table, which spells each address
/// once: the frames' types, the three credential kinds, and the formatting
/// line's families with the one inline style it leaves out. A constant that
/// joins `frames.rs` joins here: its source is read for the `T_` names it
/// declares. `T_SUPERSEDES` and `T_RETRACTION` are the format's reserved
/// tumblers and no rows, so they stand outside.
#[cfg(feature = "acting")]
#[test]
fn every_type_constant_is_the_tables_row_of_its_name() {
    use crate::publication::enumerate::{FORMATTING_TYPES, INLINE_MARK};

    let of_frames = [
        ("T_GRANT", frames::T_GRANT, "grant"),
        ("T_REPLACES", frames::T_REPLACES, "replaces"),
        ("T_CORRESPONDENCE", frames::T_CORRESPONDENCE, "correspondence"),
        ("T_HELD_REMOVAL", frames::T_HELD_REMOVAL, "held-removal"),
        ("T_MARKS", frames::T_MARKS, "marks"),
        ("T_FIXES", frames::T_FIXES, "fixes"),
        ("T_CONCERNS", frames::T_CONCERNS, "concerns"),
        ("T_CODE_LINK", frames::T_CODE_LINK, "code-link"),
        ("T_TESTS", frames::T_TESTS, "tests"),
        ("T_EXPLAINS", frames::T_EXPLAINS, "explains"),
        ("T_GUIDES", frames::T_GUIDES, "guides"),
        ("T_FOUND_WHILE", frames::T_FOUND_WHILE, "found-while"),
        ("T_READ_WITH", frames::T_READ_WITH, "read-with"),
        ("T_EDITION", frames::T_EDITION, "edition"),
        ("T_MAIL", frames::T_MAIL, "mail"),
        ("T_SNAPSHOT", frames::T_SNAPSHOT, "snapshot"),
        ("T_PIECE", frames::T_PIECE, "piece"),
        ("T_PATH", frames::T_PATH, "path"),
        ("T_EXECUTABLE", frames::T_EXECUTABLE, "executable"),
        ("T_SYMLINK", frames::T_SYMLINK, "symlink"),
        ("T_TREE_DESIGNATION", frames::T_TREE_DESIGNATION, "tree-designation"),
        ("T_TITLE", frames::T_TITLE, "title"),
        ("T_AUTHOR", frames::T_AUTHOR, "author"),
        ("T_STAGES_FOR", frames::T_STAGES_FOR, "stages-for"),
        ("T_WORKS_ON", frames::T_WORKS_ON, "works-on"),
        ("T_COMMENT", frames::T_COMMENT, "comment"),
        ("T_JUDGMENT", frames::T_JUDGMENT, "judgment"),
        ("T_ACCEPTED", frames::T_ACCEPTED, "accepted"),
        ("T_DECLINED", frames::T_DECLINED, "declined"),
        ("T_ASKED", frames::T_ASKED, "asked"),
        ("T_SEALED_FOR", frames::T_SEALED_FOR, "sealed-for"),
        ("T_FOR_TREE", frames::T_FOR_TREE, "for-tree"),
    ];
    let declared: Vec<&str> = include_str!("frames.rs")
        .lines()
        .filter_map(|line| line.strip_prefix("pub const T_")?.split_once(':'))
        .map(|(name, _)| name)
        .collect();
    let listed: Vec<&str> = of_frames.iter().map(|(name, ..)| &name["T_".len()..]).collect();
    assert_eq!(listed, declared, "the types frames.rs declares, in its order");

    let elsewhere = [
        ("T_ENROLL", T_ENROLL, "enroll"),
        ("T_RETIRE", T_RETIRE, "retire"),
        ("T_CLAIM", T_CLAIM, "claim"),
        ("FORMATTING_TYPES[0]", FORMATTING_TYPES[0], "heading"),
        ("FORMATTING_TYPES[1]", FORMATTING_TYPES[1], "paragraph"),
        ("FORMATTING_TYPES[2]", FORMATTING_TYPES[2], "inline"),
        ("INLINE_MARK", INLINE_MARK, "mark"),
    ];
    for (constant, spelled, name) in of_frames.into_iter().chain(elsewhere) {
        let rows: Vec<String> = skep_registry::vocabulary()
            .iter()
            .filter(|row| row.name == name)
            .map(|row| row.address.to_string())
            .collect();
        assert_eq!(rows, [spelled], "{constant} is the table's row named {name}");
    }
}

/// The most room a position of a read by identity takes is the constant's.
///
/// An `i_delivery` item is spelled as the board marshals one, a comma after
/// it: an item of one position's own, beside its address, takes 46 bytes
/// where its byte is spelled as itself and the constant's 51 where it is a
/// control byte, which JSON spells in six, and no single-byte text value,
/// `hex` item or `null` of one position takes more; a position inside a
/// stretch takes its own bytes, six at the most (the mutant that sizes a
/// read by a smaller room asks parts whose answers pass the dialer's cap).
#[test]
fn a_position_of_a_read_by_identity_takes_its_room_at_most() {
    let addr = "1.0.1.0.1.0.1.1";
    let room = |value: Value| json!({"at": addr, "value": value, "width": "1"}).to_string().len() + ",".len() - addr.len();
    assert_eq!(room(json!({"content": "h"})), 46);
    assert_eq!(room(json!({"content": char::from(1u8).to_string()})), frames::I_ITEM_ROOM, "a control byte, in six");
    assert_eq!(frames::I_ITEM_ROOM, 51);
    for byte in 0u8..0x80 {
        assert!(room(json!({"content": char::from(byte).to_string()})) <= frames::I_ITEM_ROOM, "the byte {byte:#04x}");
    }
    assert!(room(json!({"hex": "e2"})) < frames::I_ITEM_ROOM && room(Value::Null) < frames::I_ITEM_ROOM);
    // `<!-- wire: response i_delivery -->`: the example's first item, a
    // stretch of two bytes: its room and a byte a position past the first.
    let example = r#"{"as_of":9,"items":[{"at":"1.0.1.0.1.0.1.1","value":{"content":"hi"},"width":"2"},{"at":"1.0.1.0.1.0.1.3","value":{"atom":"chunk"},"width":"1"},{"at":"1.0.1.0.1.0.1.4","value":null,"width":"3"}],"resp":"i_delivery"}"#;
    let first = r#"{"at":"1.0.1.0.1.0.1.1","value":{"content":"hi"},"width":"2"},"#;
    assert!(example.contains(first) && first.len() == 46 + 1 + addr.len());
    // The answer's envelope at its widest — the largest `as_of` — and the
    // head the board sends before it stand well inside the room the constant
    // gives them, which is what the board weighs them at.
    let widest = json!({"as_of": u64::MAX, "items": [], "resp": "i_delivery"}).to_string();
    assert!(widest.len() + 512 <= frames::I_DELIVERY_ENVELOPE, "{widest}");
    // A part of the delivery budget at that room, under a short address,
    // fits the dialer's cap; under a long one it does not, so a reader sizes
    // its parts by the room.
    let budget = 1usize << 17;
    let envelope = frames::I_DELIVERY_ENVELOPE;
    assert!(budget * (frames::I_ITEM_ROOM + 13) + envelope <= crate::dial::MAX_ANSWER_BYTES);
    assert!(budget * (frames::I_ITEM_ROOM + 22) + envelope > crate::dial::MAX_ANSWER_BYTES);
}

/// A content read's longest value wanted is one number beside what it asks,
/// on both reads, and a frame without it is as it was.
#[test]
fn a_content_read_carries_the_longest_value_it_wants() {
    let by_position = frames::retrieve_v("1.0.1.0.1", 3, 5);
    let by_identity = frames::retrieve_i(&[("1.0.1.0.1.0.1.1", 2)]);
    for frame in [by_position, by_identity] {
        assert_eq!(frame.get("longest_value"), None);
        let mut marked = frames::with_longest_value(frame.clone(), 0);
        assert_eq!(marked.as_object_mut().and_then(|members| members.remove("longest_value")), Some(json!(0)));
        assert_eq!(marked, frame, "and nothing else moves");
    }
}

/// A read by identity answers one value a position, `null` in its place.
///
/// The wire's own `i_delivery` example — a stretch of two bytes, a
/// composite value and three positions the document never minted — decodes
/// to a value a position: `h`, `i`, the atom, and three `None`. A `hex`
/// stretch is a byte a position and a composite its whole bytes. An item
/// whose stretch holds another count of bytes than its width, a composite
/// wider than one position, a width of zero or none, a hex that does not
/// decode, a kind this crate does not know and an item with no `value`
/// spell no answer, and neither does a `delivery` or a rejection (the
/// mutant that reads `null` as an empty value lets a word the board never
/// minted be signed as nothing). A several-span `retrieve_v` is one spec a
/// span, in order, and one span its one spec.
#[test]
fn a_read_by_identity_decodes_one_value_a_position_and_keeps_null_in_its_place() {
    // `<!-- wire: response i_delivery -->`.
    let example: Value = serde_json::from_str(r#"{"as_of":9,"items":[{"at":"1.0.1.0.1.0.1.1","value":{"content":"hi"},"width":"2"},{"at":"1.0.1.0.1.0.1.3","value":{"atom":"chunk"},"width":"1"},{"at":"1.0.1.0.1.0.1.4","value":null,"width":"3"}],"resp":"i_delivery"}"#).unwrap();
    assert_eq!(answers::i_delivery_values(&example), Some(vec![Some(b"h".to_vec()), Some(b"i".to_vec()), Some(b"chunk".to_vec()), None, None, None]));
    let one = |value: Value, width: &str| answers::i_delivery_values(&json!({"as_of": 9, "items": [{"at": "1.0.1.0.1.0.1.1", "value": value, "width": width}], "resp": "i_delivery"}));
    assert_eq!(one(json!({"hex": "e2"}), "1"), Some(vec![Some(vec![0xe2])]));
    assert_eq!(one(json!({"hex": "e282"}), "2"), Some(vec![Some(vec![0xe2]), Some(vec![0x82])]), "a stretch that is no UTF-8: a byte a position");
    assert_eq!(one(json!({"atom": "chunk"}), "1"), Some(vec![Some(b"chunk".to_vec())]));
    assert_eq!(one(json!({"atom_hex": "00ff"}), "1"), Some(vec![Some(vec![0x00, 0xff])]));
    assert_eq!(one(json!({"atom": ""}), "1"), Some(vec![Some(Vec::new())]), "an atom of no byte is a value still");
    for (spells_none, width) in [
        (json!({"content": "hi"}), "1"),
        (json!({"content": "h"}), "2"),
        (json!({"content": ""}), "1"),
        (json!({"content": "h"}), "0"),
        (json!({"hex": "e2e2"}), "1"),
        (json!({"hex": "zz"}), "1"),
        (json!({"atom": "chunk"}), "2"),
        (Value::Null, "0"),
        (json!({"ref": "1.0.1.0.1.0.2.1"}), "1"),
    ] {
        assert_eq!(one(spells_none.clone(), width), None, "{spells_none} over {width}");
    }
    assert_eq!(answers::i_delivery_values(&json!({"as_of": 9, "items": [{"at": "1.0.1.0.1.0.1.1", "width": "1"}], "resp": "i_delivery"})), None, "an item with no value");
    assert_eq!(answers::i_delivery_values(&json!({"as_of": 9, "items": [{"at": "1.0.1.0.1.0.1.1", "value": {"content": "h"}}], "resp": "i_delivery"})), None, "an item with no width");
    assert_eq!(answers::i_delivery_values(&json!({"as_of": 9, "items": [{"content": "h"}], "resp": "delivery"})), None, "a delivery is no read by identity");
    assert_eq!(answers::i_delivery_values(&json!({"code": "withheld", "op": "retrieve_i", "resp": "rejected", "site": {"addr": "1.0.1.0.64"}})), None);
    assert_eq!(
        frames::retrieve_v_of("1.0.1.0.1.2", &[(1, 4), (10, 7)]),
        json!({"op": "retrieve_v", "specs": [{"doc": "1.0.1.0.1.2", "span": {"start": "1.1", "width": "0.4"}}, {"doc": "1.0.1.0.1.2", "span": {"start": "1.10", "width": "0.7"}}]})
    );
    assert_eq!(frames::retrieve_v("1.0.1.0.1.2", 1, 4), frames::retrieve_v_of("1.0.1.0.1.2", &[(1, 4)]), "one span, one spec");
}

/// A whole image is decoded whole, its ispans tiling the positions from 1.
///
/// The wire's own `ispans` example is one ispan of five positions; ispans come in
/// V order with the ordinal each begins at, an ispan placed twice standing
/// twice and an ispan of no address dropped; an empty document's image is the
/// empty one; an image of more ispans than one answer carries, as its pages
/// answered it, is decoded whole; and an answer that is no image, a short
/// page among them, an ispan that does not parse and positions that reach the
/// range's end are no image at all, never a part of one (the mutant that
/// reads what it can of a broken answer shifts every position past the
/// break; the one that reads a short page's ispans takes a first page for
/// the document).
#[test]
fn a_whole_image_is_decoded_whole_or_not_at_all() {
    // `<!-- wire: response ispans -->`.
    let example = whole_image(&json!({"as_of":9,"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"5"}]})).expect("an image");
    assert_eq!((example.ispans(), example.extent()), (&[ImageIspan { prefix: "1.0.1.0.1.0.1".into(), first: 1, width: 5, ordinal: 1 }][..], 5));
    let twice = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.4","width":"3"},{"i_start":"1.0.1.0.64.0.1.9","width":"0"},{"i_start":"1.0.1.0.64.0.1.9","width":"2"},{"i_start":"1.0.1.0.1.0.1.4","width":"3"}]});
    let image = whole_image(&twice).expect("an image");
    assert_eq!(
        image.ispans().iter().map(|ispan| (ispan.prefix.as_str(), ispan.first, ispan.width, ispan.ordinal)).collect::<Vec<_>>(),
        [("1.0.1.0.1.0.1", 4, 3, 1), ("1.0.1.0.64.0.1", 9, 2, 4), ("1.0.1.0.1.0.1", 4, 3, 6)]
    );
    assert_eq!(image.extent(), 8);
    assert_eq!(whole_image(&json!({"as_of":9,"resp":"ispans","ispans":[]})), Some(Image::default()), "an empty document");
    assert_eq!(Image::default().extent(), 0);
    let broken = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"2"},{"i_start":"1.0.1.0.1.0.1.x","width":"1"}]});
    assert_eq!(whole_image(&broken), None, "one ispan that does not parse");
    assert_eq!(whole_image(&json!({"code":"image_too_large","op":"image","resp":"rejected"})), None, "a rejection is no image");
    assert_eq!(whole_image(&json!({"as_of":9,"resp":"span_set","set":[]})), None);
    let many: Vec<Value> = (1..=(1u64 << 12) + 1).map(|k| json!({"i_start": format!("1.0.1.0.1.0.1.{}", 2 * k), "width": "1"})).collect();
    assert_eq!(whole_image(&json!({"resp":"ispans","ispans":many.clone()})).map(|image| image.extent()), Some((1 << 12) + 1), "past one answer's ispans, whole");
    // `<!-- wire: response image_page -->`, and a page of the budget's ispans.
    let example = json!({"as_of":9,"ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"5"}],"next":{"arranged_at":7,"at":"6","surface":"1.0.1.0.1"},"resp":"image_page"});
    assert_eq!(whole_image(&example), None, "a short page is no image");
    assert!(example["ispans"].is_array(), "though it carries `ispans` as the whole image does: its `resp` alone tells it apart");
    let page = json!({"resp":"image_page","as_of":9,"ispans":many[..1 << 12],"next":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1"}});
    assert_eq!(whole_image(&page), None, "never its first page as the whole");
    let ispan = |width: u64| json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":width.to_string()}]});
    assert_eq!(whole_image(&ispan(u64::MAX)), None, "positions that leave no position past the last");
    assert_eq!(whole_image(&ispan(u64::MAX - 1)).map(|image| image.extent()), Some(u64::MAX - 1), "the widest image: one past its last position is a position still");
}

/// Checks that only an `ack_addr` saying so reads as committing nothing.
///
/// wire.md §The response envelope: an `ack_addr` carrying `"committed":
/// false` committed nothing, and every other answer did or is no ack of this
/// kind — the member absent, `true`, an `ack` or `ack_edit` with no such
/// member, a rejection — so only the first reads as a write to note nothing
/// for (the mutant that reads the member off any answer, or reads an absent
/// one as `false`, has the hold note no write at all).
#[test]
fn an_ack_reads_as_committing_nothing_only_where_its_ack_addr_says_so() {
    let ack_addr = |extra: Value| {
        let mut v = json!({"resp": "ack_addr", "addr": "1.0.1.0.2", "at": 75});
        v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        v
    };
    assert!(acked_nothing(&ack_addr(json!({"committed": false}))), "the no-commit ack");
    assert!(!acked_nothing(&ack_addr(json!({}))), "the member absent: a commit");
    assert!(!acked_nothing(&ack_addr(json!({"committed": true}))), "the member true");
    assert!(!acked_nothing(&json!({"resp": "ack", "at": 75, "committed": false})), "an `ack` carries no such member");
    assert!(!acked_nothing(&json!({"resp": "rejected", "code": "not_owner", "committed": false})), "a refusal is no ack");
    assert_eq!(acked_at(&ack_addr(json!({"committed": false}))), Some(75), "its `at` still reads, for the caller to set aside");
}

/// wire.md §Rejections: a rejection's `site` — `addr` at `already_published`
/// (the member), `index` at `kept_place_moved` and the deposit tokens, both
/// absent where the code carries none.
#[test]
fn a_rejection_carries_its_site_where_the_code_names_one() {
    let twin = Rejection::of(&json!({"code":"already_published","disposition":"permanent","op":"publish","resp":"rejected","site":{"addr":"1.0.1.0.64.3"}})).unwrap();
    assert_eq!((twin.site().addr.as_deref(), twin.site().index, twin.code()), (Some("1.0.1.0.64.3"), None, "already_published"));
    let moved = Rejection::of(&json!({"code":"kept_place_moved","disposition":"permanent","op":"publish","resp":"rejected","site":{"index":2}})).unwrap();
    assert_eq!((moved.site().addr.as_deref(), moved.site().index), (None, Some(2)));
    let old = Rejection::of(&json!({"code":"old_refused","detail":"superseded","disposition":"permanent","op":"publish","resp":"rejected","site":{"index":0}})).unwrap();
    assert_eq!((old.key(), old.detail(), old.site().index, old.op()), ("old_refused", Some("superseded"), Some(0), Some("publish")));
    let bare = Rejection::of(&json!({"code":"signed_session_required","disposition":"permanent","op":"publish","resp":"rejected"})).unwrap();
    assert_eq!(*bare.site(), Site::default());
    // A refused delivery's two numbers, whole and in a list's entry.
    let past = json!({"code":"too_many_items","disposition":"permanent","op":"retrieve_v","resp":"rejected","site":{"budget":8_454_144,"fits":3}});
    for refused in [Rejection::of(&past).unwrap(), Rejection::of_entry(&past, "retrieve_v").unwrap()] {
        assert_eq!(*refused.site(), Site { budget: Some(8_454_144), fits: Some(3), ..Site::default() });
    }
}

/// wire.md §Rejections: a walk keys on the `detail` of the two families
/// that carry a machine token there, and on the `code` everywhere else —
/// never on a `detail` that is prose.
#[test]
fn a_rejection_keys_on_the_one_token_the_wire_dispatches_on() {
    let key = |v: Value| Rejection::of(&v).expect("a rejection").key().to_string();
    assert_eq!(key(json!({"code":"credential_refused","detail":"claim_first","disposition":"permanent","op":"delegate","resp":"rejected"})), "claim_first");
    assert_eq!(key(json!({"code":"credential_refused","detail":"attestation_invalid:signature","disposition":"permanent","op":"insert","resp":"rejected"})), "attestation_invalid:signature");
    assert_eq!(key(json!({"code":"registry_refused","detail":"registry_form","disposition":"permanent","op":"make_link","resp":"rejected"})), "registry_form");
    assert_eq!(key(json!({"code":"not_authorized","disposition":"permanent","op":"delegate","resp":"rejected"})), "not_authorized");
    assert_eq!(key(json!({"code":"malformed","detail":"unknown op 'frobnicate'","disposition":"permanent","op":"unparseable","resp":"rejected"})), "malformed");
    assert!(Rejection::of(&json!({"resp":"ack","at":3})).is_none());
}

/// A board that answers every request with one body, `200` — the death
/// signal on its head where `closed` — keeping each request it serves
/// beside the origin it was dialed at.
struct Answering {
    body: Vec<u8>,
    closed: bool,
    sent: Mutex<Vec<(Origin, Request)>>,
}

impl Answering {
    fn new(body: &str, closed: bool) -> Answering {
        Answering { body: body.as_bytes().to_vec(), closed, sent: Mutex::new(Vec::new()) }
    }
}

impl Dialer for Answering {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, crate::dial::DialError> {
        self.sent.lock().unwrap().push((origin.clone(), req.clone()));
        let headers = crate::dial::Headers(if self.closed { vec![("Skepd-Session".into(), "closed".into())] } else { Vec::new() });
        Ok(Response { status: 200, headers, body: self.body.clone() })
    }

    fn stream(
        &self,
        _origin: &Origin,
        _head: &crate::dial::RequestHead,
        _body: &mut dyn std::io::Read,
        _on_interim: &mut dyn FnMut(&crate::dial::Headers),
    ) -> Result<crate::dial::StreamedResponse, crate::dial::DialError> {
        unreachable!("no read of the board streams")
    }
}

fn origin() -> Origin {
    Origin::parse("http://127.0.0.1:8642").unwrap()
}

/// The death signal is the board's to settle: under a token it is the
/// session's answer; on a token-free read it is a fault, halted at the
/// door — never an empty set, an absent row or a missing head. One
/// dialer, shared through an `Arc`, serves every board that holds it.
#[test]
fn a_guest_read_halts_on_the_death_signal_and_a_session_reads_it() {
    let dialer = Arc::new(Answering::new(r#"{"resp":"key_set","as_of":1,"enrolled":[],"retired":[]}"#, true));
    let board = Board::new(origin(), dialer.clone());
    let token = Token::parse("9f3a6c21d4b8e07a5c1b2d4e6f708192").unwrap();
    let fault = |h: Halt| assert!(h.to_string().contains("a token-free read met the death signal"), "{h}");
    fault(board.guest(&frames::key_set("1.0.1")).unwrap_err());
    fault(board.key_set("1.0.1").unwrap_err());
    fault(board.board_term().unwrap_err());
    fault(board.op_at(None, 3, &frames::key_set("1.0.1")).unwrap_err());
    fault(board.changes_key(3).unwrap_err());
    assert_eq!(board.op(Some(&token), &frames::key_set("1.0.1")).unwrap(), Answer::Closed);
    assert_eq!(board.op_at(Some(&token), 3, &frames::key_set("1.0.1")).unwrap(), AtAnswer::Closed);
    let shared: Arc<dyn Dialer> = dialer.clone();
    fault(Board::new(origin(), shared).key_set("1.0.1").unwrap_err());
    assert_eq!(dialer.sent.lock().unwrap().len(), 8, "both boards rode the one dialer");
}

/// A board signed for another origin than it dials (AUTH-4.57 (a)'s
/// client half): every request goes to the dialed origin, and a signed
/// session body names the SIGNED one (AUTH-4.8) — its scope where the
/// session is scoped (AUTH-6.2) — while a bare body names the principal
/// alone.
#[test]
fn a_board_signing_for_another_origin_dials_its_own_and_frames_the_signed_one() {
    let signed = Origin::parse("https://board.example").unwrap();
    let dialer = Arc::new(Answering::new("{}", false));
    let board = Board::new(origin(), dialer.clone()).signing_for(signed.clone());
    assert_eq!((board.dialed(), board.signed()), (&origin(), &signed));
    let nonce = "ab".repeat(32);
    for scope in [Scope::Content, Scope::Full] {
        let _ = board.session_open(SessionBody::Signed { principal: 7, nonce: &nonce, sig_hex: "cd", scope });
    }
    let _ = board.session_open(SessionBody::Bare { principal: 0 });
    let sent = dialer.sent.lock().unwrap();
    assert!(sent.iter().all(|(dialed, req)| *dialed == origin() && req.path == "/session"), "every request dials the dialed origin");
    let body = |i: usize| serde_json::from_slice::<Value>(&sent[i].1.body).unwrap();
    assert_eq!(body(0), json!({"principal": 7, "nonce": nonce, "origin": "https://board.example", "scope": "content", "sig": "cd"}));
    assert_eq!(body(1), json!({"principal": 7, "nonce": nonce, "origin": "https://board.example", "sig": "cd"}));
    assert_eq!(body(2), json!({"principal": 0}));
}

/// A challenge is the board's nonce and TTL, never a sentinel: a body
/// missing either, or naming a TTL of zero, halts naming the member, and
/// a whole one answers the TTL as a duration.
#[test]
fn a_challenge_missing_its_nonce_or_its_ttl_is_refused_by_name() {
    let nonce = "ab".repeat(32);
    let challenge = |body: String| Board::new(origin(), Answering::new(&body, false)).challenge(7);
    let whole = challenge(format!(r#"{{"nonce":"{nonce}","principal":7,"ttl_ms":60000}}"#)).expect("a whole challenge");
    assert_eq!((whole.nonce.as_str(), whole.principal, whole.ttl), (nonce.as_str(), 7, Duration::from_secs(60)));
    for (body, member) in [
        (r#"{"principal":7,"ttl_ms":60000}"#.to_string(), "nonce"),
        (r#"{"nonce":"","principal":7,"ttl_ms":60000}"#.to_string(), "nonce"),
        (format!(r#"{{"nonce":"{nonce}","principal":7}}"#), "ttl_ms"),
        (format!(r#"{{"nonce":"{nonce}","principal":7,"ttl_ms":0}}"#), "ttl_ms"),
    ] {
        let halt = challenge(body).expect_err("no challenge");
        assert!(halt.to_string().contains(&format!("the challenge carried no {member}")), "{halt}");
        assert_eq!(halt.exit_code(), 3);
    }
}

/// A SECRET IN AN ANSWER THAT DOES NOT PARSE IS SHOWN NOWHERE (SP-15): a
/// session's answer cut short inside its token, met by the session's open, a
/// guest's read, a list read and `/health`. The fault names the answer's
/// length and the parser's line and column; no group of the token is in its
/// words or in its `Debug`.
#[test]
fn an_answer_cut_short_shows_no_part_of_a_token() {
    const GROUPS: [&str; 8] = ["9f3a", "6c21", "d4b8", "e07a", "5c1b", "2d4e", "6f70", "8192"];
    let whole = format!(r#"{{"principal":1,"session":"{}"}}"#, GROUPS.concat());
    // Cut inside the token's last group, and just past the token.
    for cut in [whole.len() - 4, whole.len() - 1] {
        let answer = &whole[..cut];
        let board = Board::new(origin(), Answering::new(answer, false));
        let asked = [
            ("the session's open", board.session_open(SessionBody::Bare { principal: 1 }).map(drop)),
            ("a guest's read", board.guest(&frames::key_set("1.0.1")).map(drop)),
            ("a list read", board.guest_list(&frames::read_link(&["1.0.1.0.1.0.2.1"])).map(drop)),
            ("`/health`", board.health().map(drop)),
        ];
        for (what, read) in asked {
            let halt = read.expect_err(what);
            assert_eq!(halt.exit_code(), 4, "{what}: {halt}");
            for shown in [halt.to_string(), format!("{halt:?}")] {
                assert!(!GROUPS.iter().any(|group| shown.contains(group)), "{what} shows the token: {shown}");
                assert!(shown.contains("the answer was not JSON (") && shown.contains(" at line 1 column ") && shown.contains(&format!("{cut} bytes")), "{what}: {shown}");
            }
        }
    }
}

/// WHAT A READ TOOK FOR ITS DEFAULT IS NO ANSWER THE WIRE GIVES (SP-14): the
/// `anchor` of an enrolled key and of a retired one, by which its grade is
/// told, a key set's `as_of`, a challenge's `principal` and a chain answer's
/// `at`. Each absent, `null` or of another type is a fault, and is never read
/// as `false`, as position 0 or as what was asked for.
#[test]
fn a_grade_a_position_or_a_principal_that_is_not_said_is_no_answer_the_wire_gives() {
    // `document` with the member at `pointer` left out, `null`, and each of
    // `others`.
    let without = |document: &Value, pointer: &str, others: &[Value]| -> Vec<Value> {
        let (parent, member) = pointer.rsplit_once('/').expect("a pointer");
        let mut left_out = document.clone();
        left_out.pointer_mut(parent).and_then(Value::as_object_mut).expect("an object").remove(member).expect("the member stands");
        let mut out = vec![left_out];
        for other in std::iter::once(&Value::Null).chain(others) {
            let mut said = document.clone();
            *said.pointer_mut(pointer).expect("the member stands") = other.clone();
            out.push(said);
        }
        out
    };
    let key = skep_signature::HybridSigner::from_seed(skep_signature::TAG_MLDSA65_ED25519, &[7; 32]).expect("tag 1").public_key().clone();
    let set = json!({
        "as_of": 9, "resp": "key_set",
        "enrolled": [{"alg": key.alg(), "key": key.to_hex(), "fingerprint": Fingerprint::of(&key).to_hex(), "anchor": true}],
        "retired": [{"fingerprint": "ab".repeat(32), "anchor": true}],
    });
    let KeySetAnswer::Set(whole) = key_set_of(&set).expect("a whole set") else { panic!("an account") };
    assert!(whole.as_of == 9 && whole.enrolled[0].anchor && whole.retired[0].anchor, "the premise");
    for (pointer, others) in [("/enrolled/0/anchor", [json!("true"), json!(1)]), ("/retired/0/anchor", [json!("true"), json!(1)]), ("/as_of", [json!("9"), json!(-1)])] {
        for said in without(&set, pointer, &others) {
            let halt = key_set_of(&said).expect_err("no key set");
            assert!(halt.exit_code() == 4 && halt.to_string().contains("not a key_set answer"), "{pointer}: {halt}");
        }
    }
    let challenge = json!({"nonce": "ab".repeat(32), "principal": 7, "ttl_ms": 60_000});
    for said in without(&challenge, "/principal", &[json!("7"), json!(-7)]) {
        let halt = Board::new(origin(), Answering::new(&said.to_string(), false)).challenge(7).expect_err("no challenge");
        assert!(halt.exit_code() == 3 && halt.to_string().contains("the challenge carried no principal"), "{said}: {halt}");
    }
    let chain = json!({"at": 5, "chain": "cd".repeat(32)});
    let at = |said: &Value| Board::new(origin(), Answering::new(&said.to_string(), false)).chain_at(5);
    assert_eq!(at(&chain).expect("a whole answer"), ChainAtAnswer::Chain { at: 5, chain: [0xcd; 32] });
    for said in without(&chain, "/at", &[json!("5"), json!(-5)]) {
        let halt = at(&said).expect_err("no chain answer");
        assert!(halt.exit_code() == 4 && halt.to_string().contains("not a chain answer"), "{said}: {halt}");
    }
}

/// D13: `H.1`'s pair is read ONCE per board and kept only once the board
/// answers one — a board with no head yet is asked again, never answered
/// absent from a cache; a head once read is never asked for again.
#[test]
fn the_board_term_is_read_once_and_never_cached_absent() {
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = asked.clone();
    let fake = fake::Fake::new(move |_| {
        let head = json!({"chain": "07".repeat(32), "position": 12, "type": "skep-head"}).to_string();
        let items = if count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 { json!([]) } else { json!([{"atom": head}]) };
        fake::json(200, json!({"as_of": 12, "items": items, "resp": "delivery"}))
    });
    let board = fake::board(&fake);
    let term = BoardTerm { log_position: 12, chain: [7; 32] };
    assert_eq!(board.board_term().unwrap(), None, "no head yet");
    assert_eq!(board.board_term().unwrap(), Some(term), "asked again: the head now stands");
    assert_eq!(board.board_term().unwrap(), Some(term), "kept");
    assert_eq!(fake.log(), ["POST /op retrieve_v", "POST /op retrieve_v"], "the third answered from the cache");
}

/// Checks that only a head record the board does not serve is no term.
///
/// A board serving no `H.1` — the head document not registered, or a
/// delivery holding no item — answers none; a record that stands and cannot
/// be read halts naming why, never read as no record (SP-14), and is read
/// again at the next call; a rejection of another code is the board's
/// refusal (the mutant that reads a damaged record as none lets a signed
/// write go out unsigned).
#[test]
fn a_head_record_present_but_unreadable_halts_and_only_an_absent_one_is_none() {
    let answer = |body: Value| {
        let fake = fake::Fake::new(move |_| fake::json(200, body.clone()));
        (fake::board(&fake), fake)
    };
    let delivery = |items: Value| json!({"as_of": 12, "items": items, "resp": "delivery"});
    let head = |record: Value| delivery(json!([{"atom": record.to_string()}]));
    for absent in [json!({"code": "doc_not_registered", "disposition": "reorder", "op": "retrieve_v", "resp": "rejected"}), delivery(json!([]))] {
        assert_eq!(answer(absent.clone()).0.board_term(), Ok(None), "{absent}");
    }
    let cells = [
        (delivery(json!([{"content": "{}"}])), "no record atom"),
        (delivery(json!([{"atom": "not json"}])), "no JSON"),
        (head(json!({"chain": "07".repeat(32), "position": 12, "type": "skep-other"})), "of another type"),
        (head(json!({"chain": "07".repeat(32), "type": "skep-head"})), "no position"),
        (head(json!({"chain": "07", "position": 12, "type": "skep-head"})), "no chain"),
        (json!({}), "no delivery"),
        (json!({"resp": "delivery"}), "no item list"),
    ];
    for (body, why) in cells {
        let (board, fake) = answer(body.clone());
        for _ in 0..2 {
            match board.board_term() {
                Err(Halt::Halt(face)) => assert!(face.state.contains("`H.1`") && face.cause.contains(why), "{body}: {face}"),
                other => panic!("{body}: {other:?}"),
            }
        }
        assert_eq!(fake.log(), ["POST /op retrieve_v", "POST /op retrieve_v"], "{body}: an error is read again");
    }
    let refused = answer(json!({"code": "out_of_bounds", "disposition": "permanent", "op": "retrieve_v", "resp": "rejected"})).0.board_term();
    assert!(matches!(&refused, Err(Halt::Refused(r)) if r.token() == "out_of_bounds"), "{refused:?}");
}

/// Checks that a board serving no head record is told apart by its claimant.
///
/// `board_head` answers `H.1`'s pair with no `/health` read where the record
/// stands; where none is served, a claimant named is the owed head, never a
/// board no one has claimed, and none named is that board; a record that
/// stands and cannot be read halts before `/health` is asked (SP-14).
#[test]
fn the_board_head_tells_an_owed_head_from_a_board_no_one_has_claimed() {
    let board_over = |items: Value, claimant: Value| {
        let fake = fake::Fake::new(move |req| match req.path.as_str() {
            "/health" => fake::json(200, json!({"auth": {"claimant": claimant.clone()}, "log_position": 12})),
            _ => fake::json(200, json!({"as_of": 12, "items": items.clone(), "resp": "delivery"})),
        });
        (fake::board(&fake), fake)
    };
    let record = json!([{"atom": json!({"chain": "07".repeat(32), "position": 12, "type": "skep-head"}).to_string()}]);
    let (board, fake) = board_over(record, json!("1.0.1"));
    assert_eq!(board.board_head(), Ok(BoardHead::Term(BoardTerm { log_position: 12, chain: [7; 32] })));
    assert_eq!(fake.log(), ["POST /op retrieve_v"], "no `/health` read where the record stands");
    let (board, fake) = board_over(json!([]), json!("1.0.1"));
    assert_eq!(board.board_head(), Ok(BoardHead::Owed { claimant: "1.0.1".into() }));
    assert_eq!(fake.log(), ["POST /op retrieve_v", "GET /health"]);
    assert_eq!(board_over(json!([]), Value::Null).0.board_head(), Ok(BoardHead::Unclaimed));
    for claimant in [json!("1.0.1"), Value::Null] {
        let (board, fake) = board_over(json!([{"atom": "not json"}]), claimant.clone());
        assert!(matches!(board.board_head(), Err(Halt::Halt(face)) if face.cause.contains("no JSON")), "{claimant}");
        assert_eq!(fake.log(), ["POST /op retrieve_v"], "{claimant}: a damaged record halts before `/health` is asked");
    }
}

/// AUTH-6.15: the `key` of the row at one position, as the feed writes it —
/// absent on a signed row, `null` where lost, `bare`, `system`, a
/// fingerprint, and anything else lost — a row at another position no
/// answer for this one, and the feed's floor an answer, never an exit.
#[test]
fn the_changes_key_reads_the_rows_own_testimony() {
    let fp = Fingerprint::parse_hex(&"ab".repeat(32)).unwrap();
    let row = |row: Value| fake::json(200, json!({"changes": [row], "head": 9}));
    let cases = [
        (row(json!({"at": 5})), ChangeKey::Signed),
        (row(json!({"at": 5, "key": null})), ChangeKey::Lost),
        (row(json!({"at": 5, "key": "bare"})), ChangeKey::Bare),
        (row(json!({"at": 5, "key": "system"})), ChangeKey::System),
        (row(json!({"at": 5, "key": fp.to_hex()})), ChangeKey::Key(fp)),
        (row(json!({"at": 5, "key": "not-a-fingerprint"})), ChangeKey::Lost),
        (row(json!({"at": 5, "key": 7})), ChangeKey::Lost),
        (row(json!({"at": 6, "key": "bare"})), ChangeKey::NoEntry),
        (fake::json(410, json!({"error": "history_reclaimed", "floor": 3})), ChangeKey::HistoryReclaimed { floor: Some(3) }),
    ];
    for (answer, expected) in cases {
        let fake = fake::Fake::new(move |_| answer.clone());
        assert_eq!(fake::board(&fake).changes_key(5).unwrap(), expected);
        assert_eq!(fake.log(), ["GET /changes?since=4&limit=1"], "{expected:?}: the one point query");
    }
}

/// wire.md §The change feed, Paging: an answer that would not move its
/// reader on is no answer the wire gives — a page whose `last` falls below
/// `since`, a page claiming `more` without passing `since`, a `fits` of
/// none or not below the limit asked — and halts as the transport's fault;
/// an empty page at `since` and a `fits` below the limit are answers.
#[test]
fn a_page_or_a_fits_that_moves_its_reader_nowhere_is_refused() {
    let page = |body: Value| {
        let fake = fake::Fake::new(move |_| fake::json(200, body.clone()));
        fake::board(&fake).changes(None, &ChangesQuery { since: 5, ..ChangesQuery::default() })
    };
    for stale in [json!({"changes": [], "last": 5, "more": true}), json!({"changes": [], "last": 4, "more": false}), json!({"changes": [], "more": true})] {
        let halt = page(stale.clone()).expect_err("a page that moves nothing");
        assert_eq!(halt.exit_code(), 4, "{stale}: {halt}");
    }
    assert_eq!(page(json!({"changes": [], "last": 5, "more": false})).unwrap(), ChangesAnswer::Page(ChangesPage { changes: Vec::new(), last: 5, more: false }));
    let fits = |fits: u64, limit: Option<u64>| {
        let fake = fake::Fake::new(move |_| fake::json(400, json!({"budget": 2097152, "detail": "the page passes its budget", "error": "malformed_changes", "fits": fits})));
        fake::board(&fake).changes(None, &ChangesQuery { since: 5, limit, ..ChangesQuery::default() })
    };
    for (n, limit) in [(256, None), (0, None), (100, Some(100)), (101, Some(100))] {
        assert_eq!(fits(n, limit).expect_err("a fits that shrinks nothing").exit_code(), 4, "fits {n} at limit {limit:?}");
    }
    assert_eq!(fits(99, Some(100)).unwrap(), ChangesAnswer::TooLarge { fits: 99 });
    assert_eq!(fits(255, None).unwrap(), ChangesAnswer::TooLarge { fits: 255 });
}

/// A page with no list of rows is no page, and no page of no change.
///
/// The member absent, `null`, no list, and a list one entry of which names no
/// position, whichever it is, are the transport's fault: read as a page of
/// none, a reader would go on as if nothing had changed. The one point query
/// takes them the same, and a body that is not JSON: it says nothing of
/// whether the row is there. A list of none is a page, and holds no such row.
#[test]
fn a_page_with_no_list_of_changes_is_no_page() {
    let answering = |body: Value| fake::board(&fake::Fake::new(move |_| fake::json(200, body.clone())));
    let page = |body: Value| answering(body).changes(None, &ChangesQuery { since: 5, ..ChangesQuery::default() });
    for changes in [None, Some(Value::Null), Some(json!("6")), Some(json!({"at": 6})), Some(json!([{"op": "insert"}, {"at": 7}])), Some(json!([{"at": 6}, "7"])), Some(json!([{"at": "6"}]))] {
        let mut body = json!({"last": 7, "more": false, "head": 9});
        if let Some(changes) = changes {
            body["changes"] = changes;
        }
        for halt in [page(body.clone()).expect_err("no page"), answering(body.clone()).changes_key(6).expect_err("no answer for the row")] {
            assert_eq!(halt.exit_code(), 4, "{body}: {halt}");
            assert!(halt.to_string().contains("`/changes`"), "{body}: {halt}");
        }
    }
    let no_json = fake::Fake::new(|_| crate::dial::Response { status: 200, headers: crate::dial::Headers::default(), body: b"<html>".to_vec() });
    assert_eq!(fake::board(&no_json).changes_key(6).expect_err("no JSON").exit_code(), 4);
    assert_eq!(page(json!({"changes": [], "last": 5, "more": false})).unwrap(), ChangesAnswer::Page(ChangesPage { changes: Vec::new(), last: 5, more: false }));
    assert_eq!(answering(json!({"changes": []})).changes_key(6).unwrap(), ChangeKey::NoEntry);
}

/// A page that does not say where it ends, or whether more stands, is no page,
/// and a `/health` that does not say the board's position is no answer.
///
/// Each member absent, `null` or of another type faults, naming the read: a
/// guessed end passes changes over, a guessed `more` calls the feed read to
/// its end, and a guessed head is position 0.
#[test]
fn an_end_a_more_or_a_head_that_is_not_said_is_no_answer_the_wire_gives() {
    let answering = |body: Value| fake::board(&fake::Fake::new(move |_| fake::json(200, body.clone())));
    let without = |body: &Value, member: &str, value: Option<Value>| {
        let mut body = body.clone();
        match value {
            Some(value) => body[member] = value,
            None => drop(body.as_object_mut().expect("an object").remove(member)),
        }
        body
    };
    let page = json!({"changes": [{"at": 6, "op": "insert"}], "last": 6, "more": false, "head": 9});
    let health = json!({"ok": true, "log_position": 9, "chain_head": "00".repeat(32), "auth": {"claimant": null, "local_trust": true}});
    assert!(matches!(answering(page.clone()).changes(None, &ChangesQuery { since: 5, ..ChangesQuery::default() }), Ok(ChangesAnswer::Page(ChangesPage { last: 6, more: false, .. }))), "the premise");
    assert_eq!(answering(health.clone()).health().expect("the premise").log_position(), 9);
    let unsaid = |right: &str| [None, Some(Value::Null), Some(json!("6")), Some(json!([])), Some(json!(-1)), Some(if right == "more" { json!(1) } else { json!(true) })];
    for member in ["last", "more"] {
        for value in unsaid(member) {
            let body = without(&page, member, value);
            let halt = answering(body.clone()).changes(None, &ChangesQuery { since: 5, ..ChangesQuery::default() }).expect_err("no page");
            assert_eq!(halt.exit_code(), 4, "{body}: {halt}");
            assert!(halt.to_string().contains("`/changes`") && halt.to_string().contains(&format!("`{member}`")), "{body}: {halt}");
        }
    }
    for value in unsaid("log_position") {
        let body = without(&health, "log_position", value);
        let halt = answering(body.clone()).health().expect_err("no answer");
        assert_eq!(halt.exit_code(), 4, "{body}: {halt}");
        assert!(halt.to_string().contains("`/health`") && halt.to_string().contains("`log_position`"), "{body}: {halt}");
    }
}

/// The walk of the feed reads page after page, to a stop or to the feed's end,
/// and never takes a page that did not answer for the end (SP-14).
#[cfg(feature = "tree")]
#[test]
fn a_walk_of_the_feed_reads_page_after_page_and_takes_no_silence_for_its_end() {
    let page = |from: u64, more: bool| json!({"changes": [{"at": from + 1, "op": "insert"}, {"at": from + 2, "op": "insert"}], "last": from + 2, "more": more, "head": 9});
    let asked = |answer: Box<dyn Fn(u64) -> Result<Value, crate::dial::DialError> + Send + Sync>| {
        let fake = fake::Fake::failing(move |req| {
            let since: u64 = req.path.split("since=").nth(1).and_then(|rest| rest.split('&').next()).and_then(|n| n.parse().ok()).expect("a `since`");
            answer(since).map(|body| fake::json(200, body))
        });
        let mut seen = Vec::new();
        let walked = fake::board(&fake).feed_after(None, &ChangesQuery { since: 1, ..ChangesQuery::default() }, |row| {
            seen.push(row["at"].as_u64().expect("a position"));
            (row["at"] == 8).then_some("stopped")
        });
        (walked, seen, fake.log().len())
    };
    let (walked, seen, pages) = asked(Box::new(move |since| Ok(page(since, since < 5))));
    assert_eq!((walked.unwrap(), seen, pages), (Walked::End { last: 7 }, vec![2, 3, 4, 5, 6, 7], 3));
    // A row of the second page stops the walk, and no third is asked for.
    let (walked, seen, pages) = asked(Box::new(move |since| Ok(page(if since == 1 { 1 } else { 6 }, true))));
    assert_eq!((walked.unwrap(), seen, pages), (Walked::Stopped("stopped"), vec![2, 3, 7, 8], 2));
    // A page with no word on whether more stands, and one that never came.
    let (walked, seen, _) = asked(Box::new(move |since| {
        let mut body = page(since, true);
        if since > 1 {
            body.as_object_mut().expect("an object").remove("more");
        }
        Ok(body)
    }));
    assert_eq!((walked.expect_err("no end").exit_code(), seen), (4, vec![2, 3]));
    let (walked, seen, _) = asked(Box::new(move |since| if since == 1 { Ok(page(1, true)) } else { Err(crate::dial::DialError::Io("the line went".to_string())) }));
    assert_eq!((walked.expect_err("no end").exit_code(), seen), (4, vec![2, 3]));
}

/// A board that says it takes uploads takes them; one that says it does not,
/// that says nothing of them, or whose word is no truth value takes none.
#[test]
fn a_board_takes_uploads_only_where_its_health_says_so() {
    let takes = |body: Value| Health { raw: Vec::new(), body }.takes_uploads();
    assert!(takes(json!({"media": {"uploads": true}})));
    for silent in [json!({"media": {"uploads": false}}), json!({"auth": {}}), json!({"media": {}}), json!({"media": {"uploads": "true"}}), json!({"media": {"uploads": 1}})] {
        assert!(!takes(silent.clone()), "{silent}");
    }
}

/// The two origin lists of `/health` are read whole or not at all.
#[test]
fn the_origins_health_lists_are_read_whole_or_not_at_all() {
    let of = |origins: Value| {
        let body = json!({"auth": {"origins": origins, "signed_origins": origins}});
        let health = Health { raw: Vec::new(), body };
        let read = |list: Option<Vec<&str>>| list.map(|list| list.into_iter().map(str::to_string).collect::<Vec<_>>());
        assert_eq!(read(health.origins()), read(health.signed_origins()), "one reader for the two");
        read(health.origins())
    };
    assert_eq!(of(json!(["http://a", "http://b"])), Some(vec!["http://a".to_string(), "http://b".to_string()]));
    assert_eq!(of(json!([])), Some(Vec::new()), "a list of none");
    for unread in [json!([1, "http://b"]), json!(["http://a", null]), json!("http://a"), Value::Null] {
        assert_eq!(of(unread.clone()), None, "{unread}");
    }
    assert_eq!((Health { raw: Vec::new(), body: json!({}) }).origins(), None, "no such member");
}

/// A signer that keeps every payload it is handed, beside the key it signs
/// with: what a composer signed, byte for byte.
#[cfg(feature = "acting")]
struct Recording {
    key: skep_signature::HybridSigner,
    signed: Mutex<Vec<Vec<u8>>>,
}

#[cfg(feature = "acting")]
impl crate::sign::Signer for Recording {
    fn public_key(&self) -> &PublicKey {
        crate::sign::Signer::public_key(&self.key)
    }

    fn sign(&self, payload: &[u8]) -> Vec<u8> {
        self.signed.lock().unwrap().push(payload.to_vec());
        crate::sign::Signer::sign(&self.key, payload)
    }
}

/// THE WELL-KNOWN CREATION's FRAME (wire.md §Namespace; §Credential
/// refusals, the creation's cell): the mailbox's frame sends `"slot": 2`
/// and no `attest`; the signed frame of a published slot — the bio's, the
/// link page's, the policy document's — sends its `slot` and an `attest`
/// whose signature is over the empty body under the op's own token, the
/// frame's `account` the session's own and its `doc` THE SLOT DOCUMENT's OWN
/// ADDRESS, `<account>.0.<slot>` — never the parent account, never another
/// slot's address, never `create_new_document`'s token — and verifies under
/// the signer's key. The composer signs no mailbox and no number no slot
/// has: each is this client's own fault, nothing composed.
#[cfg(feature = "acting")]
#[test]
fn a_published_slots_creation_frame_carries_its_slot_and_an_attest_over_the_slots_address() {
    use skep_identity::{entry_body_empty, entry_frame, ContentFreeOp, DocTerm};

    use crate::address::{parse_address, well_known_of, BIO_SLOT, LINK_PAGE_SLOT, MAILBOX_SLOT, POLICY_SLOT};
    use crate::ceremony::well_known_frame;
    use crate::sign::Signer;

    let key = Recording {
        key: skep_signature::HybridSigner::from_seed(skep_signature::TAG_MLDSA65_ED25519, &[7; 32]).expect("tag 1"),
        signed: Mutex::new(Vec::new()),
    };
    let term = BoardTerm { log_position: 12, chain: [7; 32] };
    let alg = key.public_key().alg().to_string();
    assert_eq!(frames::create_mailbox("1.0.1", None)["slot"], MAILBOX_SLOT, "the mailbox's frame names its slot");
    assert!(frames::create_mailbox("1.0.1", None).get("attest").is_none(), "and carries no attest");

    // The session's own account, and an account it names beside its own.
    for (own, account) in [("1.0.1", "1.0.1"), ("1.0.1", "1.0.1.2")] {
        let spelled = |doc: &str, op: ContentFreeOp| {
            let (own, doc) = (parse_address(own).unwrap(), parse_address(doc).unwrap());
            entry_frame(&alg, term, &own, DocTerm::One(&doc), &entry_body_empty(op))
        };
        for slot in [BIO_SLOT, LINK_PAGE_SLOT, POLICY_SLOT] {
            let frame = well_known_frame(term, own, account, slot, &key, Some("w-1")).expect("a published slot's frame");
            assert_eq!((frame["op"].as_str(), frame["account"].as_str(), frame["slot"].as_u64(), frame["id"].as_str()), (Some("create_well_known_document"), Some(account), Some(slot), Some("w-1")));
            assert_eq!(frame.as_object().map(|members| members.len()), Some(5), "the op, the account, the slot, the id and the attest: {frame}");
            let signed = std::mem::take(&mut *key.signed.lock().unwrap());
            let document = well_known_of(account, slot);
            assert_eq!(signed, [spelled(&document, ContentFreeOp::CreateWellKnownDocument)], "slot {slot} of {account}: signed over {document}");
            assert_ne!(signed[0], spelled(account, ContentFreeOp::CreateWellKnownDocument), "slot {slot}: never the parent account");
            assert_ne!(signed[0], spelled(&document, ContentFreeOp::CreateNewDocument), "slot {slot}: never `create_new_document`'s token");
            // The member is the wire's: the key's token, and a signature
            // that verifies over those bytes and over no other slot's.
            assert_eq!(frame["attest"]["alg"], alg.as_str());
            let sig = crate::hex::decode(frame["attest"]["sig"].as_str().expect("the signature's hex")).expect("hex");
            assert_eq!(skep_signature::verify(key.tag(), key.public_key(), &signed[0], &sig), Ok(()), "slot {slot}: the attest verifies over the slot's frame");
            for other in [BIO_SLOT, LINK_PAGE_SLOT, POLICY_SLOT].into_iter().filter(|other| *other != slot) {
                let elsewhere = spelled(&well_known_of(account, other), ContentFreeOp::CreateWellKnownDocument);
                assert!(skep_signature::verify(key.tag(), key.public_key(), &elsewhere, &sig).is_err(), "a frame signed for slot {slot} verifies at slot {other}");
            }
        }
    }
    for refused in [MAILBOX_SLOT, 1, 6, 63, 64] {
        assert!(well_known_frame(term, "1.0.1", "1.0.1", refused, &key, None).is_err(), "document {refused} is no published well-known slot");
    }
    assert!(well_known_frame(term, "1.x", "1.0.1", POLICY_SLOT, &key, None).is_err(), "an account that is no address");
    assert!(key.signed.lock().unwrap().is_empty(), "a frame not composed signs nothing");
}

/// The pages a paged read sends, as [`answers::paging::Paged`] logs them.
fn pages(board: &answers::paging::Paged) -> Vec<answers::paging::Served> {
    board.served()
}

/// A long image is read whole, a page a frame and no frame more: a
/// document of R ispans is ⌈R ÷ 4,096⌉ frames, each beginning where the page
/// before it ended and asking the rest of the span, none of a halved width;
/// the pages' ispans stand in order in one `ispans` answer, whose `as_of` is
/// the first page's; and an image within one answer is one frame, its
/// answer the board's own.
#[test]
fn a_paged_image_is_one_frame_a_page_and_answers_every_ispan() {
    for (ispans, frames) in [(5_000u64, 2usize), (12_289, 4), (4_096, 1), (3, 1)] {
        let board = answers::paging::Paged::of("1.0.1.0.64", ispans);
        let first = frames::image(&board.doc, 1, ispans);
        let answer = paged_image(&first, |frame, at| Ok::<_, ()>(board.answer(frame, at))).expect("answered");
        assert_eq!((answer["resp"].as_str(), answer["as_of"].as_u64()), (Some("ispans"), Some(100)), "{ispans} ispans: the first page's position");
        assert_eq!(answer["ispans"].as_array().expect("ispans"), &board.wire_ispans(), "{ispans} ispans, every one");
        let image = whole_image(&answer).expect("a whole image");
        assert_eq!((image.ispans().len() as u64, image.extent()), (ispans, ispans));
        let expected: Vec<answers::paging::Served> = (0..frames as u64).map(|page| (None, 1 + page * 4_096, ispans - page * 4_096, page > 0)).collect();
        assert_eq!(pages(&board), expected, "{ispans} ispans: ⌈R ÷ 4,096⌉ frames, each the rest of the span");
    }
    // Under `own`, and from inside the document: the frame's other members
    // ride every page.
    let board = answers::paging::Paged::of("1.0.1.0.64", 9_000);
    let first = frames::image_own(&board.doc, 501, 8_500);
    let mut sent = Vec::new();
    let answer = paged_image(&first, |frame, at| {
        sent.push(frame.clone());
        Ok::<_, ()>(board.answer(frame, at))
    })
    .expect("answered");
    assert_eq!(answer["ispans"].as_array().map(Vec::len), Some(8_500));
    assert!(sent.len() == 3 && sent.iter().all(|frame| frame["own"] == true && frame["d"] == "1.0.1.0.64"), "{sent:?}");
    assert_eq!(pages(&board), [(None, 501, 8_500, false), (None, 4_597, 4_404, true), (None, 8_693, 308, true)]);
}

/// A reader refused `page_moved` begins again from its first page and
/// answers the new state whole; past [`PAGE_RESTARTS`] restarts it reads
/// every page as of its last first page's position, and answers that state
/// whole — the restarts counted, and the frames sent at a position.
#[test]
fn a_moved_page_begins_the_read_again_and_past_the_bound_reads_at_one_position() {
    let read = |board: &answers::paging::Paged| {
        let first = frames::image(&board.doc, 1, 5_000);
        paged_image(&first, |frame, at| Ok::<_, ()>(board.answer(frame, at))).expect("answered")
    };
    let (page, rest) = ((None, 1, 5_000, false), (None, 4_097, 904, true));
    // Moved once: one restart, the second reading answered at the head.
    let once = answers::paging::Paged::of("1.0.1.0.64", 5_000).moving(1);
    let answer = read(&once);
    assert_eq!(pages(&once), [page, rest, page, rest], "begun again from its first page");
    assert_eq!(answer["ispans"].as_array().map(Vec::len), Some(5_000), "the new state, whole");
    assert_eq!(answer["as_of"].as_u64(), Some(102), "its own first page's position");
    // Moved at every reading the bound allows: still read at the head.
    let bound = answers::paging::Paged::of("1.0.1.0.64", 5_000).moving(PAGE_RESTARTS);
    let answer = read(&bound);
    let restarts = pages(&bound).iter().filter(|served| !served.3).count() as u32 - 1;
    assert_eq!(restarts, PAGE_RESTARTS, "as many restarts as the bound, none at a position");
    assert!(pages(&bound).iter().all(|served| served.0.is_none()) && answer["ispans"].as_array().map(Vec::len) == Some(5_000));
    // Moved once more: no further restart; every page at the position the
    // last first page stood at.
    let past = answers::paging::Paged::of("1.0.1.0.64", 5_000).moving(PAGE_RESTARTS + 1);
    let answer = read(&past);
    let served = pages(&past);
    let at_head = served.iter().filter(|served| served.0.is_none()).count() as u32;
    assert_eq!(at_head, 2 * (PAGE_RESTARTS + 1), "the first reading and the bound's restarts, each refused at its second page");
    let stood = 100 + u64::from(2 * PAGE_RESTARTS);
    assert_eq!(served[at_head as usize..], [(Some(stood), 1, 5_000, false), (Some(stood), 4_097, 904, true)], "then every page at the last first page's position");
    assert_eq!((answer["ispans"].as_array().map(Vec::len), answer["as_of"].as_u64()), (Some(5_000), Some(stood)), "that state, whole");
}

/// A page that is not the wire's ends the read with no image: one of no
/// ispan, one past the budget, a go-on that does not advance, and a
/// continuation answered another shape are each the document a reader
/// decodes as no image, and a refusal other than `page_moved` is the
/// board's as it answered. A `page_moved` no restart cures, and one met at
/// a position, is that refusal.
#[test]
fn a_page_that_is_not_the_wires_is_no_image() {
    let ispan = |k: u64| json!({"i_start": format!("1.0.1.0.64.0.1.{}", 2 * k), "width": "1"});
    let page = |ispans: u64, at: &str| json!({"resp": "image_page", "as_of": 9, "ispans": (1..=ispans).map(ispan).collect::<Vec<_>>(), "next": {"arranged_at": 7, "at": at, "surface": "1.0.1.0.64"}});
    let first = frames::image("1.0.1.0.64", 1, 9_000);
    let unread = |answers: Vec<Value>| {
        let mut answers = answers.into_iter();
        let answer = paged_image(&first, |_, _| Ok::<_, ()>(answers.next().expect("a frame no answer was scripted for"))).expect("answered");
        assert_eq!(whole_image(&answer), None, "no image: {}", &answer.to_string()[..answer.to_string().len().min(120)]);
        answer
    };
    unread(vec![page(0, "1")]);
    unread(vec![page(4_097, "4098")]);
    unread(vec![page(4_096, "1")]);
    unread(vec![page(4_096, "9001")]);
    unread(vec![page(4_096, "4097"), json!({"resp": "span_set", "as_of": 9, "set": []})]);
    let withheld = json!({"resp": "rejected", "code": "withheld", "disposition": "reorder", "op": "image", "site": {"addr": "1.0.1.0.64"}});
    assert_eq!(unread(vec![page(4_096, "4097"), withheld.clone()]), withheld, "the board's refusal, as it answered");
    assert_eq!(unread(vec![withheld.clone()]), withheld);
    // A frame of two spans is no page this reader continues.
    let two = json!({"op": "image", "d": "1.0.1.0.64", "region": [{"start": "1.1", "width": "0.5"}, {"start": "1.9", "width": "0.5"}]});
    assert_eq!(frames::image_continued(&two, &page(4_096, "3")["next"]), None);
    // `page_moved` where the first page named no position: no position to
    // read at, so the refusal stands; and at the position, the same.
    let moved = json!({"resp": "rejected", "code": "page_moved", "disposition": "permanent", "op": "image", "site": {"addr": "1.0.1.0.64"}});
    let mut unplaced = page(4_096, "4097");
    unplaced.as_object_mut().expect("a page").remove("as_of");
    let mut sent = 0;
    let answer = paged_image(&first, |frame, at| {
        sent += 1;
        assert_eq!(at, None, "no position to read at");
        Ok::<_, ()>(if frame["cur"].is_null() { unplaced.clone() } else { moved.clone() })
    })
    .expect("answered");
    assert_eq!((answer, sent), (moved.clone(), 2 * (PAGE_RESTARTS + 1)));
    let answer = paged_image(&first, |frame, _| Ok::<_, ()>(if frame["cur"].is_null() { page(4_096, "4097") } else { moved.clone() })).expect("answered");
    assert_eq!(answer, moved, "refused at the position too: the board's refusal");
}

/// One pair of a `compare` answer over two documents' content.
fn compared(u1: u64, u2: u64, width: u64) -> Value {
    json!({"d1": "1.0.1.0.1", "d2": "1.0.1.0.64", "u1": {"ordinal": u1.to_string(), "subspace": "1"}, "u2": {"ordinal": u2.to_string(), "subspace": "1"}, "width": width.to_string()})
}

/// A short page of a `compare`: its pairs, and the places its go-on names.
fn compare_page(pairs: Vec<Value>, rho1_at: u64, rho2_at: u64) -> Value {
    let go_on = |at: u64, surface: &str| json!({"arranged_at": 7, "at": at.to_string(), "surface": surface});
    json!({"resp": "compare_page", "as_of": 9, "pairs": pairs, "next": {"rho1": go_on(rho1_at, "1.0.1.0.1"), "rho2": go_on(rho2_at, "1.0.1.0.64")}})
}

/// A `compare` past the board's operand budget is read whole, a frame a
/// page: every continuation is the first frame — both operands as first
/// sent — with the page before's go-on beside it as `cur`, whole; the
/// pages' pairs stand in one `compare` document in the report's one order,
/// by `d1`, `u1`, `d2`, `u2` and then `width`, so two pairs of one pair of
/// feet that came on two pages either way round are listed narrower first;
/// its `as_of` is the first page's. A compare within one page is one frame,
/// its answer the board's own, and `compare_pairs` reads no short page.
#[test]
fn a_paged_compare_is_one_frame_a_page_and_answers_the_report_in_its_order() {
    let first = frames::compare(&[frames::region("1.0.1.0.1", 1, 9_000)], &[frames::region("1.0.1.0.64", 1, 9_000)]);
    // wire.md's own page, `<!-- wire: response compare_page -->`: no report.
    let example = json!({"as_of":9,"next":{"rho1":{"arranged_at":7,"at":"1","surface":"1.0.1.0.1"},"rho2":{"arranged_at":8,"at":"4097","surface":"1.0.1.0.64"}},"pairs":[{"d1":"1.0.1.0.1","d2":"1.0.1.0.64","u1":{"ordinal":"1","subspace":"1"},"u2":{"ordinal":"3","subspace":"1"},"width":"5"}],"resp":"compare_page"});
    assert_eq!(answers::compare_pairs(&example), None, "a short page is no report");
    for wide_first in [true, false] {
        // Two pairs of one pair of feet, three wide and two, on two pages.
        let (early, late) = if wide_first { (3, 2) } else { (2, 3) };
        let pages = [
            compare_page(vec![compared(40, 1, 1), compared(7, 7, early)], 1, 4_097),
            compare_page(vec![compared(7, 7, late), compared(9, 2, 4)], 4_097, 1),
            compare_page(Vec::new(), 4_097, 4_097),
            json!({"resp": "compare", "as_of": 12, "pairs": [compared(5, 90, 1)]}),
        ];
        let mut sent: Vec<Value> = Vec::new();
        let answer = paged_compare(&first, |frame, at| {
            assert_eq!(at, None, "read at the head");
            sent.push(frame.clone());
            Ok::<_, ()>(pages[sent.len() - 1].clone())
        })
        .expect("answered");
        let listed = json!([compared(5, 90, 1), compared(7, 7, 2), compared(7, 7, 3), compared(9, 2, 4), compared(40, 1, 1)]);
        assert_eq!(answer, json!({"resp": "compare", "as_of": 9, "pairs": listed}), "wide first {wide_first}: the report's order, the first page's position");
        assert_eq!(answers::compare_pairs(&answer).map(|pairs| pairs.len()), Some(5));
        assert_eq!(sent.len(), 4, "a frame a page");
        assert_eq!(sent[0], first);
        for (k, frame) in sent.iter().enumerate().skip(1) {
            assert_eq!(*frame, frames::compare_continued(&first, &pages[k - 1]["next"]), "frame {k}: the first frame, and the go-on whole");
            assert_eq!((&frame["rho1"], &frame["rho2"]), (&first["rho1"], &first["rho2"]));
        }
    }
    // Within one page: one frame, the board's own answer.
    let whole = json!({"resp": "compare", "as_of": 9, "pairs": [compared(2, 2, 1), compared(1, 1, 1)]});
    let mut sent = 0;
    let answer = paged_compare(&first, |_, _| {
        sent += 1;
        Ok::<_, ()>(whole.clone())
    })
    .expect("answered");
    assert_eq!((answer, sent), (whole, 1));
}

/// A `compare` refused `page_moved` begins again from its first frame, at
/// most [`PAGE_RESTARTS`] times; past them every frame is read as of the
/// last first page's position, where no state moves. A page that is not
/// the wire's — a go-on that does not advance, one naming no place, a
/// continuation answered another shape — ends the read with that page's
/// document, which no reader takes for a report; and a refusal other than
/// `page_moved` is the board's as it answered.
#[test]
fn a_moved_compare_begins_again_and_a_page_that_is_not_the_wires_is_no_report() {
    let first = frames::compare(&[frames::region("1.0.1.0.1", 1, 9_000)], &[frames::region("1.0.1.0.64", 1, 9_000)]);
    let moved = json!({"resp": "rejected", "code": "page_moved", "disposition": "permanent", "op": "compare", "site": {"addr": "1.0.1.0.64"}});
    let last = json!({"resp": "compare", "as_of": 9, "pairs": [compared(2, 2, 1)]});
    // The board moves under the first `moves` readings' second frames.
    let read = |moves: u32| {
        let (mut readings, mut sent) = (0u32, Vec::new());
        let answer = paged_compare(&first, |frame, at| {
            sent.push((at, !frame["cur"].is_null()));
            Ok::<_, ()>(if frame["cur"].is_null() {
                readings += 1;
                let mut page = compare_page(vec![compared(1, 1, 1)], 1, 4_097);
                page["as_of"] = json!(100 + readings);
                page
            } else if at.is_none() && readings <= moves {
                moved.clone()
            } else {
                last.clone()
            })
        })
        .expect("answered");
        (answer, sent)
    };
    let (answer, sent) = read(1);
    assert_eq!(sent, [(None, false), (None, true), (None, false), (None, true)], "begun again from its first frame");
    assert_eq!(answer, json!({"resp": "compare", "as_of": 102, "pairs": [compared(1, 1, 1), compared(2, 2, 1)]}), "the new state, whole");
    let (_, sent) = read(PAGE_RESTARTS);
    assert!(sent.iter().all(|(at, _)| at.is_none()) && sent.len() as u32 == 2 * (PAGE_RESTARTS + 1), "as many restarts as the bound, none at a position: {sent:?}");
    let (answer, sent) = read(PAGE_RESTARTS + 1);
    let stood = u64::from(100 + PAGE_RESTARTS + 1);
    assert_eq!(sent[sent.len() - 2..], [(Some(stood), false), (Some(stood), true)], "then every frame at the last first page's position");
    assert_eq!(sent.iter().filter(|(at, _)| at.is_none()).count() as u32, 2 * (PAGE_RESTARTS + 1));
    assert_eq!(answers::compare_pairs(&answer).map(|pairs| pairs.len()), Some(2));

    // Pages that are not the wire's: no report.
    let unread = |answers: Vec<Value>| {
        let mut answers = answers.into_iter();
        let answer = paged_compare(&first, |_, _| Ok::<_, ()>(answers.next().expect("a frame no answer was scripted for"))).expect("answered");
        assert_eq!(answers::compare_pairs(&answer), None, "no report: {answer}");
        answer
    };
    unread(vec![compare_page(vec![compared(1, 1, 1)], 1, 1)]);
    unread(vec![compare_page(vec![compared(1, 1, 1)], 1, 4_097), compare_page(Vec::new(), 1, 4_097)]);
    unread(vec![compare_page(vec![compared(1, 1, 1)], 4_097, 1), compare_page(Vec::new(), 1, 4_097)]);
    let mut placeless = compare_page(vec![compared(1, 1, 1)], 1, 4_097);
    placeless["next"]["rho2"]["at"] = json!("04097");
    unread(vec![placeless]);
    unread(vec![compare_page(vec![compared(1, 1, 1)], 1, 4_097), json!({"resp": "span_set", "as_of": 9, "set": []})]);
    // A pair that does not parse ends the read at its own page: a short
    // page's, with no frame after it; and the last page's, which is then a
    // document no reader decodes — never the pages before it read whole,
    // and never that page read for the report.
    for member in ["width", "d1"] {
        let mut unparsed = compare_page(vec![compared(1, 1, 1)], 1, 4_097);
        unparsed["pairs"][0][member] = json!("x");
        assert_eq!(unread(vec![unparsed.clone()]), unparsed, "{member}: the short page itself");
        let mut last_unparsed = last.clone();
        last_unparsed["pairs"][0][member] = json!("x");
        assert_eq!(unread(vec![compare_page(vec![compared(1, 1, 1)], 1, 4_097), last_unparsed.clone()]), last_unparsed, "{member}: the last page itself");
    }
    let withheld = json!({"resp": "rejected", "code": "withheld", "disposition": "reorder", "op": "compare", "site": {"addr": "1.0.1.0.64"}});
    assert_eq!(unread(vec![compare_page(vec![compared(1, 1, 1)], 1, 4_097), withheld.clone()]), withheld, "the board's refusal, as it answered");
    assert_eq!(unread(vec![withheld.clone()]), withheld);
}

/// The continuation frame is the page's own with its span cut to the rest
/// and the go-on beside it, whole.
#[test]
fn a_continuation_is_the_rest_of_the_span_and_the_go_on_whole() {
    let next = json!({"arranged_at": 7, "at": "4097", "surface": "1.0.1.0.1.3"});
    assert_eq!(
        frames::image_continued(&frames::image("1.0.1.0.1", 1, 5_000), &next).expect("a continuation").to_string(),
        r#"{"cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1.3"},"d":"1.0.1.0.1","op":"image","region":[{"start":"1.4097","width":"0.904"}]}"#
    );
    let whole = frames::image_own("1.0.1.0.1", 1, u64::MAX);
    let continued = frames::image_continued(&whole, &next).expect("a continuation");
    assert_eq!((continued["own"].as_bool(), continued["region"][0]["width"].as_str()), (Some(true), Some(format!("0.{}", u64::MAX - 4_096).as_str())));
    for at in ["1", "0", "5001", "6000", "x", "04097"] {
        let next = json!({"arranged_at": 7, "at": at, "surface": "1.0.1.0.1"});
        assert_eq!(frames::image_continued(&frames::image("1.0.1.0.1", 1, 5_000), &next), None, "{at}: no ordinal inside the span past its start");
    }
}

/// The read over a board's own dials answers as `op` does: the whole image,
/// the death signal at whichever page it rode, and at a position the
/// board's refusal of it under its own name.
#[test]
fn the_whole_image_read_answers_as_op_does_and_names_a_positions_refusal() {
    let paged = Arc::new(answers::paging::Paged::of("1.0.1.0.64", 5_000));
    let at_of = |req: &crate::dial::Request| (req.path == "/op-at").then(|| serde_json::from_slice::<Value>(&req.body).expect("json")["at"].as_u64().expect("at"));
    let serving = paged.clone();
    let fake = fake::Fake::new(move |req| fake::json(200, serving.answer(&fake::frame(req), at_of(req))));
    let token = Token::parse(&"ab".repeat(16)).expect("a token");
    let first = frames::image("1.0.1.0.64", 1, 5_000);
    let Answer::Document(v) = whole_image_read(&fake::board(&fake), Some(&token), &first).expect("answered") else { panic!("a document") };
    assert_eq!(whole_image(&v).map(|image| image.extent()), Some(5_000));
    assert_eq!(fake.log(), ["POST /op image", "POST /op image"]);
    // The death signal on the second page.
    let serving = paged.clone();
    let dying = fake::Fake::new(move |req| if fake::frame(req)["cur"].is_null() { fake::json(200, serving.answer(&fake::frame(req), None)) } else { fake::closed() });
    assert_eq!(whole_image_read(&fake::board(&dying), Some(&token), &first).expect("answered"), Answer::Closed);
    // Moved past the bound, and the position busy: the board's own name.
    let moving = Arc::new(answers::paging::Paged::of("1.0.1.0.64", 5_000).moving(u32::MAX));
    let busy = fake::Fake::new(move |req| if req.path == "/op-at" { fake::json(503, json!({"error": "history_busy"})) } else { fake::json(200, moving.answer(&fake::frame(req), None)) });
    let Err(Halt::Refused(refused)) = whole_image_read(&fake::board(&busy), Some(&token), &first) else { panic!("the position's refusal") };
    assert_eq!((refused.status, refused.code.as_str(), &refused.body), (503, "history_busy", &json!({"error": "history_busy"})));
    assert_eq!(busy.log().iter().filter(|line| line.starts_with("POST /op-at")).count(), 1, "one frame at the position, refused");
}

/// The price read's frame and its answer (wire.md §Arrangement and §The
/// response envelope, `publish_cost`).
///
/// The frame is the `publish` frame under the read's own name, its `id` and
/// its `attest` left out and every other member as it stood, so what is
/// priced is what is sent. The answer is decoded by its ten figures — the
/// seven the board counted and the five budgets, the wire's own example
/// among them — and its reads are the one sum it leaves
/// to its reader, `homes × entries + rewindow + fence + by_reference`,
/// saturating. A
/// document that is no `publish_cost` answer, one lacking a figure, and one
/// whose figure is no non-negative integer are no answer at all (the mutant
/// that reads a missing figure as zero prices an unanswered request at
/// nothing, which admits it).
#[test]
fn the_price_read_carries_the_publications_members_and_its_answer_is_twelve_figures() {
    let ispans = json!([{"i_start": "1.0.1.0.69.0.1.1", "origin": "1.0.1.0.69", "width": "3"}]);
    let publication = json!({"attest": {"sig": "00"}, "base": "1.0.1.0.1.2", "base_extent": "3", "doc": "1.0.1.0.1", "draft": "1.0.1.0.69", "id": "k", "op": "publish", "places": [{"ordinal": "1", "subspace": "1"}], "ispans": ispans, "supersede": ["1.0.1.0.1.2.1"]});
    assert_eq!(
        frames::publish_cost(publication),
        json!({"base": "1.0.1.0.1.2", "base_extent": "3", "doc": "1.0.1.0.1", "draft": "1.0.1.0.69", "op": "publish_cost", "places": [{"ordinal": "1", "subspace": "1"}], "ispans": ispans, "supersede": ["1.0.1.0.1.2.1"]})
    );
    // `<!-- wire: response publish_cost -->`.
    let example = json!({"as_of":9,"by_reference":2554,"byte_budget":67108864,"entries":4,"entry_budget":65536,"fence":1613,"homes":3,"position_budget":1048576,"read_budget":708608,"resp":"publish_cost","rewindow":150261,"staged_bytes":2471033,"unit_budget":131072,"units":1613});
    let cost = answers::publish_cost(&example).expect("a price");
    assert_eq!(
        cost,
        answers::PublishCost { homes: 3, entries: 4, rewindow: 150_261, fence: 1_613, by_reference: 2_554, staged_bytes: 2_471_033, units: 1_613, read_budget: 708_608, entry_budget: 65_536, byte_budget: 67_108_864, unit_budget: 131_072, position_budget: 1_048_576 }
    );
    assert_eq!(cost.reads(), 3 * 4 + 150_261 + 1_613 + 2_554, "the home term beside the three the board counted whole");
    assert_eq!((cost.entry_reads(), answers::PublishCost { homes: u64::MAX, entries: 2, ..cost }.entry_reads()), (3 * 4, u64::MAX), "the home term alone, which the entries' budget holds, saturating as the sum does");
    assert_eq!(cost.reads() - answers::PublishCost { by_reference: 0, ..cost }.reads(), 2_554, "the ispans placed by reference are in the sum");
    assert_eq!(answers::PublishCost { homes: u64::MAX, entries: 2, ..cost }.reads(), u64::MAX, "a sum past the integer saturates, never wraps");
    for figure in ["homes", "entries", "rewindow", "fence", "by_reference", "staged_bytes", "units", "read_budget", "entry_budget", "byte_budget", "unit_budget", "position_budget"] {
        let mut lacking = example.clone();
        lacking.as_object_mut().expect("an object").remove(figure);
        assert_eq!(answers::publish_cost(&lacking), None, "no {figure}: no price");
        let mut signed = example.clone();
        signed[figure] = json!(-1);
        assert_eq!(answers::publish_cost(&signed), None, "a negative {figure}");
        let mut spelled = example.clone();
        spelled[figure] = json!("7");
        assert_eq!(answers::publish_cost(&spelled), None, "{figure} as a string");
    }
    assert_eq!(answers::publish_cost(&json!({"code": "withheld", "disposition": "permanent", "op": "publish_cost", "resp": "rejected", "site": {"addr": "1.0.1.0.69"}})), None, "a rejection is no price");
    let mut other = example.clone();
    other["resp"] = json!("count");
    assert_eq!(answers::publish_cost(&other), None, "another answer's shape");
}

// ── the readers of many addresses ────────────────────────────────────────

/// A scripted board of links and documents for the list readers: every
/// link address ending in an odd ordinal stands, with its ordinal as its
/// `at`, and every other is absent; every document but [`Listed::HIDDEN`]
/// answers its metadata, that one `withheld` in its place. A list of more
/// than `budget` addresses is refused `too_many_items`, one of more than
/// `cap` is an answer the dialer refuses, and `refusal` refuses every
/// list of more than one under another code. Each list's addresses are
/// kept, in the order asked.
struct Listed {
    budget: usize,
    cap: usize,
    refusal: Option<&'static str>,
    asked: Mutex<Vec<Vec<String>>>,
}

impl Listed {
    const HIDDEN: &'static str = "1.0.1.0.99";

    fn new(budget: usize, cap: usize) -> Listed {
        Listed { budget, cap, refusal: None, asked: Mutex::new(Vec::new()) }
    }

    fn link(n: usize) -> String {
        format!("1.0.1.0.64.0.2.{n}")
    }

    fn entry(address: &str) -> Value {
        let ordinal: u64 = address.rsplit('.').next().and_then(|n| n.parse().ok()).expect("an ordinal");
        match ordinal % 2 {
            1 => json!({"at": ordinal, "link": {"slots": [frames::unit_span(&format!("1.0.1.0.64.0.1.{ordinal}")), [], frames::unit_span(T_SUPERSEDES)]}, "retracted_at": null, "time": null, "time_from": null}),
            _ => json!({"at": null, "link": null, "retracted_at": null, "time": null, "time_from": null}),
        }
    }

    fn doc(address: &str) -> Value {
        match address {
            Listed::HIDDEN => json!({"code": "withheld", "disposition": "permanent", "site": {"addr": address}}),
            _ => json!({"doc": address, "published": true, "owner": "1.0.1", "head": format!("{address}.3"), "at": 7}),
        }
    }

    /// Answers one frame as a document, or the dialer's refusal.
    fn read(&self, frame: &Value) -> Result<Value, &'static str> {
        let (member, resp, entry): (&str, &str, fn(&str) -> Value) = match frame["op"].as_str() {
            Some("read_link") => ("links", "link_value", Listed::entry),
            _ => ("docs", "doc_metadata", Listed::doc),
        };
        let list: Vec<String> = frame[member].as_array().expect("a list").iter().map(|a| a.as_str().expect("an address").to_string()).collect();
        self.asked.lock().unwrap().push(list.clone());
        if list.len() > self.cap {
            return Err("too large");
        }
        if let Some(code) = self.refusal.filter(|_| list.len() > 1) {
            return Ok(json!({"resp": "rejected", "code": code, "disposition": "permanent", "op": frame["op"]}));
        }
        if list.len() > self.budget {
            return Ok(json!({"resp": "rejected", "code": "too_many_items", "disposition": "permanent", "op": frame["op"]}));
        }
        let mut answer = json!({"resp": resp, "as_of": 9});
        answer[member] = list.iter().map(|a| entry(a)).collect();
        Ok(answer)
    }

    fn lengths(&self) -> Vec<usize> {
        self.asked.lock().unwrap().iter().map(Vec::len).collect()
    }
}

/// Checks that a read of many links answers, for each address, what a list
/// of that one address answers: the values in the addresses' order, an
/// absent link `None` in its own place, an address named twice read twice,
/// a wire list's worth a request; and that the answer is the same whether
/// the reader is handed each answer parsed whole or with its entries left
/// as bytes.
#[test]
fn a_read_of_many_links_answers_each_address_what_a_list_of_one_answers() {
    let too_large = |fault: &&'static str| *fault == "too large";
    let addresses: Vec<String> = [1, 2, 3, 1, 6, 5].into_iter().map(Listed::link).collect();
    let board = Listed::new(usize::MAX, usize::MAX);
    let values = link_values(&addresses, |frame| board.read(frame), too_large).expect("read");
    assert_eq!(board.lengths(), [6], "one list");
    assert_eq!(values.iter().map(|v| v.as_ref().and_then(|v| v.at)).collect::<Vec<_>>(), [Some(1), None, Some(3), Some(1), None, Some(5)], "in order, the absent in their places, the address named twice read twice");
    for (address, value) in addresses.iter().zip(&values) {
        let one = link_values(std::slice::from_ref(address), |frame| board.read(frame), too_large).expect("read");
        assert_eq!(one, [value.clone()], "{address}: the list's entry is the read of the one address");
        let alone = board.read(&frames::read_link(&[address])).unwrap();
        assert_eq!(sole_entry(&alone).and_then(link_value), Some(value.clone()), "{address}: as a list of one decodes");
    }
    // Entries left as bytes, each parsed when it is read: the same answer.
    let lean = link_values(&addresses, |frame| board.read(frame).map(|v| ListAnswer::of(v.to_string().into_bytes()).expect("a list")), too_large);
    assert_eq!(lean, Ok(values));
    // A wire list's worth a request.
    for (n, lists) in [(1usize, vec![1]), (100, vec![100]), (1_613, vec![1_613]), (4_097, vec![4_096, 1])] {
        let board = Listed::new(usize::MAX, usize::MAX);
        let many: Vec<String> = (1..=n).map(Listed::link).collect();
        let values = link_values(&many, |frame| board.read(frame), too_large).expect("read");
        assert_eq!(board.lengths(), lists, "{n} links");
        assert!(values.iter().enumerate().all(|(index, value)| value.as_ref().and_then(|v| v.at) == Some(index as u64 + 1).filter(|n| n % 2 == 1)), "{n} links, each in its place");
    }
    let board = Listed::new(usize::MAX, usize::MAX);
    assert_eq!(link_values(&[] as &[String], |frame| board.read(frame), too_large), Ok(Vec::new()), "no address, no value");
    assert!(board.lengths().is_empty(), "and no request");
}

/// Checks that a list the board refuses for what it carries, or the dialer
/// for what it weighs, is read as its two halves, the first half first,
/// down to a list of one, whose refusal is the read's — and that no other
/// refusal is read around.
#[test]
fn a_refused_list_is_read_as_its_halves_in_order_down_to_a_list_of_one() {
    let too_large = |fault: &&'static str| *fault == "too large";
    let addresses: Vec<String> = [1, 2, 3, 1, 5].into_iter().map(Listed::link).collect();
    let whole = link_values(&addresses, |frame| Listed::new(usize::MAX, usize::MAX).read(frame), too_large).expect("read");
    let halves = |list: &[usize]| list.iter().map(|n| Listed::link(*n)).collect::<Vec<_>>();
    let by_halves = [halves(&[1, 2, 3, 1, 5]), halves(&[1, 2]), halves(&[3, 1, 5]), halves(&[3]), halves(&[1, 5])];
    // Refused by the board past two addresses, then by the dialer.
    for (case, board) in [("the board's budget", Listed::new(2, usize::MAX)), ("the dialer's cap", Listed::new(usize::MAX, 2))] {
        assert_eq!(link_values(&addresses, |frame| board.read(frame), too_large), Ok(whole.clone()), "{case}: the same values, in order");
        assert_eq!(*board.asked.lock().unwrap(), by_halves, "{case}: the list, then its halves, the first half first");
    }
    // A list of one refused is the read's refusal, of that address.
    let board = Listed::new(0, usize::MAX);
    match link_values(&addresses, |frame| board.read(frame), too_large) {
        Err(ListFault::Refused { about, rejection, .. }) => assert_eq!((about.as_str(), rejection.key()), (addresses[0].as_str(), "too_many_items")),
        other => panic!("a list of one the board refuses: {other:?}"),
    }
    assert_eq!(board.lengths(), [5, 2, 1], "halved to the first address, and no further read");
    let board = Listed::new(usize::MAX, 0);
    assert_eq!(link_values(&addresses, |frame| board.read(frame), too_large), Err(ListFault::Read("too large")), "a list of one the dialer refuses");
    // Any other refusal is the read's at once, and another fault of the
    // dial is never halved on.
    let board = Listed { refusal: Some("scan_busy"), ..Listed::new(usize::MAX, usize::MAX) };
    match link_values(&addresses, |frame| board.read(frame), too_large) {
        Err(ListFault::Refused { about, rejection, .. }) => assert_eq!((about.as_str(), rejection.key(), board.lengths()), (addresses[0].as_str(), "scan_busy", vec![5])),
        other => panic!("a refusal that is not the list's budget: {other:?}"),
    }
    let board = Listed::new(usize::MAX, 2);
    assert_eq!(link_values(&addresses, |frame| board.read(frame), |_| false), Err(ListFault::Read("too large")), "a fault the caller does not name as the cap's");
    assert_eq!(board.lengths(), [5]);
    // An answer of fewer entries than addresses is no answer to its frame.
    let short = |frame: &Value| -> Result<Value, &'static str> { Ok(json!({"resp": "link_value", "as_of": 9, "links": [Listed::entry(frame["links"][0].as_str().unwrap())]})) };
    assert!(matches!(link_values(&addresses, short, too_large), Err(ListFault::Shape { frame, .. }) if frame == frames::read_link(&addresses)));
}

/// Checks the metadata twin: a read of many documents answers each as the
/// answer of a `doc_metadata` list of that one document — its metadata, or
/// in its place the refusal a read of it alone answers — in order, and a
/// refused list is read as its halves the same way.
#[test]
fn a_read_of_many_documents_answers_each_as_a_list_of_that_one_document() {
    let too_large = |fault: &&'static str| *fault == "too large";
    let docs: Vec<String> = ["1.0.1.0.64", Listed::HIDDEN, "1.0.1.0.65", "1.0.1.0.64"].into_iter().map(str::to_string).collect();
    let board = Listed::new(usize::MAX, usize::MAX);
    let answers = metadata_answers(&docs, |frame| board.read(frame), too_large).expect("read");
    assert_eq!(board.lengths(), [4], "one list");
    for (doc, answer) in docs.iter().zip(&answers) {
        assert_eq!(*answer, board.read(&frames::doc_metadata(&[doc])).unwrap(), "{doc}: the answer of a list of the one document");
    }
    assert_eq!(answers.iter().map(|v| Rejection::of_one(v).map(|r| r.key().to_string())).collect::<Vec<_>>(), [None, Some("withheld".to_string()), None, None], "the refusal in its document's place");
    assert_eq!(sole_entry(&answers[2]).and_then(answers::metadata).and_then(|meta| meta.head).as_deref(), Some("1.0.1.0.65.3"), "each entry decodes as a list of one's");
    let board = Listed::new(1, usize::MAX);
    assert_eq!(metadata_answers(&docs, |frame| board.read(frame), too_large), Ok(answers), "by halves: the same answers, in order");
    assert_eq!(board.lengths(), [4, 2, 1, 1, 2, 1, 1]);
}
