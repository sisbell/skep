//! No record comes in by a publication: the links that a key's record, a
//! registry's and the owner's line past the check for secrets stand by are
//! each written by a `make_link` of their own, where the board judges the
//! record, and a publication that carries one is refused whole
//! (SIGNED-OPS-1267, AUTH-1472, SIGNED-OPS-1276, REG-1176).
//!
//! Each refusal has its twin: the same request with a harmless type in that
//! place, which lands.

use serde_json::json;

use super::*;
use crate::registry::{family_verdict, land};

/// The twelve types whose link is a record that the board judges.
const RECORDS: [&str; 12] = [
    T_ENROLL,
    T_RETIRE,
    T_CLAIM,
    T_BINDING,
    T_ENDPOINT,
    T_REQUEST_FRESH,
    T_REQUEST_BOARD_CARRIES_ON,
    T_REPLY_APPROVED,
    T_REPLY_REFUSED,
    T_REPLY_DENIED,
    T_VOUCH,
    T_ALLOW_LINE,
];

/// A `links` entry with its ends by address.
fn entry(home: &str, from: &[&str], to: &[&str], types: &[&str]) -> Value {
    json!({"home": home, "from": {"addrs": from}, "to": {"addrs": to}, "ty": {"addrs": types}})
}

/// An ordinary type of the claimant's own.
fn harmless() -> String {
    format!("{CLAIMANT_DOC1}.0.3.6.1")
}

/// Asserts that `v` refuses a record's link at `index`, typed `ty`.
fn assert_record_refused(v: &Value, index: u64, ty: &str) {
    assert_eq!(
        *v,
        json!({"code": "record_in_links", "disposition": "permanent", "op": "publish", "resp": "rejected", "site": {"addr": ty, "index": index}}),
    );
}

/// Publishes `links` into a new edition that quotes one word of doc 1.
fn minted_with(links: &Value) -> String {
    let quoted: Value = serde_json::from_str(&ispan(CLAIMANT_DOC1, ATOM, 1)).expect("an ispan");
    json!({"op": "publish", "mint": true, "account": CLAIMANT_ACCOUNT, "ispans": [quoted], "links": links}).to_string()
}

/// The same into `doc`, off its head.
fn appended_with(port: u16, doc: &str, links: &Value) -> String {
    let head = doc_entry(port, None, doc)["head"].as_str().map(str::to_string);
    let base = head.as_deref().map(|head| (head, content_extent(port, None, head)));
    with_members(&publish_frame(doc, base, None, &[ispan(CLAIMANT_DOC1, ATOM, 1)]), json!({"links": links}))
}

/// The claimant's keys as the board tells of them.
fn keys(port: u16) -> Value {
    let v = op(port, None, &json!({"op": "key_set", "account": CLAIMANT_ACCOUNT}).to_string());
    json!([v["enrolled"], v["retired"]])
}

/// Lands a sound record typed `ty` in doc 1, signed, with no link to it, and
/// returns its address.
fn record(port: u16, signed: &str, ty: &str, to: &[&str]) -> String {
    let ada = skep_identity::Fingerprint::of(&public_key_of(&distinct_key(50))).to_hex();
    let shape = ty.strip_prefix("1.1.0.1.0.1.0.").expect("a commons type");
    let atom = match ty {
        T_ENROLL => signed_atom(port, signed, CLAIMANT_DOC1, ty, to, &enroll_atom(&[&distinct_key(50)])),
        T_RETIRE => signed_atom(port, signed, CLAIMANT_DOC1, ty, to, &retire_atom(&[&ada])),
        _ => {
            let body = match ty {
                T_BINDING => binding_body("1.7", None),
                T_ENDPOINT => endpoint_body(&["https://org.example"], None),
                T_ALLOW_LINE => allow_line_body(&format!("{CLAIMANT_DOC1}.0.2.1"), None),
                T_VOUCH => vouch_body(None),
                T_REQUEST_FRESH | T_REQUEST_BOARD_CARRIES_ON => request_body(ty, shape),
                _ => answer_body(ty),
            };
            signed_registry_atom(port, signed, CLAIMANT_DOC1, ty, to, &body)
        }
    };
    let text: String = serde_json::from_str(&atom).expect("the atom's text");
    acked_addr(&land(port, signed, CLAIMANT_DOC1, ty, &text))
}

/// EACH TYPE AND ITS TWIN: for each of the twelve, a record that is sound and
/// signed stands in doc 1. A publication with its link is refused, at both
/// forms, and leaves no position. The same publication with a harmless type
/// lands. And the link sent by itself, its slots as the publication had them,
/// is taken: nothing was wrong with it but the way it came. (A claimed board
/// takes no second claim, from any hand.)
#[test]
fn each_records_link_is_refused_in_a_publication_and_taken_by_itself() {
    let (_dir, sd, port, signed) = claimant_signed();
    let other = edition(port, &signed);
    let request = format!("{CLAIMANT_DOC1}.0.2.1");
    for ty in RECORDS {
        let to: Vec<&str> = match ty {
            T_ENROLL | T_RETIRE | T_REQUEST_FRESH | T_REQUEST_BOARD_CARRIES_ON | T_VOUCH => vec![CLAIMANT_ACCOUNT],
            T_REPLY_APPROVED | T_REPLY_REFUSED | T_REPLY_DENIED => vec![&request],
            _ => vec![],
        };
        let from = if ty == T_CLAIM { CLAIMANT_ACCOUNT.to_string() } else { record(port, &signed, ty, &to) };
        let links = |ty: &str| json!([entry(CLAIMANT_DOC1, &[&from], &to, &[ty])]);
        let (stood, before) = (keys(port), head_position(port));
        for frame in [appended_with(port, &other, &links(ty)), minted_with(&links(ty))] {
            assert_record_refused(&op(port, Some(&signed), &frame), 0, ty);
        }
        assert_eq!((head_position(port), keys(port)), (before, stood), "{ty}: nothing of it stays");
        for frame in [appended_with(port, &other, &links(&harmless())), minted_with(&links(&harmless()))] {
            acked_addr(&op(port, Some(&signed), &frame));
        }
        let alone = typed_link(port, &signed, CLAIMANT_DOC1, &[&from], &to, ty);
        let taken = if ty == T_CLAIM { "credential_refused:already_claimed" } else { "ok" };
        assert_eq!(family_verdict(&alone), taken, "{ty} by itself: {alone}");
    }
    sd.shutdown();
}

/// WHOEVER SENDS IT, AND WHEREVER IT IS TO STAND: with a device key, a paper
/// key, a session for content alone and a bare one, a record's link is refused
/// in the new version, in doc 1, in another public document, in the edition
/// that the publication mints, and for the system account. A guest is
/// answered as with any other write. The twin lands with each key. Nobody's
/// answer tells what stands: a stranger gets the same one for a document of
/// another's, a private one and one that is not there.
#[test]
fn it_is_refused_with_every_key_in_every_home_and_tells_nobody_what_stands() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let paper = open_signed_session(port, CLAIMANT_PRINCIPAL, &anchor_key());
    let content = open_content_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let (other, private) = (edition(port, &signed), owner_draft(port, &bare));
    let before = head_position(port);
    let frames = |ty: &str| -> Vec<String> {
        let link = |home: &str, to: &str| json!([entry(home, &[ATOM], &[to], &[ty])]);
        let mut frames = vec![minted_with(&link("member", CLAIMANT_ACCOUNT)), minted_with(&link(CLAIMANT_DOC1, CLAIMANT_ACCOUNT))];
        for (home, to) in [("member", CLAIMANT_ACCOUNT), (CLAIMANT_DOC1, CLAIMANT_ACCOUNT), (&other, CLAIMANT_ACCOUNT), (CLAIMANT_DOC1, "1.0.1.1"), (CLAIMANT_DOC1, "1.1.0.1")] {
            frames.push(appended_with(port, CLAIMANT_DOC1, &link(home, to)));
            frames.push(appended_with(port, &other, &link(home, to)));
        }
        frames
    };
    for ty in [T_ENROLL, T_BINDING, T_ALLOW_LINE] {
        for frame in frames(ty) {
            for token in [&signed, &paper, &content, &bare] {
                assert_record_refused(&op(port, Some(token), &frame), 0, ty);
            }
            assert_eq!(verdict(&op(port, None, &frame)), "unauthenticated");
        }
    }
    assert_eq!(head_position(port), before, "nothing of any stays");

    let stranger = seat_stranger(port, 981);
    let links = json!([entry("member", &[], &[], &[T_RETIRE])]);
    let answers: Vec<Value> = [&other, &private, "1.0.1.0.999"]
        .map(|doc| op(port, Some(&stranger.session), &with_members(&publish_frame(doc, None, None, &[]), json!({"links": links}))))
        .to_vec();
    assert_record_refused(&answers[0], 0, T_RETIRE);
    assert!(answers.iter().all(|answer| *answer == answers[0]), "{answers:?}");

    for frame in [minted_with(&json!([entry(CLAIMANT_DOC1, &[ATOM], &[], &[&harmless()])])), minted_with(&json!([entry("member", &[], &[], &[&harmless()])]))] {
        for token in [&signed, &paper, &content] {
            acked_addr(&op(port, Some(token), &frame));
        }
        assert_eq!(verdict(&op(port, Some(&bare), &frame)), "credential_refused:signed_session_required");
    }
    sd.shutdown();
}

/// HOWEVER THE TYPE IS SPELLED: a slot that names a record's type twice,
/// beside another or beside another record's is refused, and the type it is
/// refused for is named. So is its span, which no type slot holds. A slot in
/// any other form is no publication's, as before. A type above a record's, one
/// beneath it and the registry's that are links alone land.
#[test]
fn a_type_is_refused_in_whatever_company_and_its_neighbours_land() {
    let (_dir, sd, port, signed) = claimant_signed();
    let plain = harmless();
    let typed = |ty: Value| minted_with(&json!([{"home": CLAIMANT_DOC1, "from": {"addrs": [ATOM]}, "to": {"addrs": []}, "ty": ty}]));
    let before = head_position(port);
    for ty in RECORDS {
        for types in [vec![ty, ty], vec![ty, &plain], vec![&plain, ty], vec![&plain, &plain, ty]] {
            assert_record_refused(&op(port, Some(&signed), &typed(json!({"addrs": types}))), 0, ty);
        }
        assert_record_refused(&op(port, Some(&signed), &typed(json!({"spans": [{"start": ty, "width": "1"}]}))), 0, ty);
    }
    assert_record_refused(&op(port, Some(&signed), &typed(json!({"addrs": [T_RETIRE, T_ENROLL]}))), 0, T_RETIRE);
    for ty in [
        json!({"addrs": [T_ENROLL, "member"]}),
        json!({"member": [{"ordinal": "1", "width": "1"}]}),
        json!([{"source": CLAIMANT_DOC1, "span": {"start": "1.1", "width": "0.1"}}]),
        json!({"addrs": [T_ENROLL], "spans": []}),
    ] {
        assert_eq!(verdict(&op_as_written(port, Some(&signed), &typed(ty.clone()))), "malformed", "{ty}");
    }
    assert_eq!(head_position(port), before, "nothing of any stays");

    for ty in [T_REGISTRATION, T_REQUEST, T_REPLY, T_APPROVAL, "1.1.0.1.0.1.0.3.58", "1.1.0.1.0.1.0.3.4", "1.1.0.1.0.1.0.3.1.1", "1.1.0.1.0.1.0.3.55.1", "1.1.0.1.0.1.0.3.54.1.3"] {
        acked_addr(&op(port, Some(&signed), &typed(json!({"addrs": [ty]}))));
    }
    // A link that only leads from a record or to its type is an ordinary one.
    acked_addr(&op(port, Some(&signed), &minted_with(&json!([entry(CLAIMANT_DOC1, &[ATOM], &[T_ENROLL], &[&plain])]))));
    sd.shutdown();
}

/// NOTHING OF IT STAYS: among sound links, and beside each of the other
/// lists, a record's link first, in the middle and last is refused by its
/// place, of two the first. The position, the keys, the draft and the change
/// feed are as they were, and after a restart too. Then the same request
/// without that link lands, at the address that it would have got.
#[test]
fn a_refused_publication_leaves_nothing_and_lands_without_the_link() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let b = deposit_board(port);
    let good = |n: u64| entry(&b.set, &[&b.set], &[], &[&format!("{}.0.3.6.{n}", b.set)]);
    let bad = |ty: &str| entry(CLAIMANT_DOC1, &[ATOM], &[CLAIMANT_ACCOUNT], &[ty]);
    let sound = [b.copy_entry(), good(2), good(3)];
    let whole = |links: Vec<Value>| {
        let shot: Value = serde_json::from_str(&b.shot()).expect("a frame");
        let mut frame = with_members(&shot.to_string(), json!({"links": links, "retract": [b.r], "read_with": [b.set], "claim": true}));
        frame = with_members(&frame, json!({"places": [{"subspace": "1", "ordinal": "1"}]}));
        frame
    };
    let stands = |port: u16, token: &str| {
        (keys(port), image_ispans(port, Some(token), &b.d, 1, 3), doc_metadata(port, Some(token), &b.d)["docs"].clone(), find_links_ftt_home(port, Some(token), &b.n), find_links_ftt_home(port, None, &b.set))
    };
    let (before, stood) = (head_position(port), stands(port, &b.bare));
    for at in 0..=sound.len() {
        let mut links = sound.to_vec();
        links.insert(at, bad(T_ENROLL));
        assert_record_refused(&op(port, Some(&b.signed), &whole(links.clone())), at as u64, T_ENROLL);
        links.push(bad(T_BINDING));
        assert_record_refused(&op(port, Some(&b.signed), &whole(links)), at as u64, T_ENROLL);
    }
    for lists in [json!({"retract": [b.r]}), json!({"read_with": [b.set]}), json!({"originals": [{"old": b.l}]}), json!({"supersede": [b.e]}), json!({"claim": true}), json!({"require_head": true, "base": b.e, "base_extent": "0"})] {
        let frame = with_members(&with_members(&b.shot(), json!({"links": [good(2), bad(T_ALLOW_LINE)]})), lists);
        assert_record_refused(&op(port, Some(&b.signed), &frame), 1, T_ALLOW_LINE);
    }
    assert_eq!(head_position(port), before, "no position");
    assert!(changes_since(port, Some(&b.signed), before).is_empty(), "no row");
    assert_eq!(stands(port, &b.bare), stood, "all as it stood");
    sd.shutdown();

    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    assert_eq!(head_position(port), before, "nor after a restart");
    assert_eq!(stands(port, &bare), stood);
    let member = acked_addr(&op(port, Some(&signed), &whole(sound.to_vec())));
    assert_eq!(member, format!("{}.1", b.e), "the first version, whose address nothing took");
    assert!(!read_link(port, None, &format!("{}.0.2.3", b.set)).is_null(), "its links landed");
    assert_eq!(keys(port), stood.0);
    sd.shutdown();
}

/// THE THEFT: whoever has the laptop's key publishes a record that lets a
/// paper key of theirs in, and one that takes the owner's out, its words in
/// the same publication, unsigned. Both are refused, and the words alone may
/// be published. The thief's paper key opens nothing, the owner's still does,
/// and with it the owner ends the laptop's key.
#[test]
fn a_stolen_device_key_lets_no_paper_key_in_and_takes_none_out() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let theirs = distinct_key(77);
    let fingerprint = |key: &skep_signature::Seed| skep_identity::Fingerprint::of(&public_key_of(key)).to_hex();
    let stood = keys(port);
    let mut base: Option<String> = None;
    let owners = fingerprint(&anchor_key());
    for (ty, atom) in [(T_ENROLL, enroll_atom_flagged(&[(&theirs, true)])), (T_RETIRE, retire_atom(&[&owners]))] {
        let draft = owner_draft(port, &bare);
        expect_resp(&op(port, Some(&bare), &atom_frame(&draft, 1, &unquoted(&atom))), "ack_addr");
        let extent = base.as_deref().map(|base| (base, content_extent(port, None, base)));
        let frame = publish_frame(CLAIMANT_DOC1, extent, Some(&draft), &[ispan(&draft, &format!("{draft}.0.1.1"), 1)]);
        let before = head_position(port);
        let link = json!({"home": CLAIMANT_DOC1, "from": {"member": [{"ordinal": "1", "width": "1"}]}, "to": {"addrs": [CLAIMANT_ACCOUNT]}, "ty": {"addrs": [ty]}});
        assert_record_refused(&op(port, Some(&signed), &with_members(&frame, json!({"links": [link]}))), 0, ty);
        assert_eq!((head_position(port), keys(port)), (before, stood.clone()));
        // The words alone are words, and a link to them by itself is judged.
        let member = acked_addr(&op(port, Some(&signed), &frame));
        let words = image_ispans(port, None, &member, 1, 1)[0].0.clone();
        let alone = typed_link(port, &signed, CLAIMANT_DOC1, &[&words], &[CLAIMANT_ACCOUNT], ty);
        assert_eq!(verdict(&alone), "credential_refused:anchor_session_required", "{alone}");
        assert_eq!(keys(port), stood);
        base = Some(member);
    }
    assert_eq!(signed_handshake(port, CLAIMANT_PRINCIPAL, &theirs).0, 401, "theirs opens nothing");
    let owner = open_signed_session(port, CLAIMANT_PRINCIPAL, &anchor_key());
    let ended = retire_atom(&[&fingerprint(&device_key())]);
    let atom = signed_atom(port, &owner, CLAIMANT_DOC1, T_RETIRE, &[CLAIMANT_ACCOUNT], &ended);
    let at = acked_addr(&land(port, &owner, CLAIMANT_DOC1, T_RETIRE, &unquoted(&atom)));
    acked_addr(&typed_link(port, &owner, CLAIMANT_DOC1, &[&at], &[CLAIMANT_ACCOUNT], T_RETIRE));
    assert_eq!(signed_handshake(port, CLAIMANT_PRINCIPAL, &device_key()).0, 401, "the laptop's key is ended");
    sd.shutdown();
}

/// The text that a record atom's JSON fragment spells.
fn unquoted(atom: &str) -> String {
    serde_json::from_str(atom).expect("a JSON string")
}

/// A BOARD THAT NOBODY HAS CLAIMED takes no publication, and one with a
/// record's link is told of the link: nothing of either stays.
#[test]
fn an_unclaimed_board_refuses_it_too() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_unclaimed(dir.path());
    let port = sd.port();
    ceremony_before_the_claim(port);
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let before = head_position(port);
    for token in [&bare, &signed] {
        for ty in RECORDS {
            let links = json!([entry(CLAIMANT_DOC1, &[CLAIMANT_ACCOUNT], &[], &[ty])]);
            assert_record_refused(&op(port, Some(token), &minted_with(&links)), 0, ty);
            assert_record_refused(&op(port, Some(token), &appended_with(port, CLAIMANT_DOC1, &links)), 0, ty);
        }
        let twin = minted_with(&json!([entry(CLAIMANT_DOC1, &[], &[], &[&harmless()])]));
        assert_eq!(verdict(&op(port, Some(token), &twin)), "credential_refused:claim_first");
    }
    assert_eq!(head_position(port), before);
    assert!(!claimed(port), "and no claim came in");
    sd.shutdown();
}

/// A LOST ANSWER: a refused publication whose answer never arrived is
/// refused again under the same id, and neither time leaves anything. What a
/// publication would cost is answered whatever its links are: it writes
/// nothing.
#[test]
fn a_refusal_that_was_lost_is_given_again_and_the_price_is_no_verdict() {
    let (_dir, sd, port, signed) = claimant_signed();
    let (before, stood) = (head_position(port), keys(port));
    let links = |ty: &str| json!([entry(CLAIMANT_DOC1, &[ATOM], &[CLAIMANT_ACCOUNT], &[ty])]);
    let frame = with_members(&minted_with(&links(T_ENROLL)), json!({"id": "lost"}));
    send_and_drop(port, &signed, &frame);
    for _ in 0..2 {
        let v = op(port, Some(&signed), &frame);
        let mut bare = v.clone();
        bare.as_object_mut().expect("an answer").remove("id");
        assert_record_refused(&bare, 0, T_ENROLL);
    }
    assert_eq!((head_position(port), keys(port)), (before, stood));
    let price = |ty: &str| op(port, Some(&signed), &with_members(&minted_with(&links(ty)), json!({"op": "publish_cost"})));
    assert_eq!(expect_resp(&price(T_ENROLL), "publish_cost")["entries"], 1);
    sd.shutdown();
}
