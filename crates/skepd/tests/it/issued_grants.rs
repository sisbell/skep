//! WHAT AN ACCOUNT HAS SHARED, at the wire — `issued_grants` (PUB-1289, PUB-3047 to
//! PUB-3055): one row a grant with its state, in the form the document gives it; the same
//! bytes to a guest, a stranger, the reader and the giver; an address that no account holds
//! refused; each slot that says an address twice no grant and no withdrawal, for the board
//! and in the answer, and the same after a restart; the answer of an earlier position; and
//! the heaviest grant that a request can carry, which fits a page and stops none behind it.

use serde_json::{json, Value};

use crate::common::*;

/// The frame that asks what `account` has shared, past `cur`, `n` rows at most.
fn frame(account: &str, cur: Option<&str>, n: usize) -> String {
    json!({"op": "issued_grants", "account": account, "cur": cur, "n": n}).to_string()
}

/// What the claimant has shared, in pages of `n`.
fn shared(port: u16, token: Option<&str>, n: usize) -> Vec<Value> {
    let (mut rows, mut cur) = (Vec::new(), None::<String>);
    loop {
        let v = op(port, token, &frame(CLAIMANT_ACCOUNT, cur.as_deref(), n));
        rows.extend(expect_resp(&v, "issued_grants")["rows"].as_array().expect("rows").clone());
        if v["exhausted"] == true {
            return rows;
        }
        cur = Some(v["next"].as_str().expect("where the next page begins").to_string());
    }
}

/// The rows, each as its address's last number, its state and what took it back.
fn states(rows: &[Value]) -> Vec<(String, String, Option<String>)> {
    rows.iter().map(|row| (row["at"].as_str().unwrap().to_string(), row["state"].as_str().unwrap().to_string(), row["taken_back_by"].as_str().map(str::to_string))).collect()
}

/// Whether `token`'s reader may read `doc`.
fn reads(port: u16, token: &str, doc: &str) -> bool {
    op(port, Some(token), &json!({"op": "retrieve_doc_v_span_set", "doc": doc}).to_string())["resp"] == "span_set"
}

/// A row says what its record says, and the address of a document alone: of a draft, of a
/// published document and of one that was never made the rows differ in the addresses and
/// in nothing else. And everybody is answered the same bytes, at the head and in the past.
#[test]
fn everybody_is_answered_the_same_and_a_row_tells_of_a_document_its_address_alone() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let stranger = seat_stranger(port, 995);
    let reader = seat_stranger(port, 996);
    let none_yet = op(port, None, &frame(&reader.account, None, 5));
    assert_eq!((&none_yet["rows"], &none_yet["next"], &none_yet["exhausted"]), (&json!([]), &Value::Null, &json!(true)));
    let draft = owner_draft(port, &bare);
    let never = format!("{CLAIMANT_ACCOUNT}.0.99999");
    for document in [draft.as_str(), CLAIMANT_DOC1, &never] {
        deposit_grant(port, &signed, CLAIMANT_DOC1, document, Some(&reader.account));
    }
    let rows = shared(port, None, 10);
    for (row, document) in rows.iter().zip([draft.as_str(), CLAIMANT_DOC1, &never]) {
        let mut row = row.clone();
        row.as_object_mut().unwrap().remove("at");
        assert_eq!(row, json!({"prefix": document, "opens": null, "grantee": reader.account, "replaces": null, "state": "stands", "taken_back_by": null}));
    }
    let ask = frame(CLAIMANT_ACCOUNT, None, 2);
    let at = head_position(port);
    let past = json!({"at": at, "frame": serde_json::from_str::<Value>(&ask).unwrap()}).to_string();
    let guests = http(port, "POST", "/op", None, ask.as_bytes()).1;
    for token in [&stranger.session, &reader.session, &bare, &signed] {
        assert_eq!(http(port, "POST", "/op", Some(token), ask.as_bytes()).1, guests);
        assert_eq!(http(port, "POST", "/op-at", Some(token), past.as_bytes()), (200, guests.clone()));
    }
    for none in [CLAIMANT_DOC1, &draft, "1", "1.0.4444", &format!("{CLAIMANT_ACCOUNT}.77")] {
        for token in [None, Some(bare.as_str()), Some(stranger.session.as_str())] {
            let v = op(port, token, &frame(none, None, 5));
            assert_eq!((&v["resp"], &v["code"], &v["disposition"]), (&json!("rejected"), &json!("not_an_account"), &json!("reorder")), "{none}: {v}");
        }
    }
    sd.shutdown();
}

/// A slot that gives one address twice is no grant and takes nothing back, for what the
/// board opens as for what it answers, and it is the same after a restart (PUB-3046). What
/// a withdrawal says of the reader is not looked at, a reader given twice among it.
#[test]
fn an_address_given_twice_is_no_grant_and_no_withdrawal_before_a_restart_and_after() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut expected, mut opened) = (Vec::new(), Vec::new());
    let (reader, draft_of) = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        let bare = open_session(port, CLAIMANT_PRINCIPAL);
        let reader = seat_stranger(port, 995);
        let to = reader.account.as_str();
        let sends = |from: &[&str], to: &[&str], ty: &[&str]| acked_addr(&op(port, Some(&signed), &json!({"op": "make_link", "home": CLAIMANT_DOC1, "from": {"addrs": from}, "to": {"addrs": to}, "ty": {"addrs": ty}}).to_string()));
        let drafts: Vec<String> = (0..7).map(|_| owner_draft(port, &bare)).collect();
        for (draft, slots) in drafts.iter().zip([(2, 1, 1), (1, 2, 1), (1, 1, 2)]) {
            sends(&vec![draft.as_str(); slots.0], &vec![to; slots.1], &vec![T_GRANT; slots.2]);
            opened.push(false);
        }
        for (draft, slots) in drafts[3..].iter().zip([(2, 1, 1), (1, 1, 2), (1, 2, 1), (1, 0, 1)]) {
            let grant = sends(&[draft], &[to], &[T_GRANT]);
            let by = sends(&vec![grant.as_str(); slots.0], &vec![to; slots.1], &vec![T_GRANT; slots.2]);
            let counts = slots.0 == 1 && slots.2 == 1;
            expected.push(if counts { (grant, "taken_back".to_string(), Some(by)) } else { (grant, "stands".to_string(), None) });
            opened.push(!counts);
        }
        assert_eq!(states(&shared(port, None, 3)), expected);
        assert_eq!(drafts.iter().map(|draft| reads(port, &reader.session, draft)).collect::<Vec<_>>(), opened);
        sd.shutdown();
        (reader, drafts)
    };
    let sd = spawn(dir.path());
    let port = sd.port();
    assert_eq!(states(&shared(port, None, 3)), expected, "after a restart");
    let session = open_session(port, 995);
    assert_eq!(draft_of.iter().map(|draft| reads(port, &session, draft)).collect::<Vec<_>>(), opened, "{} after a restart", reader.account);
    sd.shutdown();
}

/// Asked at an earlier position it answers the grants and the states of then.
#[test]
fn an_earlier_position_answers_the_grants_and_the_states_of_then() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let reader = seat_stranger(port, 995);
    let draft = owner_draft(port, &bare);
    let empty = head_position(port);
    let first = deposit_grant(port, &signed, CLAIMANT_DOC1, &draft, Some(&reader.account));
    let shared_at = head_position(port);
    let by = revoke_grant(port, &signed, &first);
    let revoked_at = head_position(port);
    let again = json!({"op": "make_link", "home": CLAIMANT_DOC1, "from": {"addrs": [draft]}, "to": {"addrs": [reader.account]}, "ty": {"addrs": [T_GRANT]}, "replaces": by});
    let second = acked_addr(&op(port, Some(&signed), &again.to_string()));
    let then = |at: u64| states(op_at_ok(port, None, at, &frame(CLAIMANT_ACCOUNT, None, 10))["rows"].as_array().unwrap());
    let (stands, taken) = ((first.clone(), "stands".to_string(), None), (first, "taken_back".to_string(), Some(by.clone())));
    assert_eq!(then(empty), []);
    assert_eq!(then(shared_at), [stands]);
    assert_eq!(then(revoked_at), [taken.clone()]);
    let now = shared(port, None, 10);
    assert_eq!(states(&now), [taken, (second, "stands".to_string(), None)]);
    assert_eq!(now[1]["replaces"], json!(by));
    sd.shutdown();
}

/// THE HEAVIEST GRANT THAT A REQUEST CAN CARRY FITS A PAGE (PUB-3053): an address of 256
/// numbers of 4,096 digits in each place. It is a row, and the grants ahead of it and
/// behind it come too, whatever is asked at a time.
#[test]
fn the_heaviest_grant_fits_a_page_and_stops_none_behind_it() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let draft = owner_draft(port, &bare);
    let longest = |head: &str| format!("{head}{}", format!(".{}", "9".repeat(4_096)).repeat(256 - head.split('.').count()));
    let reader = longest("1.0");
    let ahead = deposit_grant(port, &signed, CLAIMANT_DOC1, &draft, None);
    let past_it = op(port, Some(&signed), &typed_link_frame(CLAIMANT_DOC1, &[&format!("{reader}.1")], &[], T_GRANT));
    assert_eq!(past_it["code"], "malformed", "no longer one is written");
    let account = longest(CLAIMANT_ACCOUNT);
    let heavy: Vec<String> = (0..5).map(|_| deposit_grant(port, &signed, CLAIMANT_DOC1, &account, Some(&reader))).collect();
    let behind = deposit_grant(port, &signed, CLAIMANT_DOC1, CLAIMANT_ACCOUNT, None);
    for n in [1, 3, 4_096] {
        let rows = shared(port, None, n);
        assert_eq!(rows.iter().map(|row| row["at"].as_str().unwrap()).collect::<Vec<_>>(), [vec![ahead.as_str()], heavy.iter().map(String::as_str).collect(), vec![behind.as_str()]].concat());
        assert!(rows[1]["prefix"] == json!(account) && rows[1]["grantee"] == json!(reader) && rows[1]["state"] == "stands" && rows[2]["state"] == "counts_for_nothing");
    }
    // Four of them, of some 2 MB each, are all that one answer holds beside the first.
    assert_eq!(op(port, None, &frame(CLAIMANT_ACCOUNT, None, 4_096))["rows"].as_array().unwrap().len(), 5);
    sd.shutdown();
}
