//! A landing whose sealed version is no longer the newest: refused as ever,
//! and taken where the lander asks for that by `allow_older_seal`
//! (CHANGE-SETS-1561, CHANGE-SETS-1220, CHANGE-SETS-1345).

use serde_json::{json, Value};

use super::read::reads_signed;
use super::signed::{from_what_stands, is_good};
use super::*;

/// `frame`, a question or a write, with the word.
fn with_the_word(mut frame: Value) -> Value {
    frame["allow_older_seal"] = json!(true);
    frame
}

impl Ready {
    /// The question what `parts` would make, as a client of before spells it.
    fn question(&self, parts: &[Value]) -> Value {
        serde_json::from_str(&frame(&self.tree, parts)).expect("a frame")
    }

    /// The maker hands in once more; the answer is the new version.
    fn hand_in_again(&self, newest: &str, extent: u64) -> String {
        let version = publish_frame_by_stretches(&self.edition, (newest, extent), None, &[(1, 1, 0)], &[]);
        acked_addr(&op(self.port, Some(&self.signed), &version))
    }
}

/// Checks that `v` refuses `op` by what has moved, and that this is `moved`.
fn has_moved(v: &Value, op: &str, moved: &Value) {
    assert_eq!((&v["op"], &v["code"], &v["moved"]), (&json!(op), &json!("landing_moved"), moved), "{v}");
}

/// Checks a version handed in before the landing. Whoever does not ask, or
/// says `false`, is refused at both looks as ever, also after a restart.
/// Whoever asks is told of the newest one and of nothing else that differs,
/// and the landing goes in, signed as any: anybody can check it.
#[test]
fn a_newer_version_ahead_of_the_landing_stops_whoever_does_not_ask() {
    let ready = Ready::new();
    let parts = ready.parts();
    let before = ready.ask(&parts);
    assert_eq!(ready.send(&with_the_word(ready.question(&parts))), before, "nothing newer, and nothing more is said");
    let second = ready.hand_in_again(&ready.sealed, 15);
    let newest = ready.hand_in_again(&second, 14);

    let (question, write) = (ready.question(&parts), ready.signed_frame(&parts));
    let refused_at_both = |port: u16, signed: &str| {
        for unset in [None, Some(json!(false)), Some(Value::Null)] {
            for (op, frame) in [("land_preview", &question), ("land", &write)] {
                let mut frame = frame.clone();
                if let Some(unset) = &unset {
                    frame["allow_older_seal"] = unset.clone();
                }
                has_moved(&op_as_written(port, Some(signed), &frame.to_string()), op, &json!({"sealed": newest}));
            }
        }
    };
    refused_at_both(ready.port, &ready.signed);

    let Ready { dir, sd, .. } = ready;
    drop(sd);
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    refused_at_both(port, &signed);

    let mut word = op_as_written(port, Some(&signed), &with_the_word(question.clone()).to_string());
    assert_eq!(word.as_object_mut().expect("an answer").remove("newer_seal"), Some(json!(newest)));
    word["as_of"] = before["as_of"].clone();
    assert_eq!(word, before, "all else is what it was");
    let done = op_as_written(port, Some(&signed), &with_the_word(write).to_string());
    expect_resp(&done, "ack_addr");
    assert!(done.get("newer_seal").is_none(), "{done}");
    let row = {
        let at = done["at"].as_u64().expect("a position");
        let (_, body) = http(port, "GET", &format!("/changes?since={}&limit=1", at - 1), None, b"");
        json(&body)["changes"][0].clone()
    };
    assert!(is_good(&row, &from_what_stands(port, None, &row).expect("a landing"), &device_key()));
    reads_signed(port, None, &row, &parts);

    // It stands after the next start, and is not in twice.
    drop(sd);
    let sd = spawn(dir.path());
    let signed = open_signed_session(sd.port(), CLAIMANT_PRINCIPAL, &device_key());
    let again = op_as_written(sd.port(), Some(&signed), &with_the_word(question).to_string());
    assert_eq!((&again["code"], &again["moved"]["state"]), (&json!("landing_moved"), &done["addr"]), "{again}");
    assert!(again["moved"].get("sealed").is_none(), "{again}");
}

/// Checks a version handed in between the two looks: the word of the first
/// knows of none, and the write goes in where it asks and is refused where it
/// does not.
#[test]
fn a_newer_version_between_the_two_looks_stops_whoever_does_not_ask() {
    let ready = Ready::new();
    let parts = ready.parts();
    let word = ready.send(&with_the_word(ready.question(&parts)));
    expect_resp(&word, "land_preview");
    assert!(word.get("newer_seal").is_none(), "{word}");
    let newest = ready.hand_in_again(&ready.sealed, 15);
    let at = head_position(ready.port);
    let write = ready.signed_frame(&parts);
    has_moved(&ready.send(&write), "land", &json!({"sealed": newest}));
    assert_eq!(head_position(ready.port), at, "the refused one left nothing");
    let done = ready.send(&with_the_word(write));
    let state = list(&word["links"]).iter().find(|link| link["ty"] == unit(T_SNAPSHOT)).expect("a state");
    assert_eq!((&done["resp"], &done["addr"]), (&json!("ack_addr"), &state["a"]), "{done}");
}

/// Checks that the word lets go of the seal and of nothing else: a state or a
/// file that moved refuses the landing and is told alone, and every fault of
/// the seal's link is refused as without it.
#[test]
fn the_word_lets_go_of_the_newest_seal_alone() {
    let ready = Ready::new();
    let (port, signed) = (ready.port, ready.signed.as_str());
    let parts = ready.parts();
    ready.hand_in_again(&ready.sealed, 15);
    let both = |parts: &[Value]| {
        let write = ready.signed_frame(&ready.parts());
        let mut write = with_the_word(write);
        write["parts"] = json!(parts);
        [("land_preview", ready.send(&with_the_word(ready.question(parts)))), ("land", ready.send(&write))]
    };
    for (fault, part, to) in [
        ("seal_not_a_version", Some(15), json!({"addrs": [ready.edition]})),
        ("seal_not_a_version", Some(15), json!({"addrs": []})),
    ] {
        let mut parts = parts.clone();
        parts[15]["to"] = to;
        for (op, v) in both(&parts) {
            assert_eq!((&v["op"], &v["detail"], v["part"].as_u64()), (&json!(op), &json!(fault), part), "{v}");
        }
    }
    let file = &ready.files[4];
    let version = acked_addr(&op(port, Some(signed), &publish_frame_by_stretches(file, (&format!("{file}.1"), 10), None, &[(1, 1, 0)], &[])));
    let mut moved = json!({"files": [{"part": 7, "doc": file, "newest": version}]});
    for (op, v) in both(&parts) {
        has_moved(&v, op, &moved);
    }
    let mut state: Value = serde_json::from_str(&typed_link_frame(&ready.tree, &[], &[&ready.piece], T_SNAPSHOT)).expect("a frame");
    state["replaces"] = json!(ready.state);
    moved["state"] = json!(acked_addr(&op(port, Some(signed), &state.to_string())));
    for (op, v) in both(&parts) {
        has_moved(&v, op, &moved);
    }
}

/// Checks that a version which nobody has handed in yet is landed by no word:
/// whatever came to stand there later would be what the landing leads to.
#[test]
fn a_version_that_does_not_stand_is_refused_with_the_word_too() {
    let ready = Ready::new();
    let mut parts = ready.parts();
    let ahead = format!("{}.2", ready.edition);
    parts[15]["to"] = json!({"addrs": [ahead]});
    let write = ready.signed_frame(&parts);
    for (op, frame) in [("land_preview", ready.question(&parts)), ("land", write.clone())] {
        for frame in [frame.clone(), with_the_word(frame)] {
            let v = ready.send(&frame);
            has_moved(&v, op, &json!({"sealed": ready.sealed}));
        }
    }
    assert_eq!(ready.hand_in_again(&ready.sealed, 15), ahead);
    expect_resp(&ready.send(&write), "ack_addr");
}

/// Checks what the word meets on the way: a seal in somebody else's draft is
/// withheld with it too; a refusal under an `id` is no answer to the same `id`
/// with the word; and a repeat after that gets the landing's own answer,
/// though a still newer version has come.
#[test]
fn the_word_opens_no_draft_and_a_refusal_holds_no_id() {
    let ready = Ready::new();
    let port = ready.port;
    let parts = ready.parts();
    let stranger = seat_stranger(port, 943);
    let theirs = create_doc(port, &stranger.session, &stranger.account);
    let mut hidden = parts.clone();
    hidden[15]["to"] = json!({"addrs": [format!("{theirs}.1")]});
    let v = ready.send(&with_the_word(ready.question(&hidden)));
    assert_eq!((v["code"].as_str(), v["part"].as_u64()), (Some("withheld"), Some(15)), "{v}");
    assert!(v.get("moved").is_none() && v.get("newer_seal").is_none(), "{v}");

    let newest = ready.hand_in_again(&ready.sealed, 15);
    let mut write = ready.signed_frame(&parts);
    write["id"] = json!("the-list");
    has_moved(&ready.send(&write), "land", &json!({"sealed": newest}));
    let write = with_the_word(write);
    let done = ready.send(&write);
    expect_resp(&done, "ack_addr");
    ready.hand_in_again(&newest, 14);
    assert_eq!(ready.send(&write), done);
}

/// Checks a landing whose seal is an older version of a file that the landing
/// itself changes: the newest one is named, and not the one being made.
#[test]
fn a_seal_that_is_a_landed_files_older_version_names_the_one_that_stands() {
    let ready = Ready::new();
    let file = &ready.files[4];
    let base = format!("{file}.1");
    let newer = acked_addr(&op(ready.port, Some(&ready.signed), &publish_frame_by_stretches(file, (&base, 10), None, &[(1, 1, 0)], &[])));
    let mut parts = ready.parts();
    parts[7]["base"] = json!(newer);
    parts[7]["base_extent"] = json!("9");
    parts[7]["stretches"] = json!([{"start": "1", "width": "1", "count": "0"}]);
    parts[7]["ispans"] = json!([]);
    parts[15]["to"] = json!({"addrs": [base]});
    let word = ready.send(&with_the_word(ready.question(&parts)));
    assert_eq!((&word["resp"], &word["newer_seal"]), (&json!("land_preview"), &json!(newer)), "{word}");
    expect_resp(&ready.send(&with_the_word(ready.signed_frame(&parts))), "ack_addr");
}
