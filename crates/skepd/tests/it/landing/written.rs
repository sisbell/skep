//! `land` on a served board: a whole landing goes in by one commit, or
//! nothing of it (CHANGE-SETS-1152), signed by the project's owner, and is
//! held to what `land_preview` said of it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Barrier;

use serde_json::{json, Value};

use super::read::reads_signed;
use super::signed::{from_request, from_what_stands, is_good, land_frame};
use super::*;

/// The one change to a sound landing that a case is about.
type Change = Box<dyn Fn(&mut Vec<Value>)>;

impl Ready {
    /// The frame of `parts`, signed by the owner's device key over what the
    /// request itself says.
    pub(super) fn signed_frame(&self, parts: &[Value]) -> Value {
        land_frame(&self.tree, parts, &from_request(self, &self.tree, parts, &[]), &device_key())
    }

    pub(super) fn send(&self, frame: &Value) -> Value {
        op_as_written(self.port, Some(&self.signed), &frame.to_string())
    }

    /// Lands `parts` and returns the state and the position.
    pub(super) fn land(&self, parts: &[Value]) -> (String, u64) {
        let v = self.send(&self.signed_frame(parts));
        assert_eq!(v["resp"], json!("ack_addr"), "{v}");
        (text(&v["addr"]), v["at"].as_u64().expect("a position"))
    }

    /// The feed's row at `at`, as `token` is served it.
    pub(super) fn row(&self, token: Option<&str>, at: u64) -> Value {
        row_at(self.port, token, at)
    }

    /// A next landing over the state that `word` made: each file's next version
    /// takes the first word of the sealed ones to its front. Its record's words
    /// are staged anew, for what has gone out once is published.
    fn over(&self, word: &Value) -> Vec<Value> {
        let state = list(&word["links"]).iter().find(|l| l["ty"] == unit(T_SNAPSHOT)).map(|l| text(&l["a"])).expect("a state");
        let links = list(&word["links"]).iter().find(|l| l["ty"] == unit(T_SEALED_FOR)).map(|l| text(&l["home"])).expect("the document of links");
        let mut parts = into_standing(&self.parts(), &links);
        let draft = draft_with(self.port, &self.bare, RECORD);
        parts[0]["draft"] = json!(draft);
        parts[0]["ispans"][0]["origin"] = json!(draft);
        parts[0]["ispans"][0]["i_start"] = json!(format!("{draft}.0.1.1"));
        for (part, version) in parts.iter_mut().filter(|p| p["make"] == "version").zip(list(&word["versions"])) {
            part["base"] = version["version"].clone();
            part["base_extent"] = version["extent"].clone();
            part["stretches"] = json!([{"start": "1", "width": "0", "count": "1"}]);
            part["ispans"] = json!([{"origin": self.edition, "i_start": format!("{}.1", self.words), "width": "1"}]);
        }
        for part in parts.iter_mut().filter(|part| part.get("replaces").is_some()) {
            part["replaces"] = json!(state);
        }
        parts
    }
}

fn row_at(port: u16, token: Option<&str>, at: u64) -> Value {
    let (status, body) = http(port, "GET", &format!("/changes?since={}&limit=1", at - 1), token, b"");
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let row = json(&body)["changes"][0].clone();
    assert_eq!(row["at"].as_u64(), Some(at), "{row}");
    row
}

fn read_whole(port: u16, doc: &str) -> String {
    let v = op(port, None, &retrieve_frame(doc, 1, 40));
    v["items"].as_array().into_iter().flatten().filter_map(|item| item["content"].as_str()).collect()
}

/// The newest state of `tree`, by the links that anybody reads there.
fn newest_state(port: u16, tree: &str) -> Vec<String> {
    let q = json!({"home": unit(tree), "from": "any", "to": "any", "ty": unit(T_SNAPSHOT)});
    list(&op(port, None, &json!({"op": "find_links_ftt", "q": q}).to_string())["addrs"]).iter().map(text).collect()
}

/// Checks that the write makes what the word said, address for address: every
/// version, link and word of the record stands at the one position that the
/// answer names, the answer names the new state, and one row tells of it.
#[test]
fn a_landing_goes_in_whole_as_it_was_foretold() {
    let ready = Ready::new();
    let port = ready.port;
    let parts = ready.parts();
    let word = ready.ask(&parts);
    let before = head_position(port);
    let (state, at) = ready.land(&parts);
    assert_eq!(head_position(port), at, "nothing is written behind it");
    assert!(at > before);

    let links = list(&word["links"]);
    assert_eq!(json!(state), links.iter().find(|l| l["ty"] == unit(T_SNAPSHOT)).expect("a state")["a"]);
    assert_eq!(newest_state(port, &ready.tree).last(), Some(&state));
    for told in links {
        let read = op(port, None, &json!({"op": "read_link", "links": [told["a"]]}).to_string())["links"][0].clone();
        assert_eq!(read["link"]["slots"], json!([told["from"], told["to"], told["ty"]]), "{read}");
        assert_eq!(read["at"].as_u64(), Some(at));
    }
    for (told, (n, (_, after))) in list(&word["versions"]).iter().zip(CHANGES.iter().enumerate()) {
        let meta = op(port, None, &json!({"op": "doc_metadata", "docs": [told["version"], ready.files[n]]}).to_string());
        assert_eq!(meta["docs"][0]["at"].as_u64(), Some(at));
        assert_eq!(meta["docs"][1]["head"], told["version"], "the file's own address gives it");
        assert_eq!(read_whole(port, &ready.files[n]), *after);
    }
    assert_eq!(read_whole(port, &text(&word["record"]["version"])), RECORD);

    // The one row: the project, each version, then every other document.
    let draft = ready.draft.clone();
    let made: Vec<String> = list(&word["documents"]).iter().map(|d| text(&d["doc"])).collect();
    let mut expected: Vec<String> = vec![ready.tree.clone()];
    expected.extend(list(&word["versions"]).iter().map(|v| text(&v["version"])));
    expected.push(text(&word["record"]["version"]));
    expected.extend([draft.clone()].into_iter().chain(made.clone()));
    let row = ready.row(Some(&ready.signed), at);
    assert_eq!((row["op"].as_str(), &row["docs"]), (Some("land"), &json!(expected)), "{row}");
    for term in ["key", "placed", "base", "base_extent", "link", "merge"] {
        assert!(row.get(term).is_none(), "{term}: {row}");
    }
    // Whoever may not read the draft gets the row without it, and signed.
    expected.retain(|doc| *doc != draft);
    let cut = ready.row(None, at);
    assert_eq!((cut["op"].as_str(), &cut["docs"], &cut["attest"]), (Some("land"), &json!(expected), &row["attest"]));
    assert_eq!(cut["attest"]["alg"], json!("mldsa65-ed25519"));
}

/// Checks that a document which the owner makes between the word and the write
/// moves only the numbers of what the landing makes.
#[test]
fn a_document_made_in_between_moves_only_the_numbers() {
    let ready = Ready::new();
    let port = ready.port;
    let parts = ready.parts();
    let word = ready.ask(&parts);
    let frame = ready.signed_frame(&parts);
    let between = owner_draft(port, &ready.bare);
    let v = ready.send(&frame);
    expect_resp(&v, "ack_addr");
    let at = v["at"].as_u64().unwrap();
    let up = |address: &str| {
        let (head, n) = address.rsplit_once('.').unwrap();
        format!("{head}.{}", n.parse::<u64>().unwrap() + 1)
    };
    let (record, links) = (text(&word["documents"][0]["doc"]), text(&word["documents"][1]["doc"]));
    assert_eq!(between, record, "the premise: the number went to another document");
    // The highest first, so no name is moved twice.
    let moved = |v: &Value| -> Value {
        let text = v.to_string().replace(&links, "LINKS").replace(&record, "RECORD");
        serde_json::from_str(&text.replace("LINKS", &up(&links)).replace("RECORD", &up(&record))).unwrap()
    };
    for told in list(&moved(&word["links"])) {
        let read = op(port, None, &json!({"op": "read_link", "links": [told["a"]]}).to_string());
        assert_eq!(read["links"][0]["link"]["slots"], json!([told["from"], told["to"], told["ty"]]), "{read}");
        assert_eq!(read["links"][0]["at"].as_u64(), Some(at));
    }
    for (n, (_, after)) in CHANGES.iter().enumerate() {
        assert_eq!(read_whole(port, &ready.files[n]), *after);
    }
}

/// Checks that the write refuses what the word refuses, with the same code,
/// detail and part, and leaves nothing: each fault of a landing, a store's own
/// refusal, a limit, and a part that writes into a private document.
#[test]
fn the_write_refuses_what_the_word_refuses() {
    let ready = Ready::new();
    let port = ready.port;
    let private = owner_draft(port, &ready.bare);
    let (tree, draft) = (ready.tree.clone(), ready.draft.clone());
    let at = head_position(port);
    let private_home = private.clone();
    let cases: Vec<(&str, Option<u64>, Change)> = vec![
        ("second_version", Some(13), Box::new(|p| p.insert(13, p[3].clone()))),
        ("version_not_in_state", Some(5), Box::new(|p| drop(list_mut(&mut p[13]["to"]["addrs"]).remove(2)))),
        ("no_state", None, Box::new(|p| p[14]["ty"] = json!({"addrs": [T_PIECE]}))),
        ("second_state", Some(17), Box::new(|p| p.push(p[14].clone()))),
        ("state_replaces_nothing", Some(14), Box::new(|p| drop(p[14].as_object_mut().map(|m| m.remove("replaces"))))),
        ("place_not_ahead", Some(13), Box::new(|p| p[13]["to"]["addrs"][0] = json!({"part": 14}))),
        ("no_seal", None, Box::new(|p| p[15]["ty"] = json!({"addrs": [T_FIXES]}))),
        ("second_seal", Some(17), Box::new(|p| p.push(p[15].clone()))),
        ("gated_type", Some(16), Box::new(|p| p[16]["ty"] = json!({"addrs": [T_RETRACTION]}))),
        ("gated_type", Some(16), Box::new(|p| p[16]["ty"] = json!({"addrs": [T_ENROLL]}))),
        ("gated_type", Some(16), Box::new(|p| p[16]["ty"] = json!({"addrs": [T_FIXES, T_BINDING]}))),
        ("version_sent_whole", Some(3), Box::new(|p| drop(p[3].as_object_mut().map(|m| m.remove("stretches"))))),
        ("no_first_version", Some(17), Box::new(|p| p.push(json!({"make": "file"})))),
        ("version_not_in_state", Some(17), Box::new(|p| p.push(json!({"make": "file", "ispans": []})))),
        ("private_document", Some(15), Box::new(move |p| p[15]["home"] = json!(draft))),
        ("private_document", Some(16), Box::new(move |p| p[16]["home"] = json!(private_home))),
        ("base_extent_too_large", Some(3), Box::new(|p| p[3]["base_extent"] = json!("11"))),
        ("landing_over_budget", None, Box::new(|p| {
            p[3]["ispans"] = json!(vec![p[3]["ispans"][0].clone(); 70_000]);
            p[3]["stretches"] = json!([{"start": "1", "width": "0", "count": "70000"}]);
        })),
        // What the landing makes, the link behind the state and the board's own
        // note in the draft among it, given by the address that it gets.
        ("address_of_made", Some(16), Box::new(|_| ())),
    ];
    let word = ready.ask(&ready.parts());
    let made = {
        let companion = list(&word["links"]).iter().find(|l| l["ty"] == unit(T_REPLACES)).map(|l| text(&l["a"])).unwrap();
        [companion.clone(), format!("{companion}.7"), format!("{}.0.2.1", ready.draft), text(&word["record"]["version"])]
    };
    let same = |parts: &[Value], expected: &str, part: Option<u64>| {
        let mut told = ready.ask(parts);
        // Signed with a blob that is good over nothing: what is refused for its
        // parts is told ahead of what the signature is good for.
        let mut frame: Value = serde_json::from_str(&with_unverifiable_attest(&frame(&tree, parts))).unwrap();
        frame["op"] = json!("land");
        let mut done = ready.send(&frame);
        assert_eq!((told["op"].take(), done["op"].take()), (json!("land_preview"), json!("land")));
        assert_eq!(told, done);
        let said = if told["code"] == json!("landing_refused") { told["detail"].as_str() } else { told["code"].as_str() };
        assert_eq!((said, told["part"].as_u64()), (Some(expected), part), "{told}");
    };
    for (expected, part, change) in &cases {
        let mut parts = ready.parts();
        change(&mut parts);
        if *expected == "address_of_made" {
            for address in &made {
                parts[16]["to"] = json!({"addrs": [address]});
                same(&parts, expected, *part);
            }
            // A word of the record, quoted in a file by the address it gets.
            let mut parts = ready.parts();
            let record = text(&word["record"]["doc"]);
            parts[3]["ispans"] = json!([{"origin": record, "i_start": format!("{record}.0.1.1"), "width": "3"}]);
            same(&parts, expected, Some(3));
        } else {
            same(&parts, expected, *part);
        }
    }
    // Nothing of all this is left, and the word is what it was.
    let again = ready.ask(&ready.parts());
    assert_eq!((&again["links"], &again["documents"]), (&word["links"], &word["documents"]), "the next write gets the same addresses");
    assert!(head_position(port) >= at);
    assert_eq!(newest_state(port, &ready.tree), [ready.state.clone()]);
}

/// Checks that the look at what has moved is the write's own, asked at its
/// moment: each of the three moved after the word, alone and together, is told
/// ahead of a signature that is missing or bad and of a bad part, and the
/// refused landing costs the next write nothing.
#[test]
fn what_moved_since_the_word_refuses_the_write() {
    for moves in 1..8u8 {
        let ready = Ready::new();
        let (port, signed) = (ready.port, ready.signed.as_str());
        let parts = ready.parts();
        expect_resp(&ready.ask(&parts), "land_preview");
        let frame = ready.signed_frame(&parts);
        let mut expected = json!({});
        if moves & 1 != 0 {
            let mut state: Value = serde_json::from_str(&typed_link_frame(&ready.tree, &[], &[&ready.piece], T_SNAPSHOT)).unwrap();
            state["replaces"] = json!(ready.state);
            expected["state"] = json!(acked_addr(&op(port, Some(signed), &state.to_string())));
        }
        if moves & 2 != 0 {
            let file = &ready.files[4];
            let version = acked_addr(&op(port, Some(signed), &publish_frame_by_stretches(file, (&format!("{file}.1"), 10), None, &[(1, 1, 0)], &[])));
            expected["files"] = json!([{"part": 7, "doc": file, "newest": version}]);
        }
        if moves & 4 != 0 {
            let version = op(port, Some(signed), &publish_frame_by_stretches(&ready.edition, (&ready.sealed, 15), None, &[(1, 1, 0)], &[]));
            expected["sealed"] = json!(acked_addr(&version));
        }
        let at = head_position(port);
        let mut unsigned = frame.clone();
        unsigned.as_object_mut().unwrap().remove("attest");
        let mut bad = frame.clone();
        bad["parts"][16]["ty"] = json!({"addrs": [T_RETRACTION]});
        for frame in [&frame, &unsigned, &bad] {
            let v = ready.send(frame);
            assert_eq!((v["code"].as_str(), &v["moved"]), (Some("landing_moved"), &expected), "moves {moves}: {v}");
            assert_eq!(v["op"], json!("land"));
        }
        assert_eq!(head_position(port), at);
    }
}

/// Checks that of two landings over one state, sent at one moment, one goes in
/// and the other is told what that one moved.
#[test]
fn of_two_landings_at_one_moment_one_goes_in() {
    let ready = Ready::new();
    let port = ready.port;
    let mut word = ready.ask(&ready.parts());
    let first = ready.land(&ready.parts());
    assert_eq!(newest_state(port, &ready.tree).last(), Some(&first.0));
    for round in 0..12 {
        let parts = ready.over(&word);
        // The two differ in one link of the change, so neither is a repeat.
        let mut other = parts.clone();
        other.last_mut().unwrap()["to"] = json!({"addrs": [ready.tree]});
        let foretold = ready.ask(&parts);
        let frames = [ready.signed_frame(&parts), ready.signed_frame(&other)];
        let together = Barrier::new(2);
        let answers: Vec<Value> = std::thread::scope(|s| {
            let sent: Vec<_> = frames.iter().map(|frame| s.spawn(|| { together.wait(); ready.send(frame) })).collect();
            sent.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let (won, lost): (Vec<&Value>, Vec<&Value>) = answers.iter().partition(|v| v["resp"] == json!("ack_addr"));
        assert_eq!((won.len(), lost.len()), (1, 1), "round {round}: {answers:?}");
        assert_eq!(lost[0]["code"], json!("landing_moved"));
        assert_eq!(lost[0]["moved"]["state"], won[0]["addr"]);
        assert_eq!(list(&lost[0]["moved"]["files"]).len(), 10, "every file has moved with it: {}", lost[0]);
        assert_eq!(head_position(port), won[0]["at"].as_u64().unwrap(), "the lost one left nothing");
        word = foretold;
    }
}

/// Checks that a reader who never stops finds the ten files, the newest state
/// and the feed at one landing or at the next, and never two mixed.
#[test]
fn whoever_reads_meanwhile_never_meets_a_part_of_it() {
    let ready = Ready::new();
    let port = ready.port;
    let mut word = ready.ask(&ready.parts());
    ready.land(&ready.parts());
    let done = AtomicBool::new(false);
    /// Tells the reader to stop, also where the writer ends in a panic.
    struct Ends<'a>(&'a AtomicBool);
    impl Drop for Ends<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    std::thread::scope(|s| {
        let ends = Ends(&done);
        let reader = s.spawn(|| {
            let mut looks = 0;
            while !done.load(Ordering::Relaxed) {
                // Every file, by its own address, in one answer.
                let v = op_as_written(port, None, &json!({"op": "doc_metadata", "docs": ready.files}).to_string());
                let ats: BTreeSet<u64> = list(&v["docs"]).iter().map(|d| d["arranged_at"].as_u64().unwrap()).collect();
                assert_eq!(ats.len(), 1, "one landing's versions: {v}");
                // What the feed tells of can be read.
                let at = ats.into_iter().next().unwrap();
                let states = newest_state(port, &ready.tree);
                let row = row_at(port, None, at);
                assert_eq!(row["op"], json!("land"));
                let state = op(port, None, &json!({"op": "read_link", "links": [states.last()]}).to_string());
                assert!(state["links"][0]["at"].as_u64().unwrap() >= at, "the state of the files' landing, or a later one");
                looks += 1;
            }
            looks
        });
        for _ in 0..15 {
            let parts = ready.over(&word);
            word = ready.ask(&parts);
            ready.land(&parts);
        }
        drop(ends);
        assert!(reader.join().unwrap() > 0);
    });
}

fn unsigned_of(frame: &Value) -> Value {
    let mut frame = frame.clone();
    frame.as_object_mut().unwrap().remove("attest");
    frame
}

/// Checks the signature: none, another key's, one for another board, one for
/// another kind of write, and one over a landing that would make something else
/// in what is public. Each is refused and leaves nothing. What is not signed
/// may differ.
#[test]
fn only_the_owners_signature_over_this_very_landing_lets_it_in() {
    let ready = Ready::new();
    let port = ready.port;
    let parts = ready.parts();
    let at = head_position(port);
    let bytes = from_request(&ready, &ready.tree, &parts, &[]);
    let frame = land_frame(&ready.tree, &parts, &bytes, &device_key());
    assert_eq!(verdict(&ready.send(&unsigned_of(&frame))), "credential_refused:attestation_required");
    let refused = |frame: &Value, why: &str| {
        let v = ready.send(frame);
        assert_eq!(verdict(&v), "credential_refused:attestation_invalid:signature", "{why}: {v}");
    };
    refused(&land_frame(&ready.tree, &parts, &bytes, &distinct_key(7)), "a key that is not enrolled");
    let word = |of: &str| bytes.windows(of.len()).position(|w| w == of.as_bytes()).expect("the word");
    let mut other = bytes.clone();
    other[word("skep-entry-v1") + 13 + 4 + "mldsa65-ed25519".len() + 4 + 12] ^= 1;
    refused(&land_frame(&ready.tree, &parts, &other, &device_key()), "another board");
    let mut narrow = frame.clone();
    narrow["attest"]["sig"] = json!("00");
    assert_eq!(verdict(&ready.send(&narrow)), "credential_refused:attestation_invalid:malformed");

    // The same signature, and one thing else in the landing.
    let changes: Vec<(&str, Change)> = vec![
        ("another address", Box::new(|p| p[3]["ispans"][0]["i_start"] = json!(format!("{}.0.1.2", p[3]["ispans"][0]["origin"].as_str().unwrap())))),
        ("another stretch", Box::new(|p| p[3]["stretches"][0]["start"] = json!("2"))),
        ("another file's change", Box::new(|p| { let (a, b) = (p[3]["stretches"].clone(), p[5]["stretches"].clone()); p[3]["stretches"] = b; p[5]["stretches"] = a; let (a, b) = (p[3]["ispans"].clone(), p[5]["ispans"].clone()); p[3]["ispans"] = b; p[5]["ispans"] = a; })),
        ("another home", Box::new(|p| p[16]["home"] = json!(CLAIMANT_DOC1))),
        ("another order in one home", Box::new(|p| p.swap(15, 16))),
        ("another word of the record", Box::new(|p| p[16]["from"]["words"]["spans"][0]["ordinal"] = json!("8"))),
        ("a link more", Box::new(|p| p.push(p[16].clone()))),
        ("a link less", Box::new(|p| drop(p.remove(16)))),
        ("a shorter record", Box::new(|p| p[0]["ispans"][0]["width"] = json!((RECORD.len() - 1).to_string()))),
    ];
    for (why, change) in &changes {
        let mut frame = frame.clone();
        let mut parts = parts.clone();
        change(&mut parts);
        frame["parts"] = json!(parts);
        refused(&frame, why);
    }
    assert_eq!(head_position(port), at, "none of them left anything");

    // Files and links mixed otherwise are the same landing. So are the same
    // words of the record, cut into two runs.
    let mut mixed = parts.clone();
    mixed.swap(3, 4);
    mixed[13]["to"]["addrs"] = json!([[4, 3], [5, 6]].concat().into_iter().chain(7..13).map(|at| json!({"part": at})).collect::<Vec<_>>());
    mixed[14]["from"]["words"]["spans"] = json!([{"ordinal": "1", "width": "3"}, {"ordinal": "4", "width": "4"}]);
    let start = ready.record.rsplit_once('.').unwrap().0.to_string();
    mixed[0]["ispans"] = json!([
        {"origin": ready.draft, "i_start": format!("{start}.1"), "width": "5"},
        {"origin": ready.draft, "i_start": format!("{start}.6"), "width": (RECORD.len() - 5).to_string()},
    ]);
    let mut frame = frame;
    frame["parts"] = json!(mixed);
    expect_resp(&ready.send(&frame), "ack_addr");
}

/// Checks that a key which was retired lands nothing, though its session was
/// opened before, and that another of the owner's keys does.
#[test]
fn a_retired_key_signs_no_landing() {
    let ready = Ready::new();
    let port = ready.port;
    let parts = ready.parts();
    let bytes = from_request(&ready, &ready.tree, &parts, &[]);
    let anchor = land_frame(&ready.tree, &parts, &bytes, &anchor_key());
    let anchored = open_signed_session(port, CLAIMANT_PRINCIPAL, &anchor_key());
    retire_device(port, &anchored);
    let v = op_as_written(port, Some(&anchored), &land_frame(&ready.tree, &parts, &bytes, &device_key()).to_string());
    assert_eq!(verdict(&v), "credential_refused:attestation_invalid:signature", "{v}");
    expect_resp(&op_as_written(port, Some(&anchored), &anchor.to_string()), "ack_addr");
}

/// Retires the claimant's device key by its anchor.
fn retire_device(port: u16, anchored: &str) {
    let fingerprint = skep_identity::Fingerprint::of(&public_key_of(&device_key())).to_hex();
    let atom = signed_atom(port, anchored, CLAIMANT_DOC1, T_RETIRE, &[CLAIMANT_ACCOUNT], &retire_atom(&[&fingerprint]));
    let ordinal = next_content_ordinal(port, Some(anchored), CLAIMANT_DOC1);
    let at = acked_addr(&op(port, Some(anchored), &format!(
        r#"{{"op":"insert","doc":"{CLAIMANT_DOC1}","at":{{"subspace":"1","ordinal":"{ordinal}"}},"values":[{{"atom":{atom}}}],"deposit":"{T_RETIRE}"}}"#
    )));
    expect_resp(&typed_link(port, anchored, CLAIMANT_DOC1, &[&at], &[CLAIMANT_ACCOUNT], T_RETIRE), "ack_addr");
}

/// Checks who is answered what: the same answers as at the word for a guest, a
/// stranger, an account beneath and one above, and a session without a key,
/// whatever stands or has moved there.
#[test]
fn nobody_else_lands_and_nobody_else_learns_anything() {
    let ready = Ready::new();
    let port = ready.port;
    let stranger = seat_stranger(port, 951);
    let beneath = seat_sub_account(port, &ready.bare, 952);
    let above = open_session(port, 0);
    let private = owner_draft(port, &ready.bare);
    let parts = ready.parts();
    let answers = |tree: &str| {
        let mut frame: Value = serde_json::from_str(&with_unverifiable_attest(&frame(tree, &parts))).unwrap();
        frame["op"] = json!("land");
        [Some(stranger.session.as_str()), Some(beneath.session.as_str()), Some(above.as_str()), Some(ready.bare.as_str()), None]
            .map(|token| String::from_utf8(http(port, "POST", "/op", token, frame.to_string().as_bytes()).1).unwrap())
    };
    let before = [answers(&ready.tree), answers(&private)];
    ready.land(&parts);
    acked_addr(&typed_link(port, &ready.bare, &private, &[], &[], T_SNAPSHOT));
    let after = [answers(&ready.tree), answers(&private)];
    assert_eq!(before, after);
    for answers in &before {
        for answer in &answers[..3] {
            assert!(answer.contains(r#""code":"not_owner""#) && !answer.contains("part"), "{answer}");
        }
        assert!(answers[3].contains("signed_session_required"), "{}", answers[3]);
        assert!(answers[4].contains(r#""code":"unauthenticated""#), "{}", answers[4]);
    }
}

/// Checks a landing sent again: under its `id` in its session it is answered
/// as at first and adds no row; without one, under another, in another session
/// and after a restart it is refused as moved, by the state that stands.
#[test]
fn a_landing_sent_again_is_never_in_twice() {
    let ready = Ready::new();
    let port = ready.port;
    let parts = ready.parts();
    let mut frame = ready.signed_frame(&parts);
    frame["id"] = json!("landing-1");
    let answer = ready.send(&frame);
    expect_resp(&answer, "ack_addr");
    let at = head_position(port);
    assert_eq!(ready.send(&frame), answer);
    let mut other = frame.clone();
    other["id"] = json!("landing-2");
    let moved = |v: &Value| {
        assert_eq!((v["code"].as_str(), &v["moved"]["state"]), (Some("landing_moved"), &answer["addr"]), "{v}");
        assert!(v["moved"].get("sealed").is_none(), "{v}");
    };
    moved(&ready.send(&other));
    // The answer is this session's alone.
    let second = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    moved(&op_as_written(port, Some(&second), &frame.to_string()));
    assert_eq!(head_position(port), at);

    let Ready { dir, sd, .. } = ready;
    drop(sd);
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    moved(&op_as_written(port, Some(&signed), &frame.to_string()));
    // The row, the signature and the state are as they were.
    let row = row_at(port, None, answer["at"].as_u64().unwrap());
    assert_eq!((&row["op"], &row["attest"]), (&json!("land"), &frame["attest"]));
    assert!(is_good(&row, &from_what_stands(port, None, &row).unwrap(), &device_key()));
}

/// Checks that two repeats at one moment under one `id` are one landing.
#[test]
fn a_landing_sent_twice_at_one_moment_goes_in_once() {
    let ready = Ready::new();
    let mut frame = ready.signed_frame(&ready.parts());
    frame["id"] = json!("twice");
    let together = Barrier::new(2);
    let answers: Vec<Value> = std::thread::scope(|s| {
        let sent: Vec<_> = (0..2).map(|_| s.spawn(|| { together.wait(); ready.send(&frame) })).collect();
        sent.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(answers[0], answers[1]);
    assert_eq!(head_position(ready.port), answers[0]["at"].as_u64().unwrap());
}

/// Checks that whoever reads the project can check what was signed, from what
/// the board serves and with no account: for the landing of ten files, and for
/// landings whose requests are cut in odd ways.
#[test]
fn anybody_can_check_a_landing_from_what_stands() {
    let quote_twice = |ready: &Ready, p: &mut Vec<Value>| {
        let at = |first: u64, width: u64| json!({"origin": ready.draft, "i_start": format!("{}.{first}", ready.record.rsplit_once('.').unwrap().0), "width": width.to_string()});
        // The words 1 to 6, then 3 to 9 again, then a quote of the sealed
        // words in two runs that follow one another, then the rest.
        let sealed = |first: u64, width: u64| json!({"origin": ready.edition, "i_start": format!("{}.{first}", ready.words), "width": width.to_string()});
        p[0]["ispans"] = json!([at(1, 6), at(3, 7), sealed(2, 3), sealed(5, 2), at(10, 8)]);
        // Words of the record at several ends: its own, the same ones again,
        // quoted ones, and a run over all of them.
        p[14]["from"] = json!({"words": {"part": 0, "spans": [{"ordinal": "2", "width": "9"}, {"ordinal": "12", "width": "8"}]}});
        p[15]["from"] = json!({"words": {"part": 0, "spans": [{"ordinal": "1", "width": "26"}]}});
        p[16]["to"] = json!({"words": {"part": 0, "spans": [{"ordinal": "14", "width": "2"}, {"ordinal": "16", "width": "3"}]}});
    };
    let runs_that_touch = |ready: &Ready, p: &mut Vec<Value>| {
        let sealed = |first: u64, width: u64| json!({"origin": ready.edition, "i_start": format!("{}.{first}", ready.words), "width": width.to_string()});
        // One stretch in three runs that follow one another, and two stretches
        // that touch, whose words do too.
        p[3]["ispans"] = json!([sealed(1, 1), sealed(2, 1), sealed(3, 1)]);
        p[3]["stretches"][0]["count"] = json!("3");
        // A word of the file's own, put in once more.
        let own = json!({"origin": ready.files[1], "i_start": first_word(ready, 1), "width": "1"});
        list_mut(&mut p[4]["ispans"]).push(own);
        p[4]["stretches"][0]["count"] = json!("2");
    };
    let homes_mixed = |ready: &Ready, p: &mut Vec<Value>| {
        let link = |home: Value, to: Value| json!({"make": "link", "home": home, "from": {"addrs": [{"part": 0}]}, "to": to, "ty": {"addrs": [T_FIXES]}});
        p.push(link(json!(CLAIMANT_DOC1), json!({"addrs": [{"part": 15}, {"part": 3}, {"part": 1}]})));
        p.push(link(json!(ready.tree), json!({"spans": [{"start": format!("{}.3", ready.words), "width": "2"}]})));
        p.push(link(json!({"part": 1}), json!({"addrs": [{"part": 17}, {"part": 18}, {"part": 14}]})));
        p.push(link(json!(CLAIMANT_DOC1), json!({"addrs": []})));
        // And the new state last but one, behind other links of the project.
        p.push(link(json!(ready.files[2]), json!({"addrs": [ready.files[2]]})));
    };
    let as_it_is = |_: &Ready, _: &mut Vec<Value>| ();
    let cases: [(&str, &dyn Fn(&Ready, &mut Vec<Value>)); 4] =
        [("ten files", &as_it_is), ("a record cut up", &quote_twice), ("runs that touch", &runs_that_touch), ("homes mixed", &homes_mixed)];
    for (what, change) in cases {
        let ready = Ready::new();
        let mut parts = ready.parts();
        change(&ready, &mut parts);
        let (_, at) = ready.land(&parts);
        let port = ready.port;
        let row = ready.row(None, at);
        let bytes = from_what_stands(port, None, &row).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(bytes, from_request(&ready, &ready.tree, &parts, &[]), "{what}: the signer's bytes and the checker's");
        assert!(is_good(&row, &bytes, &device_key()), "{what}");
        assert!(!is_good(&row, &bytes, &anchor_key()), "{what}: by another key");
        reads_signed(port, None, &row, &parts);
        // What is written there afterwards changes nothing of it.
        ghost_link(port, &ready.signed, &ready.tree, 3);
        assert_eq!(from_what_stands(port, None, &row).unwrap(), bytes, "{what}");
        reads_signed(port, Some(&ready.signed), &row, &parts);
    }
}

/// Where the first word of file `n` was first written.
fn first_word(ready: &Ready, n: usize) -> String {
    ready.addresses(&format!("{}.1", ready.files[n]), 1, 1).remove(0)
}

/// Checks a record staged in a public document: the link that the board notes
/// there is public, the word tells it, and so it is signed.
#[test]
fn a_record_from_a_public_document_is_signed_with_the_link_it_leaves_there() {
    let ready = Ready::new();
    let public = edition_with(ready.port, &ready.signed, RECORD);
    let mut parts = ready.parts();
    parts[0]["draft"] = json!(public);
    parts[0]["ispans"][0]["origin"] = json!(public);
    parts[0]["ispans"][0]["i_start"] = json!(format!("{public}.0.1.1"));
    let word = ready.ask(&parts);
    let noted: Vec<Value> = list(&word["links"]).iter().filter(|l| l["home"] == json!(public)).cloned().collect();
    assert_eq!(noted.len(), 1);
    let bytes = from_request(&ready, &ready.tree, &parts, &noted);
    let v = ready.send(&land_frame(&ready.tree, &parts, &bytes, &device_key()));
    expect_resp(&v, "ack_addr");
    let row = ready.row(None, v["at"].as_u64().unwrap());
    assert!(is_good(&row, &from_what_stands(ready.port, None, &row).unwrap(), &device_key()));
    reads_signed(ready.port, None, &row, &parts);
}

/// Checks a private project: the signature is asked for there too, a link into
/// another private document is refused, and whoever may read the project can
/// check what was signed. The record's words may stand in the project itself.
#[test]
fn a_private_project_is_landed_in_and_checked_alike() {
    let ready = Ready::new();
    let port = ready.port;
    let tree = draft_with(port, &ready.bare, "staged: here");
    let state = acked_addr(&typed_link(port, &ready.bare, &tree, &[], &[], T_SNAPSHOT));
    let own_draft = |parts: &mut Vec<Value>| {
        parts[0] = json!({"make": "record", "draft": tree, "ispans": [{"origin": tree, "i_start": format!("{tree}.0.1.1"), "width": "12"}]});
        parts[16]["from"]["words"]["spans"][0]["width"] = json!("2");
    };
    let mut parts = ready.parts();
    parts[2]["from"] = json!({"addrs": [tree]});
    parts[13]["home"] = json!(tree);
    parts[14]["home"] = json!(tree);
    parts[14]["replaces"] = json!(state);
    let staged_there = { let mut parts = parts.clone(); own_draft(&mut parts); parts };
    let ask = |parts: &[Value]| super::ask(port, Some(&ready.signed), &tree, parts);
    let mut hidden = parts.clone();
    hidden[16]["home"] = json!(ready.draft);
    let v = ask(&hidden);
    assert_eq!((v["detail"].as_str(), v["part"].as_u64()), (Some("private_document"), Some(16)), "{v}");

    // The link that the board notes in the project is told, since whoever reads
    // the project reads it, and so it is signed.
    let word = ask(&staged_there);
    assert_eq!(word["draft"], json!({"doc": tree, "links": 0}));
    let noted: Vec<Value> = list(&word["links"]).iter().filter(|l| l["ty"] == unit(T_CORRESPONDENCE)).cloned().collect();
    assert_eq!(noted.len(), 1);
    let bytes = from_request(&ready, &tree, &staged_there, &noted);
    let frame = land_frame(&tree, &staged_there, &bytes, &device_key());
    assert_eq!(verdict(&ready.send(&unsigned_of(&frame))), "credential_refused:attestation_required");
    let v = ready.send(&frame);
    expect_resp(&v, "ack_addr");
    let row = ready.row(Some(&ready.signed), v["at"].as_u64().unwrap());
    assert!(is_good(&row, &from_what_stands(port, Some(&ready.signed), &row).unwrap(), &device_key()));
    reads_signed(port, Some(&ready.signed), &row, &staged_there);
}

/// Checks a journal that cannot be written: the answer says so, nothing of the
/// landing is there, and the same request goes in once there is room. Where the
/// repair fails too the board halts, and the landing is there after the next
/// start whole, or not at all.
#[test]
fn a_failed_write_of_the_journal_leaves_nothing_or_halts() {
    let ready = Ready::new();
    let (port, daemon) = (ready.port, ready.sd.daemon());
    let parts = ready.parts();
    let word = ready.ask(&parts);
    let at = head_position(port);
    let frame = ready.signed_frame(&parts);
    daemon.fail_the_next_checkpoint_step(Step::JournalBarrier, ErrorKind::StorageFull);
    let v = ready.send(&frame);
    assert_eq!((v["op"].as_str(), v["code"].as_str(), v["disposition"].as_str()), (Some("land"), Some("durability"), Some("retry")), "{v}");
    assert_eq!((head_position(port), newest_state(port, &ready.tree)), (at, vec![ready.state.clone()]));
    let draft_links = |port: u16, token: &str, draft: &str| {
        let q = json!({"home": unit(draft), "from": "any", "to": "any", "ty": "any"});
        list(&op(port, Some(token), &json!({"op": "find_links_ftt", "q": q}).to_string())["addrs"]).len()
    };
    assert_eq!(draft_links(port, &ready.signed, &ready.draft), 0);
    let v = ready.send(&frame);
    assert_eq!(v["addr"], list(&word["links"]).iter().find(|l| l["ty"] == unit(T_SNAPSHOT)).unwrap()["a"], "{v}");

    let parts = ready.over(&word);
    let next = ready.ask(&parts);
    let frame = ready.signed_frame(&parts);
    daemon.fail_the_next_checkpoint_step(Step::JournalBarrier, ErrorKind::StorageFull);
    daemon.fail_the_next_checkpoint_step(Step::JournalRepair, ErrorKind::Other);
    let halted = ready.send(&frame);
    assert_eq!((halted["code"].as_str(), halted["disposition"].as_str()), (Some("poisoned"), Some("halt")), "{halted}");
    assert_eq!(newest_state(port, &ready.tree).last().map(|s| json!(s)), Some(v["addr"].clone()), "the state before it is served");
    assert_eq!(ready.send(&frame)["code"], json!("poisoned"));
    let Ready { dir, sd, tree, files, draft, .. } = ready;
    drop(sd);
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let stands = newest_state(port, &tree).len() == 3;
    let heads: Vec<Value> = files.iter().map(|f| op(port, None, &json!({"op": "doc_metadata", "docs": [f]}).to_string())["docs"][0]["head"].clone()).collect();
    let expected: Vec<Value> = list(if stands { &next["versions"] } else { &word["versions"] }).iter().map(|v| v["version"].clone()).collect();
    assert_eq!(heads, expected, "every file or none");
    assert_eq!(draft_links(port, &signed, &draft), 1);
}

/// Checks that where only the signature's line behind the journal fails, the
/// landing is answered as done and stands, with its signature, after the next
/// start.
#[test]
fn a_failed_line_behind_the_journal_is_no_refusal() {
    let ready = Ready::new();
    let parts = ready.parts();
    let frame = ready.signed_frame(&parts);
    ready.sd.daemon().fail_the_attest_stores_next_write();
    let v = ready.send(&frame);
    expect_resp(&v, "ack_addr");
    assert_eq!(op(ready.port, Some(&ready.bare), &create_frame(CLAIMANT_ACCOUNT, None))["code"], json!("poisoned"));
    let Ready { dir, sd, .. } = ready;
    drop(sd);
    let sd = spawn(dir.path());
    let row = row_at(sd.port(), None, v["at"].as_u64().unwrap());
    assert_eq!((&row["op"], &row["attest"]), (&json!("land"), &frame["attest"]), "{row}");
    assert!(is_good(&row, &from_what_stands(sd.port(), None, &row).unwrap(), &device_key()));
}

/// Checks a landing whose row lost its record: it names no operation and no
/// version's terms, to the owner as to a guest, and the landing stands.
#[test]
fn a_row_that_lost_its_record_names_no_operation() {
    let ready = Ready::new();
    let (state, at) = ready.land(&ready.parts());
    let Ready { dir, sd, tree, .. } = ready;
    drop(sd);
    let log = dir.path().join("commits.log");
    let lines = std::fs::read_to_string(&log).expect("the log");
    let kept: String = lines.lines().filter(|line| serde_json::from_str::<Value>(line).unwrap()["at"].as_u64() != Some(at)).map(|l| format!("{l}\n")).collect();
    assert_ne!(kept.len(), lines.len(), "the premise: the landing has its line");
    std::fs::write(&log, kept).expect("written");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    for token in [Some(signed.as_str()), None] {
        let row = wait_for_row(port, token, at);
        assert!(row["op"].is_null() && row["docs"].is_null(), "{row}");
        assert!(["placed", "base", "base_extent"].iter().all(|term| row.get(*term).is_none_or(Value::is_null)), "{row}");
    }
    assert_eq!(newest_state(port, &tree).last(), Some(&state));
}

/// The row at `at` once the feed's walk has made it again.
fn wait_for_row(port: u16, token: Option<&str>, at: u64) -> Value {
    let page = || http(port, "GET", &format!("/changes?since={}&limit=1", at - 1), token, b"");
    wait_until("the feed to be made again", WAIT, || page().0 == 200);
    let row = json(&page().1)["changes"][0].clone();
    assert_eq!(row["at"].as_u64(), Some(at), "{row}");
    row
}

/// Checks that a landing waits for its turn as any write does and is refused at
/// once where every place is taken, and that one which can be refused
/// beforehand takes none.
#[test]
fn what_can_be_refused_beforehand_takes_no_place_among_the_writes() {
    let ready = Ready::new();
    let port = ready.port;
    let parts = ready.parts();
    let frame = ready.signed_frame(&parts);
    let mut held = Vec::new();
    while let Some(permit) = ready.sd.daemon().try_hold_write_permit() {
        held.push(permit);
    }
    let (status, body) = http(port, "POST", "/op", Some(&ready.signed), frame.to_string().as_bytes());
    assert_eq!((status, &json(&body)["error"], &json(&body)["op"]), (503, &json!("write_busy"), &json!("land")));
    let stranger = seat_token(port, 961);
    assert_eq!(op_as_written(port, Some(&stranger), &frame.to_string())["code"], json!("not_owner"));
    let mut large = frame.clone();
    large["parts"][3]["ispans"] = json!(vec![parts[3]["ispans"][0].clone(); 70_000]);
    large["parts"][3]["stretches"] = json!([{"start": "1", "width": "0", "count": "70000"}]);
    assert_eq!(ready.send(&large)["code"], json!("landing_over_budget"));
    drop(held);
    expect_resp(&ready.send(&frame), "ack_addr");
    // At a past position it is a write, and refused as one.
    let asked = json!({"at": head_position(port), "frame": frame}).to_string();
    let (status, body) = http(port, "POST", "/op-at", Some(&ready.signed), asked.as_bytes());
    assert_eq!((status, json(&body)), (400, json!({"error": "write_at_history"})));
}

/// A session of a principal that owns nothing here. No write is needed for it,
/// so it can be had while every place among the writes is taken.
fn seat_token(port: u16, _id: u64) -> String {
    open_session(port, 0)
}

/// Checks that however much of a landing's bytes a stop leaves in the journal,
/// the next start has every file, link and word of it or none, and that where
/// it stands its signature does too: with the lines behind the journal written
/// and without.
#[test]
fn a_journal_cut_anywhere_in_a_landing_opens_with_all_of_it_or_none() {
    let ready = Ready::new();
    let parts = ready.parts();
    let word = ready.ask(&parts);
    let copies = tempfile::tempdir().expect("tempdir");
    let (before, after) = (copies.path().join("before"), copies.path().join("after"));
    copy_board(ready.dir.path(), &before);
    let (state, at) = ready.land(&parts);
    copy_board(ready.dir.path(), &after);
    let segments = |dir: &Path| -> Vec<(std::path::PathBuf, u64)> {
        let mut all: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "wal")).collect();
        all.sort_by_key(|p| std::fs::metadata(p).unwrap().modified().unwrap());
        all.into_iter().map(|p| { let len = std::fs::metadata(&p).unwrap().len(); (p, len) }).collect()
    };
    let journal = |dir: &Path| {
        let mut found = Vec::new();
        let mut open = vec![dir.to_path_buf()];
        while let Some(dir) = open.pop() {
            found.extend(segments(&dir));
            open.extend(std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.is_dir()));
        }
        found
    };
    let grown: Vec<(std::path::PathBuf, u64, u64)> = journal(&after).into_iter().filter_map(|(path, len)| {
        let was = std::fs::metadata(before.join(path.strip_prefix(&after).unwrap())).map_or(0, |m| m.len());
        (len != was).then_some((path, was, len))
    }).collect();
    let [(segment, was, len)] = grown.as_slice() else { panic!("one segment holds it: {grown:?}") };
    let name = segment.strip_prefix(&after).unwrap();
    let step = ((len - was) / 9).max(1);
    let cuts = (0..9).map(|n| was + n * step).chain([was + 1, len - 1, *len]);
    let mut stood = 0;
    for (n, cut) in cuts.enumerate() {
        let dir = copies.path().join(format!("cut-{n}"));
        copy_board(&after, &dir);
        if n % 2 == 0 {
            // Stopped before the lines behind the journal were written.
            for file in ["commits.log", "feed-attest.log"] {
                std::fs::copy(before.join(file), dir.join(file)).expect("the line taken back");
            }
        }
        std::fs::OpenOptions::new().write(true).open(dir.join(name)).unwrap().set_len(cut).unwrap();
        let sd = spawn(&dir);
        let port = sd.port();
        let heads: Vec<Value> = ready.files.iter().map(|f| op(port, None, &json!({"op": "doc_metadata", "docs": [f]}).to_string())["docs"][0]["head"].clone()).collect();
        let whole = cut == *len;
        let expected: Vec<Value> = list(&word["versions"]).iter().map(|v| if whole { v["version"].clone() } else { v["base"].clone() }).collect();
        assert_eq!(heads, expected, "cut {cut} of {was} to {len}");
        assert_eq!(newest_state(port, &ready.tree).last() == Some(&state), whole);
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        let q = json!({"home": unit(&ready.draft), "from": "any", "to": "any", "ty": "any"});
        let noted = op(port, Some(&signed), &json!({"op": "find_links_ftt", "q": q}).to_string());
        assert_eq!(list(&noted["addrs"]).len(), usize::from(whole), "the staging draft: {noted}");
        if whole {
            stood += 1;
            let row = wait_for_row(port, Some(&signed), at);
            assert!(row["attest"]["sig"].is_string(), "the signature is kept: {row}");
        }
    }
    assert_eq!(stood, 1);
}

/// Checks that a picture which the landing's record holds counts as used from
/// the commit on: a pass that clears unused uploads leaves its file, though the
/// lease has run out and the draft that held it holds it no more.
#[test]
fn a_picture_in_the_record_is_used_from_the_commit_on() {
    let ready = Ready::new();
    let port = ready.port;
    let picture = seeded_bytes(3_000, 5);
    put_whole(port, &ready.bare, &picture);
    let draft = owner_draft(port, &ready.bare);
    assert_eq!(insert_cell(port, &ready.bare, &draft, &picture, 3_000), "ok");
    let before = ready.sd.daemon().index_counts();
    let mut parts = ready.parts();
    parts[0] = json!({"make": "record", "draft": draft, "ispans": [
        {"origin": draft, "i_start": format!("{draft}.0.1.1"), "width": "1"},
        {"origin": ready.edition, "i_start": format!("{}.1", ready.words), "width": "12"},
    ]});
    let (_, at) = ready.land(&parts);
    let after = ready.sd.daemon().index_counts();
    assert_ne!(after, before, "the record's own cell is entered with the commit");
    let row = ready.row(None, at);
    assert!(is_good(&row, &from_what_stands(port, None, &row).unwrap(), &device_key()), "a cell in the record is checked by its value");
    let record = list(&row["docs"]).iter().map(text).find(|d| trunk_of_str(d) != *d && !ready.files.contains(&trunk_of_str(d))).expect("the record's version");
    let (start, _) = image_ispans(port, None, &record, 1, 1).remove(0);
    let (status, _) = get(port, &format!("/blob?i={start}"));
    assert_eq!(status, 200, "anybody can fetch it");
    ready.sd.daemon().advance_media_clock_ms(30 * 24 * 3600 * 1000);
    expect_resp(&op(port, Some(&ready.bare), &delete_frame(&draft, 1, 1, head_position(port))), "ack");
    wait_until("the board's own first pass", WAIT, || ready.sd.daemon().prune_now().is_some());
    let file = ready.dir.path().join("blobs").join("blake3").join(blob_hex(&picture));
    assert!(file.is_file(), "a picture in use is kept");
    // The next start counts the same references out of the journal.
    let Ready { dir, sd, .. } = ready;
    drop(sd);
    let sd = spawn(dir.path());
    wait_until("the index to be made again", WAIT, || sd.daemon().index_rebuild_report().is_some());
    assert_eq!(sd.daemon().index_counts(), after);
}

/// Checks that whoever follows the board is told of a landing once.
#[test]
fn whoever_follows_the_board_is_told_once() {
    let ready = Ready::new();
    let port = ready.port;
    let before = head_position(port);
    let mut told = Sse::connect(port);
    assert_eq!(told.expect_commit(), before);
    let (_, at) = ready.land(&ready.parts());
    assert_eq!(told.expect_commit(), at);
    let page = json(&http(port, "GET", &format!("/changes?since={before}"), None, b"").1);
    let rows: Vec<u64> = list(&page["changes"]).iter().map(|row| row["at"].as_u64().unwrap()).collect();
    assert_eq!(rows, [at]);
    // The next thing that is told is the next write.
    let next = acked_addr(&typed_link(port, &ready.signed, &ready.tree, &[], &[], T_FIXES));
    let at = op(port, None, &json!({"op": "read_link", "links": [next]}).to_string())["links"][0]["at"].as_u64();
    let heard = told.expect_commit();
    assert!(Some(heard) >= at, "{heard}");
}

/// Numbers by lot, the same ones for one seed.
struct Lot(u64);

impl Lot {
    /// A number below `n`.
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }

    fn one<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len() as u64) as usize]
    }
}

/// Lands `rounds` landings drawn by lot, one after another in one project, and
/// checks each from what stands, with no account.
///
/// A landing changes some of the ten files, each at stretches that may touch,
/// put in nothing, or take all of a file out; what it puts in comes from the
/// sealed words, from another file, from the file itself or from a private
/// draft. Its record places words twice and quotes others. Its links stand in
/// four kinds of home, mixed among the files, and lead to whatever stands
/// ahead of them.
pub fn landings_by_lot(seed: u64, rounds: usize) {
    let ready = Ready::new();
    let port = ready.port;
    let lot = &mut Lot(seed);
    let quoted_draft = draft_with(port, &ready.bare, "private words");
    let (mut state, _) = ready.land(&ready.parts());
    let links = {
        let q = json!({"home": "any", "from": unit(&ready.tree), "to": "any", "ty": unit(T_READ_WITH)});
        let found = op(port, None, &json!({"op": "find_links_ftt", "q": q}).to_string());
        text(&found["addrs"][0]).split(".0.2.").next().unwrap().to_string()
    };
    let mut files: Vec<(String, u64)> = CHANGES.iter().zip(&ready.files).map(|((_, after), file)| (format!("{file}.2"), after.len() as u64)).collect();
    for round in 0..rounds {
        let words: String = (0..6 + lot.below(30)).map(|_| *lot.one(&['a', 'b', ' ', '-', 'q', 'z'])).collect();
        let draft = draft_with(port, &ready.bare, &words);
        let ispan = |lot: &mut Lot, of: &str, start: &str, len: u64| {
            let first = 1 + lot.below(len);
            let width = 1 + lot.below((len - first + 1).min(5));
            (json!({"origin": of, "i_start": format!("{start}.{first}"), "width": width.to_string()}), width)
        };
        // The record: some of its own words, perhaps the same ones again, and
        // some quoted.
        let (mut ispans, mut extent) = (Vec::new(), 0);
        for _ in 0..1 + lot.below(5) {
            let (piece, width) = match lot.below(4) {
                0 => ispan(lot, &ready.edition, &ready.words, SEALED.len() as u64),
                _ => ispan(lot, &draft, &format!("{draft}.0.1"), words.len() as u64),
            };
            ispans.push(piece);
            extent += width;
        }
        // The board counts a landing's record by its staging draft, so one
        // word of that is always in it.
        let (own, width) = ispan(lot, &draft, &format!("{draft}.0.1"), words.len() as u64);
        ispans.push(own);
        extent += width;
        let mut parts = vec![json!({"make": "record", "draft": draft, "ispans": ispans})];
        let mut pending: Vec<Value> = Vec::new();
        let homes = [ready.tree.clone(), links.clone(), CLAIMANT_DOC1.to_string(), ready.files[7].clone()];
        let end = |lot: &mut Lot, ahead: u64| -> Value {
            match lot.below(4) {
                0 => json!({"spans": (0..lot.below(3)).map(|_| { let (i, _) = ispan(lot, &ready.edition, &ready.words, 15); json!({"start": i["i_start"], "width": i["width"]}) }).collect::<Vec<_>>()}),
                1 => {
                    let spans: Vec<Value> = (0..1 + lot.below(3)).map(|_| {
                        let first = 1 + lot.below(extent);
                        json!({"ordinal": first.to_string(), "width": (1 + lot.below(extent - first + 1)).to_string()})
                    }).collect();
                    json!({"words": {"part": 0, "spans": spans}})
                }
                _ => json!({"addrs": (0..lot.below(4)).map(|_| if lot.below(3) == 0 { json!(lot.one(&homes)) } else { json!({"part": lot.below(ahead)}) }).collect::<Vec<_>>()}),
            }
        };
        let mut next = files.clone();
        let mut versions = Vec::new();
        for (n, (base, extent)) in files.iter().enumerate() {
            if lot.below(2) == 0 && !(n == 9 && versions.is_empty()) {
                continue;
            }
            if lot.below(3) == 0 {
                let ahead = parts.len() as u64;
                let (from, to) = (end(lot, ahead), end(lot, ahead));
                parts.push(json!({"make": "link", "home": lot.one(&homes), "from": from, "to": to, "ty": {"addrs": [T_FIXES]}}));
            }
            let (mut stretches, mut ispans, mut at, mut now) = (Vec::new(), Vec::new(), 1, *extent);
            for _ in 0..1 + lot.below(3) {
                if at > extent + 1 {
                    break;
                }
                let start = at + lot.below((extent + 2 - at).min(3));
                let mut width = lot.below((extent + 2 - start).min(6));
                let mut count = lot.below(4);
                if width + count == 0 {
                    if start <= *extent { width = 1 } else { count = 1 }
                }
                for _ in 0..count {
                    let other = lot.below(10) as usize;
                    let (piece, wide) = match lot.below(5) {
                        0 => ispan(lot, &quoted_draft, &format!("{quoted_draft}.0.1"), 13),
                        1 => ispan(lot, &ready.files[other], &format!("{}.0.1", ready.files[other]), 10),
                        2 => ispan(lot, &ready.files[n], &format!("{}.0.1", ready.files[n]), 10),
                        _ => ispan(lot, &ready.edition, &ready.words, SEALED.len() as u64),
                    };
                    ispans.push(piece);
                    now += wide;
                }
                now -= width;
                stretches.push(json!({"start": start.to_string(), "width": width.to_string(), "count": count.to_string()}));
                at = start + width + u64::from(width == 0);
            }
            versions.push(parts.len());
            parts.push(json!({"make": "version", "doc": ready.files[n], "base": base, "base_extent": extent.to_string(), "stretches": stretches, "ispans": ispans}));
            let (file, number) = base.rsplit_once('.').unwrap();
            next[n] = (format!("{file}.{}", number.parse::<u64>().unwrap() + 1), now);
        }
        let piece = parts.len();
        parts.push(json!({"make": "link", "home": ready.tree, "from": {"addrs": []}, "to": {"addrs": versions.iter().map(|at| json!({"part": at})).collect::<Vec<_>>()}, "ty": {"addrs": [T_PIECE]}}));
        for _ in 0..lot.below(4) {
            let ahead = parts.len() as u64;
            let (from, to) = (end(lot, ahead), end(lot, ahead));
            pending.push(json!({"make": "link", "home": lot.one(&homes), "from": from, "to": to, "ty": {"addrs": [T_FIXES]}}));
        }
        let words_of = |lot: &mut Lot| json!({"words": {"part": 0, "spans": [{"ordinal": (1 + lot.below(extent)).to_string(), "width": "1"}]}});
        pending.push(json!({"make": "link", "home": ready.tree, "from": words_of(lot), "to": {"addrs": [{"part": piece}]}, "ty": {"addrs": [T_SNAPSHOT]}, "replaces": state}));
        pending.push(json!({"make": "link", "home": lot.one(&homes), "from": words_of(lot), "to": {"addrs": [ready.sealed]}, "ty": {"addrs": [T_SEALED_FOR]}}));
        while !pending.is_empty() {
            let at = lot.below(pending.len() as u64) as usize;
            parts.push(pending.remove(at));
        }
        let signed = from_request(&ready, &ready.tree, &parts, &[]);
        let v = ready.send(&land_frame(&ready.tree, &parts, &signed, &device_key()));
        assert_eq!(v["resp"], json!("ack_addr"), "seed {seed}, round {round}: {v}\n{}", json!(parts));
        let row = ready.row(None, v["at"].as_u64().unwrap());
        let stands = from_what_stands(port, None, &row).unwrap_or_else(|e| panic!("seed {seed}, round {round}: {e}"));
        assert!(stands == signed && is_good(&row, &stands, &device_key()), "seed {seed}, round {round}: {}", json!(parts));
        reads_signed(port, None, &row, &parts);
        state = text(&v["addr"]);
        files = next;
    }
}

/// Checks landings drawn by lot, each from what stands and with no account, by
/// the checker of these tests and by skep's own client.
#[test]
fn landings_drawn_by_lot_can_each_be_checked() {
    landings_by_lot(7, 15);
}
