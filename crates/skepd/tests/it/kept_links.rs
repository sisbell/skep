//! A judgment and a landing's links, kept for good where they stand in public
//! (CHANGE-SETS-1088, CHANGE-SETS-1298), over the wire: by each way in which a
//! link is taken back, a `nullify` wherever it is filed and a publication's
//! two lists; what stays their writer's, the same links in private and the
//! links that lead from a change; and `GET /kept`, by which a client learns of
//! it before it writes (CHANGE-SETS-1417).
//!
//! Each refusal is asked of a signed owner on a claimed board, so that no
//! other refusal can stand for it, and each is followed by the reads that
//! would show a link gone: a guest's search by the type, by its parent and by
//! the link's end, and the board's position.

use serde_json::{json, Value};
use skep_core::commits::{
    hide_a_type_from_the_seed, refuse_the_seeds_commit_once, unhide_every_type_from_the_seed,
};
use skep_registry::{commons_type, definition_at, vocabulary};

use crate::common::{
    acked_addr, addrs_of, claim_board, claimant_sessions, draft_with, expect_resp, get, head_position, header, http, http_full,
    json as parsed, nullify_frame, op, open_signed_session, owner_draft, device_key,
    publish_frame, published_edition, spawn, spawn_a_board_of_its_own, spawn_unclaimed, typed_link, CLAIMANT_DOC1,
    CLAIMANT_PRINCIPAL,
};

/// The commons' type subspace: a type is this and its path.
const TYPES: &str = "1.1.0.1.0.1.0.3";

/// Each type at which a link is kept: every kind, both parents, and beneath
/// each parent a number that has no row yet.
const KEPT: [&str; 8] = ["63.8", "63.8.1", "63.8.2", "63.8.3", "63.8.4", "67", "67.1", "67.2"];

/// The eight rows this family of types came with, by path.
const ROWS: [&[u32]; 8] = [
    &[63, 8],
    &[63, 8, 1],
    &[63, 8, 2],
    &[63, 8, 3],
    &[66],
    &[66, 1],
    &[67],
    &[67, 1],
];

fn ty(path: &str) -> String {
    format!("{TYPES}.{path}")
}

/// The path above `path`; a one-ordinal type is its own.
fn parent(path: &str) -> &str {
    path.rsplit_once('.').map_or(path, |(above, _)| above)
}

fn unit_span(addr: &str) -> Value {
    let width = format!("{}1", "0.".repeat(addr.split('.').count() - 1));
    json!([{"start": addr, "width": width}])
}

/// Whether a search with `token` finds `link`: by its type, by the parent, and
/// by its `to`. Asserts that the three agree.
fn found(port: u16, token: Option<&str>, link: &str, path: &str, to: &str) -> bool {
    let search = |path: &str, to: Value| {
        let q = json!({"home": "any", "from": "any", "to": to, "ty": unit_span(&ty(path))});
        let v = op(port, token, &json!({"op": "find_links_ftt", "q": q}).to_string());
        addrs_of(&v).iter().any(|a| a == link)
    };
    let by = [
        search(path, json!("any")),
        search(parent(path), json!("any")),
        search(path, unit_span(to)),
    ];
    assert!(by.iter().all(|b| *b == by[0]), "3.{path}: type, parent, end: {by:?}");
    by[0]
}

fn nullify(port: u16, token: &str, home: &str, target: &str) -> Value {
    op(port, Some(token), &nullify_frame(home, target))
}

/// A rejection's code, its detail and its disposition.
fn refusal(v: &Value) -> (String, String, String) {
    let rej = expect_resp(v, "rejected");
    let word = |k: &str| rej[k].as_str().unwrap_or_default().to_string();
    (word("code"), word("detail"), word("disposition"))
}

fn refused(code: &str, detail: &str) -> (String, String, String) {
    (code.into(), detail.into(), "permanent".into())
}

/// Asks `GET /kept` for the type at `path`: the answer, whole.
fn kept(port: u16, path: &str) -> Value {
    let (st, body) = get(port, &format!("/kept?type={}", ty(path)));
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    parsed(&body)
}

/// A publication that writes three words of `draft` into `edition` and names
/// `members` beside them.
fn publication(edition: &str, draft: &str, members: Value) -> String {
    let words = crate::common::ispan(draft, &format!("{draft}.0.1.1"), 3);
    let mut frame: Value =
        serde_json::from_str(&publish_frame(edition, None, Some(draft), &[words])).expect("a frame");
    for (k, v) in members.as_object().expect("members") {
        frame[k] = v.clone();
    }
    frame.to_string()
}

/// Checks that nobody takes back a judgment or a landing's link that stands
/// in public, by a `nullify` wherever it is filed, and that a restart keeps it.
///
/// The writer is refused with the retraction beside the link, in another
/// published document and in a private one; another account is answered
/// `not_owner`, as at any link. After each the link is found and the position
/// stands. The board is then stopped and started again over the same folder,
/// and the same is asked once more.
#[test]
fn a_public_judgment_or_landings_link_is_taken_back_by_nobody_wherever_it_is_filed() {
    let (dir, sd, port, signed, bare) = claimant_sessions();
    let home = published_edition(port, &signed);
    let elsewhere = published_edition(port, &signed);
    let private = owner_draft(port, &bare);
    let links: Vec<(&str, String)> = KEPT
        .iter()
        .map(|path| (*path, acked_addr(&typed_link(port, &signed, &home, &[&home], &[CLAIMANT_DOC1], &ty(path)))))
        .collect();
    let (_, other) = crate::common::bootstrap_delegate(port, 961);
    let hold = |port: u16, signed: &str| {
        let before = head_position(port);
        for (path, link) in &links {
            for filed in [&home, &elsewhere, &private] {
                let v = nullify(port, signed, filed, link);
                assert_eq!(refusal(&v), refused("credential_refused", "nullify_audit_view"), "3.{path}: {v}");
            }
            assert!(found(port, None, link, path, CLAIMANT_DOC1), "3.{path} stands");
        }
        assert_eq!(head_position(port), before, "the refusals commit nothing");
    };
    hold(port, &signed);
    for (path, link) in &links {
        let v = nullify(port, &other, &home, link);
        assert_eq!(refusal(&v).0, "not_owner", "3.{path}: another account: {v}");
    }
    sd.shutdown();

    let sd = spawn(dir.path());
    let port = sd.port();
    hold(port, &open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key()));
    sd.shutdown();
}

/// Checks that a publication can end no public judgment or landing's link in
/// either of its two lists, and is refused whole.
///
/// `retract` and `originals` each name the link behind one that passes the
/// class; the entry's index is named, nothing commits, the edition has no
/// version, and the link is found.
#[test]
fn a_publication_that_names_one_in_either_list_is_refused_whole() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let home = published_edition(port, &signed);
    let edition = published_edition(port, &signed);
    let draft = draft_with(port, &bare, "abc");
    let passes = acked_addr(&typed_link(port, &signed, &home, &[&home], &[CLAIMANT_DOC1], &ty("66.1")));
    for path in KEPT {
        let link = acked_addr(&typed_link(port, &signed, &home, &[&home], &[CLAIMANT_DOC1], &ty(path)));
        let before = head_position(port);
        for (members, code) in [
            (json!({"retract": [passes, link]}), "retract_refused"),
            (json!({"originals": [{"old": passes}, {"old": link}]}), "original_refused"),
        ] {
            let v = op(port, Some(&signed), &publication(&edition, &draft, members));
            assert_eq!(refusal(&v), refused(code, "audit_view"), "3.{path}: {v}");
            assert_eq!(v["site"], json!({"index": 1}), "3.{path}: the entry: {v}");
            assert_eq!(head_position(port), before, "3.{path}: nothing of it stands");
            assert!(found(port, None, &link, path, CLAIMANT_DOC1), "3.{path} stands");
        }
    }
    // The same publication, naming the link that leads from a change alone,
    // lands and ends it: the premise that the class is what refused above.
    let v = op(port, Some(&signed), &publication(&edition, &draft, json!({"retract": [passes]})));
    assert_eq!(acked_addr(&v), format!("{edition}.1"), "{v}");
    assert!(!found(port, None, &passes, "66.1", CLAIMANT_DOC1), "it is taken back");
    sd.shutdown();
}

/// Checks that one written as part of a publication is kept as one written by
/// itself.
#[test]
fn one_written_by_a_publication_is_kept_too() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let home = published_edition(port, &signed);
    for path in ["63.8.1", "67.1"] {
        let edition = published_edition(port, &signed);
        let draft = draft_with(port, &bare, "abc");
        let entry = json!({"home": home, "from": {"member": [{"ordinal": "1", "width": "3"}]},
            "to": {"addrs": [CLAIMANT_DOC1]}, "ty": {"addrs": [ty(path)]}});
        acked_addr(&op(port, Some(&signed), &publication(&edition, &draft, json!({"links": [entry]}))));
        let q = json!({"home": "any", "from": "any", "to": "any", "ty": unit_span(&ty(path))});
        let written = addrs_of(&op(port, None, &json!({"op": "find_links_ftt", "q": q}).to_string()));
        assert_eq!(written.len(), 1, "3.{path}: {written:?}");
        let v = nullify(port, &signed, &home, &written[0]);
        assert_eq!(refusal(&v), refused("credential_refused", "nullify_audit_view"), "3.{path}: {v}");
        assert!(found(port, None, &written[0], path, CLAIMANT_DOC1), "3.{path} stands");
    }
    sd.shutdown();
}

/// Checks what stays its writer's to take back.
///
/// A judgment and a landing's link in a private document, with the retraction
/// beside it and in a public one; the links that lead from a change, in
/// public too; and a link whose type slot names a kept type and another, which
/// the board knows for no class, as it keeps no such link of any class.
#[test]
fn a_private_one_a_changes_link_and_one_with_two_types_are_their_writers_to_take_back() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let home = published_edition(port, &signed);
    let private = owner_draft(port, &bare);
    let taken = |link: &str, filed: &str, path: &str| {
        assert!(found(port, Some(&signed), link, path, CLAIMANT_DOC1), "3.{path} stands first");
        let v = nullify(port, &signed, filed, link);
        assert_eq!(v["resp"].as_str(), Some("ack_addr"), "3.{path} filed in {filed}: {v}");
        assert!(!found(port, Some(&signed), link, path, CLAIMANT_DOC1), "3.{path} is taken back");
    };
    let write = |home: &str, path: &str| {
        acked_addr(&typed_link(port, &signed, home, &[home], &[CLAIMANT_DOC1], &ty(path)))
    };
    for path in KEPT {
        taken(&write(&private, path), &private, path);
        taken(&write(&private, path), &home, path);
    }
    for path in ["66", "66.1", "66.2"] {
        taken(&write(&home, path), &home, path);
        taken(&write(&private, path), &private, path);
    }
    for (path, second) in [("63.8.1", "63.8.2"), ("67.1", "5")] {
        let frame = json!({"op": "make_link", "home": home, "from": {"addrs": [home]},
            "to": {"addrs": [CLAIMANT_DOC1]}, "ty": {"addrs": [ty(path), ty(second)]}});
        taken(&acked_addr(&op(port, Some(&signed), &frame.to_string())), &home, path);
    }
    sd.shutdown();
}

/// Checks that a judgment or a landing's link whose slot names its one type
/// twice is kept in public.
///
/// It names no other type, and every search by the type finds it, so whoever
/// reads it goes by it. In private it is its writer's to take back, and so is
/// a snapshot written so in public, as every link of another class.
#[test]
fn one_whose_type_is_named_twice_is_kept_too() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let home = published_edition(port, &signed);
    let private = owner_draft(port, &bare);
    for (home, path, stays) in [
        (&home, "63.8.1", true),
        (&home, "67.1", true),
        (&private, "63.8.1", false),
        (&private, "67.1", false),
        (&home, "31.1", false),
    ] {
        let frame = json!({"op": "make_link", "home": home, "from": {"addrs": [home]},
            "to": {"addrs": [CLAIMANT_DOC1]}, "ty": {"addrs": [ty(path), ty(path)]}});
        let link = acked_addr(&op(port, Some(&signed), &frame.to_string()));
        assert!(found(port, Some(&signed), &link, path, CLAIMANT_DOC1), "3.{path} stands first");
        let v = nullify(port, &signed, home, &link);
        assert_eq!(v["resp"].as_str() == Some("rejected"), stays, "3.{path} in {home}: {v}");
        assert_eq!(found(port, Some(&signed), &link, path, CLAIMANT_DOC1), stays, "3.{path} in {home}");
    }
    sd.shutdown();
}

/// Checks what `GET /kept` answers, and whom.
///
/// Yes at a judgment and at a landing's links, at each kind, each parent and a
/// number with no row; no at the types beside them, at an ordinary one, and at
/// a class that waits on more than its home. It is asked with no session of a
/// board that nobody has claimed, and of a claimed one with a token that names
/// no session, and moves no position. A query that asks for no one type is
/// refused by name. No cache may store an answer, a refusal among them.
#[test]
fn a_client_asks_whether_a_type_is_kept_and_learns_it_of_each() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_unclaimed(dir.path());
    let port = sd.port();
    let asked = |port: u16| {
        let before = head_position(port);
        for path in KEPT.into_iter().chain(["31.1", "42", "61", "90"]) {
            assert_eq!(kept(port, path), json!({"kept_in_public": true, "type": ty(path)}));
        }
        for path in ["66", "66.1", "63", "63.1", "63.7", "68", "5", "9", "14", "27.1", "28", "56", "64", "65.1"] {
            assert_eq!(kept(port, path), json!({"kept_in_public": false, "type": ty(path)}));
        }
        assert_eq!(head_position(port), before, "to ask writes nothing");
    };
    asked(port);
    claim_board(port);
    asked(port);
    let path = format!("/kept?type={}", ty("63.8.1"));
    let (st, body) = http(port, "GET", &path, Some("0123456789abcdef"), b"");
    assert_eq!((st, parsed(&body)), (200, json!({"kept_in_public": true, "type": ty("63.8.1")})));

    let judgment = ty("63.8");
    let zeros = kept(port, "063.8");
    assert_eq!(zeros, json!({"kept_in_public": true, "type": judgment}), "the daemon's own spelling");
    for path in [format!("/kept?type={judgment}"), "/kept".into()] {
        let (_, headers, _) = http_full(port, "GET", &path, None, b"");
        assert_eq!(header(&headers, "Cache-Control"), Some("no-store"), "{path}");
    }
    for query in [
        String::new(),
        "?".into(),
        "?type=".into(),
        "?type=judgment".into(),
        "?type=1.0".into(),
        format!("?type={judgment}&type={judgment}"),
        format!("?type={judgment}&at=1"),
        format!("?of={judgment}"),
    ] {
        let (st, body) = get(port, &format!("/kept{query}"));
        let v = parsed(&body);
        assert_eq!((st, v["error"].as_str()), (400, Some("malformed_kept")), "{query:?}: {v}");
        assert!(v.get("kept_in_public").is_none(), "{query:?}: no answer that reads as one: {v}");
    }
    sd.shutdown();
}

/// Checks the examples and the types that wire.md gives for the question.
///
/// The document's example is what the daemon answers to it, byte for byte, and
/// the two types it tells a client to ask for are the two parents.
#[test]
fn the_wire_documents_example_of_the_question_is_the_daemons_answer() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/wire.md")).expect("wire.md");
    let at = text.find("**`GET /kept?type=<address>`**").expect("the question's own paragraph");
    let section = &text[at..];
    let section = &section[..section.find("**The published head document**").expect("the next paragraph head")];
    let example = section.lines().find(|l| l.starts_with("{\"kept_in_public\":")).expect("the example");
    let asked = serde_json::from_str::<Value>(example).expect("json")["type"].as_str().expect("a type").to_string();
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_unclaimed(dir.path());
    let (st, body) = get(sd.port(), &format!("/kept?type={asked}"));
    assert_eq!((st, std::str::from_utf8(&body).expect("text")), (200, example));
    for path in ["63.8", "67"] {
        assert!(section.contains(&format!("`{}`", ty(path))), "it names 3.{path}");
    }
    sd.shutdown();
}

/// Checks that a start refused at any of the eight rows leaves a board that
/// serves, says which row it lacks, keeps these links and answers yes, and
/// that the next start writes the rest, none twice.
#[test]
fn a_start_refused_at_any_of_the_eight_rows_keeps_these_links_and_the_next_writes_the_rows() {
    let defines = ty("50");
    let defined = |port: u16, a: &str| {
        let q = json!({"home": "any", "from": "any", "to": unit_span(a), "ty": unit_span(&defines)});
        addrs_of(&op(port, None, &json!({"op": "find_links_ftt", "q": q}).to_string()))
            .into_iter()
            .filter(|l| crate::common::read_link(port, None, l)["slots"][1] == unit_span(a))
            .count()
    };
    for ordinals in ROWS {
        let row = definition_at(&commons_type(ordinals)).expect("a row");
        // The seed's commits: the insert, the publish, `defines`' link, then a
        // link for each other row in path order.
        let place = vocabulary()
            .iter()
            .filter(|d| d.ordinals != [50])
            .position(|d| d.address == row.address)
            .expect("in the table");
        let dir = tempfile::tempdir().expect("tempdir");
        refuse_the_seeds_commit_once(dir.path(), 4 + place);
        {
            let sd = spawn_a_board_of_its_own(dir.path());
            let port = sd.port();
            let said = sd.daemon().lines_said();
            assert!(
                said.iter().any(|l| l.starts_with("failure: link-type registry") && l.contains(&format!("{} ({})", row.address, row.name))),
                "the refused row is named: {said:?}"
            );
            assert_eq!(defined(port, &row.address.to_string()), 0, "{}: not written", row.name);
            let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
            for path in ["63.8.1", "67.1"] {
                assert_eq!(kept(port, path)["kept_in_public"], json!(true), "3.{path}, {} lacking", row.name);
                let link = acked_addr(&typed_link(port, &signed, CLAIMANT_DOC1, &[CLAIMANT_DOC1], &[CLAIMANT_DOC1], &ty(path)));
                let v = nullify(port, &signed, CLAIMANT_DOC1, &link);
                assert_eq!(refusal(&v), refused("credential_refused", "nullify_audit_view"), "{v}");
            }
            sd.shutdown();
        }
        let sd = spawn(dir.path());
        for ordinals in ROWS {
            let a = commons_type(ordinals).to_string();
            assert_eq!(defined(sd.port(), &a), 1, "{a}: one row after {} was refused", row.name);
        }
        sd.shutdown();
    }
}

/// Checks that a board seeded before the eight rows gains them at its next
/// start and keeps from then on what stood there early.
///
/// The rows are hidden from the first start. A judgment and a landing's link
/// written then, in public, are found at the next start and refused
/// retraction. The start after that writes nothing.
#[test]
fn a_board_seeded_before_the_eight_rows_gains_them_and_keeps_what_stood_there_early() {
    let dir = tempfile::tempdir().expect("tempdir");
    for ordinals in ROWS {
        hide_a_type_from_the_seed(dir.path(), commons_type(ordinals));
    }
    let sd = spawn_a_board_of_its_own(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let early: Vec<(&str, String)> = ["63.8.2", "67.1", "66.1"]
        .map(|path| (path, acked_addr(&typed_link(port, &signed, CLAIMANT_DOC1, &[CLAIMANT_DOC1], &[CLAIMANT_DOC1], &ty(path)))))
        .into();
    let before = head_position(port);
    sd.shutdown();
    unhide_every_type_from_the_seed(dir.path());

    let sd = spawn(dir.path());
    let port = sd.port();
    let gained = head_position(port);
    assert_eq!(gained, before + 3 + 7 + 8 * 3, "one insert, one publish and eight links");
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    for (path, link) in &early[..2] {
        let v = nullify(port, &signed, CLAIMANT_DOC1, link);
        assert_eq!(refusal(&v), refused("credential_refused", "nullify_audit_view"), "3.{path}: {v}");
        assert!(found(port, None, link, path, CLAIMANT_DOC1), "3.{path} stands");
    }
    sd.shutdown();

    let sd = spawn(dir.path());
    assert_eq!(head_position(sd.port()), gained, "the next start writes nothing");
    sd.shutdown();
}
