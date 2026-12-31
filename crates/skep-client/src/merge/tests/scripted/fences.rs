//! The fences the merge module keeps, over the scripted board.
//!
//! The suite checks that the one class scan the module sends is the
//! journal's find, that `head_of` is one read of the document and finds a
//! version whatever row tells of it, that a composition and a landing read nothing at a
//! position, so a busy history pool stops neither, and that a walk of the
//! drafts supplement asks the wire's whole page.

use super::*;
use crate::merge::reads::position_of;

/// A COMPOSITION AND A LANDING REBUILD NO PAST STATE (skep #1144; the
/// owner's ruling of 2026-11-22): the race shape composed and landed by a
/// shot, and a draft side composed and landed by a shot — its words read
/// by identity — or in its draft, send no frame through `/op-at`, every
/// read at the head, the sides that can change fenced and every value read
/// at the head. So a board whose history pool answers `history_busy` to
/// every read at a position composes and lands each all the same, the pool
/// never asked (the mutant that leaves any read at the composition's
/// position meets the busy pool and refuses `HistoryBusy`).
#[test]
fn a_composition_and_a_landing_read_nothing_at_a_position_and_a_busy_history_stops_neither() {
    let draft_side = Inputs { sides: vec![Side::Draft { at: a(S), position: None }], ..race_inputs() };
    let race = World::race as fn() -> World;
    let cells = [
        ("the race shape, by a shot", race, race_inputs(), false),
        ("a draft side, by a shot", World::window_and_draft, draft_side.clone(), false),
        ("a draft side, in its draft", World::window_and_draft, draft_side, true),
    ];
    for busy in [0, 10] {
        for (cell, world, inputs, in_draft) in &cells {
            let mut w = world();
            w.busy = busy;
            let (dialer, board, signer, session) = signed_in(w);
            let merged = compose(board, Some(session.token()), inputs)
                .unwrap_or_else(|e| panic!("{cell}, busy {busy}: {e:?}"));
            let landing = if *in_draft {
                draft_landing(&session, &signer, Some(a(S)))
            } else {
                shot(&session, &signer)
            };
            land(board, &merged, landing).unwrap_or_else(|e| panic!("{cell}, busy {busy}: {e:?}"));
            let ops = dialer.ops();
            assert!(ops.iter().all(|o| !o.starts_with("at:")), "{cell}: nothing read at a position: {ops:?}");
            assert_eq!(dialer.world().busy, busy, "{cell}: the history pool never asked");
        }
    }
}

/// THE ONE CLASS SCAN IS THE JOURNAL'S FIND: of every link query the
/// module sends — composing, landing, looking a record up, finding the
/// journal — the ones that walk every home under an account are the
/// default journal's find, `window_ftt` pages of one link with `home` the
/// merger's account and `ty` the kind (the `journal` module's doc): one
/// page for each record written with no journal named into an account
/// holding none, and for `journal::of` one page past each journal and one
/// more; every other page, a record lookup's, constrains `to`, and every
/// `find_links_ftt` constrains `to` or `from`, or a `home` naming one
/// document, and takes no permit (wire.md §Link discovery
/// reads). A record written into a journal named sends no class scan. The
/// frame constructors answer the same test.
#[test]
fn the_one_class_scan_the_module_sends_is_the_journals_find() {
    let class_scan = |q: &Value| {
        let home = q["home"][0]["start"].as_str();
        let one_document =
            home.is_some_and(|h| crate::address::document_of(h).as_deref() == Some(h));
        q["to"] == "any" && q["from"] == "any" && !one_document
    };
    let (dialer, board, signer, session) = signed_in(World::race());
    let merged = compose(board, Some(session.token()), &race_inputs()).expect("composed");
    land(board, &merged, shot(&session, &signer)).expect("landed");
    current(board, Some(&token()), &a(K), &merged.key).expect("the lookup");
    let found = journal::of(board, &merger(&session, &signer), &a(K), None).expect("the journal");
    let journal = dialer.frames("insert")[0]["doc"]
        .as_str()
        .expect("the record's journal")
        .to_string();
    assert_eq!(
        found.to_string(),
        journal,
        "the premise: `journal::of` finds the journal minted"
    );
    let queries = dialer.frames("find_links_ftt");
    assert!(
        queries.iter().all(|f| !class_scan(&f["q"])),
        "no class scan: {queries:?}"
    );
    let (lookups, pages): (Vec<Value>, Vec<Value>) = dialer.frames("window_ftt").into_iter().partition(|page| page["q"]["to"] != "any");
    assert!(!lookups.is_empty(), "the premise: the lookups sent their reads");
    assert!(lookups.iter().all(|page| !class_scan(&page["q"])), "no class scan: {lookups:?}");
    for page in &pages {
        let q = &page["q"];
        assert!(class_scan(q), "{q}");
        assert_eq!(
            (
                q["home"][0]["start"].as_str(),
                q["ty"][0]["start"].as_str(),
                page["n"].as_u64()
            ),
            (Some(ACCOUNT), Some(K), Some(1)),
            "{page}"
        );
    }
    let cursors: Vec<&Value> = pages.iter().map(|page| &page["cur"]).collect();
    assert_eq!(
        cursors,
        [&Value::Null, &Value::Null, &json!(format!("{journal}.0.3"))],
        "the landing's record into an account holding none, then `journal::of` past the journal"
    );
    // The record written into a journal named: no class scan.
    let (dialer, board, signer) = open(World::race());
    dialer.world().doc("1.0.1.0.68", false, ACCOUNT, Vec::new());
    let session = sign_in(&board, &signer);
    let merged = compose(&board, Some(session.token()), &race_inputs()).expect("composed");
    let named = Landing::Shot {
        merger: merger(&session, &signer),
        draft: None,
        answers: Answers::default(),
        journal: Some(a("1.0.1.0.68")),
    };
    land(&board, &merged, named).expect("landed");
    assert_eq!(
        dialer.frames("insert")[0]["doc"],
        "1.0.1.0.68",
        "the premise: the record in the journal named"
    );
    assert!(
        dialer.frames("find_links_ftt").iter().all(|f| !class_scan(&f["q"])),
        "no class scan: {:?}",
        dialer.frames("find_links_ftt")
    );
    assert!(
        dialer.frames("window_ftt").iter().all(|f| !class_scan(&f["q"])),
        "no page of the account's homes: {:?}",
        dialer.frames("window_ftt")
    );
    for frame in [
        frames::find_links_ftt(K, D),
        frames::window_ftt(K, D, None, 1),
        frames::find_links_ftt_from(K, D),
        frames::find_links_ftt_home(K, DOC1),
    ] {
        assert!(!class_scan(&frame["q"]), "no class scan: {frame}");
    }
    let account = frames::unit_span(ACCOUNT).as_array().cloned().unwrap_or_default();
    let kind = frames::unit_span(K).as_array().cloned().unwrap_or_default();
    let walked = frames::window_four(
        frames::Slot::Spans(&account),
        frames::Slot::Any,
        frames::Slot::Any,
        frames::Slot::Spans(&kind),
        None,
        1,
    );
    for frame in [frames::find_links_ftt_home(K, ACCOUNT), walked] {
        assert!(class_scan(&frame["q"]), "an account's homes, walked: {frame}");
    }
}

/// THE HEAD IS THE NEWEST VERSION THE BOARD NAMES: `head_of` is one read of
/// the document and no walk of its feed. A daughter made later does not move
/// it, a shot does, and a document with no version, public or private, has
/// none.
#[test]
fn head_of_reads_the_newest_version_off_the_document() {
    let mut w = World::race();
    w.doc(E, true, ACCOUNT, vec![ispan(E, 1, 3)]);
    let (dialer, board, signer) = open(w);
    let head = |doc: &str| head_of(&board, Some(&token()), &a(doc)).expect("read");
    assert_eq!(head(D), Some(a(&format!("{D}.2"))), "the daughter's later row does not move the head");
    assert_eq!(head(E), None, "a public document with no version");
    assert_eq!(head(K), None, "a private one");
    assert_eq!(head(&format!("{D}.1")), None, "a version has none of its own");
    assert_eq!(dialer.ops(), ["doc_metadata"; 4], "one read each, and no page of the feed");
    let session = sign_in(&board, &signer);
    let merged = compose(&board, Some(session.token()), &race_inputs()).expect("composed");
    land(&board, &merged, shot(&session, &signer)).expect("landed");
    assert_eq!(head(D), Some(a(&format!("{D}.3"))));
}

/// Returns the race's world with the version `D.3` made since, "the cat sat"
/// with "big " in it and its last word gone, as a row of `op` naming `docs`
/// tells of it; as no row under `D` does, where `op` is `None`.
fn made_since(op: Option<&'static str>, docs: &[&str]) -> World {
    let mut w = World::race();
    w.member(&format!("{D}.3"), vec![ispan(D, 1, 4), ispan(D, 12, 4), ispan(D, 5, 3)], Some(15));
    let row = w.rows.last_mut().expect("the version's row");
    match op {
        Some(op) => {
            row.op = op;
            row.docs = docs.iter().map(ToString::to_string).collect();
        }
        // A publication's row that lost its record names no document, so none
        // tells of a version of `D`.
        None => drop(w.rows.pop()),
    }
    w
}

/// A MERGE GOES OVER THE NEWEST VERSION, WHATEVER ROW TELLS OF IT
/// (CHANGE-SETS-1393, CHANGE-SETS-1394): the row of a landing, which names
/// the tree first; that of a `version`; one of an operation nobody knows; and
/// none at all, the publication's row having lost its record. The composition
/// over the head read so names it, and holds its words.
#[test]
fn a_merge_goes_over_the_newest_version_whatever_row_tells_of_it() {
    let newest = format!("{D}.3");
    let other = format!("{E}.4");
    let cells: [(&str, Option<&'static str>, Vec<&str>); 4] = [
        ("a landing", Some("land"), vec![Z, &other, &newest, S]),
        ("a version", Some("version"), vec![&newest]),
        ("an operation nobody knows", Some("transmute"), vec![Z, &newest]),
        ("a row that lost its record", None, vec![]),
    ];
    for (cell, op, docs) in cells {
        let (_, board, _, session) = signed_in(made_since(op, &docs));
        let head = head_of(board, Some(session.token()), &a(D)).expect("read").expect("a head");
        assert_eq!(head, a(&newest), "{cell}");
        let merged = compose(board, Some(session.token()), &Inputs { head: head.clone(), ..race_inputs() }).unwrap_or_else(|e| panic!("{cell}: {e:?}"));
        assert_eq!(merged.record.sides[0], SideAt::Member { at: head, role: Role::Head }, "{cell}: the record names the head");
        assert_eq!(merged.head_extent, 11, "{cell}: the newest version's words");
    }
}

/// AN ANSWER THAT NAMES NO HEAD IS A FAULT AND NEVER A DOCUMENT WITH NO
/// VERSION (SP-14), and so is a document that is not there or is not the
/// reader's.
#[test]
fn a_head_that_does_not_read_is_never_no_version() {
    for odd in [json!(7), json!("no address"), json!({"at": D})] {
        let mut w = World::race();
        w.damaged = vec![("doc_metadata", "/docs/0/head", odd.clone())];
        let (_, board, _) = open(w);
        let got = head_of(&board, Some(&token()), &a(D));
        assert!(matches!(got, Err(Refusal::Halt(_))), "{odd}: {got:?}");
    }
    let mut w = World::race();
    w.damaged = vec![("doc_metadata", "/docs/0", json!({"doc": D, "published": true, "owner": ACCOUNT}))];
    let (_, board, _) = open(w);
    let got = head_of(&board, Some(&token()), &a(D));
    assert!(matches!(got, Err(Refusal::Halt(_))), "no head at all: {got:?}");
    let mut w = World::race();
    w.withheld.insert(D.to_string());
    let (_, board, _) = open(w);
    assert_eq!(head_of(&board, Some(&token()), &a(D)), Err(Refusal::Unreadable(a(D))));
    assert_eq!(head_of(&board, Some(&token()), &a("1.0.1.0.99")), Err(Refusal::NoSuchDocument(a("1.0.1.0.99"))));
}

/// THE COMMIT THAT MADE A VERSION is found by a landing's row as by a
/// publication's, and by no row of an operation nobody knows.
#[test]
fn the_position_of_a_version_is_read_off_a_landings_row_too() {
    let newest = format!("{D}.3");
    let at = |w: World| {
        let made = w.position;
        let (_, board, _) = open(w);
        let token = token();
        let found = position_of(&Reader::new(&board, Some(&token), OnEnd::Rerun), &a(&newest)).expect("walked");
        (found, made)
    };
    for (op, docs) in [("publish", vec![newest.as_str(), S]), ("version", vec![&newest]), ("land", vec![Z, &newest, S])] {
        let (found, made) = at(made_since(Some(op), &docs));
        assert_eq!(found, Some(made), "{op}");
    }
    assert_eq!(at(made_since(Some("transmute"), &[Z, &newest])).0, None, "never taken for a publication");
}

/// NO MERGE WENT OUT IN A LANDING: a landing's row names the versions that it
/// made and the draft that its record was staged in, and no version of a page
/// is told from it as a merge of that draft, nor a merge as what the version
/// was published from.
#[test]
fn a_landings_row_tells_of_no_merge_that_went_out() {
    let newest = format!("{D}.3");
    let (_, board, _) = open(made_since(Some("land"), &[Z, &newest, S]));
    let token = token();
    assert_eq!(crate::merge::gate::went_in(&board, Some(&token), &a(D), &a(S)).expect("walked"), None);
    let kind = race_inputs().kind;
    let taken = crate::merge::gate::taken_in(&board, Some(&token), ACCOUNT, &kind, &a(&newest), &a(S)).expect("walked");
    assert!(taken.is_none());
}

/// A WALK OF THE DRAFTS SUPPLEMENT ASKS THE WIRE'S WHOLE PAGE: a draft's own
/// rows carry no `attest`, so every walk over them asks 4096 rows a page, the
/// wire's most, and the walk that judges a draft with no recorded base reads
/// its 600 and its 1,200 plain rows in one `GET /changes` each (the mutant
/// asking the default 256 a page reads three and five).
#[test]
fn a_walk_of_the_drafts_supplement_asks_the_wires_whole_page() {
    for plain in [600, 1200] {
        let mut w = World::window_and_draft();
        for _ in 0..plain {
            w.position += 1;
            let at = w.position;
            w.rows.push(FeedRow {
                at,
                op: "set_arrangement",
                docs: vec![S.into()],
                terms: Some((None, None)),
            });
        }
        let (dialer, board, _) = open(w);
        assert_eq!(
            baseless_landing(&board, Some(&token()), &a(S)),
            Ok(None),
            "{plain} rows, no landing"
        );
        let pages: Vec<String> = dialer
            .ops()
            .into_iter()
            .filter(|o| o.starts_with("GET /changes?"))
            .collect();
        assert_eq!(pages.len(), 1, "{plain} rows: {pages:?}");
        assert!(pages[0].contains("limit=4096"), "{pages:?}");
    }
}
