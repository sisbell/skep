//! What the reader lacks is never taken for a forgery: a row that lost its record, a
//! signature that is lost, cut away or of another kind, a request that fails.

use skep_client::board::HEAD_MEMBER_1;
use skep_client::verify::word::{Again, Other, Side, WayOn};
use skep_client::Halt;

use super::lies::{link, meta, row, Told};
use super::*;
use crate::common::{bare, board, spawn};

const T_NOTE: &str = "1.1.0.1.0.1.0.3.13";

fn told(judged: &Judged) -> (&Met, Side, WayOn, Again) {
    let Word::NotDeterminable(told) = &judged.word else { panic!("{judged:?}") };
    (&told.met, told.side, told.way_on, told.again)
}

/// What a row can lack, each with whose doing it is, what can be done, and whether it lasts.
#[test]
fn what_a_row_lacks_is_said_and_whose_doing_it_is() {
    let rig = Rig::new();
    let (page, version) = rig.file("words");
    let notes = rig.document();
    let note = rig.names(&notes, &[], &[&version], T_NOTE, None);
    let guests = |lie: Told, address: &str| word(&rig.lying(lie), address);
    for address in [&version, &note] {
        let at = rig.word(address).act.unwrap().position;
        let attest = |to: fn(&mut Value)| guests(row(at, to), address);
        let judged = attest(|one| one["attest"] = Value::Null);
        assert_eq!(told(&judged), (&Met::SignatureLost(at), Side::Board, WayOn::OperatorRestoresOrAuthorAnew, Again::Lasts));
        let judged = attest(|one| drop(one.as_object_mut().unwrap().remove("attest")));
        assert_eq!(told(&judged), (&Met::RowCut(at), Side::Reader, WayOn::AskByAnAccount, Again::Lasts));
        let judged = attest(|one| one["attest"]["alg"] = json!("<unknown tag 9>"));
        assert_eq!(told(&judged), (&Met::UnknownAlgorithm("<unknown tag 9>".to_string()), Side::Reader, WayOn::NewerBuild, Again::Lasts));
        assert_eq!(met(&attest(|one| one["attest"]["sig"] = json!("not hex"))), &Met::SignatureUnread(at));
        // Kept back with no trace it may read unsigned, and that says what was there.
        let hidden = attest(|one| {
            one.as_object_mut().unwrap().remove("attest");
            one["key"] = json!("bare");
        });
        assert_eq!(hidden.word, Word::Unsigned(WhatWasThere::Nothing));
        let short = attest(|one| one["attest"]["sig"] = json!("00ff"));
        assert!(matches!(short.word, Word::Unsigned(WhatWasThere::WrongWidth { bytes: 2, expected: 3373, .. })), "{short:?}");
        // The row itself, and a feed that is still being made again.
        let nothing: Told = Box::new(move |path, _, told| {
            if path.starts_with("/changes") {
                told["changes"] = json!([]);
            }
        });
        assert_eq!(told(&guests(nothing, address)), (&Met::NoRow(at), Side::Board, WayOn::OperatorRestores, Again::NotKnown));
        let making: Told = Box::new(move |path, _, told| {
            if path.starts_with("/changes") {
                *told = json!({"error": "feed_rebuilding", "status of the answer": 503});
            }
        });
        assert_eq!(told(&guests(making, address)), (&Met::RowsBeingMade, Side::Board, WayOn::AskAgain, Again::MayHelp));
        let no_record: Told = Box::new(|_, asked, told| {
            if asked["op"] == "retrieve_v" && asked["specs"][0]["doc"] == HEAD_MEMBER_1 {
                told["items"] = json!([]);
            }
        });
        assert_eq!(met(&guests(no_record, address)), &Met::NoFirstRecord);
    }
    // The positions and the terms of a version.
    assert_eq!(met(&guests(meta(&version, |one| one["at"] = Value::Null), &version)), &Met::NoPosition(version.clone()));
    assert_eq!(met(&guests(meta(&page, |one| one["at"] = Value::Null), &version)), &Met::NoPosition(page.clone()));
    assert_eq!(met(&guests(link(&note, |one| one["at"] = Value::Null), &note)), &Met::NoPosition(note.clone()));
    assert_eq!(told(&guests(meta(&version, |one| one["placed"] = Value::Null), &version)), (&Met::NoTerms(version.clone()), Side::Board, WayOn::None, Again::Lasts));
    assert_eq!(met(&guests(meta(&version, |one| drop(one.as_object_mut().unwrap().remove("stretches"))), &version)), &Met::NoTerms(version.clone()));
}

/// A request that fails, whichever, gives no word; and the same reader, asked again, gives
/// the word that it would have given. The board is as it was.
#[test]
fn a_request_that_fails_gives_no_word_and_asking_again_does() {
    let rig = Rig::new();
    let notes = rig.document();
    let (_, first) = rig.file("words");
    let page = skep_client::address::document_of(&first).unwrap();
    let second = rig.publishes(&Publishes {
        doc: Some(&page),
        base: Some((&first, 5)),
        runs: vec![Placed::New(None, "new")],
        links: vec![Out { home: &notes, from: At::Places(&[(1, 2)]), to: At::Addresses(&[&first]), ty: T_NOTE }],
        ..Publishes::default()
    });
    let note = rig.names(&notes, &[], &[&second], T_NOTE, None);
    let stood = rig.board.health().unwrap().log_position();
    for address in [&second, &note] {
        let (honest, sent) = rig.door(None, |_, _, _| {});
        let expected = word(&honest, address);
        assert!(is_signed(&expected));
        let requests = sent.load(Ordering::SeqCst);
        assert!(requests > 8);
        for cut in 0..requests {
            let (board, _) = rig.door(Some(cut), |_, _, _| {});
            let reader = Reader::new(&board, None);
            assert!(matches!(reader.word_of(address), Err(Halt::Dial(_))), "request {cut} of {requests}");
            assert_eq!(reader.rests_on(), None);
            assert_eq!(reader.word_of(address).unwrap(), expected, "after request {cut}");
        }
    }
    assert_eq!(rig.board.health().unwrap().log_position(), stood);
}

/// A reader that is given less never says *signed* of an act that reads unsigned to one
/// that is given all: whichever answer comes back with nothing in it.
#[test]
fn a_reader_that_is_given_less_never_says_signed() {
    let rig = Rig::new();
    let (_, version) = rig.file("words");
    let notes = rig.document();
    let (note, other) = (rig.names(&notes, &[], &[&version], T_NOTE, None), rig.names(&notes, &[], &[&notes], T_NOTE, None));
    let rows = sweep::rows(rig.board, None);
    let signature = |act: &str| rows.iter().find(|row| row["at"].as_u64() == rig.word(act).act.map(|act| act.position)).unwrap()["attest"].clone();
    for (act, another) in [(&version, signature(&note)), (&note, signature(&other))] {
        let at = rig.word(act).act.unwrap().position;
        let forged = || row(at, { let another = another.clone(); move |one| one["attest"] = another.clone() });
        let (whole, sent) = rig.door(None, forged());
        assert!(matches!(word(&whole, act).word, Word::Unsigned(_)));
        for less in 0..sent.load(Ordering::SeqCst) {
            for nothing in [true, false] {
                let (asked_so_far, lie) = (AtomicUsize::new(0), forged());
                let board = rig.lying(move |path, asked, told| {
                    lie(path, asked, told);
                    if asked_so_far.fetch_add(1, Ordering::SeqCst) == less {
                        empty(told, nothing);
                    }
                });
                if let Ok(judged) = Reader::new(&board, None).word_of(act) {
                    assert!(!is_signed(&judged), "{act}, with less of answer {less}: {judged:?}");
                }
            }
        }
    }
}

/// Takes each list of an answer out of it, or puts nothing in the place of each entry.
fn empty(told: &mut Value, lists: bool) {
    for (_, member) in told.as_object_mut().into_iter().flatten() {
        match member {
            Value::Array(list) if lists => list.clear(),
            Value::Array(list) => list.iter_mut().for_each(|one| *one = Value::Null),
            _ => {}
        }
    }
}

/// Rows that the board made again from its journal: a lone link reads signed, and a
/// publication with its links in the version and in its own document; one with a link in
/// another document cannot be told, and one out of a draft only by who may read it.
#[test]
fn a_row_that_lost_its_record_is_never_a_forgery() {
    let mut rig = Rig::new();
    let notes = rig.document();
    let (page, first) = rig.file("words");
    let own = Placed::Own(format!("{page}.0.1.1"), b"word");
    let (to_first, from_page) = ([first.as_str()], [page.as_str()]);
    let here = vec![Out { home: "member", from: At::Addresses(&["member"]), to: At::Addresses(&to_first), ty: T_NOTE }, Out { home: &page, from: At::Addresses(&from_page), to: At::Addresses(&["member"]), ty: T_NOTE }];
    let there = Out { home: &notes, from: At::Addresses(&["member"]), to: At::Addresses(&to_first), ty: T_NOTE };
    let inside = rig.publishes(&Publishes { doc: Some(&page), base: Some((&first, 5)), runs: vec![own.clone()], links: here.clone(), ..Publishes::default() });
    let outside = rig.publishes(&Publishes { doc: Some(&page), base: Some((&inside, 4)), runs: vec![own.clone()], links: [here, vec![there]].concat(), ..Publishes::default() });
    let drafted = rig.publishes(&Publishes { doc: Some(&page), base: Some((&outside, 4)), runs: vec![own, Placed::New(None, "new")], ..Publishes::default() });
    let note = rig.names(&notes, &[], &[&first], T_NOTE, None);
    let state = rig.names(&notes, &[], &[&first], T_SNAPSHOT, Some(&note));
    let links: Vec<String> = [&inside, &outside].iter().flat_map(|version| publication_of(&rig.word(version)).links.iter().map(|link| link.address.clone()).collect::<Vec<_>>()).collect();
    let keyed = sweep::rows(rig.board, None).into_iter().filter(|row| row.get("attest").is_some()).count();

    // The board loses the file that its rows stand in, and makes them again.
    rig._daemon.take().unwrap().shutdown();
    std::fs::remove_file(rig.dir.path().join("board/commits.log")).expect("the rows' file");
    let daemon = spawn(&rig.dir.path().join("board"), true);
    let again = board(daemon.port());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while matches!(met_or_none(&again, &note), Some(Met::RowsBeingMade)) {
        assert!(std::time::Instant::now() < deadline, "the rows are made again");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let rows = sweep::rows(&again, None);
    assert!(rows.iter().filter(|row| row["at"].as_u64() > Some(504)).all(|row| row["docs"].is_null()), "the premise: no row names a document");
    assert!(keyed > 0);
    for address in [&note, &state, &inside] {
        assert!(is_signed(&word(&again, address)), "{address}: {:?}", word(&again, address));
    }
    let token = bare(&again, 1);
    let by_the_author = |address: &str| Reader::new(&again, Some(&token)).word_of(address).unwrap();
    for (link, publication) in links.iter().zip([&inside, &inside, &outside, &outside, &outside]) {
        let judged = word(&again, link);
        assert_eq!(is_signed(&judged), *publication == inside, "{link}: {judged:?}");
    }
    let at = |address: &str| word(&again, address).act.unwrap().position;
    let judged = word(&again, &outside);
    assert_eq!(told(&judged), (&Met::RecordLostAndUnfit(at(&outside)), Side::Board, WayOn::OperatorRestoresOrAuthorAnew, Again::Lasts));
    let judged = word(&again, &drafted);
    assert_eq!(told(&judged), (&Met::RecordLost(at(&drafted)), Side::Reader, WayOn::AskByAnAccount, Again::Lasts));
    assert!(is_signed(&by_the_author(&drafted)), "{:?}", by_the_author(&drafted));
    // A document that its owner made, and an addition, are no act that is put together.
    assert_eq!(met(&word(&again, &page)), &Met::NotPutTogether(Other::Document));
}

fn met_or_none(board: &Board, address: &str) -> Option<Met> {
    match word(board, address).word {
        Word::NotDeterminable(told) => Some(told.met),
        _ => None,
    }
}
