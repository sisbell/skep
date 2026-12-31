//! Each look on which a word rests, held by itself: a board that serves what only that look
//! can tell from the truth, and honest acts that a look must not stop.

use skep_client::address::doc_1_of;
use skep_client::board::{Scope, HEAD_MEMBER_1, T_CLAIM, T_ENROLL};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::sign::signer_from_seed;
use skep_client::verify::word::{Before, Begins, KeyGap, Retired};
use skep_client::Halt;
use skep_identity::{Enrollment, Fingerprint};

use super::lies::{both, entry, link, meta, row, values, Told};
use super::shapes::text;
use super::*;
use crate::common::{bare, wire_enroll, wire_retire, wire_session};

const T_NOTE: &str = "1.1.0.1.0.1.0.3.13";
const T_DISAVOWAL: &str = "1.1.0.1.0.1.0.3.58.2";

fn enrols(signer: &HybridSigner) -> [Enrollment; 1] {
    [Enrollment::new(HybridSigner::public_key(signer).clone(), false, Some("a key".into())).expect("a label")]
}

/// The hand of another key of the owner's.
fn hand(rig: &Rig, signer: HybridSigner) -> Rig {
    let session = handshake(rig.board, Scope::Content, &signer, 1, Site::Session).expect("a session");
    let token = session.token().clone();
    Rig { bare: bare(rig.board, 1), session, token, signer, board: rig.board, account: ACCOUNT.to_string(), _daemon: None, dir: tempfile::tempdir().expect("a folder") }
}

/// Serves `found` as all that a search for links of the type `ty` finds.
fn finds(ty: &'static str, found: &[&str]) -> Told {
    let found: Vec<String> = found.iter().map(|one| one.to_string()).collect();
    Box::new(move |_, asked, told| {
        if asked["op"] == "find_links_ftt" && asked["q"]["ty"][0]["start"] == ty {
            told["addrs"] = json!(found);
        }
    })
}

/// Serves `more` too where a search for links of the type `ty` is made.
fn finds_too(ty: &'static str, more: &str) -> Told {
    let more = more.to_string();
    Box::new(move |_, asked, told| {
        if asked["op"] == "find_links_ftt" && asked["q"]["ty"][0]["start"] == ty {
            told["addrs"].as_array_mut().unwrap().push(json!(more));
        }
    })
}

/// Serves the link at `address` with this type and this one address at the slot `slot`.
fn as_if(address: &str, ty: &str, slot: usize, end: &str) -> Told {
    let (ty, end) = (frames::unit_span(ty), frames::unit_span(end));
    link(address, move |one| {
        one["link"]["slots"][2] = ty.clone();
        one["link"]["slots"][slot] = end.clone();
    })
}

/// A link that is no claim is not taken for one where the board hides the claim: neither
/// one of another type, nor one that leads from somebody else or from more than the
/// claimant, nor one that stands in another document. Of two claims the first counts.
#[test]
fn a_link_that_is_no_claim_is_not_taken_for_it() {
    let rig = Rig::new();
    let (_, version) = rig.file("words");
    let (home, elsewhere) = (doc_1_of(ACCOUNT), rig.document());
    let here = rig.names(&home, &[], &[&version], T_NOTE, None);
    let there = rig.names(&elsewhere, &[], &[&version], T_NOTE, None);
    let two_ends = {
        let (one, two) = (as_if(&here, T_CLAIM, 0, ACCOUNT), frames::unit_span("1.0.2")[0].clone());
        both(vec![one, link(&here, move |one| one["link"]["slots"][0].as_array_mut().unwrap().push(two.clone()))])
    };
    for (what, lie, served) in [
        ("another type", as_if(&here, T_NOTE, 0, ACCOUNT), &here),
        ("from another account", as_if(&here, T_CLAIM, 0, "1.0.2"), &here),
        ("from two accounts", two_ends, &here),
        ("in another document", as_if(&there, T_CLAIM, 0, ACCOUNT), &there),
    ] {
        let judged = word(&rig.lying(both(vec![finds(T_CLAIM, &[served]), lie])), &version);
        assert_eq!(met(&judged), &Met::NoClaim { claimant: Some(ACCOUNT.to_string()) }, "{what}");
    }
    let second = both(vec![finds_too(T_CLAIM, &here), as_if(&here, T_CLAIM, 0, ACCOUNT)]);
    assert!(is_signed(&word(&rig.lying(second), &version)), "what stands between a claim and a later one is above the claim");
}

/// Key records count in the order of their positions: one that a key signed counts for
/// nothing behind the retirement of that key, though the board finds it first.
#[test]
fn key_records_count_in_the_order_in_which_they_were_written() {
    let rig = Rig::new();
    let (full, home, notes) = (wire_session(rig.board, 1, &rig.signer), doc_1_of(ACCOUNT), rig.document());
    let [gone, last] = [61, 62].map(|seed| signer_from_seed(&[seed; 32]));
    wire_enroll(rig.board, &full, &rig.signer, &home, ACCOUNT, &enrols(&gone)).expect("enrolled");
    let of_the_last = wire_enroll(rig.board, &wire_session(rig.board, 1, &gone), &gone, &home, ACCOUNT, &enrols(&last)).expect("enrolled by it");
    wire_retire(rig.board, &full, &rig.signer, &home, ACCOUNT, &[Fingerprint::of(HybridSigner::public_key(&gone))]).expect("retired");
    let between = rig.link(&rig.names(&notes, &[], &[&notes], T_NOTE, None)).at.unwrap();
    let act = hand(&rig, last).names(&notes, &[], &[&notes], T_NOTE, None);
    assert!(is_signed(&rig.word(&act)));
    let judged = word(&rig.lying(link(&of_the_last, move |one| one["at"] = json!(between))), &act);
    assert!(matches!(judged.word, Word::Unsigned(WhatWasThere::FitsNoKey { .. })), "{judged:?}");
}

/// A reader that has read the keys reads them anew for an act that came since, by a key
/// that came since; and one retired since is told of an act that stood.
#[test]
fn one_reader_sees_a_key_that_came_since() {
    let rig = Rig::new();
    let (_, version) = rig.file("words");
    let reader = Reader::new(rig.board, None);
    assert!(is_signed(&reader.word_of(&version).unwrap()));
    let (full, home, later) = (wire_session(rig.board, 1, &rig.signer), doc_1_of(ACCOUNT), signer_from_seed(&[61; 32]));
    let key = Fingerprint::of(HybridSigner::public_key(&later));
    wire_enroll(rig.board, &full, &rig.signer, &home, ACCOUNT, &enrols(&later)).expect("enrolled");
    let (_, act) = hand(&rig, later).file("since");
    assert_eq!(signed(&reader.word_of(&act).unwrap()).key, key);
    wire_retire(rig.board, &full, &rig.signer, &home, ACCOUNT, &[key]).expect("retired");
    let (_, after) = rig.file("after");
    assert!(is_signed(&reader.word_of(&after).unwrap()));
    assert!(matches!(signed(&reader.word_of(&act).unwrap()).retired, Retired::Since(_)));
}

/// Where a row is kept back the feed answers the next one there is. That one is not taken
/// for it, for a version and for a link.
#[test]
fn a_row_that_is_kept_back_is_not_the_next_one() {
    let rig = Rig::new();
    let (page, version) = rig.file("words");
    let note = rig.names(&page, &[], &[&version], T_NOTE, None);
    rig.names(&page, &[], &[&page], T_NOTE, None);
    let rows = sweep::rows(rig.board, None);
    for act in [&version, &note] {
        let at = rig.word(act).act.unwrap().position;
        let next = rows.iter().find(|row| row["at"].as_u64() > Some(at)).unwrap().clone();
        assert_eq!(met(&word(&rig.lying(row(at, move |one| *one = next.clone())), act)), &Met::NoRow(at));
    }
}

/// What the search for key records finds beside them is none: a link of another type, one
/// to another account, and one that somebody wrote elsewhere, before the account had a key.
/// An unread one above an account that holds a key changes nothing either.
#[test]
fn what_is_no_key_record_leaves_no_gap() {
    let rig = Rig::new();
    let (page, version) = rig.file("words");
    let (here, there) = (rig.names(&doc_1_of(ACCOUNT), &[words(&page, 1, 1)], &[&version], T_NOTE, None), rig.names(&page, &[words(&page, 1, 1)], &[&version], T_NOTE, None));
    let early = |address: &str| link(address, |one| one["at"] = json!(480));
    for (what, address, shape) in [
        ("another type", &here, as_if(&here, T_NOTE, 1, ACCOUNT)),
        ("another account", &here, as_if(&here, T_ENROLL, 1, "1.0.1.7")),
        ("in another document", &there, as_if(&there, T_ENROLL, 1, ACCOUNT)),
    ] {
        let judged = word(&rig.lying(both(vec![finds_too(T_ENROLL, address), shape, early(address)])), &version);
        assert!(is_signed(&judged), "{what}: {judged:?}");
    }
    let judged = word(&rig.lying(both(vec![finds_too(T_ENROLL, &here), as_if(&here, T_ENROLL, 1, ACCOUNT), early(&here)])), &version);
    assert!(matches!(met(&judged), Met::KeysNotKnown { from: 480, why: KeyGap::Unread, .. }), "where it could count it does: {judged:?}");

    // The account beneath has a key of its own, and the record stands above it.
    let theirs = signer_from_seed(&[77; 32]);
    let beneath = crate::common::keyed_sub_account(rig.board, &rig.dir.path().join("anchors"), &rig.signer, 2, 777, &theirs, "beneath");
    let session = wire_session(rig.board, 777, &theirs);
    let home = crate::common::wire_home(rig.board, &session, &theirs, &beneath).expect("its home");
    let stray = rig.names(&doc_1_of(ACCOUNT), &[words(&page, 1, 1)], &[&version], T_NOTE, None);
    let (act, _) = crate::common::wire_link(rig.board, &session, &theirs, &beneath, &home, &[], &[version], &[T_NOTE.to_string()]).expect("a link");
    let subject = beneath.clone();
    let found = stray.clone();
    let only_for_it = move |_: &str, asked: &Value, told: &mut Value| {
        if asked["op"] == "find_links_ftt" && asked["q"]["ty"][0]["start"] == T_ENROLL && asked["q"]["to"][0]["start"] == subject.as_str() {
            told["addrs"].as_array_mut().unwrap().push(json!(found));
        }
    };
    let judged = word(&rig.lying(both(vec![Box::new(only_for_it), as_if(&stray, T_ENROLL, 1, &beneath)])), &act);
    assert!(is_signed(&judged), "{judged:?}");
}

/// Where the board refuses many records at once each is asked for by itself, and one that it
/// refuses alone is one that it does not serve.
#[test]
fn records_refused_together_are_read_one_by_one() {
    let rig = Rig::new();
    let (full, home) = (wire_session(rig.board, 1, &rig.signer), doc_1_of(ACCOUNT));
    let record = wire_enroll(rig.board, &full, &rig.signer, &home, ACCOUNT, &enrols(&signer_from_seed(&[61; 32]))).expect("enrolled");
    let (_, version) = rig.file("words");
    let atom = rig.link(&record).from[0].start.clone();
    let refused = || json!({"resp": "rejected", "op": "retrieve_i", "code": "withheld", "disposition": "permanent"});
    let many = rig.lying(move |_, asked, told| {
        if asked["op"] == "retrieve_i" && asked["spans"].as_array().unwrap().len() > 1 {
            *told = refused();
        }
    });
    assert!(is_signed(&word(&many, &version)));
    let one = rig.lying(move |_, asked, told| {
        if asked["op"] == "retrieve_i" && asked["spans"].as_array().unwrap().iter().any(|span| span["start"] == atom.as_str()) {
            *told = refused();
        }
    });
    let judged = word(&one, &version);
    assert!(matches!(met(&judged), Met::KeysNotKnown { record: Some(named), why: KeyGap::NotServed, .. } if *named == record), "{judged:?}");
}

/// A record of where a draft's words went is signed by nobody, wherever it stands; and the
/// link behind a lone one is part of it only where it says so of that one.
#[test]
fn what_stands_beside_an_act_is_not_taken_into_it() {
    let rig = Rig::new();
    let (page, version) = rig.file("words");
    let at = rig.word(&version).act.unwrap().position;
    let note = rig.names(&page, &[], &[&version], T_NOTE, None);
    let stood = read(rig.board, None, &frames::read_link(&[&note]))["links"][0].clone();
    let beside = |address: &str, at: u64, ty: &str, from: &str| -> Told {
        let mut one = stood.clone();
        (one["at"], one["link"]["slots"][2], one["link"]["slots"][0]) = (json!(at), frames::unit_span(ty), frames::unit_span(from));
        link(address, move |entry| *entry = one.clone())
    };
    let in_the_version = format!("{version}.0.2.1");
    assert!(is_signed(&word(&rig.lying(beside(&in_the_version, at, frames::T_CORRESPONDENCE, &page)), &version)));
    assert!(matches!(word(&rig.lying(beside(&in_the_version, at, T_NOTE, &page)), &version).word, Word::Unsigned(_)), "any other is");

    let (written, behind) = (rig.link(&note).at.unwrap(), format!("{page}.0.2.2"));
    for (what, at, ty, from) in [("of another type", written, T_NOTE, note.as_str()), ("of another link", written, frames::T_REPLACES, page.as_str()), ("of a later act", written + 1, frames::T_REPLACES, note.as_str())] {
        assert!(is_signed(&word(&rig.lying(beside(&behind, at, ty, from)), &note)), "{what}");
    }
    assert!(matches!(word(&rig.lying(beside(&behind, written, frames::T_REPLACES, &note)), &note).word, Word::Unsigned(_)), "one that says so is signed or it is not");
    let judged = word(&rig.lying(beside(&behind, written, T_NOTE, &note)), &behind);
    assert_eq!(met(&judged), &Met::RowOfAnother(written), "and by its own address it is no part of that act");
}

/// The look for a disavowal goes by the type that a link has: one that the search answers
/// and that is none stops nothing, and one that is not served could be one.
#[test]
fn a_disavowal_is_told_by_its_type() {
    let rig = Rig::new();
    let (_, version) = rig.file("words");
    let other = rig.names(&doc_1_of(ACCOUNT), &[], &[&version], T_NOTE, None);
    assert!(is_signed(&word(&rig.lying(finds_too(T_DISAVOWAL, &other)), &version)));
    let gone = link(&other, |one| *one = json!({"link": null, "at": null, "retracted_at": null}));
    let judged = word(&rig.lying(both(vec![finds_too(T_DISAVOWAL, &other), gone])), &version);
    assert_eq!(met(&judged), &Met::Disavowals(vec![other]));
}

/// Honest pages that a look could stop: a base that was not taken whole, whose last words
/// come along; two quotations that run on over the end of what was replaced; and one from a
/// private document, whose words a guest is not shown.
#[test]
fn honest_pages_that_look_odd_read_signed() {
    let rig = Rig::new();
    let (other, _) = rig.file("quoted words\n");
    let quoted = |from: u64, width: u64| Placed::Quoted(format!("{other}.0.1.{from}"), width);
    let (page, one) = rig.file("abcdef");
    let two = rig.publishes(&Publishes { doc: Some(&page), base: Some((&one, 4)), runs: vec![Placed::New(None, "x")], ..Publishes::default() });
    assert_eq!(rig.metadata(&two)["own_count"], "3", "the premise: the last two came along");
    let three = rig.publishes(&Publishes { doc: Some(&page), base: Some((&two, 3)), runs: vec![Placed::New(None, "y")], ..Publishes::default() });
    let judged = rig.word(&three);
    assert_eq!((signed(&judged).beside.before, &signed(&judged).beside.begins), (Before::ReadNotJudged, &Begins::Next), "they are no additions");

    let four = rig.publishes(&Publishes { doc: Some(&page), base: Some((&three, 1)), stretches: &[(1, 0, 1), (1, 1, 1)], runs: vec![quoted(1, 2), quoted(3, 2)], ..Publishes::default() });
    let judged = rig.word(&four);
    assert_eq!((text(publication_of(&judged)).as_str(), publication_of(&judged).places.len()), ("....", 2));

    let draft = mint(rig.board, &rig.bare, ACCOUNT, false);
    rig.type_in(&draft, None, "private");
    let five = rig.publishes(&Publishes { doc: Some(&page), base: Some((&four, 4)), runs: vec![Placed::Quoted(format!("{draft}.0.1.1"), 7), Placed::New(None, "z")], ..Publishes::default() });
    let shown = read(rig.board, None, &frames::retrieve_v(&five, 1, 1));
    assert!(shown["items"][0].get("withheld").is_some(), "the premise: {shown}");
    assert_eq!(text(publication_of(&rig.word(&five))), ".......z");
}

/// Lies about a version's terms that only their own sum shows, a word of its own that the
/// board keeps back, and a base beside the trunk that the address contradicts.
#[test]
fn terms_that_do_not_add_up_are_told_so() {
    let rig = Rig::new();
    let (page, one) = rig.file("abcdefgh");
    let two = rig.publishes(&Publishes { doc: Some(&page), base: Some((&one, 8)), stretches: &[(2, 2, 1), (6, 1, 1)], runs: vec![Placed::New(None, "XY"), Placed::Own(format!("{page}.0.1.1"), b"a")], ..Publishes::default() });
    assert!(is_signed(&rig.word(&two)));
    let terms = |list: Value| meta(&two, move |one| one["stretches"] = list.clone());
    let of = |start: &str, width: &str, placed: &str| json!({"start": start, "width": width, "placed": placed});
    for (what, lie) in [
        ("not in their order", terms(json!([of("6", "1", "2"), of("2", "2", "1")]))),
        ("fewer than were placed", terms(json!([of("2", "2", "2")]))),
        ("past the end", terms(json!([of("2", "2", "2"), of("60", "1", "1")]))),
        ("stretches of no base", meta(&two, |one| (one["shot_base"], one["base_extent"]) = (Value::Null, Value::Null))),
    ] {
        assert_eq!(met(&word(&rig.lying(lie), &two)), &Met::TermsDisagree(two.clone()), "{what}");
    }
    assert_eq!(met(&word(&rig.lying(meta(&two, |one| one["base_extent"] = Value::Null)), &two)), &Met::NoTerms(two.clone()));
    let kept_back = values(&two, |each| each[1] = json!({"withheld": {"origin": "1.0.1.0.64", "width": "1"}}));
    assert_eq!(met(&word(&rig.lying(kept_back), &two)), &Met::Withheld(format!("{page}.0.1.9")));

    // Two versions beside the trunk, under different ones: the later served for the earlier.
    let beside = |base: &str, extent| rig.publishes(&Publishes { doc: Some(&page), base: Some((base, extent)), runs: vec![Placed::New(None, "s")], ..Publishes::default() });
    let _three = beside(&two, 8);
    let (under_one, under_two) = (beside(&one, 8), beside(&two, 8));
    assert_eq!((under_one.clone(), under_two.clone()), (format!("{one}.1"), format!("{two}.1")));
    let judged = word(&rig.lying(super::lies::in_the_place_of(&rig, &under_two, &under_one)), &under_two);
    assert_eq!(met(&judged), &Met::BaseAgainstAddress { base: Some(one) });

    // One made against the document itself stands beneath the first alone.
    let empty = rig.document();
    let against = |base: &str| rig.publishes(&Publishes { doc: Some(&empty), base: Some((base, 0)), runs: vec![Placed::New(None, "s")], ..Publishes::default() });
    let (first, beneath) = (against(&empty), against(&empty));
    let (second, _) = (against(&first), against(&format!("{empty}.2")));
    let under_two = against(&second);
    assert_eq!((beneath.clone(), under_two.clone()), (format!("{first}.1"), format!("{second}.1")));
    let judged = word(&rig.lying(super::lies::in_the_place_of(&rig, &under_two, &beneath)), &under_two);
    assert_eq!(met(&judged), &Met::BaseAgainstAddress { base: Some(empty) });
}

/// A first record of the board that does not read is as good as none; and a session that
/// ended is a failure, and no word.
#[test]
fn a_first_record_that_does_not_read_and_a_session_that_ended() {
    let rig = Rig::new();
    let (_, version) = rig.file("words");
    let other = rig.lying(|_, asked, told| {
        if asked["op"] == "retrieve_v" && asked["specs"][0]["doc"] == HEAD_MEMBER_1 {
            told["items"][0]["atom"] = json!(r#"{"type":"another"}"#);
        }
    });
    assert_eq!(met(&word(&other, &version)), &Met::NoFirstRecord);
    let ended = bare(rig.board, 1);
    rig.board.session_close(&ended).unwrap();
    assert!(matches!(Reader::new(rig.board, Some(&ended)).word_of(&version), Err(Halt::Halt(_))));
}

/// Whatever a board makes up, the read ends: pages of a page with no end, and versions of a
/// document with no end.
#[test]
fn a_board_that_never_ends_is_left() {
    let rig = Rig::new();
    let (page, one) = rig.file("abc");
    let two = rig.publishes(&Publishes { doc: Some(&page), base: Some((&one, 3)), runs: vec![Placed::New(None, "d")], ..Publishes::default() });
    let of = two.clone();
    let count = 1u64 << 20;
    let counts = meta(&two, move |one| one["own_count"] = json!(count.to_string()));
    let (pages, sent) = rig.door(None, move |path, asked, told| {
        counts(path, asked, told);
        if asked["op"] == "image" && asked["d"] == of.as_str() {
            let at: u64 = asked["region"][0]["start"].as_str().unwrap()[2..].parse().unwrap();
            *told = json!({"resp": "image_page", "as_of": 1, "ispans": [{"i_start": "1.0.1.0.64.0.1.1", "width": "1"}], "next": {"surface": of, "at": (at + 1).to_string()}});
        }
    });
    assert_eq!(met(&word(&pages, &two)), &Met::TermsDisagree(two.clone()));
    assert!(sent.load(Ordering::SeqCst) < 400, "{}", sent.load(Ordering::SeqCst));

    let document = page.clone();
    let any = read(rig.board, None, &frames::doc_metadata(&[&one]))["docs"][0].clone();
    let (versions, sent) = rig.door(None, move |_, asked, told| {
        if asked["op"] == "doc_metadata" {
            for (index, asked) in asked["docs"].as_array().unwrap().iter().enumerate() {
                if told["docs"][index].get("code").is_some() && asked.as_str().unwrap().starts_with(&document) {
                    told["docs"][index] = any.clone();
                }
            }
        }
    });
    let judged = Reader::new(&versions, None).with_every_version().word_of(&two).unwrap();
    assert_eq!(met(&judged), &Met::TooMuch(page));
    assert!(sent.load(Ordering::SeqCst) < 100);
}

/// A version too long to be read is told so beside the word, and at a change's seal, which
/// rests on every version before it, there is no word.
#[test]
fn words_that_were_left_unread_are_told() {
    let rig = Rig::new();
    let long = |version: &str| -> Told {
        let of = version.to_string();
        let count = (3u64 << 20).to_string();
        let runs = json!([{"i_start": "1.0.9.0.64.0.1.1", "width": count}]);
        both(vec![meta(version, { let count = count.clone(); move |one| (one["own_count"], one["placed"]) = (json!(count), json!(count)) }), Box::new(move |_, asked, told| {
            if asked["op"] == "image" && asked["d"] == of.as_str() {
                told["ispans"] = runs.clone();
            }
        })])
    };
    for (statement, seal) in [(None, false), (Some(r#"{"type":"seal"}"#), true)] {
        let one = rig.publishes(&Publishes { runs: vec![Placed::New(statement, "one")], ..Publishes::default() });
        let page = skep_client::address::document_of(&one).unwrap();
        let extent = 3 + u64::from(seal);
        let two = rig.publishes(&Publishes { doc: Some(&page), base: Some((&one, extent)), runs: vec![Placed::New(statement, "two")], ..Publishes::default() });
        assert!(!signed(&rig.word(&two)).beside.words_left_unread);
        let judged = word(&rig.lying(long(&one)), &two);
        if seal {
            assert_eq!(met(&judged), &Met::TooMuch(page));
        } else {
            assert!(signed(&judged).beside.words_left_unread);
        }
    }
}

/// A refusal of a home, or of a version that has to be read, names it.
#[test]
fn what_the_board_refuses_is_named() {
    let rig = Rig::new();
    let (page, one) = rig.file("abc");
    let two = rig.publishes(&Publishes { doc: Some(&page), base: Some((&one, 3)), runs: vec![Placed::New(None, "d")], ..Publishes::default() });
    let blocked = |address: &str| entry("doc_metadata", address, |one| *one = json!({"code": "blocked"}));
    for (act, refused) in [(&two, &two), (&two, &one)] {
        assert_eq!(met(&word(&rig.lying(blocked(refused)), act)), &Met::Refused { what: refused.clone(), code: "blocked".to_string() });
    }
}
