//! Every honest act reads by its own word, for a guest and for its author.

use skep_client::board::frames::T_ACCEPTED;
use skep_client::verify::word::{AtThisAddress, Before, Begins, FirstWentOut, Place, Retired};

use super::sweep::{links_at, sweep};
use super::*;

const T_NOTE: &str = "1.1.0.1.0.1.0.3.13";

fn new(text: &str) -> Placed<'_> {
    Placed::New(None, text)
}

/// The words of a publication as their text, a quoted place as a dot.
pub(super) fn text(read: &Publication) -> String {
    let one = |place: &Place| match place {
        Place::Words { values, .. } => String::from_utf8(values.concat()).unwrap(),
        Place::Quoted { width, .. } => ".".repeat(*width as usize),
    };
    read.places.iter().map(one).collect()
}

/// Each run of words with the address of its first and whether it is new.
fn runs(read: &Publication) -> Vec<(String, usize, bool)> {
    let one = |place: &Place| match place {
        Place::Words { chain, first, values, new, .. } => (format!("{chain}.{first}"), values.len(), *new),
        Place::Quoted { from, width, .. } => (from.clone(), *width as usize, false),
    };
    read.places.iter().map(one).collect()
}

/// Each shape of a publication reads signed, with what its signature covers and what it
/// does not show; and so does every other act of the board that carries a signature.
#[test]
fn every_shape_of_a_publication_reads_signed() {
    let rig = Rig::new();
    let (other, _) = rig.file("quoted words\n");
    let quoted = format!("{other}.0.1.1");
    let notes = rig.document();
    let own = |doc: &str, n: u64| format!("{doc}.0.1.{n}");

    // A first version, and one behind it that is a whole page: it drops words, quotes
    // some, twice the same, and places a kept one twice.
    let (page, first) = rig.file("one two");
    let judged = rig.word(&first);
    let (read, said) = (publication_of(&judged), signed(&judged));
    assert_eq!((text(read).as_str(), read.base.clone(), read.made_the_document, read.links.len()), ("one two", None, false, 0));
    assert_eq!((said.account.as_str(), said.retired, said.beside.before, &said.beside.begins), (ACCOUNT, Retired::No, Before::None, &Begins::Next));
    assert_eq!((said.beside.at_this_address, said.beside.quoted, said.beside.kept), (AtThisAddress::NotSigned, None, None));
    assert_eq!(said.key, skep_identity::Fingerprint::of(Signer::public_key(&rig.signer)));
    let second = rig.publishes(&Publishes {
        doc: Some(&page),
        base: Some((&first, 7)),
        runs: vec![new("ab"), Placed::Quoted(quoted.clone(), 3), Placed::Own(own(&page, 1), b"one"), Placed::Quoted(quoted.clone(), 3), Placed::Quoted(own(&other, 4), 2), Placed::Own(own(&page, 2), b"n"), new("c")],
        ..Publishes::default()
    });
    let judged = rig.word(&second);
    let read = publication_of(&judged);
    assert_eq!(runs(read), [(own(&page, 8), 2, true), (quoted.clone(), 3, false), (own(&page, 1), 3, false), (quoted.clone(), 5, false), (own(&page, 2), 1, false), (own(&page, 10), 1, true)]);
    let beside = &signed(&judged).beside;
    assert_eq!((beside.quoted, beside.kept, beside.before, &beside.begins, beside.words_left_unread), (Some(FirstWentOut::NotLookedAt), Some(FirstWentOut::NotLookedAt), Before::BaseAlone, &Begins::Next, false));

    // One that says what it replaced, and puts words back that a version had dropped.
    let third = rig.publishes(&Publishes {
        doc: Some(&page),
        base: Some((&second, 15)),
        stretches: &[(1, 2, 2), (4, 0, 1), (15, 1, 1)],
        runs: vec![Placed::Own(own(&page, 4), b" two"), new("X"), Placed::Quoted(quoted.clone(), 2), new("Y")],
        ..Publishes::default()
    });
    let judged = rig.word(&third);
    let read = publication_of(&judged);
    assert_eq!((runs(read), read.replaced.as_deref()), (vec![(own(&page, 4), 4, false), (own(&page, 11), 1, true), (quoted.clone(), 2, false), (own(&page, 12), 1, true)], Some(&[(1, 2, 5), (4, 0, 2), (15, 1, 1)][..])));
    assert_eq!(signed(&judged).beside.before, Before::ReadNotJudged, "the base does not show which words were put back");

    // One beside the newest, whose new words begin higher than its base shows.
    let beside = rig.publishes(&Publishes { doc: Some(&page), base: Some((&second, 15)), runs: vec![new("beside")], ..Publishes::default() });
    assert_eq!(beside, format!("{second}.1"));
    let judged = rig.word(&beside);
    assert_eq!(signed(&judged).beside.begins, Begins::Higher { next: own(&page, 11), at: own(&page, 13) });
    let every = Reader::new(rig.board, None).with_every_version().word_of(&beside).unwrap();
    assert_eq!((signed(&every).beside.before, &signed(&every).beside.begins), (Before::ReadNotJudged, &Begins::Next));

    // A draft that was begun before the first version: the base is the document itself.
    let empty = rig.document();
    let one = rig.publishes(&Publishes { doc: Some(&empty), base: Some((&empty, 0)), runs: vec![new("a")], ..Publishes::default() });
    let two = rig.publishes(&Publishes { doc: Some(&empty), base: Some((&empty, 0)), runs: vec![new("b")], ..Publishes::default() });
    assert_eq!((one, two.clone()), (format!("{empty}.1"), format!("{empty}.1.1")));
    assert_eq!(publication_of(&rig.word(&two)).base, Some((empty.clone(), 0)));

    // A document that is made with it, and one that holds nothing.
    let made = rig.publishes(&Publishes {
        runs: vec![new("made with it")],
        links: vec![
            Out { home: "member", from: At::Places(&[(6, 4), (1, 4)]), to: At::Addresses(&["member", "edition", &other]), ty: T_NOTE },
            Out { home: "member", from: At::Addresses(&["edition"]), to: At::Words(&[words(&other, 2, 3)]), ty: T_NOTE },
            Out { home: &notes, from: At::Addresses(&["member"]), to: At::Places(&[(1, 12)]), ty: T_NOTE },
        ],
        read_with: &[&notes],
        claim: true,
        ..Publishes::default()
    });
    let judged = rig.word(&made);
    let read = publication_of(&judged);
    assert_eq!((read.made_the_document, read.links.len()), (true, 5), "{read:?}");
    let homes: Vec<&str> = read.links.iter().map(|link| link.home.as_str()).collect();
    assert_eq!(homes, [made.as_str(), &made, &read.document, &notes, &notes]);
    assert_eq!(read.links[0].from[0].start, own(&read.document, 6));
    rig.file("");

    // Links on new words, on old ones, on words put back and on quoted ones, where a word
    // is placed twice; a link taken back, one read with, and a version taken in.
    let head = rig.metadata(&page)["head"].as_str().unwrap().to_string();
    let extent: u64 = rig.metadata(&head)["own_count"].as_str().unwrap().parse().unwrap();
    let again = rig.publishes(&Publishes {
        doc: Some(&page),
        base: Some((&head, extent)),
        runs: vec![Placed::Quoted(quoted.clone(), 4), new("new"), Placed::Quoted(quoted.clone(), 4), Placed::Own(own(&page, 8), b"ab"), Placed::Own(own(&page, 8), b"ab"), Placed::Own(own(&page, 13), b"be")],
        links: vec![
            Out { home: "member", from: At::Places(&[(3, 3)]), to: At::Words(&[words(&page, 8, 2)]), ty: T_NOTE },
            Out { home: &page, from: At::Words(&[words(&page, 13, 2)]), to: At::Words(&[words(&other, 1, 2)]), ty: T_NOTE },
            Out { home: &page, from: At::Places(&[(7, 1), (12, 1), (5, 1)]), to: At::Addresses(&[&first]), ty: T_NOTE },
        ],
        read_with: &[&other],
        supersede: &[&beside],
        ..Publishes::default()
    });
    let judged = rig.word(&again);
    let read = publication_of(&judged);
    assert_eq!(read.links.len(), 5, "{read:?}");
    assert_eq!(signed(&judged).beside.before, Before::ReadNotJudged, "an end on words put back");
    let taken_back = read.links.iter().find(|link| link.home == page).unwrap().address.clone();
    let last = rig.publishes(&Publishes { doc: Some(&page), base: Some((&again, 17)), runs: vec![new("end")], retract: &[&taken_back], ..Publishes::default() });
    assert_eq!(publication_of(&rig.word(&last)).links.len(), 1);
    assert_eq!(rig.word(&taken_back).act.as_ref().unwrap().address, again, "and it reads by its own publication still");
    assert!(is_signed(&rig.word(&taken_back)));

    // The links that are written alone, one that replaces another among them.
    let one = rig.names(&notes, &[words(&page, 1, 3)], &[&first], T_ACCEPTED, None);
    let two = rig.names(&notes, &[], &[&first, &one], T_ACCEPTED, None);
    let state = rig.names(&notes, &[words(&page, 1, 1)], &[&first], T_SNAPSHOT, None);
    let after = rig.names(&notes, &[words(&page, 2, 1)], &[&second], T_SNAPSHOT, Some(&state));
    for (link, replaces) in [(&one, None), (&two, None), (&state, None), (&after, Some(state.clone()))] {
        let judged = rig.word(link);
        let Covers::Link(read) = &signed(&judged).covers else { panic!("{judged:?}") };
        assert_eq!((&read.address, &read.replaces), (link, &replaces));
    }
    // The link that says so is part of that act.
    let (home, number) = after.rsplit_once('.').unwrap();
    let judged = rig.word(&format!("{home}.{}", number.parse::<u64>().unwrap() + 1));
    assert_eq!((judged.act.as_ref().unwrap().address.as_str(), is_signed(&judged)), (after.as_str(), true));
    // An addition is no act that this reader puts together, and neither is a taking back.
    rig.deposit(&page, &last, 4, skep_client::board::T_ENROLL);
    let note = rig.names(&notes, &[words(&page, 1, 3)], &[&first], T_NOTE, None);
    crate::common::wire_nullify(rig.board, &rig.token, &rig.signer, ACCOUNT, &notes, &note).expect("taken back");
    // One in a draft was never signed.
    let draft = mint(rig.board, &rig.bare, ACCOUNT, false);
    let private = address_of(&rig.plain(&frames::make_link(&draft, &[&first], &[&second], T_NOTE, None)));
    assert_eq!(Reader::new(rig.board, Some(&rig.bare)).word_of(&private).unwrap().word, Word::Unsigned(WhatWasThere::Nothing));
    assert_eq!(met(&rig.word(&private)), &Met::NothingThere(private.clone()));

    let claim = rig.claim();
    let guest = sweep(rig.board, None, claim);
    let owner = sweep(rig.board, Some(&rig.token), claim);
    assert_eq!((guest.publications, guest.links, guest.named.clone()), (owner.publications, owner.links, owner.named.clone()));
    assert!(guest.publications >= 11 && guest.links == 5 && guest.rode == 11 && guest.unsigned > 0 && guest.before > 0, "{guest:?}");
    assert_eq!(guest.named, ["nullify"]);
}

/// A judgment is a publication that makes its document and a link from its words.
#[test]
fn a_judgment_is_a_publication_and_a_link_and_both_read_signed() {
    let rig = Rig::new();
    let (_, seal) = rig.file("what was sealed\n");
    let statement = json!({"type": "judgment"}).to_string();
    let says = rig.publishes(&Publishes { runs: vec![Placed::New(Some(&statement), "It works.")], ..Publishes::default() });
    let document = publication_of(&rig.word(&says)).document.clone();
    let link = rig.names(&rig.document(), &[words(&document, 2, 9)], &[&seal], T_ACCEPTED, None);
    assert!(is_signed(&rig.word(&link)));
    assert_eq!(links_at(rig.board, None, &document, 1), Vec::<String>::new());
}

/// What is no act of a version or a link is named, with what can be done.
#[test]
fn what_is_no_act_is_named() {
    use skep_client::verify::word::{Again, Other, WayOn};
    let rig = Rig::new();
    let (page, first) = rig.file("words");
    let word = |address: &str| rig.word(address);
    assert_eq!(met(&word(&page)), &Met::NotPutTogether(Other::Document));
    assert_eq!(met(&word(&format!("{page}.0.1.2"))), &Met::NotPutTogether(Other::Word));
    assert_eq!(met(&word(&format!("{page}.9"))), &Met::NothingThere(format!("{page}.9")));
    for none in ["", "1.0.1", "words", "1.0.1.0.64.0.3.1"] {
        assert_eq!(met(&word(none)), &Met::NoAddress, "{none}");
    }
    let Word::NotDeterminable(told) = word(&page).word else { panic!() };
    assert_eq!((told.way_on, told.again), (WayOn::AskForAVersion, Again::Lasts));
    // What the words rest on is said once a run, and once one was given.
    let reader = Reader::new(rig.board, None);
    assert_eq!(reader.rests_on(), None);
    reader.word_of(&first).unwrap();
    assert!(reader.rests_on().is_some_and(|said| said.contains("what this board served")) && reader.rests_on().is_none());
    reader.word_of(&first).unwrap();
    assert_eq!(reader.rests_on(), None);
}

/// A version that the board copied from another, by its own `version`, records no base and
/// is no act that this reader puts together. One published over it reads signed, and what it
/// copied is no addition and no new word.
#[test]
fn a_version_over_one_that_the_board_copied_reads_signed() {
    use skep_client::verify::word::Other;
    let rig = Rig::new();
    let (page, first) = rig.file("one two");
    let copied = address_of(&rig.signed(json!({"op": "version", "d_src": page, "published": true}), ACCOUNT, &entry_body_empty(ContentFreeOp::Version)));
    assert_eq!((copied.clone(), &rig.metadata(&copied)["shot_base"]), (format!("{page}.2"), &Value::Null), "the premise");
    assert_eq!(met(&rig.word(&copied)), &Met::NotPutTogether(Other::Operation("version".to_string())));
    let third = rig.publishes(&Publishes { doc: Some(&page), base: Some((&copied, 7)), runs: vec![Placed::Own(format!("{page}.0.1.1"), b"one"), new("!")], ..Publishes::default() });
    let judged = rig.word(&third);
    assert_eq!((&signed(&judged).beside.begins, signed(&judged).beside.before), (&Begins::Next, Before::BaseAlone));
    let every = Reader::new(rig.board, None).with_every_version().word_of(&third).unwrap();
    assert_eq!((&signed(&every).beside.begins, is_signed(&rig.word(&first))), (&Begins::Next, true));
}

/// Pages that no reader likes: more runs than one answer holds, letters of several bytes, a
/// long value, a home with many links before and behind those of the publication, and a
/// row of twenty versions.
#[test]
fn a_page_of_many_runs_and_a_home_of_many_links_read_signed() {
    let rig = Rig::new();
    let count = 4_600u64;
    let letters: String = (0..count).map(|n| char::from(b'a' + (n * 7 % 26) as u8)).collect();
    let (page, first) = rig.file(&letters);
    let notes = rig.document();
    let link = || rig.names(&notes, &[], &[&first], T_NOTE, None);
    let before: Vec<String> = (0..21).map(|_| link()).collect();
    // Every letter by itself, the last first: no two of them run on.
    let kept: Vec<Placed<'_>> = (1..=count).rev().map(|n| Placed::Own(format!("{page}.0.1.{n}"), &letters.as_bytes()[n as usize - 1..n as usize])).collect();
    let long = "é\u{1f6aa} ".repeat(20_000);
    let second = rig.publishes(&Publishes {
        doc: Some(&page),
        base: Some((&first, count)),
        runs: [kept, vec![Placed::New(Some(&long), "é und 門")]].concat(),
        links: (0..5).map(|n| Out { home: &notes, from: At::Places(&[(4_600, 3)]), to: At::Addresses(if n == 2 { &["member"] } else { &[] }), ty: T_NOTE }).collect(),
        ..Publishes::default()
    });
    let behind: Vec<String> = (0..11).map(|_| link()).collect();
    let judged = rig.word(&second);
    let read = publication_of(&judged);
    assert_eq!((read.places.len(), read.links.len()), (4_601, 5));
    let Place::Words { values, new: true, .. } = read.places.last().unwrap() else { panic!("{:?}", read.places.last()) };
    assert_eq!((values[0].as_slice(), values[1..].concat().as_slice()), (long.as_bytes(), "é und 門".as_bytes()));
    assert!(read.links.iter().all(|link| is_signed(&rig.word(&link.address))));
    assert!(before.iter().chain(&behind).all(|link| is_signed(&rig.word(link))));

    let (row, mut last) = rig.file("0");
    let mut held = vec![last.clone()];
    for n in 1..20 {
        let (word, own) = (n.to_string(), format!("{row}.0.1.1"));
        last = rig.publishes(&Publishes { doc: Some(&row), base: Some((&last, if n == 1 { 1 } else { 1 + (n - 1u64).to_string().len() as u64 })), runs: vec![Placed::Own(own, b"0"), new(&word)], ..Publishes::default() });
        held.push(last.clone());
    }
    let reader = Reader::new(rig.board, None).with_every_version();
    for version in &held {
        let judged = reader.word_of(version).unwrap();
        assert_eq!(signed(&judged).beside.begins, Begins::Next, "{version}");
    }
}
