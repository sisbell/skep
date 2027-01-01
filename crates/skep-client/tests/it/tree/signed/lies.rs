//! A table of lying boards: each is the honest board of a test with one thing changed, in
//! every answer that the lie takes.
//!
//! The first row of each table is the honest board. Of each other one stands here the word
//! that has to come out, and where it is not *signed*, that nothing else made it so.

use skep_client::board::frames::T_ACCEPTED;
use skep_client::sign::signer_from_seed;
use skep_client::verify::word::{Begins, Other, Place};

use super::shapes::text;
use super::*;
use crate::common::{keyed_sub_account, wire_home, wire_session};

const T_NOTE: &str = "1.1.0.1.0.1.0.3.13";

/// What has to come out.
enum Comes {
    Signed,
    Unsigned,
    Met(fn(&Met) -> bool),
}

pub(super) type Told = Box<dyn Fn(&str, &Value, &mut Value) + Send + Sync>;

/// Changes every answer to `op` whose request says `of`.
pub(super) fn in_answers(op: &'static str, of: &str, change: impl Fn(&Value, &mut Value) + Send + Sync + 'static) -> Told {
    let of = format!("\"{of}\"");
    Box::new(move |_, asked, told| {
        if asked["op"] == op && asked.to_string().contains(&of) {
            change(asked, told);
        }
    })
}

/// Changes what the board says of `address` in a list answer of `op`.
pub(super) fn entry(op: &'static str, address: &str, change: impl Fn(&mut Value) + Send + Sync + 'static) -> Told {
    let address = address.to_string();
    let (asked_by, told_by) = if op == "doc_metadata" { ("docs", "docs") } else { ("links", "links") };
    Box::new(move |_, asked, told| {
        if asked["op"] != op {
            return;
        }
        for (index, one) in asked[asked_by].as_array().unwrap().iter().enumerate() {
            if *one == address.as_str() {
                change(&mut told[told_by][index]);
            }
        }
    })
}

pub(super) fn meta(address: &str, change: impl Fn(&mut Value) + Send + Sync + 'static) -> Told {
    entry("doc_metadata", address, change)
}

pub(super) fn link(address: &str, change: impl Fn(&mut Value) + Send + Sync + 'static) -> Told {
    entry("read_link", address, change)
}

/// Changes the row at `at`, on whichever page it is served.
pub(super) fn row(at: u64, change: impl Fn(&mut Value) + Send + Sync + 'static) -> Told {
    Box::new(move |path, _, told| {
        if path.starts_with("/changes?") {
            told["changes"].as_array_mut().into_iter().flatten().filter(|one| one["at"] == at).for_each(&change);
        }
    })
}

/// Changes the words of `version`, one a place.
pub(super) fn values(version: &str, change: impl Fn(&mut Vec<Value>) + Send + Sync + 'static) -> Told {
    let version = version.to_string();
    Box::new(move |_, asked, told| {
        if asked["op"] == "retrieve_v" && asked["specs"][0]["doc"] == version.as_str() {
            let mut each = Vec::new();
            for item in told["items"].as_array().unwrap() {
                match item["content"].as_str() {
                    Some(text) => each.extend(text.chars().map(|one| json!({"content": one.to_string()}))),
                    None => each.push(item.clone()),
                }
            }
            change(&mut each);
            told["items"] = Value::Array(each);
        }
    })
}

/// Changes the addresses at the places of `version`, one a place.
pub(super) fn addresses(version: &str, change: impl Fn(&mut Vec<String>) + Send + Sync + 'static) -> Told {
    let version = version.to_string();
    Box::new(move |_, asked, told| {
        if asked["op"] == "image" && asked["d"] == version.as_str() && asked.get("own").is_none() {
            let mut each = Vec::new();
            for run in told["ispans"].as_array().unwrap() {
                let (chain, first) = run["i_start"].as_str().unwrap().rsplit_once('.').unwrap();
                let first: u64 = first.parse().unwrap();
                each.extend((0..run["width"].as_str().unwrap().parse::<u64>().unwrap()).map(|n| format!("{chain}.{}", first + n)));
            }
            change(&mut each);
            told["ispans"] = each.iter().map(|one| json!({"i_start": one, "width": "1"})).collect();
        }
    })
}

pub(super) fn both(lies: Vec<Told>) -> Told {
    Box::new(move |path, asked, told| lies.iter().for_each(|lie| lie(path, asked, told)))
}

/// Serves all of `other` at the address of `version`, but for the position: its page, its
/// terms, its links and its row.
pub(super) fn in_the_place_of(rig: &Rig, version: &str, other: &str) -> Told {
    let (version, other) = (version.to_string(), other.to_string());
    let at = |address: &str| rig.metadata(address)["at"].as_u64().unwrap();
    let (here, there) = (at(&version), at(&other));
    let honest = Board::new(origin_of(rig.port()), PlainHttp::patient());
    let instead = sweep::rows(&honest, None).into_iter().find(|row| row["at"] == there).unwrap();
    Box::new(move |path, asked, told| {
        if path.starts_with(&format!("/changes?since={}&", here - 1)) {
            told["changes"][0] = serde_json::from_str(&instead.to_string().replace(&format!("\"{other}\""), &format!("\"{version}\""))).unwrap();
            told["changes"][0]["at"] = json!(here);
            return;
        }
        let (quoted, dotted) = (format!("\"{version}\""), format!("\"{version}.0.2."));
        let text = asked.to_string();
        if !text.contains(&quoted) && !text.contains(&dotted) {
            return;
        }
        let moved: Value = serde_json::from_str(&text.replace(&quoted, &format!("\"{other}\"")).replace(&dotted, &format!("\"{other}.0.2."))).unwrap();
        let answer = read(&honest, None, &moved);
        if asked["op"] != "doc_metadata" {
            *told = serde_json::from_str(&answer.to_string().replace(&format!("\"at\":{there}"), &format!("\"at\":{here}"))).unwrap();
            return;
        }
        for (index, ()) in asked["docs"].as_array().unwrap().iter().enumerate().filter(|(_, one)| **one == version.as_str()).map(|(index, _)| (index, ())) {
            told["docs"][index] = answer["docs"][index].clone();
            told["docs"][index]["at"] = json!(here);
        }
    })
}

/// Reads `address` over each lying board and holds it to its word.
#[track_caller]
fn table(rig: &Rig, address: &str, rows: Vec<(&str, Told, Comes)>) {
    let mut wrong = Vec::new();
    assert!(is_signed(&rig.word(address)), "the honest board: {:?}", rig.word(address));
    for (what, lie, out) in rows {
        let judged = word(&rig.lying(lie), address);
        let right = match (&out, &judged.word) {
            (Comes::Signed, Word::Signed(_)) => true,
            (Comes::Unsigned, Word::Unsigned(there)) => matches!(there, WhatWasThere::FitsNoKey { keys: 1.., digest, .. } if digest.len() == 64),
            (Comes::Met(met), Word::NotDeterminable(told)) => met(&told.met),
            _ => false,
        };
        if !right {
            wrong.push(format!("{what}: {:?}", judged.word));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The board of the tables: a page whose second version quotes, keeps and brings words,
/// with a link in each home that it can have one in.
struct Paged {
    rig: Rig,
    other: String,
    page: String,
    first: String,
    second: String,
    notes: String,
    at: u64,
}

impl Paged {
    fn new() -> Paged {
        let rig = Rig::new();
        let (other, _) = rig.file("quoted words\n");
        let notes = rig.document();
        // The first link there, an older one.
        rig.names(&notes, &[], &[&notes], T_NOTE, None);
        let (page, first) = rig.file("one two");
        let quoted = Placed::Quoted(format!("{other}.0.1.1"), 3);
        let second = rig.publishes(&Publishes {
            doc: Some(&page),
            base: Some((&first, 7)),
            runs: vec![quoted.clone(), Placed::New(None, "abcd"), Placed::Own(format!("{page}.0.1.1"), b"one"), quoted],
            links: vec![
                Out { home: "member", from: At::Places(&[(5, 2)]), to: At::Addresses(&[&first]), ty: T_NOTE },
                Out { home: &page, from: At::Words(&[words(&page, 1, 3)]), to: At::Words(&[words(&other, 1, 2)]), ty: T_NOTE },
                Out { home: &notes, from: At::Addresses(&["member"]), to: At::Places(&[(1, 5)]), ty: T_NOTE },
            ],
            ..Publishes::default()
        });
        let at = rig.metadata(&second)["at"].as_u64().unwrap();
        Paged { rig, other, page, first, second, notes, at }
    }
}

fn two_words(met: &Met) -> bool {
    matches!(met, Met::OneAddressTwoWords(_))
}

/// One word, one address, one term, one link: whatever the board changes of a publication,
/// it does not read signed for what its author did not sign.
#[test]
fn a_publication_that_a_board_changed_never_reads_signed() {
    let Paged { rig, other, page, first, second, notes, at } = Paged::new();
    let (other, page_) = (other.as_str(), page.as_str());
    let word_at = |chain: &str, n: u64| format!("{chain}.0.1.{n}");
    let letter = |place: usize, to: &'static str| values(&second, move |each| each[place - 1] = json!({"content": to}));
    let own_links = [format!("{second}.0.2.1"), format!("{page}.0.2.1"), format!("{notes}.0.2.2")];
    let of_the_version = rig.board.op(None, &frames::read_link(&[&own_links[0]])).map(|answer| if let Answer::Document(v) = answer { v["links"][0].clone() } else { Value::Null }).unwrap();
    let (elsewhere, sideways) = (word_at(other, 2), of_the_version.clone());
    let another = rig.names(&notes, &[], &[&first], T_NOTE, None);
    let signature = sweep::rows(rig.board, None).into_iter().find(|row| row["link"] == another.as_str()).unwrap()["attest"].clone();
    let another_at = rig.link(&another).at.unwrap();
    let of_another = sweep::rows(rig.board, None).into_iter().find(|row| row["at"] == another_at).unwrap();
    let (low, swapped, old) = (word_at(page_, 3), [word_at(page_, 9), word_at(page_, 8)], word_at(page_, 5));
    let high: Vec<String> = (20..24).map(|n| word_at(page_, n)).collect();
    let rows: Vec<(&str, Told, Comes)> = vec![
        ("honest", both(vec![]), Comes::Signed),
        ("a new word", letter(5, "X"), Comes::Unsigned),
        ("a kept word", letter(8, "X"), Comes::Unsigned),
        ("two words change places", values(&second, |each| each.swap(4, 5)), Comes::Unsigned),
        ("a quoted word at one of its two places", letter(1, "X"), Comes::Met(two_words)),
        // By its address alone: the word says that nobody looked by which word it went out.
        ("a quoted word wherever it stands", both(vec![letter(1, "X"), letter(11, "X")]), Comes::Signed),
        ("a kept word in the version before", values(&first, |each| each[0] = json!({"content": "X"})), Comes::Met(two_words)),
        ("the address of a quotation", addresses(&second, move |each| each[0] = elsewhere.clone()), Comes::Unsigned),
        ("the address of a kept word", addresses(&second, move |each| each[7] = old.clone()), Comes::Met(two_words)),
        ("a new word under an old one's address, which leaves a link without its word", addresses(&second, move |each| each[3] = low.clone()), Comes::Unsigned),
        ("two new words' addresses", addresses(&second, move |each| (each[3], each[4]) = (swapped[0].clone(), swapped[1].clone())), Comes::Unsigned),
        // Nothing at a first look shows whether another version took what is between.
        ("where new words begin", both(vec![addresses(&second, move |each| each[3..7].clone_from_slice(&high)), link(&own_links[0], |one| one["link"]["slots"][0][0]["start"] = json!(one["link"]["slots"][0][0]["start"].as_str().unwrap().replace(".0.1.9", ".0.1.21"))), {
            let first_new = word_at(page_, 8);
            link(&own_links[2], move |one| *one = serde_json::from_str(&one.to_string().replace(&format!("\"{first_new}\""), &format!("\"{}\"", first_new.replace(".0.1.8", ".0.1.20")))).unwrap())
        }]), Comes::Signed),
        ("the base", { let other = format!("{other}.1"); meta(&second, move |one| one["shot_base"] = json!(other)) }, Comes::Unsigned),
        ("no base", meta(&second, |one| (one["shot_base"], one["base_extent"]) = (Value::Null, Value::Null)), Comes::Unsigned),
        ("its extent", meta(&second, |one| one["base_extent"] = json!("6")), Comes::Unsigned),
        ("a stretch where there was none", meta(&second, |one| one["stretches"] = json!([{"start": "1", "width": "7", "placed": "13"}])), Comes::Unsigned),
        ("how many places", meta(&second, |one| one["placed"] = json!("12")), Comes::Unsigned),
        ("a million million places", meta(&second, |one| one["placed"] = json!("1000000000000")), Comes::Met(|met| matches!(met, Met::TermsDisagree(_)))),
        ("and as many in the version", meta(&second, |one| (one["placed"], one["own_count"]) = (json!("1000000000000"), json!("1000000000000"))), Comes::Met(|met| matches!(met, Met::TermsDisagree(_)))),
        ("a link's type", link(&own_links[0], |one| one["link"]["slots"][2][0]["start"] = json!("1.1.0.1.0.1.0.3.20")), Comes::Unsigned),
        ("what a link leads from", link(&own_links[0], |one| one["link"]["slots"][0][0]["width"] = json!("0.0.0.0.0.0.0.1")), Comes::Unsigned),
        ("what a link leads to", { let to = second.clone(); link(&own_links[0], move |one| one["link"]["slots"][1][0]["start"] = json!(to)) }, Comes::Unsigned),
        ("a link in its document", link(&own_links[1], |one| one["link"]["slots"][1] = json!([])), Comes::Unsigned),
        ("a link in another document", link(&own_links[2], |one| one["link"]["slots"][1] = json!([])), Comes::Unsigned),
        ("a link's home", both(vec![link(&own_links[0], |one| *one = json!({"link": null, "at": null, "retracted_at": null})), {
            let moved = sideways.clone();
            link(&format!("{page}.0.2.2"), move |one| *one = moved.clone())
        }]), Comes::Unsigned),
        ("one link less", link(&own_links[0], |one| *one = json!({"link": null, "at": null, "retracted_at": null})), Comes::Unsigned),
        ("one link more", { let more = of_the_version.clone(); link(&format!("{second}.0.2.2"), move |one| *one = more.clone()) }, Comes::Unsigned),
        ("a link without its position", link(&own_links[1], |one| one["at"] = Value::Null), Comes::Met(|met| matches!(met, Met::NoPosition(_)))),
        ("a document made with it", { let page = page.clone(); meta(&page, move |one| one["at"] = json!(at)) }, Comes::Unsigned),
        ("another owner", both(vec![meta(&second, |one| one["owner"] = json!("1.0.1.2")), meta(&page, |one| one["owner"] = json!("1.0.1.2"))]), Comes::Met(|met| matches!(met, Met::OwnerElsewhere(_)))),
        ("the operation", row(at, |one| one["op"] = json!("version")), Comes::Met(|met| matches!(met, Met::NotPutTogether(Other::Operation(op)) if op == "version"))),
        ("an operation that nobody knows", row(at, |one| one["op"] = json!("publish_all")), Comes::Met(|met| matches!(met, Met::UnknownOperation(_)))),
        ("the version that its row names", { let first = first.clone(); row(at, move |one| one["docs"][0] = json!(first)) }, Comes::Met(|met| matches!(met, Met::RowOfAnother(_)))),
        ("a link kept back that another stands behind", link(&own_links[2], |one| *one = json!({"link": null, "at": null, "retracted_at": null})), Comes::Met(|met| matches!(met, Met::LinkMissing(_)))),
        ("the first link of a home kept back, that another stands behind", both(vec![link(&own_links[1], |one| *one = json!({"link": null, "at": null, "retracted_at": null})), {
            let mut later = of_the_version.clone();
            later["at"] = json!(another_at);
            link(&format!("{page}.0.2.2"), move |one| *one = later.clone())
        }]), Comes::Met(|met| matches!(met, Met::LinkMissing(_)))),
        ("another act's signature", row(at, move |one| one["attest"] = signature.clone()), Comes::Unsigned),
        ("another act's row", row(at, move |one| { *one = of_another.clone(); one["at"] = json!(at); }), Comes::Met(|met| matches!(met, Met::RowOfAnother(_) | Met::NotPutTogether(_)))),
        ("the board's first record", Box::new(|_, asked: &Value, told: &mut Value| {
            if asked["op"] == "retrieve_v" && asked["specs"][0]["doc"] == skep_client::board::HEAD_MEMBER_1 {
                let atom = told["items"][0]["atom"].as_str().unwrap().replace("\"position\":", "\"position\":1");
                told["items"][0]["atom"] = json!(atom);
            }
        }), Comes::Unsigned),
    ];
    table(&rig, &second, rows);
}

/// New words stand in their order and above all that the document gave, whatever the
/// signature says, and a page larger than any that a board takes ends the read.
#[test]
fn new_words_stand_in_their_order_and_above_all_that_was_given() {
    let rig = Rig::new();
    let (page, one) = rig.file("abc");
    let own = |n: u64| format!("{page}.0.1.{n}");
    let beside = |text| rig.publishes(&Publishes { doc: Some(&page), base: Some((&one, 3)), runs: vec![Placed::New(None, text)], ..Publishes::default() });
    let (two, hidden) = (beside("defg"), beside("hi"));
    assert_eq!((two.clone(), hidden.clone()), (format!("{page}.2"), format!("{one}.1")));
    let three = rig.publishes(&Publishes { doc: Some(&page), base: Some((&two, 4)), runs: vec![Placed::New(None, "jkl")], ..Publishes::default() });
    let at = |numbers: [u64; 3]| -> Told {
        let to = numbers.map(own);
        addresses(&three, move |each| each.clone_from_slice(&to))
    };
    let kept_back = || meta(&hidden, |one| *one = json!({"code": "doc_not_registered"}));
    table(&rig, &three, vec![
        ("two of them change places", at([11, 10, 12]), Comes::Met(|met| matches!(met, Met::OutOfOrder(_)))),
        ("a hole among them", at([10, 11, 13]), Comes::Met(|met| matches!(met, Met::OutOfOrder(_)))),
        ("under a version's own numbers", { let to = format!("{two}.0.1.1"); addresses(&three, move |each| each[0] = to.clone()) }, Comes::Met(|met| matches!(met, Met::OutOfOrder(_)))),
        // The words of the version beside, which the board keeps back, had these addresses.
        ("below what the version before holds", both(vec![at([1, 2, 3]), values(&one, |each| each.clear()), addresses(&one, |each| each.clear()), meta(&one, |one| (one["own_count"], one["placed"]) = (json!("0"), json!("0")))]), Comes::Met(|met| matches!(met, Met::BeginsTooLow(_)))),
        ("where the version beside had its own, that one kept back", both(vec![at([8, 9, 10]), kept_back()]), Comes::Signed),
    ]);
    // Some millions of the document's own words, in one run.
    let count = 1u64 << 40;
    let terms = meta(&three, move |one| (one["placed"], one["own_count"]) = (json!(count.to_string()), json!(count.to_string())));
    let (first, asked_for) = (own(1), three.clone());
    let (board, sent) = rig.door(None, move |path, asked, told| {
        terms(path, asked, told);
        if asked["op"] == "image" && asked["d"] == asked_for.as_str() {
            told["ispans"] = json!([{"i_start": first, "width": count.to_string()}]);
        }
    });
    assert_eq!(met(&word(&board, &three)), &Met::PastTheBound);
    assert!(sent.load(Ordering::SeqCst) < 20);
}

/// What a second read answers changes nothing of what the first one gave.
#[test]
fn what_was_verified_is_handed_back_and_a_second_read_changes_nothing_of_it() {
    use std::sync::atomic::AtomicBool;
    let Paged { rig, second, .. } = Paged::new();
    let later = Arc::new(AtomicBool::new(false));
    let turned = later.clone();
    let lie = values(&second, |each| each[4] = json!({"content": "X"}));
    let board = rig.lying(move |path, asked, told| {
        if turned.load(Ordering::SeqCst) {
            lie(path, asked, told)
        }
    });
    let reader = Reader::new(&board, None);
    let judged = reader.word_of(&second).unwrap();
    later.store(true, Ordering::SeqCst);
    assert!(matches!(reader.word_of(&second).unwrap().word, Word::Unsigned(_)));
    assert_eq!(text(publication_of(&judged)), "...abcdone...");
}

/// Another account of the board signs with its own good key over this one's documents, and
/// the board answers it as their owner: none of it reads signed, as nobody's act.
#[test]
fn an_act_that_another_account_signed_is_nobodys() {
    let rig = Rig::new();
    let anchors = rig.dir.path().join("anchors");
    let theirs = signer_from_seed(&[77; 32]);
    let another = keyed_sub_account(rig.board, &anchors, &rig.signer, 2, 777, &theirs, "another");
    let session = wire_session(rig.board, 777, &theirs);
    let their_home = wire_home(rig.board, &session, &theirs, &another).expect("their home");
    let quoted = rig.publishes(&Publishes { runs: vec![Placed::New(None, "quoted")], ..Publishes::default() });
    let seal = rig.publishes(&Publishes { runs: vec![Placed::New(Some(r#"{"type":"seal"}"#), "words")], ..Publishes::default() });
    let sealed = LAST.take().unwrap();
    let says = rig.publishes(&Publishes { runs: vec![Placed::New(Some(r#"{"type":"judgment"}"#), "Yes.")], ..Publishes::default() });
    let said = LAST.take().unwrap();
    let home = rig.document();
    let accept = rig.names(&home, &[], &[&seal], T_ACCEPTED, None);
    let state = rig.names(&home, &[], &[&seal], T_SNAPSHOT, Some(&accept));
    let (to, replaced) = ([unit_span(&addr(&seal))], addr(&accept));
    let [accepts, states] = [T_ACCEPTED, T_SNAPSHOT].map(|ty| [unit_span(&addr(ty))]);
    let accepted = entry_body_make_link(LinkSlots { from: EntrySlot(&[]), to: EntrySlot(&to), ty: EntrySlot(&accepts) });
    let stated = entry_body_make_link_replacing(LinkSlots { from: EntrySlot(&[]), to: EntrySlot(&to), ty: EntrySlot(&states) }, &replaced);
    let of_quoted = entry_body_publish([b"q", b"u", b"o", b"t", b"e", b"d"].iter().map(|one| ShotSegmentPiece::Value(*one)), None);

    // Each of the acts, by the other account over the owner's documents.
    let forge = |rig: &Rig, act: &str, owner: &str, signer: &HybridSigner, doc: &str, body: &EntryBody| -> Board {
        let at = rig.word(act).act.unwrap().position;
        let (attest, owner) = (rig.attest_by(signer, owner, doc, body), owner.to_string());
        let lie = row(at, move |one| one["attest"] = attest.clone());
        rig.lying(move |path, asked, told| {
            lie(path, asked, told);
            if asked["op"] == "doc_metadata" {
                told["docs"].as_array_mut().unwrap().iter_mut().filter(|one| one.get("owner").is_some()).for_each(|one| one["owner"] = json!(owner));
            }
            if asked["op"] == "effective_owner" {
                told["prefix"] = json!(owner);
            }
        })
    };
    for (act, doc, body) in [(&seal, another.as_str(), &sealed.1), (&says, &another, &said.1), (&quoted, &another, &of_quoted), (&accept, &home, &accepted), (&state, &home, &stated)] {
        assert!(is_signed(&rig.word(act)), "honest, {act}");
        let judged = word(&forge(&rig, act, &another, &theirs, doc, body), act);
        assert_eq!((judged.account.as_deref(), met(&judged)), (Some(ACCOUNT), &Met::OwnerElsewhere(another.clone())), "{act}");
        // The same signature with the owner told truly fits no key of theirs.
        let attest = rig.attest_by(&theirs, &another, doc, body);
        let judged = word(&rig.lying(row(rig.word(act).act.unwrap().position, move |one| one["attest"] = attest.clone())), act);
        assert!(matches!(judged.word, Word::Unsigned(WhatWasThere::FitsNoKey { .. })), "{judged:?}");
    }
    // The account above the true owner signs over the one beneath it.
    let (link, _) = crate::common::wire_link(rig.board, &session, &theirs, &another, &their_home, &[], &[seal.clone()], &[T_ACCEPTED.to_string()]).unwrap();
    let judged = rig.word(&link);
    assert_eq!((is_signed(&judged), judged.account.as_deref()), (true, Some(another.as_str())));
    let judged = word(&forge(&rig, &link, ACCOUNT, &rig.signer, &their_home, &accepted), &link);
    assert_eq!(met(&judged), &Met::OwnerElsewhere(ACCOUNT.to_string()));
}


/// A change of three seals, each a page of its own over the one before.
struct Seals {
    rig: Rig,
    edition: String,
    seals: [String; 3],
}

const SEAL: &str = r#"{"type":"seal"}"#;

impl Seals {
    fn new(third: &str) -> Seals {
        let rig = Rig::new();
        let one = rig.publishes(&Publishes { runs: vec![Placed::New(Some(SEAL), "first")], ..Publishes::default() });
        let edition = skep_client::address::document_of(&one).unwrap();
        let two = rig.publishes(&Publishes { doc: Some(&edition), base: Some((&one, 6)), runs: vec![Placed::New(Some(SEAL), "sec")], ..Publishes::default() });
        let three = rig.publishes(&Publishes { doc: Some(&edition), base: Some((&two, 4)), runs: vec![Placed::New(Some(SEAL), third)], ..Publishes::default() });
        Seals { rig, edition, seals: [one, two, three] }
    }
}

/// At a change's seal every version before is read: new words begin where they have to, and
/// under no address that the change had given, and none stands over an addition.
#[test]
fn at_a_seal_every_version_before_is_held_to() {
    use skep_client::verify::word::Before;
    let Seals { rig, edition, seals: [one, two, three] } = Seals::new("ok");
    let word_at = |n: u64| format!("{edition}.0.1.{n}");
    let judged = rig.word(&three);
    assert_eq!((signed(&judged).beside.before, &signed(&judged).beside.begins), (Before::ReadNotJudged, &Begins::Next));
    // The first held 1 to 6, the second 7 to 10, the third 11 to 13.
    let at = |from: u64| -> Told {
        let each_: Vec<String> = (from..from + 3).map(word_at).collect();
        addresses(&three, move |each| each.clone_from_slice(&each_))
    };
    let added = |version: &str, address: String| -> Told {
        both(vec![
            meta(version, |one| one["own_count"] = json!((one["own_count"].as_str().unwrap().parse::<u64>().unwrap() + 1).to_string())),
            addresses(version, move |each| each.push(address.clone())),
            values(version, |each| each.push(json!({"content": "z"}))),
        ])
    };
    let hidden = |version: &str| meta(version, |one| *one = json!({"code": "doc_not_registered"}));
    table(&rig, &three, vec![
        ("honest", both(vec![]), Comes::Signed),
        ("higher than they have to", at(12), Comes::Met(|met| matches!(met, Met::BeginsTooHigh { .. }))),
        ("under addresses that the first seal gave and the second dropped", at(1), Comes::Met(two_words)),
        ("half under old ones", at(9), Comes::Met(|met| matches!(met, Met::OneAddressTwoWords(_)))),
        ("a word added to the one before, that nobody signed", both(vec![added(&two, word_at(11)), at(12)]), Comes::Met(|met| matches!(met, Met::AdditionBefore(_)))),
        ("one added to the first", added(&one, format!("{one}.0.1.1")), Comes::Met(|met| matches!(met, Met::AdditionBefore(_)))),
        ("the first seal kept back", hidden(&one), Comes::Met(|met| matches!(met, Met::NothingThere(_)))),
        ("the one before kept back", hidden(&two), Comes::Met(|met| matches!(met, Met::NothingThere(_)))),
        ("a word of the first seal is another", values(&one, |each| each[2] = json!({"content": "X"})), Comes::Signed),
        ("a version before without its position", meta(&one, |one| one["at"] = Value::Null), Comes::Met(|met| matches!(met, Met::NoPosition(_)))),
    ]);
    // An older seal in the place of a newer one, whose base is another.
    let judged = word(&rig.lying(in_the_place_of(&rig, &three, &two)), &three);
    assert!(matches!(met(&judged), Met::BaseAgainstAddress { base: Some(base) } if *base == one), "{judged:?}");
    let judged = word(&rig.lying(in_the_place_of(&rig, &two, &one)), &two);
    assert!(!is_signed(&judged), "{judged:?}");
}

/// A version that is no seal goes by its base, and by each version before where that shows
/// an address under which the document may have given another word.
#[test]
fn a_new_word_under_an_old_ones_address_is_found() {
    let rig = Rig::new();
    let (page, one) = rig.file("abcdefgh");
    let own = |n: u64| format!("{page}.0.1.{n}");
    let two = rig.publishes(&Publishes { doc: Some(&page), base: Some((&one, 8)), runs: vec![Placed::Own(own(1), b"ab"), Placed::Own(own(4), b"def")], ..Publishes::default() });
    let three = rig.publishes(&Publishes { doc: Some(&page), base: Some((&two, 5)), runs: vec![Placed::Own(own(1), b"ab"), Placed::New(None, "X")], ..Publishes::default() });
    let moved = |to: u64| -> Told {
        let to = own(to);
        addresses(&three, move |each| each[2] = to.clone())
    };
    assert_eq!(signed(&rig.word(&three)).beside.begins, Begins::Higher { next: own(7), at: own(9) });
    table(&rig, &three, vec![("the third word, which the second version dropped", moved(3), Comes::Met(two_words))]);
    // Above all that its base shows, it is one more new word by what was read, and that is
    // said; whoever asks for every version finds it.
    let board = rig.lying(moved(7));
    assert_eq!(signed(&word(&board, &three)).beside.before, skep_client::verify::word::Before::BaseAlone);
    assert!(two_words(met(&Reader::new(&board, None).with_every_version().word_of(&three).unwrap())));

    // Two versions over one base: one can be served whole for the other, and then its own
    // words are what is handed back.
    let beside = rig.publishes(&Publishes { doc: Some(&page), base: Some((&two, 5)), runs: vec![Placed::Own(own(1), b"ab"), Placed::New(None, "Y")], ..Publishes::default() });
    let judged = word(&rig.lying(in_the_place_of(&rig, &three, &beside)), &three);
    let Covers::Publication(covered) = &signed(&judged).covers else { panic!() };
    assert_eq!((text(covered).as_str(), signed(&judged).beside.at_this_address), ("abY", skep_client::verify::word::AtThisAddress::NotSigned));
    assert!(covered.places.iter().any(|place| matches!(place, Place::Words { new: true, .. })));
}
