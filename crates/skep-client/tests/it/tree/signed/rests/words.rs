//! A yes counts where it reads signed and says what was read, a no holds however it reads,
//! and only what reads signed corrects anything.

use super::lies::{gone, unsigned};
use super::*;

/// What an account's accept of its own seal lacks, or that it counts.
#[track_caller]
fn lacks(case: &Case, board: &Board, seal: &str, account: &str) -> Result<(), Lacks> {
    let rests = case.over(board, seal);
    let voice = voice(&rests, account);
    let holds: Vec<&Given> = voice.said.judged.as_ref().expect("known").iter().filter(|one| one.now == Now::Holds).collect();
    let [one] = &holds[..] else { panic!("{holds:?}") };
    assert_eq!(voice.yes().is_some(), one.accepts == Some(Ok(())), "{voice:?}");
    one.accepts.clone().expect("an accept")
}

/// The table of what an accept has to have: each row an accept of a seal of its own.
#[test]
fn a_yes_counts_where_it_reads_signed_and_says_what_was_read() {
    let case = Case::new();
    let (judge, home, board) = (&case.judge, &case.homes[1], case.files.rig.board);
    let row_of = |text: &str| {
        let seal = case.another(text);
        let digest = case.files.rig.digest_of(&seal);
        (seal, digest)
    };
    let gives = |seal: &str, statement: Option<&str>| {
        let why = judge.says_why(statement, "Good.");
        judge.names(home, std::slice::from_ref(&why), &[seal], T_ACCEPTED, None)
    };
    let says = |seal: &str, verdict, digest: &str| Rig::statement_of(seal, verdict, digest);

    // Two acts, and one publication that holds the words and the link, as `skep judge` writes.
    let (seal, digest) = row_of("one\n");
    let yes = gives(&seal, Some(&says(&seal, Verdict::Accepted, &digest)));
    assert_eq!(lacks(&case, board, &seal, &judge.account), Ok(()));
    let (whole, its_digest) = row_of("two\n");
    let statement = says(&whole, Verdict::Accepted, &its_digest);
    judge.publishes(&Publishes { runs: vec![Placed::New(Some(&statement), "Good.")], links: vec![Out { home, from: At::Places(&[(2, 5)]), to: At::Addresses(&[&whole]), ty: T_ACCEPTED }], ..Publishes::default() });
    assert_eq!(lacks(&case, board, &whole, &judge.account), Ok(()));

    // The same accept, unsigned and not determinable here; and its statement.
    let stands = document_of(&judge.link(&yes).from[0].start).unwrap() + ".1";
    for (act, expected) in [(&yes, Lacks::Unsigned), (&stands, Lacks::StatementUnsigned)] {
        let at = case.at(act);
        assert_eq!(lacks(&case, &case.lying(unsigned(at)), &seal, &judge.account), Err(expected.clone()), "{act}");
        let lost = row(at, |one| one["attest"] = Value::Null);
        assert_eq!(lacks(&case, &case.lying(lost), &seal, &judge.account), Err(expected), "{act}");
    }

    // A version of the statement's document that stood before it, and that nobody signed: the
    // words of a later one are held to each before them.
    let (seal, digest) = row_of("two and a half\n");
    let (document, draft) = judge.file("An older text.\n");
    judge.version(&document, Some((&draft, 15)), None, &[Run::New { atom: Some(&says(&seal, Verdict::Accepted, &digest)), text: "Good." }]);
    judge.names(home, &[words(&document, 17, 5)], &[&seal], T_ACCEPTED, None);
    assert_eq!(lacks(&case, board, &seal, &judge.account), Ok(()));
    assert_eq!(lacks(&case, &case.lying(unsigned(case.at(&draft))), &seal, &judge.account), Err(Lacks::StatementUnsigned));

    // What the statement says.
    let (third, its_digest) = row_of("three\n");
    gives(&third, Some(&says(&seal, Verdict::Accepted, &its_digest)));
    assert_eq!(lacks(&case, board, &third, &judge.account), Err(Lacks::AnotherSeal(seal.clone())));
    let (seal, digest) = row_of("four\n");
    gives(&seal, Some(&says(&seal, Verdict::Declined, &digest)));
    assert_eq!(lacks(&case, board, &seal, &judge.account), Err(Lacks::AnotherVerdict(Verdict::Declined)));
    let (seal, digest) = row_of("five\n");
    let last = if digest.ends_with('0') { "1" } else { "0" };
    let off = format!("{}{last}", &digest[..63]);
    gives(&seal, Some(&says(&seal, Verdict::Accepted, &off)));
    assert_eq!(lacks(&case, board, &seal, &judge.account), Err(Lacks::AnotherDigest(off)));
    for (text, statement) in [("six\n", None), ("seven\n", Some("{}"))] {
        let (seal, _) = row_of(text);
        gives(&seal, statement);
        assert_eq!(lacks(&case, board, &seal, &judge.account), Err(Lacks::NoStatement), "{text}");
    }
    for (text, from, to) in [("eight\n", "\"says\":", "\"says\":\"accepted\",\"says\":"), ("nine\n", ",\"read\":", ",\"digest\":")] {
        let (seal, digest) = row_of(text);
        gives(&seal, Some(&says(&seal, Verdict::Accepted, &digest).replace(from, to)));
        assert!(matches!(lacks(&case, board, &seal, &judge.account), Err(Lacks::StatementNotKnown(_))), "{text}");
    }
    // A good statement in another account's document.
    let (seal, digest) = row_of("ten\n");
    let theirs = case.other.says_why(Some(&says(&seal, Verdict::Accepted, &digest)), "Good.");
    judge.names(home, &[theirs], &[&seal], T_ACCEPTED, None);
    assert_eq!(lacks(&case, board, &seal, &judge.account), Err(Lacks::StatementOfAnother { under: Some(case.other.account.clone()) }));
}

/// A key that was retired since leaves the accept and the seal as they were, and is told
/// beside each. A retirement that no key of the account signed is told as none.
#[test]
fn a_key_that_was_retired_since_is_told_and_changes_nothing() {
    use skep_identity::Fingerprint;
    let case = Case::new();
    let asks = Asks::new(case.files.rig.board, None);
    case.judge.judges(&case.homes[1], &case.seal, Verdict::Accepted, &[]);
    let before = asks.about(&case.seal, case.files.now()).unwrap();
    let seals = |rests: &Rests| match &rests.things[0].reads {
        skep_client::change::rests::thing::Reads::Signed { retired, .. } => *retired,
        other => panic!("{other:?}"),
    };
    assert_eq!((seals(&before), voice(&before, &case.judge.account).yes().unwrap().retired()), (Retired::No, Retired::No));
    for (who, principal) in [(&case.judge, 792), (&case.maker, 791)] {
        let (full, home) = (crate::common::wire_session(who.board, principal, &who.signer), skep_client::address::doc_1_of(&who.account));
        let key = Fingerprint::of(HybridSigner::public_key(&who.signer));
        let second = skep_client::sign::signer_from_seed(&[principal as u8; 32]);
        crate::common::wire_enroll(who.board, &full, &who.signer, &home, &who.account, &enrols(&second, "second")).expect("enrolled");
        let before = asks.about(&case.seal, case.files.now()).unwrap();
        let retires = wire_retire(who.board, &full, &who.signer, &home, &who.account, &[key]).expect("retired");
        let since = Retired::Since(case.files.rig.link(&retires).at.unwrap());
        // One run, which asks again: the second answer has it, and the two differ.
        let after = asks.about(&case.seal, case.files.now()).unwrap();
        assert!(after.is_signed() && after != before, "{:?}", wrong(&after));
        assert_eq!(voice(&after, &case.judge.account).yes().map(Given::retired).is_some_and(|retired| retired == since), who.account == case.judge.account);
        assert_eq!(seals(&after) == since, who.account == case.maker.account);
        // The same retirement with a signature that no key of theirs fits is told as none.
        let record = format!("\"{}\"", case.files.rig.link(&retires).from[0].start);
        let spoiled = told_otherwise(&record, |atom| {
            let at = atom.find("\"sig\":\"").expect("its signature") + 7;
            format!("{}{}{}", &atom[..at], if atom[at..].starts_with('0') { "1" } else { "0" }, &atom[at + 1..])
        });
        let met = Arc::new(AtomicUsize::new(0));
        let counted = met.clone();
        let board = case.files.rig.lying(move |path, asked, told| {
            let was = told.clone();
            spoiled(path, asked, told);
            counted.fetch_add(usize::from(was != *told), Ordering::SeqCst);
        });
        assert!(case.over(&board, &case.seal) == before && met.load(Ordering::SeqCst) > 0, "the spoiled record was met {met:?} times");
    }
}

/// Where no digest can be made of the seal no yes counts, and that is why.
#[test]
fn no_yes_counts_to_a_seal_without_a_digest() {
    let case = Case::new();
    // It names another path than the state has for the file.
    let change = crate::tree::by_hand::Changes { path: "src/mine.rs", ..case.files.changes(MAIN, vec![Part::New("x\n")]) };
    let seal = case.maker.seals(None, case.files.now(), &[change]);
    let why = case.judge.says_why(Some(&Rig::statement_of(&seal, Verdict::Accepted, &"0a".repeat(32))), "Good.");
    case.judge.names(&case.homes[1], &[why], &[&seal], T_ACCEPTED, None);
    let rests = case.honest_of(&seal);
    assert!(matches!(rests.digest, Err(NoDigest::NoSeal(_))) && !rests.is_signed() && rests.files.is_empty(), "{:?}", rests.digest);
    assert!(matches!(lacks(&case, case.files.rig.board, &seal, &case.judge.account), Err(Lacks::NoDigest(_))));
}

/// The no, or the asking, of `voice` that keeps the change out, by its link, and whether it
/// reads signed.
fn against(rests: &Rests, account: &str) -> Option<(String, bool)> {
    match voice(rests, account).against()? {
        Against::Said(_, one) => Some((one.judgment.link.clone(), one.is_signed())),
        Against::NotKnown(why) => Some((why.to_string(), false)),
    }
}

/// A no and an asking hold until a later judgment of the same account that itself reads
/// signed corrects them, beside another judge's good accept; and the word by which each
/// reads is told.
#[test]
fn a_no_holds_however_it_reads_and_only_what_is_signed_lifts_it() {
    let case = Case::new();
    let (judge, home) = (&case.judge, &case.homes[1]);
    for (text, verdict) in [("a\n", Verdict::Declined), ("b\n", Verdict::Asked)] {
        let seal = case.another(text);
        case.other.judges(&case.homes[2], &seal, Verdict::Accepted, &[]);
        let no = judge.judges(home, &seal, verdict, &[]);
        let (honest, forged) = (case.honest_of(&seal), case.over(&case.lying(unsigned(case.at(&no))), &seal));
        assert_eq!((against(&honest, &judge.account), against(&forged, &judge.account)), (Some((no.clone(), true)), Some((no.clone(), false))));
        assert!(voice(&honest, &case.other.account).yes().is_some(), "the other judge's stands beside it");
        let yes = judge.judges(home, &seal, Verdict::Accepted, &[&no]);
        let (honest, forged) = (case.honest_of(&seal), case.over(&case.lying(unsigned(case.at(&yes))), &seal));
        assert!(against(&honest, &judge.account).is_none() && voice(&honest, &judge.account).yes().is_some());
        assert_eq!((against(&forged, &judge.account), voice(&forged, &judge.account).yes()), (Some((no.clone(), true)), None));
        assert!(honest.is_signed() && forged.is_signed(), "what was said is no part of the whole");
    }
}

/// The person's no to an earlier seal holds over the later ones, until a word of theirs on a
/// later one corrects it that reads signed.
#[test]
fn the_persons_no_to_an_earlier_seal_holds_until_they_lift_it() {
    let case = Case::new();
    let (person, home) = (&case.files.rig, &case.homes[0]);
    let no = person.judges(home, &case.seal, Verdict::Declined, &[]);
    let next = case.seals(Some((&case.seal, case.maker.places(&case.seal))));
    case.judge.judges(&case.homes[1], &next, Verdict::Accepted, &[]);
    let rests = case.honest_of(&next);
    assert!(matches!(voice(&rests, ACCOUNT).against(), Some(Against::Said(seal, one)) if *seal == case.seal && one.judgment.link == no));
    assert_eq!(against(&case.over(&case.lying(unsigned(case.at(&no))), &next), ACCOUNT), Some((no.clone(), false)));
    let yes = person.judges(home, &next, Verdict::Accepted, &[&no]);
    let (honest, forged) = (case.honest_of(&next), case.over(&case.lying(unsigned(case.at(&yes))), &next));
    assert!(against(&honest, ACCOUNT).is_none() && voice(&honest, ACCOUNT).yes().is_some());
    assert_eq!(against(&forged, ACCOUNT), Some((no, true)));
}

/// An unsigned copy of a signed accept, which the board puts ahead of it or behind it,
/// keeps nothing from counting and makes nothing count.
#[test]
fn a_copy_that_nobody_signed_changes_nothing() {
    let case = Case::new();
    let (judge, home) = (&case.judge, &case.homes[1]);
    let why = judge.says_why(Some(&Rig::statement_of(&case.seal, Verdict::Accepted, &case.files.rig.digest_of(&case.seal))), "Good.");
    let accept = || judge.names(home, std::slice::from_ref(&why), &[&case.seal], T_ACCEPTED, None);
    let (first, second) = (accept(), accept());
    for (copy, signed) in [(&first, &second), (&second, &first)] {
        let rests = case.over(&case.lying(unsigned(case.at(copy))), &case.seal);
        let yes = voice(&rests, &judge.account).yes().expect("it counts");
        assert_eq!((&yes.judgment.link, yes.links.len()), (signed, 2));
    }
    let neither = case.over(&case.lying(both(vec![unsigned(case.at(&first)), unsigned(case.at(&second))])), &case.seal);
    assert!(voice(&neither, &judge.account).yes().is_none());
    // With a no of that account that holds, the change stays out.
    let bad = judge.says_why(None, "Bad.");
    let no = judge.names(home, &[bad], &[&case.seal], T_DECLINED, None);
    let rests = case.over(&case.lying(unsigned(case.at(&first))), &case.seal);
    assert_eq!(against(&rests, &judge.account), Some((no.clone(), true)));
    // What corrects the one that nobody signed corrects both.
    let lifted = judge.judges(home, &case.seal, Verdict::Declined, &[&first, &no]);
    let rests = case.over(&case.lying(unsigned(case.at(&first))), &case.seal);
    assert_eq!(against(&rests, &judge.account), Some((lifted, true)));
    assert_eq!(voice(&rests, &judge.account).said.judged.as_ref().unwrap().iter().filter(|one| one.now == Now::Holds).count(), 1);
}

/// What an account whose no counts has said, and this build does not know, keeps the change
/// out; and what a stranger writes, however much, is neither read nor waited for.
#[test]
fn what_is_not_known_keeps_it_out_and_a_stranger_changes_nothing() {
    let case = Case::new();
    let sent_for = || {
        let (board, sent) = case.files.rig.door(None, |_, _, _| {});
        let rests = case.over(&board, &case.seal);
        (rests, sent.load(Ordering::SeqCst))
    };
    let (before, requests) = sent_for();
    let why = case.maker.says_why(None, "Mine is good.");
    let own = case.maker.document();
    for verdict in [Verdict::Accepted, Verdict::Declined, Verdict::Asked] {
        for _ in 0..5 {
            case.maker.names(&own, std::slice::from_ref(&why), &[&case.seal], type_of(verdict), None);
        }
    }
    let (after, again) = sent_for();
    assert!(before == after && requests == again, "{requests} and {again}");

    let why = case.judge.says_why(None, "Hm.");
    case.judge.names(&case.homes[1], &[why], &[&case.seal, &case.record.0], T_ACCEPTED, None);
    let rests = case.honest();
    assert!(matches!(voice(&rests, &case.judge.account).against(), Some(Against::NotKnown(_))));
}

/// A change that takes words in from the page of another one, which a named judge made and
/// which never landed: that judge's accept does not count, and another's does. Once it has
/// landed theirs counts too, until an act comes behind that can have taken it back.
#[test]
fn a_judge_lets_in_no_words_of_a_change_of_their_own_that_has_not_landed() {
    let mut case = Case::new();
    let theirs = case.judge.seals(None, case.files.now(), &[case.files.changes("README.md", vec![Part::New("# b\n")])]);
    let edition = document_of(&theirs).unwrap();
    let quotes = |case: &Case| {
        let seal = case.maker.seals(None, case.files.now(), &[case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::Quoted(format!("{edition}.0.1.13"), 4)])]);
        case.judge.judges(&case.homes[1], &seal, Verdict::Accepted, &[]);
        case.other.judges(&case.homes[2], &seal, Verdict::Accepted, &[]);
        let rests = case.honest_of(&seal);
        assert!(rests.is_signed(), "{:?}", wrong(&rests));
        rests
    };
    let counts = |rests: &Rests| [&case_account(&rests.voices[1]), &case_account(&rests.voices[2])].map(|account| voice(rests, account).yes().is_some());
    let rests = quotes(&case);
    let [from] = &rests.takes_from[..] else { panic!("{:?}", rests.takes_from) };
    assert_eq!((&from.edition, &from.maker, &from.landed), (&edition, &case.judge.account, &Landed::No));
    assert_eq!((counts(&rests), &voice(&rests, &case.judge.account).why_not), ([false, true], &vec![WhyNot::MadeWordsOfIt]));

    // By its own page, which quotes them, it takes them in as well.
    let (statement, text) = case.maker.page_of(case.files.now(), &[case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::New("# b\n")])]);
    let seal = case.maker.publishes(&Publishes { runs: vec![Placed::New(Some(&statement), &text[..11]), Placed::Quoted(format!("{edition}.0.1.13"), 4)], ..Publishes::default() });
    case.judge.judges(&case.homes[1], &seal, Verdict::Accepted, &[]);
    let rests = case.honest_of(&seal);
    assert!(rests.is_signed() && rests.files[0].after.bytes == b"#!/bin/sh\n# b\n", "{:?}", wrong(&rests));
    assert_eq!((rests.takes_from.len(), voice(&rests, &case.judge.account).yes().is_some()), (1, false));

    case.files.puts("README.md", "# b\n");
    let landed = case.files.state(statement::ACT_LANDING, &[&theirs]);
    let rests = quotes(&case);
    assert_eq!((&rests.takes_from[0].landed, counts(&rests)), (&Landed::Stands(landed), [true, true]));
    case.files.state(statement::ACT_UNDO, &[]);
    let rests = quotes(&case);
    assert!(matches!(rests.takes_from[0].landed, Landed::NotTold(_)) && counts(&rests) == [false, true], "{:?}", rests.takes_from);
}

fn case_account(voice: &Voice) -> String {
    voice.account.clone()
}

/// A list of an account's judgments that the board never brings to its end is no answer: what
/// it kept back could be a no.
#[test]
fn a_list_of_judgments_that_does_not_end_is_no_answer() {
    let case = Case::new();
    case.judge.judges(&case.homes[1], &case.seal, Verdict::Declined, &[]);
    let asks_for = |board: &Board| Asks::new(board, None).about(&case.seal, case.files.now());
    assert!(asks_for(case.files.rig.board).is_ok());
    let (seal, judge) = (format!("\"{}\"", case.seal), case.judge.account.clone());
    let board = case.lying(Box::new(move |_, asked, told| {
        if asked["op"] == "window_ftt" && asked["q"]["to"].to_string().contains(&seal) && asked["cur"] == judge.as_str() {
            told["window"] = json!({"batch": [], "exhausted": false, "next": format!("{judge}.0.64.0.2.1")});
        }
    }));
    assert!(asks_for(&board).is_err());
}

/// Whether a change that words were taken from has landed is told by the owner's own signed
/// link to it and by each state back to that landing. What of these is spoiled, is kept back
/// or is another's leaves its maker's yes without weight.
#[test]
fn a_landing_that_is_not_known_gives_its_maker_no_yes() {
    let mut case = Case::new();
    let theirs = case.judge.seals(None, case.files.now(), &[case.files.changes("README.md", vec![Part::New("# b\n")])]);
    let edition = document_of(&theirs).unwrap();
    let quotes = |case: &Case| case.maker.seals(None, case.files.now(), &[case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::Quoted(format!("{edition}.0.1.13"), 4)])]);
    let landed = |case: &Case, board: &Board, seal: &str| case.over(board, seal).takes_from[0].landed.clone();
    // One that never landed, and the link of another change that did in the place of its own.
    let seal = quotes(&case);
    assert_eq!(landed(&case, &case.lying(listed(&edition, &sealed_for(&case, &case.record.0))), &seal), Landed::No);

    case.files.puts("README.md", "# b\n");
    let state = case.files.state(statement::ACT_LANDING, &[&theirs]);
    let between = case.files.state(statement::ACT_COMMIT, &[]);
    case.files.state(statement::ACT_COMMIT, &[]);
    let (seal, link) = (quotes(&case), sealed_for(&case, &theirs));
    assert_eq!(landed(&case, case.files.rig.board, &seal), Landed::Stands(state));
    for (what, lie) in [("nobody signed its link", unsigned(case.at(&link))), ("its link is not served", gone(&link)), ("a state between is unsigned", unsigned(case.at(&between)))] {
        assert!(matches!(landed(&case, &case.lying(lie), &seal), Landed::NotTold(_)), "{what}");
    }
    // An act that this build does not know can have taken it back.
    case.files.state("an act to come", &[]);
    assert!(matches!(landed(&case, case.files.rig.board, &quotes(&case)), Landed::NotTold(_)));
}

/// An asking of the person's is of its own seal alone; and a judgment that the board names
/// and does not serve keeps the change out.
#[test]
fn an_asking_ends_with_its_seal_and_one_that_is_kept_back_does_not_pass() {
    let case = Case::new();
    case.files.rig.judges(&case.homes[0], &case.seal, Verdict::Asked, &[]);
    assert!(against(&case.honest(), ACCOUNT).is_some());
    let next = case.seals(Some((&case.seal, case.maker.places(&case.seal))));
    assert_eq!(against(&case.honest_of(&next), ACCOUNT), None);
    let no = case.judge.judges(&case.homes[1], &next, Verdict::Declined, &[]);
    let rests = case.over(&case.lying(gone(&no)), &next);
    assert!(matches!(voice(&rests, &case.judge.account).against(), Some(Against::NotKnown(_))));
}

/// A board that gives an accept at the address of a page that the judge did sign, as the
/// correction of their no: it was none of the links that were signed there, and lifts nothing.
#[test]
fn a_judgment_at_the_address_of_a_signed_page_lifts_no_no() {
    let case = Case::new();
    let (board, judge) = (case.files.rig.board, &case.judge);
    let no = judge.judges(&case.homes[1], &case.seal, Verdict::Declined, &[]);
    let document = document_of(&judge.link(&no).from[0].start).unwrap();
    let page = format!("{document}.1");
    let form = read(board, None, &frames::read_link(&[&no]));
    let mut made_up = form["links"][0].clone();
    made_up["link"]["slots"][1].as_array_mut().unwrap().extend(frames::unit_span(&no).as_array().unwrap().clone());
    made_up["link"]["slots"][2] = frames::unit_span(T_ACCEPTED);
    let met = Arc::new(AtomicUsize::new(0));
    let (counted, listed, seal) = (met.clone(), json!([no, page]), format!("\"{}\"", case.seal));
    let (own, account) = (page.clone(), judge.account.clone());
    let lying = case.lying(Box::new(move |_, asked, told| match asked["op"].as_str() {
        Some("window_ftt") if asked["q"]["to"].to_string().contains(&seal) && asked["cur"] == account.as_str() => told["window"] = json!({"batch": listed, "exhausted": true, "next": null}),
        Some("read_link") => {
            let at: Vec<usize> = asked["links"].as_array().unwrap().iter().enumerate().filter(|(_, one)| **one == own.as_str()).map(|(at, _)| at).collect();
            if !at.is_empty() {
                let asks: Vec<&str> = asked["links"].as_array().unwrap().iter().filter_map(|one| one.as_str().filter(|one| *one != own)).collect();
                let mut links = if asks.is_empty() { Vec::new() } else { read(board, None, &frames::read_link(&asks))["links"].as_array().unwrap().clone() };
                at.iter().for_each(|at| links.insert(*at, made_up.clone()));
                *told = form.clone();
                told["links"] = json!(links);
                counted.fetch_add(1, Ordering::SeqCst);
            }
        }
        // A page stands in no document of links, so the board is asked about none.
        Some("doc_metadata") if asked["docs"] == json!([""]) => *told = read(board, None, &frames::doc_metadata(&[&document])),
        _ => {}
    }));
    let rests = case.over(&lying, &case.seal);
    assert!(met.load(Ordering::SeqCst) > 0);
    let said = voice(&rests, &judge.account).said.judged.as_ref().expect("known").clone();
    assert!(said.iter().any(|one| one.judgment.link == page && !one.is_signed()), "{said:?}");
    assert_eq!(against(&rests, &judge.account), Some((no, true)));
}
