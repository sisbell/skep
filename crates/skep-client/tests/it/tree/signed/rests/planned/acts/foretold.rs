//! The board's word is held to what was sealed, and only then is anything signed.

use skep_client::board::frames::T_REPLACES;
use skep_client::landing::foretold::Of;

use super::*;

/// What a lying board does to its word on a landing.
type Lie = fn(&mut Value);

fn span(address: &str) -> Value {
    json!({"start": address, "width": format!("{}1", "0.".repeat(address.split('.').count() - 1))})
}

/// The links of the answer that stand at the place of `part`.
fn link_of(told: &mut Value, ty: &str) -> Value {
    told["links"].as_array().unwrap().iter().find(|link| link["ty"][0]["start"] == ty).unwrap_or_else(|| panic!("{told}")).clone()
}

fn with_link(told: &mut Value, ty: &str, change: impl FnOnce(&mut Value)) {
    change(told["links"].as_array_mut().unwrap().iter_mut().find(|link| link["ty"][0]["start"] == ty).unwrap());
}

/// Each thing that the board could foretell otherwise, one at a time: the answer names the file,
/// the link or the thing; no landing goes out, and nothing is signed.
#[test]
fn whatever_the_board_foretells_otherwise_sends_nothing() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let known = bench.known();
    let a_file = |of: &Of| matches!(of, Of::File(path) if path == MAIN);
    let a_link = |of: &Of| matches!(of, Of::Link(_));
    let record = |of: &Of| *of == Of::Record;
    let other = |of: &Of| matches!(of, Of::Document(_) | Of::Thing(_));
    let cases: Vec<(&str, Lie, &dyn Fn(&Of) -> bool)> = vec![
        ("a file's length", |told| told["versions"][0]["extent"] = json!("99"), &a_file),
        ("its version", |told| told["versions"][0]["version"] = json!(format!("{}.77", told["versions"][0]["doc"].as_str().unwrap())), &a_file),
        ("what it is made over", |told| told["versions"][0]["base"] = json!(format!("{}.1", told["versions"][0]["doc"].as_str().unwrap())), &a_file),
        ("whose version it is", |told| told["versions"][0]["doc"] = json!("1.0.1.0.64"), &a_file),
        ("where a place begins", |told| told["versions"][0]["changes"][0]["at"] = json!("1"), &a_file),
        ("where a word comes from", |told| told["versions"][0]["changes"][0]["ispans"][1]["i_start"] = json!("1.0.1.0.64.0.1.7"), &a_file),
        ("how many words come from there", |told| told["versions"][0]["changes"][0]["ispans"][1]["width"] = json!("9"), &a_file),
        ("a place less", |told| { told["versions"][0]["changes"].as_array_mut().unwrap().pop(); }, &a_file),
        ("no version at all", |told| told["versions"] = json!([]), &a_file),
        ("a member of a version that nobody knows", |told| told["versions"][0]["executable"] = json!(true), &a_file),
        ("a version more", |told| { let mut more = told["versions"][0].clone(); more["part"] = json!(9); told["versions"].as_array_mut().unwrap().push(more); }, &other),
        ("another file in the project's state", |told| with_link(told, T_PIECE, |link| link["to"][0] = span("1.0.1.0.64.1")), &a_link),
        ("a file less in it", |told| with_link(told, T_PIECE, |link| { link["to"].as_array_mut().unwrap().pop(); }), &a_link),
        ("the state's own ends", |told| with_link(told, T_SNAPSHOT, |link| link["to"].as_array_mut().unwrap().reverse()), &a_link),
        ("the words that the state leads from", |told| with_link(told, T_SNAPSHOT, |link| link["from"] = json!([span("1.0.1.0.64.0.1.9")])), &a_link),
        ("what the state replaces", |told| with_link(told, T_REPLACES, |link| link["to"] = json!([span("1.0.1.0.64.0.2.1")])), &a_link),
        ("the seal that the record leads to", |told| with_link(told, frames::T_SEALED_FOR, |link| link["to"] = json!([span("1.0.1.0.64.9")])), &a_link),
        ("where the link to the seal stands", |told| with_link(told, frames::T_SEALED_FOR, |link| { link["home"] = json!("1.0.1.0.65"); link["a"] = json!("1.0.1.0.65.0.2.4000"); }), &a_link),
        ("the type of a link", |told| with_link(told, frames::T_SEALED_FOR, |link| link["ty"] = json!([span(T_TESTS)])), &a_link),
        ("one link less", |told| told["links"].as_array_mut().unwrap().retain(|link| link["ty"][0]["start"] != frames::T_SEALED_FOR), &a_link),
        ("one link more", |told| { let mut more = link_of(told, frames::T_SEALED_FOR); more["a"] = json!(format!("{}.0.2.4000", more["home"].as_str().unwrap())); told["links"].as_array_mut().unwrap().push(more); }, &a_link),
        ("a word of the record", |told| { let text = told["record"]["words"][0]["items"][0].to_string().replacen("landing", "lending", 1); told["record"]["words"][0]["items"][0] = serde_json::from_str(&text).unwrap(); }, &record),
        ("two words in the record", |told| { let one = told["record"]["words"][0].clone(); told["record"]["words"].as_array_mut().unwrap().push(one); }, &record),
        ("where the record stands", |told| told["record"]["doc"] = json!("1.0.1.0.64"), &record),
        ("a document more", |told| told["documents"].as_array_mut().unwrap().push(json!({"doc": "1.0.1.0.999", "part": 3})), &other),
        ("another account's document", |told| told["documents"][0]["doc"] = json!("1.0.2.0.64"), &other),
        ("links more in the draft", |told| told["draft"]["links"] = json!(2), &other),
        ("another draft", |told| told["draft"]["doc"] = json!("1.0.1.0.64"), &other),
        ("a newer seal", |told| told["newer_seal"] = json!("1.0.1.0.64.2"), &other),
        ("a thing that nobody knows", |told| told["notes"] = json!([]), &other),
        ("no position", |told| told["as_of"] = Value::Null, &other),
    ];
    for (name, lie, names_it) in cases {
        let (board, sent) = bench.through(move |_, asked, on| {
            let mut answer = on()?;
            if asked["op"] == "land_preview" {
                let mut told: Value = serde_json::from_slice(&answer.body).unwrap();
                let was = told.clone();
                lie(&mut told);
                assert_ne!(told, was, "the lie is one");
                answer.body = told.to_string().into_bytes();
            }
            Ok(answer)
        });
        let (outcome, signatures) = bench.run_in(&board, &seal, &known, || ());
        let Ended::Differs(differs) = &outcome.ended else { panic!("{name}: {:?}", outcome.ended) };
        println!("{name}: {differs}");
        assert!(names_it(&differs.of), "{name}: {differs:?}");
        assert_eq!((signatures, of_the_op(&sent, "land").len(), of_the_op(&sent, "land_preview").len()), (0, 0, 1), "{name}");
        assert!(outcome.staged.is_some(), "{name}: the record's words are left in the private draft");
    }
    assert!(matches!(bench.acts(&seal).ended, Ended::Landed(_)), "the seal stays good where it was");
}

/// A word that nobody without an account can read, and one that such a reader is given otherwise:
/// the file is named, and the board is not even asked.
#[test]
fn a_word_that_no_guest_reads_lands_nowhere() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    for (name, withheld) in [("withheld", true), ("another word", false)] {
        let from = format!("\"{}.0.1.", document_of(&seal).unwrap());
        // The looks read under the lander's session; whoever reads the words has none.
        let (board, sent) = bench.through(move |req, asked, on| {
            let is_a_guest = !req.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("skepd-session"));
            if asked["op"] == "retrieve_i" && is_a_guest && asked.to_string().contains(&from) {
                if withheld {
                    return rejects("retrieve_i", "withheld");
                }
                let mut answer = on()?;
                answer.body = String::from_utf8(answer.body).unwrap().replacen("new", "NEW", 1).into_bytes();
                return Ok(answer);
            }
            on()
        });
        let (outcome, signatures) = bench.run_in(&board, &seal, &bench.known(), || ());
        let Ended::Differs(differs) = &outcome.ended else { panic!("{name}: {:?}", outcome.ended) };
        println!("{name}: {differs}");
        assert_eq!((&differs.of, signatures, &outcome.staged), (&Of::File(MAIN.to_string()), 0, &None), "{name}");
        assert!(of_the_op(&sent, "land").is_empty() && of_the_op(&sent, "land_preview").is_empty(), "{name}");
    }
}

/// What is sent is the very request that was asked about, with its signature and nothing else
/// changed; the question carries none; and one signature is made.
#[test]
fn what_is_sent_is_what_was_asked_about() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (board, sent) = bench.through(|_, _, on| on());
    let (outcome, signatures) = bench.run_in(&board, &seal, &bench.known(), || ());
    assert!(matches!(outcome.ended, Ended::Landed(_)) && signatures == 1, "{:?}", outcome.ended);
    let ([asked], [landed]) = (&of_the_op(&sent, "land_preview")[..], &of_the_op(&sent, "land")[..]) else { panic!("one of each") };
    assert!(asked.get("attest").is_none() && landed["attest"]["sig"].is_string());
    let mut as_sent = landed.clone();
    as_sent.as_object_mut().unwrap().remove("attest");
    as_sent["op"] = json!("land_preview");
    assert_eq!(&as_sent, asked);
    assert!(asked.get("allow_older_seal").is_none());
}

/// A limit that the board alone counts: the change is refused with the board's own figure and by
/// how much it is passed, it is its maker's turn, and nothing was signed.
#[test]
fn a_limit_that_only_the_board_counts_is_told() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (board, sent) = bench.through(|_, asked, on| match asked["op"] == "land_preview" {
        true => says(json!({"resp": "rejected", "op": "land_preview", "code": "landing_over_budget", "disposition": "permanent", "over": [
            {"figure": "journal_bytes", "limit": 67108864, "over": 5, "reckoned": true, "value": 67108869},
            {"figure": "stretches", "limit": 4096, "over": 1, "reckoned": false, "value": 4097, "part": 1},
        ]})),
        false => on(),
    });
    let (outcome, signatures) = bench.run_in(&board, &seal, &bench.known(), || ());
    assert!(matches!(outcome.ended, Ended::KeptOut), "{:?}", outcome.ended);
    let [KeepsOut::TooLarge(over)] = &outcome.planned.keeps_out[..] else { panic!("{:?}", outcome.planned.keeps_out) };
    assert_eq!(over.iter().map(|one| (&*one.figure, one.value - one.limit, one.path.as_deref())).collect::<Vec<_>>(), [("journal_bytes", 5, None), ("stretches", 1, Some(MAIN))]);
    assert_eq!((outcome.planned.is_not_yet(), &outcome.planned.standing.turn), (false, &Turn::Maker(bench.case.maker.account.clone())));
    assert_eq!((signatures, of_the_op(&sent, "land").len()), (0, 0));
}
