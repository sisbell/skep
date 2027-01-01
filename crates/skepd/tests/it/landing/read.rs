//! A landing that stands, read by skep's own client: everything that it wrote
//! reads signed by its own address, by the one landing, and what the
//! signature covers is what was asked for.

use std::collections::BTreeSet;

use serde_json::{json, Value};
use skep_client::verify::reader::Reader;
use skep_client::verify::word::{Covers, Place, Word};
use skep_client::{Board, Origin, PlainHttp};

use super::*;

/// Every link that `home` holds at the position `at`, for `token`.
fn links_at(port: u16, token: Option<&str>, home: &str, at: u64) -> Vec<String> {
    let q = json!({"home": unit(home), "from": "any", "to": "any", "ty": "any"});
    let found: Vec<String> = list(&op(port, token, &json!({"op": "find_links_ftt", "q": q}).to_string())["addrs"]).iter().map(text).collect();
    let mut out = Vec::new();
    for some in found.chunks(64) {
        let read = op(port, token, &json!({"op": "read_link", "links": some}).to_string());
        out.extend(some.iter().zip(list(&read["links"])).filter(|(_, link)| link["at"].as_u64() == Some(at)).map(|(address, _)| address.clone()));
    }
    out
}

/// Asks skep's client, as `token` or as a guest, for the word of everything
/// that the landing of `parts` wrote, whose row is `row`, and holds each to
/// *signed* and to the request.
pub fn reads_signed(port: u16, token: Option<&str>, row: &Value, parts: &[Value]) {
    let board = Board::new(Origin::parse(&format!("http://127.0.0.1:{port}")).expect("an origin"), PlainHttp::patient());
    let session = token.map(|token| skep_client::board::Token::parse(token).expect("a token"));
    let at = row["at"].as_u64().expect("a position");
    let docs: Vec<String> = list(&row["docs"]).iter().map(text).collect();
    let metadata = |doc: &str| op(port, token, &json!({"op": "doc_metadata", "docs": [doc]}).to_string())["docs"][0].clone();
    let mut asked: BTreeSet<String> = BTreeSet::new();
    for (n, doc) in docs.iter().enumerate() {
        let meta = metadata(doc);
        // The staging draft is nobody's to check.
        if n > 0 && meta["published"] == json!(false) {
            continue;
        }
        asked.extend(links_at(port, token, doc, at));
        if meta["at"].as_u64() == Some(at) {
            asked.insert(doc.clone());
        }
    }
    let asked: Vec<String> = asked.into_iter().collect();
    let words = Reader::new(&board, session.as_ref()).words_of(&asked).expect("the words");
    let mut met = None;
    for judged in &words {
        let Word::Signed(signed) = &judged.word else { panic!("{}: {:?}\n{}", judged.asked, judged.word, json!(parts)) };
        let Covers::Landing { landing, .. } = &signed.covers else { panic!("{judged:?}") };
        assert_eq!((signed.account.as_str(), judged.act.as_ref().map(|act| act.position)), (CLAIMANT_ACCOUNT, Some(at)));
        assert!(landing.covers(&judged.asked), "{}", judged.asked);
        let one = met.get_or_insert_with(|| landing.clone());
        assert_eq!(one, landing, "one landing");
    }
    let landing = met.expect("something that it wrote");
    assert_eq!(landing.project, docs[0]);

    // What was asked for: each new file's words, in the order of the request;
    // each file's version over its base, with what each
    // stretch takes out, and every word that it put there.
    let number = |v: &Value| text(v).parse::<u64>().expect("a number");
    let versions: Vec<&Value> = parts.iter().filter(|part| part["make"] == "version").collect();
    assert_eq!(landing.versions.iter().filter(|version| !version.made_the_document).count(), versions.len());
    for part in versions {
        let made = landing.versions.iter().find(|version| json!(version.document) == part["doc"]).expect("its version");
        assert_eq!(made.base, Some((text(&part["base"]), number(&part["base_extent"]))));
        let ispans = list(&part["ispans"]);
        let mut next = 0;
        let stretches: Vec<(u64, u64, u64)> = list(&part["stretches"]).iter().map(|stretch| {
            let count = number(&stretch["count"]) as usize;
            let placed = ispans[next..next + count].iter().map(|one| number(&one["width"])).sum();
            next += count;
            (number(&stretch["start"]), number(&stretch["width"]), placed)
        }).collect();
        assert_eq!(made.replaced.as_ref(), Some(&stretches));
        let wanted = expand_ispans(&ispans.iter().map(|one| (text(&one["i_start"]), number(&one["width"]))).collect::<Vec<_>>());
        let covered: Vec<String> = made.places.iter().flat_map(|place| match place {
            Place::Words { chain, first, values, .. } => (0..values.len() as u64).map(|n| format!("{chain}.{}", first + n)).collect::<Vec<_>>(),
            Place::Quoted { from, width, .. } => expand_ispans(&[(from.clone(), *width)]),
        }).collect();
        assert_eq!(covered, wanted, "{}", part["doc"]);
        assert!(made.beside.quoted.is_some() || !wanted.iter().any(|word| !word.starts_with(&format!("{}.", made.document))));
    }
    let position = |make: &str| parts.iter().filter(|part| part["make"] == "record" || part["make"] == "file").position(|part| part["make"] == make);
    let mut first: Vec<_> = landing.versions.iter().filter(|version| version.made_the_document).collect();
    first.sort_by_key(|version| version.document.rsplit('.').next().and_then(|n| n.parse::<u64>().ok()));
    let of_record = first.remove(position("record").expect("a record"));
    let files: Vec<&Value> = parts.iter().filter(|part| part["make"] == "file").collect();
    assert_eq!(first.len(), files.len(), "each new file");
    for (made, part) in first.iter().zip(files) {
        assert!(made.base.is_none() && made.replaced.is_none(), "{made:?}");
        let covered: Vec<String> = made.places.iter().flat_map(|place| match place {
            Place::Quoted { from, width, .. } => expand_ispans(&[(from.clone(), *width)]),
            Place::Words { .. } => panic!("no word of a new file is its own: {made:?}"),
        }).collect();
        assert_eq!(covered, quoted(&part["ispans"]), "{part}");
    }
    let asked = parts.iter().find(|part| part["make"] == "record").expect("a record");
    let record = list(&asked["ispans"]).iter().map(|one| number(&one["width"])).sum::<u64>();
    let placed: u64 = of_record.places.iter().map(|place| match place {
        Place::Words { values, .. } => values.len() as u64,
        Place::Quoted { width, .. } => *width,
    }).sum();
    assert_eq!(placed, record);
    let state = parts.iter().find(|part| part.get("replaces").is_some()).expect("the new state");
    assert_eq!(json!(landing.replaced), state["replaces"]);
    let links = parts.iter().filter(|part| part["make"] == "link").count();
    let noted = landing.links.iter().filter(|link| link.ty[0].start == T_CORRESPONDENCE).count();
    assert_eq!(landing.links.len(), links + noted);
}
