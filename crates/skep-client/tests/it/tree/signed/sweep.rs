//! Every publication and every link of a board's feed, each held to the word that its own
//! row lets it have. Used by the tests of this crate and of the `skep` command.

use serde_json::Value;
use skep_client::board::{frames, Answer, Board, ChangesAnswer, ChangesQuery, Token};
use skep_client::verify::reader::Reader;
use skep_client::verify::word::{Met, Other, WhatWasThere, Word};

/// What a sweep met, so that a test can say that it met something of each.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Swept {
    /// Publications that read signed.
    pub publications: usize,
    /// Links that were written alone and read signed.
    pub links: usize,
    /// Links that went out with a publication and read signed by their own address.
    pub rode: usize,
    /// Acts above the claim that carry no signature and read unsigned.
    pub unsigned: usize,
    /// Acts at or below the claim.
    pub before: usize,
    /// Acts that this reader names and does not put together, by their operation.
    pub named: Vec<String>,
}

fn read(board: &Board, token: Option<&Token>, frame: &Value) -> Value {
    let Answer::Document(answer) = board.op(token, frame).expect("the read") else { panic!("closed") };
    answer
}

/// Every row of the feed that `token`, or a guest, is served.
pub fn rows(board: &Board, token: Option<&Token>) -> Vec<Value> {
    let (mut rows, mut since) = (Vec::new(), 0);
    loop {
        let query = ChangesQuery { since, limit: Some(200), ..ChangesQuery::default() };
        let ChangesAnswer::Page(page) = board.changes(token, &query).expect("the feed") else { panic!("no page") };
        rows.extend(page.changes);
        if !page.more {
            return rows;
        }
        since = page.last;
    }
}

/// The links that stand at `at` in `home`, by their own addresses.
pub fn links_at(board: &Board, token: Option<&Token>, home: &str, at: u64) -> Vec<String> {
    let mut found = Vec::new();
    for number in 1.. {
        let address = format!("{home}.0.2.{number}");
        let entry = read(board, token, &frames::read_link(&[&address]))["links"][0].clone();
        if entry["link"].is_null() {
            return found;
        }
        if entry["at"].as_u64() == Some(at) {
            found.push(address);
        }
    }
    unreachable!()
}

/// Asks for the word of every version and every link that the feed names, and of each link
/// that stands where a publication wrote one, and holds each to its row.
#[track_caller]
pub fn sweep(board: &Board, token: Option<&Token>, claim: u64) -> Swept {
    let reader = Reader::new(board, token);
    let mut swept = Swept::default();
    for row in rows(board, token) {
        let at = row["at"].as_u64().unwrap();
        let (operation, docs) = (row["op"].as_str().unwrap_or_default().to_string(), row["docs"].as_array().cloned().unwrap_or_default());
        let first = docs.first().and_then(Value::as_str);
        let asked = match operation.as_str() {
            "publish" => first.map(str::to_string),
            "make_link" => row["link"].as_str().map(str::to_string),
            "emit" | "nullify" | "assert_sup" | "edit_link" => first.and_then(|home| links_at(board, token, home, at).into_iter().next()),
            _ => None,
        };
        let Some(asked) = asked else { continue };
        let judged = reader.word_of(&asked).expect("a word");
        let act = judged.act.as_ref().map(|act| act.position);
        assert_eq!(act, Some(at), "{asked}: {judged:?}");
        let signs = row.get("attest").is_some_and(Value::is_object);
        match &judged.word {
            Word::BeforeAttestation => {
                assert!(at <= claim, "{asked} at {at}: {judged:?}");
                swept.before += 1;
                continue;
            }
            _ if at <= claim => panic!("{asked} at {at} stands at or below the claim: {judged:?}"),
            Word::Signed(signed) => {
                assert!(signs, "{asked}: {row}");
                assert_eq!(Some(&signed.account), judged.account.as_ref());
                if operation == "publish" {
                    swept.publications += 1;
                } else {
                    swept.links += 1;
                }
            }
            Word::Unsigned(WhatWasThere::Nothing) if !signs => swept.unsigned += 1,
            Word::NotDeterminable(told) if operation != "publish" => match &told.met {
                Met::NotPutTogether(Other::Operation(named)) => {
                    assert_eq!(*named, operation);
                    swept.named.push(operation.clone());
                }
                Met::NotPutTogether(Other::Record) if !signs => swept.named.push("record".to_string()),
                met => panic!("{asked}, {operation}: {met:?} by {row}"),
            },
            word => panic!("{asked}, {operation}: {word:?} by {row}"),
        }
        if operation != "publish" || !signs {
            continue;
        }
        let mut homes: Vec<&str> = docs.iter().filter_map(Value::as_str).collect();
        let document = skep_client::address::document_of(&asked).unwrap();
        homes.push(&document);
        homes.sort_unstable();
        homes.dedup();
        for home in homes {
            let published = read(board, token, &frames::doc_metadata(&[home]))["docs"][0]["published"] == true;
            for link in links_at(board, token, home, at) {
                let judged = reader.word_of(&link).expect("a word");
                match &judged.word {
                    Word::Signed(_) => {
                        assert!(published, "{link} stands in a private document: {judged:?}");
                        swept.rode += 1;
                    }
                    Word::NotDeterminable(told) if matches!(told.met, Met::NotAmongTheSigned { .. }) => assert!(!published, "{link}: {judged:?}"),
                    word => panic!("{link}, which went out with {asked}: {word:?}"),
                }
            }
        }
    }
    swept
}
