//! A BOARD OF LARGE VALUES against the daemon: every value a request can put
//! on a board comes back, whole or in parts, and a document that holds one
//! stops no search. One value of the largest size a request can send; several,
//! each within what one answer may weigh and past it together; and one value
//! shown at many positions. Each stands between words, in a published
//! document, beside plain ones.
//!
//! The values are few and their sum small, so a run of this suite over a
//! daemon or an index that builds or asks for more than it should still ends.

use std::cell::RefCell;

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::board::parts::{positions, read_parts, Stretch};
use skep_client::board::{answer_too_large, frames, Answer, ListFault, Token};
use skep_client::dial::{Request, MAX_ANSWER_BYTES};
use skep_client::halt::Halt;
use skep_client::search::{SearchOpts, State, Who};

use super::{session_ref, Fixture, CLAIMANT};
use crate::common::{mint, traced_board, typed_at, Trace};

/// The most bytes a frame holds (wire.md §Transport).
const FRAME: usize = 8 * 1024 * 1024;

/// A piece of a document, as one write puts it at the document's end.
enum Piece {
    /// Per-byte text.
    Words(&'static str),
    /// One composite value, sent as hex.
    Value(Vec<u8>),
    /// The value at the document's last position, shown so many times more.
    Shown(usize),
}

/// The frame that puts one composite value at `ordinal` of `doc`.
fn insert_value(doc: &str, ordinal: usize, hex: &str, as_of: u64) -> Value {
    json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": ordinal.to_string()}, "values": [{"atom_hex": hex}], "as_of": as_of})
}

/// The most bytes one composite value sent as hex may have at `ordinal` of a
/// draft of the claimant's: what the frame's cap leaves beside the rest.
fn largest_value(ordinal: usize) -> usize {
    (FRAME - insert_value("1.0.1.0.999", ordinal, "", 99_999).to_string().len()) / 2
}

/// A draft of the claimant's holding `pieces`, and its value at each position.
fn filled(fx: &Fixture, token: &Token, pieces: &[Piece]) -> (Address, Vec<Vec<u8>>) {
    let doc = mint(&fx.board, token, CLAIMANT, false);
    let mut values: Vec<Vec<u8>> = Vec::new();
    for piece in pieces {
        let (end, as_of) = (values.len() + 1, typed_at(&fx.board, token, &doc));
        let at = json!({"subspace": "1", "ordinal": end.to_string()});
        let frame = match piece {
            Piece::Words(text) => {
                values.extend(text.bytes().map(|b| vec![b]));
                json!({"op": "insert", "doc": doc, "at": at, "values": [text], "as_of": as_of})
            }
            Piece::Value(bytes) => {
                values.push(bytes.clone());
                insert_value(&doc, end, &bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(), as_of)
            }
            Piece::Shown(times) => {
                let last = values.last().expect("a value to show again").clone();
                values.extend(std::iter::repeat_n(last, *times));
                let spec = json!({"source": doc, "span": frames::v_span(end as u64 - 1, 1)});
                json!({"op": "copy", "doc": doc, "at": at, "specs": vec![spec; *times], "as_of": as_of})
            }
        };
        let Answer::Document(v) = fx.board.op(Some(token), &frame).expect("the write") else { panic!("closed") };
        assert!(matches!(v["resp"].as_str(), Some("ack" | "ack_addr")), "the write was refused: {v}");
    }
    (skep_client::address::parse_address(&doc).expect("an address"), values)
}

/// The value at each position a delivery holds.
fn delivered(answer: &Value) -> Vec<Vec<u8>> {
    let hex = |text: &str| (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).expect("hex")).collect::<Vec<u8>>();
    let mut values = Vec::new();
    for item in answer["items"].as_array().expect("items") {
        let (kind, held) = item.as_object().and_then(|item| item.iter().next()).expect("an item of one kind");
        let text = held.as_str().unwrap_or_else(|| panic!("a value's text: {kind}"));
        match kind.as_str() {
            "content" => values.extend(text.bytes().map(|b| vec![b])),
            "hex" => values.extend(hex(text).into_iter().map(|b| vec![b])),
            "atom" => values.push(text.as_bytes().to_vec()),
            "atom_hex" => values.push(hex(text)),
            other => panic!("an item of kind {other}"),
        }
    }
    values
}

/// Reads `doc`'s `extent` positions whole, by the one reader in parts: the
/// value at each, and how many requests it took. No answer runs past the
/// client's cap: the board bounds each before it sends one.
fn read_whole(fx: &Fixture, token: Option<&Token>, doc: &str, extent: usize) -> (Vec<Vec<u8>>, usize) {
    let requests = RefCell::new(0);
    let mut values = Vec::new();
    let read = read_parts(
        vec![vec![Stretch { span: 0, into: 0, width: extent as u64 }]],
        |part| frames::retrieve_v(doc, part[0].into + 1, positions(part)),
        |_| doc.to_string(),
        |frame| {
            *requests.borrow_mut() += 1;
            match fx.board.op(token, frame) {
                Ok(Answer::Document(v)) => Ok(v),
                Ok(Answer::Closed) => panic!("the session was closed"),
                Err(halt) => {
                    assert!(!answer_too_large(&halt), "the board sent an answer past what the client reads");
                    Err(halt)
                }
            }
        },
        |_| false,
        |_, answer| {
            values.extend(delivered(answer));
            Ok::<bool, Box<ListFault<Halt>>>(true)
        },
    );
    read.unwrap_or_else(|fault| panic!("{doc} is read: {fault:?}"));
    (values, requests.into_inner())
}

/// The content reads among `traces` that name `doc`.
fn content_reads(traces: &[Trace], doc: &str) -> Vec<Value> {
    let reads = traces.iter().filter(|trace| trace.line == "POST /op retrieve_v").map(|trace| serde_json::from_slice::<Value>(&trace.body).expect("a frame"));
    reads.filter(|frame| frame["specs"][0]["doc"].as_str() == Some(doc)).collect()
}

/// EVERY VALUE THE BOARD TOOK COMES BACK, AND NONE STOPS A SEARCH. Three
/// published documents, each with words before its values and after them, and
/// two plain ones. Each is read back whole, byte for byte, in parts by what
/// each refusal says fits. The index is built in one poll with no failure:
/// the words on both sides of every value are found, so are the plain
/// documents, it asks for the document that shows one value many times in one
/// read, and it calls itself complete.
///
/// The first document's value is all zeros, sent as hex: as text it would
/// come back in three times the characters, past what the client reads.
#[test]
fn a_board_of_large_values_is_read_back_whole_and_searched_round() {
    let fx = Fixture::claimed();
    let token = fx.bare();
    let signed = fx.signed(&fx.board);
    let largest = largest_value("granite and ".len() + 1);
    let picture = |byte: u8| Piece::Value(vec![byte; 2_000_000]);
    let documents = [
        ("granite", "quartz", vec![Piece::Words("granite and "), Piece::Value(vec![0; largest]), Piece::Words(" quartz")]),
        ("basalt", "olivine", vec![Piece::Words("basalt and "), picture(0xf0), picture(0xf1), picture(0xf2), Piece::Words(" olivine")]),
        ("obsidian", "flint", vec![Piece::Words("obsidian and "), Piece::Value(vec![b'v'; 600_000]), Piece::Shown(11), Piece::Words(" flint")]),
    ];
    let mut published = Vec::new();
    for (before, after, pieces) in documents {
        let (draft, values) = filled(&fx, &token, &pieces);
        let (doc, member) = fx.published_from(&signed, &draft, &values);
        published.push((before, after, doc.to_string(), member.to_string(), values));
    }
    let plain: Vec<(&str, String)> = [("pumice", "a page on pumice"), ("marble", "a page on marble")].map(|(word, text)| (word, fx.published(&signed, text).0.to_string())).into();
    signed.close().expect("closes");

    // Read back, by a guest: the largest value in one answer beside its
    // words, the pictures and the shown value in as few parts as fit.
    for ((before, _, _, member, values), most) in published.iter().zip([3, 5, 5]) {
        let (read, requests) = read_whole(&fx, None, member, values.len());
        assert!(read == *values, "the document of {before} comes back as it was written");
        assert!(requests <= most, "the document of {before} is read in {requests} requests, {most} at most");
    }

    let (traced, traces) = traced_board(fx.board.dialed().clone());
    let consumer = fx.consumer(&traced);
    consumer.poll().expect("no read of a large document fails the poll");
    let found = |word: &str| consumer.search(Who::Guest, word, &SearchOpts::default()).expect("a search").hits.iter().map(|hit| hit.doc.to_string()).collect::<Vec<_>>();
    for (before, after, doc, member, _) in &published {
        assert_eq!((found(before), found(after)), (vec![doc.clone()], vec![doc.clone()]), "the words on both sides of the values");
        let reads = content_reads(&traces.lock().expect("traces"), member);
        assert_eq!(reads.len(), 1, "the document of {before} is read in one request, whatever its values: {reads:?}");
    }
    for (word, doc) in &plain {
        assert_eq!(found(word), std::slice::from_ref(doc));
    }
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }), "{:?}", consumer.state(Who::Guest));
    consumer.close().expect("closes");
}

/// WHAT THE READS OF LARGE CONTENT COST, MEASURED: the requests of a whole
/// read by the one reader in parts, over a site one answer carries, one of
/// 200,000 positions and two values of 3,000,000 bytes, as the shell's check
/// after a lost answer makes it; and the requests and bytes of the index's
/// read of a draft that shows the largest value at 4,096 positions.
#[test]
#[ignore = "measurement - gate-full only"]
fn the_requests_and_bytes_of_reads_of_large_content_are_measured() {
    let fx = Fixture::claimed();
    let token = fx.bare();
    let text: &'static str = "word ".repeat(20_000).leak();
    let value = || Piece::Value(vec![b'v'; 3_000_000]);
    for (what, pieces, expected) in [("eleven bytes", vec![Piece::Words("hello, wire")], 1), ("200,000 positions", vec![Piece::Words(text), Piece::Words(text)], 3), ("two values of 3,000,000 bytes", vec![value(), value()], 3)] {
        let (doc, values) = filled(&fx, &token, &pieces);
        let (read, requests) = read_whole(&fx, Some(&token), &doc.to_string(), values.len());
        assert!(read == values, "{what}: read whole");
        println!("S-MEASURE the site of an insert of {what}: {requests} content reads");
        assert_eq!(requests, expected, "{what}");
    }

    let largest = largest_value("granite".len() + 1);
    let (doc, _) = filled(&fx, &token, &[Piece::Words("granite"), Piece::Value(vec![0; largest]), Piece::Shown(4_095), Piece::Words("quartz")]);
    let (traced, traces) = traced_board(fx.board.dialed().clone());
    let signed = fx.signed(&traced);
    let consumer = fx.consumer(&traced);
    consumer.poll().expect("the first build");
    consumer.widen(session_ref(&signed)).expect("widens");
    let reads = content_reads(&traces.lock().expect("traces"), &doc.to_string());
    let bytes: usize = reads
        .iter()
        .map(|frame| {
            let request = Request::post("/op", frame.to_string().into_bytes()).header("Skepd-Session", signed.token().as_str());
            fx.board.exchange(&request).expect("the read again").body.len()
        })
        .sum();
    println!("S-MEASURE the index's read of one value of {largest} bytes shown at 4,096 positions: {} requests, {bytes} B answered", reads.len());
    assert!(reads.len() == 1 && bytes < MAX_ANSWER_BYTES / 10, "{} requests, {bytes} B", reads.len());
    for word in ["granite", "quartz"] {
        assert_eq!(consumer.search(Who::Session(session_ref(&signed)), word, &SearchOpts::default()).expect("a search").hits.len(), 1, "{word}");
    }
    consumer.close().expect("closes");
    signed.close().expect("closes");
}
