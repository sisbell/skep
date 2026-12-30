//! What a list answer weighs on the wire, and what this client's reader
//! holds to read it, measured at a real daemon: a `read_link` list at the
//! edge of the spans a list may carry, at eight components and at deeper
//! addresses; the dialer's exchange of the largest list it reads and of one
//! past its cap; and the reader's decode of an answer.
//!
//! Every cell here is `#[ignore]`d and prints its figures, one `S-MEASURE`
//! line a row, for a reader to set beside another build's. The bytes are the
//! wire's — every byte of an answer, its head with its body, which is what
//! the dialer's cap counts — read by a dialer of the cell's own that reads
//! an answer whole whatever its size; the heap is the counting allocator's
//! (`heap`), this thread's own, the daemon allocating on its own threads.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use skep_client::board::{answer_too_large, link_value, link_values, list_entries};
use skep_client::dial::{Dialer, PlainHttp, Request, MAX_ANSWER_BYTES};
use skep_client::{DialError, Origin};

use super::*;

/// The bytes of one answer read whole off the wire: every byte, and where
/// its body begins.
pub(super) struct Wire {
    pub(super) raw: Vec<u8>,
    pub(super) body_at: usize,
}

impl Wire {
    /// The answer's body.
    pub(super) fn body(&self) -> &[u8] {
        &self.raw[self.body_at..]
    }

    /// The answer's body as a document.
    pub(super) fn document(&self) -> Value {
        serde_json::from_slice(self.body()).expect("a JSON body")
    }
}

/// Sends `frame` to `/op` under `token` and reads the answer to its close,
/// whatever its size and however long the board takes: the request the
/// plain dialer writes, read with no cap and no deadline.
pub(super) fn wire(rig: &Rig, token: &Token, frame: &Value) -> Wire {
    let body = frame.to_string().into_bytes();
    let mut conn = TcpStream::connect(("127.0.0.1", rig.sd.port())).expect("the daemon's port");
    let head = format!(
        "POST /op HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nSkepd-Session: {}\r\n\r\n",
        rig.sd.port(),
        body.len(),
        token.as_str()
    );
    conn.write_all(head.as_bytes()).and_then(|()| conn.write_all(&body)).expect("the request is written");
    let mut raw = Vec::new();
    conn.read_to_end(&mut raw).expect("the answer is read to its close");
    let body_at = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("a head") + 4;
    Wire { raw, body_at }
}

/// One arm's links: thirty-two links of 4,096 spans apiece — 4,095 `from`
/// addresses and a type, no two links equal — homed in a fresh draft, every
/// address at `8 + fill` components with ordinals from `base`; and a
/// thirty-third of one span.
pub(super) struct Arm {
    pub(super) label: &'static str,
    pub(super) links: Vec<String>,
    pub(super) narrow: String,
}

/// Mints an arm's links (`Arm`): `fill` ones after the home in every
/// address, the ordinals from `base`.
pub(super) fn arm(rig: &Rig, label: &'static str, fill: usize, base: u64) -> Arm {
    let home = mint(&rig.board, &rig.bare, ACCOUNT, false);
    let deep = format!("{home}{}", ".1".repeat(fill));
    let ty = format!("{deep}.0.3.1");
    let make = |from: Vec<String>| -> String {
        let from: Vec<&str> = from.iter().map(String::as_str).collect();
        let v = acked(rig.board.op(Some(&rig.bare), &frames::make_link(&home, &from, &[], &ty, None)));
        acked_addr(&v).unwrap_or_else(|| panic!("the link was refused: {v}")).to_string()
    };
    let links = (0..32u64)
        .map(|j| make((1..4_095).map(|k| format!("{deep}.0.1.{}", base + k)).chain([format!("{deep}.0.1.{}", base + 5_000 + j)]).collect()))
        .collect();
    let narrow = make(Vec::new());
    Arm { label, links, narrow }
}

/// The spans a `link_value` document's entries carry.
fn spans_of(v: &Value) -> usize {
    list_entries(v).into_iter().flatten().filter_map(|entry| entry["link"]["slots"].as_array()).flatten().filter_map(Value::as_array).map(Vec::len).sum()
}

/// A LIST AT THE EDGE OF THE SPANS IT MAY CARRY, MEASURED AND HELD: thirty-
/// two links of 4,096 spans apiece, at eight components with short ordinals
/// and with six-digit ones, and at ten, forty and 256 components. At every
/// depth: the longest list of them the board answers is one this client's
/// dialer reads whole, its bytes within the dialer's cap; the list of one
/// link more is refused whole, `too_many_items`, with no entry and no
/// cursor; and the reader of many links reads all thirty-two to the end,
/// the lists it took counted. The bytes and the counts are printed.
#[test]
#[ignore = "timing test - gate-full only"]
fn a_list_at_the_edge_of_the_spans_it_may_carry_is_answered_within_what_the_client_reads() {
    let rig = Rig::new();
    for (label, fill, base) in [("8 components, short ordinals", 0usize, 0u64), ("8 components, six-digit ordinals", 0, 100_000), ("10 components", 2, 100_000), ("40 components", 32, 100_000), ("256 components", 248, 100_000)] {
        let arm = arm(&rig, label, fill, base);
        let label = arm.label;
        let mut all = arm.links.clone();
        all.push(arm.narrow.clone());
        // The longest list of the arm's links the board answers: every
        // shorter one is answered and every longer one refused, a list's
        // weight growing with each link.
        let answered = |count: usize| wire(&rig, &rig.bare, &frames::read_link(&all[..count])).document()["resp"] == "link_value";
        let (mut admitted, mut refused) = (0usize, all.len() + 1);
        while refused - admitted > 1 {
            let mid = admitted + (refused - admitted) / 2;
            if answered(mid) {
                admitted = mid;
            } else {
                refused = mid;
            }
        }
        assert!(admitted >= 1, "{label}: one link alone is answered");
        let frame = frames::read_link(&all[..admitted]);
        let answer = wire(&rig, &rig.bare, &frame);
        let v = answer.document();
        assert!(answer.raw.len() <= MAX_ANSWER_BYTES, "{label}: the list the board answers is within what the client reads: {} B", answer.raw.len());
        assert!(matches!(rig.board.op(Some(&rig.bare), &frame), Ok(Answer::Document(_))), "{label}: and the client reads it");
        println!(
            "S-MEASURE a list of {admitted} links at {label}: the board answers link_value, {} entries and {} spans, in {} B on the wire — head {} B, body {} B — inside the client's cap of {MAX_ANSWER_BYTES} by {} B; the client reads it",
            list_entries(&v).map_or(0, <[Value]>::len),
            spans_of(&v),
            answer.raw.len(),
            answer.body_at,
            answer.body().len(),
            MAX_ANSWER_BYTES - answer.raw.len(),
        );
        if refused <= all.len() {
            let past = wire(&rig, &rig.bare, &frames::read_link(&all[..refused])).document();
            assert_eq!((past["resp"].as_str(), past["code"].as_str()), (Some("rejected"), Some("too_many_items")), "{label}: one link more is refused whole");
            assert!(past.get("links").is_none() && past.get("next").is_none(), "{label}: no entry and no cursor: {past}");
            println!("S-MEASURE a list of {refused} links at {label}: the board answers rejected (too_many_items)");
        }
        // The reader of many links reads the whole request to its end.
        let lists = std::cell::Cell::new(0u32);
        let listed = |frame: &Value| {
            lists.set(lists.get() + 1);
            rig.board.op_list(Some(&rig.bare), frame).map(|answer| answer.expect("the session stands"))
        };
        let values = link_values(&arm.links, listed, answer_too_large).unwrap_or_else(|fault| panic!("{label}: the reader ends in {fault:?}"));
        let spans: usize = values.iter().flatten().map(|value| value.from.len() + value.to.len() + value.ty.len()).sum();
        assert_eq!((values.len(), values.iter().flatten().count(), spans), (32, 32, 32 * 4_096), "{label}: every link read, its spans whole");
        println!("S-MEASURE the reader of many links at {label}: 32 links of 4,096 spans read in {} lists", lists.get());
        // The same home by pages of values: each page within what the
        // client reads, cut before the row that would pass it and never
        // refused, the rows every link of the home once, in address order.
        let home = document_of(&arm.links[0]).expect("the links' home");
        let home_slot = frames::unit_span(&home).as_array().cloned().expect("a unit span");
        let (mut cur, mut rows, mut pages): (Option<String>, Vec<String>, Vec<(usize, usize)>) = (None, Vec::new(), Vec::new());
        loop {
            let page_frame = frames::window_four_values(frames::Slot::Spans(&home_slot), frames::Slot::Any, frames::Slot::Any, frames::Slot::Any, cur.as_deref(), 4_096);
            let answer = wire(&rig, &rig.bare, &page_frame);
            assert!(answer.raw.len() <= MAX_ANSWER_BYTES, "{label}: a page is within what the client reads: {} B", answer.raw.len());
            let listed = rig.board.op_list(Some(&rig.bare), &page_frame).expect("the client reads the page").expect("the session stands");
            let page = skep_client::board::link_value_page_listed(&listed).unwrap_or_else(|| panic!("{label}: a page of values, never a refusal: {}", listed.document()));
            assert!(!page.links.is_empty() || page.exhausted, "{label}: a page that is not the last carries a row");
            pages.push((page.links.len(), answer.raw.len()));
            rows.extend(page.links.into_iter().map(|(address, _)| address));
            if page.exhausted {
                break;
            }
            cur = page.next;
        }
        assert_eq!(rows, all, "{label}: every link of the home, once, in address order");
        println!("S-MEASURE the home at {label} read by pages of values: {} pages, their rows and bytes {pages:?}", pages.len());
    }
}

/// THE READER, MEASURED: what this client's dialer and decode ask of the heap
/// and hold to read the largest list the board answers within the dialer's
/// cap — thirty-two links of 4,096 spans at eight components and six-digit
/// ordinals — read an entry at a time and parsed whole; what the exchange
/// of a list the board refuses for its weight asks; and, apart, the parse
/// of that list's body and the decode of its entries.
#[test]
#[ignore = "timing test - gate-full only"]
fn the_reader_reports_what_it_holds_to_read_a_list() {
    let rig = Rig::new();
    let inside = arm(&rig, "8 components, six-digit ordinals", 0, 100_000);
    let past = arm(&rig, "10 components", 2, 100_000);
    let origin = rig.board.dialed().clone();
    let request = |links: &[String]| Request::post("/op", frames::read_link(links).to_string().into_bytes()).header("Skepd-Session", rig.bare.as_str());
    // The exchange alone, of the list it reads and of the one it refuses.
    let (answer, heap) = heap::measured(|| PlainHttp::patient().exchange(&origin, &request(&inside.links)));
    let answer = answer.expect("the list is read");
    println!("S-MEASURE the exchange of a list of {} B: asks {} B and holds {} B", answer.body.len(), heap.requested, heap.peak);
    // The list past the client's cap is the board's to refuse: its answer
    // is the refusal, and the dialer reads no answer past its cap of it.
    let (refused, heap) = heap::measured(|| PlainHttp::patient().exchange(&origin, &request(&past.links)));
    let refused = refused.expect("the board answers its refusal");
    assert!(String::from_utf8_lossy(&refused.body).contains("too_many_items"), "the list past the cap is refused by the board: {}", String::from_utf8_lossy(&refused.body));
    println!("S-MEASURE the exchange of a list past the cap, refused by the board: an answer of {} B, asks {} B and holds {} B", refused.body.len(), heap.requested, heap.peak);
    // The exchange and the decode: an entry at a time off the answer's
    // bytes, and off the answer parsed whole.
    let frame = frames::read_link(&inside.links);
    let (values, heap) = heap::measured(|| link_values(&inside.links, |frame| rig.board.op_list(Some(&rig.bare), frame).map(|answer| answer.expect("the session stands")), answer_too_large).expect("the list is read"));
    println!("S-MEASURE the read and decode of that list, an entry at a time: {} values, asks {} B and holds {} B", values.len(), heap.requested, heap.peak);
    drop(values);
    let (values, heap) = heap::measured(|| {
        let Answer::Document(v) = rig.board.op(Some(&rig.bare), &frame).expect("the list is read") else { panic!("closed") };
        list_entries(&v).expect("a list").iter().map(|entry| link_value(entry).expect("an entry")).collect::<Vec<_>>()
    });
    println!("S-MEASURE the read and decode of that list, parsed whole: {} values, asks {} B and holds {} B", values.len(), heap.requested, heap.peak);
    drop(values);
    // Apart, over the body read raw: the parse alone, and the decode alone.
    let body = answer.body;
    let (parsed, heap) = heap::measured(|| serde_json::from_slice::<Value>(&body).expect("JSON"));
    println!("S-MEASURE the parse alone of a body of {} B: asks {} B and holds {} B", body.len(), heap.requested, heap.peak);
    let (values, heap) = heap::measured(|| list_entries(&parsed).expect("a list").iter().map(|entry| link_value(entry).expect("an entry")).collect::<Vec<_>>());
    println!("S-MEASURE the decode alone of its {} entries: asks {} B and holds {} B", values.len(), heap.requested, heap.peak);
}

/// How many links the one-home cells mint: `SKEP_MEASURE_LINKS`, or one past
/// a page where the gate's run of the ignored partition names none.
fn measured_links() -> u64 {
    std::env::var("SKEP_MEASURE_LINKS").ok().and_then(|n| n.parse().ok()).unwrap_or(4_097)
}

/// Mints `count` links of the correspondence record's shape in a fresh
/// draft — one I-span `from`, one I-span `to` in a second draft, a
/// ten-component type, the ordinals from `base` — and answers the home and
/// the links.
pub(super) fn record_shaped(rig: &Rig, count: u64, base: u64) -> (String, Vec<String>) {
    let home = mint(&rig.board, &rig.bare, ACCOUNT, false);
    let other = mint(&rig.board, &rig.bare, ACCOUNT, false);
    let ty = format!("{home}.0.3.10.1.1");
    let links = (0..count)
        .map(|n| {
            let span = |doc: &str| json!({"spans": [{"start": format!("{doc}.0.1.{}", base + 5 * n), "width": "5"}]});
            let v = acked(rig.board.op(Some(&rig.bare), &json!({"op": "make_link", "home": home, "from": span(&home), "to": span(&other), "ty": {"addrs": [ty]}})));
            acked_addr(&v).unwrap_or_else(|| panic!("the link was refused: {v}")).to_string()
        })
        .collect();
    (home, links)
}

/// ONE HOME READ BY LISTS, MEASURED: a home of record-shaped links found by
/// `window_ftt` pages of 4,096 and read by one `read_link` list a page,
/// through the client's reader of many links — the requests, the bytes of
/// their answers on the wire, and the heap this client's read and decode
/// ask in all and hold at most.
#[test]
#[ignore = "timing test - gate-full only"]
fn one_home_read_by_lists_reports_its_requests_and_bytes() {
    let rig = Rig::new();
    let count = measured_links();
    let (home, links) = record_shaped(&rig, count, 100_001);
    let home_slot = frames::unit_span(&home).as_array().cloned().expect("a unit span");
    let (mut requests, mut bytes, mut asked, mut held, mut read) = (0u64, 0usize, 0u64, 0u64, Vec::new());
    let mut cur: Option<String> = None;
    loop {
        let page_frame = frames::window_four(frames::Slot::Spans(&home_slot), frames::Slot::Any, frames::Slot::Any, frames::Slot::Any, cur.as_deref(), 4_096);
        bytes += wire(&rig, &rig.bare, &page_frame).raw.len();
        let (page, heap) = heap::measured(|| {
            let Answer::Document(v) = rig.board.op(Some(&rig.bare), &page_frame).expect("a page") else { panic!("closed") };
            skep_client::board::link_page(&v).expect("a page of links")
        });
        requests += 1;
        asked += heap.requested;
        held = held.max(heap.peak);
        if !page.batch.is_empty() {
            let list_frame = frames::read_link(&page.batch);
            bytes += wire(&rig, &rig.bare, &list_frame).raw.len();
            // The client's reader of many links: one list a page, its
            // entries read one at a time.
            let (values, heap) = heap::measured(|| link_values(&page.batch, |frame| rig.board.op_list(Some(&rig.bare), frame).map(|answer| answer.expect("the session stands")), answer_too_large).expect("a list"));
            requests += 1;
            asked += heap.requested;
            held = held.max(heap.peak);
            assert!(values.iter().all(Option::is_some), "every link of the home reads");
            read.extend(page.batch.iter().cloned());
        }
        if page.exhausted {
            break;
        }
        cur = page.next;
    }
    assert_eq!(read, links, "the pages list the home's links, in address order");
    println!("S-MEASURE one home of {count} record-shaped links read by lists: {requests} requests, {bytes} B on the wire, the client asking {asked} B in all and holding at most {held} B");
}

/// Serves `answers` off a socket of this test's own, one answer a
/// connection in order — each written whole after its request is read, the
/// connection then closed — and answers the origin to dial. No daemon: the
/// bytes are the cell's.
fn canned(answers: Vec<Vec<u8>>) -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a socket");
    let origin = Origin::parse(&format!("http://{}", listener.local_addr().expect("an address"))).expect("an origin");
    std::thread::spawn(move || {
        for answer in answers {
            let Ok((mut conn, _)) = listener.accept() else { return };
            // The request: its head, then the body its head declares.
            let (mut request, mut chunk) = (Vec::new(), [0u8; 4096]);
            let body_at = loop {
                if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
                match conn.read(&mut chunk) {
                    Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                    _ => break request.len(),
                }
            };
            let head = String::from_utf8_lossy(&request[..body_at]).to_ascii_lowercase();
            let declared: usize = head.lines().find_map(|line| line.strip_prefix("content-length:")).and_then(|n| n.trim().parse().ok()).unwrap_or(0);
            while request.len() < body_at + declared {
                match conn.read(&mut chunk) {
                    Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            // A dialer that refuses an answer hangs up on it: no fault here.
            let _ = conn.write_all(&answer);
        }
    });
    origin
}

/// A `200` answer carrying `body`, its length declared or left to the
/// connection's close.
fn answer_of(body: &[u8], declared: bool) -> Vec<u8> {
    let mut answer = match declared {
        true => format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes(),
        false => b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n".to_vec(),
    };
    answer.extend_from_slice(body);
    answer
}

/// A `link_value` answer of `links` links, each of `spans` spans in its
/// `from`, and the addresses a frame asks them by.
fn list_body(links: usize, spans: usize) -> (Vec<u8>, Vec<String>) {
    let from: Vec<Value> = (0..spans).map(|n| json!({"start": format!("1.0.1.0.64.0.1.{}", 100_000 + 5 * n), "width": "0.0.0.0.0.0.0.5"})).collect();
    let entry = json!({"at": 5, "link": {"slots": [from, [], [{"start": "1.1.0.1.0.1.0.1.4", "width": "0.0.0.0.0.0.0.0.1"}]]}, "retracted_at": null, "time": null, "time_from": null});
    let body = json!({"as_of": 9, "links": vec![entry; links], "resp": "link_value"}).to_string().into_bytes();
    (body, (1..=links).map(|n| format!("1.0.1.0.64.0.2.{n}")).collect())
}

/// THE READER HOLDS AN ANSWER ONCE. The dialer reads an answer whose head
/// declares its length into one buffer of its size and hands that buffer
/// back as the body, so an exchange asks and holds little more than the
/// answer's bytes; an answer whose head declares a body past the cap is
/// refused at its head, holding the head; one that declares none is refused
/// holding less than twice the cap; and a list read an entry at a time
/// holds its bytes and its values, never the tree of the whole answer.
/// Each bound is the build's own, with room; the reader before held twice
/// an answer to exchange it, three times the cap to refuse one, and
/// thirteen times an answer to read and decode it.
#[test]
fn the_reader_holds_an_answer_once_and_never_the_whole_answers_tree() {
    let (body, addresses) = list_body(512, 96);
    let size = body.len() as u64;
    assert!((2..8).contains(&(size >> 20)), "premise: a list of some megabytes, {size} B");
    let past = vec![b' '; MAX_ANSWER_BYTES + 1];
    let origin = canned(vec![answer_of(&body, true), answer_of(&past, true), answer_of(&past, false), answer_of(&body, true), answer_of(&body, true)]);
    let request = || Request::post("/op", frames::read_link(&addresses).to_string().into_bytes());
    let cap = MAX_ANSWER_BYTES as u64;
    // The exchange of an answer that declares its length.
    let (answer, heap) = heap::measured(|| PlainHttp::patient().exchange(&origin, &request()));
    assert_eq!(answer.expect("the answer is read").body, body, "the body, whole");
    println!("S-MEASURE the exchange of an answer of {size} B: asks {} B and holds {} B", heap.requested, heap.peak);
    assert!(heap.peak < size + size / 4 && heap.requested < size + size / 2, "one buffer of the answer's size: asks {} B and holds {} B for {size} B", heap.requested, heap.peak);
    // An answer past the cap: refused at its head where it declares its
    // length, and within twice the cap where it declares none.
    let (refused, heap) = heap::measured(|| PlainHttp::patient().exchange(&origin, &request()));
    assert!(matches!(refused, Err(DialError::TooLarge { .. })), "{refused:?}");
    println!("S-MEASURE the exchange of an answer past the cap, its length declared, refused: asks {} B and holds {} B", heap.requested, heap.peak);
    assert!(heap.peak < 256 * 1024, "refused at its head, holding the head: {} B", heap.peak);
    let (refused, heap) = heap::measured(|| PlainHttp::patient().exchange(&origin, &request()));
    assert!(matches!(refused, Err(DialError::TooLarge { .. })), "{refused:?}");
    println!("S-MEASURE the exchange of an answer past the cap, no length declared, refused: asks {} B and holds {} B", heap.requested, heap.peak);
    assert!(heap.peak < 2 * cap, "the buffer never grows past the cap: holds {} B of a cap of {cap} B", heap.peak);
    // The read and the decode of the list, an entry at a time; and beside
    // it the same list parsed whole, the answer the same.
    let board = Board::new(origin, Arc::new(PlainHttp::patient()));
    let (values, heap) = heap::measured(|| link_values(&addresses, |frame| board.guest_list(frame), answer_too_large).expect("the list is read"));
    println!("S-MEASURE the read and decode of that list, an entry at a time: {} values, asks {} B and holds {} B", values.len(), heap.requested, heap.peak);
    assert!(heap.peak < 4 * size, "the bytes and the values, never the answer's tree: holds {} B for {size} B", heap.peak);
    let (whole, parsed) = heap::measured(|| link_values(&addresses, |frame| board.guest(frame), answer_too_large).expect("the list is read"));
    println!("S-MEASURE the read and decode of that list, parsed whole: asks {} B and holds {} B", parsed.requested, parsed.peak);
    assert!(parsed.peak > 2 * heap.peak, "premise: the whole parse holds the tree, {} B beside {} B", parsed.peak, heap.peak);
    assert_eq!(values, whole, "the same values either way");
}

/// ONE HOME READ BY PAGES OF VALUES, MEASURED: the same home of
/// record-shaped links read by `window_ftt` pages asked for their links'
/// values — a row a link, no list read beside it — the requests, the bytes
/// of their answers on the wire, the rows a page carried, and the heap this
/// client's read and decode ask in all and hold at most; and that the rows
/// are the home's links in address order, each the value a list read of
/// its address answers.
#[test]
#[ignore = "timing test - gate-full only"]
fn one_home_read_by_pages_of_values_reports_its_requests_and_bytes() {
    let rig = Rig::new();
    let count = measured_links();
    // Both spellings at a page's worth; the long pass at six digits alone.
    let arms: &[(&str, u64)] = if count > 4_097 { &[("six-digit ordinals", 100_001)] } else { &[("six-digit ordinals", 100_001), ("short ordinals", 1)] };
    for &(ordinals, base) in arms {
        let (home, links) = record_shaped(&rig, count, base);
        let home_slot = frames::unit_span(&home).as_array().cloned().expect("a unit span");
        let (mut requests, mut bytes, mut asked, mut held, mut read, mut pages) = (0u64, 0usize, 0u64, 0u64, Vec::new(), Vec::new());
        let mut cur: Option<String> = None;
        loop {
            let page_frame = frames::window_four_values(frames::Slot::Spans(&home_slot), frames::Slot::Any, frames::Slot::Any, frames::Slot::Any, cur.as_deref(), 4_096);
            let answer = wire(&rig, &rig.bare, &page_frame);
            bytes += answer.raw.len();
            let (page, heap) = heap::measured(|| {
                let listed = rig.board.op_list(Some(&rig.bare), &page_frame).expect("a page").expect("the session stands");
                skep_client::board::link_value_page_listed(&listed).expect("a page of values")
            });
            requests += 1;
            asked += heap.requested;
            held = held.max(heap.peak);
            pages.push((page.links.len(), answer.raw.len(), heap.requested, heap.peak));
            // The first row of each page is what a list read of its address answers.
            if let Some((address, value)) = page.links.first() {
                let Answer::Document(v) = rig.board.op(Some(&rig.bare), &frames::read_link(&[address])).expect("a list of one") else { panic!("closed") };
                let alone = list_entries(&v).and_then(|entries| link_value(&entries[0])).flatten().expect("the link reads");
                assert_eq!((&alone.from, &alone.to, &alone.ty, alone.at), (&value.from, &value.to, &value.ty, value.at), "a row is the read of its link");
            }
            read.extend(page.links.into_iter().map(|(address, _)| address));
            if page.exhausted {
                break;
            }
            cur = page.next;
        }
        assert_eq!(read, links, "the pages' rows are the home's links, in address order");
        let (rows, wire_bytes, page_asked, page_held) = pages[0];
        println!("S-MEASURE a page of {rows} record-shaped rows, {ordinals}: {wire_bytes} B on the wire, the client asking {page_asked} B and holding at most {page_held} B");
        println!("S-MEASURE one home of {count} record-shaped links, {ordinals}, read by pages of values: {requests} requests, {bytes} B on the wire, the client asking {asked} B in all and holding at most {held} B");
    }
}
