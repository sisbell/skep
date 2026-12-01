//! THE BRIDGE CALL against the daemon (`client.md` §4e.5; `search.md` §3.4):
//! "NO RECORD OF A SEARCH" and "PURE LOCAL" — a search dials nothing and no
//! request body carries the query's words; `query_too_long` at 1,025 bytes
//! echoing none of it; and THE JUMP's one read, `compare`, whose `rho1` is
//! the BAND the page composes and never the hit's span, landed by the rule.

use skep_client::board::{acked_at, frames, Answer};
use skep_client::search::{landed, landing_of, Landing, QueryTooLong, SearchOpts, Who, QUERY_BOUND};
use skep_search::Span;

use super::{Fixture, CLAIMANT};
use crate::common::{mint, traced_board, typed_at};

/// §4e.5: "NO RECORD OF A SEARCH … no query text, hit or jump target is
/// written into any log, refusal detail …"; "PURE LOCAL: no board read on
/// the call's path". The jump: `rho1` "the BAND the LEAP's viewport will
/// show at `member` around the hit's span … never a range cut to the span",
/// and the landing over the answered pairs.
#[test]
fn the_query_crosses_nothing_but_the_answer_and_the_jump_names_the_band_not_the_span() {
    let fx = Fixture::claimed();
    let signed = fx.signed(&fx.board);
    let (doc, member) = fx.published(&signed, "one two three CORMORANT five six seven eight nine ten");
    signed.close().unwrap();
    let (traced, traces) = traced_board(fx.board.dialed().clone());
    let consumer = fx.consumer(&traced);
    consumer.poll().unwrap();
    traces.lock().unwrap().clear();
    let answer = consumer.search(Who::Guest, "cormorant", &SearchOpts::default()).unwrap();
    assert_eq!(answer.hits.len(), 1);
    let hit = &answer.hits[0];
    assert_eq!((hit.doc.clone(), hit.member.clone()), (doc.clone(), Some(member.clone())));
    assert!(traces.lock().unwrap().is_empty(), "the call dials nothing");
    let long = "q".repeat(QUERY_BOUND + 1);
    let refused = consumer.search(Who::Guest, &long, &SearchOpts::default()).expect_err("too long");
    assert_eq!(refused, QueryTooLong { bound: QUERY_BOUND, length: QUERY_BOUND + 1 });
    assert!(!refused.to_string().contains("qq"));
    assert!(traces.lock().unwrap().is_empty());
    // THE JUMP: the page composes the band — the member's whole extent
    // here — and the shell reads `compare` against the head, the hit's span
    // never named.
    let extent = "one two three CORMORANT five six seven eight nine ten".len() as u64;
    let band = frames::region(&member.to_string(), 1, extent);
    let head = frames::region(&doc.to_string(), 1, extent);
    let Answer::Document(v) = traced.op(None, &frames::compare(&[band], &[head])).unwrap() else { panic!("closed") };
    let landing = landing_of(&v, hit.span).unwrap_or_else(|| panic!("no landing: {v}"));
    assert_eq!(landing, Landing::Carried { at: hit.span.start }, "the head is the member: carried whole at the same position");
    let traces = traces.lock().unwrap();
    assert_eq!(traces.len(), 1, "one `compare` read: {:?}", traces.iter().map(|t| &t.line).collect::<Vec<_>>());
    let body = String::from_utf8_lossy(&traces[0].body);
    assert!(!body.contains("cormorant") && !body.contains("CORMORANT"), "no request body carries the query's words: {body}");
    let span_spelled = format!("\"start\":\"1.{}\",\"width\":\"0.{}\"", hit.span.start, hit.span.width);
    assert!(!body.contains(&span_spelled), "the body names the band, never the hit's span: {body}");
}

/// THE JUMP OVER A HEAD PAST THE BOARD'S OPERAND BUDGET (`search.md` §3.4;
/// wire.md §Content & provenance reads, `compare`): the band's words stand
/// in the head behind 4,200 ispans of other content, so the board answers
/// the jump's one `compare` in pages — the first holding no pair, the head's
/// first 4,096 ispans being none of the band's — and the jump's read follows
/// them: two frames, the second the first with the board's go-on beside it,
/// and the landing the rule gives over the whole report, CARRIED at the
/// place the head holds the hit. The first page alone is no report and
/// lands nothing.
#[test]
fn the_jump_reads_a_report_the_board_pages_and_lands_as_over_one_answer() {
    let fx = Fixture::claimed();
    let token = fx.bare();
    let words = "one two three CORMORANT five";
    let band_doc = fx.draft(&token, CLAIMANT, words);
    let filler = fx.draft(&token, CLAIMANT, &"x".repeat(8_500));
    // The head: every second position of the filler, an ispan apiece, as
    // many a frame as the wire's list cap admits, and the band's words
    // whole behind them.
    let head = mint(&fx.board, &token, CLAIMANT, false);
    let scattered = 4_200u64;
    let place = |specs: &[(&str, u64, u64)], at: u64| {
        let frame = frames::copy(&head, at, specs, typed_at(&fx.board, &token, &head), None);
        let Answer::Document(v) = fx.board.op(Some(&token), &frame).expect("the exchange") else { panic!("closed") };
        acked_at(&v).unwrap_or_else(|| panic!("the copy was refused: {v}"));
    };
    let source = filler.to_string();
    let positions: Vec<(&str, u64, u64)> = (1..=scattered).map(|k| (source.as_str(), 2 * k, 1)).collect();
    let mut at = 1;
    for part in positions.chunks(4_096) {
        place(part, at);
        at += part.len() as u64;
    }
    let band_text = band_doc.to_string();
    place(&[(band_text.as_str(), 1, words.len() as u64)], at);

    let (traced, traces) = traced_board(fx.board.dialed().clone());
    let hit = Span { start: words.find("CORMORANT").expect("the hit") as u64 + 1, width: 9 };
    let first = frames::compare(&[frames::region(&band_text, 1, words.len() as u64)], &[frames::region(&head, 1, scattered + words.len() as u64)]);
    let Answer::Document(page) = traced.op(Some(&token), &first).expect("the exchange") else { panic!("closed") };
    assert_eq!((page["resp"].as_str(), page["pairs"].as_array().map(Vec::len)), (Some("compare_page"), Some(0)), "the head's first page holds none of the band: {page}");
    assert_eq!(landing_of(&page, hit), None, "a short page is no report");
    traces.lock().unwrap().clear();
    let landing = landed(&first, hit, |frame, at| {
        assert_eq!(at, None, "nothing is written beside the read: no page set is begun again");
        traced.op(Some(&token), frame).map(|answer| match answer {
            Answer::Document(v) => v,
            Answer::Closed => panic!("closed"),
        })
    })
    .expect("the exchanges");
    assert_eq!(landing, Some(Landing::Carried { at: scattered + hit.start }), "carried whole, behind the head's other content");
    let traces = traces.lock().unwrap();
    let sent: Vec<serde_json::Value> = traces.iter().map(|trace| serde_json::from_slice(&trace.body).expect("a frame")).collect();
    assert_eq!(sent.len(), 2, "a frame a page: {:?}", traces.iter().map(|t| &t.line).collect::<Vec<_>>());
    assert_eq!(sent[0], first);
    assert_eq!((&sent[1]["cur"], &sent[1]["rho1"], &sent[1]["rho2"]), (&page["next"], &first["rho1"], &first["rho2"]), "the go-on whole, both operands as first sent");
}
