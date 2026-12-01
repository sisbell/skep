//! The other reads in pages over the wire and through `/op-at` (wire.md
//! §Link discovery reads, `project` and `discoverable_from`; §Content &
//! provenance reads, `compare`; §Reading history): a projection and a
//! discoverability read past one page's ispans, and a compare past the
//! operand budget, each answer the page that fits under a `resp` of its own
//! with the go-on beside it, and their continuations the rest, to the
//! `resp` each answers whole; a draft's continuation is refused
//! `page_moved` once the draft is written; a read within one page answers
//! as it did; the delete preview, one answer, is held to the placement's
//! number; and a paged read at a past position is one reconstruction,
//! whichever of the reads it is.
//!
//! Every claim about cost is a count: the frames answered, the bases the
//! kernel loaded, the permits the pool still hands out, the bytes of an
//! answer. None is a time.

use crate::common;

use common::*;
use serde_json::{json, Value};

/// The board's ispan budget, `MAX_IMAGE_ISPANS`, and its operand page,
/// `MAX_COMPARE_OPERAND_BLOCKS`: the most ispans one page of these reads
/// takes, restated here on purpose — a budget that moves is a visible event
/// at this file, not a claim that quietly measures less.
const PAGE: u64 = 4_096;

/// A width past any extent these cells arrange: a span of it from a
/// subspace's first position asks the whole subspace, the board clipping
/// it.
const PAST_THE_END: u64 = 1 << 24;

/// A draft of the claimant's cut into `2 * pieces + 1` one-position ispans:
/// `pieces + 1` bytes of one ispan, then a byte placed before every position
/// from the second, as many changes a call as the wire's list cap admits.
/// Answers the draft, its extent, and the position its last cut landed at.
/// Its odd positions hold the first bytes, the `k`-th at `2k − 1`, in the
/// order they were typed.
fn fragmented_draft(port: u16, owner: &str, pieces: u64) -> (String, u64, u64) {
    let draft = create_doc(port, owner, CLAIMANT_ACCOUNT);
    expect_resp(&insert_text(port, owner, &draft, 1, &"a".repeat(pieces as usize + 1)), "ack_addr");
    let (mut cut, mut at) = (0, 0);
    while cut < pieces {
        let step = (pieces - cut).min(PAGE);
        let tail = 2 * cut + 1;
        let cuts: Vec<(u64, u64, &str)> = (1..=step).map(|k| (tail + k, 0, "b")).collect();
        at = acked_at(expect_resp(&op(port, Some(owner), &edit_frame(&draft, &cuts, None)), "ack_addr"));
        cut += step;
    }
    let extent = 2 * pieces + 1;
    assert_eq!(content_extent(port, Some(owner), &draft), extent);
    (draft, extent, at)
}

/// One frame, at the head or through `/op-at` as of `at`.
fn send(port: u16, token: Option<&str>, at: Option<u64>, frame: &Value) -> Value {
    match at {
        None => op(port, token, &frame.to_string()),
        Some(at) => op_at_ok(port, token, at, &frame.to_string()),
    }
}

/// A V-span of `width` positions from ordinal `from` of `subspace`.
fn span(subspace: u64, from: u64, width: u64) -> Value {
    json!({"start": format!("{subspace}.{from}"), "width": format!("0.{width}")})
}

/// A span's subspace, first ordinal and one past its last.
fn bounds(span: &Value) -> (u64, u64, u64) {
    let natural = |text: &str| -> u64 { text.parse().expect("a natural") };
    let (subspace, from) = span["start"].as_str().expect("a start").split_once('.').expect("two components");
    let width = span["width"].as_str().expect("a width").split_once('.').expect("two components").1;
    (natural(subspace), natural(from), natural(from) + natural(width))
}

/// The rest of `region` the go-on `next` names, as wire.md's
/// `discoverable_from` row tells a reader to find it: the rest of the span
/// holding `next.at` past its start, or, where none does, the later span
/// that opens there — and the spans after it.
fn rest_of(region: &[Value], next: &Value) -> Vec<Value> {
    let at: u64 = next["at"].as_str().expect("a go-on's ordinal").parse().expect("a natural");
    let inside = region.iter().position(|span| {
        let (_, from, reach) = bounds(span);
        from < at && at < reach
    });
    let opening = region.iter().skip(1).position(|span| bounds(span).1 == at).map(|index| index + 1);
    let index = inside.or(opening).unwrap_or_else(|| panic!("no span of {region:?} holds {at}"));
    let (subspace, _, reach) = bounds(&region[index]);
    std::iter::once(span(subspace, at, reach - at)).chain(region[index + 1..].iter().cloned()).collect()
}

/// A paged read of one document, followed to its last page: `frame` with
/// its `region`, the continuation the same frame with the rest of the
/// region and the page's `next` as `cur`. Answers every page's document,
/// the last the read's whole answer or its refusal.
fn read_pages(port: u16, token: Option<&str>, at: Option<u64>, frame: &Value, short: &str) -> Vec<Value> {
    let mut frame = frame.clone();
    let mut pages = Vec::new();
    loop {
        let page = send(port, token, at, &frame);
        let go_on = (page["resp"] == short).then(|| page["next"].clone());
        pages.push(page);
        let Some(next) = go_on else { return pages };
        let region = frame["region"].as_array().expect("a region").clone();
        frame["region"] = Value::Array(rest_of(&region, &next));
        frame["cur"] = next;
    }
}

/// `project` of `a`'s `slot` over `region` of `d`.
fn project_frame_over(a: &str, slot: u64, d: &str, region: Vec<Value>) -> Value {
    json!({"op": "project", "a": a, "slot": slot, "d": d, "region": region})
}

/// `discoverable_from` of `a` over `region` of `d`.
fn reach_frame_over(a: &str, d: &str, region: Vec<Value>) -> Value {
    json!({"op": "discoverable_from", "a": a, "d": d, "region": region})
}

/// A document's whole content, and its whole surface: content and then
/// link positions.
fn whole_content() -> Vec<Value> {
    vec![span(1, 1, PAST_THE_END)]
}

fn whole_surface() -> Vec<Value> {
    vec![span(1, 1, PAST_THE_END), span(2, 1, PAST_THE_END)]
}

/// The spans of a projection's pages, each `(ordinal, width)`, in page
/// order.
fn projected(pages: &[Value]) -> Vec<(u64, u64)> {
    pages
        .iter()
        .flat_map(|page| page["set"].as_array().unwrap_or_else(|| panic!("a projection or a page of one: {page}")).clone())
        .map(|span| {
            let (_, from, reach) = bounds(&span);
            (from, reach - from)
        })
        .collect()
}

/// A compare of `rho1` against `rho2`, followed to its last page: both
/// operands as first sent at every frame, the page's `next` as `cur`.
fn compare_pages(port: u16, token: Option<&str>, at: Option<u64>, rho1: &Value, rho2: &Value) -> Vec<Value> {
    let mut frame = json!({"op": "compare", "rho1": rho1, "rho2": rho2});
    let mut pages = Vec::new();
    loop {
        let page = send(port, token, at, &frame);
        let go_on = (page["resp"] == "compare_page").then(|| page["next"].clone());
        pages.push(page);
        let Some(next) = go_on else { return pages };
        frame["cur"] = next;
    }
}

/// One operand of a compare: `doc`'s content from its first position,
/// `width` of it.
fn operand(doc: &str, width: u64) -> Value {
    json!([{"doc": doc, "spans": [span(1, 1, width)]}])
}

/// The pairs of a compare's pages as `(u1, u2, width)`, sorted: the
/// report's order where both operands name one document each.
fn compared(pages: &[Value]) -> Vec<(u64, u64, u64)> {
    let ordinal = |foot: &Value| -> u64 { foot["ordinal"].as_str().expect("an ordinal").parse().expect("a natural") };
    let mut pairs: Vec<(u64, u64, u64)> = pages
        .iter()
        .flat_map(|page| page["pairs"].as_array().unwrap_or_else(|| panic!("a report or a page of one: {page}")).clone())
        .map(|pair| (ordinal(&pair["u1"]), ordinal(&pair["u2"]), pair["width"].as_str().expect("a width").parse().expect("a natural")))
        .collect();
    pairs.sort_unstable();
    pairs
}

/// The members a document carries, sorted.
fn members(v: &Value) -> Vec<&str> {
    v.as_object().expect("an object").keys().map(String::as_str).collect()
}

/// What a frame answered: its `resp`, and its code where it was refused.
fn said(v: &Value) -> String {
    match v["resp"].as_str() {
        Some("rejected") => format!("rejected {}", v["code"].as_str().unwrap_or("?")),
        Some(resp) => resp.to_string(),
        None => v.to_string(),
    }
}

/// How many reconstruction permits the pool hands out right now.
fn free_permits(sd: &skepd::Skepd) -> usize {
    let held: Vec<_> = std::iter::from_fn(|| sd.daemon().try_hold_reconstruction_permit()).collect();
    held.len()
}

/// A draft past the ispan budget with the links the cells ask about, and
/// another draft's link that reaches it through its link positions alone.
struct Linked {
    /// The draft: 4,097 one-position ispans, the first typed bytes at its
    /// odd positions.
    draft: String,
    extent: u64,
    /// The position the draft's content was last arranged at.
    arranged_at: u64,
    /// A link from the draft's first and last positions.
    ends: String,
    /// A link on the first position alone, and one on the last alone.
    first: String,
    last: String,
    /// A link homed elsewhere, over that document's own words: it touches
    /// nothing the draft arranges.
    apart: String,
    /// A link homed elsewhere whose TO is `ends`' own address: the draft
    /// seats that address, so the link reaches the draft through its link
    /// positions and through no content.
    by_a_link: String,
}

fn linked_draft(port: u16, owner: &str) -> Linked {
    let (draft, extent, arranged_at) = fragmented_draft(port, owner, PAGE / 2);
    let ty = format!("{draft}.0.3.6.1");
    let (head, tail) = (format!("{draft}.0.1.1"), format!("{draft}.0.1.{}", PAGE / 2 + 1));
    let link = |home: &str, from: &[&str], to: &[&str]| acked_addr(&typed_link(port, owner, home, from, to, &ty));
    let ends = link(&draft, &[&head, &tail], &[&head]);
    let first = link(&draft, &[&head], &[&head]);
    let last = link(&draft, &[&tail], &[&tail]);
    let other = draft_with(port, owner, "elsewhere");
    let word = format!("{other}.0.1.1");
    let apart = link(&other, &[&word], &[&word]);
    let by_a_link = link(&other, &[&word], &[&ends]);
    Linked { draft, extent, arranged_at, ends, first, last, apart, by_a_link }
}

/// **A projection past one page's ispans is answered in pages.** Over a
/// draft of 4,097 ispans a link's FROM end on the first and the last
/// position projects in two frames: the first 4,096 ispans' footprint under
/// the `resp` `project_page`, in the member `set` the whole projection
/// carries, with `next` naming the next ordinal, the draft and the position
/// its content was last arranged at; the continuation the last ispan's
/// under `span_set`, no go-on beside it. Each page is the projection a
/// frame over the ispans it read answers, and a stretch one page holds is
/// one frame under `span_set`. A continuation whose region begins
/// elsewhere is `bad_region`; one of the draft written since is
/// `page_moved`, permanent, naming it, with nothing answered.
#[test]
fn a_projection_past_one_page_of_ispans_is_answered_in_pages() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let Linked { draft, extent, arranged_at, ends, .. } = linked_draft(port, &owner);
    assert_eq!(extent, PAGE + 1);

    let whole = project_frame_over(&ends, 1, &draft, whole_content());
    let pages = read_pages(port, Some(&owner), None, &whole, "project_page");
    assert_eq!(pages.iter().map(said).collect::<Vec<_>>(), ["project_page", "span_set"]);
    let go_on = json!({"arranged_at": arranged_at, "at": (PAGE + 1).to_string(), "surface": draft});
    assert_eq!(pages[0]["next"], go_on, "the next ordinal, the draft, and the position it was last arranged at");
    assert_eq!((members(&pages[0]), members(&pages[1])), (vec!["as_of", "next", "resp", "set"], vec!["as_of", "resp", "set"]));
    assert_eq!(projected(&pages), [(1, 1), (extent, 1)], "the first position on the first page, the last on the last");

    // Each page is the projection over the ispans it read, asked alone.
    let alone = |from: u64, width: u64| send(port, Some(&owner), None, &project_frame_over(&ends, 1, &draft, vec![span(1, from, width)]));
    let (first, second) = (alone(1, PAGE), alone(PAGE + 1, 1));
    assert_eq!((said(&first), said(&second)), ("span_set".to_string(), "span_set".to_string()), "a stretch one page holds is one frame");
    assert_eq!((&first["set"], &second["set"]), (&pages[0]["set"], &pages[1]["set"]));

    // The continuation is held to its go-on's place, and to the draft's
    // state.
    let continuation = |region: Vec<Value>| {
        let mut frame = project_frame_over(&ends, 1, &draft, region);
        frame["cur"] = go_on.clone();
        send(port, Some(&owner), None, &frame)
    };
    let elsewhere = continuation(vec![span(1, PAGE, 2)]);
    assert_eq!((said(&elsewhere), elsewhere["op"].as_str()), ("rejected bad_region".to_string(), Some("project")));
    assert_eq!(said(&continuation(vec![span(1, PAGE + 1, 1)])), "span_set", "the draft stands: the continuation is answered");
    expect_resp(&insert_text(port, &owner, &draft, 1, "since"), "ack_addr");
    assert_eq!(
        continuation(vec![span(1, PAGE + 1, 1)]),
        json!({"code": "page_moved", "disposition": "permanent", "op": "project", "resp": "rejected", "site": {"addr": draft}}),
        "the draft written: nothing is answered"
    );
    sd.shutdown();
}

/// **A discoverability read past one page's ispans is answered in pages,
/// and stops at its first touch.** Over the same draft, asked of its whole
/// surface — its content and then its link positions: a link on the first
/// position answers `bool` `true` at the first frame; a link on the last
/// answers a page that found nothing, `discoverable_from_page` with `next`
/// and no `val`, and `true` at the second; a link that touches nothing
/// answers `false` only at the last frame; and a link that reaches the
/// draft through a link position alone is found there, and not over the
/// content asked alone. A link span sent ahead of a content span is
/// `bad_region`, and a continuation of the draft written since
/// `page_moved`.
#[test]
fn a_discoverability_read_past_one_page_of_ispans_is_answered_in_pages() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let Linked { draft, arranged_at, first, last, apart, by_a_link, .. } = linked_draft(port, &owner);

    let reach = |a: &str, region: Vec<Value>| read_pages(port, Some(&owner), None, &reach_frame_over(a, &draft, region), "discoverable_from_page");
    let answers = |pages: &[Value]| -> Vec<String> {
        pages.iter().map(|page| match page["val"].as_bool() {
            Some(val) => format!("{} {val}", said(page)),
            None => said(page),
        }).collect()
    };
    assert_eq!(answers(&reach(&first, whole_surface())), ["bool true"], "the read stops at its first touch");
    let found_last = reach(&last, whole_surface());
    assert_eq!(answers(&found_last), ["discoverable_from_page", "bool true"]);
    let go_on = json!({"arranged_at": arranged_at, "at": (PAGE + 1).to_string(), "surface": draft});
    assert_eq!(found_last[0]["next"], go_on);
    assert_eq!(members(&found_last[0]), ["as_of", "next", "resp"], "a page that found nothing says no `val`");
    assert_eq!(answers(&reach(&apart, whole_surface())), ["discoverable_from_page", "bool false"], "false only at the last page");
    assert_eq!(answers(&reach(&by_a_link, whole_surface())), ["discoverable_from_page", "bool true"], "found among the link positions");
    assert_eq!(answers(&reach(&by_a_link, whole_content())), ["discoverable_from_page", "bool false"], "and not over the content asked alone");
    assert_eq!(answers(&reach(&by_a_link, vec![span(2, 1, PAST_THE_END)])), ["bool true"], "the link positions asked alone");

    let refused = send(port, Some(&owner), None, &reach_frame_over(&apart, &draft, vec![span(2, 1, 5), span(1, 1, 5)]));
    assert_eq!(said(&refused), "rejected bad_region", "a content span after a link span");
    expect_resp(&insert_text(port, &owner, &draft, 1, "since"), "ack_addr");
    let mut continued = reach_frame_over(&apart, &draft, vec![span(1, PAGE + 1, 1), span(2, 1, PAST_THE_END)]);
    continued["cur"] = go_on;
    assert_eq!(
        send(port, Some(&owner), None, &continued),
        json!({"code": "page_moved", "disposition": "permanent", "op": "discoverable_from", "resp": "rejected", "site": {"addr": draft}}),
    );
    sd.shutdown();
}

/// The draft of [`linked_draft`]'s shape and a second draft holding its
/// every position behind one fresh byte: 4,097 and 4,098 ispans, two pages
/// an operand.
fn two_drafts(port: u16, owner: &str) -> (String, String, u64) {
    let (first, extent, _) = fragmented_draft(port, owner, PAGE / 2);
    let second = create_doc(port, owner, CLAIMANT_ACCOUNT);
    expect_resp(&op(port, Some(owner), &copy_frame(&second, 1, &first, 1, extent, None)), "ack");
    expect_resp(&insert_text(port, owner, &second, 1, "z"), "ack_addr");
    (first, second, extent)
}

/// **A compare past the operand budget is answered in pages.** A draft of
/// 4,097 ispans against one holding its every position a place on, 4,098
/// ispans, is four frames — a page of the first against each page of the
/// second, then its next page against each: three under the `resp`
/// `compare_page`, the frame's pairs under `pairs` beside one go-on an
/// operand, and the last under `compare`. Every frame carries both operands
/// as first sent, and the pages' pairs together are the report: every
/// position of the first against its place in the second, each once. A
/// compare within one page is one frame under `compare`, as it was. A
/// go-on naming no place of its operand is `bad_region`; a continuation
/// after an operand's draft is written is `page_moved`, permanent, naming
/// that draft, with nothing answered.
#[test]
fn a_compare_past_the_operand_budget_is_answered_in_pages() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let (first, second, extent) = two_drafts(port, &owner);
    let (rho1, rho2) = (operand(&first, extent), operand(&second, extent + 1));

    let pages = compare_pages(port, Some(&owner), None, &rho1, &rho2);
    assert_eq!(pages.iter().map(said).collect::<Vec<_>>(), ["compare_page", "compare_page", "compare_page", "compare"]);
    let places: Vec<(&str, &str)> = pages[..3].iter().map(|page| (page["next"]["rho1"]["at"].as_str().expect("a place"), page["next"]["rho2"]["at"].as_str().expect("a place"))).collect();
    assert_eq!(places, [("1", "4097"), ("4097", "1"), ("4097", "4097")], "the second operand begins again at each new page of the first");
    assert_eq!((members(&pages[0]), members(&pages[3])), (vec!["as_of", "next", "pairs", "resp"], vec!["as_of", "pairs", "resp"]));
    assert_eq!(members(&pages[0]["next"]["rho2"]), ["arranged_at", "at", "surface"], "one go-on an operand, in the one shape");
    assert_eq!(pages[0]["next"]["rho2"]["surface"], second);
    let counts: Vec<usize> = pages.iter().map(|page| page["pairs"].as_array().expect("pairs").len()).collect();
    assert_eq!(counts, [PAGE as usize - 1, 1, 0, 1], "each frame's pairs lie between the places its two pages hold");
    let want: Vec<(u64, u64, u64)> = (1..=extent).map(|v| (v, v + 1, 1)).collect();
    assert_eq!(compared(&pages), want, "the pages' pairs together are the report");

    // Within one page: one frame, the report, as it was.
    let fits = compare_pages(port, Some(&owner), None, &operand(&first, PAGE), &json!([{"doc": second, "spans": [span(1, 2, PAGE)]}]));
    assert_eq!((fits.len(), said(&fits[0]), members(&fits[0])), (1, "compare".to_string(), vec!["as_of", "pairs", "resp"]));
    assert_eq!(compared(&fits), (1..=PAGE).map(|v| (v, v + 1, 1)).collect::<Vec<_>>());

    // The continuation is held to the places its go-on names, and to the
    // state its first page read.
    let continuation = |cur: &Value| send(port, Some(&owner), None, &json!({"op": "compare", "rho1": rho1, "rho2": rho2, "cur": cur}));
    let mut nowhere = pages[0]["next"].clone();
    nowhere["rho2"]["at"] = json!((extent + 2).to_string());
    assert_eq!(said(&continuation(&nowhere)), "rejected bad_region", "a place past the positions the operand names");
    assert_eq!(said(&continuation(&pages[0]["next"])), "compare_page", "both drafts stand: the continuation is answered");
    expect_resp(&insert_text(port, &owner, &second, 1, "since"), "ack_addr");
    assert_eq!(
        continuation(&pages[0]["next"]),
        json!({"code": "page_moved", "disposition": "permanent", "op": "compare", "resp": "rejected", "site": {"addr": second}}),
        "an operand written: nothing is answered"
    );
    sd.shutdown();
}

/// **A read within one page answers as it did, and the preview is held to
/// the placement's number.** Over a short draft each of the three reads is
/// one frame under the `resp` it always answered — `span_set`, `bool`,
/// `compare` — with no go-on beside it. And the delete preview, which
/// refused a document past the image's budget, answers the draft of 4,097
/// ispans: the link whose one witness the delete takes, and no link another
/// position still holds.
#[test]
fn a_read_within_one_page_answers_as_it_did_and_the_preview_is_held_to_the_placements_number() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let short = draft_with(port, &owner, "hello");
    let word = format!("{short}.0.1.2");
    let link = acked_addr(&typed_link(port, &owner, &short, &[&word], &[&word], &format!("{short}.0.3.6.1")));
    let as_of = head_position(port);
    let read = |frame: Value| send(port, Some(&owner), None, &frame);
    assert_eq!(read(project_frame_over(&link, 1, &short, whole_content())), json!({"as_of": as_of, "resp": "span_set", "set": [span(1, 2, 1)]}));
    assert_eq!(read(reach_frame_over(&link, &short, whole_surface())), json!({"as_of": as_of, "resp": "bool", "val": true}));
    let pair = json!({"d1": short, "d2": short, "u1": {"ordinal": "1", "subspace": "1"}, "u2": {"ordinal": "1", "subspace": "1"}, "width": "5"});
    assert_eq!(read(json!({"op": "compare", "rho1": operand(&short, 5), "rho2": operand(&short, 5)})), json!({"as_of": as_of, "pairs": [pair], "resp": "compare"}));

    let Linked { draft, extent, ends, first, last, .. } = linked_draft(port, &owner);
    let preview = |at: u64| read(json!({"op": "delete_orphans", "d": draft, "p": {"subspace": "1", "ordinal": at.to_string()}, "width": "1"}));
    let orphaned = |v: &Value| -> Vec<String> { expect_resp(v, "orphans")["orphaned"].as_array().expect("orphaned").iter().map(|a| a.as_str().expect("an address").to_string()).collect() };
    assert_eq!(orphaned(&preview(1)), std::slice::from_ref(&first), "the first position's one link; `ends` holds on by the last");
    assert_eq!(orphaned(&preview(extent)), [last], "the last position's one link");
    assert!(orphaned(&preview(2)).is_empty(), "a position no link touches");
    assert!(!orphaned(&preview(1)).contains(&ends));
    sd.shutdown();
}

/// **A paged read at a past position is one reconstruction, whichever read
/// it is.** Each of the three reads, asked through `/op-at` at the position
/// its pages were read at the head, answers the same pages, byte for byte,
/// off ONE base: the first page keeps its state and its slot of the pool,
/// every continuation is answered from it, and the last page lets it go.
/// The head has moved meanwhile — each draft written — so the same
/// continuations at the head are refused `page_moved`, and the past ones
/// are not. A continuation that joins no kept read — the last one again,
/// its read ended — is rebuilt, and answers the same page.
#[test]
fn a_paged_read_at_a_past_position_is_one_reconstruction_whichever_read_it_is() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let Linked { draft, ends, apart, .. } = linked_draft(port, &owner);
    let (first, second, extent) = two_drafts(port, &owner);
    let (rho1, rho2) = (operand(&first, extent), operand(&second, extent + 1));
    let project = project_frame_over(&ends, 1, &draft, whole_content());
    let reach = reach_frame_over(&apart, &draft, whole_surface());

    // The three page sets at the head, then the head moved under each.
    let at_head = [
        read_pages(port, Some(&owner), None, &project, "project_page"),
        read_pages(port, Some(&owner), None, &reach, "discoverable_from_page"),
        compare_pages(port, Some(&owner), None, &rho1, &rho2),
    ];
    assert_eq!(at_head.iter().map(Vec::len).collect::<Vec<_>>(), [2, 2, 4], "each read is more than one page");
    let at = at_head[0][0]["as_of"].as_u64().expect("a position");
    assert_eq!(at, head_position(port));
    for written in [&draft, &second] {
        expect_resp(&insert_text(port, &owner, written, 1, "since"), "ack_addr");
    }
    let pool = free_permits(&sd);

    let read_at = |which: usize| match which {
        0 => read_pages(port, Some(&owner), Some(at), &project, "project_page"),
        1 => read_pages(port, Some(&owner), Some(at), &reach, "discoverable_from_page"),
        _ => compare_pages(port, Some(&owner), Some(at), &rho1, &rho2),
    };
    for (which, name) in ["project", "discoverable_from", "compare"].into_iter().enumerate() {
        let loaded = sd.daemon().bases_loaded();
        let pages = read_at(which);
        assert_eq!(pages, at_head[which], "{name}: the past pages are the head's as it stood, byte for byte");
        assert_eq!(sd.daemon().bases_loaded() - loaded, 1, "{name}: {} pages, one reconstruction", pages.len());
        assert_eq!(free_permits(&sd), pool, "{name}: the read ended, its slot handed back");
    }

    // The slot is held from the first page to the last: a first page alone
    // keeps it.
    let loaded = sd.daemon().bases_loaded();
    let page = op_at_ok(port, Some(&owner), at, &json!({"op": "compare", "rho1": rho1, "rho2": rho2}).to_string());
    assert_eq!((said(&page), free_permits(&sd)), ("compare_page".to_string(), pool - 1), "the page's state is kept, its slot held");
    let continued = |cur: &Value| json!({"op": "compare", "rho1": rho1, "rho2": rho2, "cur": cur}).to_string();
    let second_page = op_at_ok(port, Some(&owner), at, &continued(&page["next"]));
    let third_page = op_at_ok(port, Some(&owner), at, &continued(&second_page["next"]));
    let last_page = op_at_ok(port, Some(&owner), at, &continued(&third_page["next"]));
    assert_eq!((said(&last_page), sd.daemon().bases_loaded() - loaded, free_permits(&sd)), ("compare".to_string(), 1, pool));
    // The read ended: its last continuation again joins no kept read, and
    // is rebuilt to the same page.
    let again = op_at_ok(port, Some(&owner), at, &continued(&third_page["next"]));
    assert_eq!((again, sd.daemon().bases_loaded() - loaded), (last_page, 2), "rebuilt as any other historical read is");

    // At the head the same continuations name a state each draft has left.
    let moved = op(port, Some(&owner), &continued(&page["next"]));
    assert_eq!((said(&moved), moved["site"]["addr"].as_str()), ("rejected page_moved".to_string(), Some(second.as_str())));
    sd.shutdown();
}

/// THE FRAMES AND THE BYTES OF THE READS OVER A DRAFT PAST THE ISPAN BUDGET,
/// as figures: at drafts of 4,097 and 65,537 ispans, what one frame of each
/// read answers and how many frames a whole read takes; the bases a whole
/// read loads through `/op-at`; the largest `compare_page` answer without
/// fan-out; and the answer at the pair budget — one address each operand
/// holds 256 times over, at short ordinals and at six-digit ones — beside
/// the refusal one pair past it.
#[test]
#[ignore = "measurement - run by name with --nocapture"]
fn the_frames_of_the_reads_over_a_draft_past_the_ispan_budget() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let bytes = |pages: &[Value]| pages.iter().map(|page| page.to_string().len()).max().unwrap_or(0);
    for pieces in [2_048u64, 32_768] {
        let (draft, extent, _) = fragmented_draft(port, &owner, pieces);
        let ty = format!("{draft}.0.3.6.1");
        let (head, tail) = (format!("{draft}.0.1.1"), format!("{draft}.0.1.{}", pieces + 1));
        let ends = acked_addr(&typed_link(port, &owner, &draft, &[&head, &tail], &[&head], &ty));
        let other = draft_with(port, &owner, "elsewhere");
        let word = format!("{other}.0.1.1");
        let apart = acked_addr(&typed_link(port, &owner, &other, &[&word], &[&word], &ty));
        let project = project_frame_over(&ends, 1, &draft, whole_content());
        let reach = reach_frame_over(&apart, &draft, whole_surface());
        let (rho1, rho2) = (operand(&draft, extent), operand(&draft, extent));
        let preview = json!({"op": "delete_orphans", "d": draft, "p": {"subspace": "1", "ordinal": "1"}, "width": "1"});

        let projected = read_pages(port, Some(&owner), None, &project, "project_page");
        let reached = read_pages(port, Some(&owner), None, &reach, "discoverable_from_page");
        let touched = read_pages(port, Some(&owner), None, &reach_frame_over(&ends, &draft, whole_surface()), "discoverable_from_page");
        let compared_pages = compare_pages(port, Some(&owner), None, &rho1, &rho2);
        let previewed = send(port, Some(&owner), None, &preview);
        let pairs: usize = compared_pages.iter().map(|page| page["pairs"].as_array().map_or(0, Vec::len)).sum();
        println!(
            "M5 a draft of {extent} ispans: project {} frames, ending {}; discoverable_from {} frames with no touch, ending {}, and {} with a touch at the first position; compare {} frames, {pairs} pairs, ending {}, its largest answer {} bytes; delete_orphans one frame, {}",
            projected.len(),
            said(projected.last().expect("a page")),
            reached.len(),
            said(reached.last().expect("a page")),
            touched.len(),
            compared_pages.len(),
            said(compared_pages.last().expect("a page")),
            bytes(&compared_pages),
            said(&previewed)
        );
        // The same through `/op-at`: the bases each whole read loads.
        let at = head_position(port);
        expect_resp(&insert_text(port, &owner, &draft, 1, "since"), "ack_addr");
        let mut loaded = sd.daemon().bases_loaded();
        let mut bases = Vec::new();
        for which in 0..3 {
            let pages = match which {
                0 => read_pages(port, Some(&owner), Some(at), &project, "project_page"),
                1 => read_pages(port, Some(&owner), Some(at), &reach, "discoverable_from_page"),
                _ => compare_pages(port, Some(&owner), Some(at), &rho1, &rho2),
            };
            let now = sd.daemon().bases_loaded();
            bases.push((pages.len(), now - loaded));
            loaded = now;
        }
        println!("M5 the same at a past position, (frames, bases loaded): project {:?}; discoverable_from {:?}; compare {:?}", bases[0], bases[1], bases[2]);
    }

    // The pair budget: one address held 256 times by each operand is 65,536
    // pairs, one answer; held 257 times by one, refused.
    let source = draft_with(port, &owner, "w");
    let fanned = create_doc(port, &owner, CLAIMANT_ACCOUNT);
    let specs: Vec<Value> = (0..257).map(|_| json!({"source": source, "span": span(1, 1, 1)})).collect();
    expect_resp(&op(port, Some(&owner), &json!({"op": "copy", "doc": fanned, "at": {"subspace": "1", "ordinal": "1"}, "specs": specs}).to_string()), "ack");
    let at_budget = compare_pages(port, Some(&owner), None, &operand(&fanned, 256), &operand(&fanned, 256));
    let past = compare_pages(port, Some(&owner), None, &operand(&fanned, 257), &operand(&fanned, 256));
    println!(
        "M5 the pair budget: 256 x 256 blocks of one address answer {} with {} pairs in {} bytes; 257 x 256 answer {}",
        said(&at_budget[0]),
        at_budget[0]["pairs"].as_array().map_or(0, Vec::len),
        bytes(&at_budget),
        said(&past[0])
    );
    // The same pairs at longer ordinals: the 256 blocks behind 100,000
    // positions of text, so each foot's ordinal is six digits.
    let far = draft_with(port, &owner, &"x".repeat(100_000));
    let specs: Vec<Value> = (0..256).map(|_| json!({"source": source, "span": span(1, 1, 1)})).collect();
    expect_resp(&op(port, Some(&owner), &json!({"op": "copy", "doc": far, "at": {"subspace": "1", "ordinal": "100001"}, "specs": specs}).to_string()), "ack");
    let behind = json!([{"doc": far, "spans": [span(1, 100_001, 256)]}]);
    let at_budget = compare_pages(port, Some(&owner), None, &behind, &behind);
    println!(
        "M5 the pair budget at six-digit ordinals: 256 x 256 blocks answer {} with {} pairs in {} bytes",
        said(&at_budget[0]),
        at_budget[0]["pairs"].as_array().map_or(0, Vec::len),
        bytes(&at_budget)
    );
    sd.shutdown();
}
