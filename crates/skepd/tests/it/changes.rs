//! The change feed and its sidecar (wire v6): `/changes` lists exactly the
//! committed writes with op kind, affected docs, and commit times; paging
//! via `limit`/`more`/`last`; determinism across calls and restarts; the
//! sidecar's crash honesty (torn tail truncated, lost and pre-feature
//! records answered as bare `null`-field positions, never invented); and
//! `head_time` on `/health`. The doc examples in wire.md §The change feed
//! are asserted against live daemon bytes here (times normalized — the one
//! nondeterministic field; the bare example is byte-exact).
//!
//! Since wire v7.8 (PUB round 2, lane 3.6) the feed is CLASS-GATED: a draft
//! write is masked from every class that cannot read the draft. The seeded
//! flow writes into principal 1's PRIVATE second document, so every read
//! over it here is the OWNER's (principal 1's session), and the guest's
//! masked page stands beside it as its own cell; the class oracle itself is
//! `tests/it/feed_class.rs`.
//!
//! Since wire v7.11 (signed ops; the design record §7.3 (i), D12, D25,
//! r6-2a) each row also carries THE MIRROR'S INPUTS — its `attest` off the
//! marker-mirroring attest store, `key` only on unsigned rows, and its op's
//! own terms. Their per-row shape is pinned here beside the rest of the
//! entry's (the testimony and affected-docs cells); the cells that read the
//! feed as the mirror's WHOLE input, and the attest store's crash honesty,
//! are the child `mirror` — all but the store's cells against the
//! reclamation (SO-I5 (d)) — its crash test, its sync, its halt — which
//! stand here beside the retention cells whose helpers they share. What more
//! than one family uses — the seeded flow, the feed readers, the per-kind
//! term checks, the reclaim helpers — lives here.

use crate::common;

use std::collections::BTreeMap;
use std::path::Path;

use common::*;
use serde_json::Value;
use skep_kernel::Step;
use skepd::{Seq, Skepd};

mod mirror;

/// The claim link's committed position on a fresh board — the ceremony's
/// fifth commit (`common::claim_board`) above the seeded board's head
/// (`common::SEED_HEAD`): delegate (2 records), the home mint (2: the home
/// and the mailbox the account's first mint creates beside it), the
/// one-atom insert (3), the genesis link (3), the claim link (3) — thirteen
/// records. The claim's own step then writes the board's first head `H.1`
/// above it ([`H1_ATS`]; signed ops), so the board the claim leaves behind
/// stands at [`CLAIMED_HEAD`], the base every seeded position below sits
/// on, wire.md's change-feed examples among them, every figure derived from
/// the one constant.
const CLAIM_POSITION: u64 = SEED_HEAD + 13;

/// The ceremony's own commit positions (the record counts above,
/// cumulative): delegate, the home mint, the record insert, the genesis
/// link, the claim link.
const CEREMONY_ATS: [u64; 5] =
    [SEED_HEAD + 2, SEED_HEAD + 4, SEED_HEAD + 7, SEED_HEAD + 10, SEED_HEAD + 13];

/// `H.1`'s two commits, in the claim's own step: the head record's insert
/// into the staging draft (3 records) — which stands from genesis, so the
/// claim's head mints none — and the publish shot into
/// `H` (7: the shot's four and its correspondence record's three). The insert
/// writes the system account's PRIVATE draft and is masked at every class
/// but the system's; the publish is public, `key: "system"`, its `docs` the
/// member alone for every class but the system's, which sees the draft
/// beside it.
const H1_ATS: [u64; 2] = [CLAIM_POSITION + 3, CLAIM_POSITION + 10];

/// `H.1`'s publish — the one head entry every class sees.
const H1_PUBLISH_AT: u64 = H1_ATS[1];

/// The claimed board's head: the ceremony and its `H.1`.
const CLAIMED_HEAD: u64 = H1_PUBLISH_AT;

/// [`seed_flow`]'s commit positions on the claimed board's base: delegate,
/// the home mint, the private second mint, the insert, the make_link.
const SEEDED_ATS: [u64; 5] = [
    CLAIMED_HEAD + 2,
    CLAIMED_HEAD + 4,
    CLAIMED_HEAD + 5,
    CLAIMED_HEAD + 8,
    CLAIMED_HEAD + 11,
];

/// Every committed position a claimed, seeded board's OWNER (principal 1)
/// sees: the registry seed's publish and links, the ceremony's five commits,
/// `H.1`'s publish (its insert is the system account's private write,
/// masked), then the seeded five.
fn all_ats() -> Vec<u64> {
    seed_ats()
        .into_iter()
        .chain(CEREMONY_ATS)
        .chain([H1_PUBLISH_AT])
        .chain(SEEDED_ATS)
        .collect()
}

/// The scripted flow behind the wire.md examples. Positions are pinned by
/// the stores' record counts above the claimed board's head ([`SEEDED_ATS`]):
/// `delegate` commits 2 records (`CLAIMED_HEAD + 2`), the home mint 2 — the
/// home, and the mailbox the account's first mint creates beside it —
/// (`+ 4`) — MINT-FIRST (RES-26): the account's doc 1 is born published,
/// where bare writes are gated by design, so the flow writes a SECOND,
/// private document — that mint 1 (`+ 5`), a two-byte `insert` 3 — one
/// range mint, one stretch, one placement — (`+ 8`), `make_link` 3 — mint,
/// link, seat — (`+ 11`). If an ack below drifts, a store changed its
/// transaction shape and wire.md §The change feed must be re-pinned.
fn seed_flow(port: u16) -> String {
    let boot = open_session(port, 0);
    let v = op(port, Some(&boot), r#"{"op":"next_account_prefix","parent":"1"}"#);
    let prefix = expect_resp(&v, "maybe_addr")["addr"].as_str().expect("prefix").to_string();
    assert_eq!(
        prefix, "1.0.2",
        "the ceremony holds 1.0.1; frontier drift here means re-pinning the examples"
    );
    let v = op(
        port,
        Some(&boot),
        &format!(r#"{{"op":"delegate","new_prefix":"{prefix}","new_id":1}}"#),
    );
    assert_eq!(
        acked_at(&v),
        CLAIMED_HEAD + 2,
        "delegate is a 2-record commit (Allocate + RegisterPrincipal)"
    );
    let s1 = open_session(port, 1);
    let v = op(
        port,
        Some(&s1),
        &format!(r#"{{"op":"create_new_document","account":"{prefix}"}}"#),
    );
    assert_eq!(acked_addr(&v), "1.0.2.0.1", "the home mint is doc 1; re-pin the examples");
    assert_eq!(
        acked_at(&v),
        CLAIMED_HEAD + 4,
        "an account's first create_new_document is a 2-record commit: the home and its mailbox"
    );
    let v = op(
        port,
        Some(&s1),
        &format!(r#"{{"op":"create_new_document","account":"{prefix}"}}"#),
    );
    let doc = acked_addr(&v);
    assert_eq!(doc, nth_document("1.0.2", 2), "second document address drifted; re-pin the examples");
    assert_eq!(acked_at(&v), CLAIMED_HEAD + 5, "a later create_new_document is a 1-record commit");
    let v = op(
        port,
        Some(&s1),
        &format!(
            r#"{{"op":"insert","doc":"{doc}","at":{{"subspace":"1","ordinal":"1"}},"values":["hi"]}}"#
        ),
    );
    // A 2-value per-byte insert is a 3-record commit: one range mint, one
    // stretch, one placement.
    assert_eq!(acked_at(&v), CLAIMED_HEAD + 8, "a 2-value insert is a 3-record commit");
    let v = op(
        port,
        Some(&s1),
        &format!(
            concat!(
                r#"{{"op":"make_link","home":"{d}","#,
                r#""from":[{{"source":"{d}","span":{{"start":"1.1","width":"0.2"}}}}],"#,
                r#""to":{{"addrs":["{d}"]}},"ty":{{"addrs":["{d}.0.3.1"]}}}}"#
            ),
            d = doc
        ),
    );
    assert_eq!(
        acked_at(&v),
        CLAIMED_HEAD + 11,
        "make_link is a 3-record commit (mint + link + seat)"
    );
    doc
}

fn acked_at(v: &Value) -> u64 {
    v["at"].as_u64().unwrap_or_else(|| panic!("no committed at in {v}"))
}

/// `GET /changes?{query}` as `token` (`None` = the guest).
fn changes_raw(port: u16, token: Option<&str>, query: &str) -> (u16, Vec<u8>) {
    http(port, "GET", &format!("/changes?{query}"), token, b"")
}

fn changes_ok(port: u16, token: Option<&str>, query: &str) -> Value {
    let (st, body) = changes_raw(port, token, query);
    assert_eq!(st, 200, "/changes?{query}: {}", String::from_utf8_lossy(&body));
    json(&body)
}

fn entry_ats(v: &Value) -> Vec<u64> {
    v["changes"]
        .as_array()
        .expect("changes array")
        .iter()
        .map(|e| e["at"].as_u64().expect("entry at"))
        .collect()
}

/// A `<!-- wire: changes <name> -->` fenced block from wire.md.
fn doc_changes_block(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/wire.md");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let marker = format!("<!-- wire: changes {name} -->");
    let mut lines = text.lines();
    loop {
        let line = lines
            .next()
            .unwrap_or_else(|| panic!("wire.md lacks the marker '{marker}'"));
        if line.trim() == marker {
            break;
        }
    }
    let mut body = String::new();
    let mut in_fence = false;
    for l in lines {
        let t = l.trim();
        if !in_fence {
            if t.is_empty() {
                continue;
            }
            assert!(t.starts_with("```"), "marker '{marker}' not followed by a fence");
            in_fence = true;
            continue;
        }
        if t.starts_with("```") {
            break;
        }
        body.push_str(l);
        body.push('\n');
    }
    body.trim_end().to_string()
}

/// One live page against its wire.md example, `time` normalized away — the
/// one field a live daemon cannot reproduce, and wire.md's own stated
/// exception ("the `time` values are illustrative"). EVERY other field is
/// compared, `key` included: the testimony is what distinguishes a
/// bare-session write from a signed one and lost metadata from both.
fn matches_doc(live: &Value, name: &str) {
    let strip_time = |v: &Value| -> Value {
        let mut v = v.clone();
        for e in v["changes"].as_array_mut().expect("changes") {
            e.as_object_mut().expect("entry").remove("time");
        }
        v
    };
    assert_eq!(
        strip_time(live),
        strip_time(&serde_json::from_str(&doc_changes_block(name)).expect("doc json")),
        "wire.md 'changes {name}' drifted from the daemon"
    );
}

#[test]
fn change_feed_lists_writes_pages_and_matches_the_doc() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_unclaimed(dir.path());
    let port = sd.port();

    // A fresh board's first commits are the registry seed's, recorded by the
    // open that made them: head_time is the last one's time, and the feed's
    // first page from 0 is the seed's rows every class sees.
    let (st, body) = get(port, "/health");
    assert_eq!(st, 200);
    assert!(json(&body)["head_time"].is_u64(), "fresh board: the seed's head_time");
    let v = changes_ok(port, None, "since=0");
    assert_eq!(
        entry_ats(&v),
        seed_ats(),
        "the seed's publish and links, the draft's one write masked"
    );

    // …and from the seed's head the feed answers the empty page, not a
    // refusal: this is every client's first poll past the seed, and a 410
    // here would break it before the world has anything in it to be wrong
    // about.
    let (st, body) = changes_raw(port, None, &format!("since={SEED_HEAD}"));
    assert_eq!(st, 200, "a fresh board's feed: {}", String::from_utf8_lossy(&body));
    let v = json(&body);
    assert_eq!(entry_ats(&v), Vec::<u64>::new());
    assert_eq!((v["last"].as_u64(), v["more"].as_bool()), (Some(SEED_HEAD), Some(false)));

    common::claim_board(port);
    // THE CLAIM WROTE `H.1` (signed ops, s1): the two head entries sit
    // between the claim and the seeded flow — the publish public with
    // `key: "system"`, the private draft's insert masked from everyone but
    // the system account — and the examples below page from above them.
    let (st, body) = changes_raw(port, None, &format!("since={CLAIM_POSITION}"));
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let v = json(&body);
    assert_eq!(entry_ats(&v), vec![H1_PUBLISH_AT], "the guest sees H.1's publish and nothing else of it");
    assert_eq!(v["changes"][0]["op"].as_str(), Some("publish"), "{v}");
    assert_eq!(v["changes"][0]["key"].as_str(), Some("system"), "{v}");
    assert_eq!(
        head(port),
        CLAIMED_HEAD,
        "the seed, the claim and its head: twenty-three records above the seed"
    );
    let doc = seed_flow(port);
    let s1 = open_session(port, 1);
    // The owner's view of its own feed — the seeded document is principal
    // 1's private draft, so its entries are the owner's to see.
    let owner = Some(s1.as_str());
    let (st, body) = changes_raw(port, owner, &format!("since={CLAIM_POSITION}&limit=1"));
    assert_eq!(st, 200);
    assert_eq!(entry_ats(&json(&body)), vec![H1_PUBLISH_AT], "the owner too: the draft's writes are the system's");

    // Reads and rejected writes are not in the feed: issue both, then
    // assert the feed holds exactly the five committed writes. The read is
    // the owner's — the seeded document is a private draft.
    let v = op(
        port,
        Some(&s1),
        &format!(
            r#"{{"op":"retrieve_v","specs":[{{"doc":"{doc}","span":{{"start":"1.1","width":"0.2"}}}}]}}"#
        ),
    );
    expect_resp(&v, "delivery");
    let v = op(
        port,
        None,
        &format!(
            r#"{{"op":"insert","doc":"{doc}","at":{{"subspace":"1","ordinal":"3"}},"values":["x"]}}"#
        ),
    );
    assert_eq!(expect_resp(&v, "rejected")["code"].as_str(), Some("unauthenticated"));

    // ── the full seeded feed: ops, docs, ordering, testimony ──
    let b = CLAIMED_HEAD;
    let (st, body) = changes_raw(port, owner, &format!("since={b}"));
    assert_eq!(st, 200);
    let v = json(&body);
    assert_eq!(entry_ats(&v), SEEDED_ATS.to_vec());
    let entries = v["changes"].as_array().expect("changes");
    assert_eq!(entries[0]["op"].as_str(), Some("delegate"));
    assert_eq!(entries[0]["docs"], serde_json::json!([]), "delegate names no doc");
    assert_eq!(
        entries[1]["docs"],
        serde_json::json!(["1.0.2.0.1", "1.0.2.0.2"]),
        "the account's first mint names its home, then the mailbox its commit created"
    );
    assert_eq!(entries[4]["op"].as_str(), Some("make_link"));
    assert_eq!(
        entries[4]["docs"],
        serde_json::json!([doc]),
        "a link write names its home doc"
    );
    // The wire-v7 testimony (AUTH-6.15): every one of these was a
    // bare-session write, so every entry reads "bare" — never null.
    for e in entries {
        assert_eq!(e["key"].as_str(), Some("bare"), "bare-session testimony: {e}");
    }
    let times: Vec<u64> =
        entries.iter().map(|e| e["time"].as_u64().expect("live entries carry times")).collect();
    assert!(times.windows(2).all(|w| w[0] <= w[1]), "times monotone in position: {times:?}");
    assert_eq!(v["last"].as_u64(), Some(b + 11));
    assert_eq!(v["more"], Value::Bool(false));
    // …and the whole page against wire.md's own 'feed' example, which is the
    // first thing a client author reads.
    matches_doc(&v, "feed");

    // Determinism: the same question answers byte-identically — per class.
    let (_, again) = changes_raw(port, owner, &format!("since={b}"));
    assert_eq!(body, again, "same (since, limit) on the same journal must be byte-equal");

    // ── the GUEST's page over the same range (wire v7.8, PUB-6.44/6.45):
    //    the delegate (no doc) and the born-published home mint are shown,
    //    the home's row reduced to the home, the private mailbox beside it
    //    withheld; the private second document's mint, insert and make_link
    //    are MASKED — omitted, never present with nulled fields — and `last`
    //    is the last VISIBLE position. ──
    let (st, guest_body) = changes_raw(port, None, &format!("since={b}"));
    assert_eq!(st, 200);
    let g = json(&guest_body);
    assert_eq!(entry_ats(&g), vec![b + 2, b + 4], "the guest sees the two published-world writes");
    let guest_entries = g["changes"].as_array().expect("changes");
    assert_eq!(guest_entries[0]["docs"], serde_json::json!([]), "delegate names no doc");
    assert_eq!(
        guest_entries[1]["docs"],
        serde_json::json!(["1.0.2.0.1"]),
        "the home, published, its private mailbox withheld"
    );
    assert_eq!((g["last"].as_u64(), g["more"].as_bool()), (Some(b + 4), Some(false)));
    let (_, guest_again) = changes_raw(port, None, &format!("since={b}"));
    assert_eq!(guest_body, guest_again, "the guest's page is byte-equal across repeats");
    matches_doc(&g, "feed_guest");
    // Paging over the guest's VISIBLE stream (PUB-6.44): a page of one is
    // never short of its limit before the head, `more` counts visible
    // entries alone, and `last` is a visible position or the fence.
    let v = changes_ok(port, None, &format!("since={b}&limit=1"));
    assert_eq!(entry_ats(&v), vec![b + 2]);
    assert_eq!((v["last"].as_u64(), v["more"].as_bool()), (Some(b + 2), Some(true)));
    let v = changes_ok(port, None, &format!("since={}&limit=1", b + 2));
    assert_eq!(entry_ats(&v), vec![b + 4]);
    assert_eq!(
        (v["last"].as_u64(), v["more"].as_bool()),
        (Some(b + 4), Some(false)),
        "the masked run past the home mint is not `more`"
    );
    let v = changes_ok(port, None, &format!("since={}", b + 4));
    assert_eq!(entry_ats(&v), Vec::<u64>::new(), "the whole tail is masked for the guest");
    assert_eq!((v["last"].as_u64(), v["more"].as_bool()), (Some(b + 4), Some(false)));

    // ── paging (the owner's) ──
    let v = changes_ok(port, owner, &format!("since={b}&limit=2"));
    assert_eq!(entry_ats(&v), vec![b + 2, b + 4]);
    assert_eq!((v["last"].as_u64(), v["more"].as_bool()), (Some(b + 4), Some(true)));
    matches_doc(&v, "feed_page");
    let v = changes_ok(port, owner, &format!("since={}&limit=2", b + 4));
    assert_eq!(entry_ats(&v), vec![b + 5, b + 8]);
    assert_eq!((v["last"].as_u64(), v["more"].as_bool()), (Some(b + 8), Some(true)));
    let v = changes_ok(port, owner, &format!("since={}&limit=2", b + 8));
    assert_eq!(entry_ats(&v), vec![b + 11]);
    assert_eq!((v["last"].as_u64(), v["more"].as_bool()), (Some(b + 11), Some(false)));

    // `since` is a fence, not a position: an interior number pages cleanly.
    let v = changes_ok(port, owner, &format!("since={}", b + 6));
    assert_eq!(entry_ats(&v), vec![b + 8, b + 11]);

    // since ≥ head: empty, `last` echoes `since`.
    let v = changes_ok(port, owner, &format!("since={}", b + 11));
    assert_eq!(entry_ats(&v), Vec::<u64>::new());
    assert_eq!((v["last"].as_u64(), v["more"].as_bool()), (Some(b + 11), Some(false)));
    let v = changes_ok(port, owner, "since=999");
    assert_eq!(entry_ats(&v), Vec::<u64>::new());
    assert_eq!(v["last"].as_u64(), Some(999));

    // head_time now reports the newest recorded commit's time.
    let (st, body) = get(port, "/health");
    assert_eq!(st, 200);
    assert_eq!(json(&body)["head_time"].as_u64(), Some(*times.last().expect("four times")));

    // ── malformed queries: refused, never guessed ──
    for bad in [
        "",
        "limit=2",
        "since=abc",
        "since=0&limit=0",
        "since=0&limit=4097",
        "since=0&since=1",
        "since=0&frobnicate=1",
        "since=0&under=",
        "since=0&under=1..2",
        "since=0&under=abc",
        "since=0&drafts=yes",
        "since=0&drafts=true&drafts=false",
    ] {
        let path = if bad.is_empty() { "/changes".to_string() } else { format!("/changes?{bad}") };
        let (st, body) = http(port, "GET", &path, None, b"");
        assert_eq!(st, 400, "'{bad}' must be refused: {}", String::from_utf8_lossy(&body));
        assert_eq!(json(&body)["error"].as_str(), Some("malformed_changes"), "'{bad}'");
    }

    // An idempotent retry re-acks the original commit and records nothing
    // new: the feed gains exactly one entry for the pair.
    let frame = format!(
        r#"{{"op":"insert","doc":"{doc}","id":"dup-1","at":{{"subspace":"1","ordinal":"3"}},"values":["x"]}}"#
    );
    let first = op(port, Some(&s1), &frame);
    let at5 = acked_at(&first);
    let second = op(port, Some(&s1), &frame);
    assert_eq!(acked_at(&second), at5, "the retry re-acks the original commit");
    let v = changes_ok(port, owner, "since=0");
    let mut with_retry = all_ats();
    with_retry.push(at5);
    assert_eq!(entry_ats(&v), with_retry, "one entry per commit, retries excluded");

    sd.shutdown();
}

/// The `limit` range is exactly `1..=4096` (wire.md §The change feed) —
/// both ends of the comparison, in and out. The maximum itself must be
/// ACCEPTED, which nothing watched: a `>` quietly become `>=` refuses the
/// very page size the document invites a client to ask for.
#[test]
fn the_changes_limit_range_is_exactly_one_through_the_maximum() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    seed_flow(port);
    let s1 = open_session(port, 1);
    let total = all_ats().len(); // the ceremony's five commits, H.1's publish, the seeded five

    for limit in [1usize, 2, 4095, 4096] {
        let (st, body) = changes_raw(port, Some(&s1), &format!("since=0&limit={limit}"));
        assert_eq!(st, 200, "limit={limit} is in range: {}", String::from_utf8_lossy(&body));
        assert_eq!(
            entry_ats(&json(&body)).len(),
            limit.min(total),
            "limit={limit} caps the page at min(limit, the committed writes)"
        );
    }
    for limit in ["0", "4097", "18446744073709551616"] {
        let (st, body) = changes_raw(port, Some(&s1), &format!("since=0&limit={limit}"));
        assert_eq!(st, 400, "limit={limit} is out of range: refused, never clamped");
        assert_eq!(json(&body)["error"].as_str(), Some("malformed_changes"), "limit={limit}");
    }

    sd.shutdown();
}

/// THE PAGE BYTE BUDGET (SO-I9 — nobody's request does unbounded work; round
/// 7's bu7-2 = reg-H1; P29): a page whose entries would marshal past
/// `MAX_CHANGES_PAGE_BYTES` (2 MiB: 256 rows × 8 KiB) is REFUSED whole —
/// 400 `malformed_changes`, the face carrying `budget` and `fits`, the
/// largest `limit` whose page from that `since` fits — never served short
/// (PUB-6.44). Over three hundred attested grants, each row ~6.9 KB of
/// `attest` hex under tag 1: the maximal `limit` is refused, `limit=fits` is
/// served whole with `more`, one past it is refused again, and the DEFAULT
/// page of attested rows is served whole. The determinism-per-class test
/// beside it is unmoved: a page under the budget is the page it was.
#[test]
fn a_page_past_the_byte_budget_is_refused_whole_and_one_within_it_is_served_whole() {
    const BUDGET: u64 = 256 * 8 * 1024;
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let grant = typed_link_frame(CLAIMANT_DOC1, &[CLAIMANT_ACCOUNT], &[], T_GRANT);
    for _ in 0..320 {
        expect_resp(&op(port, Some(&signed), &grant), "ack_addr");
    }
    // The pages are read from the seeded board's head: the registry seed's
    // ninety-odd small rows below it would widen `fits` past the figure the
    // attested rows alone give.
    let since = format!("since={SEED_HEAD}");
    let (st, body) = changes_raw(port, None, &format!("{since}&limit=4096"));
    assert_eq!(st, 400, "the maximal page of attested rows passes the budget: {}", text(&body));
    let face = json(&body);
    assert_eq!(face["error"].as_str(), Some("malformed_changes"), "{face}");
    assert_eq!(face["budget"].as_u64(), Some(BUDGET), "the face names the budget: {face}");
    let fits = face["fits"].as_u64().expect("the face names the largest limit that fits");
    assert!((256..320).contains(&fits), "~300 rows of ~6.9 KB fit 2 MiB: {fits}");
    assert!(face["detail"].as_str().is_some_and(|d| d.contains(&BUDGET.to_string()) && d.contains(&fits.to_string())), "{face}");

    let v = changes_ok(port, None, &format!("{since}&limit={fits}"));
    assert_eq!(entry_ats(&v).len() as u64, fits, "limit=fits: the page served whole");
    assert_eq!(v["more"].as_bool(), Some(true), "…with more past it");
    let (st, body) = changes_raw(port, None, &format!("{since}&limit={}", fits + 1));
    assert_eq!(st, 400, "one row more passes the budget: {}", text(&body));
    assert_eq!(json(&body)["fits"].as_u64(), Some(fits), "the same answer");
    let v = changes_ok(port, None, &since);
    assert_eq!(entry_ats(&v).len(), 256, "the default page of attested rows is served whole");
    sd.shutdown();
}

/// The `under` tumbler's two wire caps and the `since` fence's top, both
/// ends each. A query string's tumbler goes through the codec's own bounded
/// parse, the door a frame's tumbler meets, and that door is the only thing
/// between this route and an unbounded `Tumbler` — one the `under=` merge
/// branch clones per range call. The AT-CAP rows are the load-bearing half:
/// a `>` quietly become `>=` refuses a prefix the substrate can legitimately
/// name, and the refusal list beside them only ever tested the grammar.
///
/// It is also the one wire assertion that the query and the frame share that
/// door: nothing else here would notice the route growing a second grammar
/// or a second budget of its own.
#[test]
fn the_changes_query_meets_its_tumbler_caps_and_its_fence_at_both_ends() {
    /// `codec::MAX_TUMBLER_COMPONENTS`, restated: the constant is private
    /// to the module that spends it, so moving it must be a visible
    /// decision here.
    const UNDER_COMPONENT_CAP: usize = 256;
    /// `codec::MAX_NAT_DIGITS`, restated for the same reason.
    const UNDER_DIGIT_CAP: usize = 4096;

    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    seed_flow(port);

    // An admitted prefix at either cap names no document this board holds —
    // every one is `1.0.N.0.M` — so the page is empty and `last` echoes the
    // fence. What is asserted is the ADMISSION: the query reached the feed.
    let admitted = |under: String, what: &str| {
        let v = changes_ok(port, None, &format!("since=0&under={under}"));
        assert_eq!(entry_ats(&v), Vec::<u64>::new(), "{what}: names no document of this board");
        assert_eq!((v["last"].as_u64(), v["more"].as_bool()), (Some(0), Some(false)), "{what}");
    };
    let refused = |under: String, what: &str| {
        let (st, body) = changes_raw(port, None, &format!("since=0&under={under}"));
        assert_eq!(st, 400, "{what}: {}", text(&body));
        assert_eq!(json(&body)["error"].as_str(), Some("malformed_changes"), "{what}");
    };

    admitted(vec!["1"; UNDER_COMPONENT_CAP].join("."), "a tumbler at the depth cap");
    refused(vec!["1"; UNDER_COMPONENT_CAP + 1].join("."), "one component past the depth cap");
    admitted(format!("1.{}", "9".repeat(UNDER_DIGIT_CAP)), "a component at the digit cap");
    refused(format!("1.{}", "9".repeat(UNDER_DIGIT_CAP + 1)), "one digit past the digit cap");

    // The fence's top: `since` is a fence and not a position, so any number
    // works — and `u64::MAX` is the one value for which the feed cannot form
    // `since + 1`. Unguarded it panics in a debug build and, in release,
    // wraps to the start of the feed and serves the whole history to a
    // caller who asked for nothing past the top.
    let v = changes_ok(port, None, &format!("since={}", u64::MAX));
    assert_eq!(entry_ats(&v), Vec::<u64>::new(), "the top of the range is above every position");
    assert_eq!(
        (v["last"].as_u64(), v["more"].as_bool()),
        (Some(u64::MAX), Some(false)),
        "…and the fence is echoed, never wrapped to the start of the feed"
    );

    sd.shutdown();
}

/// The committed head, from the daemon's own `/health`.
fn head(port: u16) -> u64 {
    let (st, body) = get(port, "/health");
    assert_eq!(st, 200, "/health: {}", String::from_utf8_lossy(&body));
    json(&body)["log_position"].as_u64().expect("log_position")
}

/// `/health`'s `writes.halted` (wire.md §The other endpoints): whether the
/// daemon refuses every write until a restart.
fn writes_halted(port: u16) -> bool {
    let (st, body) = get(port, "/health");
    assert_eq!(st, 200, "/health: {}", String::from_utf8_lossy(&body));
    json(&body)["writes"]["halted"].as_bool().expect("writes.halted")
}

/// One write, its ack, and exactly the one feed entry it produced — the
/// page is taken from the head as it stood before the write, so nothing
/// earlier can be mistaken for this write's entry. Read as the WRITER
/// (`token`), whose own drafts the entry may name. Posted through [`op`],
/// which attaches the suite's `attest` where the token names a signer.
fn feed_entry(port: u16, token: &str, what: &str, frame: &str) -> (Value, Value) {
    let before = head(port);
    let ack = op(port, Some(token), frame);
    assert!(ack["at"].is_u64(), "{what} must commit: {ack}");
    (ack, one_entry_since(port, token, what, before))
}

/// [`feed_entry`] with the frame posted AS WRITTEN — no `attest` attached
/// beyond what the caller composed — so a cell can hold the request's own
/// `attest` bytes beside the row, or present none on purpose.
fn feed_entry_as_written(port: u16, token: &str, what: &str, frame: &str) -> (Value, Value) {
    let before = head(port);
    let ack = op_as_written(port, Some(token), frame);
    assert!(ack["at"].is_u64(), "{what} must commit: {ack}");
    (ack, one_entry_since(port, token, what, before))
}

fn one_entry_since(port: u16, token: &str, what: &str, before: u64) -> Value {
    let page = changes_ok(port, Some(token), &format!("since={before}"));
    let entries = page["changes"].as_array().expect("changes");
    assert_eq!(entries.len(), 1, "{what}: one write, one entry: {page}");
    entries[0].clone()
}

/// The seven op terms a row may carry, by name.
const TERMS: [&str; 7] = ["new_prefix", "new_id", "link", "placed", "base_extent", "base", "merge"];

/// Returns the terms an op's row carries (wire.md §The change feed).
///
/// Every other term is absent on its row — `emit`, `assert_sup` and
/// `edit_link` mint links too and carry none (r6-2a and link-sets sweep 5
/// S3 name `make_link` alone); a `set_arrangement` row carries its pair
/// always, each `null` where the frame named none (skep #764).
fn terms_of(op: &str) -> &'static [&'static str] {
    match op {
        "delegate" => &["new_prefix", "new_id"],
        "make_link" => &["link"],
        "publish" => &["placed", "base_extent", "base"],
        "set_arrangement" => &["base", "merge"],
        _ => &[],
    }
}

/// Every member named is ABSENT from the entry — not null, not anything.
fn assert_absent(entry: &Value, members: &[&str], what: &str) {
    for m in members {
        assert!(entry.get(m).is_none(), "{what}: `{m}` must be absent: {entry}");
    }
}

/// The row carries exactly the terms its op carries, and none other.
fn assert_terms_by_op(entry: &Value, what: &str) {
    let op = entry["op"].as_str().unwrap_or_else(|| panic!("{what}: a recorded op: {entry}"));
    for m in TERMS {
        let carried = terms_of(op).contains(&m);
        assert_eq!(
            entry.get(m).is_some(),
            carried,
            "{what}: a {op} row {} `{m}`: {entry}",
            if carried { "carries" } else { "does not carry" }
        );
    }
}

/// The write's TESTIMONY (AUTH-4.48, wire v7) — the wire's `key` field —
/// names the key that established the committing session, and since
/// wire v7.11 (D12) is served ONLY where the entry carries no signature:
/// a row whose entry FILLED ITS MARKER carries `attest` — the request's
/// own member, byte for byte — and no `key`; a signed-session write that
/// presented no `attest` (an op outside the checked set) still carries the
/// key; a bare write carries `"bare"`. All three pinned here, and apart.
///
/// `"bare"` is the load-bearing one: it is a positive claim that nobody
/// signed, not a null a reader can distrust, and the sidecar never
/// re-derives an entry it holds — so a signed write recorded under it is
/// permanently misattributed with nothing to notice. The fingerprint is
/// read out of `key_set`, tying the entry to what the wire itself
/// publishes about that key rather than to a value this test computes.
#[test]
fn the_testimony_names_the_key_that_signed_the_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();

    // The ceremony enrolls two keys: the anchor, and the device key every
    // signed session here is opened with.
    let v = op(port, None, &format!(r#"{{"op":"key_set","account":"{CLAIMANT_ACCOUNT}"}}"#));
    let device_fp = v["enrolled"]
        .as_array()
        .expect("enrolled")
        .iter()
        .find(|e| e["anchor"] == Value::Bool(false))
        .and_then(|e| e["fingerprint"].as_str())
        .expect("the ceremony enrolls one non-anchor device key")
        .to_string();

    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    // A write that FILLS ITS MARKER: a grant link into the published home
    // — publish class, the checked set — composed and signed by the suite's
    // signer, posted as composed so the request's `attest` is in hand.
    let frame = typed_link_frame(CLAIMANT_DOC1, &[CLAIMANT_ACCOUNT], &[], T_GRANT);
    let sent = attach_attest(port, &signed, &frame);
    let sent: Value = serde_json::from_str(&sent).expect("the composed frame is JSON");
    assert!(sent["attest"].is_object(), "the suite's signer attached an attest: {sent}");
    let (ack, entry) = feed_entry_as_written(port, &signed, "a marker-signed write", &sent.to_string());
    assert!(
        entry.get("key").is_none(),
        "a signed entry has one authority for its hand, its own signature — no `key`: {entry}"
    );
    assert_eq!(
        entry["attest"], sent["attest"],
        "the row's attest is the request's own — alg token and sig hex, byte-equal: {entry}"
    );
    assert_eq!(entry["link"].as_str(), Some(acked_addr(&ack).as_str()), "the minted link: {entry}");
    let slot = sd.daemon().attestation_at(Seq(acked_at(&ack))).expect("a boundary").expect("filled");
    assert_eq!(
        entry["attest"]["sig"].as_str().map(str::to_string),
        Some(hex(slot.sig())),
        "…and the marker's own bytes, which the store mirrors"
    );

    // A signed-session write that PRESENTED NO `attest` — a draft mint,
    // outside the checked set, so no signature exists for it: the key is
    // served, the fingerprint of the session's establishing key.
    let (_, entry) = feed_entry_as_written(
        port,
        &signed,
        "a signed-session write with no attest",
        &format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}"}}"#),
    );
    assert_eq!(
        entry["key"].as_str(),
        Some(device_fp.as_str()),
        "an unsigned entry from a signed session testifies the establishing key's fingerprint: {entry}"
    );
    assert_absent(&entry, &["attest"], "no marker, no attest");

    // The bare arm beside it, from the SAME principal on the same account
    // — so the two entries differ in their testimony and nothing else a
    // reader could attribute by, which is what makes the field worth
    // reading. A draft mint, since the publish gate is the bare session's
    // wall at the published home.
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let (_, entry) = feed_entry(
        port,
        &bare,
        "a bare write",
        &format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}"}}"#),
    );
    assert_eq!(entry["key"].as_str(), Some("bare"), "a bare bind testifies bare: {entry}");
    assert_absent(&entry, &["attest"], "a bare write");

    sd.shutdown();
}

/// wire.md §The change feed fixes `docs` as a table: the target doc for
/// arrangement writes; a link write's HOME (`edit_link` both its homes,
/// successor's first); the MINTED document for create/fork/version and a
/// well-known creation, `create_well_known_document` — an account's first
/// create naming the mailbox its commit created after the home; `[]`
/// for `delegate` and `register_node`. Four of the fourteen rows were
/// watched, and `edit_link` — the one row with an order to get wrong — was
/// not: `docs` is the field a client dispatches on to decide what to
/// refresh, so a wrong or missing address is a pane that never updates,
/// with a well-formed feed and no error anywhere.
///
/// And since wire v7.11 the OP'S OWN TERMS, per kind: a `delegate` row's
/// minted pair, a `make_link` row's minted link address, a
/// `set_arrangement` row's `base` and `merge` — the request's, each null
/// where the frame names none, a landing into a plain draft carrying its
/// merge beside a null base — and NOTHING on any other row — `emit`'s among
/// them, which mints a link too and carries no `link` (r6-2a names
/// `make_link` alone). Every write here is a bare session's but one, so
/// every row but one carries `key: "bare"` and no `attest`. The one is
/// `register_node`, the registrar's alone (REG-2.1): the claimant's signed
/// session sends it, and its row carries the fingerprint of the key that
/// opened that session — and no `attest` either, the op having no entry
/// frame to sign.
#[test]
fn the_affected_docs_convention_holds_for_every_write_kind() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();

    // One account, so principal 1 owns every document below — which is what
    // `edit_link`'s both-homes gate needs, and what lets `version`/`fork`
    // mint into a known place.
    let boot = open_session(port, 0);
    let v = op(port, Some(&boot), r#"{"op":"next_account_prefix","parent":"1"}"#);
    let prefix = expect_resp(&v, "maybe_addr")["addr"].as_str().expect("prefix").to_string();
    let (ack, entry) = feed_entry(
        port,
        &boot,
        "delegate",
        &format!(r#"{{"op":"delegate","new_prefix":"{prefix}","new_id":1}}"#),
    );
    let account = acked_addr(&ack);
    assert_eq!(entry["docs"], serde_json::json!([]), "delegate names no doc");
    assert_eq!(
        entry["new_prefix"].as_str(),
        Some(account.as_str()),
        "the minted account address, the ack's: {entry}"
    );
    assert_eq!(entry["new_id"].as_u64(), Some(1), "the principal seated: {entry}");
    assert_terms_by_op(&entry, "delegate");
    assert_absent(&entry, &["attest"], "delegate");
    let s1 = open_session(port, 1);
    let create = || {
        let v = op(
            port,
            Some(&s1),
            &format!(r#"{{"op":"create_new_document","account":"{account}"}}"#),
        );
        acked_addr(&v)
    };
    // MINT-FIRST (RES-26): the first mint is the account's doc 1, born
    // published, where bare writes are gated by design — the rows below
    // write the later, private mints. Its row names the home, then the
    // mailbox its commit created.
    let (ack, entry) = feed_entry(
        port,
        &s1,
        "create_new_document (the account's first)",
        &format!(r#"{{"op":"create_new_document","account":"{account}"}}"#),
    );
    let mailbox = format!("{account}.0.{}", skep_namespace::MAILBOX_SLOT);
    assert_eq!(
        entry["docs"],
        serde_json::json!([acked_addr(&ack), mailbox]),
        "the account's first mint names its home, then the mailbox: {entry}"
    );
    assert_terms_by_op(&entry, "create_new_document");
    let doc_a = create();
    let doc_b = create();
    let v = op(
        port,
        Some(&s1),
        &format!(
            r#"{{"op":"insert","doc":"{doc_a}","at":{{"subspace":"1","ordinal":"1"}},"values":["abcdefgh"]}}"#
        ),
    );
    expect_resp(&v, "ack_addr");
    // Three ghost-typed links in doc_a, for the link-write rows.
    let mint_link = |n: u64| {
        let v = op(
            port,
            Some(&s1),
            &format!(
                r#"{{"op":"make_link","home":"{doc_a}","from":{{"addrs":[]}},"to":{{"addrs":[]}},"ty":{{"addrs":["{doc_a}.0.3.6.{n}"]}}}}"#
            ),
        );
        acked_addr(&v)
    };
    let (l1, l2, l3) = (mint_link(1), mint_link(2), mint_link(3));
    // A fourth, watched: the `make_link` row carries the minted link's
    // address, the ack's.
    let (ack, entry) = feed_entry(
        port,
        &s1,
        "make_link",
        &format!(
            r#"{{"op":"make_link","home":"{doc_a}","from":{{"addrs":[]}},"to":{{"addrs":[]}},"ty":{{"addrs":["{doc_a}.0.3.6.4"]}}}}"#
        ),
    );
    assert_eq!(entry["link"].as_str(), Some(acked_addr(&ack).as_str()), "the minted link: {entry}");
    assert_terms_by_op(&entry, "make_link");

    // (what, frame, expected docs) — one row per convention. Each row's
    // `docs` is stated here, not read from the daemon.
    let mut rows: Vec<(&str, String, Value)> = vec![
        (
            "delete",
            format!(
                r#"{{"op":"delete","doc":"{doc_a}","p":{{"subspace":"1","ordinal":"1"}},"width":"1"}}"#
            ),
            serde_json::json!([doc_a]),
        ),
        (
            // The DESTINATION, never the source.
            "copy",
            format!(
                r#"{{"op":"copy","doc":"{doc_b}","at":{{"subspace":"1","ordinal":"1"}},"specs":[{{"source":"{doc_a}","span":{{"start":"1.1","width":"0.2"}}}}]}}"#
            ),
            serde_json::json!([doc_b]),
        ),
        (
            // The write by identity: the DESTINATION, never an ispan's origin —
            // here doc_a's first address, which the delete row above
            // un-arranged, placed by identity into doc_b.
            "reinstate",
            format!(
                r#"{{"op":"reinstate","doc":"{doc_b}","at":{{"subspace":"1","ordinal":"1"}},"ispans":[{{"origin":"{doc_a}","i_start":"{doc_a}.0.1.1","width":"1"}}]}}"#
            ),
            serde_json::json!([doc_b]),
        ),
        (
            "rearrange",
            format!(
                r#"{{"op":"rearrange","doc":"{doc_a}","cuts":[{{"subspace":"1","ordinal":"1"}},{{"subspace":"1","ordinal":"2"}},{{"subspace":"1","ordinal":"3"}}]}}"#
            ),
            serde_json::json!([doc_a]),
        ),
        (
            // The whole arrangement set (skep #764): the draft, never an
            // ispan's origin — doc_a's second address placed by identity as
            // doc_b's whole arrangement; the frame names neither term, so
            // the row's two are null.
            "set_arrangement",
            set_arrangement_frame(&doc_b, 0, &[(&doc_a, &format!("{doc_a}.0.1.2"), 1)], None, None, None, None),
            serde_json::json!([doc_b]),
        ),
        (
            // A landing into the same plain draft: its head doc_a — on a
            // draft with no chain, asked its registration alone — and an
            // empty side list, no base; the board records nothing, and the
            // row carries the request's merge beside a null base (N4).
            "set_arrangement (a landing)",
            set_arrangement_frame(&doc_b, 0, &[(&doc_a, &format!("{doc_a}.0.1.2"), 1)], Some((&doc_a, 0)), None, Some(&[]), None),
            serde_json::json!([doc_b]),
        ),
        (
            "register_node",
            r#"{"op":"register_node","addr":"1.9001"}"#.to_string(),
            serde_json::json!([]),
        ),
        (
            "emit",
            format!(
                r#"{{"op":"emit","home":"{doc_a}","ty":[{{"start":"1.1.0.1.0.1.0.1.3","width":"0.0.0.0.0.0.0.0.1"}}],"from":"{doc_a}.0.3.9.1","to":[]}}"#
            ),
            serde_json::json!([doc_a]),
        ),
        (
            "nullify",
            format!(r#"{{"op":"nullify","home":"{doc_a}","target":"{l3}"}}"#),
            serde_json::json!([doc_a]),
        ),
        (
            "assert_sup",
            format!(r#"{{"op":"assert_sup","home":"{doc_a}","old":"{l1}","new":"{l2}"}}"#),
            serde_json::json!([doc_a]),
        ),
        (
            // Both homes, successor's (d_s) FIRST — the one row where the
            // order can be reversed and still compile.
            "edit_link (two homes)",
            format!(
                r#"{{"op":"edit_link","original":"{l1}","d_s":"{doc_b}","d_a":"{doc_a}","successor":{{"from":[],"to":[],"ty":{{"addrs":["{doc_b}.0.3.6.1"]}}}}}}"#
            ),
            serde_json::json!([doc_b, doc_a]),
        ),
        (
            // One home named twice is one document: the dedup write_meta
            // performs when d_a == d_s.
            "edit_link (one home)",
            format!(
                r#"{{"op":"edit_link","original":"{l2}","d_s":"{doc_a}","d_a":"{doc_a}","successor":{{"from":[],"to":[],"ty":{{"addrs":["{doc_a}.0.3.6.2"]}}}}}}"#
            ),
            serde_json::json!([doc_a]),
        ),
    ];
    // The three minting rows name a document known only from the ack, so
    // their expectation is built from it rather than stated up front. The
    // version is the CROSS-OWNER arm — a private copy of the claimant's
    // published home, minted into principal 1's own account — since a
    // version of one's own draft is versionless (PUB-2.9, the store's
    // `private_source_versionless`; `tests/it/version_chain.rs`). The
    // well-known creation is the claimant's bio, from its signed session:
    // every call at slot 2 on an account holding its home finds the mailbox
    // standing and records no row.
    let minting = [
        ("version", format!(r#"{{"op":"version","d_src":"{CLAIMANT_DOC1}","published":false}}"#)),
        ("fork", r#"{"op":"fork"}"#.to_string()),
        (
            "create_well_known_document",
            format!(
                r#"{{"op":"create_well_known_document","account":"{CLAIMANT_ACCOUNT}","slot":{}}}"#,
                skep_namespace::BIO_SLOT
            ),
        ),
    ];

    fn op_of(what: &str) -> &str {
        what.split_whitespace().next().expect("row names its op")
    }
    // The registrar's session, for the one row a bare session is refused:
    // the claimant's, signed by the ceremony's device key, whose fingerprint
    // is read off `key_set` as the wire publishes it.
    let registrar = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let v = op(port, None, &format!(r#"{{"op":"key_set","account":"{CLAIMANT_ACCOUNT}"}}"#));
    let registrar_key = v["enrolled"]
        .as_array()
        .expect("enrolled")
        .iter()
        .find(|e| e["anchor"] == Value::Bool(false))
        .and_then(|e| e["fingerprint"].as_str())
        .expect("the ceremony enrolls one non-anchor device key")
        .to_string();
    for (what, frame, docs) in rows.drain(..) {
        let (writer, key) = match what {
            "register_node" => (registrar.as_str(), registrar_key.as_str()),
            _ => (s1.as_str(), "bare"),
        };
        let (_, entry) = feed_entry(port, writer, what, &frame);
        assert_eq!(entry["op"].as_str(), Some(op_of(what)), "{what}: the entry's op kind");
        assert_eq!(entry["docs"], docs, "{what}: the affected-docs convention");
        // The terms: `emit` and `assert_sup` mint a link and carry no
        // `link`, `nullify` deposits a record and carries none; a
        // `set_arrangement` carries its pair — both null where the frame
        // names neither, and on a landing the request's merge beside a
        // null base.
        assert_terms_by_op(&entry, what);
        if what == "set_arrangement" {
            assert!(entry["base"].is_null() && entry["merge"].is_null(), "{what}: the frame names neither, both null: {entry}");
        }
        if what == "set_arrangement (a landing)" {
            assert!(entry["base"].is_null(), "{what}: no base named: {entry}");
            assert_eq!(entry["merge"], serde_json::json!({"head": doc_a, "sides": []}), "{what}: the request's merge: {entry}");
        }
        assert_eq!(entry["key"].as_str(), Some(key), "{what}: the writing session's testimony");
        assert_absent(&entry, &["attest"], what);
    }
    for (what, frame) in minting {
        let writer = match what {
            "create_well_known_document" => registrar.as_str(),
            _ => s1.as_str(),
        };
        let (ack, entry) = feed_entry(port, writer, what, &frame);
        let minted = ack["addr"].as_str().expect("a minting write acks its address");
        assert_eq!(entry["op"].as_str(), Some(what), "{what}: the entry's op kind");
        assert_eq!(
            entry["docs"],
            serde_json::json!([minted]),
            "{what}: names the document it minted, which is knowable only from the ack"
        );
        assert_terms_by_op(&entry, what);
    }

    sd.shutdown();
}

/// Checks that a home's row names the mailbox to its holder and keeps its
/// `attest` for a guest (THE EXEMPTION; wire.md §The change feed).
///
/// A keyed account's first mint, from its own signed session, carries the
/// entry signature over its parent account and an empty body, and its commit
/// creates the account's mailbox beside the home. The holder's page serves
/// the row whole — `docs` the home, then the mailbox — with its `attest`,
/// the marker's blob, and no testimony; a guest's and a stranger's pages
/// serve the same row reduced to the home, carrying the same `attest`, which
/// verifies under the holder's key over the frame a reader composes from the
/// home alone — the parent account by `effective_owner`, the empty body
/// under the op's token, `H.1`'s pair; and the holder's `drafts=true` page
/// carries the row, the mailbox being a draft it reads.
#[test]
fn the_home_row_names_the_mailbox_to_its_holder_and_keeps_its_attest_for_a_guest() {
    use skep_identity::{entry_body_empty, entry_frame, ContentFreeOp, DocTerm, ALG_MLDSA65_ED25519};

    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let registrar = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let stranger = seat_stranger(port, 931);
    let key = distinct_key(77);
    let (account, _) = bootstrap_delegate(port, 77);
    let holder = hire(port, &registrar, CLAIMANT_DOC1, &account, 77, &key);
    let before = head(port);
    // A flagless first mint from a signed session: publish-class, so the
    // suite's `op` attaches the holder's `attest`.
    let ack = op(port, Some(&holder), &format!(r#"{{"op":"create_new_document","account":"{account}"}}"#));
    let home = acked_addr(&ack);
    let at = acked_at(&ack);
    let mailbox = format!("{account}.0.{}", skep_namespace::MAILBOX_SLOT);
    let row_of = |token: Option<&str>, narrowing: &str| -> Value {
        let page = changes_ok(port, token, &format!("since={before}{narrowing}"));
        page["changes"]
            .as_array()
            .expect("changes")
            .iter()
            .find(|row| row["at"].as_u64() == Some(at))
            .cloned()
            .unwrap_or_else(|| panic!("the page carries the home's row: {page}"))
    };
    let whole = row_of(Some(&holder), "");
    assert_eq!(whole["op"].as_str(), Some("create_new_document"), "{whole}");
    assert_eq!(whole["docs"], serde_json::json!([home, mailbox]), "the holder: the home, then the mailbox: {whole}");
    assert!(whole.get("key").is_none(), "a signed row carries no testimony: {whole}");
    let slot = sd.daemon().attestation_at(Seq(at)).expect("the journal").expect("the home's commit is attested");
    assert_eq!(whole["attest"]["sig"].as_str(), Some(hex(slot.sig()).as_str()), "the row's attest is the marker's blob: {whole}");
    // The frame a reader composes from the home alone.
    let (parent, _) = effective_owner(port, None, &home).expect("the home's owner");
    let parent = skep_resolve::parse_address(&parent).expect("an account's address");
    let board = board_term(port).expect("H.1");
    let frame = entry_frame(
        ALG_MLDSA65_ED25519,
        board,
        &parent,
        DocTerm::One(&parent),
        &entry_body_empty(ContentFreeOp::CreateNewDocument),
    );
    assert!(
        skep_signature::verify(FIXTURE_TAG, &public_key_of(&key), &frame, slot.sig()).is_ok(),
        "the attest verifies over the frame composed from the home"
    );
    for (who, token) in [("a guest", None), ("a stranger", Some(stranger.session.as_str()))] {
        let reduced = row_of(token, "");
        assert_eq!(reduced["docs"], serde_json::json!([home]), "{who}: reduced to the home: {reduced}");
        assert_eq!(reduced["attest"], whole["attest"], "{who}: the row keeps its attest: {reduced}");
    }
    let drafts = row_of(Some(&holder), "&drafts=true");
    assert_eq!(drafts["docs"], whole["docs"], "the holder's drafts=true page carries the row: {drafts}");
    sd.shutdown();
}

/// The seeded feed as its OWNER, principal 1 — a fresh session per daemon
/// life (tokens are uptime-scoped; the class is the principal's).
fn owner_changes(port: u16, query: &str) -> (u16, Vec<u8>) {
    let s1 = open_session(port, 1);
    changes_raw(port, Some(&s1), query)
}

#[test]
fn sidecar_survives_restart_truncates_torn_tail_and_bares_lost_records() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sidecar_path = dir.path().join("commits.log");

    let before: Vec<u8>;
    {
        let sd = spawn(dir.path());
        let port = sd.port();
        seed_flow(port);
        let (st, body) = owner_changes(port, "since=0");
        assert_eq!(st, 200);
        before = body;
        sd.shutdown();
    }

    // ── restart: the feed is byte-identical (times included — persisted) ──
    {
        let sd = spawn(dir.path());
        let port = sd.port();
        let (st, body) = owner_changes(port, "since=0");
        assert_eq!(st, 200);
        assert_eq!(body, before, "/changes drifted across a clean restart");
        sd.shutdown();
    }

    // ── torn tail: a partial trailing record is truncated at open; the
    //    daemon comes up and the feed is unchanged. (The fragment's number
    //    must not prefix any REAL record's `{"at":N,` — every committed
    //    position here is ≤ `SEEDED_ATS[4]`.) THE CUT IS SAID
    //    (`operations.md` §1.1 row 9): once, under `failure:`, with the
    //    last trusted position — the head, every position recorded — the
    //    bytes, and this file's case, the cut part re-derived as bare
    //    entries. A DERIVED file torn beside it — `feed-index.log` cut
    //    through its fence line and into the head's own entry line — says
    //    its own case, the cut part re-derived, `{c}` the highest position
    //    its surviving lines reach, below the head; the open re-derives the
    //    head's entry. ──
    {
        use std::io::Write;
        let whole = std::fs::metadata(&sidecar_path).expect("metadata").len();
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&sidecar_path)
            .expect("append to commits.log");
        f.write_all(b"{\"at\":9999").expect("write the torn tail");
        drop(f);
        let index_path = dir.path().join("feed-index.log");
        let index_cut = tear_the_last_line(&index_path, 20);
        let sd = spawn(dir.path());
        let port = sd.port();
        let (st, body) = owner_changes(port, "since=0");
        assert_eq!(st, 200);
        assert_eq!(body, before, "a torn sidecar tail must not change the feed");
        let contents = std::fs::read_to_string(&sidecar_path).expect("read commits.log");
        assert!(!contents.contains("{\"at\":9999"), "the torn tail was truncated on open");
        let head = *all_ats().last().expect("the head");
        let said = sd.daemon().lines_said();
        let log_line = format!(
            "failure: commits.log: trust ends at position {head} (byte {whole} of {}); the 10 \
             bytes after it are cut; the cut part is re-derived as bare entries",
            whole + 10
        );
        assert_eq!(
            said.iter().filter(|l| l.as_str() == log_line).count(),
            1,
            "FINDING (row 9): commits.log's cut, once, with the last trusted position:\n{}",
            said.join("\n")
        );
        let (trusted, valid_end, len) = index_cut;
        let index_line = format!(
            "failure: feed-index.log: trust ends at position {trusted} (byte {valid_end} of \
             {len}); the {} bytes after it are cut; the cut part is re-derived",
            len - valid_end
        );
        assert_eq!(
            said.iter().filter(|l| l.as_str() == index_line).count(),
            1,
            "FINDING (row 9): the derived file's cut, once, re-derived:\n{}",
            said.join("\n")
        );
        assert_eq!(
            said.iter().filter(|l| l.contains("trust ends at")).count(),
            2,
            "no other file was cut:\n{}",
            said.join("\n")
        );
        assert!(trusted < head, "the tear reached the head's entry line: {trusted} < {head}");
        let positions = feed_files_positions(dir.path());
        assert_eq!(
            positions["feed-index.log"].0.iter().max(),
            Some(&head),
            "the cut part re-derived: the head's entry is back in the index file"
        );
        sd.shutdown();
    }

    // ── lost record: drop the last whole record (the make_link entry at
    //    `SEEDED_ATS[4]`). Reopen: the position is reconstructed as a BARE
    //    entry — the daemon reports null, never a wrong value — while
    //    earlier entries keep their recorded metadata verbatim. ──
    {
        let contents = std::fs::read_to_string(&sidecar_path).expect("read commits.log");
        let trimmed = &contents[..contents.len() - 1]; // drop the final \n
        let cut = trimmed.rfind('\n').map(|i| i + 1).unwrap_or(0);
        std::fs::write(&sidecar_path, &contents[..cut]).expect("drop the last record");

        let sd = spawn(dir.path());
        let port = sd.port();
        let s1 = open_session(port, 1);
        let v = changes_ok(port, Some(&s1), "since=0");
        assert_eq!(entry_ats(&v), all_ats());
        let entries = v["changes"].as_array().expect("changes");
        let (tail, kept) = entries.split_last().expect("a page of entries");
        assert!(
            tail["docs"].is_null() && tail["time"].is_null() && tail["key"].is_null(),
            "a lost record answers null in EVERY testimony field, `key` included: the \
             null is RESERVED for lost testimony, and `\"bare\"` is a positive claim \
             that this write was unsigned — one nobody made about it: {tail}"
        );
        // …while the op's own terms are THE JOURNAL'S (round 7's as7-F3): the
        // lost record was a `make_link`, and the one link the commit
        // deposited is the journal's own fact — served as `link`, equal to
        // the recorded row's, the op left null (a plain `make_link` and an
        // `emit` deposit one link alike) and the members no link write
        // carries absent, as on the recorded row. Nothing is invented.
        let old: Value = serde_json::from_slice(&before).expect("json");
        let recorded_tail = old["changes"].as_array().expect("changes").last().expect("the lost record");
        assert!(tail["op"].is_null(), "a plain make_link's op is not the journal's to name: {tail}");
        assert_eq!(tail["link"], recorded_tail["link"], "the bare row's `link` is the journal's: {tail}");
        for term in TERMS.iter().filter(|t| **t != "link") {
            assert!(tail.get(term).is_none(), "a bare link row carries no `{term}`: {tail}");
        }
        assert_absent(tail, &["attest"], "a bare row whose marker was empty");
        assert_eq!(
            kept,
            &old["changes"].as_array().expect("changes")[..kept.len()],
            "surviving records keep their metadata verbatim"
        );
        // The bare position CLASSIFIES FROM THE JOURNAL (PUB-6.45): it was
        // a make_link into principal 1's private draft, so the guest's page
        // omits it exactly as it omitted the recorded entry — a lost
        // sidecar never unmasks a draft write.
        let g = changes_ok(port, None, &format!("since={SEED_HEAD}"));
        assert_eq!(
            entry_ats(&g),
            [CEREMONY_ATS.as_slice(), &[H1_PUBLISH_AT], &SEEDED_ATS[..2]].concat(),
            "the guest sees the ceremony, H.1's publish and the two published-world writes, bare tail masked"
        );
        // The head's record is bare, so head_time honestly answers null.
        let (st, body) = get(port, "/health");
        assert_eq!(st, 200);
        assert!(json(&body)["head_time"].is_null());
        sd.shutdown();
    }
}

/// Cut `path` `short` bytes into its last line — a torn tail — answering
/// what the replay will say of it: the last trusted position (the highest
/// `at` or `covered` among the whole lines left), the trusted end and the
/// length after the tear.
fn tear_the_last_line(path: &Path, short: u64) -> (u64, u64, u64) {
    let bytes = std::fs::read(path).expect("read the file");
    let len = bytes.len() as u64 - short;
    let kept = &bytes[..len as usize];
    let valid_end = kept.iter().rposition(|&b| b == b'\n').map_or(0, |i| i as u64 + 1);
    let trusted = std::str::from_utf8(&kept[..valid_end as usize])
        .expect("utf-8")
        .lines()
        .map(|line| {
            let v: Value = serde_json::from_str(line).expect("a whole line is JSON");
            v.get("at").or_else(|| v.get("covered")).and_then(Value::as_u64).expect("a position")
        })
        .max()
        .expect("a whole line survives");
    let fh = std::fs::OpenOptions::new().write(true).open(path).expect("open");
    fh.set_len(len).expect("tear the tail");
    drop(fh);
    (trusted, valid_end, len)
}

/// Rewrite the `docs` of the LAST `n` document-naming lines of the feed
/// file at `path` as `["1.0"]` — a dotted decimal that is not an address
/// (T4 refuses a trailing zero), so each LINE still parses as a record and
/// only its names do not — answering the positions doctored, ascending.
fn doctor_the_last_named_docs(path: &Path, n: usize) -> Vec<u64> {
    let contents = std::fs::read_to_string(path).expect("read the file");
    let mut lines: Vec<String> = Vec::new();
    let mut doctored = Vec::new();
    for line in contents.lines().rev() {
        let mut v: Value = serde_json::from_str(line).expect("a feed line is JSON");
        let names = v.get("docs").and_then(Value::as_array).map_or(0, Vec::len);
        if doctored.len() < n && names > 0 {
            doctored.push(v["at"].as_u64().expect("a record carries its position"));
            v["docs"] = serde_json::json!(["1.0"]);
        }
        lines.push(serde_json::to_string(&v).expect("json"));
    }
    lines.reverse();
    doctored.reverse();
    std::fs::write(path, format!("{}\n", lines.join("\n"))).expect("rewrite");
    doctored
}

/// A RECORDED position carrying a MALFORMED document name answers as a BARE
/// one — op, docs, time and key all null — and its op, its time and the
/// FINGERPRINT of the key whose session committed it are not disclosed.
///
/// `commits.log` is a trust boundary: an operator's edit, or a build whose
/// address rendering differs, and its `docs` array replays as arbitrary
/// strings. Left recorded, a list none of whose names parse classifies the
/// position EMPTY — and an empty class is a `[]`-docs entry, which is never
/// masked, so the write is served to EVERY class carrying that testimony.
/// Demoted, it discloses its position alone, the residue a position the
/// journal cannot classify already carries.
///
/// The rewritten line keeps its `op`, `time` and `key` intact: what the
/// daemon refuses is a HALF-RECORDED position, exactly as `parse_line`
/// already refuses a line carrying some of those three and not the others.
///
/// THE LINE, ONCE PER OPEN WITH A COUNT (`operations.md` §1.1 row 11), BOTH
/// HALVES: THREE positions doctored in `commits.log` and the same three in
/// `feed-index.log`, the first open says `commits.log: 3 positions carry
/// malformed document names, the first at position {p}` once and the index
/// file's own once, under `failure:`, and nothing per position — the index's
/// naming what becomes of its three: `commits.log` demoted them, so none
/// answers from its testimony and all three stay unclassified; the second
/// open, the index gone, says `commits.log`'s once again and no index line.
#[test]
fn a_position_carrying_a_malformed_document_name_answers_bare() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sidecar_path = dir.path().join("commits.log");
    let index_path = dir.path().join("feed-index.log");
    {
        let sd = spawn(dir.path());
        seed_flow(sd.port());
        sd.shutdown();
    }

    // Make the LAST THREE document-naming records' docs MALFORMED — the
    // seeded writes into principal 1's PRIVATE draft (its mint, the insert,
    // the `make_link`), so the mask is what the demotion is protecting —
    // in the authority file and in the derived index alike.
    let doctored = doctor_the_last_named_docs(&sidecar_path, 3);
    assert_eq!(doctored, &SEEDED_ATS[2..], "the three writes into the private draft");
    assert_eq!(doctor_the_last_named_docs(&index_path, 3), doctored, "the index's same three");
    let first = doctored[0];

    let bare_to_owner_masked_from_guest = |port: u16, what: &str| {
        let s1 = open_session(port, 1);
        let v = changes_ok(port, Some(&s1), "since=0");
        assert_eq!(entry_ats(&v), all_ats(), "{what}: the owner still sees the positions");
        for at in &doctored {
            let entry = v["changes"]
                .as_array()
                .expect("changes")
                .iter()
                .find(|e| e["at"].as_u64() == Some(*at))
                .expect("the doctored position")
                .clone();
            assert!(
                entry["op"].is_null()
                    && entry["docs"].is_null()
                    && entry["time"].is_null()
                    && entry["key"].is_null(),
                "{what}: a position whose names this daemon cannot parse stands behind \
                 none of its testimony — not its op, not its time, and not the \
                 fingerprint of the key whose session committed it: {entry}"
            );
        }
        let g = changes_ok(port, None, "since=0");
        assert!(
            doctored.iter().all(|at| !entry_ats(&g).contains(at)),
            "{what}: and a draft write is not unmasked by testimony this daemon \
             cannot parse: {:?}",
            entry_ats(&g)
        );
    };
    let malformed_lines = |sd: &Skepd| -> Vec<String> {
        sd.daemon().lines_said().into_iter().filter(|l| l.contains("malformed")).collect()
    };
    let log_line = format!(
        "failure: commits.log: 3 positions carry malformed document names, the first at \
         position {first}; those positions serve as bare entries"
    );
    let index_line = format!(
        "failure: feed-index.log: 3 positions carry malformed document names, the first at \
         position {first}; 0 of them answer from commits.log's testimony, and 3 bare ones stay \
         unclassified, each shown to any class that reaches it"
    );

    // The derived index holds the same malformed names, and the demotion is
    // driven by the authority file regardless — so the entries render bare
    // while the bitmap, seeded from its own file, keeps the mask. Both
    // halves say their line, once, with the count.
    {
        let sd = spawn(dir.path());
        bare_to_owner_masked_from_guest(sd.port(), "with the derived index doctored too");
        assert_eq!(
            malformed_lines(&sd),
            [log_line.clone(), index_line.clone()],
            "FINDING (row 11): one line per file per open, with the count and the first:\n{}",
            sd.daemon().lines_said().join("\n")
        );
        sd.shutdown();
    }

    // And with the index gone, so no derived file rescues the class: the
    // positions classify from the JOURNAL (the bare path, PUB-6.45) and
    // still disclose none of their testimony. This is the leg where the
    // defect lives — a class none of whose names parse is EMPTY, and an
    // empty class is a `[]`-docs entry, which is never masked. The file is
    // re-read whole, so its line is said once more; the index has none.
    std::fs::remove_file(&index_path).expect("drop the derived index");
    {
        let sd = spawn(dir.path());
        bare_to_owner_masked_from_guest(sd.port(), "with the derived index gone");
        assert_eq!(
            malformed_lines(&sd),
            std::slice::from_ref(&log_line),
            "FINDING (row 11): the second open, the authority file alone:\n{}",
            sd.daemon().lines_said().join("\n")
        );
        sd.shutdown();
    }
}

/// A DERIVED index record whose `docs` array holds an element that is not a
/// string at all does not unmask the draft write it names.
///
/// The one loss a `docs` read must count against what the file CLAIMED and
/// not against what could be read out of it. An array of `[42]` claims one
/// name and yields none, so a read that drops the non-string BEFORE its
/// "did every name parse?" test sees zero against zero, agrees, and
/// classifies the position EMPTY — and an empty class is a `[]`-docs entry,
/// which is never masked, so the write reaches every class including the
/// guest. The same read one element longer is the same species one step
/// less visible: a list of `["<doc>", 42]` classifies by a SMALLER set than
/// the write touched, so an entry is masked against fewer documents than it
/// named.
///
/// `feed-masked.log` is deleted so the bitmap must be re-derived from that
/// classification, which is what makes the loss reach the wire: held over
/// from a previous open the bitmap decides the guest's page on its own
/// (`Inner::masked`'s card states that direction), and a short class would
/// sit behind it undisclosed until the next whole-file loss.
#[test]
fn a_derived_index_record_naming_a_non_string_does_not_unmask() {
    let dir = tempfile::tempdir().expect("tempdir");
    let index_path = dir.path().join("feed-index.log");
    {
        let sd = spawn(dir.path());
        seed_flow(sd.port());
        sd.shutdown();
    }

    // The seeded `make_link` into principal 1's PRIVATE draft — the one
    // position whose masking is what this read is protecting.
    let at = SEEDED_ATS[4];
    let contents = std::fs::read_to_string(&index_path).expect("read feed-index.log");
    let doctored: Vec<String> = contents
        .lines()
        .map(|line| {
            let mut v: Value = serde_json::from_str(line).expect("a derived line is JSON");
            if v.get("at").and_then(Value::as_u64) == Some(at) {
                assert!(
                    v.get("docs").and_then(Value::as_array).is_some_and(|d| !d.is_empty()),
                    "the doctored position must name a document: {v}"
                );
                v["docs"] = serde_json::json!([42]);
            }
            serde_json::to_string(&v).expect("json")
        })
        .collect();
    assert!(
        doctored.iter().any(|l| l.contains("42")),
        "the index must hold a record for the make_link into the draft"
    );
    std::fs::write(&index_path, format!("{}\n", doctored.join("\n"))).expect("rewrite");
    std::fs::remove_file(dir.path().join("feed-masked.log")).expect("drop the bitmap");

    let sd = spawn(dir.path());
    let port = sd.port();
    let g = changes_ok(port, None, "since=0");
    assert!(
        !entry_ats(&g).contains(&at),
        "a draft write is not unmasked by a derived record this daemon cannot read: {:?}",
        entry_ats(&g)
    );
    let s1 = open_session(port, 1);
    let v = changes_ok(port, Some(&s1), "since=0");
    assert_eq!(
        entry_ats(&v),
        all_ats(),
        "and the owner's page is whole: the class fell back to the authority file's names"
    );
    sd.shutdown();
}

/// A `min_since` fence describing a journal other than this one — an
/// operator restoring a data dir, or copying one whose journal was later
/// replaced by a shorter one, which is the case the entry clamp beside it
/// already defends against. It is discarded at open, exactly as an entry
/// above the head is.
///
/// Left standing, it makes `(min_since, head]` empty and the feed answers
/// `410` — with no `floor`, since none survives above the fence — for every
/// position this journal HAS, while `/op-at` serves those positions and
/// `/events` announces them. And it is PERMANENT: the file still carries
/// the number, so every restart reproduces it, on a daemon whose `/health`
/// reports `ok` throughout.
#[test]
fn a_fence_above_the_head_is_not_this_journals_and_is_discarded() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sidecar_path = dir.path().join("commits.log");

    let before: Vec<u8>;
    {
        let sd = spawn(dir.path());
        let port = sd.port();
        seed_flow(port);
        let (st, body) = owner_changes(port, "since=0");
        assert_eq!(st, 200);
        before = body;
        sd.shutdown();
    }

    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&sidecar_path)
            .expect("append to commits.log");
        f.write_all(b"{\"min_since\":999999}\n").expect("write the foreign fence");
    }

    let sd = spawn(dir.path());
    let port = sd.port();
    let (st, body) = owner_changes(port, "since=0");
    assert_eq!(
        st,
        200,
        "a fence past the head must not refuse the positions this journal holds: {}",
        text(&body)
    );
    assert_eq!(
        entry_ats(&json(&body)),
        all_ats(),
        "and the feed still enumerates every committed write"
    );
    // The metadata survives too: the walk re-covers only what is uncovered,
    // and the entries were never the foreign fence's to drop.
    assert_eq!(body, before, "/changes drifted under a fence that was not this journal's");

    // Not merely repaired in memory — the file no longer carries the number,
    // so a second restart cannot reintroduce it.
    let contents = std::fs::read_to_string(&sidecar_path).expect("read commits.log");
    assert!(
        !contents.contains("999999"),
        "the foreign fence must not survive the rewrite: {contents}"
    );
    sd.shutdown();

    let sd = spawn(dir.path());
    let (st, body) = owner_changes(sd.port(), "since=0");
    assert_eq!(st, 200, "and the second restart is clean too: {}", text(&body));
    assert_eq!(body, before);
    sd.shutdown();
}

/// A data dir written before the sidecar existed (here: by the engine
/// directly, with no daemon): every committed position still appears in
/// `/changes`, reconstructed from the journal via the engine's bounded
/// replay — as bare `null`-field entries, byte-equal to the wire.md
/// example.
#[test]
fn pre_feature_positions_answer_bare_entries() {
    use skep_engine::{Engine, KernelConfig};
    use skep_febe::{Codec, OperationSurface, Response, SessionId};
    use skep_kernel::{BurnedSeqPolicy, CheckpointPolicy, Durability, Reclaim, SaltSource};
    use skep_namespace::PrincipalId;
    use skepd::JsonCodec;

    let dir = tempfile::tempdir().expect("tempdir");
    {
        let cfg = KernelConfig {
            durability: Durability::Fsync {
                journal_path: dir.path().to_path_buf(),
                retain_checkpoints: 2,
                reclaim: Reclaim::BelowOldestRetained,
                burned_seq: BurnedSeqPolicy::Rollback,
                cut_damaged_tail: false,
            },
            checkpoint: CheckpointPolicy::EveryN(1024),
            salt: SaltSource::Seeded(0),
        };
        let engine = Engine::open(cfg).expect("engine genesis");
        let febe = OperationSurface::new(Box::new(engine.stores()), std::num::NonZeroUsize::MIN);
        let codec = JsonCodec;
        let exec = |sid: SessionId, frame: &str| {
            let req = codec
                .parse(frame.as_bytes())
                .unwrap_or_else(|e| panic!("test frame does not parse: {:?}", e.detail));
            febe.execute(sid, req)
        };
        let unexpected = |r: &Response| -> String {
            String::from_utf8_lossy(&codec.marshal(r)).into_owned()
        };

        let boot = febe.bootstrap_session();
        let prefix = match exec(boot, r#"{"op":"next_account_prefix","parent":"1"}"#) {
            Response::MaybeAddr { addr: Some(a), .. } => a.tumbler().to_string(),
            other => panic!("next_account_prefix: {}", unexpected(&other)),
        };
        let account = match exec(
            boot,
            &format!(r#"{{"op":"delegate","new_prefix":"{prefix}","new_id":1}}"#),
        ) {
            Response::AckAddr { addr, at, .. } => {
                assert_eq!(at.0, 2, "delegate commits at position 2; re-pin wire.md");
                addr.tumbler().to_string()
            }
            other => panic!("delegate: {}", unexpected(&other)),
        };
        let s1 = febe.open_session(PrincipalId(1));
        let doc = match exec(
            s1,
            &format!(r#"{{"op":"create_new_document","account":"{account}"}}"#),
        ) {
            Response::AckAddr { addr, at, .. } => {
                // Two records: the home, and the mailbox the account's
                // first mint creates beside it.
                assert_eq!(at.0, 4, "create commits at position 4; re-pin wire.md");
                addr.tumbler().to_string()
            }
            other => panic!("create: {}", unexpected(&other)),
        };
        // Doc 1 is born published (PUB-8.21), so this is a DECLARED deposit-shaped
        // append at a fresh position (PUB-2.59's shape; PUB-9.13's declared horn) —
        // the one write a published home admits in place, its prose declared under
        // a MEMBER type, ENROLL's (PUB-2.60's residue). The subject is unchanged.
        // Typed against the home's mint, the one ack this writer holds on it.
        match exec(
            s1,
            &format!(
                r#"{{"op":"insert","doc":"{doc}","at":{{"subspace":"1","ordinal":"1"}},"values":["hi"],"deposit":"{T_ENROLL}","as_of":4}}"#
            ),
        ) {
            Response::AckAddr { at, .. } => {
                // Three records — one range mint, one stretch, one placement
                // — above the mint's four, and no marker between.
                assert_eq!(at.0, 7, "the insert commits at position 7; re-pin wire.md")
            }
            other => panic!("insert: {}", unexpected(&other)),
        }
        drop(febe);
        drop(engine); // releases the journal-directory lock for the daemon
    }
    assert!(
        !dir.path().join("commits.log").exists(),
        "the engine alone must write no sidecar (it is the daemon's file)"
    );

    // Spawned UNCLAIMED: this fixture's whole point is a pre-feature
    // journal served as-is, and claiming would append the ceremony's
    // commits after the bare region. Reads are untouched pre-claim. The
    // open itself appends the registry seed's commits above the three
    // (wire.md §Registry), so the pre-feature history is the feed's first
    // page of three, `more` true.
    let sd = spawn_unclaimed(dir.path());
    let port = sd.port();
    // Read as the GUEST: every bare position here classifies so the guest
    // reads it from the journal (a delegate, the born-published home's mint
    // — the mailbox beside it withheld, the home named first — and a deposit
    // into the home), so the guest's page is the whole pre-feature history.
    let (st, body) = changes_raw(port, None, "since=0&limit=3");
    assert_eq!(st, 200);
    // BYTE-EXACT, which wire.md claims of this example alone: a bare
    // position has no recorded time, so there is no field to normalize and
    // nothing is excluded from the comparison.
    assert_eq!(
        json(&body),
        serde_json::from_str::<Value>(&doc_changes_block("bare")).expect("doc json"),
        "wire.md 'changes bare' example drifted from the daemon"
    );
    // The head is the registry seed's last commit, recorded by this open:
    // head_time is its time, and the position the three plus the seed's.
    let (st, body) = get(port, "/health");
    assert_eq!(st, 200);
    let health = json(&body);
    assert!(health["head_time"].is_u64(), "the seed's commits are recorded: {health}");
    assert_eq!(health["log_position"].as_u64(), Some(7 + SEED_HEAD));
    // Paging over bare entries behaves like any other page.
    let v = changes_ok(port, None, "since=4&limit=1");
    assert_eq!(entry_ats(&v), vec![7]);
    assert_eq!((v["last"].as_u64(), v["more"].as_bool()), (Some(7), Some(true)));
    let v = changes_ok(port, None, &format!("since={}", 7 + SEED_HEAD));
    assert_eq!(entry_ats(&v), Vec::<u64>::new());
    sd.shutdown();
}

/// Reclaim everything below the head WITHOUT committing anything: one
/// checkpoint at the current head, retaining one, drops the segments wholly
/// below it. No new position appears, so the sidecar's coverage stays
/// complete, and the reclaim floor lands AT the head.
fn reclaim_below_the_head(dir: &Path, head: u64) {
    use skep_engine::{Engine, KernelConfig};
    use skep_kernel::{BurnedSeqPolicy, CheckpointPolicy, Durability, Reclaim, SaltSource};

    let cfg = KernelConfig {
        durability: Durability::Fsync {
            journal_path: dir.to_path_buf(),
            retain_checkpoints: 1,
            reclaim: Reclaim::BelowOldestRetained,
            burned_seq: BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        },
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    let engine = Engine::open(cfg).expect("engine recover");
    engine.kernel().checkpoint().expect("checkpoint reclaims below itself");
    assert_eq!(engine.kernel().current_seq().0, head, "no new commit was made");
    assert!(
        engine.world_at(Seq(0)).is_err(),
        "the journal must actually have reclaimed for this test to mean anything"
    );
    drop(engine);
}

/// Six bulk prepends into `doc` from `session` — reclamation is at SEGMENT
/// granularity, and a segment has to rotate before anything below it can
/// be reclaimed at all.
fn rotate_a_segment(port: u16, session: &str, doc: &str) {
    let bulk = "z".repeat(262_144);
    for _ in 0..6 {
        // Prepends, so every ordinal is in bounds whatever the doc holds.
        let v = op(
            port,
            Some(session),
            &format!(
                r#"{{"op":"insert","doc":"{doc}","at":{{"subspace":"1","ordinal":"1"}},"values":["{bulk}"]}}"#
            ),
        );
        expect_resp(&v, "ack_addr");
    }
}

/// A marker-signed write: a ghost-typed link into the claimant's published
/// doc 1 from `signed`, the device session — publish class, the checked set,
/// its `attest` composed by the suite's signer and admitted. Answers its
/// position and its row's `attest` as the feed serves it.
fn signed_ghost_link(port: u16, signed: &str, n: u64) -> (u64, Value) {
    let before = head(port);
    let v = op(
        port,
        Some(signed),
        &link_frame(CLAIMANT_DOC1, r#"{"addrs":[]}"#, r#"{"addrs":[]}"#, &ghost_ty(CLAIMANT_DOC1, n)),
    );
    let at = acked_at(&v);
    let entry = one_entry_since(port, signed, "a signed ghost link", before);
    assert!(entry["attest"].is_object(), "the row carries the marker: {entry}");
    (at, entry["attest"].clone())
}

/// The attest store's lines, `position → (alg tag, sig hex)`, read off the
/// file as an operator would.
fn attest_store_lines(dir: &Path) -> BTreeMap<u64, (u64, String)> {
    let text = std::fs::read_to_string(dir.join("feed-attest.log")).expect("feed-attest.log");
    text.lines()
        .filter_map(|line| {
            let v: Value = serde_json::from_str(line).expect("a store line is JSON");
            let at = v.get("at")?.as_u64()?;
            Some((at, (v["alg"].as_u64().expect("alg"), v["sig"].as_str().expect("sig").to_string())))
        })
        .collect()
}

/// The journal's reclaim floor as `/op-at` names it: a read at genesis is
/// refused `410 history_reclaimed` with the floor once a checkpoint has
/// reclaimed below it — the one route that answers the floor, the change
/// feed serving every position it holds whatever the journal reclaims.
pub(crate) fn op_at_floor(port: u16) -> u64 {
    let env = r#"{"at":0,"frame":{"op":"read_link","links":["1.0.1.0.1"]}}"#;
    let (st, body) = http(port, "POST", "/op-at", None, env.as_bytes());
    assert_eq!(st, 410, "genesis is reclaimed: {}", text(&body));
    let v = json(&body);
    assert_eq!(v["error"].as_str(), Some("history_reclaimed"), "{v}");
    v["floor"].as_u64().unwrap_or_else(|| panic!("the refusal names the floor: {v}"))
}

/// THE SIDECAR KEEPS EVERY LINE THROUGH THE JOURNAL'S RETENTION: the feed's
/// memory is bounded by its resident window and its files by nothing — the
/// record of events is kept forever. Positions the journal has reclaimed
/// are refused by `/op-at` and `/dump?at`, which rebuild STATES, while
/// `/changes` serves their rows, which carry EVENTS: the sidecar drops
/// nothing and rewrites nothing at the open, and `/changes` from 0 answers
/// every position it answered before the reclamation, at every class, the
/// open's line saying the feed answers from position `SEED_FIRST_AT`.
///
/// Reclamation is reached honestly rather than simulated, and the daemon
/// makes every commit itself, so the sidecar has FULL coverage when it
/// reopens: the reconstruction walk has nothing to do.
///
/// THE ATTEST STORE keeps its line as it always did (BW-01; the design
/// record §7.3 (i)): a marker-signed write landed early keeps its line in
/// `feed-attest.log` after the reclamation puts its position under the
/// floor, and its row — below the floor, served now — carries the slot off
/// that line.
#[test]
fn the_sidecar_keeps_every_line_through_the_journals_retention() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Phase 1 — the daemon writes everything, so every position it will
    // later serve is one it recorded. Bulk inserts, because reclamation is
    // at SEGMENT granularity and a segment has to rotate before anything
    // below it can be reclaimed at all.
    let (ats, head, signed_at, signed_attest, owner_before, guest_before) = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let doc = seed_flow(port);
        let s1 = open_session(port, 1);
        let v = changes_ok(port, Some(&s1), "since=0");
        assert_eq!(entry_ats(&v), all_ats(), "the feed starts with every position");
        assert!(v["changes"][0]["op"].is_string(), "and with real metadata");
        // The signed write the reclamation will put below the floor.
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        let (signed_at, signed_attest) = signed_ghost_link(port, &signed, 1);
        rotate_a_segment(port, &s1, &doc);
        let (st, body) = get(port, "/health");
        assert_eq!(st, 200);
        let head = json(&body)["log_position"].as_u64().expect("log_position");
        let owner_before = changes_ok(port, Some(&s1), "since=0&limit=4096");
        let guest_before = changes_ok(port, None, "since=0&limit=4096");
        let ats = entry_ats(&owner_before);
        assert_eq!(ats.last(), Some(&head), "the feed covers every position through the head");
        sd.shutdown();
        (ats, head, signed_at, signed_attest, owner_before, guest_before)
    };
    let before = std::fs::read(dir.path().join("commits.log")).expect("commits.log");

    // Phase 2 — reclaim WITHOUT committing anything.
    reclaim_below_the_head(dir.path(), head);

    // Phase 3 — reopening drops nothing: the file is as it was, the feed
    // answers from genesis, and the journal alone has a floor.
    let sd = spawn(dir.path());
    let port = sd.port();
    assert_eq!(
        std::fs::read(dir.path().join("commits.log")).expect("commits.log"),
        before,
        "the open neither drops a line nor rewrites the file"
    );
    let contents = String::from_utf8(before).expect("the file is text");
    assert!(!contents.contains("min_since"), "no fence: nothing was compacted: {contents}");
    assert!(
        contents.starts_with(&format!("{{\"at\":{SEED_FIRST_AT},")),
        "the oldest entry survives the reclamation, first"
    );
    assert!(contents.contains(&format!("{{\"at\":{},", ats[0])), "and the first the owner reads");
    assert!(contents.contains(&format!("{{\"at\":{signed_at},")), "and the signed write's");

    let s1 = open_session(port, 1);
    let owner_after = changes_ok(port, Some(&s1), "since=0&limit=4096");
    assert_eq!(owner_after, owner_before, "the owner's feed from genesis, row for row");
    assert_eq!(
        changes_ok(port, None, "since=0&limit=4096"),
        guest_before,
        "and the guest's: positions are class-invariant"
    );
    let floor = op_at_floor(port);
    assert!(
        signed_at < floor && ats[0] < floor,
        "the premise: the journal reclaimed below {floor}"
    );
    let lines = attest_store_lines(dir.path());
    let (alg, sig) = lines.get(&signed_at).unwrap_or_else(|| {
        panic!("feed-attest.log KEEPS its line for position {signed_at} below the floor: {lines:?}")
    });
    assert_eq!(*alg, u64::from(FIXTURE_TAG), "the line carries the marker's tag");
    assert_eq!(sig, signed_attest["sig"].as_str().expect("sig"), "…and the blob's hex");
    let rows = owner_after["changes"].as_array().expect("rows");
    let row = rows.iter().find(|e| e["at"].as_u64() == Some(signed_at)).expect("the signed row");
    assert_eq!(row["attest"], signed_attest, "the row below the floor serves its slot: {row}");
    let said = sd.daemon().lines_said();
    let opened: Vec<&String> = said
        .iter()
        .filter(|l| l.starts_with("open: the change feed answers from position "))
        .collect();
    assert_eq!(opened.len(), 1, "the feed's open line once: {said:?}");
    assert!(
        opened[0].starts_with(&format!(
            "open: the change feed answers from position {SEED_FIRST_AT} to position {head}: \
             commits.log "
        )),
        "from genesis: {}",
        opened[0]
    );
    assert!(
        !said.iter().any(|l| l.contains("hold no line at or below")),
        "no hole: nothing was ever dropped:\n{}",
        said.join("\n")
    );

    // The reclaimed positions are unreachable as STATES by the other two
    // routes, which is the journal's own retention, unchanged. Not merely
    // "not 200": a 500 or a 503 would satisfy an inequality while meaning
    // the opposite.
    let env = format!(r#"{{"at":{},"frame":{{"op":"read_link","links":["1.0.1.0.1"]}}}}"#, ats[0]);
    let (st, body) = http(port, "POST", "/op-at", None, env.as_bytes());
    assert_eq!(
        st,
        410,
        "a reclaimed position gets /op-at's own reclaimed discipline: {}",
        text(&body)
    );
    let v = json(&body);
    assert_eq!(v["error"].as_str(), Some("history_reclaimed"));
    assert!(
        v["floor"].is_u64() || v.get("floor").is_none(),
        "floor is named when known and omitted otherwise, never something else: {v}"
    );
    #[cfg(feature = "observe")]
    {
        let (st, body) = get(port, &format!("/dump?at={}", ats[0]));
        assert_eq!(st, 410, "a reclaimed position is /dump?at's 410 too: {}", text(&body));
        assert_eq!(json(&body)["error"].as_str(), Some("history_reclaimed"));
    }

    sd.shutdown();
}

/// The five feed files' positions as an operator reads them off the data
/// dir: for each, the `at` of every entry line, and `commits.log`'s
/// `min_since` fence and the four derived files' `covered` fence.
fn feed_files_positions(dir: &Path) -> BTreeMap<&'static str, (Vec<u64>, Option<u64>)> {
    [
        "commits.log",
        "feed-index.log",
        "feed-offsets.log",
        "feed-masked.log",
        "feed-streams.log",
    ]
    .into_iter()
    .map(|name| {
        let text = std::fs::read_to_string(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (mut ats, mut fence) = (Vec::new(), None);
        for line in text.lines() {
            let v: Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("{name}: {line}: {e}"));
            if let Some(at) = v.get("at").and_then(Value::as_u64) {
                ats.push(at);
            }
            if let Some(f) = v.get("min_since").or_else(|| v.get("covered")).and_then(Value::as_u64) {
                fence = Some(f);
            }
        }
        (name, (ats, fence))
    })
    .collect()
}

/// One small committing write as `session` into `doc` — a one-byte prepend —
/// answering its position.
fn small_commit(port: u16, session: &str, doc: &str) -> u64 {
    let v = op(
        port,
        Some(session),
        &format!(r#"{{"op":"insert","doc":"{doc}","at":{{"subspace":"1","ordinal":"1"}},"values":["q"]}}"#),
    );
    acked_at(&v)
}

/// THE LANDING LEAVES THE FIVE FEED FILES WHOLE, WHILE SERVING (jw-R3 (i);
/// M-I5 (f); P22; the record of events kept forever): the reclaim floor
/// moves at a checkpoint and the change feed does not follow it. A board
/// whose journal has rotated past a segment: the thread's act (through its
/// seam, on this thread) lands the checkpoint, the journal reclaims the
/// closed segment below it, and `commits.log` and the four derived files do
/// not change by a byte; the landing line says what the feed holds — every
/// line from position `SEED_FIRST_AT`, `commits.log`'s size — and never that
/// anything was compacted; the feed serves from genesis at every class, the
/// signed write below the floor among its rows with its slot; a commit after
/// the landing lands in the files, which are whole and take it; a second
/// landing moves nothing either.
#[test]
fn the_checkpoint_threads_landing_leaves_the_five_feed_files_whole_while_serving() {
    const FIVE: [&str; 5] = [
        "commits.log",
        "feed-index.log",
        "feed-offsets.log",
        "feed-masked.log",
        "feed-streams.log",
    ];
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let doc = seed_flow(port);
    let s1 = open_session(port, 1);
    let early = entry_ats(&changes_ok(port, Some(&s1), "since=0"));
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let (signed_at, signed_attest) = signed_ghost_link(port, &signed, 1);
    rotate_a_segment(port, &s1, &doc);
    let head = head(port);
    assert!(sd.daemon().newest_checkpoint().is_none(), "no checkpoint yet");
    let before = feed_files_positions(dir.path());
    assert!(before["commits.log"].0.contains(&early[0]), "the oldest position is recorded");
    assert!(before["feed-index.log"].0.contains(&SEEDED_ATS[3]));
    let bytes = |name: &str| std::fs::read(dir.path().join(name)).expect(name);
    let bytes_before: Vec<Vec<u8>> = FIVE.iter().map(|name| bytes(name)).collect();
    let owner_before = changes_ok(port, Some(&s1), "since=0&limit=4096");
    let guest_before = changes_ok(port, None, "since=0&limit=4096");

    // THE THREAD's ACT: the checkpoint lands at the head, reclaims the
    // closed segments below it, and the feed holds every line still.
    sd.daemon().service_the_checkpoint_now();
    let newest = sd.daemon().newest_checkpoint().expect("the thread's checkpoint landed");
    assert_eq!(newest.seq.0, head, "at the head, no commit between");
    assert!(sd.daemon().stopped_feed_files().is_empty(), "no file was rewritten");
    assert!(signed_at < op_at_floor(port), "the premise: the floor passed the signed write");
    for (name, before) in FIVE.iter().zip(&bytes_before) {
        assert_eq!(&bytes(name), before, "{name}: not a byte moved at the landing");
    }
    assert_eq!(feed_files_positions(dir.path()), before, "every position held");
    let line = sd.daemon().checkpoint_lines().last().cloned().expect("the landing's line");
    assert!(
        line.contains(&format!(
            "; the change feed holds every line from position {SEED_FIRST_AT}: commits.log {} \
             bytes, ",
            bytes_before[0].len()
        )),
        "the line says what the feed holds, the file's own size: {line}"
    );
    assert!(!line.contains("compacted"), "nothing was compacted: {line}");

    // The feed serves from genesis at every class, the signed row below the
    // floor carrying its slot off the kept line.
    assert_eq!(changes_ok(port, Some(&s1), "since=0&limit=4096"), owner_before);
    assert_eq!(changes_ok(port, None, "since=0&limit=4096"), guest_before);
    let lines = attest_store_lines(dir.path());
    let (_, sig) = lines
        .get(&signed_at)
        .unwrap_or_else(|| panic!("feed-attest.log keeps position {signed_at}'s line: {lines:?}"));
    assert_eq!(sig, signed_attest["sig"].as_str().expect("sig"));
    let rows = owner_before["changes"].as_array().expect("rows");
    let row = rows.iter().find(|e| e["at"].as_u64() == Some(signed_at)).expect("the signed row");
    assert_eq!(row["attest"], signed_attest, "the row below the floor serves its slot: {row}");

    // A commit after the landing lands in the files (the head writer's own
    // commits may follow it: the landed checkpoint is a base the next head
    // names, trigger (b)).
    let at = small_commit(port, &s1, &doc);
    let later = feed_files_positions(dir.path());
    assert!(later["commits.log"].0.contains(&at), "the log takes the next line");
    assert!(later["feed-offsets.log"].0.contains(&at), "…and so does each derived file");
    assert!(later["feed-index.log"].0.contains(&at));
    let served = entry_ats(&changes_ok(port, Some(&s1), &format!("since={head}")));
    assert_eq!(served.first(), Some(&at), "served: {served:?}");
    assert!(sd.daemon().stopped_feed_files().is_empty());

    // A second landing moves nothing either.
    sd.daemon().service_the_checkpoint_now();
    assert_eq!(feed_files_positions(dir.path()), later, "nothing moved");
    sd.shutdown();
}

/// THE STOP, carried into the landing's rewrite (jw-R3 (i); P22; the
/// settled disposition for `record`: reported, never failing an op): a
/// rewrite that fails PAST its rename — the new file in place, the handle
/// naming the replaced one — STOPS its file for the uptime, said once, and
/// the next append is a no-op; the write it followed is acked and served
/// this uptime from the resident entries; the next open re-derives above
/// the rewritten log's last entry, the unrecorded position a bare entry and
/// every position the rewritten file holds keeping its testimony. Driven
/// through the seam that refuses the reopen of each of the five files, at
/// the one rewrite a serving daemon makes: the walk's landing after a torn
/// `commits.log` — the log torn back, the walk held at the reopen, the seam
/// armed, the release landing it. A checkpoint's landing rewrites no feed
/// file, so it carries no stop; the said-once rule across a second rewrite
/// is the unit suite's (`sidecar/tests.rs`), a daemon landing once per open.
///
/// SAID ONCE PER UPTIME (`operations.md` §1.1 rows 29 and 30): the standing
/// line re-says each stopped file with its position.
#[test]
fn a_feed_rewrite_failed_past_its_rename_stops_the_file_and_fails_no_op() {
    const FIVE: [&str; 5] =
        ["commits.log", "feed-index.log", "feed-offsets.log", "feed-masked.log", "feed-streams.log"];
    let dir = tempfile::tempdir().expect("tempdir");
    let (head, kept, doc) = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let doc = seed_flow(port);
        let s1 = open_session(port, 1);
        let kept = small_commit(port, &s1, &doc);
        for _ in 0..2 {
            small_commit(port, &s1, &doc);
        }
        let head = head(port);
        sd.shutdown();
        (head, kept, doc)
    };
    // The log torn back to the kept write: the region above it is the
    // walk's, and its landing the rewrite the seam fails.
    tear_commits_log_to(dir.path(), kept);
    let sd = crate::feed_walk::spawn_holding_the_walk(dir.path());
    let port = sd.port();
    assert_eq!(
        sd.daemon().feed_pending_region().map(|(_, h)| h),
        Some(head),
        "the region pends to the head"
    );
    sd.daemon().fail_the_feeds_next_rewrite_past_rename();
    skepd::Daemon::release_the_feed_walk();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while sd.daemon().feed_walk_pending() {
        assert!(std::time::Instant::now() < deadline, "the walk did not land within 60 s");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(
        sd.daemon().stopped_feed_files(),
        FIVE.to_vec(),
        "each file's landing rewrite failed past its rename: every one is stopped"
    );
    // The rewritten files are whole and in place: every position through
    // the head, the landed ones among them, and no fence — the journal
    // answered every boundary.
    let after = feed_files_positions(dir.path());
    assert_eq!(after["commits.log"].0.last(), Some(&head), "the landing wrote the region");
    assert_eq!(after["commits.log"].1, None, "no fence: nothing refused, nothing compacted");
    assert!(after["commits.log"].0.contains(&kept), "the kept line stands");
    let lengths: BTreeMap<&str, u64> = after
        .keys()
        .map(|name| (*name, std::fs::metadata(dir.path().join(name)).unwrap().len()))
        .collect();
    // Each stop said ONCE, under `failure:`, in the ruled words, in the
    // order the landing rewrites the files: the index, the bitmap and the
    // streams, then the log, then the offset array.
    let stop_lines = |sd: &Skepd| -> Vec<String> {
        sd.daemon().lines_said().into_iter().filter(|l| l.contains("rewrite failed past its rename")).collect()
    };
    let said = stop_lines(&sd);
    assert_eq!(said.len(), 5, "one line per stopped file:\n{}", said.join("\n"));
    let derived_line = |name: &str| {
        let covered = after[name].1.expect("the rewritten file carries its fence");
        format!(
            "failure: {name} rewrite failed past its rename: test seam: the rewritten file's \
             reopen refused; this file takes no further line, so the next open re-derives \
             above its fence at position {covered}"
        )
    };
    assert_eq!(said[0], derived_line("feed-index.log"));
    assert_eq!(said[1], derived_line("feed-masked.log"));
    assert_eq!(said[2], derived_line("feed-streams.log"));
    let last = *after["commits.log"].0.last().expect("the rewritten file holds an entry");
    assert_eq!(
        said[3],
        format!(
            "failure: commits.log rewrite failed past its rename: test seam: the rewritten file's \
             reopen refused; this file takes no further line, so the next open re-derives above \
             position {last} as bare entries; every write until then is held in memory alone, its \
             key and its time lost at that open — restart soon"
        )
    );
    assert_eq!(said[4], derived_line("feed-offsets.log"));

    // THE NEXT APPEND IS A NO-OP on every stopped file, and the write it
    // followed is acked and served this uptime.
    let s1 = open_session(port, 1);
    let at = small_commit(port, &s1, &doc);
    for (name, len) in &lengths {
        assert_eq!(
            std::fs::metadata(dir.path().join(name)).unwrap().len(),
            *len,
            "{name}: a stopped file takes no line"
        );
    }
    // Served this uptime from the resident entries, with full testimony —
    // the head writer's own commits may follow it (trigger (b)), each a
    // stopped file took no line of either.
    let v = changes_ok(port, Some(&s1), &format!("since={head}"));
    assert_eq!(entry_ats(&v).first(), Some(&at), "the write is served this uptime: {v}");
    assert!(v["changes"][0]["op"].is_string(), "with full testimony: {v}");
    assert_eq!(sd.daemon().stopped_feed_files(), FIVE.to_vec(), "still stopped, every one");
    assert_eq!(stop_lines(&sd), said, "FINDING (rows 29/30): a stop said twice");
    // The standing line re-says each stop, with the position it names.
    sd.daemon().set_standing_interval_millis(50);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let standing = loop {
        let lines: Vec<String> =
            sd.daemon().lines_said().into_iter().filter(|l| l.starts_with("standing: ")).collect();
        if let Some(line) = lines.into_iter().next() {
            break line;
        }
        assert!(std::time::Instant::now() < deadline, "no standing line within 20 s");
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    for name in FIVE {
        assert!(
            standing.contains(&format!("{name} stopped since position ")),
            "the standing line re-says {name}: {standing}"
        );
    }
    assert!(
        standing.contains(&format!("commits.log stopped since position {last}")),
        "commits.log's stop at the rewritten file's last entry: {standing}"
    );
    sd.shutdown();

    // THE NEXT OPEN re-derives: the unrecorded position is a bare entry, the
    // files take lines again, and a line the rewrite wrote keeps its
    // testimony.
    let sd = spawn(dir.path());
    let port = sd.port();
    let s1 = open_session(port, 1);
    let v = changes_ok(port, Some(&s1), &format!("since={head}"));
    let entries = v["changes"].as_array().expect("changes");
    let bare = entries
        .iter()
        .find(|e| e["at"].as_u64() == Some(at))
        .unwrap_or_else(|| panic!("re-derived: {v}"));
    assert!(bare["docs"].is_null() && bare["time"].is_null(), "bare, never invented: {bare}");
    let v = changes_ok(port, Some(&s1), &format!("since={}", kept - 1));
    let whole =
        v["changes"].as_array().expect("changes").iter().find(|e| e["at"].as_u64() == Some(kept));
    let whole = whole.unwrap_or_else(|| panic!("{kept} is served: {v}"));
    assert!(
        whole["op"].is_string() && whole["key"].is_string() && whole["time"].is_u64(),
        "the kept line keeps its op, key and time: {whole}"
    );
    assert!(sd.daemon().stopped_feed_files().is_empty(), "a fresh open stops nothing");
    let again = small_commit(port, &s1, &doc);
    assert!(feed_files_positions(dir.path())["commits.log"].0.contains(&again));
    sd.shutdown();
}

/// The crash child's environment: its data dir, and the point it is killed
/// after — `append`, the signed write acked, or `checkpoint`, the reclaiming
/// checkpoint returned. Set by the parent alone; their presence IS child mode.
const RECLAIM_CRASH_DIR: &str = "SKEP_CHANGES_RECLAIM_CRASH_DIR";
const RECLAIM_CRASH_AFTER: &str = "SKEP_CHANGES_RECLAIM_CRASH_AFTER";

/// The child's lines on stderr: `attested <at> <tag> <hex>` per attested
/// position, `doc <addr>`, `signed <at>`, then `held`, each after this.
const RECLAIM_CRASH_LINE: &str = "reclaim-crash:";

/// What a killed child reported: every attested position's slot, read off
/// the journal before any checkpoint (`position → (tag, sig hex)`, the
/// shape [`attest_store_lines`] reads the store in), the seeded flow's
/// private document, and the signed write's position.
struct Crash {
    oracle: BTreeMap<u64, (u64, String)>,
    doc: String,
    signed_at: u64,
}

/// The store's line for `at` is the journal's slot, compared whole and
/// named in brief — its tag, and its blob's length and first bytes — so a
/// failure does not print a whole signature.
fn assert_line(lines: &BTreeMap<u64, (u64, String)>, crash: &Crash, at: u64, what: &str) {
    let brief = |line: Option<&(u64, String)>| match line {
        Some((tag, sig)) => {
            format!("tag {tag}, {} hex from {}", sig.len(), &sig[..sig.len().min(16)])
        }
        None => "no line".to_string(),
    };
    let (held, slot) = (lines.get(&at), crash.oracle.get(&at));
    assert!(
        held == slot,
        "{what}: the store holds {} where the journal's slot is {}",
        brief(held),
        brief(slot)
    );
}

/// The journal's segment files in `dir` (`seg-<first seq>.wal`).
fn segment_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut segs: Vec<_> = std::fs::read_dir(dir)
        .expect("read the journal directory")
        .map(|e| e.expect("a directory entry").path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("seg-") && n.ends_with(".wal"))
        })
        .collect();
    segs.sort();
    segs
}

/// `src`'s tree copied to `dst`, so one killed board serves the boundaries
/// that share its crash.
fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create the copy");
    for entry in std::fs::read_dir(src).expect("read the crashed board") {
        let entry = entry.expect("a directory entry");
        let to = dst.join(entry.file_name());
        if entry.file_type().expect("a file type").is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).expect("copy a file");
        }
    }
}

/// Cut `path`'s lines for position `at` off its end — what a record step
/// killed before it reached the file had not written. Each must be the
/// file's last, as a crash leaves it: a truncation, never a hole.
fn cut_trailing_position(path: &Path, at: u64) {
    let text = std::fs::read_to_string(path).expect("a feed file");
    let of = |line: &str| serde_json::from_str::<Value>(line).ok()?.get("at")?.as_u64();
    let mut lines: Vec<&str> = text.lines().collect();
    while lines.last().is_some_and(|&l| of(l) == Some(at)) {
        lines.pop();
    }
    assert!(
        lines.iter().all(|&l| of(l) != Some(at)),
        "{}: position {at}'s line is not the file's last",
        path.display()
    );
    let kept: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(path, kept).expect("cut the file");
}

/// The crash child: a claimed board served in-process, the seeded flow and
/// one signed write from the claimant's device session — the head, no head
/// owed after it — then every attested position's slot reported off the
/// journal. Killed `after` the `checkpoint`, it first rotates a segment and
/// copies the segment files aside, then takes the board's FIRST checkpoint,
/// which retains itself alone and so unlinks every closed segment below it,
/// the signed write's among them. Then it parks for the parent's SIGKILL.
/// Never returns.
fn reclaim_crash_child(dir: &Path, after: &str) -> ! {
    let sd = spawn(dir);
    let port = sd.port();
    let doc = seed_flow(port);
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let (signed_at, _) = signed_ghost_link(port, &signed, 1);
    assert_eq!(signed_at, head(port), "the signed write is the head");
    for at in 1..=signed_at {
        if let Ok(Some(slot)) = sd.daemon().attestation_at(Seq(at)) {
            eprintln!("{RECLAIM_CRASH_LINE} attested {at} {} {}", slot.sig_alg(), hex(slot.sig()));
        }
    }
    if after == "checkpoint" {
        rotate_a_segment(port, &open_session(port, 1), &doc);
        let aside = dir.parent().expect("the data dir's parent").join("segments-aside");
        std::fs::create_dir_all(&aside).expect("the aside directory");
        for seg in segment_files(dir) {
            std::fs::copy(&seg, aside.join(seg.file_name().expect("a name")))
                .expect("copy a segment aside");
        }
        sd.daemon().checkpoint_now();
    }
    eprintln!("{RECLAIM_CRASH_LINE} doc {doc}");
    eprintln!("{RECLAIM_CRASH_LINE} signed {signed_at}");
    eprintln!("{RECLAIM_CRASH_LINE} held");
    loop {
        std::thread::park();
    }
}

/// The crash child, SIGKILLed however the parent leaves the scope that holds
/// it — a panic included — so no parked board outlives its test.
struct KilledOnDrop(std::process::Child);

impl Drop for KilledOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run the crash child to its hold `after` the named point and SIGKILL it
/// there: the board it leaves, under `data/` (and `segments-aside/`) in the
/// directory answered, and what it reported.
fn kill_reclaim_crash_child(after: &str) -> (tempfile::TempDir, Crash) {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("data");
    std::fs::create_dir_all(&dir).expect("data dir");
    let exe = std::env::current_exe().expect("test binary path");
    let mut child = KilledOnDrop(
        Command::new(exe)
            .args([
                "changes::a_kill_at_each_boundary_keeps_every_signature_below_the_floor",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(RECLAIM_CRASH_DIR, &dir)
            .env(RECLAIM_CRASH_AFTER, after)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the crash child"),
    );
    let stderr = child.0.stderr.take().expect("child stderr");
    let (tx, rx) = mpsc::channel::<String>();
    let tag = after.to_string();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            match line.strip_prefix(RECLAIM_CRASH_LINE) {
                Some(said) => {
                    let _ = tx.send(said.trim().to_string());
                }
                // The child's other notices, and a failing child's panic
                // message, land in this test's own output.
                None => eprintln!("[reclaim-crash child {tag}] {line}"),
            }
        }
    });
    let mut crash = Crash { oracle: BTreeMap::new(), doc: String::new(), signed_at: 0 };
    loop {
        let said = match rx.recv_timeout(Duration::from_secs(120)) {
            Ok(said) => said,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("the {after} child reached no hold within 120s");
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("the {after} child exited before its hold — its stderr is forwarded above");
            }
        };
        let words: Vec<&str> = said.split(' ').collect();
        match words[..] {
            ["attested", at, tag, sig] => {
                let at = at.parse().expect("a position");
                crash.oracle.insert(at, (tag.parse().expect("a tag"), sig.to_string()));
            }
            ["doc", doc] => crash.doc = doc.to_string(),
            ["signed", at] => crash.signed_at = at.parse().expect("a position"),
            ["held"] => break,
            _ => panic!("the {after} child said what this parent does not read: {said}"),
        }
    }
    child.0.kill().expect("SIGKILL the held child");
    drop(child);
    reader.join().expect("stderr reader thread");
    assert!(
        crash.oracle.contains_key(&crash.signed_at),
        "the journal answered the signed write's slot before any checkpoint"
    );
    (tmp, crash)
}

/// THE ATTEST STORE AGAINST RECLAMATION (SO-I5 (d); BW-01): below the
/// reclaim floor a store line is a signature's only copy at the origin, so
/// no crash may leave an attested position there with neither its line nor
/// the journal segment that holds its marker. The order a running daemon
/// keeps, for a signed write and the checkpoint that later reclaims its
/// segment:
///
/// 1. the write commits — its marker, the signature in the slot, fsynced in
///    the journal — under the write path's serialization guard;
/// 2. inside that commit, once it is durable, the kernel's on-commit cadence
///    (every 1,024 commits) may checkpoint: the file written, two retained,
///    then every closed segment wholly below the OLDEST retained unlinked
///    and the directory fsynced;
/// 3. under the same guard, `commits.log`'s line, then the store's —
///    written, then synced to disk before the step goes on — then the four
///    derived files'.
///
/// The checkpoint that reclaims a write's segment is a LATER commit's step
/// 2, since the oldest retained checkpoint must lie above that segment, and
/// every later commit opens after the write's step 3: the line is on disk
/// before any checkpoint that could reclaim its segment begins, and the open
/// takes no checkpoint, so it rebuilds a missing line from the journal
/// first. So a process killed anywhere loses no signature, and power lost
/// after the sync loses none either. What no kill shows is the sync itself —
/// the OS holds a killed process's line whether or not it was synced — which
/// is why [`each_attest_store_line_is_synced_before_the_next_commit_begins`]
/// observes it through its seam.
///
/// Each boundary is judged on a copy of a SIGKILLed child's board (this
/// binary re-exec'd, as `hazard.rs` does), its checkpoints the kernel's own,
/// taken between writes through `checkpoint_now`: STORE APPEND, the write
/// committed and its line not yet appended — the lines the record step had
/// not reached cut off the files' ends, `commits.log`, written first,
/// keeping its own; STORE SYNC, the line written and its sync not yet
/// returned — to a kill, the board the ack leaves, the OS holding the line
/// either way; CHECKPOINT, the reclaiming checkpoint written, its unlink not
/// reached — the segments it unlinked restored from a copy taken before it;
/// SEGMENT UNLINK, after it. Each reopens, is driven until the signed write
/// lies below the floor, and reopens again: every attested position, read
/// off the journal before any checkpoint, still has its line, and the
/// journal refuses each one below the floor.
#[test]
fn a_kill_at_each_boundary_keeps_every_signature_below_the_floor() {
    if let (Some(dir), Ok(after)) =
        (std::env::var_os(RECLAIM_CRASH_DIR), std::env::var(RECLAIM_CRASH_AFTER))
    {
        reclaim_crash_child(Path::new(&dir), &after);
    }
    let appended = kill_reclaim_crash_child("append");
    let checkpointed = kill_reclaim_crash_child("checkpoint");
    for (boundary, (crashed, crash)) in [
        ("store append", &appended),
        ("store sync", &appended),
        ("checkpoint", &checkpointed),
        ("segment unlink", &checkpointed),
    ] {
        let case = tempfile::tempdir().expect("tempdir");
        let dir = case.path().join("data");
        copy_tree(&crashed.path().join("data"), &dir);
        let signed_at = crash.signed_at;
        match boundary {
            "store append" => {
                for file in [
                    "feed-attest.log",
                    "feed-offsets.log",
                    "feed-index.log",
                    "feed-masked.log",
                    "feed-streams.log",
                ] {
                    cut_trailing_position(&dir.join(file), signed_at);
                }
                assert!(
                    !attest_store_lines(&dir).contains_key(&signed_at),
                    "{boundary}: the store holds no line for the signed write"
                );
            }
            "checkpoint" => {
                let mut restored = 0;
                for seg in segment_files(&crashed.path().join("segments-aside")) {
                    let to = dir.join(seg.file_name().expect("a name"));
                    if !to.exists() {
                        std::fs::copy(&seg, &to).expect("restore a segment");
                        restored += 1;
                    }
                }
                assert!(restored > 0, "{boundary}: the checkpoint had unlinked a segment");
            }
            _ => {}
        }
        // Above the floor still, but at the unlink: the line stands — at the
        // store append, rebuilt from the journal by the open — and the board
        // is driven until a checkpoint unlinks the signed write's segment.
        if boundary != "segment unlink" {
            let sd = spawn(&dir);
            let port = sd.port();
            assert_line(
                &attest_store_lines(&dir),
                crash,
                signed_at,
                &format!("{boundary}: the signed write's line stands above the floor"),
            );
            if boundary != "checkpoint" {
                rotate_a_segment(port, &open_session(port, 1), &crash.doc);
            }
            sd.daemon().checkpoint_now();
            sd.shutdown();
        }
        let sd = spawn(&dir);
        let port = sd.port();
        let floor = op_at_floor(port);
        assert!(signed_at < floor, "{boundary}: the signed write lies below the floor");
        let (st, body) = changes_raw(port, None, "since=0");
        assert_eq!(
            st,
            200,
            "{boundary}: the feed serves from genesis past the floor: {}",
            text(&body)
        );
        let lines = attest_store_lines(&dir);
        for at in crash.oracle.keys() {
            assert_line(
                &lines,
                crash,
                *at,
                &format!("{boundary}: attested position {at} keeps its line"),
            );
            if *at < floor {
                assert!(
                    matches!(
                        sd.daemon().attestation_at(Seq(*at)),
                        Err(skepd::HistoryError::Reclaimed { .. })
                    ),
                    "{boundary}: the journal holds no copy of position {at}'s marker"
                );
            }
        }
        sd.shutdown();
    }
}

/// EACH STORE LINE IS DURABLE BEFORE THE NEXT COMMIT BEGINS (SO-I5 (d)):
/// below the reclaim floor a store line is an entry signature's only copy,
/// and the checkpoint that reclaims the journal's copy runs inside a LATER
/// commit — so each attested commit's line is synced before its record step
/// returns, and the open syncs the lines it rebuilds before the first
/// commit. No kill can show either, the OS holding a killed process's line
/// whether or not it was synced, so the sync is observed through its own
/// seam: the coverage the store's last successful `sync_data` made durable,
/// read between commits. After each attested write, before the next is
/// sent, the store holds the write's line and the synced coverage has
/// reached its position; after a reopen that lost the file, the rebuilt
/// lines are synced through the head before any write.
#[test]
fn each_attest_store_line_is_synced_before_the_next_commit_begins() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let mut sigs = BTreeMap::new();
    for n in 1..=3 {
        let (at, attest) = signed_ghost_link(port, &signed, n);
        assert_eq!(
            sd.daemon().attest_store_synced_through(),
            at,
            "write {n}: the store's synced coverage reaches its position before the next commit"
        );
        let sig = attest["sig"].as_str().expect("sig").to_string();
        assert_eq!(
            attest_store_lines(dir.path()).get(&at).map(|(_, held)| held),
            Some(&sig),
            "write {n}: the line the sync covers is the row's signature"
        );
        sigs.insert(at, sig);
    }
    let head_at = head(port);
    sd.shutdown();

    std::fs::remove_file(dir.path().join("feed-attest.log")).expect("lose the store");
    let sd = spawn(dir.path());
    assert_eq!(head(sd.port()), head_at, "the reopen commits nothing");
    assert_eq!(
        sd.daemon().attest_store_synced_through(),
        head_at,
        "the open synced the lines it rebuilt, through the head, before any write"
    );
    let rebuilt: BTreeMap<u64, String> =
        attest_store_lines(dir.path()).into_iter().map(|(at, (_, sig))| (at, sig)).collect();
    assert_eq!(rebuilt, sigs, "every attested position's line is rebuilt from the journal");
    sd.shutdown();
}

/// A FAILED STORE LINE HALTS WRITES (SO-I5 (d)): a store that failed a
/// line holds no copy of that signature, and any later commit could trigger
/// the checkpoint that deletes the journal's — so the daemon refuses every
/// later write, `poisoned` at the `halt` disposition, for the rest of the
/// uptime, while reads are served; the restart's open rebuilds the line from
/// the journal, which the halt kept. The failure is forced through its seam
/// — the store's next write fails at the OS — on the write after a healthy
/// one, with the head writer's clock past the hour, so the turn after the
/// failing write has a head due. That write is acked, and nothing commits
/// after it, the due head included; every later write — an attested link,
/// an attested mint, an unattested `delegate` — is refused `poisoned`;
/// reads answer, the feed serving the failed position's row with its
/// `attest`; and after a restart the store holds the failed position's
/// signature and writes are admitted again. `/health`'s `writes.halted`
/// (wire.md §The other endpoints; op-D10 (a)) reads the halt at both points:
/// `true` from the failing write on, `false` after the restart.
#[test]
fn a_failed_attest_store_line_halts_every_later_write_until_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ghost = |n| {
        link_frame(CLAIMANT_DOC1, r#"{"addrs":[]}"#, r#"{"addrs":[]}"#, &ghost_ty(CLAIMANT_DOC1, n))
    };
    let (failed_at, failed_sig) = {
        let sd = spawn(dir.path());
        let port = sd.port();
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        signed_ghost_link(port, &signed, 1);
        assert!(!writes_halted(port), "a healthy board: /health says writes are not halted");
        sd.daemon().set_head_writer_clock_millis(u64::MAX);
        sd.daemon().fail_the_attest_stores_next_write();
        let before = head(port);
        let failed_at = acked_at(&op(port, Some(&signed), &ghost(2)));
        assert_eq!(head(port), failed_at, "the failing write is acked, and the due head refused");
        assert!(
            writes_halted(port),
            "FINDING (op-D10 (a)): /health's writes.halted is false after the attest halt"
        );
        assert!(
            !attest_store_lines(dir.path()).contains_key(&failed_at),
            "the store holds no line for the failed position"
        );
        assert!(
            matches!(sd.daemon().attestation_at(Seq(failed_at)), Ok(Some(_))),
            "the journal holds its marker"
        );

        let boot = open_session(port, 0);
        let v = op(port, Some(&boot), r#"{"op":"next_account_prefix","parent":"1"}"#);
        let prefix =
            expect_resp(&v, "maybe_addr")["addr"].as_str().expect("a read answers").to_string();
        for (what, token, frame) in [
            ("an attested link", &signed, ghost(3)),
            (
                "an attested mint",
                &signed,
                format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}"}}"#),
            ),
            (
                "an unattested delegate",
                &boot,
                format!(r#"{{"op":"delegate","new_prefix":"{prefix}","new_id":1}}"#),
            ),
        ] {
            let v = op(port, Some(token), &frame);
            assert_eq!(
                (v["resp"].as_str(), v["code"].as_str(), v["disposition"].as_str()),
                (Some("rejected"), Some("poisoned"), Some("halt")),
                "{what} is refused while the store has failed: {v}"
            );
        }
        assert_eq!(head(port), failed_at, "no refused write committed");
        let row = one_entry_since(port, &signed, "the failed write's row", before);
        assert_eq!(row["at"].as_u64(), Some(failed_at));
        let sig = row["attest"]["sig"].as_str().expect("the uptime serves the slot").to_string();
        sd.shutdown();
        (failed_at, sig)
    };

    let sd = spawn(dir.path());
    let port = sd.port();
    assert_eq!(
        attest_store_lines(dir.path()).get(&failed_at).map(|(_, sig)| sig),
        Some(&failed_sig),
        "the restart's open rebuilt the failed position's line from the journal"
    );
    assert!(!writes_halted(port), "after the restart /health says writes are not halted");
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let (at, _) = signed_ghost_link(port, &signed, 3);
    assert!(at > failed_at, "writes are admitted again");
    sd.shutdown();
}

/// Read the next announced position from `sse`, draining the opening event
/// and any lower announces, until `target` is seen or the reads run out.
fn await_announced(sse: &mut Sse, target: u64) {
    for _ in 0..6 {
        if sse.expect_commit() == target {
            return;
        }
    }
    panic!("the commit stream never announced {target}");
}

/// P1 — NO FEED HOLE AFTER A PANIC PAST THE COMMIT (`operations.md` §4 row
/// 34; the third arm (c)): a write that commits and then PANICS — the
/// kernel's inline backstop checkpoint, armed to panic at its first step,
/// which runs on the committing thread AFTER the commit installs — answers
/// `500 internal_panic`, yet the position it committed is on `/changes` as a
/// classified BARE entry (null `op`/`docs`/`time`/`key`) whose `attest` is
/// the marker the write admitted and whose `link` the two worlds derive,
/// ANNOUNCED on `/events`, with no gap before the next commit, NOTHING
/// HALTED, nothing of the position said, and a REOPEN that walks nothing for
/// it.
///
/// The inline crossing is forced as the backstop suite forces it
/// (`checkpoint.rs`): the checkpoint thread HELD so it services no flag, the
/// byte bound at one so every commit crosses — the first commit sets the
/// flag, the next (here the attested write) finds it set and runs the
/// checkpoint inline, where the armed panic fires PAST the install.
/// `park_the_cadence` is the opposite tool — it stops crossings — and is not
/// used.
///
/// Removing the catch holes the feed (M1); recording the position without
/// announcing it (M2), without its attest (M3), as a RECORDED row with
/// invented fields rather than bare (M4), or swallowing the panic to answer
/// `200` (M5) each turns an assertion here red.
#[test]
fn a_panic_after_the_commit_leaves_no_feed_hole_and_keeps_the_signature() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());

    // The thread held and every commit crossing: the first commit sets the
    // flag and runs nothing, the next runs the checkpoint inline.
    sd.daemon().hold_the_checkpoint_thread();
    sd.daemon().set_checkpoint_bytes_bound(1);
    let create = format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}"}}"#);
    let p1 = acked_at(&op(port, Some(&owner), &create));

    // The attested write will cross with the flag set and run the inline
    // checkpoint, panicked at its first step — past the commit's install.
    sd.daemon().panic_at_the_next_kernel_step(Step::CheckpointCreate);
    let mut sse = Sse::connect(port);
    let before = head(port);
    assert_eq!(before, p1, "the first commit is the head before the attested write");

    let frame =
        link_frame(CLAIMANT_DOC1, r#"{"addrs":[]}"#, r#"{"addrs":[]}"#, &ghost_ty(CLAIMANT_DOC1, 1));
    let attested = attach_attest(port, &signed, &frame);
    let (st, body) = http(port, "POST", "/op", Some(&signed), attested.as_bytes());
    assert_eq!(st, 500, "FINDING (M5): the committed write's execute panicked past its install: {}", text(&body));
    assert_eq!(json(&body)["error"].as_str(), Some("internal_panic"), "{}", text(&body));

    let p2 = head(port);
    assert!(p2 > before, "the write committed before it panicked");
    assert!(!writes_halted(port), "FINDING: a panic past the commit does not halt the write path");

    // /events announced the committed position (the opening event first).
    await_announced(&mut sse, p2);

    // /changes lists p2 as a classified BARE entry with its marker's attest.
    let v = changes_ok(port, Some(&signed), &format!("since={before}"));
    let tail = v["changes"]
        .as_array()
        .expect("changes")
        .iter()
        .find(|e| e["at"].as_u64() == Some(p2))
        .expect("FINDING (M1): the panicked position is in the feed")
        .clone();
    assert!(
        tail["docs"].is_null() && tail["time"].is_null() && tail["key"].is_null() && tail["op"].is_null(),
        "FINDING (M4): the committed position is a BARE entry, null in every testimony field: {tail}"
    );
    assert!(
        tail["link"].is_string(),
        "FINDING: the bare row's `link` is the journal's, derived off the two worlds: {tail}"
    );
    let sig = tail["attest"]["sig"]
        .as_str()
        .unwrap_or_else(|| panic!("FINDING (M3): the bare row carries the admitted marker's attest: {tail}"));
    assert_eq!(
        attest_store_lines(dir.path()).get(&p2).map(|(_, held)| held.as_str()),
        Some(sig),
        "the row's attest is the store's line for the position — the marker mirrored at the record"
    );
    assert!(
        matches!(sd.daemon().attestation_at(Seq(p2)), Ok(Some(_))),
        "the kernel holds the marker the store mirrored (SO-I5 (d))"
    );

    // Nothing of the position is said on the operator stream (set 8): the
    // hook's line is the binary's, said at the panic site; no classed-door
    // line names the position or the panic.
    assert!(
        sd.daemon().lines_said().iter().all(|l| !l.contains(&format!("position {p2}")) && !l.contains("panic")),
        "FINDING: nothing of the position is said, and the halt is unset:\n{}",
        sd.daemon().lines_said().join("\n")
    );
    let (st, hbody) = get(port, "/health");
    assert_eq!(st, 200);
    assert!(json(&hbody)["head_time"].is_null(), "the head's record is bare, so head_time is null");

    // A later commit lands past the panicked position, and the feed runs
    // straight from the bare entry to it with no gap between the two entries.
    let p3 = acked_at(&op(port, Some(&owner), &create));
    assert!(p3 > p2, "FINDING: the next commit lands past the panicked position");
    assert_eq!(
        entry_ats(&changes_ok(port, Some(&signed), &format!("since={before}"))),
        vec![p2, p3],
        "the feed runs p2 (bare) then p3 (recorded), with no gap between them"
    );

    let as_served = changes_ok(port, Some(&owner), &format!("since={before}"));
    sd.shutdown();

    // A REOPEN finds the position already recorded: the open's walk covers
    // the head, so nothing is pending, and the feed re-derives nothing.
    let sd = spawn(dir.path());
    let port = sd.port();
    assert!(
        sd.daemon().feed_pending_region().is_none(),
        "FINDING: the reopen finds the committed position recorded, nothing to walk"
    );
    let reopened = changes_ok(port, Some(&open_session(port, CLAIMANT_PRINCIPAL)), &format!("since={before}"));
    assert_eq!(reopened, as_served, "the feed is unchanged across the reopen: the bare entry re-derives nothing");
    sd.shutdown();
}

/// P3 — NOTHING MOVES FOR A PRE-INSTALL PANIC (`operations.md` §4 row 34, the
/// compare's UNMOVED arm): the kernel's journal append armed to PANIC — an
/// unwind out of the commit region, BEFORE the install, which the §3 guard
/// repairs — the write answers `500 internal_panic` and NOTHING is recorded:
/// no position committed, so the door's catch compares the kernel's seq equal
/// and writes no bare entry. The feed is unchanged, the write path healthy
/// (the repair was clean, not a poison), and the next write commits. This is
/// the companion to `threads.rs`'s own JournalAppend-plus-failed-repair
/// claim, which drives the SAME seam to the poison path; here the repair
/// succeeds, so the board serves on.
#[test]
fn a_panic_before_the_commit_records_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let before = head(port);
    assert_eq!(
        entry_ats(&changes_ok(port, Some(&owner), &format!("since={before}"))),
        Vec::<u64>::new(),
        "nothing above the head yet"
    );

    sd.daemon().panic_at_the_next_kernel_step(Step::JournalAppend);
    let create = format!(r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}"}}"#);
    let (st, body) = http(port, "POST", "/op", Some(&owner), create.as_bytes());
    assert_eq!(st, 500, "the append panicked before the install: {}", text(&body));
    assert_eq!(json(&body)["error"].as_str(), Some("internal_panic"), "{}", text(&body));

    assert_eq!(
        head(port),
        before,
        "FINDING (the compare's unmoved arm): nothing committed, the kernel's guard repaired the unwind"
    );
    assert!(!writes_halted(port), "a clean repair leaves the write path healthy, not poisoned");
    assert_eq!(
        entry_ats(&changes_ok(port, Some(&owner), &format!("since={before}"))),
        Vec::<u64>::new(),
        "FINDING: no bare entry is invented for a write that committed nothing"
    );
    assert!(sd.daemon().feed_pending_region().is_none(), "nothing left pending");

    // The write path is healthy: the next write commits and is recorded.
    let next = acked_at(&op(port, Some(&owner), &create));
    assert_eq!(next, before + 1, "the next write commits at the next position");
    sd.shutdown();
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// The stale-edit refusal on the wire (wire.md §Arrangement, the typed
/// state; skep #442). An insert typed at the draft's current position lands
/// as before; the same frame typed at the state before that write is
/// `rejected` `arrangement_moved`, `permanent`, its `site` naming `as_of` —
/// the typed state, echoed — and `current`, the position the draft last
/// changed at; the refusal commits nothing — the head stands where the
/// landing left it and the feed carries no row above it — and the same text
/// typed at the current state lands. A frame without the member is
/// `malformed` at the door.
#[test]
fn a_stale_insert_is_refused_arrangement_moved_with_both_positions_and_leaves_no_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let mine = Some(owner.as_str());
    let minted = op(port, mine, &create_frame(CLAIMANT_ACCOUNT, Some(false)));
    let draft = acked_addr(&minted);
    let typed = minted["at"].as_u64().expect("the mint's position");
    // Typed at the draft's current state — its mint's — the insert lands.
    let landed = op(
        port,
        mine,
        &format!(r#"{{"op":"insert","doc":"{draft}","at":{{"subspace":"1","ordinal":"1"}},"values":["ab"],"as_of":{typed}}}"#),
    );
    let current = expect_resp(&landed, "ack_addr")["at"].as_u64().expect("the landing's position");
    assert!(current > typed);
    let head = head_position(port);
    assert_eq!(head, current, "the landing is the head");
    // Typed at the state before it: refused with both positions, no commit,
    // no row.
    let stale = op(
        port,
        mine,
        &format!(r#"{{"op":"insert","doc":"{draft}","at":{{"subspace":"1","ordinal":"2"}},"values":["x"],"as_of":{typed}}}"#),
    );
    assert_eq!(stale["resp"].as_str(), Some("rejected"), "{stale}");
    assert_eq!(
        (stale["op"].as_str(), stale["code"].as_str(), stale["disposition"].as_str()),
        (Some("insert"), Some("arrangement_moved"), Some("permanent")),
        "{stale}"
    );
    assert_eq!(
        (stale["site"]["as_of"].as_u64(), stale["site"]["current"].as_u64()),
        (Some(typed), Some(current)),
        "the two positions ride `site`: {stale}"
    );
    assert_eq!(stale["site"].as_object().map(|s| s.len()), Some(2), "and nothing else does: {stale}");
    assert!(stale.get("detail").is_none(), "{stale}");
    assert_eq!(head_position(port), head, "a refusal commits nothing");
    assert!(entry_ats(&changes_ok(port, mine, &format!("since={current}"))).is_empty(), "and appears in no feed row");
    // Typed at the current state, the same text lands.
    let again = op(
        port,
        mine,
        &format!(r#"{{"op":"insert","doc":"{draft}","at":{{"subspace":"1","ordinal":"2"}},"values":["x"],"as_of":{current}}}"#),
    );
    expect_resp(&again, "ack_addr");
    // Without the member the frame is `malformed` at the door (wire.md §The
    // request envelope): posted raw, past the two doors that type a frame.
    let (st, body) = http(
        port,
        "POST",
        "/op",
        mine,
        format!(r#"{{"op":"insert","doc":"{draft}","at":{{"subspace":"1","ordinal":"3"}},"values":["y"]}}"#).as_bytes(),
    );
    assert_eq!(st, 200);
    let bare = json(&body);
    assert_eq!((bare["code"].as_str(), bare["op"].as_str()), (Some("malformed"), Some("unparseable")), "{bare}");
    assert!(bare["detail"].as_str().is_some_and(|d| d.contains("missing field 'as_of'")), "{bare}");
}
