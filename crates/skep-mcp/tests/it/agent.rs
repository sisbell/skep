//! The fence: the adapter as an agent's door, each case keyed to its rulings.
//!
//! A1 signed only — its writes attested or testified, and no key stops startup;
//! A1b a principal under the claimant's account signs by reference with the
//! key enrolled in the set above; A2 the startup line names the refusing
//! seam and no ceremony tool is listed, nor `publish`; A3 the tools — every
//! wire op but `publish`, the shell's calls, the publication family's and
//! the merge family's among them, the apparatus — a publication landing a
//! version, a draft begun before version 1 told so and landing beside it,
//! its panel dying with the session and nothing sent twice, a daughter
//! merged through the merge tools — landed and taken back, withdrawn and
//! put back, its undo refused past the agent's own edit, settled by that
//! edit and landed with its claim and the agent's record — and another
//! account's draft side refused, a publication and a merge's landing over a
//! secret stopped, reported first and logged, and `fetch`'s image block,
//! resource blob, cap and cut stream; A4 `changes_since`
//! answering a published write after a position, `next` advancing; A5
//! `SKEP_BOARD` read and `SKEPD_URL` alone refused; A6 the session's life —
//! the key retired stops the process, and a relaunch refuses before serving,
//! a re-open the board refuses stops naming it, the board gone answers
//! `unreachable` and the adapter stays up (the restart's re-open is
//! `mcp.rs`'s); A7 a board rejection as data, an unreachable board as an
//! error, a write whose answer was lost unreachable, landing once, a write
//! refused `poisoned` landing at the restart, and a burst the board refuses
//! held, the bursts behind it waiting on `resolve`; A8 the TALK lines on
//! stderr alone and stdin's end closing the session. The daemon, the claim,
//! the library's walks and the driver are `common`'s.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::common::{base64_decode, draft_of, seeded_bytes, stage_of, stamped, FetchStreamHeld, Fixture, Launch, Mcp, WriteGuardHeld, AGENT_SPACE, CLAIMANT_ACCOUNT, CLAIMANT_DOC1};

/// The names no tool of the adapter's answers.
///
/// They are the ten ceremonial rows, the two media rows the shell does not
/// reach, the three calls the adapter makes of the shell itself (`op`,
/// `session`, `close`), the wire's `publish`, which the shell runs as its
/// `publication` family, and `allow`, a line its owner alone writes, at a
/// terminal.
const NOT_OFFERED: [&str; 18] = ["keygen", "fingerprint", "claim", "enroll", "bind", "recover", "rotate", "retire", "handoff", "accept", "upload", "restore", "op", "session", "close", "publish", "publish_cost", "allow"];

/// The six wire ops the first catalog lacked, `publish` aside.
const ADDED_OPS: [&str; 6] = ["effective_owner", "key_set", "retrieve_i", "content_frontier", "edition_claims", "universal_grants"];

/// The shell's calls and the apparatus, as tools.
///
/// The shell's calls take the publication family's four among them, the
/// read of a draft's standing and the price with no panel stood beside
/// them, and the merge family's four; the
/// apparatus is ten, the two text edits, the move of whole lines, the mark
/// of a draft, the diff since one, the restore of a draft's past state and
/// the catalog's help among them.
const ADAPTER_TOOLS: [&str; 27] = [
    "boards",
    "health",
    "probe",
    "search",
    "places",
    "held",
    "resolve",
    "publication_open",
    "publication_count",
    "publication_confirm",
    "publication_cancel",
    "publication_standing",
    "publication_price",
    "merge_compose",
    "merge_land",
    "merge_undo",
    "merge_withdraw",
    "session_info",
    "changes_since",
    "fetch",
    "replace_text",
    "edit_text",
    "move_lines",
    "mark_text",
    "diff_text",
    "restore_text",
    "help",
];

/// The adapter's cap on one fetch, as `media.rs` states it.
const MAX_FETCH_BYTES: usize = 8 * 1024 * 1024;

/// The `changes_since` entry at `at`, read from `since`, waited for: the
/// board's feed may trail the ack by a moment.
fn entry_at(mcp: &mut Mcp, since: u64, at: u64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let page = mcp.call_json("changes_since", json!({"since": since}));
        if let Some(entry) = page["entries"].as_array().and_then(|entries| entries.iter().find(|e| e["at"] == at)) {
            return entry.clone();
        }
        assert!(Instant::now() < deadline, "the entry at {at} never appeared after {since}: {page}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A1: the signed session writes, and no key stops startup.
///
/// `session_info` says `writes` true and names the claimant's key, and each
/// write lands under it: a publish-class mint's `/changes` row carries
/// `attest`, the entry's own signature, and a draft write's row the key's
/// fingerprint, the board's testimony (wire.md §The change feed: `key` on an
/// unsigned entry, `attest` on a signed one; the mutant with a bare fallback
/// lands them `key: "bare"` and `signed_session_required`). The startup line
/// names the key, the account and the session opened, which the clean stop's
/// line names again. With the key removed — a fresh, keyless store — startup
/// stops with the plain face (`no_key`) and serves nothing: an `initialize`
/// on stdin is answered by the end of stdout, exit 1.
#[test]
fn a1_the_signed_session_writes_and_no_key_stops_startup() {
    let fixture = Fixture::new("a1");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    let info = mcp.call_json("session_info", json!({}));
    assert_eq!((info["writes"].as_bool(), info["key"]["fingerprint"].as_str()), (Some(true), Some(fixture.fingerprint.as_str())), "{info}");
    let since = info["health"]["log_position"].as_u64().expect("the position");
    let edition = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT, "published": true}));
    let row = entry_at(&mut mcp, since, edition["at"].as_u64().expect("the commit's position"));
    assert!(row["attest"]["alg"].is_string() && row["attest"]["sig"].is_string(), "the publish-class mint landed attested: {row}");
    assert!(row.get("key").is_none(), "a signed entry's one authority is its signature: {row}");
    assert_eq!((row["class"].as_str(), &row["docs"]), (Some("published"), &json!([edition["addr"]])), "{row}");
    let draft = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let inserted = mcp.acked("insert", json!({"as_of": typed, "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["signed"]}));
    let row = entry_at(&mut mcp, since, inserted["at"].as_u64().expect("the commit's position"));
    assert_eq!(row["key"], fixture.fingerprint, "the draft write's testimony names the signing key: {row}");
    assert_eq!((row["class"].as_str(), &row["docs"]), (Some("drafts"), &json!([draft])), "{row}");
    let (status, log) = mcp.finish_logged();
    assert!(status.success(), "{status:?}");
    let signed = log.lines().find(|line| line.contains("signed as principal ")).unwrap_or_else(|| panic!("the startup line:\n{log}"));
    assert!(
        signed.contains(&format!("signed as principal 1 (account {CLAIMANT_ACCOUNT}) with the key {} (notebook) from ", fixture.fingerprint)),
        "the startup line names the key and the account:\n{log}"
    );
    let session = signed.split(" under session ").nth(1).and_then(|rest| rest.split(':').next()).unwrap_or_else(|| panic!("the session named: {signed}"));
    assert!(session.starts_with("s-") && log.contains(&format!("saving the index (session {session})")), "the session opened is the one the stop closes:\n{log}");
    // The key removed: a keyless store in its place.
    let keyless = fixture.dir.path().join("keyless");
    std::fs::create_dir_all(&keyless).expect("a keyless store");
    let mut stopped = Launch::over(&fixture, 1).env("SKEP_KEYSTORE", &keyless).logged().spawn();
    stopped.send_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}"#);
    assert!(stopped.stdout_closed(), "nothing is served");
    let status = stopped.wait_exit(Duration::from_secs(30)).expect("the adapter stopped");
    assert_eq!(status.code(), Some(1), "{status:?}");
    let log = stopped.log_holding(&["stopped before serving: no key to sign with: no_key"], Duration::from_secs(5));
    assert!(log.contains("keyless for this claimed board"), "the face in plain words:\n{log}");
    assert!(!log.contains("serving "), "the serving line never came:\n{log}");
}

/// A1b BY REFERENCE: a principal under the claimant's account — the agent
/// space `1.0.1.1` the claim delegated, which holds no key of its own —
/// opens with the store's one device key, enrolled in the set above it,
/// and writes under its own account: `session_info` names that principal,
/// its account and the claimant's key; a published document minted in its
/// account lands attested, and a draft written into testified by the key;
/// `effective_owner` seats the draft at the agent space (the mutant that
/// opens the session as the claimant answers principal 1 and account
/// `1.0.1`, and the draft's mint `not_owner`).
#[test]
fn a1b_a_principal_under_the_claimants_account_signs_by_reference() {
    let fixture = Fixture::new("a1b");
    let agent = fixture.agent_principal();
    assert_ne!(agent, 1, "the agent space's principal is its own");
    let mut mcp = Launch::over(&fixture, agent).logged().spawn();
    mcp.initialize();
    let info = mcp.call_json("session_info", json!({}));
    assert_eq!((info["principal"].as_u64(), info["account"].as_str(), info["writes"].as_bool()), (Some(agent), Some(AGENT_SPACE), Some(true)), "{info}");
    assert_eq!(info["key"]["fingerprint"], fixture.fingerprint, "the key enrolled above: {info}");
    let since = info["health"]["log_position"].as_u64().expect("the position");
    let edition = mcp.acked("create_new_document", json!({"account": AGENT_SPACE, "published": true}));
    let row = entry_at(&mut mcp, since, edition["at"].as_u64().expect("at"));
    assert!(row["attest"]["sig"].is_string() && row.get("key").is_none(), "the agent's publish-class mint landed attested: {row}");
    let draft = draft_of(&mut mcp, AGENT_SPACE);
    assert!(draft.starts_with(&format!("{AGENT_SPACE}.0.")), "a document of the agent space's own: {draft}");
    let typed = mcp.position();
    let inserted = mcp.acked("insert", json!({"as_of": typed, "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["by reference"]}));
    let row = entry_at(&mut mcp, since, inserted["at"].as_u64().expect("at"));
    assert_eq!(row["key"], fixture.fingerprint, "the draft write's testimony is the key above: {row}");
    let owner = mcp.call_json("effective_owner", json!({"addr": draft}));
    assert_eq!((owner["prefix"].as_str(), owner["principal"].as_u64()), (Some(AGENT_SPACE), Some(agent)), "{owner}");
    let set = mcp.call_json("key_set", json!({"account": AGENT_SPACE}));
    assert!(set["enrolled"].as_array().is_some_and(Vec::is_empty), "the agent space holds no key of its own: {set}");
    let (status, log) = mcp.finish_logged();
    assert!(status.success());
    assert!(log.contains(&format!("signed as principal {agent} (account {AGENT_SPACE}) with the key {}", fixture.fingerprint)), "{log}");
}

/// A2: no person is at the seam, so no ceremony tool is listed, nor `publish`.
///
/// The startup line on stderr names the refusing seam, `person seam: refuse`,
/// and `tools/list` names no ceremony, no `upload`, no `restore`, none of the
/// calls the adapter makes of the shell itself, and no `publish`, a
/// publication being the shell's to compose (the mutant that opens the shell
/// under the auto arm says `person seam: auto`).
#[test]
fn a2_the_startup_line_names_the_refusing_seam_and_no_ceremony_tool_is_listed() {
    let fixture = Fixture::new("a2");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    let log = mcp.log_holding(&["person seam: refuse"], Duration::from_secs(10));
    assert!(log.contains("person seam: refuse — no secret or consent moment is answered here"), "{log}");
    assert!(!log.contains("person seam: auto") && !log.contains("person seam: script"), "{log}");
    let names = mcp.tool_names();
    for not_offered in NOT_OFFERED {
        assert!(!names.iter().any(|n| n == not_offered), "`{not_offered}` is listed: {names:?}");
    }
    assert!(mcp.finish().success());
}

/// A3: every tool is listed, and a publication through MCP lands a version.
///
/// `tools/list` names every wire op but `publish` — the six the first catalog
/// lacked among them — the shell's calls, the publication family's four among
/// them, and the apparatus tools; and the publication: a published
/// document minted, a draft minted and written but never staged — its
/// `publication_open` refused `base_unrecorded` naming it and the reason
/// `no_record`, the board recording no base for it — then a draft staged
/// from the bare edition through `stage`, as the help topic PUBLISHING says,
/// and written: `publication_standing` telling where it stands with no
/// panel composed, `first`, and `at_head` once it has published;
/// `publication_open` holding its panel — no row, no
/// window, under every cap, `standing: first` and no draft left behind —
/// `publication_count` its four numbers
/// with nothing switched on, and `publication_confirm` acknowledging the
/// member `E.1`, reached by its own answer; the member read back, its
/// metadata naming the shot, and the panel gone with the acknowledgment —
/// `publication_count` answers `no_panel`, and `publication_cancel` `{}` all
/// the same.
#[test]
fn a3_every_tool_is_listed_and_a_publish_lands_a_version() {
    let fixture = Fixture::new("a3-tools");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let names = mcp.tool_names();
    for tool in ADDED_OPS.iter().chain(ADAPTER_TOOLS.iter()).chain(["insert", "make_link", "retrieve_v", "image", "doc_metadata", "window_ftt", "out_claims", "stage", "line_numbers"].iter()) {
        assert!(names.iter().any(|n| n == tool), "`{tool}` is listed: {names:?}");
    }
    // The shell's calls answer.
    let boards = mcp.call_json("boards", json!({}));
    assert_eq!(boards[0]["origin"], fixture.origin(), "{boards}");
    assert!(boards[0]["board"].as_str().is_some_and(|b| b.starts_with("b-")), "{boards}");
    let health = mcp.call_json("health", json!({}));
    assert_eq!(health["mode"], "CLAIMED-PERMISSIVE", "{health}");
    assert_eq!(mcp.call_json("probe", json!({}))["daemon"], "running");
    assert_eq!(mcp.call_json("held", json!({})), json!([]));
    let resolve = mcp.call_error("resolve", json!({"held": 1, "act": "drop"}));
    assert_eq!(resolve["name"], "no_such_held", "{resolve}");
    let listed = mcp.call_json("places", json!({}));
    assert!(listed["docs"].is_array() && listed["state"]["arm"].is_string(), "{listed}");
    let found = mcp.call_json("search", json!({"query": "hello", "opts": {"limit": 3}}));
    assert!(found["hits"].is_array() && found["state"]["arm"].is_string(), "{found}");
    let grants = mcp.call_json("universal_grants", json!({}));
    assert_eq!(grants["resp"], "universal_grants", "{grants}");
    // THE PUBLICATION: the shell composes the shot from the panel it holds.
    let edition = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT, "published": true}))["addr"].as_str().expect("the edition").to_string();
    let free = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    mcp.acked("insert", json!({"as_of": typed, "doc": free, "at": {"subspace": "1", "ordinal": "1"}, "values": ["abc"]}));
    let unrecorded = mcp.call_error("publication_open", json!({"draft": free, "doc": edition}));
    assert_eq!(
        (&unrecorded["name"], &unrecorded["draft"], &unrecorded["doc"], &unrecorded["reason"]),
        (&json!("base_unrecorded"), &json!(free), &json!(edition), &json!("no_record")),
        "the board records no base for a draft never staged: {unrecorded}"
    );
    let draft = stage_of(&mut mcp, &edition);
    let typed = mcp.position();
    mcp.acked("insert", json!({"as_of": typed, "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["abc"]}));
    let image = mcp.call_json("image", json!({"d": draft, "region": [{"start": "1.1", "width": "0.3"}]}));
    assert_eq!(image["resp"], "ispans", "{image}");
    let run = &image["ispans"][0];
    assert_eq!(mcp.call_json("publication_standing", json!({"draft": draft, "doc": edition})), json!({"base": edition, "standing": "first", "left_behind": []}), "the standing read alone: the base the board records, no panel composed");
    let panel = mcp.call_json("publication_open", json!({"draft": draft, "doc": edition}));
    assert_eq!((&panel["rows"], &panel["windows"], &panel["price"]["over"]), (&json!([]), &json!([]), &json!([])), "no link, no window, under every cap: {panel}");
    assert_eq!((&panel["standing"], &panel["left_behind"]), (&json!("first"), &json!([])), "the bare edition's chain is empty, and no other draft stands on it: {panel}");
    let counted = mcp.call_json("publication_count", json!({}));
    assert_eq!(counted["count"], json!({"l": 0, "n": 0, "r": 0, "e": 0, "claim": false, "read_with": [], "supersede": []}), "{counted}");
    let acked = mcp.call_json("publication_confirm", json!({}));
    let member = format!("{edition}.1");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str(), acked["via"].as_str()), (Some("acknowledged"), Some(member.as_str()), Some("answer")), "{acked}");
    let read = mcp.call_json("retrieve_v", json!({"specs": [{"doc": member, "span": {"start": "1.1", "width": "0.3"}}]}));
    assert_eq!(read["items"], json!([{"content": "abc"}]), "{read}");
    let meta = mcp.call_json("doc_metadata", json!({"docs": [member]}))["docs"][0].clone();
    assert_eq!((meta["doc"].as_str(), meta["published"].as_bool()), (Some(edition.as_str()), Some(true)), "{meta}");
    assert_eq!(meta["placed"].as_str(), Some("3"), "the shot's three positions: {meta}");
    let gone = mcp.call_error("publication_count", json!({}));
    assert_eq!(gone["name"], "no_panel", "the panel went with the acknowledgment: {gone}");
    assert_eq!(mcp.call_json("publication_cancel", json!({})), json!({}), "a cancel with no panel standing answers {{}}");
    assert_eq!(mcp.call_json("publication_standing", json!({"draft": draft, "doc": edition})), json!({"base": member, "standing": "at_head", "left_behind": []}), "the board moved the draft's base to the member it made, the head");
    let frontier = mcp.call_json("content_frontier", json!({"doc": draft}));
    assert_eq!(frontier["resp"], "frontier", "{frontier}");
    let by_identity = mcp.call_json("retrieve_i", json!({"spans": [{"start": run["i_start"], "width": "3"}]}));
    assert_eq!(by_identity["resp"], "i_delivery", "{by_identity}");
    assert!(mcp.finish().success());
}

/// A3: what is shared with everybody is read page by page through its tool, as its card says,
/// past an address of 1 MB that is given back as it came; and with no page named the answer is
/// the whole or a refusal, never a part.
#[test]
fn a3_what_is_shared_with_everybody_is_read_through_its_pages_past_a_heavy_address() {
    let fixture = Fixture::alone("a3-everybody");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let heavy = |k: usize| format!("{CLAIMANT_ACCOUNT}.{k}{}", format!(".{}", "9".repeat(4_096)).repeat(252));
    let drafts = [draft_of(&mut mcp, CLAIMANT_ACCOUNT), draft_of(&mut mcp, CLAIMANT_ACCOUNT)];
    let mut shared: Vec<String> = drafts.to_vec();
    shared.push(heavy(700));
    shared.push(format!("{CLAIMANT_ACCOUNT}.800"));
    for prefix in &shared {
        fixture.share_with_everybody(prefix);
    }
    for n in [1, 3, 200] {
        let (mut told, mut cur, mut pages) = (Vec::new(), Value::Null, 0);
        loop {
            let page = mcp.call_json("universal_grants", json!({"cur": cur, "n": n}));
            told.extend(page["rows"].as_array().expect("rows").iter().map(|row| row["prefix"].as_str().expect("a prefix").to_string()));
            pages += 1;
            if page["exhausted"] == true {
                break;
            }
            cur = page["next"].clone();
        }
        assert!(told == shared, "{n} a page: {} rows in {pages} pages", told.len());
        assert_eq!(pages, shared.len().div_ceil(n), "{n} a page");
    }
    assert_eq!(mcp.call_json("universal_grants", json!({}))["rows"].as_array().map(Vec::len), Some(4));
}

/// A3: the price with no panel, through the adapter, in both its forms.
///
/// A draft staged from an edition and written: `publication_price` answers
/// its price and the board's five budgets with no panel stood —
/// `publication_count` after it answers `no_panel` — and the price is the
/// one `publication_open` then answers for the same members. With that
/// panel standing, a price of the same draft over another selection leaves
/// it as it stood: its next count answers as before. The draft published,
/// a new edition's own frame — the mint form with its account, ispans of
/// the published words and a set it is read with, no draft named — is
/// priced by one call: the figures and the budgets a `publish_cost` of the
/// same members answers the same principal, the board's head where it
/// stood and no document minted (the mutants that stand the price's panel,
/// answer a figure of the adapter's own, leave a budget out or mint a draft
/// to price the frame answer otherwise).
#[test]
fn a3_the_price_with_no_panel_answers_the_opens_price_and_a_frames_with_nothing_minted() {
    let fixture = Fixture::new("a3-price");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let racer = fixture.racer(1);
    let edition = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT, "published": true}))["addr"].as_str().expect("the edition").to_string();
    let draft = stage_of(&mut mcp, &edition);
    let typed = mcp.position();
    let minted = mcp.acked("insert", json!({"as_of": typed, "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["abc def"]}));
    let budgets = ["read_budget", "entry_budget", "byte_budget", "unit_budget", "position_budget"];

    // THE DRAFT's FORM: the open's price, and no panel.
    let members = json!({"draft": draft, "doc": edition});
    let priced = mcp.call_json("publication_price", members.clone());
    assert!(budgets.iter().all(|budget| priced[budget].as_u64().is_some_and(|n| n > 0)) && priced["price"]["over"] == json!([]), "a price and the board's five budgets: {priced}");
    assert_eq!(mcp.call_error("publication_count", json!({}))["name"], "no_panel", "the price stood no panel");
    let panel = mcp.call_json("publication_open", members.clone());
    assert_eq!(priced["price"], panel["price"], "the price publication_open answers for the same members");
    let count = |mcp: &mut Mcp| {
        let mut counted = mcp.call_json("publication_count", json!({}));
        counted["statement"].take().as_str().expect("each count has a name of its own");
        counted
    };
    let counted = count(&mut mcp);
    let first = minted["addr"].as_str().and_then(|addr| addr.rsplit('.').next()).and_then(|n| n.parse::<u64>().ok()).expect("the first byte's ordinal");
    let part = mcp.call_json("publication_price", json!({"draft": draft, "doc": edition, "selection": [{"origin": draft, "i_start": first, "width": 3}]}));
    assert_eq!((part["price"]["values"].as_u64(), priced["price"]["values"].as_u64()), (Some(3), Some(7)), "a part priced beside the panel: {part}");
    assert_eq!(count(&mut mcp), counted, "the standing panel answers its next count as before");
    let acked = mcp.call_json("publication_confirm", json!({}));
    assert_eq!(acked["outcome"], "acknowledged", "{acked}");

    // THE FRAME's FORM: a new edition's own frame, no draft standing.
    let frame = json!({
        "mint": true, "account": CLAIMANT_ACCOUNT,
        "ispans": [{"origin": edition, "i_start": format!("{edition}.0.1.1"), "width": "3"}, {"origin": edition, "i_start": format!("{edition}.0.1.5"), "width": "3"}],
        "read_with": [edition],
    });
    let (head, listed) = (racer.head(), mcp.call_json("places", json!({}))["docs"].as_array().map(Vec::len));
    let priced = mcp.call_json("publication_price", frame.clone());
    let mut asked = frame.clone();
    asked["op"] = json!("publish_cost");
    let raw = racer.op(&asked);
    assert_eq!(raw["resp"], "publish_cost", "the premise: {raw}");
    let n = |member: &str| raw[member].as_u64().unwrap_or_else(|| panic!("`{member}`: {raw}"));
    let entry_reads = n("homes") * n("entries");
    assert_eq!(
        (priced["price"]["units"].as_u64(), priced["price"]["reads"].as_u64(), priced["price"]["entry_reads"].as_u64(), priced["price"]["bytes"].as_u64()),
        (Some(n("units")), Some(entry_reads + n("rewindow") + n("fence") + n("by_reference")), Some(entry_reads), Some(n("staged_bytes"))),
        "the board's figures, as a publish_cost of the same members answers them: {priced} against {raw}"
    );
    for budget in budgets {
        assert_eq!(priced[budget], raw[budget], "{budget} is the board's own");
    }
    assert_eq!((&priced["price"]["lists"], &priced["price"]["over"]), (&json!([2, 0, 0, 0, 1, 0, 0, 0, 0, 0]), &json!([])), "the lists read off the frame: {priced}");
    assert_eq!((racer.head(), mcp.call_json("places", json!({}))["docs"].as_array().map(Vec::len)), (head, listed), "the head unmoved, nothing minted");
    assert_eq!(mcp.call_error("publication_count", json!({}))["name"], "no_panel", "and no panel stood");
    // The raw read is no tool of the adapter's: the price serves it.
    let v = mcp.request("tools/call", json!({"name": "publish_cost", "arguments": frame}));
    assert!(v["error"]["code"] == json!(-32602) && v["error"]["message"].as_str().is_some_and(|m| m.contains("'publish_cost'")), "{v}");
    assert!(mcp.finish().success());
}

/// A3: a draft begun before version 1 publishes beside it, as its daughter.
///
/// Two drafts are staged from the bare edition and written. The later one's
/// `publication_open` holds `standing: first` and its confirm lands `E.1`.
/// The earlier one's open then answers `standing: superseded_first` — told,
/// no refusal, no draft left behind — and its confirm is acknowledged
/// `E.1.1`, version 1's daughter, holding its words, while the edition still
/// reads version 1 (the mutant that refuses the open by name answers an
/// error here; the one that lands the trunk's next member answers `E.2`).
#[test]
fn a3_a_draft_begun_before_version_one_publishes_beside_it_as_its_daughter() {
    let fixture = Fixture::new("a3-daughter");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let edition = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT, "published": true}))["addr"].as_str().expect("the edition").to_string();
    let early = stage_of(&mut mcp, &edition);
    let typed = mcp.position();
    mcp.acked("insert", json!({"as_of": typed, "doc": early, "at": {"subspace": "1", "ordinal": "1"}, "values": ["early"]}));
    let first = stage_of(&mut mcp, &edition);
    let typed = mcp.position();
    mcp.acked("insert", json!({"as_of": typed, "doc": first, "at": {"subspace": "1", "ordinal": "1"}, "values": ["abc"]}));
    let panel = mcp.call_json("publication_open", json!({"draft": first, "doc": edition, "readable_drafts": [first], "published": [edition]}));
    assert_eq!(panel["standing"], "first", "{panel}");
    let acked = mcp.call_json("publication_confirm", json!({}));
    let member = format!("{edition}.1");
    assert_eq!(acked["member"].as_str(), Some(member.as_str()), "{acked}");
    let panel = mcp.call_json("publication_open", json!({"draft": early, "doc": edition, "readable_drafts": [early], "published": [edition]}));
    assert_eq!((&panel["standing"], &panel["left_behind"]), (&json!("superseded_first"), &json!([])), "begun before version 1: told, not refused, and a daughter leaves no draft behind: {panel}");
    let acked = mcp.call_json("publication_confirm", json!({}));
    let daughter = format!("{edition}.1.1");
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str(), acked["via"].as_str()), (Some("acknowledged"), Some(daughter.as_str()), Some("answer")), "version 1's daughter: {acked}");
    let read = mcp.call_json("retrieve_v", json!({"specs": [{"doc": daughter, "span": {"start": "1.1", "width": "0.5"}}]}));
    assert_eq!(read["items"], json!([{"content": "early"}]), "{read}");
    let head = mcp.call_json("retrieve_v", json!({"specs": [{"doc": edition, "span": {"start": "1.1", "width": "0.3"}}]}));
    assert_eq!(head["items"], json!([{"content": "abc"}]), "the edition still reads version 1: {head}");
    assert!(mcp.finish().success());
}

/// A3: a publication's panel dies with the session, and nothing is sent twice.
///
/// A panel is opened, then the board restarts, every token dying with it and
/// the session re-opened silently under a fresh reference: the confirm that
/// follows — the death met at its own read, or found met by the shell's feed
/// thread — answers `no_panel` (isError), the panel gone with the session
/// that held it, and the member it would have minted is not registered; a
/// fresh open and its confirm then publish that member, once (the mutant whose
/// shell keeps a dead session's panels publishes at the first confirm).
#[test]
fn a3_a_publications_panel_dies_with_the_session_and_nothing_is_sent_twice() {
    let mut fixture = Fixture::new("a3-panel");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    let edition = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT, "published": true}))["addr"].as_str().expect("the edition").to_string();
    let draft = stage_of(&mut mcp, &edition);
    let typed = mcp.position();
    mcp.acked("insert", json!({"as_of": typed, "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["abc"]}));
    let open = json!({"draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]});
    let panel = mcp.call_json("publication_open", open.clone());
    assert_eq!(panel["rows"], json!([]), "premise: a panel stands: {panel}");
    fixture.restart();
    let gone = mcp.call_json("publication_confirm", json!({}));
    assert_eq!((gone["arm"].as_str(), gone["became"].as_str(), gone["draft"].as_str()), (Some("other_statement"), Some("given_up"), Some(draft.as_str())), "the panel died with its session, and the yes to it is told so: {gone}\n{}", mcp.log());
    assert_eq!(mcp.call_error("publication_count", json!({}))["name"], "no_panel");
    let member = format!("{edition}.1");
    let unminted = mcp.call_json("doc_metadata", json!({"docs": [member]}));
    assert_eq!(unminted["docs"][0]["code"].as_str(), Some("doc_not_registered"), "nothing was published, the member refused in its place: {unminted}");
    mcp.call_json("publication_open", open);
    let acked = mcp.call_json("publication_confirm", json!({}));
    assert_eq!((acked["outcome"].as_str(), acked["member"].as_str()), (Some("acknowledged"), Some(member.as_str())), "published once: {acked}");
    let (status, log) = mcp.finish_logged();
    assert!(status.success(), "{status:?}\n{log}");
    assert!(log.contains("re-opened under a fresh reference"), "premise: the session was re-opened:\n{log}");
}

/// The text of `doc`'s first `width` positions, read through the adapter.
fn text_of(mcp: &mut Mcp, doc: &str, width: u64) -> String {
    let read = mcp.call_json("retrieve_v", json!({"specs": [{"doc": doc, "span": {"start": "1.1", "width": format!("0.{width}")}}]}));
    read["items"].as_array().into_iter().flatten().map(|item| item["content"].as_str().unwrap_or("")).collect()
}

/// A3 MERGING: a daughter merged through the merge tools, settled by the
/// agent's own edit and published with its claim and the agent's record.
///
/// The family: E published as E.1 from a draft D; S staged from E.1; D goes
/// on to E.2; S, behind, publishes as the daughter E.1.1, both adding at one
/// spot, an `order` gap. `merge_compose {doc: E, alternative: E.1.1}` lands
/// into a fresh draft, the gap unsettled; `merge_undo {}` takes it back, the
/// draft reading E.2's words again, and a second answers `no_merge`
/// (isError). A draft L staged from E.2 takes the merge by `into`;
/// `merge_withdraw {draft: L}` keeps its words and clears the marker, and
/// `merge_undo {draft: L, withdrawal}` puts it back. The agent deletes both
/// additions whole in L: `merge_undo {}` is then the board's
/// `arrangement_moved`, as data, L unchanged — an agent's undo is typed at
/// the write it takes back, never at its own last ack — and `merge_compose`
/// into L again re-opens it, the gap settled `agent`. `merge_land` with the
/// gap's resolution publishes E.3 with `supersede: [E.1.1]`, and
/// `merge_compose` of the daughter then answers `merged`, its record's gap
/// resolved `agent`. A draft the agent seat stages from E.1, named as
/// `draft`, is refused `base_unknown` (isError), the board's position
/// unmoved (the mutants that type an agent's undo at its own last ack,
/// which takes its edit back with the merge, and that record a person as
/// the merger).
#[test]
fn a3_a_merge_lands_settles_by_the_agents_edit_and_publishes_with_its_claim() {
    let fixture = Fixture::new("a3-merge");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    // The family.
    let edition = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT, "published": true}))["addr"].as_str().expect("the edition").to_string();
    let publish = |mcp: &mut Mcp, draft: &str| -> String {
        mcp.call_json("publication_open", json!({"draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]}));
        let acked = mcp.call_json("publication_confirm", json!({}));
        acked["member"].as_str().unwrap_or_else(|| panic!("a member: {acked}")).to_string()
    };
    let insert = |mcp: &mut Mcp, doc: &str, ordinal: &str, text: &str| -> Value {
        let typed = mcp.position();
        mcp.acked("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": ordinal}, "values": [text]}))
    };
    let (e1, e2, e11, e3) = (format!("{edition}.1"), format!("{edition}.2"), format!("{edition}.1.1"), format!("{edition}.3"));
    let d = stage_of(&mut mcp, &edition);
    insert(&mut mcp, &d, "1", "the fox");
    assert_eq!(publish(&mut mcp, &d), e1);
    let s = stage_of(&mut mcp, &e1);
    insert(&mut mcp, &s, "8", " today");
    insert(&mut mcp, &d, "8", " jumps");
    assert_eq!(publish(&mut mcp, &d), e2);
    assert_eq!(publish(&mut mcp, &s), e11, "the daughter beside E.2");
    // Composed into a fresh draft, and taken back.
    let landed = mcp.call_json("merge_compose", json!({"doc": edition, "alternative": e11}));
    let gaps = landed["gaps"].as_array().unwrap_or_else(|| panic!("the gap report: {landed}"));
    assert_eq!((landed["outcome"].as_str(), landed["fresh"].as_bool(), gaps.len()), (Some("landed"), Some(true), 1), "{landed}");
    assert_eq!((gaps[0]["kind"].as_str(), gaps[0]["settled"].as_bool(), &gaps[0]["resolved_by"]), (Some("order"), Some(false), &Value::Null), "one order gap at its default: {landed}");
    let fresh = landed["into"].as_str().expect("the fresh draft").to_string();
    assert_eq!(text_of(&mut mcp, &fresh, 20).len(), 19, "M landed in the fresh draft");
    let undone = mcp.call_json("merge_undo", json!({}));
    assert_eq!(undone["draft"].as_str(), Some(fresh.as_str()), "{undone}");
    assert_eq!(text_of(&mut mcp, &fresh, 20), "the fox jumps", "the fresh draft reads E.2's words again");
    assert_eq!(mcp.call_error("merge_undo", json!({}))["name"], "no_merge", "the composition went with its undo");
    // Composed into a named draft, withdrawn, and put back.
    let l = stage_of(&mut mcp, &e2);
    let landed = mcp.call_json("merge_compose", json!({"doc": edition, "alternative": e11, "into": l}));
    assert_eq!((landed["outcome"].as_str(), landed["into"].as_str(), landed["fresh"].as_bool()), (Some("landed"), Some(l.as_str()), Some(false)), "{landed}");
    let (landed_at, gap) = (landed["position"].as_u64().expect("the landing's position"), landed["gaps"][0]["id"].as_u64().expect("the gap's id"));
    let withdrawn = mcp.call_json("merge_withdraw", json!({"draft": l}));
    let withdrawal = withdrawn["position"].as_u64().unwrap_or_else(|| panic!("the withdrawal's position: {withdrawn}"));
    assert!(mcp.call_json("doc_metadata", json!({"docs": [l]}))["docs"][0]["merge"].is_null(), "the marker cleared");
    assert_eq!(text_of(&mut mcp, &l, 20).len(), 19, "the words kept");
    let put_back = mcp.call_json("merge_undo", json!({"draft": l, "withdrawal": withdrawal}));
    let put_back_at = put_back["position"].as_u64().unwrap_or_else(|| panic!("the put-back's position: {put_back}"));
    assert_eq!(mcp.call_json("doc_metadata", json!({"docs": [l]}))["docs"][0]["merge"]["sides"], json!([e11]), "the marker put back");
    // The agent's own edit: the undo refused past it, the gap settled by it.
    let typed = mcp.position();
    let deleted = mcp.acked("delete", json!({"doc": l, "p": {"subspace": "1", "ordinal": "8"}, "width": "12", "as_of": typed}));
    assert_eq!(text_of(&mut mcp, &l, 20), "the fox");
    let before = mcp.position();
    let moved = mcp.call_json("merge_undo", json!({}));
    assert_eq!(
        (moved["kind"].as_str(), moved["name"].as_str(), moved["site"]["current"].as_u64()),
        (Some("refused"), Some("arrangement_moved"), deleted["at"].as_u64()),
        "the undo refused past the agent's edit, as data: {moved}"
    );
    assert!(moved["site"]["as_of"].as_u64().is_some_and(|as_of| as_of == landed_at || as_of == put_back_at), "typed at the write it takes back, never at the agent's own last ack: {moved}");
    assert_eq!((text_of(&mut mcp, &l, 20), mcp.position()), ("the fox".to_string(), before), "nothing changed");
    let reopened = mcp.call_json("merge_compose", json!({"doc": edition, "alternative": e11, "into": l}));
    assert_eq!(
        (reopened["outcome"].as_str(), reopened["gaps"][0]["settled"].as_bool(), reopened["gaps"][0]["resolved_by"].as_str()),
        (Some("reopened"), Some(true), Some("agent")),
        "the re-open reads the gap settled by the agent's edit: {reopened}"
    );
    // The landing, its claim and the record.
    let landed = mcp.call_json("merge_land", json!({"resolutions": {gap.to_string(): "omit"}, "as_of": reopened["as_of"]}));
    assert_eq!((landed["outcome"].as_str(), landed["member"].as_str(), &landed["supersede"]), (Some("landed"), Some(e3.as_str()), &json!([e11])), "{landed}");
    assert_eq!(text_of(&mut mcp, &e3, 20), "the fox");
    let merged = mcp.call_json("merge_compose", json!({"doc": edition, "alternative": e11}));
    assert_eq!((merged["outcome"].as_str(), merged["member"].as_str()), (Some("merged"), Some(e3.as_str())), "{merged}");
    let record_gap = merged["record"]["gaps"].as_array().and_then(|gaps| gaps.iter().find(|g| g["id"].as_u64() == Some(gap))).unwrap_or_else(|| panic!("the gap in the record: {merged}"));
    assert_eq!(record_gap["resolved_by"].as_str(), Some("agent"), "the record names the agent as the merger: {merged}");
    // Another account's draft side.
    let seat = fixture.bare_session(fixture.agent_principal());
    let theirs = fixture.write(&seat, json!({"op": "stage", "from": e1}));
    let before = mcp.position();
    let refused = mcp.call_error("merge_compose", json!({"doc": edition, "draft": theirs}));
    assert_eq!((refused["name"].as_str(), refused["side"].as_str()), (Some("base_unknown"), Some(theirs.as_str())), "{refused}");
    assert_eq!(mcp.position(), before, "nothing written");
    assert!(mcp.finish().success());
}

/// THE LAST ANSWER BEFORE SOMETHING IS PUBLISHED SAYS THAT IT IS FOR GOOD, in a
/// member of its own: the opening of a publication, of a new version and of a page of its
/// own, and the report of a merge that a landing would publish, made and found again. A
/// draft that is made, typed in and read says nothing of it, and neither do an opening
/// whose draft went out before and a merge that is public already.
#[test]
fn the_answer_ahead_of_a_publication_says_that_it_is_for_good() {
    let fixture = Fixture::new("for-good");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let says = |answer: &Value| match &answer["for_good"] {
        Value::Null => false,
        said => {
            let said = said.as_str().unwrap_or_else(|| panic!("one sentence: {answer}"));
            assert!(said.contains("is public for good") && said.contains("skep cannot take it back") && said.ends_with('.') && !said.contains('\n'), "{said}");
            true
        }
    };
    let edition = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT, "published": true}))["addr"].as_str().expect("the edition").to_string();
    let insert = |mcp: &mut Mcp, doc: &str, ordinal: &str, text: &str| -> Value {
        let typed = mcp.position();
        mcp.acked("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": ordinal}, "values": [text]}))
    };
    let open = |mcp: &mut Mcp, draft: &str| mcp.call_json("publication_open", json!({"draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]}));
    let d = stage_of(&mut mcp, &edition);
    assert!(!says(&insert(&mut mcp, &d, "1", "the fox")), "a draft goes to nobody");
    assert!(!says(&mcp.call_json("doc_metadata", json!({"docs": [d]}))) && !says(&mcp.call_json("publication_standing", json!({"draft": d, "doc": edition}))));
    assert!(says(&open(&mut mcp, &d)));
    assert!(!says(&mcp.call_json("publication_confirm", json!({}))), "it is said ahead of the act");
    let own = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    insert(&mut mcp, &own, "1", "a page");
    let by_itself = json!({"draft": own, "mint": CLAIMANT_ACCOUNT});
    assert!(says(&mcp.call_json("publication_open", by_itself.clone())));
    assert_eq!(mcp.call_json("publication_confirm", json!({}))["outcome"], "acknowledged");
    let went_out = mcp.call_json("publication_open", by_itself);
    assert!(went_out["already_published"].is_object() && !says(&went_out), "no such act follows: {went_out}");
    mcp.call_json("publication_cancel", json!({}));
    // A merge, landed in a draft and found there again.
    let s = stage_of(&mut mcp, &format!("{edition}.1"));
    insert(&mut mcp, &s, "8", " today");
    insert(&mut mcp, &d, "8", " jumps\n");
    open(&mut mcp, &d);
    assert_eq!(mcp.call_json("publication_confirm", json!({}))["outcome"], "acknowledged");
    open(&mut mcp, &s);
    let beside = mcp.call_json("publication_confirm", json!({}))["member"].as_str().expect("a version beside").to_string();
    let landed = mcp.call_json("merge_compose", json!({"doc": edition, "alternative": beside}));
    assert!(landed["outcome"] == "landed" && says(&landed), "{landed}");
    let into = landed["into"].as_str().expect("the draft").to_string();
    let reopened = mcp.call_json("merge_compose", json!({"doc": edition, "alternative": beside, "into": into}));
    assert!(reopened["outcome"] == "reopened" && says(&reopened), "{reopened}");
    assert!(mcp.finish().success());
}

/// A3 A SECRET IN THE WORDS: an agent's confirm, and its landing of a merge,
/// over a draft that holds a service's token publish nothing, and tell the
/// agent first to report it.
///
/// The answer opens with a block of plain text, the token by its kind and its
/// place and whose the next act is; the JSON after it is the shell's, arm
/// `leak_gate`; and the board stands where it stood. The adapter's log has one
/// line for each, by kind and place. No answer and no line holds a word of the
/// token.
#[test]
fn a3_a_publication_over_a_secret_publishes_nothing_and_is_reported_first() {
    let fixture = Fixture::new("a3-secret");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    let token = ["gh", "p_", &"a1B2c3".repeat(6)].concat();
    let edition = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT, "published": true}))["addr"].as_str().expect("the edition").to_string();
    let insert = |mcp: &mut Mcp, doc: &str, ordinal: usize, text: &str| {
        let typed = mcp.position();
        mcp.acked("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": ordinal.to_string()}, "values": [text]}));
    };
    let open = |mcp: &mut Mcp, draft: &str| mcp.call_json("publication_open", json!({"draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]}));
    // E.1 and E.2, and a draft S of E.1's own that holds the token.
    let d = stage_of(&mut mcp, &edition);
    insert(&mut mcp, &d, 1, "the fox");
    open(&mut mcp, &d);
    assert_eq!(mcp.call_json("publication_confirm", json!({}))["outcome"], "acknowledged");
    let s = stage_of(&mut mcp, &format!("{edition}.1"));
    insert(&mut mcp, &s, 8, &format!("\nkey {token}"));
    insert(&mut mcp, &d, 1, "see ");
    open(&mut mcp, &d);
    assert_eq!(mcp.call_json("publication_confirm", json!({}))["outcome"], "acknowledged");
    // The confirm, and the landing of the merge that holds S's words.
    let refused = |mcp: &mut Mcp, tool: &str, draft: &str| {
        let before = mcp.position();
        let (report, answer) = mcp.call_stopped(tool, json!({}));
        let one = &answer["matches"][0];
        assert_eq!((answer["outcome"].as_str(), answer["arm"].as_str(), answer["matches"].as_array().map(Vec::len)), (Some("refused"), Some("leak_gate"), Some(1)), "{answer}");
        assert_eq!((one["kind"].as_str(), one["draft"].as_str(), one["line"].as_u64()), (Some("a token of GitHub's"), Some(draft), Some(2)), "{answer}");
        let place = format!("a token of GitHub's in draft {draft}, line 2, position {}", one["position"]);
        assert!(report.starts_with("REPORT THIS FIRST, to the person who answers for you: nothing was published") && report.contains(&format!("\n- {place}\n")), "{report}");
        assert_eq!(mcp.position(), before, "{tool}: nothing written at the board");
        assert!(!report.contains(&token) && !answer.to_string().contains(&token), "{tool}: no word of the token");
        mcp.log_holding(&[&format!("`{tool}` published nothing: the check for secrets found {place}")], Duration::from_secs(10))
    };
    open(&mut mcp, &s);
    refused(&mut mcp, "publication_confirm", &s);
    mcp.call_json("publication_cancel", json!({}));
    let landed = mcp.call_json("merge_compose", json!({"doc": edition, "draft": s}));
    let into = landed["into"].as_str().unwrap_or_else(|| panic!("landed: {landed}")).to_string();
    let log = refused(&mut mcp, "merge_land", &into);
    assert_eq!(log.lines().filter(|line| line.contains("published nothing")).count(), 2, "one line for each: {log}");
    assert!(!log.contains(&token), "no word of the token in the log: {log}");
    assert!(mcp.finish().success());
}

/// A3 A VALUE ITS OWNER LET PASS: an agent's first confirm sends nothing and tells
/// it, by its kind, its place and the owner's line; the next sends, and answers
/// the same. The agent is asked no report of it, and the adapter's log has one
/// line, for the person. No answer and no line holds a word of the value; and no
/// tool writes such a line.
#[test]
fn a3_a_value_let_pass_is_told_before_it_goes_out_and_after() {
    let fixture = Fixture::new("a3-let-pass");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    assert!(!mcp.tool_names().iter().any(|name| name.contains("allow")), "no tool writes one");
    let token = ["gh", "p_", &"d4E5f6".repeat(6)].concat();
    let edition = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT, "published": true}))["addr"].as_str().expect("the edition").to_string();
    let draft = stage_of(&mut mcp, &edition);
    let typed = mcp.position();
    mcp.acked("insert", json!({"as_of": typed, "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": [format!("a\nkey {token}\n")]}));
    let line = fixture.let_pass(&draft);
    mcp.call_json("publication_open", json!({"draft": draft, "doc": edition, "readable_drafts": [draft], "published": [edition]}));
    let before = mcp.position();
    let restated = mcp.call_json("publication_confirm", json!({}));
    let said = json!([{"kind": "a token of GitHub's", "draft": draft, "line": 2, "position": 7, "by": line}]);
    assert_eq!((&restated["outcome"], &restated["let_pass"], mcp.position()), (&json!("restated"), &said, before), "{restated}");
    let acked = mcp.call_json("publication_confirm", json!({}));
    assert_eq!((&acked["outcome"], &acked["let_pass"], &acked["none_found"]), (&json!("acknowledged"), &said, &Value::Null), "{acked}");
    let told = format!("`publication_confirm` published what the owner lets past the check for secrets: a token of GitHub's in draft {draft}, line 2, position 7, by the owner's line {line}");
    let log = mcp.log_holding(&[&told], Duration::from_secs(10));
    assert_eq!(log.matches("lets past the check").count(), 1, "{log}");
    for said in [restated.to_string(), acked.to_string(), log] {
        assert!(!said.contains(&token) && !said.contains(&token[4..20]) && !said.contains("REPORT THIS FIRST"), "{said}");
    }
    assert!(mcp.finish().success());
}

/// A3 FETCH (rulings 1 (a) and 2 (a)): a seeded PNG comes back as an IMAGE
/// block with its type sniffed off the magic and its bytes intact; a blob
/// that is no image as an embedded RESOURCE blob of
/// `application/octet-stream` at the fetch's own URI; a file one byte past
/// the cap is refused `isError` naming the cap, no byte read; one at the
/// cap answers whole; a value that is no cell is the board's own verdict,
/// data (the mutant without the cap answers the oversized file; the sniff
/// answering every file as a blob hands the PNG back as a resource).
#[test]
fn a3_fetch_answers_an_image_block_a_resource_blob_and_refuses_past_the_cap() {
    let fixture = Fixture::new("a3-fetch");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let png = seeded_bytes(1_000, 1, b"\x89PNG\r\n\x1a\n");
    let png_cell = fixture.seed_picture(&png);
    let (is_error, block) = mcp.call_block("fetch", json!({"i": png_cell}));
    assert!(!is_error, "{block}");
    assert_eq!((block["type"].as_str(), block["mimeType"].as_str()), (Some("image"), Some("image/png")), "{block}");
    assert_eq!(base64_decode(block["data"].as_str().expect("base64")), png, "the bytes intact");
    let plain = seeded_bytes(2_000, 2, b"SKEP");
    let plain_cell = fixture.seed_picture(&plain);
    let (is_error, block) = mcp.call_block("fetch", json!({"i": plain_cell}));
    assert!(!is_error, "{block}");
    assert_eq!(block["type"], "resource", "{block}");
    assert_eq!(block["resource"]["mimeType"], "application/octet-stream", "{block}");
    assert_eq!(block["resource"]["uri"], format!("{}/blob?i={plain_cell}", fixture.origin()), "{block}");
    assert_eq!(base64_decode(block["resource"]["blob"].as_str().expect("base64")), plain, "the bytes intact");
    // The cap, from below and from above.
    let at_cap = seeded_bytes(MAX_FETCH_BYTES, 3, b"SKEP");
    let at_cap_cell = fixture.seed_picture(&at_cap);
    let (is_error, block) = mcp.call_block("fetch", json!({"i": at_cap_cell}));
    assert!(!is_error, "a file at the cap answers: {:.200}", block.to_string());
    assert_eq!(base64_decode(block["resource"]["blob"].as_str().expect("base64")), at_cap, "the bytes intact at the cap");
    let past = seeded_bytes(MAX_FETCH_BYTES + 1, 4, b"SKEP");
    let past_cell = fixture.seed_picture(&past);
    let (is_error, text) = mcp.call("fetch", json!({"i": past_cell}));
    assert!(is_error, "{text}");
    assert!(text.contains(&format!("{} bytes, past this adapter's cap of {MAX_FETCH_BYTES} bytes (8 MiB)", MAX_FETCH_BYTES + 1)) && text.contains("no byte of it was read"), "the cap named: {text}");
    // A value that is no cell: the board's verdict, as data.
    let verdict = mcp.call_json("fetch", json!({"i": format!("{CLAIMANT_DOC1}.0.1.1")}));
    assert_eq!((verdict["kind"].as_str(), verdict["name"].as_str(), verdict["status"].as_u64()), (Some("refused"), Some("not_a_cell"), Some(404)), "{verdict}");
    assert!(mcp.finish().success());
}

/// A3: a fetch cut short is an error in plain words; fetched again, whole.
///
/// The board's fetch stream is held after its first chunk, so the body stops
/// until skep-client's read bound ends the read: `isError`, the bytes that
/// came of the declared length said, and "fetch it again" — which answers
/// the file whole once the stream is free. The call held the loop past a
/// dial's read bound, and the log says so, by its tool and its answer.
#[test]
fn a3_a_fetch_cut_short_is_an_error_in_plain_words_and_fetched_again_whole() {
    let fixture = Fixture::alone("a3-cut");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    // Sixteen of the board's 64 KiB chunks, so the stream stops after one.
    let bytes = seeded_bytes(1024 * 1024, 5, b"SKEP");
    let i = fixture.seed_picture(&bytes);
    let hold = FetchStreamHeld::arm(&fixture);
    let (is_error, text) = mcp.call("fetch", json!({"i": i}));
    drop(hold);
    assert!(is_error, "a cut stream is isError: {text}");
    assert!(text.starts_with(&format!("the fetch of {i} ended before the file was whole: ")) && text.ends_with("fetch it again"), "{text}");
    assert!(text.contains(&format!(" of {} bytes came", bytes.len())) && !text.contains(&format!("{0} of {0}", bytes.len())), "short of the declared length: {text}");
    mcp.log_holding(&["the `fetch` call of request ", " held the loop ", " s: answered isError"], Duration::from_secs(10));
    let (is_error, block) = mcp.call_block("fetch", json!({"i": i}));
    assert!(!is_error, "{block}");
    assert_eq!(base64_decode(block["resource"]["blob"].as_str().expect("base64")), bytes, "fetched again, the file is whole");
    assert!(mcp.finish().success());
}

/// A4: what changed after a position is answered, and `next` advances.
///
/// A published write after the position N — a second key enrolled into the
/// claimant's set, the library's declared deposit into the claimant's
/// published doc 1 under its own signed session — appears in
/// `changes_since(N)` of the `published` class; `next` advances past it, and
/// the next ask from `next` answers nothing new; a draft written by a second
/// session of the claimant's appears of the `drafts` class; a sibling
/// account's published home appears, and its draft — which the claimant's
/// reader class never reads — never does; and `under` narrows the page, to
/// the draft's rows under the draft and to the home's under the sibling's
/// account (skep #652).
#[test]
fn a4_changes_since_answers_a_published_write_after_a_position_and_next_advances() {
    let fixture = Fixture::new("a4");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let n = mcp.call_json("session_info", json!({}))["health"]["log_position"].as_u64().expect("the position");
    let second = fixture.dir.path().join("second");
    let k2 = fixture.enroll_second_key(&second, "second");
    let set = mcp.call_json("key_set", json!({"account": CLAIMANT_ACCOUNT}));
    assert!(set["enrolled"].as_array().is_some_and(|e| e.iter().any(|k| k["fingerprint"] == k2)), "premise: the second key is enrolled: {set}");
    let page = mcp.call_json("changes_since", json!({"since": n}));
    let entries = page["entries"].as_array().expect("entries");
    let deposit = entries
        .iter()
        .find(|e| e["class"] == "published" && e["docs"].as_array().is_some_and(|d| d.contains(&json!(CLAIMANT_DOC1))))
        .unwrap_or_else(|| panic!("the deposit into doc 1 after {n}: {page}"));
    assert!(deposit["at"].as_u64().is_some_and(|at| at > n), "{deposit}");
    assert_eq!(deposit["position"], deposit["at"], "{deposit}");
    let next = page["next"].as_u64().expect("next");
    assert!(next >= deposit["at"].as_u64().expect("at") && page["head"].as_u64().is_some_and(|h| h >= n), "{page}");
    let again = mcp.call_json("changes_since", json!({"since": next}));
    assert_eq!(again["entries"], json!([]), "nothing new from `next`: {again}");
    assert!(again["next"].as_u64().is_some_and(|n2| n2 >= next), "`next` never falls back: {again}");
    // A draft by a second session of the claimant's: the `drafts` class. A
    // sibling's home and draft beside it: the home everyone's, the draft
    // nobody's but the sibling's.
    let one = fixture.bare_session(1);
    let draft = fixture.write(&one, json!({"op": "create_new_document", "account": CLAIMANT_ACCOUNT}));
    let boot = fixture.bare_session(0);
    let sibling = fixture.guest(json!({"op": "next_account_prefix", "parent": "1"}))["addr"].as_str().expect("a delegable prefix").to_string();
    fixture.write(&boot, json!({"op": "delegate", "new_prefix": sibling, "new_id": 2}));
    let two = fixture.bare_session(2);
    let sibling_home = fixture.write(&two, json!({"op": "create_new_document", "account": sibling}));
    let foreign = fixture.write(&two, json!({"op": "create_new_document", "account": sibling}));
    let typed = fixture.guest(json!({"op": "effective_owner", "addr": "1.0.1"}))["as_of"].as_u64().expect("a read names where it sits");
    fixture.write(&two, json!({"op": "insert", "doc": foreign, "at": {"subspace": "1", "ordinal": "1"}, "values": ["theirs"], "as_of": typed}));
    let page = mcp.call_json("changes_since", json!({"since": next}));
    let entries = page["entries"].as_array().expect("entries");
    assert!(entries.iter().any(|e| e["class"] == "drafts" && e["docs"] == json!([draft])), "the claimant's own draft rides the drafts class: {page}");
    assert!(entries.iter().any(|e| e["class"] == "published" && e["docs"] == json!([sibling_home])), "the sibling's published home is everyone's: {page}");
    assert!(entries.iter().all(|e| e["docs"].as_array().is_none_or(|docs| !docs.contains(&json!(foreign)))), "a draft the session cannot read never appears: {page}");
    assert!(entries.windows(2).all(|pair| pair[0]["at"].as_u64() < pair[1]["at"].as_u64()), "oldest first, each position once: {page}");
    let narrowed = mcp.call_json("changes_since", json!({"since": next, "under": draft}));
    let rows = narrowed["entries"].as_array().expect("entries");
    assert!(!rows.is_empty() && rows.iter().all(|e| e["docs"] == json!([draft]) && e["class"] == "drafts"), "under the draft, its rows alone: {narrowed}");
    let narrowed = mcp.call_json("changes_since", json!({"since": next, "under": sibling}));
    let rows = narrowed["entries"].as_array().expect("entries");
    assert!(!rows.is_empty() && rows.iter().all(|e| e["docs"] == json!([sibling_home]) && e["class"] == "published"), "under the sibling's account, its home's rows alone: {narrowed}");
    let limited = mcp.call_json("changes_since", json!({"since": next, "limit": 1}));
    assert_eq!(limited["entries"].as_array().map(Vec::len), Some(1), "{limited}");
    assert_eq!(limited["next"], limited["entries"][0]["at"], "`next` is the last entry kept: {limited}");
    let malformed = mcp.call_error("changes_since", json!({"since": "x"}));
    assert_eq!((malformed["name"].as_str(), malformed["what"].as_str()), (Some("malformed_args"), Some("since")), "{malformed}");
    assert!(mcp.finish().success());
}

/// A5 #470: the board is named as the `skep` command names it — `SKEP_BOARD`
/// by variable, `--board` by flag — and `SKEPD_URL` alone is refused with
/// the line naming `SKEP_BOARD` and saying the old variable is read no
/// longer.
#[test]
fn a5_skep_board_is_read_and_skepd_url_alone_is_refused_naming_skep_board() {
    let fixture = Fixture::new("a5");
    let mut by_variable = Launch::over(&fixture, 1).spawn();
    assert_eq!(by_variable.initialize()["serverInfo"]["name"], "skep");
    assert_eq!(by_variable.call_json("session_info", json!({}))["board"], fixture.origin());
    assert!(by_variable.finish().success());
    let mut by_flag = Launch::new().args(["--board", &fixture.origin(), "--dir", fixture.store.to_str().expect("a UTF-8 path"), "--principal", "1"]).spawn();
    assert_eq!(by_flag.initialize()["serverInfo"]["name"], "skep");
    assert!(by_flag.finish().success());
    let (code, err) = Launch::new().env("SKEPD_URL", fixture.origin()).env("SKEP_KEYSTORE", &fixture.store).env("SKEP_PRINCIPAL", "1").refusal();
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("--board (or SKEP_BOARD) is required"), "{err}");
    assert!(err.contains("SKEPD_URL is set and no longer read"), "{err}");
    let (code, err) = Launch::new().env("SKEP_BOARD", "127.0.0.1:8642").env("SKEP_KEYSTORE", &fixture.store).env("SKEP_PRINCIPAL", "1").refusal();
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("is not a canonical origin"), "{err}");
}

/// A6: a retired key stops the adapter, and a relaunch refuses it.
///
/// A second key is enrolled into the claimant's set from the claimant's own
/// device, then the adapter's key retired from the second device's store —
/// the retirement of a set's last key being refused, "it would empty the
/// set" — and the adapter's session dies on the `retired` arm, which the
/// shell does not re-open (ruling 4 (c)): the process stops, exit 1, with one
/// plain line naming the retirement and the hand, and how long the stop
/// waited behind earlier calls, its clean stop saying the session already
/// ended at the board, and serves nothing after. Started again over the same
/// store, it stays stopped: the open is refused `retired` before anything is
/// served, and no bare session stands in.
#[test]
fn a6_a_retired_key_stops_the_adapter_and_a_relaunch_refuses_before_serving() {
    let fixture = Fixture::new("a6-retired");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    assert_eq!(mcp.call_json("session_info", json!({}))["writes"], true);
    let second = fixture.dir.path().join("second");
    let k2 = fixture.enroll_second_key(&second, "second");
    fixture.retire_from(&second, &fixture.fingerprint);
    let status = mcp.wait_exit(Duration::from_secs(60)).unwrap_or_else(|| panic!("the adapter did not stop:\n{}", mcp.log()));
    assert_eq!(status.code(), Some(1), "{status:?}\n{}", mcp.log());
    let log = mcp.log_holding(&["stopped: the key ", "; the stop waited ", "stopping: the session already ended at the board"], Duration::from_secs(5));
    assert!(
        log.contains(&format!("stopped: the key {} was retired at the board by the key {k2} (second): the person who enrolled it stops this agent so", fixture.fingerprint)),
        "the plain line:\n{log}"
    );
    assert!(log.contains("a relaunch over this store is refused `retired` until the person gives the agent a key enrolled anew"), "the act that clears it:\n{log}");
    assert!(mcp.stdout_closed(), "nothing is served after the stop");
    let out = Launch::over(&fixture, 1).output();
    assert_eq!(out.status.code(), Some(1), "a relaunch with the retired key refuses: {out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("stopped before serving: the signed session did not open: retired"), "the refusal names the retirement:\n{err}");
    assert!(out.stdout.is_empty(), "nothing is served: {:?}", String::from_utf8_lossy(&out.stdout));
}

/// A6 THE SESSION's LIFE, a re-open the board refuses: the board restarted
/// as a board moved to another name — its signed arm reads another origin
/// alone — so the restart arm's re-open meets the origin state and the
/// shell does not re-open; the process STOPS, exit 1, naming the refusal.
#[test]
fn a6_a_reopen_the_board_refuses_stops_naming_the_refusal() {
    let mut fixture = Fixture::new("a6-refused");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    assert_eq!(mcp.call_json("session_info", json!({}))["writes"], true);
    fixture.restart_signing_elsewhere();
    let status = mcp.wait_exit(Duration::from_secs(60)).unwrap_or_else(|| panic!("the adapter did not stop:\n{}", mcp.log()));
    assert_eq!(status.code(), Some(1), "{status:?}\n{}", mcp.log());
    let log = mcp.log_holding(&["refused this key at the re-open (origin_state)"], Duration::from_secs(5));
    assert!(log.contains("stopped: the board restarted and refused this key at the re-open (origin_state)"), "{log}");
}

/// A6 THE SESSION's LIFE, the board gone: a read and a non-burst write
/// answer `isError` `unreachable` and the adapter stays up, answering;
/// a burst is HELD as data (`resp: held`, `cause: unreachable`); the board
/// back, the restart arm re-opens the session, the held burst is resent
/// and lands, and the next read answers (the mutant that never swaps the
/// reference serves `session_ended` after the board's return).
#[test]
fn a6_a_board_that_is_gone_answers_unreachable_and_the_adapter_stays_up() {
    let mut fixture = Fixture::new("a6-gone");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    // The draft's mint is the one ack the agent holds on it, and the one
    // state it can type against once the board is gone.
    let minted = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT}));
    let draft = minted["addr"].as_str().expect("doc addr").to_string();
    let typed = minted["at"].as_u64().expect("the mint's position");
    fixture.stop();
    let read = mcp.call_error("doc_metadata", json!({"docs": [draft]}));
    assert_eq!(read["kind"], "unreachable", "{read}");
    let mint = mcp.call_error("create_new_document", json!({"account": CLAIMANT_ACCOUNT}));
    assert_eq!(mint["kind"], "unreachable", "a non-burst write is faced: {mint}");
    let held = mcp.call_json("insert", json!({"as_of": typed, "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["held"]}));
    assert_eq!((held["resp"].as_str(), held["cause"].as_str()), (Some("held"), Some("unreachable")), "a burst is held: {held}");
    let lines = mcp.call_json("held", json!({}));
    assert_eq!(lines[0]["doc"], draft, "{lines}");
    assert_eq!(mcp.request("ping", json!({}))["result"], json!({}), "the adapter keeps answering");
    fixture.restart();
    let meta = mcp.call_json("doc_metadata", json!({"docs": [draft]}));
    assert_eq!(meta["resp"], "doc_metadata", "the board back, the read answers: {meta}\n{}", mcp.log());
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if mcp.call_json("held", json!({})) == json!([]) {
            break;
        }
        assert!(Instant::now() < deadline, "the held burst was never resent:\n{}", mcp.log());
        std::thread::sleep(Duration::from_millis(200));
    }
    let read = mcp.call_json("retrieve_v", json!({"specs": [{"doc": draft, "span": {"start": "1.1", "width": "0.4"}}]}));
    assert_eq!(read["items"], json!([{"content": "held"}]), "the held burst landed: {read}");
    let (status, log) = mcp.finish_logged();
    assert!(status.success(), "{status:?}\n{log}");
    assert!(log.contains("re-opened under a fresh reference"), "{log}");
}

/// A7 A REFUSAL AS A RESULT (ruling 3 (a)): the board's rejection of a
/// frame rides as data — `isError` false, the verdict's body verbatim, the
/// refusal's `name` the token — a non-200 verdict too; and the board
/// unreachable is `isError` true with the refusal's value (the mutant that
/// marks every refusal `isError` fails the rejection; the one that marks
/// none fails the unreachable board).
#[test]
fn a7_a_board_rejection_is_data_and_an_unreachable_board_is_an_error() {
    let mut fixture = Fixture::new("a7");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let (is_error, text) = mcp.call("retrieve_v", json!({"specs": [{"doc": "1.0.9.0.1", "span": {"start": "1.1", "width": "0.1"}}]}));
    assert!(!is_error, "{text}");
    let v: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!((v["kind"].as_str(), v["name"].as_str(), v["status"].as_u64(), v["op"].as_str()), (Some("refused"), Some("doc_not_registered"), Some(200), Some("retrieve_v")), "{v}");
    assert_eq!(v["body"], json!({"code": "doc_not_registered", "disposition": "reorder", "op": "retrieve_v", "resp": "rejected", "site": {"addr": "1.0.9.0.1"}}), "the verdict verbatim: {v}");
    let (is_error, text) = mcp.call("delegate", json!({"new_prefix": "1.0.9", "new_id": 9}));
    assert!(!is_error, "{text}");
    let v: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!((v["kind"].as_str(), v["body"]["resp"].as_str()), (Some("refused"), Some("rejected")), "{v}");
    let (is_error, text) = mcp.call("fetch", json!({"i": format!("{CLAIMANT_DOC1}.0.1.1")}));
    assert!(!is_error, "a non-200 verdict is data too: {text}");
    let v: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!((v["kind"].as_str(), v["status"].as_u64(), v["name"].as_str()), (Some("refused"), Some(404), Some("not_a_cell")), "{v}");
    fixture.stop();
    let (is_error, text) = mcp.call("doc_metadata", json!({"docs": [CLAIMANT_DOC1]}));
    assert!(is_error, "{text}");
    let v: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!((v["kind"].as_str(), v["name"].as_str()), (Some("unreachable"), Some("unreachable")), "{v}");
    assert!(v["text"].as_str().is_some_and(|t| !t.is_empty()), "{v}");
    let (is_error, text) = mcp.call("session_info", json!({}));
    assert!(is_error, "session_info needs the board's health: {text}");
    fixture.restart();
    assert!(mcp.finish().success());
}

/// A7: a write whose answer is lost is unreachable, and lands once.
///
/// The board's write guard is held, so the write parks inside the daemon
/// with its permit, its frame read, until skep-client's read bound ends the
/// exchange: the call answers `isError`, `unreachable`, the pool one permit
/// short — exactly one attempt reached the board (a reissue parks a second).
/// Released, the write commits, as the catalog warns it may — its document
/// reads back — and once: the next mint is the one after it. The call held
/// the loop past a dial's read bound, and the log says so, by its tool and
/// its answer. A call read behind the parked write waits out its read bound,
/// the loop serving one call at a time, and the log says that call too, for
/// its wait: its own time is no part of it.
#[test]
fn a7_a_write_whose_answer_is_lost_is_unreachable_and_lands_once() {
    let fixture = Fixture::alone("a7-lost");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    let before = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let pool = fixture.free_write_permits();
    let hold = WriteGuardHeld::arm(&fixture);
    // `boards` dials nothing: its own time is the loop's alone.
    mcp.send_line(&json!({"jsonrpc": "2.0", "id": "lost", "method": "tools/call", "params": {"name": "create_new_document", "arguments": {"account": CLAIMANT_ACCOUNT}}}).to_string());
    mcp.send_line(&json!({"jsonrpc": "2.0", "id": "behind", "method": "tools/call", "params": {"name": "boards", "arguments": {}}}).to_string());
    let answered = mcp.read_message();
    assert_eq!((&answered["id"], &answered["result"]["isError"]), (&json!("lost"), &json!(true)), "the lost write is answered first: {answered}");
    let lost: Value = serde_json::from_str(answered["result"]["content"][0]["text"].as_str().expect("a text block")).expect("JSON text");
    assert_eq!(lost["kind"], "unreachable", "a lost answer is faced unreachable: {lost}");
    let behind = mcp.read_message();
    assert_eq!((&behind["id"], &behind["result"]["isError"]), (&json!("behind"), &json!(false)), "the call behind it is served next: {behind}");
    mcp.log_holding(&["the `create_new_document` call of request \"lost\" waited ", " held the loop ", " s: answered isError"], Duration::from_secs(10));
    let behind = "the `boards` call of request \"behind\" waited ";
    let log = mcp.log_holding(&[behind], Duration::from_secs(10));
    let line = log.lines().find(|line| line.contains(behind)).expect("the line behind");
    let figure = |after: &str| -> f64 { line.split(after).nth(1).and_then(|rest| rest.split(' ').next()).and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("the figure after {after:?}: {line}")) };
    assert!(line.contains(" s behind earlier calls and held the loop ") && line.ends_with(" s: answered"), "{line}");
    assert!(figure(" held the loop ") < 1.0, "said for its wait behind the parked write, not its own time: {line}");
    assert_eq!(fixture.free_write_permits(), pool - 1, "exactly one attempt reached the board, parked there");
    drop(hold);
    let deadline = Instant::now() + Duration::from_secs(30);
    while fixture.free_write_permits() < pool {
        assert!(Instant::now() < deadline, "the released write never finished");
        std::thread::sleep(Duration::from_millis(20));
    }
    let (docs, last) = before.rsplit_once('.').expect("a document address");
    let n: u64 = last.parse().expect("a document ordinal");
    let landed = mcp.call_json("doc_metadata", json!({"docs": [format!("{docs}.{}", n + 1)]}));
    assert!(landed["docs"][0]["doc"].is_string() && landed["docs"][0].get("code").is_none(), "the write answered unreachable landed: {landed}");
    assert_eq!(draft_of(&mut mcp, CLAIMANT_ACCOUNT), format!("{docs}.{}", n + 2), "it landed once");
    assert!(mcp.finish().success());
}

/// A7: a write refused `poisoned` is data, and lands at the restart.
///
/// The kernel's next commit is poisoned, so the write that meets it is
/// refused `poisoned` — the board's verdict, `isError` false, disposition
/// `halt` — its frames left in the journal. The board restarted, the write
/// has landed, as the catalog warns it may: the document it minted reads
/// back.
#[test]
fn a7_a_write_refused_poisoned_is_data_and_lands_at_the_restart() {
    let mut fixture = Fixture::new("a7-poisoned");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let before = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    fixture.poison_the_next_commit();
    let poisoned = mcp.call_json("create_new_document", json!({"account": CLAIMANT_ACCOUNT}));
    assert_eq!((poisoned["kind"].as_str(), poisoned["name"].as_str(), poisoned["body"]["disposition"].as_str()), (Some("refused"), Some("poisoned"), Some("halt")), "{poisoned}");
    fixture.restart();
    let (docs, last) = before.rsplit_once('.').expect("a document address");
    let n: u64 = last.parse().expect("a document ordinal");
    let landed = mcp.call_json("doc_metadata", json!({"docs": [format!("{docs}.{}", n + 1)]}));
    assert!(landed["docs"][0]["doc"].is_string() && landed["docs"][0].get("code").is_none(), "the write refused poisoned landed at the restart: {landed}");
    assert!(mcp.finish().success());
}

/// A7: a burst the board refuses is held, and the bursts behind it wait.
///
/// An insert at an ordinal past the draft's end is rejected `out_of_bounds`,
/// a permanent rejection — and, a burst, answers `held` as data, its cause
/// the rejection's token and held() listing the board's verdict beside its
/// line, never the `refused` verdict a write that is no burst answers. A
/// later insert on the draft answers `held`, cause `behind`, unsent;
/// `resolve(drop)` drops the refused line and the line behind it, neither of
/// which lands — the draft's frontier counts the one insert acked after —
/// and an insert into the published home is held as its rejection's run too.
#[test]
fn a7_a_burst_the_board_refuses_is_held_and_the_bursts_behind_it_wait() {
    let fixture = Fixture::new("a7-refused-run");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let draft = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let refused = mcp.call_json("insert", json!({"as_of": typed, "doc": draft, "at": {"subspace": "1", "ordinal": "900000"}, "values": ["r"]}));
    assert_eq!(refused["resp"], "held", "a rejected burst is held, as data: {refused}");
    assert!(refused["cause"].as_str().is_some_and(|c| c.starts_with("out_of_bounds")), "its cause the rejection's token: {refused}");
    let lines = mcp.call_json("held", json!({}));
    assert_eq!(lines[0]["refusal"]["code"], "out_of_bounds", "the board's verdict beside the line: {lines}");
    let typed = mcp.position();
    let behind = mcp.call_json("insert", json!({"as_of": typed, "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["s"]}));
    assert_eq!((behind["resp"].as_str(), behind["cause"].as_str()), (Some("held"), Some("behind")), "a later burst waits behind it: {behind}");
    let k = refused["held"].as_u64().expect("the refused line's ordinal");
    assert_eq!(mcp.call_json("resolve", json!({"held": k, "act": "drop"})), json!({}));
    assert_eq!(mcp.call_json("held", json!({})), json!([]), "the drop takes the line behind it too");
    let typed = mcp.position();
    mcp.acked("insert", json!({"as_of": typed, "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["t"]}));
    let frontier = mcp.call_json("content_frontier", json!({"doc": draft}));
    assert_eq!(frontier["next"], "2", "the insert acked is the one value the draft minted: neither dropped line landed: {frontier}");
    let typed = mcp.position();
    let home = mcp.call_json("insert", json!({"as_of": typed, "doc": CLAIMANT_DOC1, "at": {"subspace": "1", "ordinal": "1"}, "values": ["h"]}));
    assert_eq!(home["resp"], "held", "an insert into the published home is held: {home}");
    assert!(home["cause"].as_str().is_some_and(|c| c.starts_with("published_target")), "its cause the rejection's token: {home}");
    assert!(mcp.finish().success());
}

/// A8: talk lines go to stderr alone, and stdin's end closes the session.
///
/// Every line on stdout is JSON-RPC, while the shell's talk — the feed thread's
/// lines at a restart, and the adapter's own re-open line, the drain's — goes
/// to stderr under the adapter's prefix, each line opening on the moment it
/// was said; and stdin's end closes the session at the board: the end is
/// said, then the stop line with what the loop answered, how busy it was and
/// the longest a request waited, then the shell's stop's time, the shell's
/// close met no silence, exit 0.
#[test]
fn a8_talk_lines_go_to_stderr_never_stdout_and_eof_closes_the_session() {
    let mut fixture = Fixture::new("a8");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    // A mint before the restart and one after it, no tool call spent on a
    // read (the stop line below counts the loop's answers).
    mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT}));
    fixture.restart();
    // The write after the restart answers on stdout, which the driver
    // parses line by line, while the drain says the re-open on talk. It is
    // no burst, so the death it meets is answered `session_died` and the
    // call reissued under the re-open, to an ack; a burst the shell holds at
    // a death instead (client.md §3c.4).
    let v = mcp.call_json("create_new_document", json!({"account": CLAIMANT_ACCOUNT}));
    assert_eq!(v["resp"], "ack_addr", "{v}");
    for _ in 0..3 {
        assert_eq!(mcp.request("ping", json!({}))["result"], json!({}));
    }
    let (status, log) = mcp.finish_logged();
    assert!(status.success(), "{status:?}\n{log}");
    assert!(log.contains("re-opened under a fresh reference"), "the drain's re-open line, on stderr:\n{log}");
    assert!(log.lines().filter(|l| !l.is_empty()).all(|l| l.starts_with("skep-mcp: ") || l.starts_with("  ")), "every stderr line is the adapter's stream:\n{log}");
    for line in log.lines().filter(|l| l.starts_with("skep-mcp: ")) {
        assert!(stamped(line).is_some(), "each line opens on the moment it was said: {line}");
    }
    let ended = log.find("stdin's end: no request follows").unwrap_or_else(|| panic!("the end said:\n{log}"));
    let stopping = log.find("stopping: closing the session at the board, saving the index").unwrap_or_else(|| panic!("the stop said:\n{log}"));
    assert!(ended < stopping, "the end's cause before the stop's line:\n{log}");
    // The initialize, the two mints and the three pings.
    let stop = log[stopping..].lines().next().unwrap_or_default();
    assert!(
        stop.contains(" — 6 answers written in ") && stop.contains(" s of it: 2 tool results, 0 of them isError, and 0 JSON-RPC errors; no request waited longer than "),
        "the stop says what the loop answered: {stop}"
    );
    assert!(stop.contains(" s of serving, the loop busy ") && stop.ends_with(" s behind earlier calls"), "and how busy the loop was, and its longest wait: {stop}");
    let took = log[stopping..].lines().skip(1).filter_map(stamped).any(|(_, text)| text.starts_with("the shell's stop took "));
    assert!(took, "the stop's time, said once it returned, after the stop's line:\n{log}");
    assert!(!log.contains("did not close"), "the board closed the session:\n{log}");
}

/// A3 WORDS THAT ARE PUBLIC: an agent that takes words out of a page by its address or
/// by a version's is told in that answer that this never goes through, what does, and
/// which call takes the line away. Done as it is told, the page's next version is
/// without them, the one before keeps them, and no later write waits.
#[test]
fn a3_a_write_on_published_words_is_told_to_be_hopeless_with_what_does_it() {
    let fixture = Fixture::new("a3-never-lands");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let edition = mcp.acked("create_new_document", json!({"account": CLAIMANT_ACCOUNT, "published": true}))["addr"].as_str().expect("the edition").to_string();
    let draft = stage_of(&mut mcp, &edition);
    let insert = |mcp: &mut Mcp, doc: &str, text: &str| {
        let typed = mcp.position();
        mcp.call_json("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": [text]}))
    };
    insert(&mut mcp, &draft, "the pay is 5. the end");
    let publish = |mcp: &mut Mcp, draft: &str| {
        mcp.call_json("publication_open", json!({"draft": draft, "doc": edition}));
        mcp.call_json("publication_confirm", json!({}))["member"].as_str().expect("a version").to_string()
    };
    let first = publish(&mut mcp, &draft);
    for doc in [edition.clone(), first.clone()] {
        let typed = mcp.position();
        let held = mcp.call_json("delete", json!({"doc": doc, "p": {"subspace": "1", "ordinal": "1"}, "width": "14", "as_of": typed}));
        let never = &held["never_lands"];
        assert_eq!((held["resp"].as_str(), held["cause"].as_str(), &never["first"]["call"]), (Some("held"), Some("published_target"), &json!("resolve")), "{held}");
        assert!(never["instead"].as_str().is_some_and(|instead| instead.contains(&format!("with `doc` {edition}"))), "{held}");
        mcp.call_json("resolve", never["first"]["with"].clone());
        // Every tool that is no burst says it too, and leaves nothing to clear.
        let typed = mcp.position();
        for (tool, with) in [
            ("replace_text", json!({"old": "the pay is 5. ", "new": ""})),
            ("edit_text", json!({"edits": [{"old": "the pay is 5. ", "new": ""}]})),
            ("move_lines", json!({"first": 1})),
            ("edit", json!({"changes": [{"at": {"subspace": "1", "ordinal": "1"}, "width": "14", "values": []}], "as_of": typed})),
        ] {
            let mut args = with;
            args["doc"] = json!(doc);
            let refused = mcp.call_json(tool, args);
            let never = &refused["never_lands"];
            assert!(never["instead"].as_str().is_some_and(|instead| instead.contains(&format!("with `doc` {edition}"))) && never["first"].is_null(), "{tool}: {refused}");
            assert!(refused["body"]["never_lands"].is_null(), "{tool}: the board's verdict stays its own: {refused}");
        }
        assert_eq!(mcp.call_json("held", json!({})), json!([]), "nothing is held");
    }
    mcp.call_json("replace_text", json!({"doc": draft, "old": "the pay is 5. ", "new": ""}));
    let second = publish(&mut mcp, &draft);
    assert_eq!((text_of(&mut mcp, &second, 30), text_of(&mut mcp, &first, 30)), ("the end".to_string(), "the pay is 5. the end".to_string()));
    assert_eq!(insert(&mut mcp, &draft, "x")["resp"], "ack_addr", "nothing waits behind it");
    assert!(mcp.finish().success());
}
