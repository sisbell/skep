//! The protocol and the tools, end to end against a real board.
//!
//! An in-process skepd on an ephemeral port over a temp data dir, its board
//! claimed through the library so the adapter's store holds the claimant's key,
//! and the built `skep-mcp` binary spawned over it, real JSON-RPC driven
//! through its stdin/stdout. Store semantics are trusted to the stores' own
//! tests; these assert the adapter: the protocol's framing and codes, the
//! tools' frames and answers, the board's verdict as data, the shell's own
//! refusal of a frame it cannot send, the session's re-open across a daemon
//! restart, the token and the key's seed in no answer and no log line, and its
//! own streams — a log no one reads fails no work, a closed stdout ends it.
//! Startup is `startup.rs`'s; the fence's cases are `agent.rs`'s; the daemon,
//! the claim and the driver are `common`'s.

use std::io::{Read, Write};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::common::{draft_of, embedded_catalog, holds_a_token, Fixture, Launch, AGENT_SPACE, CLAIMANT_ACCOUNT, CLAIMANT_DOC1};

/// A width tumbler at `addr`'s own depth: zeros with `last` in the final
/// component. `width_of(a, 1)` is the unit subtree span width the daemon
/// records for an address-form endset member; `width_of(a, k)` the width of
/// a k-position ispan starting at `a`.
fn width_of(addr: &str, last: u64) -> String {
    let n = addr.split('.').count();
    let mut comps = vec!["0".to_string(); n];
    comps[n - 1] = last.to_string();
    comps.join(".")
}

// ── the tests ────────────────────────────────────────────────────────────

/// `initialize` and `tools/list` answer the catalog the binary embeds.
///
/// `initialize` answers 2025-06-18 to a client naming it, the server's name and
/// version, its instructions — at most 2,000 characters with the commons
/// sentence appended, below the length a client cuts them at — and the tools
/// capability; `tools/list` is the tools file's entries verbatim, in file
/// order, each a name, a description and a schema and nothing else, no help
/// text riding beside them; stdin's end is the clean exit.
#[test]
fn initialize_and_tools_list_serve_the_catalog() {
    let fixture = Fixture::new("catalog");
    let mut mcp = Launch::over(&fixture, 1).env("SKEP_COMMONS", "1.1.0.1.0.1").spawn();
    let init = mcp.initialize();
    assert_eq!(init["protocolVersion"], "2025-06-18", "a client naming 2025-06-18 is answered it — also the fallback, so this cannot tell an echo from a constant");
    assert_eq!(init["serverInfo"]["name"], "skep");
    assert_eq!(init["serverInfo"]["version"], env!("CARGO_PKG_VERSION"), "MCP's Implementation names its version: {init}");
    assert!(init["instructions"].as_str().is_some_and(|s| !s.is_empty()), "instructions non-empty: {init}");
    let said = init["instructions"].as_str().map_or(0, |s| s.chars().count());
    assert!(said <= 2000, "the instructions, the commons sentence appended, are {said} characters: {init}");
    assert!(init["capabilities"]["tools"].is_object(), "tools capability: {init}");

    let v = mcp.request("tools/list", json!({}));
    let tools = v["result"]["tools"].as_array().expect("tools array").clone();
    let listed: Vec<&str> = tools.iter().map(|t| t["name"].as_str().expect("name")).collect();
    let file = embedded_catalog();
    let expected: Vec<&str> = file["tools"].as_array().expect("file tools").iter().map(|t| t["name"].as_str().expect("file name")).collect();
    assert_eq!(listed, expected, "exactly the tools file's names, in file order");
    assert_eq!(v["result"]["tools"], file["tools"], "tools/list is the file's entries, verbatim");
    for t in &tools {
        assert!(t["description"].as_str().is_some_and(|s| !s.is_empty()), "every tool carries a description: {t}");
        assert!(t["inputSchema"].is_object(), "every tool carries a schema: {t}");
        let fields: Vec<&str> = t.as_object().expect("a tool definition").keys().map(String::as_str).collect();
        assert!(fields.iter().all(|field| ["name", "description", "inputSchema"].contains(field)), "a definition and nothing beside it: {fields:?}");
    }

    // Stdin EOF is the clean exit.
    let status = mcp.finish();
    assert!(status.success(), "clean exit on stdin EOF: {status:?}");
}

/// `help` answers from the catalog alone, with no board to ask.
///
/// The board stopped under a serving adapter — a read answers `unreachable`
/// — `help()` still answers every topic of the help store, one a line, the
/// headings before the tools; a topic answers its text as the catalog holds
/// it; and a tool the store holds no topic for, `rearrange`, and a topic
/// that is no string are each `isError`, naming the topics.
#[test]
fn help_answers_from_the_catalog_with_no_board() {
    let mut fixture = Fixture::new("help");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    fixture.stop();
    let read = mcp.call_error("doc_metadata", json!({"docs": [CLAIMANT_DOC1]}));
    assert_eq!(read["kind"], "unreachable", "premise: no board answers: {read}");
    let file = embedded_catalog();
    let store = file["help"].as_array().expect("the help store");
    let text_of = |topic: &str| store.iter().find(|entry| entry["topic"] == topic).and_then(|entry| entry["text"].as_str()).unwrap_or_else(|| panic!("the topic {topic}")).to_string();
    let (is_error, listed) = mcp.call("help", json!({}));
    assert!(!is_error, "{listed}");
    let listed: Vec<&str> = listed.lines().collect();
    let heading = |topic: &&str| topic.chars().all(|c| c.is_ascii_uppercase() || c == ' ');
    let stored: Vec<&str> = store.iter().filter_map(|entry| entry["topic"].as_str()).collect();
    let ordered: Vec<&str> = stored.iter().copied().filter(heading).chain(stored.iter().copied().filter(|topic| !heading(topic))).collect();
    assert_eq!(listed, ordered, "every topic, one a line, the headings first");
    assert_eq!(mcp.call("help", json!({"topic": "HELD BURSTS"})), (false, text_of("HELD BURSTS")), "a heading's text, whole");
    assert_eq!(mcp.call("help", json!({"topic": "replace_text"})), (false, text_of("replace_text")), "a tool's reference, whole");
    for (topic, says) in [(json!("rearrange"), "'rearrange' is no help topic"), (json!(7), "help's topic is a string")] {
        let (is_error, text) = mcp.call("help", json!({"topic": topic}));
        assert!(is_error && text.starts_with(says) && text.contains(&listed.join(", ")), "{topic}: {text}");
    }
    assert!(mcp.finish().success());
}

/// `rearrange` moves a draft's text as its card says.
///
/// The card's two examples, run through the adapter: over a draft holding
/// "abcde", three cuts at 2, 4 and 6 swap the neighbouring stretches and
/// read "adebc", and four cuts at 1, 2, 3 and 4 swap the outer stretches
/// around the middle one and read "cbade", each its own draft; the card
/// states each example as it runs, so a card whose example the board does
/// not bear out fails here.
#[test]
fn rearrange_moves_a_drafts_text_as_its_card_says() {
    let fixture = Fixture::new("rearrange");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let card = embedded_catalog()["tools"].as_array().expect("tools").iter().find(|t| t["name"] == "rearrange").and_then(|t| t["description"].as_str()).expect("the rearrange card").to_string();
    for (cuts, reads) in [(&[2, 4, 6][..], "adebc"), (&[1, 2, 3, 4][..], "cbade")] {
        let spelled = cuts.iter().map(u64::to_string).collect::<Vec<_>>().join(", ");
        assert!(card.contains(&format!("cuts {spelled} over \"abcde\" give \"{reads}\"")), "the card states the example: {card}");
        let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
        let typed = mcp.position();
        mcp.acked("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["abcde"]}));
        let typed = mcp.position();
        let cuts: Vec<_> = cuts.iter().map(|ordinal| json!({"subspace": "1", "ordinal": ordinal.to_string()})).collect();
        mcp.acked("rearrange", json!({"as_of": typed, "doc": doc, "cuts": cuts}));
        let v = mcp.call_json("retrieve_v", json!({"specs": [{"doc": doc, "span": {"start": "1.1", "width": "0.5"}}]}));
        assert_eq!(v["items"], json!([{"content": reads}]), "cuts {spelled}: {v}");
    }
    assert!(mcp.finish().success());
}

/// A client that names no protocolVersion is answered the revision this
/// server was written against, 2025-06-18 — params without one, or no
/// params at all.
#[test]
fn initialize_answers_the_fallback_revision_when_none_is_named() {
    let fixture = Fixture::new("fallback");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    let v = mcp.request("initialize", json!({"capabilities": {}}));
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18", "params without a revision: {v}");
    mcp.send_line(r#"{"jsonrpc":"2.0","id":"bare","method":"initialize"}"#);
    let v = mcp.read_message();
    assert_eq!((&v["id"], &v["result"]["protocolVersion"]), (&json!("bare"), &json!("2025-06-18")));
}

/// `initialize` answers the revision the client names, as it names it.
///
/// A client naming 2024-11-05 is answered 2024-11-05: the echo `respond`
/// states, where MCP 2025-06-18's version negotiation has a server answer a
/// revision it supports, and this adapter names no such set.
#[test]
fn initialize_answers_the_revision_the_client_names() {
    let fixture = Fixture::new("echo");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    let v = mcp.request("initialize", json!({"protocolVersion": "2024-11-05", "capabilities": {}}));
    assert_eq!(v["result"]["protocolVersion"], "2024-11-05", "{v}");
    assert!(mcp.finish().success());
}

/// A notification is consumed, and nothing it names runs.
///
/// A `tools/call` sent with no id — a mint's — answers nothing and mints
/// nothing: the draft minted next is the one after the draft minted before
/// it, and the next request's answer is the next line on stdout.
#[test]
fn a_tools_call_sent_as_a_notification_runs_nothing() {
    let fixture = Fixture::new("notified");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let before = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    mcp.send_line(&json!({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "create_new_document", "arguments": {"account": CLAIMANT_ACCOUNT}}}).to_string());
    let after = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let (docs, last) = before.rsplit_once('.').expect("a document address");
    let n: u64 = last.parse().expect("a document ordinal");
    assert_eq!(after, format!("{docs}.{}", n + 1), "the notification minted nothing");
    assert!(mcp.finish().success());
}

/// `session_info` reports who the adapter acts as, and its session's facts.
///
/// The principal, its account, the key it signs with — the claimant's, by
/// fingerprint and label — the board's origin, `writes`, the board's mode and
/// its `/health` answer whole, `log_position` among its members; and no
/// `another_window`, the adapter's shell holding the board's held store
/// itself.
#[test]
fn session_info_reports_who_the_adapter_acts_as() {
    let fixture = Fixture::new("sessinfo");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let info = mcp.call_json("session_info", json!({}));
    assert_eq!(info["principal"], json!(1));
    assert_eq!(info["account"], CLAIMANT_ACCOUNT, "{info}");
    assert_eq!(info["key"]["fingerprint"], fixture.fingerprint, "{info}");
    assert_eq!(info["key"]["label"], "notebook", "{info}");
    assert_eq!(info["board"], fixture.origin(), "{info}");
    assert_eq!(info["writes"], true, "{info}");
    assert!(info.get("another_window").is_none(), "no other shell holds the board's held store: {info}");
    assert_eq!(info["mode"], "CLAIMED-PERMISSIVE", "{info}");
    assert_eq!(info["health"]["ok"], json!(true));
    assert!(info["health"]["log_position"].is_u64(), "health rides along: {info}");
    assert_eq!(info["health"]["auth"]["claimant"], CLAIMANT_ACCOUNT, "{info}");
    assert!(mcp.finish().success());
}

/// `insert` seats a string byte by byte, and an atom at one position.
///
/// "hello" is five values at five positions, read back over width 0.5 as one
/// content item; an atom inserted after it is one value at one position, never
/// coalesced into the run, read back as its own item.
#[test]
fn insert_seats_a_string_byte_by_byte_and_an_atom_at_one_position() {
    let fixture = Fixture::new("life");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();

    // create → insert → retrieve. The string write form is per-byte:
    // "hello" seats five values at positions 1..=5, so width "0.5" covers
    // it exactly and the delivery is one content item.
    let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let v = mcp.call_json("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["hello"]}));
    assert_eq!(v["resp"], "ack_addr", "insert: {v}");

    let v = mcp.call_json("retrieve_v", json!({"specs": [{"doc": doc, "span": {"start": "1.1", "width": "0.5"}}]}));
    assert_eq!(v["resp"], "delivery");
    assert_eq!(v["items"], json!([{"content": "hello"}]));

    // An atom form: ONE composite value at ONE position, never coalesced
    // into the per-byte run beside it.
    let typed = mcp.position();
    let v = mcp.call_json("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "6"}, "values": [{"atom": "chunk"}]}));
    assert_eq!(v["resp"], "ack_addr", "atom insert: {v}");
    let v = mcp.call_json("retrieve_v", json!({"specs": [{"doc": doc, "span": {"start": "1.1", "width": "0.6"}}]}));
    assert_eq!(v["items"], json!([{"content": "hello"}, {"atom": "chunk"}]));
    assert!(mcp.finish().success());
}

/// `make_link` takes `from_` as the wire's `from`; `follow_link` reads TO.
///
/// A link from five positions of one draft to six of another, typed by a
/// third's first, acks through the schema's `from_`, and its TO slot's coverage
/// reads back nonempty.
#[test]
fn make_link_takes_from_as_the_wires_from_and_follow_link_reads_the_to_slot() {
    let fixture = Fixture::new("life-link");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let v = mcp.call_json("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["hello"]}));
    assert_eq!(v["resp"], "ack_addr", "insert: {v}");

    // make_link (through the schema's from_ → the wire's from) and
    // follow_link on the TO slot.
    let doc2 = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let v = mcp.call_json("insert", json!({"as_of": typed, "doc": doc2, "at": {"subspace": "1", "ordinal": "1"}, "values": ["linked"]}));
    assert_eq!(v["resp"], "ack_addr");
    let tdoc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let v = mcp.call_json("insert", json!({"as_of": typed, "doc": tdoc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["type:jump"]}));
    assert_eq!(v["resp"], "ack_addr");

    let v = mcp.call_json(
        "make_link",
        json!({
            "home": doc,
            "from_": [{"source": doc, "span": {"start": "1.1", "width": "0.5"}}],
            "to": [{"source": doc2, "span": {"start": "1.1", "width": "0.6"}}],
            "ty": [{"source": tdoc, "span": {"start": "1.1", "width": "0.1"}}]
        }),
    );
    assert_eq!(v["resp"], "ack_addr", "make_link with from_: {v}");
    let link = v["addr"].as_str().expect("link addr").to_string();

    let v = mcp.call_json("follow_link", json!({"a": link, "slot": 2}));
    assert_eq!(v["resp"], "follow");
    assert!(v["result"]["ok"].as_array().is_some_and(|s| !s.is_empty()), "TO coverage nonempty: {v}");
    assert!(mcp.finish().success());
}

/// The restart arm through the adapter: a write after a restart lands once.
///
/// The daemon is killed mid-session — every token dies with it — and started
/// again on the same data dir at the same port. A mint after it answers
/// through the session the shell re-opened silently under a fresh reference,
/// which the adapter took from the death's `session-died`: the call that met
/// the death, at its own dial or after the board's feed thread met it first,
/// waits for that and is reissued once, so the agent sees an ack (the mutant
/// that keeps the first reference serves `session_ended` forever after the
/// restart). An insert after a second restart is a burst: held where its own
/// dial meets the death — answered `held`, cause `session_died` — and sent by
/// the shell under the re-opened session (client.md §3c.4), or acked where
/// the feed thread met the death first; either way `held()` empties and the
/// text lands once. The log says the session was re-opened, and
/// `session_info` still answers.
#[test]
fn daemon_restart_reopens_the_session_and_reissues() {
    let mut fixture = Fixture::new("restart");
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let v = mcp.call_json("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["hello"]}));
    assert_eq!(v["resp"], "ack_addr", "the pre-restart write: {v}");

    fixture.restart();
    let v = mcp.call_json("create_new_document", json!({"account": CLAIMANT_ACCOUNT}));
    assert_eq!(v["resp"], "ack_addr", "the write after restart must succeed: {v}\n{}", mcp.log());

    fixture.restart();
    let typed = mcp.position();
    let v = mcp.call_json("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "6"}, "values": [", wire"]}));
    match v["resp"].as_str() {
        Some("held") => assert_eq!(v["cause"], "session_died", "held at the death its own dial met: {v}"),
        _ => assert_eq!(v["resp"], "ack_addr", "acked where the feed thread met the death first: {v}\n{}", mcp.log()),
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while mcp.call_json("held", json!({})) != json!([]) {
        assert!(Instant::now() < deadline, "the held burst is sent under the re-opened session:\n{}", mcp.log());
        std::thread::sleep(Duration::from_millis(100));
    }

    let v = mcp.call_json("retrieve_v", json!({"specs": [{"doc": doc, "span": {"start": "1.1", "width": "0.11"}}]}));
    assert_eq!(v["items"], json!([{"content": "hello, wire"}]));
    let frontier = mcp.call_json("content_frontier", json!({"doc": doc}));
    assert_eq!(frontier["next"], "12", "the eleven values minted once, never twice: {frontier}");
    let info = mcp.call_json("session_info", json!({}));
    assert_eq!(info["writes"], true, "{info}");
    let (status, log) = mcp.finish_logged();
    assert!(status.success(), "{status:?}\n{log}");
    assert!(log.contains("the board restarted: the session was re-opened under a fresh reference"), "the re-open is said:\n{log}");
}

/// Wire v5's two-form slots through the adapter, one link exercising both:
/// FROM as a V-spec array (content-resolved to permanent I-spans — the v4
/// meaning, pinned by the exact recorded span), TO and TYPE as
/// `{"addrs": […]}` (the names verbatim, one unit subtree span per
/// address, the TYPE a ghost nothing occupies).
#[test]
fn make_link_addrs_form_records_names_verbatim() {
    let fixture = Fixture::new("addrs");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();

    let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let v = mcp.call_json("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["hello"]}));
    assert_eq!(v["resp"], "ack_addr", "insert: {v}");
    let i_start = v["addr"].as_str().expect("first minted I-address").to_string();

    let doc2 = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    // A ghost: doc2's never-occupied subspace 3. Nothing resides there and
    // nothing has to — the addrs form records names, not contents.
    let ghost = format!("{doc2}.0.3.6.1");

    let v = mcp.call_json(
        "make_link",
        json!({
            "home": doc,
            "from_": [{"source": doc, "span": {"start": "1.1", "width": "0.5"}}],
            "to": {"addrs": [doc2]},
            "ty": {"addrs": [ghost]}
        }),
    );
    assert_eq!(v["resp"], "ack_addr", "two-form make_link: {v}");
    let link = v["addr"].as_str().expect("link addr").to_string();

    let v = mcp.call_json("read_link", json!({"links": [link]}));
    assert_eq!(
        v["links"][0]["link"]["slots"],
        json!([[{"start": i_start, "width": width_of(&i_start, 5)}], [{"start": doc2, "width": width_of(&doc2, 1)}], [{"start": ghost, "width": width_of(&ghost, 1)}]]),
        "recorded endsets — resolved I-span, then names verbatim: {v}"
    );
    assert!(mcp.finish().success());
}

/// An I-span end's width is the agent's to spell either way its card says.
///
/// On the claimed board the shell signs every link, so its composer reads
/// the I-span form's `width` as the board's parse reads it: a `make_link`
/// whose FROM is `{"spans": [{"start", "width": 5}]}` is acked, and
/// `read_link` reads back the FROM it stores, five positions from the
/// start, exactly the FROM the same link spelled `"width": "5"` stores.
#[test]
fn make_link_ispan_form_takes_an_integer_width() {
    let fixture = Fixture::new("ispan-width");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();

    let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let v = mcp.call_json("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["hello"]}));
    assert_eq!(v["resp"], "ack_addr", "insert: {v}");
    let i_start = v["addr"].as_str().expect("first minted I-address").to_string();
    let doc2 = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let ghost = format!("{doc2}.0.3.6.1");

    let mut stored = Vec::new();
    for width in [json!(5), json!("5")] {
        let v = mcp.call_json("make_link", json!({"home": doc, "from_": {"spans": [{"start": i_start, "width": width}]}, "to": {"addrs": [doc2]}, "ty": {"addrs": [ghost]}}));
        assert_eq!(v["resp"], "ack_addr", "make_link, its FROM {width} wide: {v}");
        let link = v["addr"].as_str().expect("link addr").to_string();
        stored.push(mcp.call_json("read_link", json!({"links": [link]}))["links"][0]["link"]["slots"][0].clone());
    }
    assert_eq!(stored[0], json!([{"start": i_start, "width": width_of(&i_start, 5)}]), "the integer width's FROM, as stored: {stored:?}");
    assert_eq!(stored[0], stored[1], "the FROM the decimal width stores");
    assert!(mcp.finish().success());
}

/// The slot forms' failure modes are the board's verdicts, data: an object
/// mixing the two forms is the daemon's unparseable rejection, an empty
/// addrs TYPE its empty_type_resolution, and FROM spelled both ways the
/// daemon's unknown-field refusal — each `isError` false, the verdict
/// under `body`.
#[test]
fn slot_form_faults_surface_as_normal_results() {
    let fixture = Fixture::new("slotfault");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);

    // Both forms at once in one slot: not a form ('resolve' is not a
    // make_link key), so the frame never becomes an operation.
    let v = mcp.call_json("make_link", json!({"home": doc, "from_": [], "to": [], "ty": {"addrs": ["1.1"], "resolve": []}}));
    assert_eq!(v["kind"], "refused", "mixed forms: {v}");
    assert_eq!(v["body"]["resp"], "rejected");
    assert_eq!(v["body"]["op"], "unparseable");
    assert_eq!(v["body"]["code"], "malformed");

    // An empty addrs TYPE parses; the store rejects it exactly as an empty
    // resolution always has — the type floor reads the slot as given.
    let v = mcp.call_json("make_link", json!({"home": doc, "from_": [], "to": [], "ty": {"addrs": []}}));
    assert_eq!(v["kind"], "refused", "empty addrs type: {v}");
    assert_eq!(v["name"], "empty_type_resolution");
    assert_eq!(v["body"]["code"], "empty_type_resolution");

    // FROM spelled both ways at once: the relay resolves nothing, so the
    // daemon's unknown-field refusal answers, as it would the raw frame.
    let v = mcp.call_json("make_link", json!({"home": doc, "from": [], "from_": [], "to": [], "ty": {"addrs": []}}));
    assert_eq!((&v["body"]["op"], &v["body"]["code"]), (&json!("unparseable"), &json!("malformed")), "{v}");
    assert!(v["body"]["detail"].as_str().is_some_and(|d| d.contains("from_")), "{v}");
    assert!(mcp.finish().success());
}

/// A frame the shell cannot send is refused before the board sees it.
///
/// The board's strict parse judges a wire op's frame once the shell sends it;
/// the shell judges some first, nothing sent. Its own refusals are `isError`:
/// an insert — a burst — whose `doc` is an account, no document address, at
/// the burst's door (`malformed_args` naming `frame.doc`), no line held; and a
/// `create_new_document`, a kind the session's key attests, whose `account` is
/// no address, at the attest's composer (`attest_not_composed`, a halt). The
/// board's refusal of a read the composer makes is data, that read's verdict:
/// a `make_link` whose `from_` slot reads a document the board does not
/// register is answered `image`'s refusal, never `make_link`'s.
#[test]
fn a_frame_the_shell_cannot_send_is_refused_before_the_board_sees_it() {
    let fixture = Fixture::new("shell-refuses");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let typed = mcp.position();
    let refused = mcp.call_error("insert", json!({"as_of": typed, "doc": CLAIMANT_ACCOUNT, "at": {"subspace": "1", "ordinal": "1"}, "values": ["x"]}));
    assert_eq!((refused["kind"].as_str(), refused["name"].as_str(), refused["what"].as_str()), (Some("shell"), Some("malformed_args"), Some("frame.doc")), "the burst's door: {refused}");
    assert_eq!(mcp.call_json("held", json!({})), json!([]), "no line held");
    let halted = mcp.call_error("create_new_document", json!({"account": 7}));
    assert_eq!((halted["kind"].as_str(), halted["name"].as_str()), (Some("halt"), Some("attest_not_composed")), "the attest's composer: {halted}");
    let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let unread = json!([{"source": "1.0.9.0.1", "span": {"start": "1.1", "width": "0.1"}}]);
    let read = mcp.call_json("make_link", json!({"home": doc, "from_": unread, "to": {"addrs": [doc]}, "ty": {"addrs": [doc]}}));
    assert_eq!((read["kind"].as_str(), read["op"].as_str()), (Some("refused"), Some("image")), "the composer's read refused, as data: {read}");
    assert!(mcp.finish().success());
}

/// `doc_metadata` IS DISPATCHED (the fork-source design record, decision 10),
/// *every tool is one call of the shell* holding — the name the frame's `op`,
/// the arguments the frame — and its answer carries the `source` a fork was
/// born sharing.
/// The agent space's principal, signing by reference with the claimant's
/// key, forks the claimant's published doc 1 through the adapter (a
/// cross-owner `version`, private, into its own account), then reads the
/// fork's metadata: `doc` the fork itself, `owner` its account, `source`
/// the document forked; the document forked answers `source` null; and an
/// unregistered document is the daemon's own rejection, as data.
#[test]
fn doc_metadata_is_dispatched_with_the_source_a_fork_was_born_sharing() {
    let fixture = Fixture::new("doc-metadata");
    let agent = fixture.agent_principal();
    let mut mcp = Launch::over(&fixture, agent).spawn();
    mcp.initialize();
    let forked = mcp.call_json("version", json!({"d_src": CLAIMANT_DOC1, "published": false}));
    assert_eq!(forked["resp"], "ack_addr", "the fork minted: {forked}");
    let fork = forked["addr"].as_str().expect("the fork's address").to_string();
    assert!(fork.starts_with(&format!("{AGENT_SPACE}.0.")), "a document of the agent space's own: {fork}");
    let answer = mcp.call_json("doc_metadata", json!({"docs": [fork]}));
    assert_eq!(answer["resp"], "doc_metadata", "{answer}");
    let meta = &answer["docs"][0];
    assert_eq!(meta["doc"], json!(fork), "the fork is its own trunk: {meta}");
    assert_eq!(meta["owner"], json!(AGENT_SPACE), "{meta}");
    assert_eq!(meta["published"], json!(false), "{meta}");
    assert_eq!(meta["source"], json!(CLAIMANT_DOC1), "born sharing the document forked: {meta}");
    assert!(meta["birth"].is_null() && meta["placed"].is_null(), "no member, no shot: {meta}");
    let answer = mcp.call_json("doc_metadata", json!({"docs": [CLAIMANT_DOC1]}));
    assert_eq!(answer["resp"], "doc_metadata", "{answer}");
    let meta = &answer["docs"][0];
    assert!(meta["source"].is_null(), "the document forked was minted by no `version`: {meta}");
    assert_eq!(meta["published"], json!(true), "{meta}");
    let v = mcp.call_json("doc_metadata", json!({"docs": ["1.0.1.0.71.0.1.7"]}));
    assert_eq!(v["resp"], "doc_metadata", "the list answered: {v}");
    assert_eq!(v["docs"][0]["code"], "doc_not_registered", "the daemon's own refusal, verbatim, in the entry's place: {v}");
    assert!(mcp.finish().success());
}

/// `line_numbers` is dispatched, and numbers a draft as the board counts it.
///
/// Over a draft holding `a`, a line break, `b` and a line break: positions
/// 1, 3 and 5 lie on lines 1, 2 and 3, the last the position one past the
/// end; lines 1 and 2 start at positions 1 and 3 and line 3 names none, the
/// draft ending in a line break; the count is two; and no number is masked,
/// the session reading its own draft. Neither list sent, the count is still
/// answered. An unregistered document and a position past the end are the
/// daemon's own rejections, as data, the second naming the position.
#[test]
fn line_numbers_is_dispatched_and_numbers_a_draft_as_the_board_counts_it() {
    let fixture = Fixture::new("line-numbers");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let at = |ordinal: u64| json!({"subspace": "1", "ordinal": ordinal.to_string()});
    mcp.acked("insert", json!({"as_of": typed, "doc": doc, "at": at(1), "values": ["a\nb\n"]}));
    let v = mcp.call_json("line_numbers", json!({"doc": doc, "positions": [at(1), at(3), at(5)], "lines": ["1", "2", "3"]}));
    assert_eq!(v["resp"], "line_numbers", "{v}");
    assert_eq!(v["positions"], json!([{"line": "1", "masked": false}, {"line": "2", "masked": false}, {"line": "3", "masked": false}]), "{v}");
    assert_eq!(v["lines"], json!([{"masked": false, "start": at(1)}, {"masked": false, "start": at(3)}, null]), "{v}");
    assert_eq!(v["count"], json!({"masked": false, "n": "2"}), "{v}");
    let v = mcp.call_json("line_numbers", json!({"doc": doc}));
    assert_eq!((&v["count"], &v["positions"], &v["lines"]), (&json!({"masked": false, "n": "2"}), &json!([]), &json!([])), "the count alone: {v}");
    let v = mcp.call_json("line_numbers", json!({"doc": "1.0.1.0.71"}));
    assert_eq!(v["kind"], "refused", "{v}");
    assert_eq!(v["body"]["code"], "doc_not_registered", "the daemon's own rejection, verbatim: {v}");
    assert_eq!(v["body"]["op"], "line_numbers", "{v}");
    let v = mcp.call_json("line_numbers", json!({"doc": doc, "positions": [at(1), at(9)]}));
    assert_eq!((v["kind"].as_str(), v["body"]["code"].as_str(), v["body"]["site"]["index"].as_u64()), (Some("refused"), Some("range_not_present"), Some(1)), "{v}");
    assert!(mcp.finish().success());
}

/// `stage` IS DISPATCHED (the staging act, B3-S10): its `from_` is the
/// wire's `from`, mapped back by the adapter, and the one call mints the
/// agent's private draft of the claimant's published doc 1 in its own
/// account, holding the document's text by identity, with the base recorded
/// — `doc_metadata` of the draft answers `base`, `base_copied` and `source`
/// — so an agent reads where a draft began off the board and writes no
/// record of its own; a stage of a document the agent may not read is the
/// daemon's `withheld`, as data.
#[test]
fn stage_is_dispatched_and_doc_metadata_serves_the_base_it_recorded() {
    let fixture = Fixture::new("stage");
    let agent = fixture.agent_principal();
    let mut mcp = Launch::over(&fixture, agent).spawn();
    mcp.initialize();
    let staged = mcp.call_json("stage", json!({"from_": CLAIMANT_DOC1}));
    assert_eq!(staged["resp"], "ack_addr", "the draft minted: {staged}");
    let draft = staged["addr"].as_str().expect("the draft's address").to_string();
    assert!(draft.starts_with(&format!("{AGENT_SPACE}.0.")), "a document of the agent space's own: {draft}");
    let answer = mcp.call_json("doc_metadata", json!({"docs": [draft]}));
    assert_eq!(answer["resp"], "doc_metadata", "{answer}");
    let meta = &answer["docs"][0];
    assert_eq!(meta["published"], json!(false), "born private: {meta}");
    assert_eq!(meta["owner"], json!(AGENT_SPACE), "{meta}");
    assert_eq!(meta["source"], json!(CLAIMANT_DOC1), "copied from the document: {meta}");
    assert_eq!(meta["base"], json!(CLAIMANT_DOC1), "the memberless document is its own base: {meta}");
    assert!(meta["base_copied"].as_str().is_some_and(|n| n.parse::<u64>().is_ok_and(|n| n >= 1)), "the atoms the copy took, counted: {meta}");
    let text = mcp.call_json("retrieve_v", json!({"specs": [{"doc": draft, "span": {"start": "1.1", "width": "0.1"}}]}));
    assert_eq!(text["resp"], "delivery", "the draft reads: {text}");
    let v = mcp.call_json("stage", json!({"from_": "1.0.1.0.71"}));
    assert_eq!((v["kind"].as_str(), v["body"]["code"].as_str(), v["body"]["op"].as_str()), (Some("refused"), Some("source_not_registered"), Some("stage")), "the daemon's own rejection, verbatim: {v}");
    assert!(mcp.finish().success());
}

/// No session token and no key seed reaches a tool result or a log line.
///
/// Not in a tool result — an answer, a refusal, or `session_info` — and not
/// in a log line, across the session's open, a restart's re-open and the
/// stop. The shell's references (`s-…`, `b-…`) are names, never the token;
/// a 32-lowercase-hex run is the token's shape, and none appears. The key's
/// private seed is read off the store's own key file, so the test knows
/// exactly what must never appear.
#[test]
fn no_session_token_and_no_key_seed_reaches_a_tool_result_or_a_log_line() {
    let mut fixture = Fixture::new("token");
    let seed = fixture.key_seed_hex();
    let mut mcp = Launch::over(&fixture, 1).logged().spawn();
    mcp.initialize();
    let mut texts = Vec::new();
    texts.push(mcp.call("session_info", json!({})).1);
    let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    texts.push(mcp.call("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["x"]})).1);
    fixture.restart();
    let typed = mcp.position();
    texts.push(mcp.call("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "2"}, "values": ["y"]})).1);
    texts.push(mcp.call("boards", json!({})).1);
    texts.push(mcp.call("retrieve_v", json!({"specs": [{"doc": "1.0.9.0.1", "span": {"start": "1.1", "width": "0.1"}}]})).1);
    let (status, log) = mcp.finish_logged();
    assert!(status.success(), "{status:?}");
    assert!(log.contains("re-opened under a fresh reference"), "premise: the re-open happened:\n{log}");
    for text in &texts {
        assert!(!holds_a_token(text), "a token-shaped run in an answer: {text}");
        assert!(!text.contains(&seed), "the key's seed in an answer: {text}");
    }
    assert!(!holds_a_token(&log), "a token-shaped run in the log:\n{log}");
    assert!(!log.contains(&seed), "the key's seed in the log:\n{log}");
}

/// MCP's stdio transport lets a client ignore the server's stderr, and a
/// log no one reads fails every line written to it. No log line is worth
/// the work it reports on: startup's lines, the shell's TALK, a write's
/// answer and the clean exit all go on without it, and a refusal is still
/// exit 1.
#[test]
fn a_log_no_one_reads_fails_no_work() {
    let fixture = Fixture::new("unread");
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let mut mcp = Launch::over(&fixture, 1).stderr(Stdio::from(writer)).spawn();
    mcp.initialize();
    let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
    let typed = mcp.position();
    let v = mcp.call_json("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["x"]}));
    assert_eq!(v["resp"], "ack_addr", "{v}");
    assert!(mcp.finish().success(), "the clean exit, its log unwritable");
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let (code, _) = Launch::new().env("SKEP_BOARD", fixture.origin()).env("SKEP_KEYSTORE", &fixture.store).stderr(Stdio::from(writer)).refusal();
    assert_eq!(code, Some(1), "a refusal its log cannot carry is still exit 1");
}

/// A call the adapter will not run is -32602; one of the wrong form, refused.
///
/// The adapter's own refusals of a call it will not run take the channel
/// `call_params`' faults take, params that name no tool among them — -32602
/// under the call's id, never `isError`: a name outside the catalog, a
/// ceremony's name among them; an argument an adapter tool's row does not take,
/// or its `opts` (the adapter is the one party that refuses those: ignored, a
/// `principal` of 2 to `session_info` would be answered with this adapter's own
/// facts, as if they were 2's, a misspelt `under` would list the whole
/// index, or answer the whole feed, as though narrowed, and a `from` to
/// `move_lines`, whose block's first line is `first`, would move another
/// line), `search`'s `reindex`
/// among them, the refresh of every unit the index holds, which the door
/// withholds from an agent, and a `doc` to `restore_text` or
/// `merge_withdraw`, whose draft is `draft`; a member of an `edit_text`
/// pair the shell would ignore, a pair's own `doc` among them, named with
/// its pair's index; a wire op's arguments of the shape the shell reads
/// as its `/op-at` form, whose inner frame it would send to the board's
/// history; a read's position, `as_of`, of no form; and a position on a
/// write whose frame carries none — a link write, a mint — nothing sent,
/// the board's head where it stood. A wire op's other arguments pass through unread: the board's
/// verdict on a stranger member is data. A member of the wrong form, or
/// missing, reaches the shell — `fetch`'s `i`, `changes_since`'s `under`, an
/// adapter tool's `opts` or an option in it, which the door passes on
/// whole, `edit_text`'s `edits` or a pair of them that is no object, a line
/// of `move_lines` that is no whole number from 1, a `last` before its
/// `first` or a `before` inside its block, `restore_text`'s `as_of` missing
/// or its `at` no whole number, both sides of a merge given to
/// `merge_compose`, a `merge_undo` naming a `draft` and no `withdrawal`, and
/// `merge_land`'s `resolutions` no object — which refuses it
/// `malformed_args` naming it, before any read, `isError`; the adapter
/// never crashes on it.
#[test]
fn a_call_the_adapter_will_not_run_is_invalid_params_and_one_of_the_wrong_form_the_shells_refusal() {
    let fixture = Fixture::new("refuse");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    for (call, names) in [
        (json!({}), "'name'"),
        (json!({"name": "frobnicate", "arguments": {}}), "'frobnicate'"),
        (json!({"name": "keygen", "arguments": {"label": "x"}}), "'keygen'"),
        (json!({"name": "session_info", "arguments": {"principal": 2}}), "'principal'"),
        (json!({"name": "search", "arguments": {"query": "x", "board": "b-1"}}), "'board'"),
        (json!({"name": "changes_since", "arguments": {"since": 0, "undr": "1.0.1"}}), "'undr'"),
        (json!({"name": "fetch", "arguments": {"i": "1.0.1.0.1.0.1.1", "session": "s-1"}}), "'session'"),
        (json!({"name": "places", "arguments": {"opts": {"undr": "1.0.1"}}}), "'undr'"),
        (json!({"name": "search", "arguments": {"query": "x", "opts": {"reindex": true}}}), "'reindex'"),
        (json!({"name": "doc_metadata", "arguments": {"at": 1, "frame": {"op": "retrieve_v", "specs": []}}}), "'frame'"),
        (json!({"name": "doc_metadata", "arguments": {"docs": [CLAIMANT_DOC1], "as_of": "1"}}), "'as_of'"),
        (json!({"name": "make_link", "arguments": {"home": CLAIMANT_DOC1, "from_": {"addrs": []}, "to": {"addrs": [CLAIMANT_DOC1]}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}, "as_of": 1}}), "'as_of'"),
        (json!({"name": "create_new_document", "arguments": {"account": CLAIMANT_ACCOUNT, "as_of": 1}}), "'as_of'"),
        (json!({"name": "edit_text", "arguments": {"doc": CLAIMANT_DOC1, "edits": [{"old": "a", "new": "b"}, {"old": "c", "new": "d", "doc": CLAIMANT_DOC1}]}}), "'edits[1].doc'"),
        (json!({"name": "move_lines", "arguments": {"doc": CLAIMANT_DOC1, "from": 2, "before": 1}}), "'from'"),
        (json!({"name": "restore_text", "arguments": {"doc": CLAIMANT_DOC1, "at": 1, "as_of": 2}}), "'doc'"),
        (json!({"name": "merge_withdraw", "arguments": {"doc": CLAIMANT_DOC1}}), "'doc'"),
    ] {
        let v = mcp.request("tools/call", call);
        assert_eq!(v["error"]["code"], json!(-32602), "{v}");
        let message = v["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(names), "the refusal names {names}: {v}");
    }
    let v = mcp.call_json("doc_metadata", json!({"docs": [CLAIMANT_DOC1], "stranger": 1}));
    assert_eq!((v["kind"].as_str(), v["body"]["op"].as_str()), (Some("refused"), Some("unparseable")), "a wire op's stranger member is the board's to refuse: {v}");
    // A read at a position is answered from that position, its `as_of` the
    // position asked; one past the head is the board's verdict, as data.
    let head = mcp.position();
    let at = mcp.call_json("doc_metadata", json!({"docs": [CLAIMANT_DOC1], "as_of": head}));
    assert_eq!((at["resp"].as_str(), at["as_of"].as_u64()), (Some("doc_metadata"), Some(head)), "a read at a position: {at}");
    let past = mcp.call_json("doc_metadata", json!({"docs": [CLAIMANT_DOC1], "as_of": head + 1_000_000}));
    assert_eq!((past["kind"].as_str(), past["name"].as_str(), past["body"]["error"].as_str()), (Some("refused"), Some("beyond_head"), Some("beyond_head")), "a position past the head: {past}");
    assert_eq!(mcp.position(), head, "nothing of the refused writes was sent");
    for (tool, args, what) in [
        ("fetch", json!({}), "i"),
        ("fetch", json!({"i": 7}), "i"),
        ("fetch", json!({"i": "1..2"}), "i"),
        ("search", json!({"query": "x", "opts": {"limit": "three"}}), "opts.limit"),
        ("places", json!({"opts": {"under": 7}}), "opts.under"),
        ("places", json!({"opts": 3}), "opts"),
        ("changes_since", json!({"since": 0, "under": 7}), "under"),
        ("changes_since", json!({"since": 0, "under": "01.0.1"}), "under"),
        ("edit_text", json!({"doc": CLAIMANT_DOC1, "edits": "a"}), "edits"),
        ("edit_text", json!({"doc": CLAIMANT_DOC1, "edits": [{"old": "a", "new": "b"}, 7]}), "edits[1]"),
        ("move_lines", json!({"doc": CLAIMANT_DOC1}), "first"),
        ("move_lines", json!({"doc": CLAIMANT_DOC1, "first": 0}), "first"),
        ("move_lines", json!({"doc": CLAIMANT_DOC1, "first": 2, "last": "3"}), "last"),
        ("move_lines", json!({"doc": CLAIMANT_DOC1, "first": 3, "last": 2}), "last"),
        ("move_lines", json!({"doc": CLAIMANT_DOC1, "first": 2, "last": 4, "before": 3}), "before"),
        ("restore_text", json!({"draft": CLAIMANT_DOC1, "at": 1}), "as_of"),
        ("restore_text", json!({"draft": CLAIMANT_DOC1, "at": -1, "as_of": 1}), "at"),
        ("merge_compose", json!({"doc": CLAIMANT_DOC1, "alternative": "1.0.1.0.1.1.1", "draft": "1.0.1.0.2"}), "draft"),
        ("merge_undo", json!({"draft": CLAIMANT_DOC1}), "withdrawal"),
        ("merge_land", json!({"resolutions": "x"}), "resolutions"),
    ] {
        let refused = mcp.call_error(tool, args.clone());
        assert_eq!((refused["kind"].as_str(), refused["name"].as_str(), refused["what"].as_str()), (Some("shell"), Some("malformed_args"), Some(what)), "{tool} {args}: {refused}");
    }
    assert!(mcp.finish().success());
}

/// A harness that hangs up stdout ends the adapter, cleanly.
///
/// The first answer it cannot write is its exit, stdin still open — no
/// orphan goes on taking requests whose answers nobody reads — said in the log
/// with the write's own error, and the exit is the clean one: the clean stop
/// runs after that line, the session closed at the board, as at stdin's end.
#[test]
fn a_closed_stdout_ends_the_adapter() {
    let fixture = Fixture::new("hangup");
    let mut child = Launch::over(&fixture, 1).logged().child();
    let log = {
        let mut stderr = child.stderr.take().expect("the adapter's log");
        std::thread::spawn(move || {
            let mut log = String::new();
            let _ = stderr.read_to_string(&mut log);
            log
        })
    };
    drop(child.stdout.take());
    let mut stdin = child.stdin.take().expect("child stdin");
    stdin.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n").expect("a request");
    stdin.flush().expect("flush");
    let deadline = Instant::now() + Duration::from_secs(30);
    let exited = loop {
        match child.try_wait().expect("poll the adapter") {
            Some(status) => break Some(status),
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            None => break None,
        }
    };
    if exited.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    drop(stdin);
    let status = exited.unwrap_or_else(|| panic!("the adapter outlived its closed stdout by 30 s, stdin open"));
    let log = log.join().expect("the log's reader");
    assert!(status.success(), "a harness that hung up is the clean exit: {status:?}");
    let said = log.find("Z stdout: ").unwrap_or_else(|| panic!("the hang-up said, with its cause:\n{log}"));
    assert!(log[said..].contains(": the harness reads no more answers"), "{log}");
    let stopping = log.find("stopping: closing the session at the board, saving the index").unwrap_or_else(|| panic!("the clean stop ran, its session closed at the board:\n{log}"));
    assert!(said < stopping, "the end's cause before the stop's line:\n{log}");
}

/// A long image is read whole at one position, a writer between its pages.
///
/// A draft in more ispans than one image answer carries — 4,097, and 8,200
/// — is read in pages while another writer writes to it between every two
/// pages. At the head the continuation is refused `page_moved`, the first
/// page read again three times over and each time the same. Read with
/// `as_of`, the position the last first page answered, every page is
/// answered though the writer still writes between every two: ⌈R ÷ 4,096⌉
/// calls for the R ispans that state holds, each page's `as_of` the
/// position, and the pages' ispans joined are that state's image as the
/// suite reads it whole at the position off the board itself. A write
/// given the position is refused -32602 naming the member, the board's
/// head where it stood (the mutant that drops the position reads at the
/// head and meets `page_moved`; the one that admits a position on a write
/// sends it).
#[test]
fn a_long_image_is_read_whole_at_one_position_under_a_writer_between_every_two_pages() {
    use skep_client::board::{frames, paged_image, AtAnswer, Board};
    const PAGE: u64 = 4_096;
    const WIDE: u64 = 1_000_000;
    let fixture = Fixture::new("position");
    let mut mcp = Launch::over(&fixture, 1).spawn();
    mcp.initialize();
    let racer = fixture.racer(1);
    let token = fixture.bare_session(1);
    let board = Board::new(skep_client::Origin::parse(&fixture.origin()).expect("a canonical origin"), skep_client::PlainHttp::new());
    // A page of the image from the content ordinal `from` on: the first,
    // or the continuation of the page whose `next` is `cur`.
    let page = |mcp: &mut crate::common::Mcp, doc: &str, cur: Option<&serde_json::Value>, as_of: Option<u64>| {
        let from = cur.map_or(1, |cur| cur["at"].as_str().and_then(|at| at.parse::<u64>().ok()).or(cur["at"].as_u64()).expect("the next page's first ordinal"));
        let mut args = json!({"d": doc, "region": [{"start": format!("1.{from}"), "width": format!("0.{}", WIDE - from)}]});
        if let Some(cur) = cur {
            args["cur"] = cur.clone();
        }
        if let Some(as_of) = as_of {
            args["as_of"] = json!(as_of);
        }
        mcp.call_json("image", args)
    };
    for ispans in [PAGE + 1, 2 * PAGE + 8] {
        // The draft: twice as many bytes typed as it keeps ispans, then
        // every second kept by one edit, no two I-adjacent.
        let doc = draft_of(&mut mcp, CLAIMANT_ACCOUNT);
        let typed = mcp.position();
        let minted = mcp.acked("insert", json!({"as_of": typed, "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": ["w".repeat(2 * ispans as usize)]}));
        let (chain, start) = minted["addr"].as_str().and_then(|addr| addr.rsplit_once('.')).expect("the first byte's address");
        let start: u64 = start.parse().expect("an ordinal");
        let kept: Vec<serde_json::Value> = (0..ispans).map(|k| json!({"origin": doc, "i_start": format!("{chain}.{}", start + 2 * k), "width": "1"})).collect();
        mcp.acked("edit", json!({"doc": doc, "as_of": minted["at"], "changes": [{"at": {"subspace": "1", "ordinal": "1"}, "width": (2 * ispans).to_string(), "ispans": kept}]}));

        // AT THE HEAD: the first page, the writer, the continuation.
        let mut first = json!(null);
        for attempt in 0..3 {
            first = page(&mut mcp, &doc, None, None);
            assert_eq!((first["resp"].as_str(), first["ispans"].as_array().map(Vec::len)), (Some("image_page"), Some(PAGE as usize)), "{ispans}, attempt {attempt}: a first page: {first}");
            racer.insert(&doc, 1, "!");
            let moved = page(&mut mcp, &doc, Some(&first["next"]), None);
            assert_eq!((moved["kind"].as_str(), moved["name"].as_str()), (Some("refused"), Some("page_moved")), "{ispans}, attempt {attempt}: at the head a moved draft's continuation is refused: {moved}");
        }

        // AT ONE POSITION: the state the last first page read.
        let at = first["as_of"].as_u64().expect("the first page's position");
        let whole = paged_image(&frames::image(&doc, 1, WIDE), |frame, _| match board.op_at(Some(&token), at, frame) {
            Ok(AtAnswer::Document(v)) => Ok(v),
            other => Err(format!("{other:?}")),
        })
        .unwrap_or_else(|e| panic!("the state's image at {at}: {e}"));
        let state = whole["ispans"].as_array().expect("the state's image").clone();
        assert_eq!((whole["resp"].as_str(), state.len() as u64), (Some("ispans"), ispans + 2), "the premise: the draft's ispans and the writer's two bytes before the position: {}", state.len());
        let head = racer.head();
        let (mut joined, mut calls, mut cur) = (Vec::new(), 0u64, None);
        loop {
            let answered = page(&mut mcp, &doc, cur.as_ref(), Some(at));
            calls += 1;
            assert_eq!(answered["as_of"].as_u64(), Some(at), "{ispans}: page {calls} is the position's: {answered}");
            joined.extend(answered["ispans"].as_array().unwrap_or_else(|| panic!("{ispans}: page {calls} answers ispans, never page_moved: {answered}")).iter().cloned());
            match answered["resp"].as_str() {
                Some("image_page") => {
                    racer.insert(&doc, 1, "!");
                    cur = Some(answered["next"].clone());
                }
                Some("ispans") => break,
                other => panic!("{ispans}: page {calls} answered {other:?}: {answered}"),
            }
        }
        assert_eq!((calls, joined.len()), (state.len().div_ceil(PAGE as usize) as u64, state.len()), "{ispans}: every page of the one state, a call a page");
        assert_eq!(joined, state, "{ispans}: the pages joined are the state's image, read whole at the position");
        assert!(calls >= 2 && racer.head() > head, "the premise: more than one page, the writer's commits between them");
        // A write is never sent at a position.
        let before = racer.head();
        let v = mcp.request("tools/call", json!({"name": "nullify", "arguments": {"home": doc, "target": format!("{doc}.0.2.1"), "as_of": at}}));
        assert!(v["error"]["code"] == json!(-32602) && v["error"]["message"].as_str().is_some_and(|m| m.contains("nullify is a write and takes no 'as_of'")), "{v}");
        assert_eq!(racer.head(), before, "nothing sent");
    }
    assert!(mcp.finish().success());
}
