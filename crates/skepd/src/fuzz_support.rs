//! The shared fuzzing harness: the oracle and mutation logic both tiers drive.
//!
//! Both the in-gate tier-1 `#[test]`s (`crates/skepd/tests/it/fuzz_*.rs`)
//! and the ad-hoc nightly libFuzzer targets (`skep/fuzz/`) drive it. The
//! pinned stable toolchain cannot compile libFuzzer, so the tier-2 wrappers
//! must be trivial by construction: they call the functions here, which the
//! gate does compile and test. Nothing here is a stable API — the module is
//! `#[doc(hidden)]` and may change with the daemon.
//!
//! Every function serves one contract: **any bytes in → exactly one
//! well-formed answer out, never a panic, never a hang, never silence.** The
//! oracle functions report a violation — that is the finding — either by
//! panicking with it ([`crate::fuzz_support::codec_roundtrip_oracle`]) or
//! by returning it as an `Err` the calling test panics on
//! ([`crate::fuzz_support::check_http_response`],
//! [`crate::fuzz_support::envelope_oracle`]), which is the shape used where
//! the reproduction is the caller's seed rather than the oracle's input.
//! The exchange helper never hangs (bounded socket deadlines); the
//! mutation engine is a pure, deterministic `(seed, corpus) → bytes`.
//!
//! Dependency posture: std plus `serde_json`, the core's codec (through
//! `skep_febe`'s `Codec` trait) and `skep_util`'s hex only — no
//! `tempfile`, no server library — and it compiles only under the
//! `test-hooks` feature or this crate's own unit tests, so a production
//! build carries none of it. Daemon lifetime (temp dirs, `serve`) stays with
//! the caller, which is why the exchange helpers take a live `port`, never a
//! directory.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use serde_json::{Map, Number, Value};
use skep_febe::Codec;

use skep_core::codec::JsonCodec;

/// Returns the next value of SplitMix64, advancing `rng`.
///
/// It is the deterministic seed source the in-gate fuzz tests use (the
/// kernel's dirty-crash suite's pattern); the seed is the entire
/// reproduction.
pub fn splitmix64(rng: &mut u64) -> u64 {
    *rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *rng;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The 36 response shapes every client must decode.
///
/// wire.md documents them (§The response envelope + §Rejections); every
/// `200` answer on `/op` carries one of these in `resp`. `doc_metadata` and
/// `edition_claims` are wire v7.6's; `effective_owner` is the
/// owner-of-address read's (AUTH-6.37); `universal_grants` the any-principal
/// discovery read's (PUB-8.47); `issued_grants` that of what an account has
/// shared (PUB-1289); `i_delivery` and `frontier` the read by
/// identity's and the content chain's frontier's (wire.md §Content &
/// provenance reads); `homes` the count by home's (the link-sets design §7,
/// W10 (a)); `links` the retracted-links read's (the design's lane 7);
/// `line_numbers` the line read's (wire.md §Content & provenance reads);
/// `image_page` an image's page past the ispan budget, `project_page` and
/// `discoverable_from_page` the two pointwise reads' pages (wire.md §Link
/// discovery reads); `compare_page` a compare's page past the operand
/// budget (wire.md §Content & provenance reads); `publish_cost` the price
/// of a publication (wire.md §Arrangement); `link_value_page` a window's
/// page of its links' values (wire.md §Link discovery reads).
pub const RESP_SHAPES: &[&str] = &[
    "ack",
    "ack_addr",
    "ack_edit",
    "delivery",
    "i_delivery",
    "frontier",
    "line_numbers",
    "span_set",
    "project_page",
    "addrs",
    "maybe_addr",
    "effective_owner",
    "count",
    "page",
    "link_value_page",
    "homes",
    "links",
    "endsets",
    "ispans",
    "image_page",
    "bool",
    "discoverable_from_page",
    "link_value",
    "follow",
    "deletions",
    "compare",
    "compare_page",
    "orphans",
    "claims",
    "doc_metadata",
    "edition_claims",
    "universal_grants",
    "issued_grants",
    "publish_cost",
    "land_preview",
    "rejected",
];

/// The transport-level `error` names the HTTP surface is allowed to answer.
///
/// wire.md documents them (§HTTP status codes, §Reading history, §The
/// change feed). A non-2xx body naming anything else is a never-silent
/// violation: an undocumented failure a client cannot interpret.
///
/// Transcribed from wire.md by hand and deliberately not derived from the
/// daemon's own error table: the oracle asks whether the daemon answers
/// what the *document* promises, and a list read out of the code under test
/// would agree with any name that code invented.
pub const TRANSPORT_ERRORS: &[&str] = &[
    "malformed_session_request",
    "malformed_challenge",
    // The one auth transport code (AUTH-6.5): permanent, no detail, 401 —
    // a fuzz payload that assembles a well-formed signed body lands here.
    "session_rejected",
    // The handshake's one exception, by status (AUTH-6.5): 403, carrying the
    // takedown record's address — a principal under a listed prefix.
    "prefix_blocked",
    "malformed_op_at",
    "write_at_history",
    "beyond_head",
    "not_a_position",
    "malformed_at",
    "malformed_kept",
    "malformed_changes",
    "malformed_http",
    "payload_too_large",
    "no_such_endpoint",
    "method_not_allowed",
    "history_reclaimed",
    "history_busy",
    // The class-scan bound (wire v7.9, PUB-8.36): a class-scan-shaped FTT
    // query on `/op` that finds every scan permit taken — 503, retry-class,
    // the body naming the `op`.
    "scan_busy",
    // The write permit pool (`operations.md` §4 rows 25, 27): a write on
    // `/op` that finds every write permit taken — 503, retry-class, the body
    // naming the `op`, before the credential lock and the guard; nothing
    // committed. A fuzz daemon's four permits are never all held by a
    // tokenless exchange, so the name is one no fuzz target is answered
    // today.
    "write_busy",
    // The word on a landing: one at a time, and at the head alone (wire.md
    // §Landings).
    "landing_busy",
    "head_only",
    // The walk behind the listener (`operations.md` §3.3 step 2; §4 row
    // 16): a `/changes` page whose rows would come from the region a lost
    // or torn `commits.log` left uncovered, before the walk lands it — 503,
    // retry-class as `history_busy` is, the body `error` and `detail`
    // alone. A fuzz daemon opens a fresh directory, whose log covers its
    // head, so the name is one no fuzz target is answered today.
    "feed_rebuilding",
    "internal_panic",
    "history_io",
    "history_corrupt",
    "no_journal",
    // The blob upload's eleven (wire.md §Media): the PUT's path family
    // answers transport refusals alone — no `Op` runs there — the ninth
    // the readiness refusal of the cell index's three readers, 503,
    // retry-class as `history_busy` is, the tenth the upload pool's: a
    // creation or a resume past the pool's permits, 503, retry-class as
    // `fetch_busy` is, before any body byte — and the eleventh the failed
    // index's (`operations.md` §4 row 26): the three readers' answer for
    // the life of a process whose index walk at open died, 503 and not
    // retry-class, its detail naming a restart and no retry (P10). A fuzz
    // daemon's walk over a fresh directory never dies, so the name is one
    // no fuzz target is answered today.
    "malformed_blob",
    "upload_refused",
    "no_upload",
    "upload_held",
    "upload_offset",
    "upload_length",
    "deposit_refused",
    "blob_io",
    "index_rebuilding",
    "upload_busy",
    "index_failed",
    // The blob fetch's seven (wire.md §Media, the fetch): what the address
    // holds or the store under it is not a file to serve — six 404s told
    // apart by name — and the fetch pool full, 503, retry-class.
    "no_value",
    "not_a_cell",
    "unknown_cell_schema",
    "blind_cell",
    "blob_missing",
    "blob_damaged",
    "fetch_busy",
];

// ── the codec oracle ─────────────────────────────────────────────────────

/// Checks the codec's never-silent contract on one hostile frame.
///
/// Returning at all witnesses that `parse` did not panic; a parse that
/// succeeds must canonicalize to a fixpoint (`marshal_request` of the parse
/// re-parses and re-marshals byte-identically — the observable round-trip,
/// standing in for `parse(marshal_request(x)) == x` without needing
/// `Request: Eq`); a parse that fails is simply the transport's
/// `Unparseable` path. Returns whether the frame parsed, so a caller can
/// drive the "if it parses, it executes to a single response" clause.
///
/// # Panics
///
/// Panics only on an oracle violation: a `parse` that panics, a parsed
/// frame whose marshal does not re-parse, or a re-marshal that is not
/// byte-identical.
pub fn codec_roundtrip_oracle(frame: &[u8]) -> bool {
    let codec = JsonCodec;
    match codec.parse(frame) {
        Ok(req) => {
            let once = codec.marshal_request(&req);
            let reparsed = match codec.parse(&once) {
                Ok(r) => r,
                Err(e) => panic!(
                    "canonical re-parse FAILED: a parsed frame did not round-trip \
                     ({:?})\n  input:   {}\n  marshal: {}",
                    e.detail,
                    hex(frame),
                    String::from_utf8_lossy(&once),
                ),
            };
            let twice = codec.marshal_request(&reparsed);
            assert_eq!(
                once,
                twice,
                "marshal_request is not a canonical fixpoint (non-deterministic \
                 encoding)\n  input: {}\n  once:  {}\n  twice: {}",
                hex(frame),
                String::from_utf8_lossy(&once),
                String::from_utf8_lossy(&twice),
            );
            true
        }
        Err(_) => false,
    }
}

/// Returns the lowercase hex of a byte slice.
///
/// It is the reproduction form findings record, and the codec's own
/// encoding, so a finding's bytes read back through the `{"hex"}` form they
/// may have come from. Re-exported rather than wrapped: it *is* that
/// function, and the fuzz tier is external to this library, so this is the
/// path by which it reaches it.
pub use skep_util::json::hex_string as hex;

// ── the HTTP oracle ──────────────────────────────────────────────────────

/// Makes one raw exchange against a running daemon.
///
/// It connects, writes `raw` verbatim (a complete request, a fragment, or
/// garbage), half-closes the write side so the daemon sees EOF and cannot
/// wait on a body that will never arrive, then reads to close under a
/// bounded deadline. Returns whatever bytes came back — empty for a clean
/// close with no answer (a probe), a full response otherwise. **Never
/// hangs**: a wedged or streaming peer hits the read deadline and returns
/// what has arrived so far.
///
/// # Errors
///
/// Fails where the *connect* fails (the daemon is gone), and where the
/// socket refuses its read or write deadline — without which the read below
/// could block for good, so the exchange refuses rather than risk the hang.
pub fn http_raw_exchange(port: u16, raw: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    // A write may fail if the daemon already answered and closed (an
    // oversized head, a refused method) — fine; still read what it sent.
    let _ = stream.write_all(raw);
    let _ = stream.shutdown(Shutdown::Write);
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            // Any read end — EOF, a deadline (a kept-open stream or a
            // mid-response wedge), or a reset/broken pipe (the daemon
            // answered a large hostile request and closed while we were still
            // writing) — returns the bytes gathered so far; the oracle judges
            // them. No read end is an error: the errors are the connect's and
            // the two deadlines', above. An empty `out` is a clean close the
            // caller reads as such; a partial response is a finding
            // `check_http_response` catches.
            Err(_) => break,
        }
    }
    Ok(out)
}

/// Checks that `bytes` hold one well-formed HTTP response.
///
/// It is the well-formedness oracle: a parseable `HTTP/1.1 <code>` status
/// line, a header block of `Name: value` lines, the universal
/// `Access-Control-Allow-Origin` (wire v4), and a body whose length agrees
/// with `Content-Length`.
///
/// Returns the status *and* the body, because a caller that judges the body
/// (an error name, a success shape) would otherwise re-find the header
/// terminator this function has already located — a second split whose only
/// proof of soundness is that this one returned `Ok`. The two cases where
/// the body's length is not `Content-Length`'s to check are stated here so
/// that caller need not re-derive them: a `204` carries no body, and a
/// `text/event-stream` body is a prefix of an unbounded stream.
///
/// # Errors
///
/// Total over any bytes, including none: an empty response is reported as
/// an `Err` naming a close with no answer. Whether that is a fault belongs
/// to the caller's context — [`envelope_oracle`] decides it is not, and a
/// probe that expects a clean close checks emptiness itself before asking.
/// Past that, the `Err` names the first rule the response breaks, in this
/// order: no `\r\n\r\n` header terminator; a head that is not UTF-8; a
/// status line other than `HTTP/1.1` and a numeric code; a header line
/// with no `:` or a `Content-Length` that is not a number, whichever line
/// comes first; no `Access-Control-Allow-Origin`; then, outside an event
/// stream, a `204` that carries a body, a body whose length is not the
/// `Content-Length`, or a non-`204` with no `Content-Length`.
pub fn check_http_response(bytes: &[u8]) -> Result<(u16, &[u8]), String> {
    if bytes.is_empty() {
        return Err("no response bytes (server closed without answering)".into());
    }
    let sep =
        bytes.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no CRLFCRLF header terminator")?;
    let head = std::str::from_utf8(&bytes[..sep]).map_err(|_| "non-UTF-8 response head")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("empty response head")?;
    let mut parts = status_line.split(' ');
    match parts.next() {
        Some("HTTP/1.1") => {}
        _ => return Err(format!("status line is not HTTP/1.1: {status_line:?}")),
    }
    let status: u16 = parts
        .next()
        .ok_or("no status code")?
        .parse()
        .map_err(|_| format!("non-numeric status code: {status_line:?}"))?;

    let mut content_length: Option<usize> = None;
    let mut content_type = String::new();
    let mut saw_cors = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) =
            line.split_once(':').ok_or_else(|| format!("malformed header line: {line:?}"))?;
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("Content-Length") {
            content_length =
                Some(value.parse().map_err(|_| format!("bad Content-Length: {value:?}"))?);
        } else if name.eq_ignore_ascii_case("Content-Type") {
            content_type = value.to_ascii_lowercase();
        } else if name.eq_ignore_ascii_case("Access-Control-Allow-Origin") {
            saw_cors = true;
        }
    }
    if !saw_cors {
        return Err("response missing Access-Control-Allow-Origin (wire v4)".into());
    }
    let body = &bytes[sep + 4..];
    if content_type.contains("text/event-stream") {
        // An unbounded stream: no declared length, body is a prefix.
        return Ok((status, body));
    }
    if status == 204 {
        if !body.is_empty() {
            return Err("204 response carried a body".into());
        }
        return Ok((status, body));
    }
    match content_length {
        Some(n) if n == body.len() => Ok((status, body)),
        Some(n) => Err(format!("Content-Length {n} disagrees with body length {}", body.len())),
        None => Err("non-204 response without Content-Length".into()),
    }
}

/// Runs the envelope endpoints' oracle over one fuzz input.
///
/// It routes the fuzz bytes to one of the five structured endpoints
/// (wire.md §Reading history, §The change feed, §Sessions, §Media) — the
/// blob upload's creation among them, which a tokenless exchange meets at
/// its session-layer gate — exchanges, and demands a well-formed HTTP
/// response whose error name — at any status of 400 or above — is one
/// wire.md documents. A 2xx is any documented success. An empty answer
/// (clean close) is accepted; the endpoint-specific success shapes are
/// asserted more tightly in the tier-1 tests.
///
/// # Errors
///
/// Reports a violation — an undocumented error name, a malformed response
/// (one [`check_http_response`] refuses, or an error body that is not JSON
/// or names no `error`), or an exchange that could not be made (the daemon
/// gone, or its socket refusing a deadline) — as an `Err`, which the
/// calling test surfaces as its own panic naming the seed. Like
/// [`check_http_response`], it does not panic itself: it is driven in a
/// loop where only the caller knows the reproduction.
pub fn envelope_oracle(port: u16, data: &[u8]) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let payload = &data[1..];
    let raw = match data[0] % 5 {
        0 => build_post("/session", payload),
        1 => build_post("/op-at", payload),
        2 => build_get(&format!("/changes?{}", String::from_utf8_lossy(payload))),
        3 => build_post(&format!("/blob/upload?{}", String::from_utf8_lossy(payload)), payload),
        _ => build_get(&format!("/dump?{}", String::from_utf8_lossy(payload))),
    };
    let resp = http_raw_exchange(port, &raw).map_err(|e| format!("exchange: {e}"))?;
    if resp.is_empty() {
        return Ok(());
    }
    let (status, body) = check_http_response(&resp)?;
    if status >= 400 {
        let v: Value =
            serde_json::from_slice(body).map_err(|e| format!("error body is not JSON: {e}"))?;
        let name = v
            .get("error")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("error response without an 'error' field: {v}"))?;
        if !TRANSPORT_ERRORS.contains(&name) {
            return Err(format!("undocumented transport error '{name}' (status {status})"));
        }
    }
    Ok(())
}

/// Builds a minimal JSON-typed `POST <path>` with a correct `Content-Length`.
///
/// The body is `body` as given, under `Content-Type: application/json`.
pub fn build_post(path: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}

/// Builds a minimal bodyless `GET <path>` (the query rides in `path`).
pub fn build_get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").into_bytes()
}

// ── the grammar-aware mutation engine ────────────────────────────────────

/// Returns one mutant from a corpus of example frames (tier-1's core).
///
/// Raw byte storms find panics; field-wise mutation finds the semantic
/// edges — so this takes a seeded base example and applies one seeded
/// recipe. Eight parse the base, edit the value and re-serialize: drop /
/// duplicate / rename / retype / swap a field, junk a tumbler's digits,
/// deep-nest a value, or splice two examples (field-merge). Two work on the
/// bytes alone: truncate mid-frame, or splice at the byte level. Pure and
/// deterministic in `(seed, corpus)`; the recipe and base indices are
/// recoverable from the seed, which a failing tier-1 test records.
pub fn mutate(seed: u64, corpus: &[Vec<u8>]) -> Vec<u8> {
    if corpus.is_empty() {
        return Vec::new();
    }
    let mut rng = seed ^ 0x243F_6A88_85A3_08D3;
    let base = &corpus[(splitmix64(&mut rng) as usize) % corpus.len()];
    let recipe = splitmix64(&mut rng) % 10;

    // Byte-level recipes need no valid JSON.
    if recipe == 8 {
        let mut v = base.clone();
        if !v.is_empty() {
            let cut = (splitmix64(&mut rng) as usize) % v.len();
            v.truncate(cut);
        }
        return v;
    }
    if recipe == 9 {
        let other = &corpus[(splitmix64(&mut rng) as usize) % corpus.len()];
        let a = if base.is_empty() { 0 } else { (splitmix64(&mut rng) as usize) % base.len() };
        let b = if other.is_empty() { 0 } else { (splitmix64(&mut rng) as usize) % other.len() };
        let mut v = base[..a].to_vec();
        v.extend_from_slice(&other[b..]);
        return v;
    }

    // Value-level recipes over a parsed base (every wire.md example is JSON).
    let mut val: Value = match serde_json::from_slice(base) {
        Ok(v) => v,
        Err(_) => return base.clone(),
    };
    match recipe {
        5 => {
            junk_first_tumbler(&mut val, &mut rng);
        }
        6 => deep_nest_a_field(&mut val, &mut rng),
        7 => splice_merge(&mut val, corpus, &mut rng),
        r => {
            if let Value::Object(m) = &mut val {
                object_edit(m, r, &mut rng);
            }
        }
    }
    serde_json::to_vec(&val).unwrap_or_else(|_| base.clone())
}

/// Applies recipes 0–4, the structural edits, over one object's fields.
fn object_edit(m: &mut Map<String, Value>, recipe: u64, rng: &mut u64) {
    let keys: Vec<String> = m.keys().cloned().collect();
    if keys.is_empty() {
        return;
    }
    let k = keys[(splitmix64(rng) as usize) % keys.len()].clone();
    match recipe {
        0 => {
            m.remove(&k);
        }
        1 => {
            // A parsed `Map` cannot carry a duplicate key; duplicate the
            // value under a near-name, which is itself an unknown-field probe.
            if let Some(v) = m.get(&k).cloned() {
                m.insert(format!("{k}_dup"), v);
            }
        }
        2 => {
            if let Some(v) = m.remove(&k) {
                m.insert(edit_one_char(&k, rng), v);
            }
        }
        3 => {
            if let Some(slot) = m.get_mut(&k) {
                *slot = retype(slot, rng);
            }
        }
        4 if keys.len() >= 2 => {
            let k2 = keys[(splitmix64(rng) as usize) % keys.len()].clone();
            if k2 != k {
                let a = m.get(&k).cloned();
                let b = m.get(&k2).cloned();
                if let (Some(a), Some(b)) = (a, b) {
                    m.insert(k, b);
                    m.insert(k2, a);
                }
            }
        }
        _ => {}
    }
}

/// Returns `v` retyped across the JSON type lattice.
///
/// The lattice is string↔number↔object↔array↔null↔bool.
fn retype(v: &Value, rng: &mut u64) -> Value {
    match splitmix64(rng) % 6 {
        0 => Value::Null,
        1 => Value::Bool((splitmix64(rng) & 1) == 0),
        2 => Value::Number(Number::from(splitmix64(rng) as i64)),
        3 => Value::String(format!("mut{}", splitmix64(rng) % 100_000)),
        4 => Value::Array(vec![v.clone()]),
        _ => {
            let mut m = Map::new();
            m.insert("wrapped".to_string(), v.clone());
            Value::Object(m)
        }
    }
}

/// Returns `k` with one byte flipped to a different ASCII letter.
///
/// It turns a known field name into an unknown one (the
/// never-silent-on-typos probe).
fn edit_one_char(k: &str, rng: &mut u64) -> String {
    if k.is_empty() {
        return "x".into();
    }
    let mut bytes = k.as_bytes().to_vec();
    let i = (splitmix64(rng) as usize) % bytes.len();
    bytes[i] = b'a' + (bytes[i].wrapping_add(1) % 26);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Junks the first tumbler-shaped string in the tree.
///
/// The junk is empty components, a huge natural, adjacent zeros, or a minus
/// sign — the address-grammar hostilities the leaf parsers must reject
/// cleanly.
fn junk_first_tumbler(v: &mut Value, rng: &mut u64) -> bool {
    match v {
        Value::String(s) if looks_like_tumbler(s) => {
            *s = match splitmix64(rng) % 5 {
                0 => format!("{s}."),                   // trailing dot ⇒ empty component
                1 => format!("{s}.{}", "9".repeat(40)), // huge natural
                2 => format!("{s}.0.0.1"),              // adjacent zeros
                3 => format!("{s}.-2"),                 // minus sign
                _ => "1..2".to_string(),                // empty interior component
            };
            true
        }
        Value::Array(a) => a.iter_mut().any(|x| junk_first_tumbler(x, rng)),
        Value::Object(m) => m.values_mut().any(|x| junk_first_tumbler(x, rng)),
        _ => false,
    }
}

/// Returns whether `s` is a dotted-decimal tumbler string.
///
/// One is nonempty, digits and dots only, with at least one digit.
fn looks_like_tumbler(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && s.bytes().any(|b| b.is_ascii_digit())
}

/// Deep-nests one field's value inside a seeded number of array wrappers.
///
/// It is a recursion-depth probe for the parsers.
fn deep_nest_a_field(v: &mut Value, rng: &mut u64) {
    let Value::Object(m) = v else { return };
    let keys: Vec<String> = m.keys().cloned().collect();
    if keys.is_empty() {
        return;
    }
    let k = &keys[(splitmix64(rng) as usize) % keys.len()];
    if let Some(slot) = m.get_mut(k) {
        let depth = 1 + splitmix64(rng) % 8;
        for _ in 0..depth {
            *slot = Value::Array(vec![std::mem::replace(slot, Value::Null)]);
        }
    }
}

/// Splices two examples, merging another's top-level fields into this one.
///
/// The merge collides keys and mixes operation shapes.
///
/// # Panics
///
/// Panics if `v` is an object and `corpus` is empty.
fn splice_merge(v: &mut Value, corpus: &[Vec<u8>], rng: &mut u64) {
    let Value::Object(m) = v else { return };
    let other = &corpus[(splitmix64(rng) as usize) % corpus.len()];
    if let Ok(Value::Object(om)) = serde_json::from_slice::<Value>(other) {
        for (k, val) in om {
            m.insert(k, val);
        }
    }
}
