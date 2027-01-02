//! The `search` module's unit suite over a SCRIPTED BOARD: a `Dialer` whose
//! answers come from a `World` the test writes — the head record, the feed's
//! rows, each document's text, the chain at every position, the grants —
//! keeping every request it served with whether a token rode and its body,
//! so a test pins what the consumer reads, at what class, in what order, and
//! what it makes of each answer, with no daemon. Each test names the design
//! sentence it fences. The suites that need the daemon itself are
//! `tests/it/search/`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use skep_address::Address;
use skep_search::{
    Chain, ChainAt, Class, Grant, GrantKind, Header, Index, Kind, RangeRecord, Refusal, Rung, Span,
    Standing, Stats, CEILING_BYTES,
};

use crate::address::parse_address;
use crate::board::{Board, Token, HEAD_DOCUMENT, HEAD_MEMBER_1};
use crate::dial::{DialError, Dialer, Headers, Request, RequestHead, Response, StreamedResponse};
use crate::origin::Origin;

use super::consumer::{EVENT_LINE_BOUND, MAX_DELIVERY_ITEMS, RESUME_RETRIES};
use super::directory::{BoardDir, SearchDir};
use super::jump::{land, landed, landing_of, Correspondence, Landing};
use super::places::{PlaceRecord, Places};
use super::state::{Facts, Lost, Newer, Part, Range, State};
use super::{events, Consumer, Place, PlacesAnswer, QueryTooLong, SearchDir as _SearchDir, SearchOpts, SessionRef, Who, QUERY_BOUND};

// ── THE SCRIPTED BOARD ───────────────────────────────────────────────────

/// One row of the feed as the world holds it.
#[derive(Debug, Clone)]
struct Row {
    at: u64,
    op: Option<&'static str>,
    docs: Option<Vec<String>>,
    key: Option<&'static str>,
    /// A draft's row — on the `drafts=true` page alone.
    draft: bool,
}

/// One document's content as `retrieve_v` delivers it: per-byte text, or a
/// refusal code.
#[derive(Debug, Clone)]
struct Doc {
    text: Vec<u8>,
    refuse: Option<&'static str>,
}

/// What a content read of more positions than the board answers is told.
#[derive(Debug, Clone, Copy)]
enum Past {
    /// `too_many_items`, saying how many positions fit.
    Fits,
    /// `too_many_items`, with no count.
    NoCount,
    /// An answer past the client's cap: `DialError::TooLarge`.
    TooLong,
}

/// How a discovery read fails to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Find {
    /// The board refuses it.
    Refused,
    /// Its answer runs past the client's cap.
    TooLong,
    /// Its list has an entry that does not read.
    Unread,
    /// What came is no answer of the wire's.
    NoAnswer,
    /// It leads back to where it was asked.
    LeadsBack,
    /// The connection broke.
    Lost,
}

/// A grant-typed link naming a grantee.
#[derive(Debug, Clone)]
struct GrantRow {
    link: String,
    from: String,
    to: String,
}

/// The board as the test writes it.
#[derive(Debug, Default)]
struct World {
    position: u64,
    /// `H.1`'s pair; `None` while unclaimed.
    head: Option<(u64, String)>,
    /// Every `H.k` member with the pair its record names.
    head_members: BTreeMap<String, (u64, String)>,
    rows: Vec<Row>,
    docs: BTreeMap<String, Doc>,
    /// The addresses `doc_metadata` answers for — trunk members, probed.
    registered: BTreeSet<String>,
    /// `doc_metadata` names a head that is no address.
    odd_heads: bool,
    /// The reclaim floor: positions below it answer `history_reclaimed`.
    floor: Option<u64>,
    /// `/chain?at` answers `503 history_busy` this many times first.
    busy: usize,
    /// Chains overridden at a position.
    chains: BTreeMap<u64, String>,
    /// The position advances by one after every delivery — a commit landing
    /// between a document's parts.
    advance_on_read: bool,
    /// `retrieve_v` of these documents fails at the transport.
    transport_fail: BTreeSet<String>,
    grants: Vec<GrantRow>,
    universal: Vec<(String, Vec<String>)>,
    /// How many rows a page of `universal_grants` has; 0 is all of them.
    universal_a_page: usize,
    /// How the page of `universal_grants` at this index, from 0, fails.
    page_fails: Option<(usize, Find)>,
    /// How the discovery read of this op fails, where one does.
    discovery: Option<(&'static str, Find)>,
    /// What a row's `docs` hold in place of what the world says, by the row's
    /// position: a list that does not read.
    odd_docs: BTreeMap<u64, Value>,
    /// What `read_link` answers of a link in place of what its row says.
    odd_links: BTreeMap<String, Value>,
    /// The links whose read is refused, in a list and alone, and by what code.
    refused_links: BTreeMap<String, &'static str>,
    /// `/changes` breaks the connection once this many more pages are served.
    pages_left: Option<usize>,
    /// The session dies once this many more pages are served.
    dies_after: Option<usize>,
    /// `span_set` answers this extent for a document, whatever its text.
    extents: BTreeMap<String, u64>,
    /// `span_set` answers this set for a document: one that does not read.
    odd_sets: BTreeMap<String, Value>,
    /// `retrieve_v` answers a document's whole text, whatever width it asks.
    deliver_whole: BTreeSet<String>,
    /// The most positions one `retrieve_v` of a document is answered, and what
    /// a longer one is told.
    most: BTreeMap<String, (u64, Past)>,
    /// The positions of a document that hold a composite value, whatever its
    /// text says there: a read that wants none of its bytes is answered its
    /// length.
    composites: BTreeMap<String, BTreeSet<u64>>,
    /// The board does not know a content read's longest value wanted: a frame
    /// that names one is no frame it parses.
    older: bool,
    /// `/changes` answers `410 history_reclaimed` with each of these floors in
    /// turn, ahead of any page.
    reclaim: VecDeque<u64>,
    /// `/changes` answers a page that moves nothing: empty, `last` the
    /// `since` asked, `more` true.
    stale: bool,
    /// The `/changes` requests served.
    changes_asked: usize,
    /// `principal_prefix` answers, by principal.
    principals: BTreeMap<u64, String>,
    /// `retrieve_v` answers each part of a document as ONE withheld ispan of
    /// the width asked, its origin this text.
    withheld_by: BTreeMap<String, String>,
    /// The session died: every request presenting a token answers closed.
    ///
    /// It is the death signal, `Skepd-Session: closed` (wire.md §Sessions).
    closed: bool,
}

/// The chain at `position` as the world computes it: distinct per position.
fn chain_hex(position: u64) -> String {
    format!("{position:064x}")
}

const ACCOUNT: &str = "1.0.1";
const DOC1: &str = "1.0.1.0.1";

impl World {
    /// A claimed board: the claim's own rows, `H.1` published at 20 by the
    /// system account.
    fn claimed() -> World {
        let mut world = World { position: 20, ..World::default() };
        world.head = Some((20, chain_hex(20)));
        world.head_members.insert(HEAD_MEMBER_1.to_string(), (20, chain_hex(20)));
        world.rows.push(Row { at: 2, op: Some("delegate"), docs: Some(vec![]), key: Some("bare"), draft: false });
        world.rows.push(Row { at: 3, op: Some("create_new_document"), docs: Some(vec![DOC1.to_string()]), key: Some("bare"), draft: false });
        world.docs.insert(DOC1.to_string(), Doc { text: Vec::new(), refuse: None });
        world.rows.push(Row { at: 20, op: Some("publish"), docs: Some(vec![HEAD_MEMBER_1.to_string()]), key: Some("system"), draft: false });
        world
    }

    fn chain_at(&self, position: u64) -> String {
        self.chains.get(&position).cloned().unwrap_or_else(|| chain_hex(position))
    }

    fn next(&mut self) -> u64 {
        self.position += 1;
        self.position
    }

    /// A published document minted and written: a memberless edition.
    fn publish(&mut self, doc: &str, text: &str) -> u64 {
        let at = self.next();
        self.rows.push(Row { at, op: Some("insert"), docs: Some(vec![doc.to_string()]), key: Some("bare"), draft: false });
        self.docs.insert(doc.to_string(), Doc { text: text.as_bytes().to_vec(), refuse: None });
        at
    }

    /// A `publish` shot minting `D.k` with `text`, the member registered.
    fn publish_member(&mut self, doc: &str, k: u64, text: &str) -> u64 {
        let at = self.next();
        let member = format!("{doc}.{k}");
        self.rows.push(Row { at, op: Some("publish"), docs: Some(vec![member.clone()]), key: Some("bare"), draft: false });
        self.registered.insert(member.clone());
        self.docs.insert(member, Doc { text: text.as_bytes().to_vec(), refuse: None });
        at
    }

    /// A draft written: a row on the `drafts=true` page alone.
    fn draft(&mut self, doc: &str, text: &[u8]) -> u64 {
        let at = self.next();
        self.rows.push(Row { at, op: Some("insert"), docs: Some(vec![doc.to_string()]), key: Some("bare"), draft: true });
        self.docs.insert(doc.to_string(), Doc { text: text.to_vec(), refuse: None });
        at
    }

    /// A bare row: testimony lost, `op` and `docs` null.
    fn bare(&mut self) -> u64 {
        let at = self.next();
        self.rows.push(Row { at, op: None, docs: None, key: None, draft: false });
        at
    }

    /// A new head `H.k` published by the system account at the current
    /// position.
    fn new_head(&mut self, k: u64) -> u64 {
        let at = self.next();
        let member = format!("{HEAD_DOCUMENT}.{k}");
        self.rows.push(Row { at, op: Some("publish"), docs: Some(vec![member.clone()]), key: Some("system"), draft: false });
        self.head_members.insert(member, (at, self.chain_at(at)));
        at
    }

    fn health(&self) -> Value {
        json!({"ok": true, "log_position": self.position, "chain_head": self.chain_at(self.position), "head_time": null,
               "auth": {"claimant": self.head.as_ref().map(|_| ACCOUNT), "local_trust": true, "origins": [], "signed_origins": []}})
    }

    fn changes(&mut self, path: &str) -> Response {
        self.changes_asked += 1;
        assert!(self.changes_asked <= 50, "the consumer asked the feed past 50 pages");
        let query = path.splitn(2, '?').nth(1).unwrap_or("");
        let mut since = 0u64;
        let mut under: Option<String> = None;
        let mut drafts = false;
        let mut limit = 256usize;
        for pair in query.split('&') {
            match pair.split_once('=') {
                Some(("since", v)) => since = v.parse().unwrap(),
                Some(("under", v)) => under = Some(v.to_string()),
                Some(("drafts", v)) => drafts = v == "true",
                Some(("limit", v)) => limit = v.parse().unwrap(),
                _ => panic!("an unknown `/changes` member: {pair}"),
            }
        }
        if let Some(floor) = self.reclaim.pop_front() {
            return reply(410, json!({"error": "history_reclaimed", "floor": floor}));
        }
        if self.stale {
            return reply(200, json!({"changes": [], "last": since, "more": true}));
        }
        if let Some(floor) = self.floor {
            if since < floor {
                return reply(410, json!({"error": "history_reclaimed", "floor": floor}));
            }
        }
        let under_addr = under.as_deref().and_then(parse_address);
        let visible: Vec<&Row> = self
            .rows
            .iter()
            .filter(|r| r.at > since && r.draft == drafts)
            .filter(|r| match (&under_addr, &r.docs) {
                (None, _) => true,
                (Some(u), Some(docs)) => docs.iter().filter_map(|d| parse_address(d)).any(|d| skep_address::is_prefix(u.tumbler(), d.tumbler())),
                (Some(_), None) => !drafts,
            })
            .collect();
        let page: Vec<Value> = visible
            .iter()
            .take(limit)
            .map(|r| {
                let mut row = json!({"at": r.at, "time": null});
                row["op"] = r.op.map(Value::from).unwrap_or(Value::Null);
                row["docs"] = self.odd_docs.get(&r.at).cloned().unwrap_or_else(|| r.docs.clone().map(Value::from).unwrap_or(Value::Null));
                row["key"] = r.key.map(Value::from).unwrap_or(Value::Null);
                row
            })
            .collect();
        let last = page.last().and_then(|r| r["at"].as_u64()).unwrap_or(since);
        let more = visible.len() > page.len();
        reply(200, json!({"changes": page, "last": last, "more": more}))
    }

    fn chain(&mut self, path: &str) -> Response {
        let at: u64 = path.strip_prefix("/chain?at=").unwrap().parse().unwrap();
        if self.busy > 0 {
            self.busy -= 1;
            return reply(503, json!({"error": "history_busy"}));
        }
        if let Some(floor) = self.floor {
            if at < floor {
                return reply(410, json!({"error": "history_reclaimed", "floor": floor}));
            }
        }
        if at > self.position {
            return reply(400, json!({"error": "beyond_head", "head": self.position}));
        }
        reply(200, json!({"at": at, "chain": self.chain_at(at)}))
    }

    fn op(&mut self, frame: &Value) -> Result<Response, DialError> {
        let op = frame["op"].as_str().unwrap_or("?");
        let rejected = |code: &str| reply(200, json!({"resp": "rejected", "code": code, "disposition": "reorder", "op": op}));
        // Where a page of `universal_grants` begins among its rows, and how many it has.
        let a_page = if self.universal_a_page == 0 { usize::MAX } else { self.universal_a_page };
        let begins = if op == "universal_grants" { self.universal.iter().take_while(|(p, _)| frame["cur"].as_str().is_some_and(|cur| parse_address(p) <= parse_address(cur))).count() } else { 0 };
        let page_fails = self.page_fails.filter(|(page, _)| op == "universal_grants" && begins / a_page == *page).map(|(_, find)| find);
        match self.discovery.filter(|(of, _)| *of == op).map(|(_, find)| find).or(page_fails) {
            Some(Find::Refused) => return Ok(rejected("too_many_items")),
            Some(Find::TooLong) => return Err(DialError::TooLarge { cap: 1 }),
            Some(Find::Unread) if op == "find_links_ftt" => return Ok(reply(200, json!({"resp": "addrs", "as_of": self.position, "addrs": [self.grants[0].link, 7]}))),
            Some(Find::Unread) => return Ok(reply(200, json!({"resp": "universal_grants", "as_of": self.position, "rows": [{"prefix": "1.0.9", "issuers": ["1.0.9"]}, {"prefix": "1.0.3"}], "next": null, "exhausted": true}))),
            Some(Find::NoAnswer) => return Ok(Response { status: 200, headers: Headers::default(), body: b"<html>".to_vec() }),
            Some(Find::Lost) => return Err(DialError::Io("the scripted board broke the connection".into())),
            Some(Find::LeadsBack) => return Ok(reply(200, json!({"resp": "universal_grants", "as_of": self.position, "rows": [], "next": frame["cur"], "exhausted": false}))),
            None => {}
        }
        match op {
            "retrieve_v" => {
                if self.older && frame.get("longest_value").is_some() {
                    return Ok(reply(200, json!({"resp": "rejected", "code": "malformed", "disposition": "permanent", "op": "unparseable", "detail": "unknown field 'longest_value'"})));
                }
                let spec = &frame["specs"][0];
                let doc = spec["doc"].as_str().unwrap().to_string();
                let from: u64 = spec["span"]["start"].as_str().unwrap().strip_prefix("1.").unwrap().parse().unwrap();
                let width: u64 = spec["span"]["width"].as_str().unwrap().strip_prefix("0.").unwrap().parse().unwrap();
                assert!(width <= MAX_DELIVERY_ITEMS, "a read past the delivery budget: {width}");
                if doc == HEAD_MEMBER_1 && self.head.is_none() {
                    return Ok(reply(200, json!({"resp": "delivery", "as_of": self.position, "items": []})));
                }
                if let Some((position, chain)) = self.head_members.get(&doc) {
                    let record = json!({"type": "skep-head", "format": "SKJ4", "position": position, "chain": chain, "base": null, "prev": null}).to_string();
                    return Ok(reply(200, json!({"resp": "delivery", "as_of": self.position, "items": [{"atom": record}]})));
                }
                if self.transport_fail.contains(&doc) {
                    return Err(DialError::Io("the scripted board broke the connection".into()));
                }
                let Some(d) = self.docs.get(&doc) else { return Ok(rejected("doc_not_registered")) };
                if let Some(code) = d.refuse {
                    return Ok(rejected(code));
                }
                if let Some(&(most, past)) = self.most.get(&doc).filter(|(most, _)| width > *most) {
                    let mut refused = json!({"resp": "rejected", "code": "too_many_items", "disposition": "permanent", "op": op});
                    return match past {
                        Past::TooLong => Err(DialError::TooLarge { cap: 1 }),
                        Past::NoCount => Ok(reply(200, refused)),
                        Past::Fits => {
                            refused["site"] = json!({"budget": 8_454_144, "fits": most});
                            Ok(reply(200, refused))
                        }
                    };
                }
                if let Some(origin) = self.withheld_by.get(&doc) {
                    return Ok(reply(200, json!({"resp": "delivery", "as_of": self.position, "items": [{"withheld": {"origin": origin, "width": width.to_string()}}]})));
                }
                let (lo, hi) = if self.deliver_whole.contains(&doc) {
                    (0, d.text.len())
                } else {
                    let lo = ((from - 1) as usize).min(d.text.len());
                    (lo, (lo + width as usize).min(d.text.len()))
                };
                // Past the text the span delivers nothing, as a board's
                // delivery is the span within the document's extent at the
                // read's position (skep-retrieval's `retrieve_v`).
                let run = |slice: &[u8]| match std::str::from_utf8(slice) {
                    Ok(text) => json!({"content": text}),
                    Err(_) => json!({"hex": slice.iter().map(|b| format!("{b:02x}")).collect::<String>()}),
                };
                // The text's runs, parted by the composite values among them.
                let (mut items, mut at) = (Vec::new(), lo);
                let composites = self.composites.get(&doc).into_iter().flatten().map(|position| *position as usize - 1);
                for composite in composites.filter(|at| (lo..hi).contains(at)) {
                    if at < composite {
                        items.push(run(&d.text[at..composite]));
                    }
                    items.push(match frame["longest_value"].as_u64() {
                        Some(longest) if longest < 4_000_000 => json!({"long_value": {"bytes": 4_000_000, "width": "1"}}),
                        _ => json!({"atom": "a composite value's own words"}),
                    });
                    at = composite + 1;
                }
                if at < hi || items.is_empty() {
                    items.push(run(&d.text[at..hi]));
                }
                let as_of = self.position;
                if self.advance_on_read {
                    self.position += 1;
                }
                Ok(reply(200, json!({"resp": "delivery", "as_of": as_of, "items": items})))
            }
            "retrieve_doc_v_span_set" => {
                let doc = frame["doc"].as_str().unwrap();
                if self.head_members.contains_key(doc) {
                    return Ok(reply(200, json!({"resp": "span_set", "as_of": self.position, "set": [{"start": "1.1", "width": "0.1"}]})));
                }
                if self.transport_fail.contains(doc) {
                    return Err(DialError::Io("the scripted board broke the connection".into()));
                }
                let Some(d) = self.docs.get(doc) else { return Ok(rejected("doc_not_registered")) };
                if let Some(code) = d.refuse {
                    return Ok(rejected(code));
                }
                if let Some(set) = self.odd_sets.get(doc) {
                    return Ok(reply(200, json!({"resp": "span_set", "as_of": self.position, "set": set})));
                }
                let extent = self.extents.get(doc).copied().unwrap_or(d.text.len() as u64);
                let set = if extent == 0 { json!([]) } else { json!([{"start": "1.1", "width": format!("0.{extent}")}]) };
                Ok(reply(200, json!({"resp": "span_set", "as_of": self.position, "set": set})))
            }
            "doc_metadata" => {
                // One entry a document of the list, an unregistered one its
                // refusal in its place.
                let entry = |doc: &str| {
                    // A document stands where it is registered or a member of
                    // its trunk is.
                    if self.registered.contains(doc) || self.registered.iter().any(|member| member.strip_prefix(doc).is_some_and(|rest| rest.starts_with('.'))) {
                        // The newest member of the trunk's chain: the
                        // registered `⟨trunk⟩.k` of the greatest `k`.
                        let trunk = doc.split('.').take(5).collect::<Vec<_>>().join(".");
                        let members = self.registered.iter().filter_map(|other| other.strip_prefix(&format!("{trunk}.")).filter(|k| !k.contains('.')).and_then(|k| k.parse::<u64>().ok()));
                        let head = members.max().map(|k| format!("{trunk}.{k}"));
                        let head = if self.odd_heads { json!(7) } else { json!(head) };
                        json!({"doc": doc, "published": true, "owner": ACCOUNT, "head": head})
                    } else {
                        json!({"code": "doc_not_registered", "disposition": "permanent"})
                    }
                };
                let docs: Vec<Value> = frame["docs"].as_array().into_iter().flatten().filter_map(Value::as_str).map(entry).collect();
                Ok(reply(200, json!({"resp": "doc_metadata", "as_of": self.position, "docs": docs})))
            }
            "find_links_ftt" => {
                let to = frame["q"]["to"][0]["start"].as_str().unwrap_or("");
                let addrs: Vec<&str> = self.grants.iter().filter(|g| g.to == to).map(|g| g.link.as_str()).collect();
                Ok(reply(200, json!({"resp": "addrs", "as_of": self.position, "addrs": addrs})))
            }
            "read_link" => {
                // One entry an address of the list, `link` null in its place
                // where no grant stands.
                let asked: Vec<&str> = frame["links"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                if let Some(code) = asked.iter().find_map(|link| self.refused_links.get(*link)) {
                    return Ok(rejected(code));
                }
                let entry = |a: &str| {
                    if let Some(said) = self.odd_links.get(a) {
                        return json!({"at": null, "link": said, "time": null, "time_from": null});
                    }
                    let Some(g) = self.grants.iter().find(|g| g.link == a) else {
                        return json!({"at": null, "link": null, "time": null, "time_from": null});
                    };
                    let slot = |addr: &str| json!([{"start": addr, "width": "0.1"}]);
                    json!({"at": null, "link": {"slots": [slot(&g.from), slot(&g.to), slot(super::consumer::T_GRANT)]}, "time": null, "time_from": null})
                };
                let links: Vec<Value> = asked.into_iter().map(entry).collect();
                Ok(reply(200, json!({"resp": "link_value", "as_of": self.position, "links": links})))
            }
            "universal_grants" => {
                let page = self.universal.iter().skip(begins).take(a_page);
                let rows: Vec<Value> = page.clone().map(|(p, i)| json!({"prefix": p, "issuers": i})).collect();
                let last = begins + rows.len() == self.universal.len();
                Ok(reply(200, json!({"resp": "universal_grants", "as_of": self.position, "rows": rows, "next": page.last().map(|(p, _)| p), "exhausted": last})))
            }
            "principal_prefix" => {
                let addr = frame["principal"].as_u64().and_then(|n| self.principals.get(&n)).cloned();
                Ok(reply(200, json!({"resp": "addr", "as_of": self.position, "addr": addr})))
            }
            "key_set" => Ok(reply(200, json!({"resp": "key_set", "as_of": self.position, "enrolled": [], "retired": []}))),
            other => panic!("the consumer sent an op the scripted board does not answer: {other}"),
        }
    }
}

fn reply(status: u16, body: Value) -> Response {
    Response { status, headers: Headers::default(), body: body.to_string().into_bytes() }
}

/// One request the scripted board served: `METHOD path[ op]`, whether a
/// token rode, and the body.
#[derive(Debug, Clone)]
struct Served {
    line: String,
    token: bool,
    body: Vec<u8>,
}

/// The dialer over a world.
struct Scripted {
    world: Arc<Mutex<World>>,
    served: Mutex<Vec<Served>>,
}

impl Scripted {
    fn lines(&self) -> Vec<String> {
        self.served.lock().unwrap().iter().map(|s| s.line.clone()).collect()
    }

    fn reads_of(&self, op: &str) -> usize {
        self.served.lock().unwrap().iter().filter(|s| s.line == format!("POST /op {op}")).count()
    }

    fn clear(&self) {
        self.served.lock().unwrap().clear();
    }
}

impl Dialer for Scripted {
    fn exchange(&self, _origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let frame: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let mut line = format!("{} {}", req.method.as_str(), req.path);
        if req.path == "/op" {
            line.push(' ');
            line.push_str(frame["op"].as_str().unwrap_or("?"));
        }
        let token = req.headers.iter().any(|(k, _)| k == "Skepd-Session");
        self.served.lock().unwrap().push(Served { line, token, body: req.body.clone() });
        let mut world = self.world.lock().unwrap();
        if token && world.closed {
            return Ok(crate::board::fake::closed());
        }
        match req.path.as_str() {
            "/health" => Ok(reply(200, world.health())),
            "/op" => world.op(&frame),
            path if path.starts_with("/changes?") => {
                if world.dies_after == Some(0) {
                    world.closed = true;
                    return Ok(crate::board::fake::closed());
                }
                if world.pages_left == Some(0) {
                    return Err(DialError::Io("the scripted board broke the connection".into()));
                }
                world.dies_after = world.dies_after.map(|n| n - 1);
                world.pages_left = world.pages_left.map(|n| n - 1);
                Ok(world.changes(path))
            }
            path if path.starts_with("/chain?at=") => Ok(world.chain(path)),
            path => panic!("the consumer dialed a path the scripted board does not answer: {path}"),
        }
    }

    fn stream(&self, _: &Origin, _: &RequestHead, _: &mut dyn std::io::Read, _: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        unreachable!("no read of the scripted board streams")
    }
}

/// A board over a world, with the dialer kept for its log.
fn board(world: &Arc<Mutex<World>>) -> (Board, Arc<Scripted>) {
    let dialer = Arc::new(Scripted { world: world.clone(), served: Mutex::new(Vec::new()) });
    (Board::new(Origin::parse("http://127.0.0.1:8642").unwrap(), dialer.clone()), dialer)
}

fn shared(world: World) -> Arc<Mutex<World>> {
    Arc::new(Mutex::new(world))
}

fn token() -> Token {
    Token::parse("9f3a6c21d4b8e07a5c1b2d4e6f708192").unwrap()
}

/// Principal 7 at `1.0.1.2`, a sub-account of the claimant's.
const SUB_ACCOUNT: &str = "1.0.1.2";

fn session(token: &Token) -> SessionRef<'_> {
    SessionRef { token, principal: 7, account: SUB_ACCOUNT }
}

fn addr(text: &str) -> Address {
    parse_address(text).expect("an address")
}

fn hits(consumer: &Consumer<'_>, who: Who<'_>, query: &str) -> Vec<String> {
    consumer.search(who, query, &SearchOpts::default()).expect("within the bound").hits.iter().map(|h| h.doc.to_string()).collect()
}

fn board_dir(dir: &SearchDir, world: &Arc<Mutex<World>>) -> BoardDir {
    let (position, _) = world.lock().unwrap().head.clone().expect("claimed");
    let chain = world.lock().unwrap().chain_at(position);
    dir.board(&Chain::parse(&chain).unwrap())
}

fn load_header(path: &std::path::Path, class: Class) -> Header {
    let bytes = std::fs::read(path).expect("the file");
    Index::load(&mut &bytes[..], class).expect("loads").1
}

// ── THE OPEN AND THE FIRST BUILD ─────────────────────────────────────────

/// `search.md` §5.2: "AN UNCLAIMED BOARD HAS NO `H.1` AND NO INDEX"; §4b.2's
/// `none`. The consumer mounts nothing, creates no directory, and answers
/// `none` with no hit — and mounts at the poll that finds the claim landed.
#[test]
fn an_unclaimed_board_mounts_nothing_and_answers_none_until_the_claim_lands() {
    let world = shared(World::default());
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let consumer = Consumer::open(&b, dir.clone()).expect("opens");
    assert_eq!(consumer.state(Who::Guest), State::None);
    assert!(!dir.root().exists(), "no directory for an unclaimed board");
    let answer = consumer.search(Who::Guest, "anything", &SearchOpts::default()).unwrap();
    assert!(answer.hits.is_empty() && answer.places.is_empty() && answer.state == State::None);
    assert_eq!(consumer.places(Who::Guest, None), PlacesAnswer { docs: Vec::new(), counts: BTreeMap::new(), state: State::None }, "no listing without an index");
    *world.lock().unwrap() = World::claimed();
    world.lock().unwrap().publish("1.0.1.0.64", "the claim landed");
    consumer.poll().expect("polls");
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }), "{:?}", consumer.state(Who::Guest));
    assert_eq!(hits(&consumer, Who::Guest, "landed"), ["1.0.1.0.64"]);
}

/// `client.md` §4e.2: "EVERY CONTENT CHANGE COSTS ONE READ of the changed
/// document … COALESCED to ONE READ PER CHANGED DOCUMENT PER POLL"; §4 (i):
/// the published index is fed by TOKEN-FREE reads; `complete` is C-134's
/// state, `as_of` the `/health` pair's position, which the saved `held`
/// equals (§5.1's fence).
#[test]
fn the_first_build_reads_each_published_document_once_token_free_and_completes_at_the_health_pair() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "alpha beta\nsecond line");
    w.publish("1.0.1.0.65", "gamma delta");
    for _ in 0..3 {
        w.publish("1.0.1.0.65", "gamma delta epsilon");
    }
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    assert!(matches!(consumer.state(Who::Guest), State::Building { position: 0, units: 0, lost: None, aside: false }), "{:?}", consumer.state(Who::Guest));
    let outcome = consumer.poll().unwrap();
    assert_eq!(outcome.documents, 4, "doc 1, the head, and the two documents — one read each, whatever the row count");
    let served = dialer.served.lock().unwrap().clone();
    assert!(served.iter().all(|s| !s.token), "no token rides a read that feeds the published index: {:?}", served.iter().filter(|s| s.token).map(|s| &s.line).collect::<Vec<_>>());
    let retrievals = served.iter().filter(|s| s.line == "POST /op retrieve_v").count();
    assert_eq!(retrievals, 5, "H.1 for the board term, then one `retrieve_v` per document and the head record: {:?}", dialer.lines());
    let health_at = served.iter().position(|s| s.line == "GET /health").unwrap();
    let first_page = served.iter().position(|s| s.line.starts_with("GET /changes?")).unwrap();
    assert!(health_at < first_page, "the `/health` pair is read BEFORE the draining poll");
    assert_eq!(hits(&consumer, Who::Guest, "epsilon"), ["1.0.1.0.65"]);
    assert_eq!(hits(&consumer, Who::Guest, "alpha"), ["1.0.1.0.64"]);
    let position = world.lock().unwrap().position;
    assert_eq!(consumer.state(Who::Guest), State::Complete { as_of: position, floor: None });
    consumer.save().unwrap();
    let dir = board_dir(consumer.dir(), &world);
    let header = load_header(&dir.file(&BoardDir::published_name()), Class::Guest);
    assert_eq!(header.ranges[0].held, ChainAt { position, chain: Chain::parse(&chain_hex(position)).unwrap() }, "`held` is the `/health` pair");
    assert_eq!(header.head.as_ref().map(|h| h.member.to_string()).as_deref(), Some(HEAD_MEMBER_1), "the newest `H.k` the feed delivered");
    let answer = consumer.search(Who::Guest, "alpha beta", &SearchOpts::default()).unwrap();
    assert_eq!(answer.places.len(), 1, "the label matches exactly: {:?}", answer.places);
    assert_eq!((answer.places[0].doc.to_string().as_str(), answer.places[0].standing.clone()), ("1.0.1.0.64", Standing::Public));
    assert_eq!(consumer.search(Who::Guest, "1.0.1.0.65", &SearchOpts::default()).unwrap().places[0].doc.to_string(), "1.0.1.0.65", "an address parses exact");
    assert_eq!(consumer.counts(Who::Guest).get(&addr(ACCOUNT)), Some(&3), "doc 1 and the two documents under the account");
}

/// `search.md` §2.4: "The head member's address is the LATEST TRUNK MEMBER
/// any MINTING row names"; a DAUGHTER's row moves no head; "where the feed
/// above the floor holds no publish row" the shell reads the head off one
/// `doc_metadata` of the document, whose `head` the board answers; an
/// edition's parts are read at that member, never at the bare address.
#[test]
fn a_minting_row_moves_the_head_a_daughter_moves_none_and_an_unnamed_trunks_head_is_read() {
    let mut w = World::claimed();
    w.publish_member("1.0.1.0.64", 1, "first edition");
    w.publish_member("1.0.1.0.64", 2, "second edition");
    // A daughter `D.2.1` minted by a late shot: indexed nowhere.
    let at = w.next();
    w.rows.push(Row { at, op: Some("publish"), docs: Some(vec!["1.0.1.0.64.2.1".to_string()]), key: Some("bare"), draft: false });
    w.docs.insert("1.0.1.0.64.2.1".to_string(), Doc { text: b"a daughter".to_vec(), refuse: None });
    // A document whose publishes lie below what the feed holds: an `insert`
    // names the bare address; the trunk holds D.1..D.3.
    for k in 1..=3 {
        w.registered.insert(format!("1.0.1.0.66.{k}"));
        w.docs.insert(format!("1.0.1.0.66.{k}"), Doc { text: format!("probed edition {k}").into_bytes(), refuse: None });
    }
    w.publish("1.0.1.0.66", "the bare address floats");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    assert_eq!(hits(&consumer, Who::Guest, "second"), ["1.0.1.0.64"]);
    assert!(hits(&consumer, Who::Guest, "first").is_empty(), "the old head's unit was replaced under the document's key");
    assert!(hits(&consumer, Who::Guest, "daughter").is_empty());
    assert_eq!(hits(&consumer, Who::Guest, "probed"), ["1.0.1.0.66"]);
    assert!(hits(&consumer, Who::Guest, "floats").is_empty(), "read at the pinned member D.3, never at the bare address");
    let answer = consumer.search(Who::Guest, "probed", &SearchOpts::default()).unwrap();
    assert_eq!(answer.hits[0].member.as_ref().map(ToString::to_string).as_deref(), Some("1.0.1.0.66.3"));
    let probes: Vec<String> = dialer.served.lock().unwrap().iter().filter(|s| s.line == "POST /op doc_metadata").map(|s| serde_json::from_slice::<Value>(&s.body).unwrap()["docs"][0].as_str().unwrap().to_string()).collect();
    assert_eq!(probes, ["1.0.1.0.1", "1.0.1.0.66"], "the head read once per such document, of the document itself: {probes:?}");
    let reads: Vec<String> = dialer.served.lock().unwrap().iter().filter(|s| s.line == "POST /op retrieve_v").map(|s| serde_json::from_slice::<Value>(&s.body).unwrap()["specs"][0]["doc"].as_str().unwrap().to_string()).collect();
    assert!(reads.contains(&"1.0.1.0.64.2".to_string()) && !reads.contains(&"1.0.1.0.64".to_string()), "{reads:?}");
}

/// THE PUBLICATION's FEED ROW names every home its one commit touched —
/// `[member, D, N…, S…, E.j]` (wire.md §The change feed; the link-sets design
/// §5.7, THE FEED ROW), reduced per class — and the consumer reads it as it
/// reads any row: on the PUBLISHED face the member moves the edition's head
/// and the public set `S` is re-read as changed, while the older member
/// `E.j` a retraction landed in moves no head back and the bare `E` is never
/// read; on the DRAFTS face the member is passed over and the drafts `D` and
/// `N` are re-read. COST: one `retrieve_v` per home the row names on the
/// face that reads it — the set, the two drafts — beside the member's own,
/// correct and paid for by the publication's reach, not by a defect; the
/// consumer is unchanged.
#[test]
fn a_publications_row_re_reads_each_home_it_names_on_the_face_that_reads_it() {
    let mut w = World::claimed();
    w.publish_member("1.0.1.0.64", 1, "first edition");
    w.publish_member("1.0.1.0.64", 2, "second edition");
    w.publish("1.0.1.0.65", "the public set");
    w.draft("1.0.1.0.67", b"the staging draft");
    w.draft("1.0.1.0.68", b"the notes");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    assert_eq!(hits(&consumer, Who::Guest, "second"), ["1.0.1.0.64"]);
    // THE ROW: the member first, then the draft, then the other homes in
    // address order — on the published page reduced to its public homes, on
    // the drafts page whole.
    {
        let mut w = world.lock().unwrap();
        let at = w.next();
        w.docs.insert("1.0.1.0.64.3".to_string(), Doc { text: b"third edition published with links".to_vec(), refuse: None });
        w.registered.insert("1.0.1.0.64.3".to_string());
        w.docs.insert("1.0.1.0.65".to_string(), Doc { text: b"the public set with a copy".to_vec(), refuse: None });
        w.docs.insert("1.0.1.0.67".to_string(), Doc { text: b"the staging draft re-windowed".to_vec(), refuse: None });
        w.docs.insert("1.0.1.0.68".to_string(), Doc { text: b"the notes with a claim".to_vec(), refuse: None });
        w.rows.push(Row { at, op: Some("publish"), docs: Some(vec!["1.0.1.0.64.3".into(), "1.0.1.0.65".into(), "1.0.1.0.64.2".into()]), key: None, draft: false });
        w.rows.push(Row { at, op: Some("publish"), docs: Some(vec!["1.0.1.0.64.3".into(), "1.0.1.0.67".into(), "1.0.1.0.68".into(), "1.0.1.0.65".into(), "1.0.1.0.64.2".into()]), key: None, draft: true });
    }
    dialer.clear();
    consumer.poll().unwrap();
    let served = dialer.served.lock().unwrap().clone();
    let reads: Vec<(String, bool)> = served.iter().filter(|s| s.line == "POST /op retrieve_v").map(|s| (serde_json::from_slice::<Value>(&s.body).unwrap()["specs"][0]["doc"].as_str().unwrap().to_string(), s.token)).collect();
    assert!(reads.contains(&("1.0.1.0.64.3".to_string(), false)), "the member moves the head and is read at its address: {reads:?}");
    assert!(reads.contains(&("1.0.1.0.65".to_string(), false)), "the public set is re-read as changed: {reads:?}");
    assert!(!reads.iter().any(|(d, _)| d == "1.0.1.0.64.2" || d == "1.0.1.0.64"), "an older member moves no head back; the bare edition is never read: {reads:?}");
    assert!(reads.contains(&("1.0.1.0.67".to_string(), true)) && reads.contains(&("1.0.1.0.68".to_string(), true)), "the drafts are re-read under the session's token: {reads:?}");
    assert_eq!(reads.iter().filter(|(d, t)| d == "1.0.1.0.64.3" && *t).count(), 0, "the member is passed over on the drafts face");
    assert_eq!(hits(&consumer, Who::Guest, "third"), ["1.0.1.0.64"]);
    assert_eq!(hits(&consumer, Who::Guest, "copy"), ["1.0.1.0.65"]);
    assert_eq!(hits(&consumer, Who::Session(session(&tok)), "re-windowed"), ["1.0.1.0.67"]);
    assert_eq!(hits(&consumer, Who::Session(session(&tok)), "claim"), ["1.0.1.0.68"]);
    let answer = consumer.search(Who::Guest, "third", &SearchOpts::default()).unwrap();
    assert_eq!(answer.hits[0].member.as_ref().map(ToString::to_string).as_deref(), Some("1.0.1.0.64.3"), "the head is the member the row named first");
}

/// The tree, the lander's document of links and the staging draft that a
/// landing's row names beside the versions it made.
const TREE: &str = "1.0.1.0.60";
const LINKS: &str = "1.0.1.0.61";
const STAGING: &str = "1.0.1.0.62";
const FILES: [&str; 3] = ["1.0.1.0.64", "1.0.1.0.65", "1.0.1.0.66"];

impl World {
    /// A tree of three files, each at its first version, with the lander's
    /// two other documents.
    fn with_a_tree() -> World {
        let mut w = World::claimed();
        w.publish(TREE, "the tree");
        w.publish(LINKS, "the links");
        for (k, file) in FILES.iter().enumerate() {
            w.publish_member(file, 1, &format!("outgoing{k} stays"));
        }
        w.draft(STAGING, b"the record staged");
        w
    }

    /// One commit that gives each file its version `k`, told by a row of `op`
    /// as a landing's is: the tree, each version, then the other documents
    /// that it wrote, on the drafts page whole and on the published one cut.
    fn land(&mut self, op: &'static str, k: u64) {
        let at = self.next();
        let mut docs = vec![TREE.to_string()];
        for (n, file) in FILES.iter().enumerate() {
            let version = format!("{file}.{k}");
            self.registered.insert(version.clone());
            self.docs.insert(version.clone(), Doc { text: format!("incoming{n} stays").into_bytes(), refuse: None });
            docs.push(version);
        }
        docs.push(LINKS.to_string());
        self.rows.push(Row { at, op: Some(op), docs: Some(docs.clone()), key: None, draft: false });
        docs.insert(docs.len() - 1, STAGING.to_string());
        self.rows.push(Row { at, op: Some(op), docs: Some(docs), key: None, draft: true });
    }
}

/// Asserts that a guest finds each file by the words of its version `k` alone,
/// at that version's own address, and none by those that went out.
fn holds_what_landed(consumer: &Consumer<'_>, k: u64, cell: &str) {
    for (n, file) in FILES.iter().enumerate() {
        let answer = consumer.search(Who::Guest, &format!("incoming{n}"), &SearchOpts::default()).unwrap();
        let found: Vec<(String, Option<String>)> = answer.hits.iter().map(|h| (h.doc.to_string(), h.member.as_ref().map(ToString::to_string))).collect();
        assert_eq!(found, [(file.to_string(), Some(format!("{file}.{k}")))], "{cell}: the word that came in");
        assert!(hits(consumer, Who::Guest, &format!("outgoing{n}")).is_empty(), "{cell}: the word that went out");
    }
    let mut every = hits(consumer, Who::Guest, "stays");
    every.sort();
    assert_eq!(every, FILES, "{cell}: one unit a file");
}

/// A LANDING'S ROW MOVES THE HEAD OF EACH FILE THAT IT NAMES
/// (CHANGE-SETS-1393; SEARCH-1122): the tree stands ahead of every version,
/// and each of the three files is found by its new words, and no longer by its
/// old ones, whether the row is read in its turn, after a restart, in the
/// first build or by the refresh; and a second landing goes over the first. An
/// operation that nobody knows is read by the same documents.
#[test]
fn a_landings_row_moves_the_head_of_each_file_it_names() {
    for op in ["land", "transmute"] {
        // In order, and once more.
        let world = shared(World::with_a_tree());
        let (b, _) = board(&world);
        let tmp = tempfile::tempdir().unwrap();
        let dir = SearchDir::new(tmp.path());
        let consumer = Consumer::open(&b, dir.clone()).unwrap();
        consumer.poll().unwrap();
        assert_eq!(hits(&consumer, Who::Guest, "outgoing1"), [FILES[1]], "the premise");
        for k in [2, 3] {
            world.lock().unwrap().land(op, k);
            consumer.poll().unwrap();
            holds_what_landed(&consumer, k, op);
        }
        assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }));
        consumer.reindex(Who::Guest).unwrap();
        holds_what_landed(&consumer, 3, op);
        consumer.close().unwrap();
        // After a restart: what was saved stands, and what landed since comes.
        let consumer = Consumer::open(&b, dir.clone()).unwrap();
        holds_what_landed(&consumer, 3, op);
        world.lock().unwrap().land(op, 4);
        consumer.poll().unwrap();
        holds_what_landed(&consumer, 4, op);
        consumer.close().unwrap();
        // The first build of another index, over the whole feed.
        let tmp = tempfile::tempdir().unwrap();
        let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
        consumer.poll().unwrap();
        holds_what_landed(&consumer, 4, op);
    }
}

/// WHAT IS PUBLIC IS THE PUBLISHED FACE'S ALONE: a landing's row reaches the
/// lander's drafts page by its staging draft and names the tree and the
/// document of links beside it. The session finds each once, and once a row
/// that names no draft has changed one, by its new words alone; whether the
/// session opened after the published index was built or before.
#[test]
fn a_public_document_named_beside_a_draft_is_found_once_and_by_its_newest_words() {
    for (built_first, op) in [(true, "land"), (true, "publish"), (true, "transmute"), (false, "land"), (false, "publish"), (false, "transmute")] {
        let cell = format!("{op}, built first {built_first}");
        let mut w = World::with_a_tree();
        w.registered.extend([TREE.to_string(), LINKS.to_string()]);
        w.land(op, 2);
        let world = shared(w);
        let (b, dialer) = board(&world);
        let tmp = tempfile::tempdir().unwrap();
        let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
        let tok = token();
        let who = Who::Session(session(&tok));
        if built_first {
            consumer.poll().unwrap();
            dialer.clear();
        }
        consumer.widen(session(&tok)).unwrap();
        if built_first {
            assert_eq!(dialer.reads_of("doc_metadata"), 1, "{cell}: the staging draft alone is asked about: {:?}", dialer.lines());
        }
        consumer.poll().unwrap();
        assert_eq!(hits(&consumer, who, "tree"), [TREE], "{cell}");
        assert_eq!(hits(&consumer, who, "links"), [LINKS], "{cell}");
        assert_eq!(hits(&consumer, who, "staged"), [STAGING], "{cell}: the draft is the session's");
        world.lock().unwrap().publish(LINKS, "changed since");
        consumer.poll().unwrap();
        assert!(hits(&consumer, who, "links").is_empty(), "{cell}: the words that went out");
        assert_eq!(hits(&consumer, who, "changed"), [LINKS], "{cell}");
    }
}

/// A BARE ROW OF AN OPERATION NOBODY KNOWS IS COUNTED: it may have changed any
/// document's words, so the index does not call itself complete. A landing's
/// that lost its record names no operation (CHANGE-SETS-1394) and counts too;
/// the five operations that the board still tells of other bare rows do not.
#[test]
fn a_bare_row_of_an_operation_nobody_knows_is_counted() {
    let counted = [Some("transmute"), Some("land"), Some("publish"), None];
    let not = ["delegate", "make_link", "nullify", "stage", "version"].map(Some);
    for op in counted.into_iter().chain(not) {
        let mut w = World::claimed();
        w.publish_member("1.0.1.0.64", 1, "some text");
        let at = w.next();
        w.rows.push(Row { at, op, docs: None, key: None, draft: false });
        let world = shared(w);
        let (b, _) = board(&world);
        let tmp = tempfile::tempdir().unwrap();
        let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
        consumer.poll().unwrap();
        let state = consumer.state(Who::Guest);
        if counted.contains(&op) {
            assert_eq!(state, State::Unplaced { range: Range::Board, count: 1 }, "{op:?}");
        } else {
            assert!(matches!(state, State::Complete { .. }), "{op:?}: {state:?}");
        }
        assert_eq!(hits(&consumer, Who::Guest, "text"), ["1.0.1.0.64"], "{op:?}");
    }
}

/// A VERSION WHOSE ROW LOST ITS RECORD IS READ BY THE REFRESH
/// (CHANGE-SETS-1394; SP-14): until then the change is counted as not placed,
/// and the refresh, which clears the count, asks the board for each newest
/// version and reads the words of it, a document's first one among them. A
/// refresh over a board that lost no row asks nothing more, and one whose
/// answer does not read is not whole: the count stands.
#[test]
fn the_refresh_reads_a_version_whose_row_lost_its_record() {
    let mut w = World::claimed();
    w.publish_member(FILES[0], 1, "outgoing words");
    w.publish(FILES[1], "bare words");
    w.publish_member(FILES[2], 1, "untouched words");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    dialer.clear();
    consumer.reindex(Who::Guest).unwrap();
    assert_eq!(dialer.reads_of("doc_metadata"), 0, "no row was lost: {:?}", dialer.lines());
    {
        let mut w = world.lock().unwrap();
        for (file, k) in [(FILES[0], 2), (FILES[1], 1)] {
            w.publish_member(file, k, "incoming words");
            let row = w.rows.last_mut().unwrap();
            (row.op, row.docs, row.key) = (None, None, None);
        }
    }
    consumer.poll().unwrap();
    let unplaced = State::Unplaced { range: Range::Board, count: 2 };
    assert_eq!(consumer.state(Who::Guest), unplaced);
    // The board forgets how to answer for the documents: the refresh is not
    // whole, and says so by the count that stands.
    world.lock().unwrap().odd_heads = true;
    consumer.reindex(Who::Guest).unwrap();
    assert_eq!(consumer.state(Who::Guest), unplaced);
    world.lock().unwrap().odd_heads = false;
    dialer.clear();
    consumer.reindex(Who::Guest).unwrap();
    assert_eq!(dialer.reads_of("doc_metadata"), 1, "one list for them all: {:?}", dialer.lines());
    let mut found = hits(&consumer, Who::Guest, "incoming");
    found.sort();
    assert_eq!(found, [FILES[0], FILES[1]]);
    assert!(hits(&consumer, Who::Guest, "outgoing").is_empty() && hits(&consumer, Who::Guest, "bare").is_empty(), "the words that went out");
    assert_eq!(hits(&consumer, Who::Guest, "untouched"), [FILES[2]]);
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }));
}

/// A row of an operation nobody knows is never taken for the publication that
/// gives the index its newest head record, whosever hand it names.
#[test]
fn only_a_publication_gives_the_newest_head_record() {
    let mut w = World::claimed();
    w.new_head(2);
    w.rows.last_mut().unwrap().op = Some("transmute");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    built_and_closed(&world, &dir);
    let header = load_header(&board_dir(&dir, &world).file(&BoardDir::published_name()), Class::Guest);
    assert_eq!(header.head.as_ref().map(|h| h.member.to_string()).as_deref(), Some(HEAD_MEMBER_1));
}

/// `search.md` §5.4: "a BARE ROW whose `op` is `null` or `publish` … is
/// COUNTED against the range it arrived on … While a range's count stands
/// the state WITHHOLDS `complete`" — §4b.2's `unplaced`; the REFRESH clears
/// it.
#[test]
fn a_bare_row_is_counted_and_withholds_complete_until_the_refresh() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "some text");
    w.bare();
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    assert_eq!(consumer.state(Who::Guest), State::Unplaced { range: Range::Board, count: 1 });
    consumer.reindex(Who::Guest).unwrap();
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }));
    assert_eq!(hits(&consumer, Who::Guest, "text"), ["1.0.1.0.64"], "the refresh dropped nothing");
}

// ── THE PARTS RULE ───────────────────────────────────────────────────────

/// `client.md` §4e.2: "A delivery past `MAX_DELIVERY_ITEMS` … is read in
/// parts by span"; `search.md` §2.1: "A DRAFT's parts are read in sequence
/// … The parts are JOINED in order into ONE unit, its `as_of` the last
/// part's position" — a phrase across the parts' edge is found, and the
/// supplement's reads carry the session's token (§4 (i)).
#[test]
fn a_draft_past_the_delivery_budget_is_read_in_parts_and_joined_under_the_sessions_token() {
    let mut w = World::claimed();
    let mut text = vec![b'x'; (MAX_DELIVERY_ITEMS - 3) as usize];
    text.extend_from_slice(b" straddle edge words");
    let at = w.draft("1.0.1.2.0.1", &text);
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    dialer.clear();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let served = dialer.served.lock().unwrap().clone();
    let parts: Vec<&Served> = served.iter().filter(|s| s.line == "POST /op retrieve_v").collect();
    assert_eq!(parts.len(), 2, "two parts: {:?}", dialer.lines());
    assert!(parts.iter().all(|s| s.token), "the supplement's reads carry the session's token");
    let pages: Vec<&Served> = served.iter().filter(|s| s.line.starts_with("GET /changes?")).collect();
    assert!(pages.iter().all(|s| s.token && s.line.contains("drafts=true")), "{:?}", pages.iter().map(|s| &s.line).collect::<Vec<_>>());
    assert!(pages.iter().any(|s| s.line.contains(&format!("under={SUB_ACCOUNT}"))) && pages.iter().any(|s| s.line.contains("under=1.0.1&")), "the account's and its ancestor's ranges: {:?}", pages.iter().map(|s| &s.line).collect::<Vec<_>>());
    let answer = consumer.search(Who::Session(session(&tok)), "\"straddle edge\"", &SearchOpts::default()).unwrap();
    assert_eq!(answer.hits.len(), 1, "the phrase across the parts' edge is one phrase");
    assert_eq!((answer.hits[0].kind, answer.hits[0].standing.clone(), answer.hits[0].as_of >= at), (Kind::Draft, Standing::YoursToRead, true));
    assert!(hits(&consumer, Who::Guest, "straddle").is_empty(), "the guest face searches the published index alone (§4 (iii))");
}

/// `search.md` §2.1: "where a feed row naming it lies between its first
/// part's position and its last's, the join is DISCARDED and the draft
/// re-read at the next poll … the joined unit held PENDING in memory beside
/// its range until then, and the range's `held` passing the page that named
/// the draft only once the join is installed or discarded".
#[test]
fn a_straddled_drafts_join_is_held_pending_and_settled_by_the_next_polls_page() {
    let mut w = World::claimed();
    let mut text = vec![b'y'; (MAX_DELIVERY_ITEMS + 2) as usize];
    text.extend_from_slice(b" pending words");
    w.draft("1.0.1.2.0.1", &text);
    w.advance_on_read = true;
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    assert!(hits(&consumer, Who::Session(session(&tok)), "pending").is_empty(), "the join is PENDING, not installed");
    consumer.save().unwrap();
    let dir = board_dir(consumer.dir(), &world);
    let header = load_header(&dir.file(&BoardDir::supplement_name(7)), Class::Principal(7));
    let own = header.ranges.iter().find(|r| r.under.as_ref().map(ToString::to_string).as_deref() == Some(SUB_ACCOUNT)).unwrap();
    assert_eq!(own.held.position, 0, "`held` did not pass the page that named the draft");
    // The next poll's page: a row naming the draft lies between the parts'
    // positions, so the join is discarded and the draft re-read whole.
    {
        let mut w = world.lock().unwrap();
        w.advance_on_read = false;
        let mut text = vec![b'z'; 10];
        text.extend_from_slice(b" settled words");
        let at = w.position; // between the first part's as_of and the last's
        w.rows.push(Row { at, op: Some("insert"), docs: Some(vec!["1.0.1.2.0.1".to_string()]), key: Some("bare"), draft: true });
        w.docs.insert("1.0.1.2.0.1".to_string(), Doc { text, refuse: None });
    }
    consumer.poll().unwrap();
    assert!(hits(&consumer, Who::Session(session(&tok)), "pending").is_empty(), "the straddled join was discarded");
    assert_eq!(hits(&consumer, Who::Session(session(&tok)), "settled"), ["1.0.1.2.0.1"], "and the draft re-read");
    consumer.save().unwrap();
    let header = load_header(&dir.file(&BoardDir::supplement_name(7)), Class::Principal(7));
    let position = world.lock().unwrap().position;
    assert!(header.ranges.iter().all(|r| r.held.position == position), "`held` passed once the join settled: {:?}", header.ranges.iter().map(|r| r.held.position).collect::<Vec<_>>());
}

// ── `held` AND THE REFUSALS ──────────────────────────────────────────────

/// `search.md` §4: "A range's `held` advances to a page's `last` only AFTER
/// every document the page named is INDEXED OR ITS REFUSAL RECORDED beside
/// the range — a `withheld` rejection … or `too_many_items` … a TRANSPORT
/// ERROR records nothing and holds `held` at the last whole page before it"
/// — and the recorded refusal is retried at the next widening.
#[test]
fn a_withheld_read_records_its_refusal_a_transport_error_holds_held_and_a_widening_retries() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "readable");
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let after_build = world.lock().unwrap().position;
    // A draft the board withholds mid-page, beside one it delivers.
    {
        let mut w = world.lock().unwrap();
        w.draft("1.0.1.2.0.1", b"shared");
        w.draft("1.0.1.2.0.64", b"withheld");
        w.docs.get_mut("1.0.1.2.0.64").unwrap().refuse = Some("withheld");
    }
    consumer.poll().unwrap();
    consumer.save().unwrap();
    let dir = board_dir(consumer.dir(), &world);
    let header = load_header(&dir.file(&BoardDir::supplement_name(7)), Class::Principal(7));
    let own = header.ranges.iter().find(|r| r.under.as_ref().map(ToString::to_string).as_deref() == Some(SUB_ACCOUNT)).unwrap();
    assert_eq!(own.refusals.iter().map(|r| (r.doc.to_string(), r.reason.clone())).collect::<Vec<_>>(), [("1.0.1.2.0.64".to_string(), "withheld".to_string())]);
    let withheld_at = world.lock().unwrap().position;
    assert_eq!(own.held.position, withheld_at, "the page is whole once the refusal is recorded");
    assert_eq!(hits(&consumer, Who::Session(session(&tok)), "shared"), ["1.0.1.2.0.1"]);
    // A transport error on a later page holds `held`.
    {
        let mut w = world.lock().unwrap();
        w.draft("1.0.1.2.0.65", b"unreachable");
        w.transport_fail.insert("1.0.1.2.0.65".to_string());
    }
    let err = consumer.poll().expect_err("the transport broke");
    assert_eq!(err.exit_code(), 4, "{err}");
    consumer.save().unwrap();
    let header = load_header(&dir.file(&BoardDir::supplement_name(7)), Class::Principal(7));
    let own = header.ranges.iter().find(|r| r.under.as_ref().map(ToString::to_string).as_deref() == Some(SUB_ACCOUNT)).unwrap();
    assert_eq!(own.held.position, withheld_at, "held at the last whole page");
    assert_eq!(own.refusals.len(), 1, "a transport error records nothing");
    // The board now admits the withheld draft: the next widening retries the
    // recorded refusal, and the transport mended, the page completes.
    {
        let mut w = world.lock().unwrap();
        w.docs.get_mut("1.0.1.2.0.64").unwrap().refuse = None;
        w.transport_fail.clear();
    }
    consumer.widen(session(&tok)).unwrap();
    assert_eq!(hits(&consumer, Who::Session(session(&tok)), "withheld"), ["1.0.1.2.0.64"], "retried at the widening");
    assert_eq!(hits(&consumer, Who::Session(session(&tok)), "unreachable"), ["1.0.1.2.0.65"]);
    consumer.save().unwrap();
    let header = load_header(&dir.file(&BoardDir::supplement_name(7)), Class::Principal(7));
    let own = header.ranges.iter().find(|r| r.under.as_ref().map(ToString::to_string).as_deref() == Some(SUB_ACCOUNT)).unwrap();
    assert!(own.refusals.is_empty(), "the record cleared once the document indexed");
    assert!(own.held.position > after_build);
}

/// `search.md` §7.4 at the arm: the ceiling's refusal is the crate's, counted
/// in `seen`, and composes as `past_the_ceiling` — `held` and `seen` in
/// units, `limit` in bytes (§4b.2) — tested at the composition, the crate's
/// own suite holding the refusal at its real constant.
#[test]
fn past_the_ceiling_composes_from_seen_with_units_and_the_limit_in_bytes() {
    let header = Header { board: Chain::from_bytes([1; 32]), floor: None, ranges: Vec::new(), head: None };
    let stats = Stats { units: 10, terms: 0, postings: 0, bytes: 5, tombstones: 0, dead_postings: 0, ceiling: CEILING_BYTES, seen: 3 };
    let facts = Facts { stats, header: &header, older_board: false, building: None, widening: None, resumed: None, lost: None, aside: false };
    assert_eq!(State::compose(&[Part::Index(facts)]), State::PastTheCeiling { held: 10, seen: 3, limit: CEILING_BYTES });
}

/// `search.md` §7.4 at the composition, the consumer's half: a document the
/// consumer refused past the ceiling before reading it whole is a unit
/// `seen` beside the crate's own count — once, whichever ranges recorded it
/// — and a refusal of another word composes nothing.
#[test]
fn past_the_ceiling_counts_the_consumers_own_refusals_once_a_document() {
    let refusal = |doc: &str, reason: &str| Refusal { doc: addr(doc), reason: reason.to_string() };
    let range = |under: Option<&str>, refusals: Vec<Refusal>| RangeRecord {
        under: under.map(addr),
        held: ChainAt { position: 40, chain: Chain::from_bytes([2; 32]) },
        refusals,
        bare_rows: 0,
        grant: None,
    };
    let header = Header {
        board: Chain::from_bytes([1; 32]),
        floor: None,
        ranges: vec![
            range(Some(SUB_ACCOUNT), vec![refusal("1.0.1.2.0.1", "unit_past_the_ceiling"), refusal("1.0.1.2.0.64", "withheld")]),
            range(Some(ACCOUNT), vec![refusal("1.0.1.2.0.1", "unit_past_the_ceiling")]),
        ],
        head: None,
    };
    let withheld = Header { ranges: vec![range(None, vec![refusal("1.0.1.0.64", "withheld")])], ..header.clone() };
    let stats = |seen: u64| Stats { units: 4, terms: 0, postings: 0, bytes: 0, tombstones: 0, dead_postings: 0, ceiling: CEILING_BYTES, seen };
    let facts = |header, seen| Facts { stats: stats(seen), header, older_board: false, building: None, widening: None, resumed: None, lost: None, aside: false };
    assert_eq!(State::compose(&[Part::Index(facts(&header, 0))]), State::PastTheCeiling { held: 4, seen: 1, limit: CEILING_BYTES });
    assert_eq!(State::compose(&[Part::Index(facts(&header, 2))]), State::PastTheCeiling { held: 4, seen: 3, limit: CEILING_BYTES });
    assert_eq!(State::compose(&[Part::Index(facts(&withheld, 0))]), State::Complete { as_of: 40, floor: None });
}

// ── THE RESUME's DISPOSITIONS ────────────────────────────────────────────

/// A consumer built, saved and dropped, so a second open resumes.
fn built_and_closed(world: &Arc<Mutex<World>>, dir: &SearchDir) -> ChainAt {
    let (b, _) = board(world);
    let consumer = Consumer::open(&b, dir.clone()).unwrap();
    consumer.poll().unwrap();
    consumer.close().unwrap();
    let position = world.lock().unwrap().position;
    ChainAt { position, chain: Chain::parse(&chain_hex(position)).unwrap() }
}

/// `search.md` §5.4: "an EQUAL chain resumes" — from `held`: the documents
/// indexed before stand, and only the change since is read.
#[test]
fn an_equal_chain_resumes_from_held_and_reads_only_what_changed_since() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "kept across the restart");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let held = built_and_closed(&world, &dir);
    world.lock().unwrap().publish("1.0.1.0.65", "written since");
    world.lock().unwrap().new_head(2);
    let (b, dialer) = board(&world);
    let consumer = Consumer::open(&b, dir.clone()).unwrap();
    assert_eq!(dialer.lines().iter().filter(|l| l.starts_with("GET /chain?at=")).collect::<Vec<_>>(), [&format!("GET /chain?at={}", held.position)], "one read per distinct saved position");
    assert_eq!(hits(&consumer, Who::Guest, "kept"), ["1.0.1.0.64"], "the file's units stand before any poll");
    dialer.clear();
    consumer.poll().unwrap();
    assert_eq!(dialer.reads_of("retrieve_v"), 3, "the one document written since, the new head's unit and its record: {:?}", dialer.lines());
    assert_eq!(hits(&consumer, Who::Guest, "since"), ["1.0.1.0.65"]);
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }));
    consumer.close().unwrap();
    let header = load_header(&board_dir(&dir, &world).file(&BoardDir::published_name()), Class::Guest);
    assert_eq!(header.head.as_ref().map(|h| h.member.to_string()).as_deref(), Some(&*format!("{HEAD_DOCUMENT}.2")), "the newest `H.k` the feed delivered, off the read made at its system publish row");
}

/// `search.md` §5.4, ITEM 1 RULED (a) with rider 1: "`history_reclaimed` …
/// KEEPS THE FILE: each range resumes from the `floor` the answer carries …
/// the shell re-reads that `H.k` byte-equal" — §4b.2's
/// `resumed_from_the_floor {floor, held}`; nothing is moved aside.
#[test]
fn history_reclaimed_keeps_the_file_and_resumes_from_the_floor_with_the_hk_byte_equal() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "below the floor");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let held = built_and_closed(&world, &dir);
    let floor = {
        let mut w = world.lock().unwrap();
        for _ in 0..5 {
            w.publish("1.0.1.0.65", "above the floor");
        }
        let floor = w.position - 2;
        w.floor = Some(floor);
        floor
    };
    let (b, dialer) = board(&world);
    let consumer = Consumer::open(&b, dir.clone()).unwrap();
    assert_eq!(consumer.state(Who::Guest), State::ResumedFromTheFloor { floor, held });
    let lines = dialer.lines();
    assert!(lines.iter().any(|l| l == &format!("GET /chain?at={}", held.position)));
    let rereads = dialer.served.lock().unwrap().iter().filter(|s| s.line == "POST /op retrieve_v" && serde_json::from_slice::<Value>(&s.body).unwrap()["specs"][0]["doc"] == HEAD_MEMBER_1).count();
    assert!(rereads >= 1, "the saved `H.k` re-read: {lines:?}");
    let bdir = board_dir(&dir, &world);
    assert!(bdir.file(&BoardDir::published_name()).is_file());
    assert!(std::fs::read_dir(bdir.path()).unwrap().filter_map(Result::ok).all(|e| !e.file_name().to_string_lossy().contains(".aside.")), "nothing moved aside");
    assert_eq!(hits(&consumer, Who::Guest, "below"), ["1.0.1.0.64"], "a document written below the floor is searched as last read");
    consumer.poll().unwrap();
    assert_eq!(hits(&consumer, Who::Guest, "above"), ["1.0.1.0.65"]);
    assert_eq!(consumer.state(Who::Guest), State::ResumedFromTheFloor { floor, held }, "the arm stands for the open's life");
    consumer.save().unwrap();
    let header = load_header(&bdir.file(&BoardDir::published_name()), Class::Guest);
    assert_eq!(header.floor, Some(floor), "the file states its completeness");
}

/// §5.4, riders 1 and 2: a DIFFERENT chain, `beyond_head`, and an `H.k`
/// found different are each "FACED BEFORE ANYTHING IS REBUILT … the file
/// with its saved pair is MOVED ASIDE … and this board's index is built
/// fresh" — §4b.2's `building {lost: diverged}`; the aside never overwrites.
#[test]
fn a_different_chain_beyond_head_or_a_changed_hk_moves_the_file_aside_with_its_pair_and_builds_fresh() {
    for case in ["different chain", "beyond head", "changed H.k"] {
        let mut w = World::claimed();
        w.publish("1.0.1.0.64", "the old history");
        let h2_at = w.new_head(2);
        let world = shared(w);
        let tmp = tempfile::tempdir().unwrap();
        let dir = SearchDir::new(tmp.path());
        let held = built_and_closed(&world, &dir);
        {
            let mut w = world.lock().unwrap();
            match case {
                "different chain" => {
                    w.chains.insert(held.position, "ab".repeat(32));
                }
                "beyond head" => w.position = held.position - 3,
                _ => {
                    // Below the floor, the saved `H.2` re-reads with another
                    // chain: the history diverged where the floor hides it.
                    w.floor = Some(held.position + 1);
                    w.head_members.insert(format!("{HEAD_DOCUMENT}.2"), (h2_at, "cd".repeat(32)));
                    for _ in 0..3 {
                        w.publish("1.0.1.0.65", "later");
                    }
                }
            }
        }
        let (b, _) = board(&world);
        let consumer = Consumer::open(&b, dir.clone()).unwrap();
        assert_eq!(consumer.state(Who::Guest), State::Building { position: 0, units: 0, lost: Some(Lost::Diverged { held }), aside: false }, "{case}");
        let bdir = board_dir(&dir, &world);
        let aside = bdir.file(&skep_search::aside_name(&BoardDir::published_name(), bdir.chain(), 1));
        assert!(aside.is_file(), "{case}: the file moved aside with its pair at {}", aside.display());
        let header = load_header(&aside, Class::Guest);
        assert_eq!(header.ranges[0].held, held, "{case}: the saved pair rides the aside");
        assert!(hits(&consumer, Who::Guest, "old").is_empty(), "{case}: nothing of the untrusted file answers");
    }
}

/// §5.4: "`history_busy` is retry-class and retried, never a rebuild".
#[test]
fn history_busy_retries_and_then_resumes() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "kept");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    built_and_closed(&world, &dir);
    world.lock().unwrap().busy = 2;
    let (b, dialer) = board(&world);
    let consumer = Consumer::open(&b, dir).unwrap();
    assert_eq!(dialer.lines().iter().filter(|l| l.starts_with("GET /chain?at=")).count(), 3, "two busy answers, then the chain");
    assert_eq!(hits(&consumer, Who::Guest, "kept"), ["1.0.1.0.64"]);
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }));
}

/// A resume busy past its retries is resumed at the next poll.
///
/// `search.md` §5.4's `history_busy` past the open's bounded wait leaves the
/// published slot pending, answering busy, and the next poll's resume opens
/// it.
#[test]
fn a_resume_busy_past_its_retries_is_left_pending_and_resumed_at_the_next_poll() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "kept");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    built_and_closed(&world, &dir);
    world.lock().unwrap().busy = RESUME_RETRIES + 1;
    let (b, _) = board(&world);
    let consumer = Consumer::open(&b, dir).unwrap();
    assert_eq!(consumer.state(Who::Guest), State::Busy);
    assert!(hits(&consumer, Who::Guest, "kept").is_empty());
    consumer.poll().unwrap();
    assert_eq!(hits(&consumer, Who::Guest, "kept"), ["1.0.1.0.64"]);
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }), "{:?}", consumer.state(Who::Guest));
}

/// A supplement's resume busy past its retries is widened at the next poll.
///
/// The widening whose resume stays busy leaves the session's face busy, and
/// the next poll opens the supplement and makes its widening, reading what
/// was written since.
#[test]
fn a_supplements_resume_busy_past_its_retries_is_widened_at_the_next_poll() {
    let mut w = World::claimed();
    w.draft("1.0.1.2.0.1", b"a saved draft");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let tok = token();
    {
        let (b, _) = board(&world);
        let consumer = Consumer::open(&b, dir.clone()).unwrap();
        consumer.poll().unwrap();
        consumer.widen(session(&tok)).unwrap();
        consumer.close().unwrap();
    }
    let (b, _) = board(&world);
    let consumer = Consumer::open(&b, dir).unwrap();
    world.lock().unwrap().busy = RESUME_RETRIES + 1;
    consumer.widen(session(&tok)).unwrap();
    let who = Who::Session(session(&tok));
    assert!(consumer.mounted(7));
    assert_eq!(consumer.state(who), State::Busy, "the supplement is pending its open");
    assert!(hits(&consumer, who, "saved").is_empty());
    world.lock().unwrap().draft("1.0.1.2.0.64", b"a later draft");
    consumer.poll().unwrap();
    assert!(matches!(consumer.state(who), State::Complete { .. }), "{:?}", consumer.state(who));
    assert_eq!(hits(&consumer, who, "saved"), ["1.0.1.2.0.1"], "the saved file resumed");
    assert_eq!(hits(&consumer, who, "later"), ["1.0.1.2.0.64"], "and the widening read on from it");
}

// ── THE ASIDE AND THE FILE's FACES ───────────────────────────────────────

/// `search.md` §5.4, ITEM 1b (c): a CRC-valid index naming another board is
/// MOVED ASIDE "renamed … to `<name>.aside.<its own board's chain>.<n>` …
/// `<n>` the first free ordinal so a second misplaced file of the same
/// board lands beside the first and nothing is ever overwritten" — §4b.2's
/// `building {aside: true}`; the originals byte-identical after.
#[test]
fn a_misplaced_file_is_set_aside_at_ordinal_one_then_two_and_the_originals_are_byte_identical() {
    // Board B's index, saved under B's chain.
    let mut other = World::claimed();
    other.head = Some((20, "bb".repeat(32)));
    other.head_members.insert(HEAD_MEMBER_1.to_string(), (20, "bb".repeat(32)));
    other.publish("1.0.1.0.64", "board B's text");
    let other = shared(other);
    let other_tmp = tempfile::tempdir().unwrap();
    let other_dir = SearchDir::new(other_tmp.path());
    built_and_closed(&other, &other_dir);
    let b_file = other_dir.board(&Chain::parse(&"bb".repeat(32)).unwrap()).file(&BoardDir::published_name());
    let b_bytes = std::fs::read(&b_file).unwrap();
    // Copied into board A's directory, twice over two opens.
    let world = shared(World::claimed());
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let a_dir = board_dir(&dir, &world);
    a_dir.ensure().unwrap();
    std::fs::write(a_dir.file(&BoardDir::published_name()), &b_bytes).unwrap();
    let (b, _) = board(&world);
    let consumer = Consumer::open(&b, dir.clone()).unwrap();
    assert_eq!(consumer.state(Who::Guest), State::Building { position: 0, units: 0, lost: None, aside: true });
    let aside1 = a_dir.file(&skep_search::aside_name(&BoardDir::published_name(), &Chain::parse(&"bb".repeat(32)).unwrap(), 1));
    assert_eq!(std::fs::read(&aside1).unwrap(), b_bytes, "byte-identical at ordinal 1");
    consumer.close().unwrap();
    let a_bytes = std::fs::read(a_dir.file(&BoardDir::published_name())).unwrap();
    let mut b_again = b_bytes.clone();
    b_again.push(0); // a second, different misplaced copy of B's — damaged, but the aside keeps bytes as they are
    b_again.pop();
    std::fs::write(a_dir.file(&BoardDir::published_name()), &b_again).unwrap();
    let (b2, _) = board(&world);
    let _consumer = Consumer::open(&b2, dir.clone()).unwrap();
    let aside2 = a_dir.file(&skep_search::aside_name(&BoardDir::published_name(), &Chain::parse(&"bb".repeat(32)).unwrap(), 2));
    assert_eq!(std::fs::read(&aside1).unwrap(), b_bytes, "ordinal 1 untouched");
    assert_eq!(std::fs::read(&aside2).unwrap(), b_again, "the second lands at ordinal 2");
    assert_ne!(a_bytes, b_bytes, "board A's own file was built fresh");
}

/// `search.md` §5.4: "an index … whose `kind` and `principal` are not the
/// class its file name and the session name … is a MISPLACED file … MOVED
/// ASIDE", refused at `load` before its body is read (`LoadError::
/// OtherClass`), under its own chain off its header line.
#[test]
fn a_file_of_another_principals_class_is_set_aside_under_its_own_chain() {
    let world = shared(World::claimed());
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let bdir = board_dir(&dir, &world);
    bdir.ensure().unwrap();
    // Principal 9's supplement saved under principal 7's name.
    let mut nine = Index::new(Class::Principal(9));
    let unit = skep_search::Unit::new(skep_search::UnitKey::new(addr("1.0.1.3.0.1")), None, Kind::Draft, Class::Principal(9), 1, vec![skep_search::Item::Text { start: 1, bytes: b"nine's draft".to_vec() }]).unwrap();
    nine.index(unit).unwrap();
    let header = Header { board: *bdir.chain(), floor: None, ranges: Vec::new(), head: None };
    let mut bytes = Vec::new();
    nine.save(&header, &mut bytes).unwrap();
    std::fs::write(bdir.file(&BoardDir::supplement_name(7)), &bytes).unwrap();
    let (b, _) = board(&world);
    let consumer = Consumer::open(&b, dir.clone()).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let aside = bdir.file(&skep_search::aside_name(&BoardDir::supplement_name(7), bdir.chain(), 1));
    assert_eq!(std::fs::read(&aside).unwrap(), bytes, "set aside, byte-identical");
    assert!(hits(&consumer, Who::Session(session(&tok)), "nine's").is_empty(), "no other principal's holding answers this session");
    assert!(matches!(consumer.state(Who::Session(session(&tok))), State::Complete { .. }), "{:?}", consumer.state(Who::Session(session(&tok))));
}

/// `search.md` §5.1: "a NEWER `v` is FACED and NEVER OVERWRITTEN — this skep
/// searches nothing from that file and writes none in its place" — §4b.2's
/// `newer_skep {v}`.
#[test]
fn a_newer_skeps_file_is_faced_searched_not_and_left_untouched() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "from the future");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    built_and_closed(&world, &dir);
    let path = board_dir(&dir, &world).file(&BoardDir::published_name());
    let mut bytes = std::fs::read(&path).unwrap();
    let at = bytes.windows(6).position(|w| w == b"\"v\":1,").unwrap();
    bytes[at + 4] = b'2';
    std::fs::write(&path, &bytes).unwrap();
    let (b, _) = board(&world);
    let consumer = Consumer::open(&b, dir.clone()).unwrap();
    assert_eq!(consumer.state(Who::Guest), State::NewerSkep { v: Newer::Version { v: 2 } });
    let answer = consumer.search(Who::Guest, "future", &SearchOpts::default()).unwrap();
    assert!(answer.hits.is_empty() && answer.state == State::NewerSkep { v: Newer::Version { v: 2 } });
    consumer.poll().unwrap();
    consumer.close().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes, "the file untouched");
}

/// `search.md` §5.1: a file "whose trailer disagrees with its header and
/// body" is "DAMAGED and REBUILT (§5.4), the state event stating what the
/// rebuild cannot restore" — §4b.2's `building {lost: damaged}`.
#[test]
fn a_damaged_file_is_rebuilt_with_its_loss_stated() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "damaged later");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    built_and_closed(&world, &dir);
    let path = board_dir(&dir, &world).file(&BoardDir::published_name());
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let (b, _) = board(&world);
    let consumer = Consumer::open(&b, dir).unwrap();
    match consumer.state(Who::Guest) {
        State::Building { lost: Some(Lost::Damaged { what }), aside: false, .. } => assert!(what.contains("trailer"), "{what}"),
        other => panic!("{other:?}"),
    }
    consumer.poll().unwrap();
    assert_eq!(hits(&consumer, Who::Guest, "damaged"), ["1.0.1.0.64"], "rebuilt from the feed");
}

// ── ONE WRITER ───────────────────────────────────────────────────────────

/// A second consumer on the directory answers busy until the first is gone.
///
/// `search.md` §5.6, ruled refuse for v1: a second process on the same data
/// directory finding the lock held is refused its search, with no second
/// mount, while the lock is held. The lock dies with the process — here with
/// the first consumer's value — and the second's next poll takes it and
/// mounts, the busy poll before it reading nothing; a third finds the lock
/// the second's.
#[test]
fn a_second_consumer_on_the_directory_answers_busy_and_mounts_nothing_until_the_first_is_gone() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "the first's text");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let (b1, _) = board(&world);
    let first = Consumer::open(&b1, dir.clone()).unwrap();
    first.poll().unwrap();
    let (b2, dialer2) = board(&world);
    let second = Consumer::open(&b2, dir.clone()).unwrap();
    assert_eq!(second.state(Who::Guest), State::Busy);
    let answer = second.search(Who::Guest, "text", &SearchOpts::default()).unwrap();
    assert!(answer.hits.is_empty() && answer.state == State::Busy);
    dialer2.clear();
    second.poll().unwrap();
    assert!(dialer2.lines().is_empty(), "a busy consumer polls nothing, its lock tried again by no read: {:?}", dialer2.lines());
    assert!(second.board_dir().is_none(), "mounted nothing");
    first.close().unwrap();
    second.poll().unwrap();
    assert!(second.board_dir().is_some(), "the lock died with the first, and the second's poll took it");
    assert_eq!(hits(&second, Who::Guest, "text"), ["1.0.1.0.64"]);
    let (b3, _) = board(&world);
    let third = Consumer::open(&b3, dir).unwrap();
    assert_eq!(third.state(Who::Guest), State::Busy, "the second holds the lock now");
}

/// Returns a world with a published document and principal 7's draft.
fn with_a_draft() -> Arc<Mutex<World>> {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "the first's text");
    w.draft("1.0.1.2.0.1", b"a kept draft");
    shared(w)
}

/// A widening after the lock is let go mounts the index and its supplement.
///
/// `search.md` §5.6 with `client.md` §4e.3: a widening tries the mount as a
/// poll does, so no poll comes between.
#[test]
fn a_widening_after_the_lock_is_let_go_mounts_the_index_and_its_supplement() {
    let world = with_a_draft();
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let (b1, _) = board(&world);
    let first = Consumer::open(&b1, dir.clone()).unwrap();
    first.poll().unwrap();
    let (b2, _) = board(&world);
    let second = Consumer::open(&b2, dir).unwrap();
    assert_eq!(second.state(Who::Guest), State::Busy, "premise: the first holds the lock");
    first.close().unwrap();
    let tok = token();
    second.widen(session(&tok)).unwrap();
    assert!(second.board_dir().is_some() && second.mounted(7), "the widening took the lock and mounted the supplement");
    assert_eq!(hits(&second, Who::Session(session(&tok)), "kept"), ["1.0.1.2.0.1"]);
}

/// A session widened while busy is widened by the poll that mounts.
///
/// `client.md` §4e.3's widening at a busy mount keeps the session — no read,
/// no supplement, its face busy — so once the lock is let go its search
/// finds its drafts, and never composes `complete` over the published index
/// alone.
#[test]
fn a_session_widened_while_busy_is_widened_by_the_poll_that_mounts() {
    let world = with_a_draft();
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let (b1, _) = board(&world);
    let first = Consumer::open(&b1, dir.clone()).unwrap();
    first.poll().unwrap();
    let (b2, dialer2) = board(&world);
    let second = Consumer::open(&b2, dir).unwrap();
    dialer2.clear();
    let tok = token();
    let who = Who::Session(session(&tok));
    second.widen(session(&tok)).unwrap();
    assert!(dialer2.lines().is_empty(), "a widening at a busy mount reads nothing: {:?}", dialer2.lines());
    assert!(!second.mounted(7), "no supplement without the directory");
    assert_eq!(second.state(who), State::Busy);
    first.close().unwrap();
    let outcome = second.poll().unwrap();
    assert!(outcome.died.is_empty(), "{outcome:?}");
    assert!(second.mounted(7), "the poll that mounts widened the kept session");
    assert_eq!(hits(&second, who, "kept"), ["1.0.1.2.0.1"]);
    assert!(matches!(second.state(who), State::Complete { .. }), "{:?}", second.state(who));
}

/// A session narrowed while busy is never widened.
///
/// `client.md` §4e.3's narrowing drops the session a busy mount kept, so the
/// poll that mounts widens nothing for it.
#[test]
fn a_session_narrowed_while_busy_is_never_widened() {
    let world = with_a_draft();
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let (b1, _) = board(&world);
    let first = Consumer::open(&b1, dir.clone()).unwrap();
    first.poll().unwrap();
    let (b2, dialer2) = board(&world);
    let second = Consumer::open(&b2, dir).unwrap();
    let tok = token();
    second.widen(session(&tok)).unwrap();
    second.narrow(7).unwrap();
    first.close().unwrap();
    dialer2.clear();
    second.poll().unwrap();
    assert!(second.board_dir().is_some(), "premise: the poll mounted");
    assert!(!second.mounted(7), "the narrowed session mounts nothing");
    assert!(!dialer2.lines().iter().any(|l| l.contains("drafts=true")), "no drafts read for it: {:?}", dialer2.lines());
}

/// A kept session that died lands in the mounting poll's `died`.
///
/// wire.md §Sessions: its token meets the death signal at the widening the
/// mounting poll makes, and the session is unmounted — the shell's
/// `session-died` arm to face.
#[test]
fn a_kept_session_that_died_lands_in_the_mounting_polls_died() {
    let world = with_a_draft();
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    let (b1, _) = board(&world);
    let first = Consumer::open(&b1, dir.clone()).unwrap();
    first.poll().unwrap();
    let (b2, _) = board(&world);
    let second = Consumer::open(&b2, dir).unwrap();
    let tok = token();
    second.widen(session(&tok)).unwrap();
    first.close().unwrap();
    world.lock().unwrap().closed = true;
    let outcome = second.poll().unwrap();
    assert_eq!(outcome.died, [7]);
    assert!(!second.mounted(7));
    assert_eq!(hits(&second, Who::Guest, "text"), ["1.0.1.0.64"], "the published index mounted all the same");
}

/// A session widened before the claim lands is kept, and a forget drops one.
///
/// `search.md` §5.2's unclaimed board keeps a widening's session as a busy
/// mount does, and the poll that finds the claim makes its widening; a
/// forget drops a kept session as a narrowing does.
#[test]
fn a_session_widened_before_the_claim_is_kept_for_the_mounting_poll_and_a_forget_drops_one() {
    let world = shared(World::default());
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    let tok = token();
    let other = Token::parse("0123456789abcdef0123456789abcdef").unwrap();
    consumer.widen(session(&tok)).unwrap();
    consumer.widen(SessionRef { token: &other, principal: 8, account: "1.0.1.3" }).unwrap();
    consumer.forget(8).unwrap();
    assert!(!consumer.mounted(7) && !consumer.mounted(8), "no supplement before the claim");
    *world.lock().unwrap() = World::claimed();
    world.lock().unwrap().draft("1.0.1.2.0.1", b"written before the claim was read");
    consumer.poll().unwrap();
    assert!(consumer.mounted(7), "the poll that mounts widened the kept session");
    assert!(!consumer.mounted(8), "the forgotten session was dropped");
    assert_eq!(hits(&consumer, Who::Session(session(&tok)), "written"), ["1.0.1.2.0.1"]);
}

// ── THE SAVE ─────────────────────────────────────────────────────────────

/// `client.md` §4e.4: "WRITTEN WHOLE BY THE SHELL's RENAME — `<name>.tmp`
/// beside the file, written, synced, renamed over the old" — a crash between
/// the two leaves the old file readable, and the next open reads it whole.
#[test]
fn a_crash_between_the_tmp_and_the_rename_leaves_the_old_file_readable() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "the old save");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    built_and_closed(&world, &dir);
    let bdir = board_dir(&dir, &world);
    let old = std::fs::read(bdir.file(&BoardDir::published_name())).unwrap();
    // The crash: the `.tmp` written and synced, the rename never made.
    bdir.write_tmp(&BoardDir::published_name(), b"a half-saved index").unwrap();
    assert_eq!(std::fs::read(bdir.file(&BoardDir::published_name())).unwrap(), old, "the old file as it was");
    let (b, _) = board(&world);
    let consumer = Consumer::open(&b, dir).unwrap();
    assert_eq!(hits(&consumer, Who::Guest, "old"), ["1.0.1.0.64"]);
    consumer.close().unwrap();
    assert!(!bdir.file("published.index.tmp").is_file() || std::fs::read(bdir.file(&BoardDir::published_name())).unwrap() != b"a half-saved index", "the rename completes a save, never adopts a stray tmp");
}

/// `client.md` §3.3 at the directory (§4e.4; `search.md` §5.3): directories
/// `0700`, files `0600`, set at creation.
#[cfg(unix)]
#[test]
fn the_directory_is_0700_and_its_files_0600() {
    use std::os::unix::fs::PermissionsExt;
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "modes");
    let world = shared(w);
    let tmp = tempfile::tempdir().unwrap();
    let dir = SearchDir::new(tmp.path());
    built_and_closed(&world, &dir);
    let bdir = board_dir(&dir, &world);
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(dir.root()), 0o700);
    assert_eq!(mode(bdir.path()), 0o700);
    for name in [BoardDir::published_name(), BoardDir::published_places_name(), super::LOCK_NAME.to_string()] {
        assert_eq!(mode(&bdir.file(&name)), 0o600, "{name}");
    }
}

// ── THE TRIGGERS ─────────────────────────────────────────────────────────

/// `client.md` §4e.3: WIDEN "at a FOLD-HONORED GRANT … found by the poll's
/// DISCOVERY READ: the p-keyed grant-typed query and the ANY-PRINCIPAL read
/// … each grant's prefix" fetched; `search.md` §3.1: a hit under a range the
/// honored set no longer admits is `Held` with the departed grant's `{kind,
/// rung, issuer}` off the range's record; a place the same at the document
/// grain (§4e.5); REVOCATION "triggers NOTHING" on the index.
#[test]
fn a_discovered_grant_widens_a_range_and_its_revocation_leaves_the_hit_held_with_the_cell() {
    let mut w = World::claimed();
    // 1.0.2 grants its draft 1.0.2.0.67 to the sub-account, by name.
    w.grants.push(GrantRow { link: "1.0.2.0.1.0.2.1".to_string(), from: "1.0.2.0.67".to_string(), to: SUB_ACCOUNT.to_string() });
    w.draft("1.0.2.0.67", b"granted words");
    // 1.0.3 grants its account to every principal.
    w.universal.push(("1.0.3".to_string(), vec!["1.0.3".to_string()]));
    w.draft("1.0.3.0.1", b"universal words");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let lines = dialer.lines();
    assert!(lines.contains(&"POST /op find_links_ftt".to_string()) && lines.contains(&"POST /op universal_grants".to_string()), "the two discovery reads beside each other: {lines:?}");
    let who = Who::Session(session(&tok));
    let answer = consumer.search(who, "granted", &SearchOpts::default()).unwrap();
    assert_eq!((answer.hits.len(), answer.hits[0].standing.clone()), (1, Standing::YoursToRead));
    assert_eq!(hits(&consumer, who, "universal"), ["1.0.3.0.1"]);
    assert_eq!(consumer.search(who, "granted words", &SearchOpts::default()).unwrap().places[0].standing, Standing::YoursToRead);
    // The revocation: a grant-typed link whose `from` names the grant.
    {
        let mut w = world.lock().unwrap();
        w.grants.push(GrantRow { link: "1.0.2.0.1.0.2.2".to_string(), from: "1.0.2.0.1.0.2.1".to_string(), to: SUB_ACCOUNT.to_string() });
        w.universal.clear();
        w.position += 1;
    }
    consumer.poll().unwrap();
    let held = Standing::Held { kind: GrantKind::Named, rung: Rung::Document, issuer: addr("1.0.2") };
    let answer = consumer.search(who, "granted words", &SearchOpts::default()).unwrap();
    assert_eq!(answer.hits[0].standing, held, "the hit stands, marked Held with the departed grant's cell");
    assert_eq!(answer.places[0].standing, held, "the place at the document grain");
    assert_eq!(consumer.places(who, Some(&addr("1.0.2.0.67"))).docs[0].standing, held, "and the listed document");
    let answer = consumer.search(who, "universal", &SearchOpts::default()).unwrap();
    assert_eq!(answer.hits[0].standing, Standing::Held { kind: GrantKind::AnyPrincipal, rung: Rung::Account, issuer: addr("1.0.3") });
    consumer.save().unwrap();
    let header = load_header(&board_dir(consumer.dir(), &world).file(&BoardDir::supplement_name(7)), Class::Principal(7));
    let granted = header.ranges.iter().find(|r| r.under.as_ref().map(ToString::to_string).as_deref() == Some("1.0.2.0.67")).expect("the range stays");
    assert_eq!(granted.grant, Some(Grant { kind: GrantKind::Named, issuer: addr("1.0.2") }), "the cell's keys written beside the range when the widening added it");
}

/// A DISCOVERY READ THAT FAILS TAKES NO GRANT AWAY, AND THE NEXT SESSION IS
/// POLLED (SP-14). Two sessions are mounted, the first holding a draft shared
/// with it by name and an account shared with everyone. The board refuses the
/// find of the named grants, answers it past what the client reads, or lists
/// an address that does not read; then the read of the grants to everyone
/// fails in each of the three ways. At each, both hits stand as the last
/// answer left them, the half that did answer is taken as it answered, and
/// the second session's new draft is indexed by the same poll. A read that
/// answers none is taken at its word: the hit is held. A first read that fails
/// has no set to keep.
#[test]
fn a_discovery_that_fails_keeps_the_grants_the_last_one_answered() {
    let mut w = World::claimed();
    w.grants.push(GrantRow { link: "1.0.2.0.1.0.2.1".to_string(), from: "1.0.2.0.67".to_string(), to: SUB_ACCOUNT.to_string() });
    w.draft("1.0.2.0.67", b"granted words");
    w.universal.push(("1.0.3".to_string(), vec!["1.0.3".to_string()]));
    w.draft("1.0.3.0.1", b"universal words");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    let second = SessionRef { token: &tok, principal: 9, account: "1.0.1.5" };
    consumer.widen(session(&tok)).unwrap();
    consumer.widen(second).unwrap();
    let who = Who::Session(session(&tok));
    let standing = |query: &str| consumer.search(who, query, &SearchOpts::default()).unwrap().hits.iter().map(|hit| hit.standing.clone()).collect::<Vec<_>>();
    assert_eq!((standing("granted"), standing("universal")), (vec![Standing::YoursToRead], vec![Standing::YoursToRead]), "the premise");

    let mut k = 0;
    for (op, find) in ["find_links_ftt", "universal_grants"].into_iter().flat_map(|op| [Find::Refused, Find::TooLong, Find::Unread].map(|find| (op, find))) {
        k += 1;
        let (doc, word) = (format!("1.0.1.5.0.{k}"), format!("second{k}"));
        {
            let mut w = world.lock().unwrap();
            w.discovery = Some((op, find));
            w.changes_asked = 0;
            w.draft(&doc, word.as_bytes());
        }
        dialer.clear();
        consumer.poll().unwrap_or_else(|halt| panic!("{op} {find:?}: the poll goes on: {halt}"));
        assert_eq!((standing("granted"), standing("universal")), (vec![Standing::YoursToRead], vec![Standing::YoursToRead]), "{op} {find:?}");
        assert_eq!(hits(&consumer, Who::Session(second), &word), [doc], "{op} {find:?}: the next session's draft");
        assert_eq!((dialer.reads_of("find_links_ftt"), dialer.reads_of("universal_grants")), (2, 2), "{op} {find:?}: both reads asked for each session");
    }

    // One half fails and the other answers: each is taken for itself.
    let held = |kind, rung, issuer: &str| vec![Standing::Held { kind, rung, issuer: addr(issuer) }];
    {
        let mut w = world.lock().unwrap();
        w.discovery = Some(("find_links_ftt", Find::Refused));
        w.changes_asked = 0;
        w.universal.clear();
        w.position += 1;
    }
    consumer.poll().unwrap();
    assert_eq!((standing("granted"), standing("universal")), (vec![Standing::YoursToRead], held(GrantKind::AnyPrincipal, Rung::Account, "1.0.3")), "the half that answered none");
    {
        let mut w = world.lock().unwrap();
        w.discovery = None;
        w.grants.clear();
        w.position += 1;
    }
    consumer.poll().unwrap();
    assert_eq!(standing("granted"), held(GrantKind::Named, Rung::Document, "1.0.2"), "a find that answers none is taken at its word");

    // Nothing was answered yet: nothing is kept, and the find that answers
    // widens to the grant.
    let mut w = World::claimed();
    w.grants.push(GrantRow { link: "1.0.2.0.1.0.2.1".to_string(), from: "1.0.2.0.67".to_string(), to: SUB_ACCOUNT.to_string() });
    w.draft("1.0.2.0.67", b"granted words");
    w.discovery = Some(("find_links_ftt", Find::TooLong));
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.widen(session(&tok)).expect("the widening goes on");
    assert!(hits(&consumer, who, "granted").is_empty(), "no set to keep");
    world.lock().unwrap().discovery = None;
    consumer.poll().unwrap();
    assert_eq!(hits(&consumer, who, "granted"), ["1.0.2.0.67"]);
}

/// A PAGE THAT FAILS TAKES NO SHARE AWAY (PUB-3072, CLIENT-2912). The list of what is
/// shared with everybody has three pages, a draft on each, and two sessions are mounted.
/// Each page in turn is refused, too long, damaged, no answer at all, or leads back: every
/// draft stays found as readable, a share that was taken back and one that was made since
/// show in neither direction, and the second session's new draft is found by the same poll.
/// Where the page is lost the poll ends, and the next one that loses none begins anew. Once
/// every page comes again the list is taken whole: what is new is found, and what was taken
/// back is gone.
#[test]
fn a_page_of_what_is_shared_with_everybody_that_fails_takes_no_share_away() {
    let mut w = World::claimed();
    w.universal_a_page = 1;
    for k in 3..6 {
        w.universal.push((format!("1.0.{k}"), vec![format!("1.0.{k}")]));
        w.draft(&format!("1.0.{k}.0.7"), format!("shared{k}").as_bytes());
    }
    w.draft("1.0.4.9.0.1", b"later words");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    let tok = token();
    let second = SessionRef { token: &tok, principal: 9, account: "1.0.1.5" };
    consumer.widen(session(&tok)).unwrap();
    consumer.widen(second).unwrap();
    let who = Who::Session(session(&tok));
    let standing = |query: &str| consumer.search(who, query, &SearchOpts::default()).unwrap().hits.iter().map(|hit| hit.standing.clone()).collect::<Vec<_>>();
    let all_stand = |what: &str| (3..6).for_each(|k| assert_eq!(standing(&format!("shared{k}")), [Standing::YoursToRead], "{what}: shared{k}"));
    all_stand("the premise");
    dialer.clear();
    world.lock().unwrap().changes_asked = 0;
    consumer.poll().unwrap();
    assert_eq!(dialer.reads_of("universal_grants"), 6, "a request a page, for each session");

    // One is taken back and one is made, which no poll below may tell of.
    {
        let mut w = world.lock().unwrap();
        w.universal[2] = ("1.0.6".to_string(), vec!["1.0.6".to_string()]);
        w.draft("1.0.6.0.7", b"shared6");
    }
    let mut k = 0;
    for page in 0..3 {
        for find in [Find::Refused, Find::TooLong, Find::Unread, Find::NoAnswer, Find::LeadsBack, Find::Lost] {
            k += 1;
            let (doc, word) = (format!("1.0.1.5.0.{k}"), format!("second{k}"));
            let what = format!("page {page} {find:?}");
            {
                let mut w = world.lock().unwrap();
                w.page_fails = Some((page, find));
                w.changes_asked = 0;
                w.draft(&doc, word.as_bytes());
            }
            dialer.clear();
            let polled = consumer.poll();
            assert_eq!(polled.is_err(), find == Find::Lost, "{what}: {polled:?}");
            all_stand(&what);
            assert!(hits(&consumer, who, "shared6").is_empty(), "{what}: a part was taken");
            if find == Find::Lost {
                assert_eq!(dialer.reads_of("universal_grants"), page + 1, "{what}");
                continue;
            }
            assert_eq!(dialer.reads_of("universal_grants"), 2 * (page + 1), "{what}: nothing is asked behind the page, and each session asks");
            assert_eq!(hits(&consumer, Who::Session(second), &word), [doc], "{what}: the next session's draft");
        }
    }
    {
        let mut w = world.lock().unwrap();
        w.page_fails = None;
        w.changes_asked = 0;
    }
    consumer.poll().unwrap();
    assert_eq!(standing("shared6"), [Standing::YoursToRead], "what is new is found");
    assert_eq!(standing("shared5"), [Standing::Held { kind: GrantKind::AnyPrincipal, rung: Rung::Account, issuer: addr("1.0.5") }], "what was taken back is gone");
    assert_eq!(hits(&consumer, Who::Session(second), "second18"), ["1.0.1.5.0.18"], "what the lost page kept back is found now");
}

/// AN INDEX OPENED AGAIN WHILE A PAGE FAILS TELLS NO SHARE AS ENDED (SP-14): what such a
/// share opened in the last run stays readable until a list comes whole, and only then is
/// one that was taken back told as that. A new index finds nothing meanwhile: no list is made
/// up from parts.
#[test]
fn an_index_opened_again_while_a_page_fails_tells_no_share_as_ended() {
    let mut w = World::claimed();
    w.universal_a_page = 1;
    for k in 3..5 {
        w.universal.push((format!("1.0.{k}"), vec![format!("1.0.{k}")]));
        w.draft(&format!("1.0.{k}.0.7"), format!("shared{k}").as_bytes());
    }
    let world = shared(w);
    let (b, _) = board(&world);
    let (tmp, fresh) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let tok = token();
    let who = Who::Session(session(&tok));
    {
        let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
        consumer.widen(session(&tok)).unwrap();
        assert_eq!(hits(&consumer, who, "shared4"), ["1.0.4.0.7"]);
        consumer.save().unwrap();
    }
    let gone = world.lock().unwrap().universal.remove(1);
    for find in [Find::Refused, Find::LeadsBack] {
        // The one page that is left, or the second where there are two.
        world.lock().unwrap().page_fails = Some((0, find));
        world.lock().unwrap().changes_asked = 0;
        let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
        consumer.widen(session(&tok)).unwrap();
        let standing = |query: &str| consumer.search(who, query, &SearchOpts::default()).unwrap().hits.iter().map(|hit| hit.standing.clone()).collect::<Vec<_>>();
        assert_eq!((standing("shared3"), standing("shared4")), (vec![Standing::YoursToRead], vec![Standing::YoursToRead]), "{find:?}");
        assert!(consumer.places(who, None).docs.iter().all(|place| !matches!(place.standing, Standing::Held { .. })), "{find:?}: nor in the listing");
        world.lock().unwrap().page_fails = None;
        consumer.poll().unwrap();
        assert_eq!((standing("shared3"), standing("shared4")), (vec![Standing::YoursToRead], vec![Standing::Held { kind: GrantKind::AnyPrincipal, rung: Rung::Account, issuer: addr("1.0.4") }]), "{find:?}: a whole list tells it");
    }
    {
        let mut w = world.lock().unwrap();
        w.universal.push(gone);
        w.page_fails = Some((1, Find::Refused));
        w.changes_asked = 0;
    }
    let consumer = Consumer::open(&b, SearchDir::new(fresh.path())).unwrap();
    consumer.widen(session(&tok)).unwrap();
    assert!(hits(&consumer, who, "shared3").is_empty(), "the page that came is no list");
    world.lock().unwrap().page_fails = None;
    consumer.poll().unwrap();
    assert_eq!((hits(&consumer, who, "shared3"), hits(&consumer, who, "shared4")), (vec!["1.0.3.0.7".to_string()], vec!["1.0.4.0.7".to_string()]));
}

/// A grant to everyone over a prefix longer than this client holds is passed
/// over, and the rest of the set is honored.
///
/// Any account may write one, nothing stands under it, and nobody can take it
/// away, so it neither fails the read nor leaves the last set standing.
#[test]
fn a_universal_grant_over_an_address_too_long_to_hold_leaves_the_rest_honored() {
    let long = "9".repeat(40);
    let mut w = World::claimed();
    w.universal.push(("1.0.3".to_string(), vec![format!("1.0.{long}"), "1.0.3".to_string()]));
    w.universal.push((format!("1.0.{long}.0.64"), vec![format!("1.0.{long}")]));
    w.draft("1.0.3.0.1", b"universal words");
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let who = Who::Session(session(&tok));
    assert_eq!(consumer.search(who, "universal", &SearchOpts::default()).unwrap().hits[0].standing, Standing::YoursToRead);
    world.lock().unwrap().universal.remove(0);
    consumer.poll().unwrap();
    assert!(matches!(consumer.search(who, "universal", &SearchOpts::default()).unwrap().hits[0].standing, Standing::Held { .. }), "the answer was read, and no longer names the account");
}

/// A ROW WHOSE DOCUMENTS DO NOT ALL READ IS A CHANGE NOT PLACED (SP-14): the
/// document of it that reads is indexed all the same, the row is counted a
/// change the feed could not place, whatever its op and whichever entry it is,
/// a list that is none among them, and the state says so until a refresh finds
/// that every row reads. The range goes on past it.
#[test]
fn a_row_whose_documents_do_not_all_read_is_a_change_not_placed() {
    let mut w = World::claimed();
    let at = w.publish("1.0.2.0.1", "stone");
    w.odd_docs.insert(at, json!(["1.0.2.0.1", 7]));
    let at = w.publish("1.0.2.0.64", "pebble");
    w.odd_docs.insert(at, json!(["1.0.x", "1.0.2.0.64"]));
    let at = w.publish("1.0.2.0.65", "gravel");
    w.odd_docs.insert(at, json!("1.0.2.0.65"));
    w.publish("1.0.2.0.66", "sand");
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().expect("the range goes on");
    let found = |word: &str| hits(&consumer, Who::Guest, word);
    assert_eq!((found("stone"), found("pebble"), found("sand")), (vec!["1.0.2.0.1".to_string()], vec!["1.0.2.0.64".to_string()], vec!["1.0.2.0.66".to_string()]));
    assert!(found("gravel").is_empty(), "the row named it by nothing that reads");
    assert_eq!(consumer.state(Who::Guest), State::Unplaced { range: Range::Board, count: 3 });
    world.lock().unwrap().odd_docs.clear();
    consumer.reindex(Who::Guest).unwrap();
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }), "{:?}", consumer.state(Who::Guest));
    assert_eq!(found("gravel"), ["1.0.2.0.65"], "found once the row that names it reads");
}

/// A REFRESH READS THE DOCUMENT A DAMAGED ROW NAMED, AND SAYS COMPLETE ONLY
/// THEN (SP-14). A row whose documents do not read names a document no other
/// row does, on the board's own feed and on a session's drafts. Refreshed while
/// the row is still damaged, its count stands and the state withholds
/// complete, the count the walk's own and not added to the last; refreshed once
/// the row reads, the document is found and the state is complete. No document
/// is read twice by one refresh, whether the walk reads it or the units held
/// do, a refused one among them; and a row that names no document is cleared
/// each time, since it will never name one.
#[test]
fn a_refresh_finds_what_a_damaged_row_named_and_says_complete_only_then() {
    let mut w = World::claimed();
    w.publish("1.0.2.0.64", "pebble");
    let at = w.publish("1.0.2.0.65", "gravel");
    w.odd_docs.insert(at, json!(["1.0.x"]));
    w.publish("1.0.2.0.66", "sand");
    w.publish("1.0.2.0.66", "sand and silt");
    w.publish("1.0.2.0.67", "clay");
    w.publish("1.0.2.0.67", "clay");
    w.bare();
    w.draft("1.0.1.2.0.1", b"a draft");
    let at = w.draft("1.0.1.2.0.3", b"a lost draft");
    w.odd_docs.insert(at, json!([7]));
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let who = Who::Session(session(&tok));
    world.lock().unwrap().docs.get_mut("1.0.2.0.67").unwrap().refuse = Some("withheld");
    assert_eq!(consumer.state(Who::Guest), State::Unplaced { range: Range::Board, count: 2 }, "the damaged row and the bare one");
    let reads_each = |dialer: &Scripted| {
        let served = dialer.served.lock().unwrap();
        let mut reads: BTreeMap<String, usize> = BTreeMap::new();
        for s in served.iter().filter(|s| s.line == "POST /op retrieve_doc_v_span_set") {
            *reads.entry(serde_json::from_slice::<Value>(&s.body).unwrap()["doc"].as_str().unwrap().to_string()).or_default() += 1;
        }
        reads
    };
    for _ in 0..2 {
        world.lock().unwrap().changes_asked = 0;
        dialer.clear();
        consumer.reindex(who).unwrap();
        assert_eq!(consumer.state(Who::Guest), State::Unplaced { range: Range::Board, count: 1 }, "the row is still damaged; the bare one is cleared");
        assert!(matches!(consumer.state(who), State::Unplaced { .. }), "{:?}", consumer.state(who));
        assert!(hits(&consumer, who, "gravel").is_empty() && hits(&consumer, who, "lost").is_empty());
        let reads = reads_each(&dialer);
        assert!(reads.contains_key("1.0.2.0.64") && reads.contains_key("1.0.2.0.67") && reads.contains_key("1.0.1.2.0.1") && reads.values().all(|n| *n == 1), "each document read once: {reads:?}");
        consumer.poll().unwrap();
        assert_eq!(consumer.state(Who::Guest), State::Unplaced { range: Range::Board, count: 1 }, "a poll counts it no second time");
    }
    {
        let mut w = world.lock().unwrap();
        w.odd_docs.clear();
        w.changes_asked = 0;
    }
    dialer.clear();
    consumer.reindex(who).unwrap();
    assert_eq!((hits(&consumer, Who::Guest, "gravel"), hits(&consumer, who, "lost")), (vec!["1.0.2.0.65".to_string()], vec!["1.0.1.2.0.3".to_string()]));
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }) && matches!(consumer.state(who), State::Complete { .. }), "{:?}", consumer.state(who));
    assert!(reads_each(&dialer).values().all(|n| *n == 1), "{:?}", reads_each(&dialer));
}

/// A REFRESH THAT DOES NOT END CLEARS NO COUNT: the session dies under its
/// walk, or a page of the board's own feed is not answered, and the count
/// stands as it stood, no range moved, so the state still withholds complete;
/// the next poll goes on from where the last one ended, and a commit made
/// meanwhile is indexed. A file saved after it says no more than it did.
#[test]
fn a_refresh_that_does_not_end_clears_no_count_and_the_next_poll_goes_on() {
    let mut w = World::claimed();
    let at = w.publish("1.0.2.0.65", "gravel");
    w.odd_docs.insert(at, json!(["1.0.x"]));
    w.draft("1.0.1.2.0.1", b"a draft");
    let at = w.draft("1.0.1.2.0.3", b"a lost draft");
    w.odd_docs.insert(at, json!([7]));
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let who = Who::Session(session(&tok));
    let before = (consumer.state(Who::Guest), consumer.state(who));
    assert_eq!(before.0, State::Unplaced { range: Range::Board, count: 1 });
    consumer.save().unwrap();
    let file = board_dir(consumer.dir(), &world).file(&BoardDir::published_name());
    let ranges = |consumer: &Consumer<'_>| {
        consumer.save().unwrap();
        load_header(&file, Class::Guest).ranges.iter().map(|r| (r.held.position, r.bare_rows)).collect::<Vec<_>>()
    };
    let held = ranges(&consumer);

    // The feed's page fails: the refresh is a halt.
    world.lock().unwrap().pages_left = Some(0);
    consumer.reindex(Who::Guest).expect_err("a page that is not answered");
    world.lock().unwrap().pages_left = None;
    assert_eq!((consumer.state(Who::Guest), ranges(&consumer)), (before.0.clone(), held.clone()), "nothing cleared, and no range moved");
    // The session dies in the walk of its drafts, the board's own feed read.
    world.lock().unwrap().dies_after = Some(1);
    consumer.reindex(who).unwrap();
    {
        let mut w = world.lock().unwrap();
        assert!(w.closed, "the premise: the session died");
        (w.dies_after, w.closed) = (None, false);
    }
    assert_eq!(consumer.state(who), before.1, "the supplement's count stands");
    world.lock().unwrap().publish("1.0.2.0.68", "chalk");
    consumer.poll().unwrap();
    assert_eq!(hits(&consumer, Who::Guest, "chalk"), ["1.0.2.0.68"], "the next poll goes on");
    assert_eq!(consumer.state(Who::Guest), State::Unplaced { range: Range::Board, count: 1 }, "and counts the row no second time");
}

/// What a refresh costs over an index of 300 documents with one change not
/// placed: the feed's pages, and each document once.
#[test]
fn a_refresh_costs_the_feeds_pages_and_each_document_once() {
    let mut w = World::claimed();
    for i in 0..300 {
        w.publish(&format!("1.0.2.0.{}", 100 + i), "some words");
    }
    let at = w.publish("1.0.2.0.900", "gravel");
    w.odd_docs.insert(at, json!(["1.0.x"]));
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    dialer.clear();
    consumer.reindex(Who::Guest).unwrap();
    let pages = dialer.lines().iter().filter(|line| line.starts_with("GET /changes")).count();
    let documents = dialer.reads_of("retrieve_doc_v_span_set");
    println!("MEASURE a refresh over 300 documents and one change not placed: {pages} pages, {documents} documents, {} requests", dialer.lines().len());
    // The head's member and the account's home stand beside the 300.
    assert_eq!((pages, documents), (2, 302));
}

/// THE INDEX HONORS A GRANT BY ITS WHOLE SLOTS (PUB-5.15): a link whose `to`
/// names this account and another, or whose `from` names two documents, is no
/// grant, and widens nothing; one that names one of each is; and a revocation
/// names one record, whatever its `to` holds beside the account.
#[test]
fn the_index_honors_a_grant_by_its_whole_slots() {
    let slot = |addresses: &[&str]| json!(addresses.iter().map(|a| json!({"start": a, "width": "0.1"})).collect::<Vec<_>>());
    let link = |from: &[&str], to: &[&str]| json!({"slots": [slot(from), slot(to), slot(&[super::consumer::T_GRANT])]});
    let mut w = World::claimed();
    for (k, word) in [(1u64, "two readers"), (2, "two documents"), (3, "one of each"), (4, "withdrawn")] {
        w.draft(&format!("1.0.2.0.{}", 66 + k), word.as_bytes());
        w.grants.push(GrantRow { link: format!("1.0.2.0.1.0.2.{k}"), from: format!("1.0.2.0.{}", 66 + k), to: SUB_ACCOUNT.to_string() });
    }
    w.grants.push(GrantRow { link: "1.0.2.0.1.0.2.5".to_string(), from: "1.0.2.0.1.0.2.4".to_string(), to: SUB_ACCOUNT.to_string() });
    w.odd_links.insert("1.0.2.0.1.0.2.1".into(), link(&["1.0.2.0.67"], &[SUB_ACCOUNT, "1.0.9"]));
    w.odd_links.insert("1.0.2.0.1.0.2.2".into(), link(&["1.0.2.0.68", "1.0.2.0.1"], &[SUB_ACCOUNT]));
    w.odd_links.insert("1.0.2.0.1.0.2.5".into(), link(&["1.0.2.0.1.0.2.4"], &[SUB_ACCOUNT, "1.0.9"]));
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let under: Vec<String> = dialer.lines().iter().filter_map(|line| line.split_once("under=1.0.2").map(|(_, rest)| rest.split('&').next().unwrap().to_string())).collect();
    assert_eq!(under, [".0.69"], "the one range a grant opens: {:?}", dialer.lines());
    let who = Who::Session(session(&tok));
    assert_eq!((hits(&consumer, who, "each"), hits(&consumer, who, "readers"), hits(&consumer, who, "documents")), (vec!["1.0.2.0.69".to_string()], Vec::new(), Vec::new()));
}

/// A LINK THE INDEX COULD NOT READ IS ASKED FOR AGAIN (SP-14): one whose entry
/// does not read, and one whose own read the board refuses, are remembered as
/// nothing, the grants beside them honored; at the next poll both read, and
/// each is honored. A link refused for its weight is asked for once, and never
/// again, since it would be refused at every poll; and what was read once is
/// not read again.
#[test]
fn a_link_the_index_could_not_read_is_asked_for_again_and_a_heavy_one_once() {
    for (what, code) in [("an entry that does not read", None), ("a refused read", Some("internal")), ("a heavy link", Some("too_many_items"))] {
        let mut w = World::claimed();
        for k in 1..=2u64 {
            w.draft(&format!("1.0.2.0.{}", 66 + k), format!("words{k}").as_bytes());
            w.grants.push(GrantRow { link: format!("1.0.2.0.1.0.2.{k}"), from: format!("1.0.2.0.{}", 66 + k), to: SUB_ACCOUNT.to_string() });
        }
        let bad = "1.0.2.0.1.0.2.2".to_string();
        match code {
            Some(code) => drop(w.refused_links.insert(bad.clone(), code)),
            None => drop(w.odd_links.insert(bad.clone(), json!({"slots": [[{"width": "0.1"}], [{"start": SUB_ACCOUNT, "width": "0.1"}], []]}))),
        }
        let world = shared(w);
        let (b, dialer) = board(&world);
        let tmp = tempfile::tempdir().unwrap();
        let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
        let tok = token();
        consumer.widen(session(&tok)).unwrap();
        let who = Who::Session(session(&tok));
        assert_eq!((hits(&consumer, who, "words1"), hits(&consumer, who, "words2")), (vec!["1.0.2.0.67".to_string()], Vec::new()), "{what}: the rest of the set as it answered");
        {
            let mut w = world.lock().unwrap();
            w.odd_links.clear();
            w.refused_links.clear();
            w.position += 1;
        }
        let asked = |dialer: &Scripted| {
            let served = dialer.served.lock().unwrap();
            served.iter().filter(|s| s.line == "POST /op read_link").map(|s| serde_json::from_slice::<Value>(&s.body).unwrap()["links"].clone()).collect::<Vec<_>>()
        };
        dialer.clear();
        consumer.poll().unwrap();
        if code == Some("too_many_items") {
            assert_eq!(asked(&dialer), Vec::<Value>::new(), "{what}: never asked for again");
            assert!(hits(&consumer, who, "words2").is_empty(), "{what}");
        } else {
            assert_eq!(asked(&dialer), [json!([bad])], "{what}: asked for again, alone");
            assert_eq!(hits(&consumer, who, "words2"), ["1.0.2.0.68"], "{what}: honored once it reads");
        }
        dialer.clear();
        consumer.poll().unwrap();
        assert_eq!(asked(&dialer), Vec::<Value>::new(), "{what}: read once");
    }
}

/// A document whose length does not read keeps its last text, its refusal
/// recorded in the word of a delivery that does not read, and the poll goes on:
/// read as nothing, it would be indexed as empty over what it said (SP-14).
#[test]
fn a_document_whose_length_does_not_read_keeps_its_last_text() {
    let mut w = World::claimed();
    w.publish("1.0.2.0.64", "pebble");
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    {
        let mut w = world.lock().unwrap();
        w.publish("1.0.2.0.64", "boulder");
        w.odd_sets.insert("1.0.2.0.64".into(), json!([{"start": "1.1", "width": "0.x"}]));
        w.publish("1.0.2.0.65", "sand");
    }
    consumer.poll().expect("the poll goes on");
    assert_eq!((hits(&consumer, Who::Guest, "pebble"), hits(&consumer, Who::Guest, "sand")), (vec!["1.0.2.0.64".to_string()], vec!["1.0.2.0.65".to_string()]));
    assert_eq!(published_refusals(&consumer, &world), [("1.0.2.0.64".to_string(), "not_a_delivery".to_string())]);
}

/// The discovery reads the links it has not read a list: `n` grant-typed
/// links naming the session's account — each from the node, so none is a
/// grant this client honors — are read by one list a wire list's worth,
/// where a link at a time read `n`, and the next poll reads none of them
/// again. Each figure is said before any is judged.
#[test]
fn the_discovery_reads_the_links_it_has_not_read_a_list() {
    let mut counted = Vec::new();
    for n in [1u64, 100, 1_613, 4_097] {
        let mut w = World::claimed();
        for i in 1..=n {
            w.grants.push(GrantRow { link: format!("1.0.2.0.1.0.2.{i}"), from: "1".to_string(), to: SUB_ACCOUNT.to_string() });
        }
        let world = shared(w);
        let (b, dialer) = board(&world);
        let tmp = tempfile::tempdir().unwrap();
        let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
        consumer.poll().unwrap();
        let tok = token();
        consumer.widen(session(&tok)).unwrap();
        let lists = dialer.lines().iter().filter(|line| *line == "POST /op read_link").count() as u64;
        println!("C-MEASURE the search discovery, {n} links: {lists} read_link of {} requests", dialer.lines().len());
        world.lock().unwrap().position += 1;
        consumer.poll().unwrap();
        let again = dialer.lines().iter().filter(|line| *line == "POST /op read_link").count() as u64;
        assert_eq!(again, lists, "{n} links: a link read once is not read again");
        counted.push((n, lists));
    }
    for (n, lists) in counted {
        assert_eq!(lists, n.div_ceil(4_096), "{n} links: one list a wire list's worth");
    }
}

/// `client.md` §4e.3: NARROW — "The supplement's file stays"; `search.md` §4:
/// "a query runs over the published index alone"; a re-widening "finds the
/// supplement held below its last position and fetches from there".
#[test]
fn narrow_unmounts_the_supplement_keeps_its_file_and_a_re_widening_resumes_from_held() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "published words");
    w.draft("1.0.1.2.0.1", b"my draft");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let who = Who::Session(session(&tok));
    assert_eq!(hits(&consumer, who, "draft"), ["1.0.1.2.0.1"]);
    consumer.narrow(7).unwrap();
    assert!(!consumer.mounted(7));
    assert!(hits(&consumer, who, "draft").is_empty(), "the published index alone");
    assert_eq!(hits(&consumer, who, "published"), ["1.0.1.0.64"]);
    assert!(consumer.search(who, "my draft", &SearchOpts::default()).unwrap().places.is_empty(), "the principal's part retired from `places`");
    assert!(consumer.places(who, Some(&addr(SUB_ACCOUNT))).docs.is_empty(), "and from the listing");
    let file = board_dir(consumer.dir(), &world).file(&BoardDir::supplement_name(7));
    assert!(file.is_file(), "the file stays");
    dialer.clear();
    consumer.widen(session(&tok)).unwrap();
    assert_eq!(dialer.reads_of("retrieve_v"), 0, "re-widened from `held`: nothing re-read: {:?}", dialer.lines());
    assert_eq!(hits(&consumer, who, "draft"), ["1.0.1.2.0.1"]);
    // The forget: the person's act alone — the files gone.
    consumer.forget(7).unwrap();
    assert!(!file.is_file() && !board_dir(consumer.dir(), &world).file(&BoardDir::supplement_places_name(7)).is_file());
    assert!(!consumer.mounted(7));
}

/// `search.md` §5.5: the REFRESH — "every unit the pair holds RE-READ at
/// its own class, the published units token-free and the supplement's at the
/// principal's … NOTHING DROPPED: a unit whose re-read is refused keeps its
/// last indexed text, its refusal recorded"; "the guest form's refreshes the
/// published index alone, so nothing another principal holds is touched".
#[test]
fn the_refresh_re_reads_every_unit_at_its_own_class_drops_nothing_and_the_guest_form_touches_no_supplement() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "published one");
    w.publish("1.0.1.0.65", "published two");
    w.draft("1.0.1.2.0.1", b"a draft");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    // The board now withholds one published document's re-read (a revoked
    // holding's shape) and the draft's.
    {
        let mut w = world.lock().unwrap();
        w.docs.get_mut("1.0.1.0.65").unwrap().refuse = Some("withheld");
        w.docs.get_mut("1.0.1.2.0.1").unwrap().refuse = Some("withheld");
    }
    dialer.clear();
    consumer.reindex(Who::Guest).unwrap();
    let served = dialer.served.lock().unwrap().clone();
    let reads: Vec<&Served> = served.iter().filter(|s| s.line == "POST /op retrieve_doc_v_span_set" || s.line == "POST /op retrieve_v").collect();
    assert!(!reads.is_empty() && reads.iter().all(|s| !s.token), "the guest refresh reads token-free alone: {:?}", served.iter().filter(|s| s.token).map(|s| &s.line).collect::<Vec<_>>());
    assert_eq!(hits(&consumer, Who::Guest, "two"), ["1.0.1.0.65"], "the refused re-read keeps its text");
    consumer.save().unwrap();
    let bdir = board_dir(consumer.dir(), &world);
    let header = load_header(&bdir.file(&BoardDir::published_name()), Class::Guest);
    assert_eq!(header.ranges[0].refusals.iter().map(|r| r.doc.to_string()).collect::<Vec<_>>(), ["1.0.1.0.65"], "its refusal recorded");
    let who = Who::Session(session(&tok));
    assert_eq!(hits(&consumer, who, "draft"), ["1.0.1.2.0.1"], "the supplement untouched");
    dialer.clear();
    consumer.reindex(who).unwrap();
    let served = dialer.served.lock().unwrap().clone();
    assert!(served.iter().any(|s| s.line == "POST /op retrieve_doc_v_span_set" && s.token), "the session's refresh re-reads the supplement under its token");
    assert_eq!(hits(&consumer, who, "draft"), ["1.0.1.2.0.1"], "nothing dropped");
}

// ── THE BRIDGE CALL ──────────────────────────────────────────────────────

/// `client.md` §4e.5: "THE QUERY IS UNTRUSTED INPUT — the shell bounds its
/// length (an INTERIM 1,024 bytes; `query_too_long` its own refusal, its
/// detail echoing no input)"; "PURE LOCAL: no board read on the call's path".
#[test]
fn the_query_is_bounded_at_1024_bytes_the_refusal_echoes_nothing_and_the_call_dials_nothing() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "needle in the index");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    dialer.clear();
    let long = "s".repeat(QUERY_BOUND + 1);
    let err = consumer.search(Who::Guest, &long, &SearchOpts::default()).expect_err("too long");
    assert_eq!(err, QueryTooLong { bound: 1024, length: 1025 });
    assert!(!err.to_string().contains("sss"), "{err}");
    let exact = "n".repeat(QUERY_BOUND);
    assert!(consumer.search(Who::Guest, &exact, &SearchOpts::default()).is_ok(), "the bound admits 1,024 bytes");
    assert_eq!(hits(&consumer, Who::Guest, "needle"), ["1.0.1.0.64"]);
    assert!(dialer.lines().is_empty(), "no board read on the call's path: {:?}", dialer.lines());
}

/// The listing is every document of the parts the call reads (A-255).
///
/// Foundations §2's far scale is "drawn from the client's index read
/// whole", its counts per account "masked at the reader's class" (A-260),
/// as `places` is drawn at the call's class (§4e.5). The listing holds every
/// document of the parts the call reads — the guest's no draft, a session's
/// the guest's and its own part's — in address order, each the place a
/// match of its address answers; its counts are tallied over the documents
/// listed, a prefix narrows both, and the call dials nothing.
#[test]
fn the_listing_is_every_document_of_the_parts_at_the_calls_class() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "alpha\nbeta");
    w.publish("1.0.2.0.1", "elsewhere");
    w.draft("1.0.1.2.0.1", b"my draft\nbody");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let who = Who::Session(session(&tok));
    dialer.clear();
    let docs = |answer: &PlacesAnswer| answer.docs.iter().map(|p| p.doc.to_string()).collect::<Vec<_>>();
    let counts = |pairs: &[(&str, usize)]| pairs.iter().map(|(account, n)| (addr(account), *n)).collect::<BTreeMap<_, _>>();
    let guest = consumer.places(Who::Guest, None);
    assert_eq!(docs(&guest), ["1.0.1.0.1", "1.0.1.0.64", "1.0.2.0.1", HEAD_DOCUMENT], "the published part alone, in address order");
    assert_eq!(guest.counts, counts(&[("1.0.1", 2), ("1.0.2", 1), ("1.1.0.1", 1)]));
    assert_eq!(guest.state, consumer.state(Who::Guest));
    let own = consumer.places(who, None);
    assert_eq!(docs(&own), ["1.0.1.0.1", "1.0.1.0.64", "1.0.1.2.0.1", "1.0.2.0.1", HEAD_DOCUMENT], "the published part and the principal's");
    assert_eq!(own.counts, counts(&[("1.0.1", 2), ("1.0.1.2", 1), ("1.0.2", 1), ("1.1.0.1", 1)]));
    assert_eq!(own.state, consumer.state(who));
    let draft = Place { doc: addr("1.0.1.2.0.1"), kind: Kind::Draft, label: Some("my draft".into()), standing: Standing::YoursToRead };
    assert_eq!(own.docs[2], draft);
    assert!(guest.docs.iter().all(|p| p.kind == Kind::Edition && p.standing == Standing::Public), "{:?}", guest.docs);
    for place in &own.docs {
        let matched = consumer.search(who, &place.doc.to_string(), &SearchOpts::default()).unwrap().places;
        assert_eq!(matched.iter().find(|m| m.doc == place.doc), Some(place), "the listed place is the match of its address");
    }
    let under = |prefix: &str| consumer.places(who, Some(&addr(prefix)));
    assert_eq!((docs(&under("1.0.1")), under("1.0.1").counts), (vec!["1.0.1.0.1".to_string(), "1.0.1.0.64".into(), "1.0.1.2.0.1".into()], counts(&[("1.0.1", 2), ("1.0.1.2", 1)])));
    assert_eq!((under("1.0.1.2.0.1").docs, under("1.0.1.2.0.1").counts), (vec![draft], counts(&[("1.0.1.2", 1)])), "a document's own address lists it alone");
    assert!(under("1.0.9").docs.is_empty() && under("1.0.9").counts.is_empty());
    assert!(dialer.lines().is_empty(), "no board read on the call's path: {:?}", dialer.lines());
}

// ── THE JUMP's LANDING RULE ──────────────────────────────────────────────

fn pair(u1: u64, u2: u64, width: u64) -> Correspondence {
    Correspondence { d1: "1.0.1.0.64.3".into(), d2: "1.0.1.0.64".into(), u1, u2, width }
}

/// `search.md` §3.4's ONE LANDING RULE: CARRIED where the pairs carry the
/// whole span onto one contiguous head span in order; PARTIAL where part;
/// ABSENT where none; the landing at the pair covering the span's FIRST
/// BYTE — of several, the first in the head's order — or, where that byte
/// is cut, at the first pair in the head's order.
#[test]
fn the_jump_lands_carried_partial_absent_at_the_first_bytes_pair_or_the_heads_first() {
    let span = Span { start: 10, width: 6 };
    assert_eq!(land(span, &[pair(1, 101, 20)]), Landing::Carried { at: 110 }, "one pair covering the span");
    assert_eq!(land(span, &[pair(8, 58, 4), pair(12, 62, 10)]), Landing::Carried { at: 60 }, "two pairs, contiguous in the head and in order");
    assert_eq!(land(span, &[pair(8, 58, 4), pair(12, 90, 10)]), Landing::Partial { at: 60 }, "two pairs, not contiguous in the head");
    assert_eq!(land(span, &[pair(8, 58, 4), pair(13, 63, 10)]), Landing::Partial { at: 60 }, "a byte cut from the head");
    assert_eq!(land(span, &[pair(12, 62, 10)]), Landing::Partial { at: 62 }, "the first byte cut: the first pair in the head's order");
    assert_eq!(land(span, &[pair(12, 900, 10), pair(13, 62, 10)]), Landing::Partial { at: 62 });
    assert_eq!(land(span, &[pair(10, 500, 6), pair(10, 40, 6)]), Landing::Carried { at: 40 }, "a passage the head holds twice: the first in the head's order");
    assert_eq!(land(span, &[pair(20, 1, 5)]), Landing::Absent);
    assert_eq!(land(span, &[]), Landing::Absent);
}

/// §3.4: the three budget refusals — "the LEAP lands on the hit's own span
/// at the PINNED MEMBER … with no read"; a `compare` answer decodes to the
/// rule; another rejection is the caller's to face.
#[test]
fn the_three_budget_refusals_land_pinned_and_a_compare_answer_lands_by_the_rule() {
    let span = Span { start: 3, width: 2 };
    for code in ["too_many_blocks", "too_many_pairs", "image_too_large"] {
        let refusal = json!({"resp": "rejected", "code": code, "disposition": "permanent", "op": "compare"});
        assert_eq!(landing_of(&refusal, span), Some(Landing::Pinned), "{code}");
    }
    let withheld = json!({"resp": "rejected", "code": "withheld", "disposition": "reorder", "op": "compare"});
    assert_eq!(landing_of(&withheld, span), None, "the departure face is the page's");
    let answer = json!({"as_of": 9, "resp": "compare", "pairs": [{"d1": "1.0.1.0.1", "d2": "1.0.1.0.64", "u1": {"ordinal": "1", "subspace": "1"}, "u2": {"ordinal": "3", "subspace": "1"}, "width": "5"}]});
    assert_eq!(landing_of(&answer, span), Some(Landing::Carried { at: 5 }));
}

/// §3.4 over a report the board answers in pages: the jump's read follows
/// the pages to the whole report and lands as over one answer — CARRIED
/// where the pages together carry the span whole though no one page does,
/// the frames it sent the first and its continuation, both operands as
/// first sent. A short page alone is no report and lands nothing (the
/// mutant that takes a first page for the report lands PARTIAL here); a
/// budget refusal met on a later page lands PINNED as on a first.
#[test]
fn the_jump_lands_over_a_report_read_in_pages_as_over_one_answer() {
    let span = Span { start: 10, width: 6 };
    let wire = |u1: u64, u2: u64, width: u64| json!({"d1": "1.0.1.0.1.1", "d2": "1.0.1.0.1.2", "u1": {"ordinal": u1.to_string(), "subspace": "1"}, "u2": {"ordinal": u2.to_string(), "subspace": "1"}, "width": width.to_string()});
    let go_on = |at: u64, surface: &str| json!({"arranged_at": 7, "at": at.to_string(), "surface": surface});
    let page = json!({"resp": "compare_page", "as_of": 9, "pairs": [wire(8, 58, 4)], "next": {"rho1": go_on(1, "1.0.1.0.1.1"), "rho2": go_on(4_097, "1.0.1.0.1.2")}});
    let last = json!({"resp": "compare", "as_of": 9, "pairs": [wire(12, 62, 10)]});
    let whole = json!({"resp": "compare", "as_of": 9, "pairs": [wire(8, 58, 4), wire(12, 62, 10)]});
    assert_eq!(landing_of(&whole, span), Some(Landing::Carried { at: 60 }), "one answer holding both pairs");
    assert_eq!(landing_of(&page, span), None, "a short page is no report");
    assert_eq!(land(span, &[pair(8, 58, 4)]), Landing::Partial { at: 60 }, "what the first page alone would land");

    let first = crate::board::frames::compare(&[crate::board::frames::region("1.0.1.0.1.1", 8, 14)], &[crate::board::frames::region("1.0.1.0.1.2", 1, 9_000)]);
    let mut sent: Vec<Value> = Vec::new();
    let landing = landed(&first, span, |frame, at| {
        assert_eq!(at, None, "read at the head");
        sent.push(frame.clone());
        Ok::<_, ()>(if frame["cur"].is_null() { page.clone() } else { last.clone() })
    });
    assert_eq!(landing, Ok(Some(Landing::Carried { at: 60 })), "the pages' pairs together carry the span");
    assert_eq!(sent.len(), 2, "a frame a page");
    assert_eq!((&sent[1]["cur"], &sent[1]["rho1"], &sent[1]["rho2"]), (&page["next"], &first["rho1"], &first["rho2"]), "the go-on whole, both operands as first sent");

    // Within one page: one frame, the landing of its answer.
    let mut frames_sent = 0;
    let landing = landed(&first, span, |_, _| {
        frames_sent += 1;
        Ok::<_, ()>(whole.clone())
    });
    assert_eq!((landing, frames_sent), (Ok(Some(Landing::Carried { at: 60 })), 1));
    // The pair budget's refusal on a later page: pinned, as on a first.
    let refusal = json!({"resp": "rejected", "code": "too_many_pairs", "disposition": "permanent", "op": "compare"});
    let landing = landed(&first, span, |frame, _| Ok::<_, ()>(if frame["cur"].is_null() { page.clone() } else { refusal.clone() }));
    assert_eq!(landing, Ok(Some(Landing::Pinned)));
}

// ── THE DOCUMENT INDEX ───────────────────────────────────────────────────

/// `client.md` §4e.2: the document index's "addresses, first lines, counts
/// per account", one JSON line per document (P39's file per part), round
/// tripped; the exact matches by address and by label.
#[test]
fn the_document_index_round_trips_counts_per_account_and_matches_exactly() {
    let mut places = Places::new();
    places.record(addr("1.0.1.0.64"), PlaceRecord { kind: Kind::Edition, member: Some(addr("1.0.1.0.64.3")), label: Some("A first line".into()) });
    places.record(addr("1.0.1.0.65"), PlaceRecord { kind: Kind::Draft, member: None, label: None });
    places.record(addr("1.0.2.0.1"), PlaceRecord { kind: Kind::Edition, member: None, label: Some("1.0.1.0.64".into()) });
    let bytes = places.encode();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert_eq!(text.lines().next().unwrap(), r#"{"doc":"1.0.1.0.64","kind":"edition","label":"A first line","member":"1.0.1.0.64.3"}"#);
    assert_eq!(Places::decode(&bytes).unwrap(), places);
    assert_eq!(places.counts(), BTreeMap::from([(addr("1.0.1"), 2), (addr("1.0.2"), 1)]));
    assert_eq!(places.matching("A first line").iter().map(ToString::to_string).collect::<Vec<_>>(), ["1.0.1.0.64"]);
    assert_eq!(places.matching(" 1.0.1.0.64 ").iter().map(ToString::to_string).collect::<Vec<_>>(), ["1.0.1.0.64", "1.0.2.0.1"], "the address exact, and a label spelling it");
    assert!(places.matching("first").is_empty(), "exact, never a substring");
    assert!(Places::decode(b"{\"doc\":7}\n").is_err());
    let unit = skep_search::Unit::new(skep_search::UnitKey::new(addr("1.0.1.0.71")), None, Kind::Edition, Class::Guest, 1, vec![skep_search::Item::Text { start: 1, bytes: b"  the first line \nthe second".to_vec() }]).unwrap();
    assert_eq!(Places::first_line(&unit).as_deref(), Some("the first line"));
}

// ── THE TWELVE ARMS, THE REST ───────────────────────────────────────────────

/// §4b.2's `widening {range}` — "R90's fetch running" — observed from the
/// search thread while the feed thread's widening fetches: the scripted
/// board holds the drafts page until the state has been read.
#[test]
fn widening_is_the_state_while_a_ranges_fetch_runs() {
    use std::sync::mpsc;
    let mut w = World::claimed();
    w.draft("1.0.1.2.0.1", b"a draft");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let (hold_tx, hold_rx) = mpsc::channel::<()>();
    let (seen_tx, seen_rx) = mpsc::channel::<()>();
    // The holding dialer: the first drafts page waits for the main thread.
    struct Holding {
        inner: Arc<Scripted>,
        hold: Mutex<Option<mpsc::Receiver<()>>>,
        seen: mpsc::Sender<()>,
    }
    impl Dialer for Holding {
        fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
            if req.path.contains("drafts=true") {
                if let Some(rx) = self.hold.lock().unwrap().take() {
                    let _ = self.seen.send(());
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
            }
            self.inner.exchange(origin, req)
        }
        fn stream(&self, _: &Origin, _: &RequestHead, _: &mut dyn std::io::Read, _: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
            unreachable!()
        }
    }
    let holding = Board::new(Origin::parse("http://127.0.0.1:8642").unwrap(), Holding { inner: dialer.clone(), hold: Mutex::new(Some(hold_rx)), seen: seen_tx });
    let consumer_two = Consumer::open(&holding, SearchDir::new(tempfile::tempdir().unwrap().path())).unwrap();
    consumer_two.poll().unwrap();
    drop(consumer);
    let tok = token();
    std::thread::scope(|s| {
        s.spawn(|| consumer_two.widen(session(&tok)).unwrap());
        seen_rx.recv_timeout(Duration::from_secs(10)).expect("the fetch began");
        assert_eq!(consumer_two.state(Who::Session(session(&tok))), State::Widening { range: Range::Under(addr(SUB_ACCOUNT)) });
        assert!(matches!(consumer_two.state(Who::Guest), State::Complete { .. }), "`widening` reaches no face without that principal's session");
        hold_tx.send(()).unwrap();
    });
    assert!(matches!(consumer_two.state(Who::Session(session(&tok))), State::Complete { .. }));
}

/// §4b.2's `at_the_floor {floor}`: "the index BEGAN at a reclaim floor above
/// the board's first entry … so its completeness is the floor's".
#[test]
fn an_index_begun_at_a_reclaim_floor_says_so() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "below");
    w.publish("1.0.1.0.65", "above");
    w.floor = Some(w.position - 1);
    let floor = w.floor.unwrap();
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    assert_eq!(consumer.state(Who::Guest), State::AtTheFloor { floor });
    assert_eq!(hits(&consumer, Who::Guest, "above"), ["1.0.1.0.65"]);
    assert!(hits(&consumer, Who::Guest, "below").is_empty(), "a document with no feed entry above the floor never enters an index begun after it");
}

/// The state's composition order (CLIENT-1842), each arm ahead of the next:
/// `newer_skep`, `older_board`, `building`, `widening`, `past_the_ceiling`,
/// `refused_for_size`, `unplaced`, `resumed_from_the_floor`, `at_the_floor`,
/// `complete`. `none` is no part's, and `busy` is composed by none.
///
/// Each arm's own fact is laid over the one below it, so every arm is met
/// where it holds alone, with the arm after it, and with every arm after it.
#[test]
fn the_composition_names_each_arm_in_its_order() {
    let held = ChainAt { position: 12, chain: Chain::from_bytes([3; 32]) };
    let arms = [
        State::NewerSkep { v: Newer::Version { v: 3 } },
        State::OlderBoard,
        State::Building { position: 7, units: 4, lost: None, aside: false },
        State::Widening { range: Range::Board },
        State::PastTheCeiling { held: 4, seen: 1, limit: CEILING_BYTES },
        State::RefusedForSize { count: 1 },
        State::Unplaced { range: Range::Board, count: 2 },
        State::ResumedFromTheFloor { floor: 30, held },
        State::AtTheFloor { floor: 30 },
    ];
    // The state of an index over which the facts of the arms at `on` hold.
    let state = |on: &[usize]| {
        let is = |arm: usize| on.contains(&arm);
        let refusals = if is(5) { vec![Refusal { doc: addr(DOC1), reason: "too_many_items".into() }] } else { Vec::new() };
        let header = Header {
            board: Chain::from_bytes([1; 32]),
            floor: is(8).then_some(30),
            ranges: vec![RangeRecord { under: None, held: ChainAt { position: 40, chain: Chain::from_bytes([2; 32]) }, refusals, bare_rows: if is(6) { 2 } else { 0 }, grant: None }],
            head: None,
        };
        let facts = Facts {
            stats: Stats { units: 4, terms: 0, postings: 0, bytes: 0, tombstones: 0, dead_postings: 0, ceiling: CEILING_BYTES, seen: u64::from(is(4)) },
            header: &header,
            older_board: is(1),
            building: is(2).then_some(7),
            widening: is(3).then_some(Range::Board),
            resumed: is(7).then_some((30, held)),
            lost: None,
            aside: false,
        };
        let faced = is(0).then_some(Part::Faced(Newer::Version { v: 3 }));
        State::compose(&std::iter::once(Part::Index(facts)).chain(faced).collect::<Vec<_>>())
    };
    assert_eq!(State::compose(&[]), State::None);
    assert_eq!(state(&[]), State::Complete { as_of: 40, floor: None });
    for (at, arm) in arms.iter().enumerate() {
        assert_eq!(state(&[at]), *arm, "alone");
        assert_eq!(state(&[at, at + 1]), *arm, "ahead of the arm after it");
        assert_eq!(state(&(at..arms.len()).collect::<Vec<_>>()), *arm, "ahead of every arm after it");
    }
    assert_ne!(State::Busy, State::None, "busy is the lock's, composed by no part");
}

/// The documents refused for their size are counted by either reason, each
/// once whichever ranges record it, over both indexes of the pair; one
/// refused as withheld, or past the ceiling, is not (SEARCH-1437).
#[test]
fn the_documents_refused_for_their_size_are_counted_once_each_and_no_other_is() {
    let header = |ranges: &[&[(&str, &str)]]| Header {
        board: Chain::from_bytes([1; 32]),
        floor: None,
        ranges: ranges
            .iter()
            .map(|refusals| RangeRecord {
                under: None,
                held: ChainAt { position: 40, chain: Chain::from_bytes([2; 32]) },
                refusals: refusals.iter().map(|(doc, reason)| Refusal { doc: addr(doc), reason: reason.to_string() }).collect(),
                bare_rows: 0,
                grant: None,
            })
            .collect(),
        head: None,
    };
    let state = |headers: &[&Header]| {
        let stats = || Stats { units: 4, terms: 0, postings: 0, bytes: 0, tombstones: 0, dead_postings: 0, ceiling: CEILING_BYTES, seen: 0 };
        let part = |header| Part::Index(Facts { stats: stats(), header, older_board: false, building: None, widening: None, resumed: None, lost: None, aside: false });
        State::compose(&headers.iter().map(|header| part(header)).collect::<Vec<_>>())
    };
    let published = header(&[&[("1.0.2.0.1", "too_many_items"), ("1.0.3.0.1", "answer_too_large"), ("1.0.4.0.1", "withheld")]]);
    assert_eq!(state(&[&published]), State::RefusedForSize { count: 2 });
    let drafts = header(&[&[("1.0.1.0.65", "answer_too_large")], &[("1.0.1.0.65", "answer_too_large"), ("1.0.1.0.66", "doc_not_registered")]]);
    assert_eq!(state(&[&drafts]), State::RefusedForSize { count: 1 }, "one document under two ranges");
    assert_eq!(state(&[&published, &drafts]), State::RefusedForSize { count: 3 }, "the pair's");
    let none = header(&[&[("1.0.4.0.1", "withheld")]]);
    assert_eq!(state(&[&none]), State::Complete { as_of: 40, floor: None });
}

/// The module's bound and the `SearchDir` re-export resolve.
#[test]
fn the_search_dir_is_the_index_directory_under_the_data_directory() {
    let dir = _SearchDir::new("/tmp/data");
    assert_eq!(dir.root(), std::path::Path::new("/tmp/data/index"));
    assert_eq!(QUERY_BOUND, 1024);
    let mut buf = String::new();
    let _ = std::io::empty().read_to_string(&mut buf);
}

// ── THE BOARD's WORD BOUNDS NOTHING THE CONSUMER HOLDS ───────────────────

/// The refusals recorded beside the published index's one range, as saved.
fn published_refusals(consumer: &Consumer<'_>, world: &Arc<Mutex<World>>) -> Vec<(String, String)> {
    consumer.save().unwrap();
    let header = load_header(&board_dir(consumer.dir(), world).file(&BoardDir::published_name()), Class::Guest);
    header.ranges[0].refusals.iter().map(|r| (r.doc.to_string(), r.reason.clone())).collect()
}

/// The `retrieve_v` reads the board served naming `doc`.
fn reads_naming(dialer: &Scripted, doc: &str) -> usize {
    dialer.served.lock().unwrap().iter().filter(|s| s.line == "POST /op retrieve_v" && serde_json::from_slice::<Value>(&s.body).unwrap()["specs"][0]["doc"] == doc).count()
}

/// `search.md` §7.4: a position holds at most one byte of text, so a
/// document whose extent passes the ceiling holds more text than the index
/// admits or is that much gap — refused UNREAD, its refusal recorded beside
/// the range, where every part of it would otherwise be read to learn it —
/// and the index SAYS SO: the state is `past_the_ceiling`, the document one
/// unit `seen`, after a restart as before it.
#[test]
fn a_document_whose_extent_passes_the_ceiling_is_refused_unread() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "a short text");
    w.extents.insert("1.0.1.0.64".to_string(), CEILING_BYTES + 1);
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    assert_eq!(reads_naming(&dialer, "1.0.1.0.64"), 0, "no part read");
    assert!(hits(&consumer, Who::Guest, "short").is_empty());
    assert_eq!(published_refusals(&consumer, &world), [("1.0.1.0.64".to_string(), "unit_past_the_ceiling".to_string())]);
    assert!(matches!(consumer.state(Who::Guest), State::PastTheCeiling { seen: 1, limit: CEILING_BYTES, .. }), "{:?}", consumer.state(Who::Guest));
    consumer.close().unwrap();
    let (b, _) = board(&world);
    let reopened = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    assert!(matches!(reopened.state(Who::Guest), State::PastTheCeiling { seen: 1, .. }), "after a restart: {:?}", reopened.state(Who::Guest));
}

/// wire.md §Content values: a delivery is the span it asked, one item per
/// position and one per withheld ispan — a part that delivers more is no
/// delivery, refused and recorded, its text never held as the document's.
#[test]
fn a_delivery_past_the_width_asked_is_refused() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", &"overflowing words ".repeat(2_800));
    w.extents.insert("1.0.1.0.64".to_string(), 5);
    w.deliver_whole.insert("1.0.1.0.64".to_string());
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    assert!(hits(&consumer, Who::Guest, "overflowing").is_empty(), "the over-delivered text is never indexed");
    assert_eq!(published_refusals(&consumer, &world), [("1.0.1.0.64".to_string(), "not_a_delivery".to_string())]);
}

/// A part that delivers FEWER positions than it asked — the document shrank
/// between its extent and the part's read, a board delivering the span
/// within the extent at the part's position — is a delivery all the same:
/// the shorter text is indexed and nothing is refused.
#[test]
fn a_part_short_of_the_width_asked_is_indexed_as_delivered() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "shrunken words");
    w.extents.insert("1.0.1.0.64".to_string(), 50);
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    assert_eq!(hits(&consumer, Who::Guest, "shrunken"), ["1.0.1.0.64"]);
    assert!(published_refusals(&consumer, &world).is_empty());
}

/// The unit's resident charge counts an item as the index holds it — here a
/// withheld ispan, the slot and its origin a component at a time — and passes
/// the ceiling long before the extent would: the document is refused as
/// past the ceiling, its parts read no further than the charge allowed.
#[test]
fn a_unit_whose_items_pass_the_ceiling_is_refused_as_its_charge_grows() {
    let mut w = World::claimed();
    // Every part a withheld ispan of the width asked, its origin 60,000
    // components: each item charges ~1.9 MB, so the unit passes the ceiling
    // within fifty parts of the extent's sixty-four.
    let origin = format!("1{}", ".1".repeat(59_999));
    w.publish("1.0.1.0.64", "");
    w.extents.insert("1.0.1.0.64".to_string(), 64 * MAX_DELIVERY_ITEMS);
    w.withheld_by.insert("1.0.1.0.64".to_string(), origin);
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let parts = reads_naming(&dialer, "1.0.1.0.64");
    assert!(parts > 1 && parts < 64, "{parts} parts read");
    assert_eq!(published_refusals(&consumer, &world), [("1.0.1.0.64".to_string(), "unit_past_the_ceiling".to_string())]);
    assert!(matches!(consumer.state(Who::Guest), State::PastTheCeiling { seen: 1, .. }), "{:?}", consumer.state(Who::Guest));
}

/// The consumer's ceiling refusal is ONE unit `seen` whichever ranges record
/// it: a supplement's draft beneath the account is refused under the
/// account's range and again under its ancestor's. Once the board cuts it
/// down and the account's page reads it whole, its merge clears the refusal
/// under EVERY range — the ancestor's page, coalesced, reads it not at all —
/// and the state is `complete` again.
#[test]
fn a_ceiling_refusal_is_one_unit_whichever_ranges_record_it_and_clears_with_its_merge() {
    let mut w = World::claimed();
    w.draft("1.0.1.2.0.1", b"a vast draft");
    w.extents.insert("1.0.1.2.0.1".to_string(), CEILING_BYTES + 1);
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    let who = Who::Session(session(&tok));
    consumer.widen(session(&tok)).unwrap();
    assert!(matches!(consumer.state(who), State::PastTheCeiling { seen: 1, limit: CEILING_BYTES, .. }), "{:?}", consumer.state(who));
    let path = board_dir(consumer.dir(), &world).file(&BoardDir::supplement_name(7));
    let recorded = |consumer: &Consumer<'_>| {
        consumer.save().unwrap();
        load_header(&path, Class::Principal(7)).ranges.iter().filter(|r| r.refusals.iter().any(|f| f.reason == "unit_past_the_ceiling")).count()
    };
    assert_eq!(recorded(&consumer), 2, "recorded under the account's range and its ancestor's");
    {
        let mut w = world.lock().unwrap();
        w.extents.clear();
        w.draft("1.0.1.2.0.1", b"a draft cut down");
    }
    consumer.poll().unwrap();
    assert_eq!(hits(&consumer, who, "cut"), ["1.0.1.2.0.1"]);
    assert_eq!(recorded(&consumer), 0, "cleared under every range");
    assert!(matches!(consumer.state(who), State::Complete { .. }), "{:?}", consumer.state(who));
}

/// Each document a page names LANDS as its read returns: a read that fails
/// at the transport keeps what the reads before it landed, while the
/// cursor and `held` still wait for the whole page.
#[test]
fn a_page_lands_each_document_before_reading_the_next() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "landed first");
    w.publish("1.0.1.0.65", "never reached");
    w.transport_fail.insert("1.0.1.0.65".to_string());
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    let err = consumer.poll().expect_err("the transport broke");
    assert_eq!(err.exit_code(), 4, "{err}");
    assert_eq!(hits(&consumer, Who::Guest, "landed"), ["1.0.1.0.64"]);
    assert!(matches!(consumer.state(Who::Guest), State::Building { .. }), "the page is not whole: {:?}", consumer.state(Who::Guest));
}

/// A board's refusal is recorded under the wire's word only where it is
/// one — every save writes it and every restart reads it — and under
/// `unrecognized_refusal` where the board spelled its own.
#[test]
fn a_refusal_off_the_wires_spelling_is_recorded_as_unrecognized() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "refused at length");
    w.publish("1.0.1.0.65", "refused by a word");
    w.docs.get_mut("1.0.1.0.64").unwrap().refuse = Some(Box::leak("x".repeat(64 * 1024).into_boxed_str()));
    w.docs.get_mut("1.0.1.0.65").unwrap().refuse = Some("withheld");
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    assert_eq!(
        published_refusals(&consumer, &world),
        [("1.0.1.0.64".to_string(), "unrecognized_refusal".to_string()), ("1.0.1.0.65".to_string(), "withheld".to_string())]
    );
}

/// `search.md` §2.4's head read: the head of a trunk whose publishes lie
/// below what the feed holds is one `doc_metadata` of the document, whose
/// `head` the board answers — one request for a trunk of one member, of a
/// hundred and of 4,097, where a reader that probes the trunk's members
/// sends more with every doubling.
#[test]
fn a_trunks_head_is_one_read_whatever_its_members() {
    for members in [1u32, 100, 4_097] {
        let mut w = World::claimed();
        for k in 1..=members {
            w.registered.insert(format!("1.0.1.0.66.{k}"));
        }
        w.docs.insert(format!("1.0.1.0.66.{members}"), Doc { text: b"the newest edition".to_vec(), refuse: None });
        w.publish("1.0.1.0.66", "the bare address floats");
        let world = shared(w);
        let (b, dialer) = board(&world);
        let tmp = tempfile::tempdir().unwrap();
        let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
        consumer.poll().unwrap();
        let answer = consumer.search(Who::Guest, "newest", &SearchOpts::default()).unwrap();
        let head = format!("1.0.1.0.66.{members}");
        let asked: Vec<Value> = dialer.served.lock().unwrap().iter().filter(|s| s.line == "POST /op doc_metadata").map(|s| serde_json::from_slice::<Value>(&s.body).unwrap()["docs"].clone()).filter(|docs| docs[0].as_str().unwrap().starts_with("1.0.1.0.66")).collect();
        println!("G-MEASURE the head of a trunk of {members} members: {} requests", asked.len());
        assert_eq!(answer.hits[0].member.as_ref().map(ToString::to_string).as_deref(), Some(head.as_str()), "{members} members");
        assert_eq!(asked, [json!(["1.0.1.0.66"])], "{members} members: one read, of the document");
    }
}

/// A session's account is `principal_prefix`'s answer: one deeper than the
/// namespace delegates is the board's fault, refused before anything is read
/// or mounted, its ancestors never made ranges.
#[test]
fn a_session_account_deeper_than_the_namespace_widens_nothing() {
    let world = shared(World::claimed());
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    dialer.clear();
    let tok = token();
    let deep = format!("1.0.1{}", ".1".repeat(100));
    let halt = consumer.widen(SessionRef { token: &tok, principal: 7, account: &deep }).expect_err("too deep");
    assert_eq!(halt.exit_code(), 3);
    assert!(dialer.lines().is_empty(), "{:?}", dialer.lines());
    assert!(!consumer.mounted(7));
}

/// The orphan test walks only an account within the namespace's depth: a
/// supplement whose principal the board now names past it is no orphan the
/// shell offers to forget — the board's fault, never the person's — and no
/// `key_set` is read for it; the same supplement at its own account is one.
#[test]
fn the_orphan_test_offers_no_forget_on_an_account_named_past_the_depth() {
    let mut w = World::claimed();
    w.principals.insert(7, SUB_ACCOUNT.to_string());
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    consumer.narrow(7).unwrap();
    assert_eq!(consumer.orphans(&[]).unwrap().iter().map(|o| o.principal).collect::<Vec<_>>(), [7], "keyless at its own account");
    world.lock().unwrap().principals.insert(7, format!("1.0.1{}", ".1".repeat(100)));
    dialer.clear();
    assert!(consumer.orphans(&[]).unwrap().is_empty());
    assert_eq!(dialer.reads_of("key_set"), 0, "{:?}", dialer.lines());
}

// ── THE FEED's PAGES MOVE THE DRAIN ON ───────────────────────────────────

/// wire.md §The change feed, Paging: a page that moves nothing — empty,
/// its `last` the `since` asked, `more` true — is no answer the wire
/// gives; the poll fails on it at once, never asking again for ever.
#[test]
fn a_feed_page_that_moves_nothing_fails_the_poll() {
    let mut w = World::claimed();
    w.stale = true;
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    let err = consumer.poll().expect_err("a page that moves nothing");
    assert_eq!(err.exit_code(), 4, "{err}");
    assert_eq!(world.lock().unwrap().changes_asked, 1);
}

/// `search.md` §5.1: a second `history_reclaimed` within one range's drain
/// — the board reclaiming while the drain runs — ends that range's drain at
/// the floor it named, `held` there and never the `/health` pair, and the
/// next poll drains on from it.
#[test]
fn a_second_floor_within_one_drain_ends_the_range_there() {
    let mut w = World::claimed();
    w.publish("1.0.1.0.64", "beyond the second floor");
    w.reclaim.extend([5, 9]);
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    assert_eq!(world.lock().unwrap().changes_asked, 2, "two floors, then the range ended");
    consumer.save().unwrap();
    let header = load_header(&board_dir(consumer.dir(), &world).file(&BoardDir::published_name()), Class::Guest);
    assert_eq!(header.ranges[0].held.position, 9, "held at the second floor");
    dialer.clear();
    consumer.poll().unwrap();
    let pages: Vec<String> = dialer.lines().into_iter().filter(|l| l.starts_with("GET /changes?")).collect();
    assert!(pages[0].starts_with("GET /changes?since=9"), "{pages:?}");
    assert_eq!(hits(&consumer, Who::Guest, "beyond"), ["1.0.1.0.64"]);
    assert_eq!(consumer.state(Who::Guest), State::AtTheFloor { floor: 9 }, "complete from the floor the drain ended at");
}

// ── THE COMMIT STREAM ────────────────────────────────────────────────────

/// One chunk a scripted stream body answers: bytes, or a read's error.
type Chunk = Result<Vec<u8>, io::ErrorKind>;

/// A stream body answering its chunks in turn, then the close.
struct Chunks(VecDeque<Chunk>);

impl Read for Chunks {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.pop_front() {
            None => Ok(0),
            Some(Err(kind)) => Err(kind.into()),
            Some(Ok(mut bytes)) => {
                let n = bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                if n < bytes.len() {
                    self.0.push_front(Ok(bytes.split_off(n)));
                }
                Ok(n)
            }
        }
    }
}

/// A body counting the bytes read off it.
struct Counted {
    inner: Box<dyn Read + Send>,
    taken: Arc<AtomicU64>,
}

impl Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.taken.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }
}

/// A dialer whose `/events` answers come off a queue — a body, or the
/// connect's refusal — each `stream` call counted.
struct Streams {
    bodies: Mutex<VecDeque<Result<Box<dyn Read + Send>, DialError>>>,
    dialed: AtomicUsize,
}

impl Streams {
    fn board(bodies: Vec<Result<Box<dyn Read + Send>, DialError>>) -> (Board, Arc<Streams>) {
        let streams = Arc::new(Streams { bodies: Mutex::new(bodies.into()), dialed: AtomicUsize::new(0) });
        (Board::new(Origin::parse("http://127.0.0.1:8642").unwrap(), streams.clone()), streams)
    }
}

impl Dialer for Streams {
    fn exchange(&self, _: &Origin, req: &Request) -> Result<Response, DialError> {
        panic!("the stream sends no {} {}", req.method.as_str(), req.path)
    }

    fn stream(&self, _: &Origin, head: &RequestHead, _: &mut dyn std::io::Read, _: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        assert_eq!(head.path, "/events");
        self.dialed.fetch_add(1, Ordering::SeqCst);
        let body = self.bodies.lock().unwrap().pop_front().unwrap_or_else(|| Err(DialError::Connect("no stream left".into())))?;
        Ok(StreamedResponse { status: 200, headers: Headers::default(), body })
    }
}

fn commit(position: u64) -> Chunk {
    Ok(format!("event: commit\ndata: {{\"log_position\":{position}}}\n\n").into_bytes())
}

/// wire.md §The commit stream: an event is its position alone, so a line
/// past `EVENT_LINE_BOUND` ends the stream as a close does — read no
/// further than the bound, never to the end of a board's sixty-four
/// megabytes — and the stream dialed again answers its event.
#[test]
fn an_events_line_past_its_bound_ends_the_stream_unread() {
    let taken = Arc::new(AtomicU64::new(0));
    let flood: Box<dyn Read + Send> = Box::new(Counted { inner: Box::new(io::repeat(b'a').take(64 << 20)), taken: taken.clone() });
    let calm: Box<dyn Read + Send> = Box::new(Chunks(VecDeque::from([commit(7)])));
    let (b, _) = Streams::board(vec![Ok(flood), Ok(calm)]);
    let mut stream = events(&b);
    assert_eq!(stream.next().map(|r| r.unwrap()), Some(7));
    assert!(taken.load(Ordering::SeqCst) <= 2 * EVENT_LINE_BOUND, "{} bytes taken", taken.load(Ordering::SeqCst));
}

/// A read that times out is silence on a live stream, which the stream
/// survives — the line it was part-way through kept whole across it — and
/// never a reconnect short of the silence bound.
#[test]
fn a_read_that_times_out_is_silence_and_the_stream_survives_it() {
    let chunks = VecDeque::from([Ok(b"event: com".to_vec()), Err(io::ErrorKind::WouldBlock), Ok(b"mit\ndata: {\"log_position\":9}\n\n".to_vec())]);
    let slow: Box<dyn Read + Send> = Box::new(Chunks(chunks));
    let (b, streams) = Streams::board(vec![Ok(slow)]);
    let mut stream = events(&b);
    assert_eq!(stream.next().map(|r| r.unwrap()), Some(9));
    assert_eq!(streams.dialed.load(Ordering::SeqCst), 1, "one stream, never dialed again");
}

/// A board that refuses the stream is dialed again no sooner than the
/// reconnect wait: three attempts take two waits, never a spin.
#[test]
fn a_refused_stream_waits_before_it_is_dialed_again() {
    let (b, streams) = Streams::board(Vec::new());
    let mut stream = events(&b);
    let began = Instant::now();
    for _ in 0..3 {
        assert!(matches!(stream.next(), Some(Err(_))));
    }
    assert!(began.elapsed() >= Duration::from_millis(500), "three attempts in {:?}", began.elapsed());
    assert_eq!(streams.dialed.load(Ordering::SeqCst), 3);
}

// ── THE JUMP AT THE TOP OF THE ORDINALS ──────────────────────────────────

/// The landing rule's ordinals are the board's word: at the top of the
/// range every sum saturates rather than wrap or panic, and a hostile
/// answer lands at the range's edge.
#[test]
fn the_jump_lands_at_the_top_of_the_ordinals_without_wrapping() {
    assert_eq!(land(Span { start: u64::MAX - 1, width: 1 }, &[pair(u64::MAX - 1, u64::MAX, u64::MAX)]), Landing::Carried { at: u64::MAX });
    assert_eq!(land(Span { start: 10, width: 6 }, &[pair(0, u64::MAX, 20)]), Landing::Carried { at: u64::MAX });
    assert_eq!(land(Span { start: 10, width: 6 }, &[pair(8, u64::MAX - 1, 4), pair(12, u64::MAX, 10)]), Landing::Carried { at: u64::MAX });
}

// ── VALUES AND ANSWERS TOO LARGE ─────────────────────────────────────────

/// The content reads the board served: the document each names, where it
/// began and its width, and the longest value it wanted.
fn content_reads(dialer: &Scripted) -> Vec<(String, u64, u64, Option<u64>)> {
    let served = dialer.served.lock().unwrap();
    let frames = served.iter().filter(|s| s.line == "POST /op retrieve_v").map(|s| serde_json::from_slice::<Value>(&s.body).unwrap());
    frames
        .map(|frame| {
            let spec = &frame["specs"][0];
            let number = |v: &Value, prefix: &str| v.as_str().unwrap().strip_prefix(prefix).unwrap().parse().unwrap();
            (spec["doc"].as_str().unwrap().to_string(), number(&spec["span"]["start"], "1."), number(&spec["span"]["width"], "0."), frame["longest_value"].as_u64())
        })
        .collect()
}

/// EVERY READ OF A DOCUMENT'S CONTENT ASKS FOR NO WHOLE VALUE'S BYTES
/// (CLIENT-2864): a small document's one read, a long one's parts, a recorded
/// refusal's retry and the refresh's reads, the head document's own among
/// them, which the index holds as any other. The two reads of a head record
/// for its words name no longest value: the poll's, of a head the feed names,
/// and the resume's, of the one the file saved.
#[test]
fn every_content_read_asks_for_no_whole_values_bytes_and_a_head_records_read_does_not() {
    let long = "1.0.3.0.1";
    let mut w = World::claimed();
    w.publish("1.0.2.0.1", "a small one");
    w.publish(long, &"x".repeat(MAX_DELIVERY_ITEMS as usize + 1));
    w.draft("1.0.1.2.0.1", b"a draft withheld at first");
    w.docs.get_mut("1.0.1.2.0.1").unwrap().refuse = Some("withheld");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    let tok = token();
    let marked = |what: &str, expected: &[(&str, u64, u64)]| {
        let (documents, records): (Vec<_>, Vec<_>) = content_reads(&dialer).into_iter().partition(|(.., longest)| longest.is_some());
        dialer.clear();
        assert!(records.iter().all(|(doc, from, width, _)| (doc.as_str(), *from, *width) == (HEAD_MEMBER_1, 1, 1)), "{what}: a head record's words alone: {records:?}");
        let expected: Vec<_> = expected.iter().map(|&(doc, from, width)| (doc.to_string(), from, width, Some(0))).collect();
        assert_eq!(documents, expected, "{what}");
        records.len()
    };
    dialer.clear();
    consumer.poll().unwrap();
    let parts = [("1.0.2.0.1", 1, 11), (long, 1, MAX_DELIVERY_ITEMS), (long, MAX_DELIVERY_ITEMS + 1, 1), (HEAD_MEMBER_1, 1, 1)];
    let records = marked("the first build", &parts);
    assert_eq!(records, 1, "and the head record the feed named");
    consumer.widen(session(&tok)).unwrap();
    world.lock().unwrap().docs.get_mut("1.0.1.2.0.1").unwrap().refuse = None;
    dialer.clear();
    consumer.widen(session(&tok)).unwrap();
    marked("a refusal's retry", &[("1.0.1.2.0.1", 1, 25)]);
    consumer.reindex(Who::Guest).unwrap();
    marked("the refresh", &parts);
    consumer.close().unwrap();
    world.lock().unwrap().floor = Some(30);
    dialer.clear();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    assert_eq!(marked("the resume over a reclaimed history", &[]), 1, "the saved head record re-read");
    drop(consumer);
}

/// A value given by its length is the gap a composite value is, at its one
/// position: the words on both sides are found at their own positions, the
/// value's own are not, and the index calls itself complete.
#[test]
fn a_value_given_by_its_length_is_indexed_around() {
    let mut w = World::claimed();
    w.publish("1.0.2.0.1", "before # after");
    w.composites.insert("1.0.2.0.1".to_string(), BTreeSet::from([8]));
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    for (word, start) in [("before", 1), ("after", 10)] {
        let answer = consumer.search(Who::Guest, word, &SearchOpts::default()).unwrap();
        assert_eq!(answer.hits.iter().map(|hit| (hit.doc.to_string(), hit.span.start)).collect::<Vec<_>>(), [("1.0.2.0.1".to_string(), start)], "{word}");
    }
    assert!(hits(&consumer, Who::Guest, "composite").is_empty(), "the value's bytes were not asked");
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }));
}

/// A DOCUMENT WHOSE READ IS REFUSED FOR ITS SIZE IS READ IN SMALLER PARTS AND
/// FOUND (CLIENT-1754, SEARCH-1089): the board lets by a few positions, and
/// says so, says nothing, or answers past the client's cap. A word in the
/// last part is found, and so is one a part's edge falls inside, so the parts
/// are joined into one text; the parts asked are what fits, else halves.
#[test]
fn a_document_refused_for_its_size_is_read_in_smaller_parts_and_found() {
    for past in [Past::Fits, Past::NoCount, Past::TooLong] {
        let mut w = World::claimed();
        w.publish("1.0.2.0.1", "alpha bravo charlie");
        w.most.insert("1.0.2.0.1".to_string(), (8, past));
        w.publish("1.0.3.0.1", "delta");
        let world = shared(w);
        let (b, dialer) = board(&world);
        let tmp = tempfile::tempdir().unwrap();
        let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
        consumer.poll().unwrap();
        for word in ["alpha", "bravo", "charlie", "bravo charlie"] {
            assert_eq!(hits(&consumer, Who::Guest, word), ["1.0.2.0.1"], "{past:?}: {word}");
        }
        assert_eq!(hits(&consumer, Who::Guest, "delta"), ["1.0.3.0.1"], "{past:?}");
        assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }), "{past:?}: {:?}", consumer.state(Who::Guest));
        let asked: Vec<_> = content_reads(&dialer).into_iter().filter(|(doc, ..)| doc == "1.0.2.0.1").map(|(_, from, width, _)| (from, width)).collect();
        match past {
            Past::Fits => assert_eq!(asked, [(1, 19), (1, 8), (9, 11), (9, 8), (17, 3)]),
            Past::NoCount | Past::TooLong => assert_eq!(asked, [(1, 19), (1, 9), (1, 4), (5, 5), (10, 10), (10, 5), (15, 5)]),
        }
    }
}

/// AN ANSWER TOO LONG, AND A REFUSAL FOR SIZE AT ONE POSITION, ARE KEPT AS
/// THE DOCUMENT'S REFUSAL AND THE POLL GOES ON (CLIENT-1757, CLIENT-1758,
/// SEARCH-1070): the document behind it on the page is found, the range's
/// position moves, and the index says how many it could not read, never that
/// it is complete; once the document is read it is complete again. A
/// connection broken at the same place still ends the poll and holds the
/// range (the mutant that hands the long answer up stops search for every
/// document behind it, at every poll).
#[test]
fn a_document_too_large_at_one_position_is_kept_as_a_refusal_and_the_poll_goes_on() {
    for (past, reason) in [(Past::TooLong, "answer_too_large"), (Past::Fits, "too_many_items"), (Past::NoCount, "too_many_items")] {
        let mut w = World::claimed();
        w.publish("1.0.2.0.1", "stone");
        w.most.insert("1.0.2.0.1".to_string(), (0, past));
        w.publish("1.0.3.0.1", "river");
        w.transport_fail.insert("1.0.2.0.1".to_string());
        let world = shared(w);
        let (b, _) = board(&world);
        let tmp = tempfile::tempdir().unwrap();
        let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
        let held = |consumer: &Consumer<'_>| {
            consumer.save().unwrap();
            load_header(&board_dir(consumer.dir(), &world).file(&BoardDir::published_name()), Class::Guest).ranges[0].held.position
        };
        assert!(consumer.poll().is_err(), "a broken connection ends the poll");
        assert_eq!((held(&consumer), hits(&consumer, Who::Guest, "river").len()), (0, 0), "and holds the range");

        world.lock().unwrap().transport_fail.clear();
        let poll = consumer.poll().unwrap_or_else(|halt| panic!("{reason}: the poll goes on: {halt}"));
        assert_eq!(poll.documents, 4, "{reason}: every document of the page was asked, doc 1 and the head's among them");
        assert_eq!(hits(&consumer, Who::Guest, "river"), ["1.0.3.0.1"], "{reason}: the document behind it is found");
        assert_eq!(held(&consumer), world.lock().unwrap().position, "{reason}: the range moves");
        assert_eq!(published_refusals(&consumer, &world), [("1.0.2.0.1".to_string(), reason.to_string())]);
        assert_eq!(consumer.state(Who::Guest), State::RefusedForSize { count: 1 }, "{reason}");

        // The refresh is the act, and a document the board then answers is
        // read, and counted no more.
        consumer.reindex(Who::Guest).unwrap();
        assert_eq!(consumer.state(Who::Guest), State::RefusedForSize { count: 1 }, "{reason}: refused again");
        world.lock().unwrap().most.clear();
        consumer.reindex(Who::Guest).unwrap();
        assert_eq!(hits(&consumer, Who::Guest, "stone"), ["1.0.2.0.1"], "{reason}");
        assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }), "{reason}: {:?}", consumer.state(Who::Guest));
    }
}

/// THE NEWEST REASON OF A DOCUMENT STANDS (SEARCH-1437), by the poll that
/// reads its next change and by the refresh: first withheld and then refused
/// for its size it is counted, and the other way it is not. A draft two
/// ranges record has one reason under both.
#[test]
fn a_documents_newest_refusal_is_the_one_that_stands() {
    let doc = "1.0.2.0.1";
    for by_refresh in [false, true] {
        for size_last in [false, true] {
            let what = format!("by the refresh {by_refresh}, for its size last {size_last}");
            let mut w = World::claimed();
            w.publish(doc, "stone");
            let world = shared(w);
            let refuse = |for_size: bool| {
                let mut w = world.lock().unwrap();
                w.docs.get_mut(doc).unwrap().refuse = (!for_size).then_some("withheld");
                w.most = if for_size { BTreeMap::from([(doc.to_string(), (0, Past::Fits))]) } else { BTreeMap::new() };
            };
            let (b, _) = board(&world);
            let tmp = tempfile::tempdir().unwrap();
            let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
            refuse(!size_last);
            consumer.poll().unwrap();
            let reason = |for_size: bool| if for_size { "too_many_items" } else { "withheld" };
            assert_eq!(published_refusals(&consumer, &world), [(doc.to_string(), reason(!size_last).to_string())], "{what}: the first reason");
            if by_refresh {
                refuse(size_last);
                consumer.reindex(Who::Guest).unwrap();
            } else {
                world.lock().unwrap().publish(doc, "stone and more");
                refuse(size_last);
                consumer.poll().unwrap();
            }
            assert_eq!(published_refusals(&consumer, &world), [(doc.to_string(), reason(size_last).to_string())], "{what}: the newest");
            match consumer.state(Who::Guest) {
                State::RefusedForSize { count: 1 } if size_last => {}
                State::Complete { .. } if !size_last => {}
                state => panic!("{what}: {state:?}"),
            }
        }
    }

    let mut w = World::claimed();
    w.draft("1.0.1.2.0.1", b"a draft");
    w.docs.get_mut("1.0.1.2.0.1").unwrap().refuse = Some("withheld");
    let world = shared(w);
    let (b, _) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    let tok = token();
    consumer.widen(session(&tok)).unwrap();
    let reasons = |consumer: &Consumer<'_>| {
        consumer.save().unwrap();
        let header = load_header(&board_dir(consumer.dir(), &world).file(&BoardDir::supplement_name(7)), Class::Principal(7));
        header.ranges.iter().flat_map(|range| &range.refusals).map(|refusal| refusal.reason.clone()).collect::<Vec<_>>()
    };
    assert_eq!(reasons(&consumer), ["withheld", "withheld"], "under the account's range and its ancestor's");
    {
        let mut w = world.lock().unwrap();
        w.draft("1.0.1.2.0.1", b"a longer draft");
        w.most.insert("1.0.1.2.0.1".to_string(), (0, Past::TooLong));
    }
    consumer.poll().unwrap();
    assert_eq!(reasons(&consumer), ["answer_too_large", "answer_too_large"], "one read, and both ranges say why");
    assert_eq!(consumer.state(Who::Session(session(&tok))), State::RefusedForSize { count: 1 });
}

/// A BOARD THAT DOES NOT KNOW THE INDEX'S READ IS SAID, AND THE INDEX GOES ON
/// ONCE IT DOES (CLIENT-2865, CLIENT-2867, DAEMON-1083): the frame refused as
/// one the board cannot parse is kept beside no document, a refusal already
/// recorded stands, the range is held at its last whole page, and the read is
/// asked in no other way. The state says an older board, in a first build and
/// over a finished index alike, at the poll, the widening and the refresh,
/// and until a content read is taken again.
#[test]
fn an_older_board_is_said_and_the_index_goes_on_once_the_board_knows_the_read() {
    // The first build.
    let mut w = World::claimed();
    w.publish("1.0.2.0.1", "stone");
    w.older = true;
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    for _ in 0..2 {
        dialer.clear();
        let poll = consumer.poll().expect("an older board is a state, not a failure of the poll");
        assert_eq!(poll.documents, 1, "the empty document before it alone");
        assert_eq!(consumer.state(Who::Guest), State::OlderBoard, "and never building, for good");
        assert!(content_reads(&dialer).iter().all(|(.., longest)| *longest == Some(0)), "asked in no other way: {:?}", content_reads(&dialer));
        assert_eq!(content_reads(&dialer).len(), 1, "and once a poll");
    }
    assert_eq!(published_refusals(&consumer, &world), [], "kept beside no document");
    world.lock().unwrap().older = false;
    consumer.poll().unwrap();
    assert_eq!(hits(&consumer, Who::Guest, "stone"), ["1.0.2.0.1"], "it goes on by itself, from the page it held");
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }), "{:?}", consumer.state(Who::Guest));

    // Over a finished index with a refusal standing, a draft of a session's
    // and a change the feed could not place.
    let tok = token();
    let who = Who::Session(session(&tok));
    {
        let mut w = world.lock().unwrap();
        w.publish("1.0.3.0.1", "a withheld one");
        w.docs.get_mut("1.0.3.0.1").unwrap().refuse = Some("withheld");
        w.draft("1.0.1.2.0.1", b"a draft");
        w.bare();
    }
    consumer.poll().unwrap();
    consumer.widen(session(&tok)).unwrap();
    assert_eq!(consumer.state(who), State::Unplaced { range: Range::Board, count: 1 });
    let before = published_refusals(&consumer, &world);
    assert_eq!(before, [("1.0.3.0.1".to_string(), "withheld".to_string())]);
    world.lock().unwrap().docs.get_mut("1.0.3.0.1").unwrap().refuse = None;
    world.lock().unwrap().older = true;
    consumer.reindex(who).unwrap();
    assert_eq!(consumer.state(who), State::OlderBoard, "the refresh");
    assert_eq!(published_refusals(&consumer, &world), before, "a standing refusal stands");
    assert_eq!(hits(&consumer, who, "stone"), ["1.0.2.0.1"], "and what was read is still found");
    world.lock().unwrap().draft("1.0.1.2.0.1", b"a draft changed");
    consumer.poll().unwrap();
    consumer.widen(session(&tok)).unwrap();
    assert_eq!(consumer.state(who), State::OlderBoard, "the poll and the widening");
    assert!(hits(&consumer, who, "changed").is_empty());

    world.lock().unwrap().older = false;
    consumer.poll().unwrap();
    assert_eq!(hits(&consumer, who, "changed"), ["1.0.1.2.0.1"]);
    assert_eq!(consumer.state(who), State::Unplaced { range: Range::Board, count: 1 }, "the refresh that did not run cleared no count");
    consumer.reindex(who).unwrap();
    assert!(matches!(consumer.state(who), State::Complete { .. }), "{:?}", consumer.state(who));
    assert_eq!(hits(&consumer, who, "withheld"), ["1.0.3.0.1"]);
}

/// A BOARD SEEN TO START AGAIN IS NO LONGER SAID TO BE OLDER (CLIENT-2867). A
/// refresh over a finished index meets the older board at a refusal it reads
/// again, and no range stands behind: no poll reads content, so only the
/// board's new start clears what the state says, and no content is read to
/// clear it. A board still older with a range behind is said older again by the
/// poll that follows the start.
#[test]
fn an_older_board_that_started_again_is_no_longer_said_to_be_older() {
    let mut w = World::claimed();
    w.publish("1.0.2.0.1", "stone");
    w.publish("1.0.3.0.1", "a withheld one");
    w.docs.get_mut("1.0.3.0.1").unwrap().refuse = Some("withheld");
    let world = shared(w);
    let (b, dialer) = board(&world);
    let tmp = tempfile::tempdir().unwrap();
    let consumer = Consumer::open(&b, SearchDir::new(tmp.path())).unwrap();
    consumer.poll().unwrap();
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }), "the premise: {:?}", consumer.state(Who::Guest));
    {
        let mut w = world.lock().unwrap();
        w.docs.get_mut("1.0.3.0.1").unwrap().refuse = None;
        w.older = true;
    }
    consumer.reindex(Who::Guest).unwrap();
    assert_eq!(consumer.state(Who::Guest), State::OlderBoard, "the refresh met it");
    world.lock().unwrap().older = false;
    dialer.clear();
    consumer.poll().unwrap();
    assert_eq!(consumer.state(Who::Guest), State::OlderBoard, "the premise: nothing behind, so the poll reads no content and clears nothing");
    consumer.board_started_again();
    consumer.poll().unwrap();
    assert!(matches!(consumer.state(Who::Guest), State::Complete { .. }), "{:?}", consumer.state(Who::Guest));
    assert!(content_reads(&dialer).is_empty(), "no content read: {:?}", dialer.lines());

    world.lock().unwrap().older = true;
    world.lock().unwrap().publish("1.0.4.0.1", "slate");
    consumer.board_started_again();
    consumer.poll().unwrap();
    assert_eq!(consumer.state(Who::Guest), State::OlderBoard, "still older, with a range behind");
}
