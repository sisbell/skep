//! The reader over a scripted board: a board given as data, a tree's links,
//! its files and its records, answering the reads a tree is read by as the
//! wire gives them. Nothing on it is written by the library: each test lands
//! what it needs by hand, and counts what the reader asked.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use skep_cell::Cell;

use super::find::StatementFault;
use super::*;
use crate::board::fake::{self, Fake};
use crate::board::frames::{T_AUTHOR, T_EXECUTABLE, T_PATH, T_PIECE, T_SYMLINK, T_TITLE, T_TREE_DESIGNATION};
use crate::board::TimeFrom;
use crate::dial::{Dialer, Headers, Request, RequestHead, Response, StreamedResponse, MAX_ANSWER_BYTES};
use crate::origin::Origin;
use crate::tree::home;
use crate::tree::names::Entry;
use crate::tree::source::class::Arm;

const OWNER: &str = "1.0.1";
const LISTING: &str = "1.0.1.0.1";
const TREE: &str = "1.0.1.0.9";
/// A second tree of the same account, and one of another's.
const OTHER: &str = "1.0.1.0.10";
const THEIRS: &str = "1.0.2.0.9";

// ── a board as data ───────────────────────────────────────────────────────

/// A document or a version, as `doc_metadata` tells it and `retrieve_v`
/// reads it.
#[derive(Clone)]
struct Doc {
    published: bool,
    at: Value,
    /// `placed`, `base_extent` and `stretches`, as the wire spells them.
    placed: Value,
    base_extent: Value,
    stretches: Value,
    /// Each position's value, with the document it was written in: `None` a
    /// position whose origin the reader may not read.
    arranged: Vec<(String, Option<Vec<u8>>)>,
}

/// The board: everything a tree's reader reads, and what it was asked.
#[derive(Default)]
pub(in crate::tree) struct World {
    docs: BTreeMap<String, Doc>,
    /// Each link's slots as the wire spells them, with `at`, 0 where the
    /// board gives none, and `retracted_at`; by the numbers of its address,
    /// so in address order.
    links: BTreeMap<Vec<u64>, (String, Value, u64, Value)>,
    /// A record's values, each at one position of its own words.
    words: BTreeMap<String, Vec<Vec<u8>>>,
    /// The last link of each home.
    last: BTreeMap<String, u64>,
    withheld: BTreeSet<String>,
    position: u64,
    /// The chain of the board's first head record.
    chain: Option<[u8; 32]>,
    /// The most positions a `retrieve_v` is answered for, and the most rows a
    /// page holds.
    most: Option<u64>,
    page: Option<usize>,
    /// The files kept whole, each by the permanent address of its cell.
    files: BTreeMap<String, Vec<u8>>,
    /// Items a delivery holds in the place of a value's own, each by the
    /// version and the position it stands at: `None` for one that is lacking.
    odd: BTreeMap<(String, u64), Option<Value>>,
}

/// Returns the numbers of a dotted address.
fn numbers(address: &str) -> Vec<u64> {
    address.split('.').map(|n| n.parse().unwrap()).collect()
}

/// Returns one span as the board stores it.
pub(in crate::tree) fn span(start: &str, width: u64) -> Value {
    json!({"start": start, "width": format!("{}{width}", "0.".repeat(start.split('.').count() - 1))})
}

/// Returns a stored span's two ends.
fn ends(span: &Value) -> (Vec<u64>, Vec<u64>) {
    let (start, width) = (numbers(span["start"].as_str().unwrap()), numbers(span["width"].as_str().unwrap()));
    let mut reach = start.clone();
    *reach.last_mut().unwrap() += width.last().unwrap();
    (start, reach)
}

/// Returns whether a slot of a query meets a stored one: open, or by overlap
/// of any two spans.
fn meets(asked: &Value, stored: &[Value]) -> bool {
    let Some(asked) = asked.as_array() else { return asked == "any" };
    asked.iter().any(|a| {
        let (start, reach) = ends(a);
        stored.iter().any(|s| {
            let (s_start, s_reach) = ends(s);
            start < s_reach && s_start < reach
        })
    })
}

/// Returns a link's position as an answer tells it.
fn given(at: u64) -> Value {
    if at == 0 { Value::Null } else { json!(at) }
}

pub(in crate::tree) fn rejected(op: &str, code: &str, addr: Option<&str>) -> Value {
    json!({"resp": "rejected", "op": op, "code": code, "disposition": "permanent", "site": {"addr": addr}})
}

impl World {
    // ── what a test lands ─────────────────────────────────────────────

    /// Returns a board that holds the tree, published and designated, and
    /// its owner's listing.
    pub(in crate::tree) fn new() -> World {
        let mut world = World::default();
        world.doc(LISTING, true).doc(TREE, true).designate(TREE);
        world
    }

    fn tick(&mut self) -> u64 {
        self.position += 1;
        self.position
    }

    pub(in crate::tree) fn doc(&mut self, address: &str, published: bool) -> &mut World {
        let at = self.tick();
        self.docs.insert(address.into(), Doc { published, at: json!(at), placed: Value::Null, base_extent: Value::Null, stretches: Value::Null, arranged: Vec::new() });
        self
    }

    /// Lands a version of a published document holding `text`, each byte its
    /// own, and returns its address.
    fn version(&mut self, document: &str, k: u32, text: &str) -> String {
        if !self.docs.contains_key(document) {
            self.doc(document, true);
        }
        let address = format!("{document}.{k}");
        self.doc(&address, true);
        let doc = self.docs.get_mut(&address).unwrap();
        doc.placed = json!(text.len().to_string());
        doc.arranged = text.bytes().map(|b| (document.to_string(), Some(vec![b]))).collect();
        address
    }

    fn link(&mut self, home: &str, from: Vec<Value>, to: Vec<Value>, ty: Vec<Value>) -> String {
        let last = self.last.entry(home.to_string()).or_default();
        *last += 1;
        let address = format!("{home}.0.2.{last}");
        let at = self.tick();
        self.links.insert(numbers(&address), (address.clone(), json!([from, to, ty]), at, Value::Null));
        address
    }

    pub(in crate::tree) fn typed(&mut self, home: &str, from: Vec<Value>, to: Vec<Value>, ty: &str) -> String {
        self.link(home, from, to, vec![span(ty, 1)])
    }

    fn designate(&mut self, tree: &str) -> &mut World {
        self.typed(LISTING, vec![span(LISTING, 1)], vec![span(tree, 1)], T_TREE_DESIGNATION);
        self
    }

    /// Takes back the link at `address`.
    fn retract(&mut self, address: &str) {
        let at = self.tick();
        self.links.get_mut(&numbers(address)).unwrap().3 = json!(at);
    }

    /// Lands a record whose first value is `statement`, and returns it.
    fn record(&mut self, record: &str, statement: Value) -> String {
        self.doc(record, true);
        self.words.insert(record.into(), vec![statement.to_string().into_bytes()]);
        record.to_string()
    }

    /// Writes `text` into a record's words, and returns its span.
    fn say(&mut self, record: &str, text: &str) -> Value {
        let words = self.words.entry(record.into()).or_default();
        let first = words.len() + 1;
        words.extend(text.bytes().map(|b| vec![b]));
        span(&format!("{record}.0.1.{first}"), text.len() as u64)
    }

    /// Lands a path link: `document` is called `text` in `tree`, the words in
    /// `record`.
    pub(in crate::tree) fn path(&mut self, tree: &str, record: &str, text: &str, document: &str) -> String {
        let words = self.say(record, text);
        self.typed(tree, vec![words], vec![span(document, 1)], T_PATH)
    }

    pub(in crate::tree) fn piece(&mut self, tree: &str, names: &[&str]) -> String {
        self.typed(tree, vec![], names.iter().map(|name| span(name, 1)).collect(), T_PIECE)
    }

    /// Lands a snapshot that names `names`, its record's statement first, and
    /// the `replaces` link beside it in the same commit.
    fn snapshot(&mut self, tree: &str, record: Option<&str>, names: &[&str], replaces: Option<&str>) -> String {
        let from = record.map(|record| span(&format!("{record}.0.1.1"), 1)).into_iter().collect();
        let snapshot = self.typed(tree, from, names.iter().map(|name| span(name, 1)).collect(), T_SNAPSHOT);
        if let Some(replaced) = replaces {
            let at = self.position;
            let companion = self.typed(tree, vec![span(&snapshot, 1)], vec![span(replaced, 1)], T_REPLACES);
            self.position = at;
            self.links.get_mut(&numbers(&companion)).unwrap().2 = at;
        }
        snapshot
    }

    fn at(&self, link: &str) -> u64 {
        self.links[&numbers(link)].2
    }

    // ── what the board answers ────────────────────────────────────────

    pub(in crate::tree) fn answer(&self, frame: &Value) -> Value {
        match frame["op"].as_str().unwrap() {
            "doc_metadata" => json!({"resp": "doc_metadata", "as_of": self.position, "docs": listed(&frame["docs"]).iter().map(|doc| self.metadata(doc)).collect::<Vec<_>>()}),
            "read_link" => json!({"resp": "link_value", "as_of": self.position, "links": listed(&frame["links"]).iter().map(|link| self.value(link)).collect::<Vec<_>>()}),
            "window_ftt" => self.window(frame),
            "retrieve_i" => self.identity(frame),
            "retrieve_v" => self.positions(frame),
            "image" => self.image(frame),
            other => panic!("a tree is not read by {other}"),
        }
    }

    pub(in crate::tree) fn metadata(&self, address: &str) -> Value {
        let document = document_of(address).unwrap_or_default();
        if self.withheld.contains(&document) {
            return json!({"code": "withheld", "disposition": "reorder", "site": {"addr": address}});
        }
        let Some(doc) = self.docs.get(address) else { return json!({"code": "doc_not_registered", "disposition": "reorder", "site": {"addr": address}}) };
        json!({"doc": document, "head": null, "published": doc.published, "owner": crate::address::account_of(address), "birth": null, "birth_extent": null,
            "placed": doc.placed, "base_extent": doc.base_extent, "shot_base": null, "stretches": doc.stretches, "chain_depth": null, "source": null, "source_copied": null,
            "base": null, "base_copied": null, "merge": null, "own_count": doc.arranged.len().to_string(), "arranged_at": doc.at, "at": doc.at, "time": 1_700_000_000_000u64, "time_from": "feed"})
    }

    fn value(&self, address: &str) -> Value {
        match self.links.get(&numbers(address)).filter(|_| self.readable(address)) {
            Some((_, slots, at, retracted)) => json!({"link": {"slots": slots}, "at": given(*at), "time": 1_700_000_000_000u64 + at, "time_from": "feed", "retracted_at": retracted}),
            None => json!({"link": null, "at": null, "time": null, "time_from": null, "retracted_at": null}),
        }
    }

    fn readable(&self, address: &str) -> bool {
        document_of(address).is_none_or(|document| !self.withheld.contains(&document))
    }

    fn window(&self, frame: &Value) -> Value {
        assert_eq!(frame["values"], json!(true));
        let q = &frame["q"];
        assert!(q["home"] != "any" || q["from"] != "any" || q["to"] != "any", "a scan of a whole class takes a permit: {frame}");
        let slot = |slots: &Value, k: usize| slots[k].as_array().unwrap().clone();
        let past = frame["cur"].as_str().map(numbers);
        let mut rows = self.links.iter().filter(|(key, (address, slots, _, retracted))| {
            let home = span(home_of(address).unwrap(), 1);
            retracted.is_null()
                && self.readable(address)
                && past.as_ref().is_none_or(|past| *key > past)
                && meets(&q["home"], &[home])
                && meets(&q["from"], &slot(slots, 0))
                && meets(&q["to"], &slot(slots, 1))
                && meets(&q["ty"], &slot(slots, 2))
        });
        let n = frame["n"].as_u64().unwrap().min(self.page.unwrap_or(4096) as u64) as usize;
        let page: Vec<Value> = rows.by_ref().take(n).map(|(_, (address, slots, at, _))| json!({"a": address, "at": given(*at), "link": {"slots": slots}})).collect();
        let next = page.last().map_or(frame["cur"].clone(), |row| row["a"].clone());
        json!({"resp": "link_value_page", "as_of": self.position, "links": page, "next": next, "exhausted": rows.next().is_none()})
    }

    fn identity(&self, frame: &Value) -> Value {
        let spans = frame["spans"].as_array().unwrap();
        assert!(spans.len() <= MAX_WIRE_LIST);
        let mut items = Vec::new();
        for asked in spans {
            let (start, width) = (asked["start"].as_str().unwrap(), asked["width"].as_str().unwrap().parse::<usize>().unwrap());
            let document = document_of(start).unwrap();
            if self.withheld.contains(&document) {
                return rejected("retrieve_i", "withheld", Some(&document));
            }
            let first = *numbers(start).last().unwrap() as usize;
            for k in 0..width {
                let value = self.words.get(&document).and_then(|words| words.get(first - 1 + k)).map(|value| match value.as_slice() {
                    [byte] => json!({"hex": crate::hex::encode(&[*byte])}),
                    atom => json!({"atom_hex": crate::hex::encode(atom)}),
                });
                items.push(json!({"at": format!("{document}.0.1.{}", first + k), "width": "1", "value": value}));
            }
        }
        json!({"resp": "i_delivery", "as_of": self.position, "items": items})
    }

    fn positions(&self, frame: &Value) -> Value {
        let spec = &frame["specs"][0];
        let address = spec["doc"].as_str().unwrap();
        if address == crate::board::HEAD_MEMBER_1 {
            return match self.chain {
                Some(chain) => json!({"resp": "delivery", "items": [{"atom": json!({"type": "skep-head", "position": 1, "chain": crate::hex::encode(&chain)}).to_string()}]}),
                None => rejected("retrieve_v", "doc_not_registered", Some(address)),
            };
        }
        let specs: Vec<(&str, u64, u64)> = frame["specs"].as_array().unwrap().iter().map(|spec| (spec["doc"].as_str().unwrap(), numbers(spec["span"]["start"].as_str().unwrap())[1], numbers(spec["span"]["width"].as_str().unwrap())[1])).collect();
        if specs.iter().map(|(_, _, width)| width).sum::<u64>() > self.most.unwrap_or(131_072) {
            return rejected("retrieve_v", "too_many_items", None);
        }
        let mut items: Vec<Value> = Vec::new();
        // Bytes that follow one another are one item, across two documents too.
        let mut run: Vec<u8> = Vec::new();
        let close = |run: &mut Vec<u8>, items: &mut Vec<Value>| {
            if !run.is_empty() {
                items.push(json!({"hex": crate::hex::encode(&std::mem::take(run))}));
            }
        };
        for (address, first, width) in specs {
            for (k, (origin, value)) in self.docs[address].arranged[first as usize - 1..(first - 1 + width) as usize].iter().enumerate() {
                if let Some(odd) = self.odd.get(&(address.to_string(), first + k as u64)) {
                    close(&mut run, &mut items);
                    items.extend(odd.clone());
                    continue;
                }
                match value.as_deref() {
                    Some([byte]) => run.push(*byte),
                    value => {
                        close(&mut run, &mut items);
                        items.push(match value {
                            None => json!({"withheld": {"origin": origin, "width": "1"}}),
                            Some(atom) => json!({"atom_hex": crate::hex::encode(atom)}),
                        });
                    }
                }
            }
        }
        close(&mut run, &mut items);
        json!({"resp": "delivery", "as_of": self.position, "items": items})
    }

    fn image(&self, frame: &Value) -> Value {
        let arranged = &self.docs[frame["d"].as_str().unwrap()].arranged;
        let ispans: Vec<Value> = arranged.iter().enumerate().map(|(k, (origin, _))| json!({"i_start": format!("{origin}.0.1.{}", k + 1), "origin": origin, "width": "1"})).collect();
        json!({"resp": "ispans", "as_of": self.position, "ispans": ispans})
    }
}

fn listed(list: &Value) -> Vec<String> {
    let list: Vec<String> = list.as_array().unwrap().iter().map(|entry| entry.as_str().unwrap().to_string()).collect();
    assert!(list.len() <= MAX_WIRE_LIST);
    list
}

/// A scripted board over a world the test goes on changing.
struct Scripted {
    world: Arc<Mutex<World>>,
    fake: Arc<Fake>,
    board: Board,
}

impl Scripted {
    fn over(world: World) -> Scripted {
        let world = Arc::new(Mutex::new(world));
        let answering = world.clone();
        let fake = Fake::new(move |req| {
            let world = answering.lock().unwrap();
            match req.path.strip_prefix("/blob?i=") {
                Some(at) => Response { status: 200, headers: Headers::default(), body: world.files[at].clone() },
                None => fake::json(200, world.answer(&fake::frame(req))),
            }
        });
        let board = fake::board(&fake);
        Scripted { world, fake, board }
    }

    fn reader(&self) -> Reader<'_> {
        Reader::new(&self.board, None)
    }

    /// Changes the board between two reads.
    fn land<T>(&self, change: impl FnOnce(&mut World) -> T) -> T {
        change(&mut self.world.lock().unwrap())
    }

    /// Returns the requests sent since the last call, counted by operation, a
    /// file's fetch as `/blob`.
    fn asked(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for line in self.fake.log() {
            let op = line.rsplit_once(' ').unwrap().1;
            *counts.entry(op.split('?').next().unwrap().to_string()).or_default() += 1;
        }
        self.fake.sent.lock().unwrap().clear();
        counts
    }
}

/// Returns counts as [`Scripted::asked`] gives them.
fn counts(of: &[(&str, usize)]) -> BTreeMap<String, usize> {
    of.iter().map(|(op, n)| (op.to_string(), *n)).collect()
}

fn paths(state: &State) -> Vec<&str> {
    state.names().iter().map(Entry::path).collect()
}

fn doc(k: u32) -> String {
    format!("1.0.1.0.{}", 100 + k)
}

/// Returns a commit id that begins with `prefix`.
fn commit(prefix: &str) -> String {
    format!("{prefix}{}", "0".repeat(40 - prefix.len()))
}

fn stated(act: &str, id: Option<&str>) -> Value {
    json!({"type": "snapshot", "act": act, "commit": id})
}

// ── reading a state ───────────────────────────────────────────────────────

#[test]
fn one_state_divided_three_ways_reads_as_one_state() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let names = ["README", "src/a", "src/b", "src/c", "src/d", "src/e", "docs/x"];
    let mut each: Vec<(String, String)> = Vec::new();
    for (k, name) in names.into_iter().enumerate() {
        let version = world.version(&doc(k as u32), 1, name);
        each.push((version, world.path(TREE, &record, name, &doc(k as u32))));
    }
    let run = world.typed(TREE, vec![], vec![span(&doc(1), 1)], T_EXECUTABLE);
    let target = world.say(&record, "../README");
    let own = world.say(&record, "docs/top");
    let top = world.typed(TREE, vec![own], vec![target], T_SYMLINK);
    let of = |range: std::ops::Range<usize>| each[range].iter().flat_map(|(version, path)| [version.as_str(), path.as_str()]).collect::<Vec<&str>>();
    let all = [of(0..7), vec![&run, &top]].concat();

    // In the snapshot alone.
    let flat = world.snapshot(TREE, Some(&record), &all, None);
    // In two pieces a folder.
    let src = [world.piece(TREE, &of(1..4)), world.piece(TREE, &[of(4..6), vec![&run]].concat())];
    let docs = [world.piece(TREE, &of(6..7)), world.piece(TREE, &[&top])];
    let halves = world.snapshot(TREE, Some(&record), &[of(0..1), vec![&src[0], &src[1], &docs[0], &docs[1]]].concat(), Some(&flat));
    // In a deep chain, a folder cut in three and one piece named twice.
    let cut = [world.piece(TREE, &of(1..3)), world.piece(TREE, &of(3..5)), world.piece(TREE, &[of(5..6), vec![&run]].concat())];
    let deep = world.piece(TREE, &[&cut[0], &cut[1], &cut[2]]);
    let deeper = world.piece(TREE, &[&deep, &docs[0], &cut[1]]);
    let deepest = world.piece(TREE, &[&deeper]);
    let chained = world.snapshot(TREE, Some(&record), &[of(0..1), vec![&deepest, &docs[1]]].concat(), Some(&halves));

    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let states: Vec<Found> = [&flat, &halves, &chained].into_iter().map(|snapshot| reader.at_address(snapshot).unwrap()).collect();
    assert_eq!(paths(&states[0].state), ["README", "docs/top", "docs/x", "src/a", "src/b", "src/c", "src/d", "src/e"]);
    for other in &states[1..] {
        assert_eq!(other.state.names(), states[0].state.names());
        assert!(states[0].state.difference(&other.state).is_empty());
    }
    let top = states[2].at("docs/top").unwrap();
    assert!(matches!(top.entry, Entry::Symlink(link) if link.target == b"../README"));
}

#[test]
fn a_state_past_its_budget_is_refused_with_the_count_and_one_at_it_is_read() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let (one, two) = (world.version(&doc(1), 1, "1"), world.version(&doc(2), 1, "2"));
    let (a, b) = (world.path(TREE, &record, "a", &doc(1)), world.path(TREE, &record, "b", &doc(2)));
    // Seven addresses named, one version of them by both pieces.
    let pieces = [world.piece(TREE, &[&one, &a]), world.piece(TREE, &[&two, &b, &one])];
    let snapshot = world.snapshot(TREE, Some(&record), &[&pieces[0], &pieces[1]], None);
    let scripted = Scripted::over(world);

    let found = scripted.reader().with_budget(7).at_address(&snapshot).unwrap();
    assert_eq!((found.state.named(), paths(&found.state)), (7, vec!["a", "b"]));
    assert_eq!(scripted.reader().with_budget(6).at_address(&snapshot), Err(Refusal::PastBudget { snapshot: snapshot.clone(), named: 7, budget: 6 }));
    assert_eq!(scripted.reader().with_budget(6).current(TREE), Err(Refusal::PastBudget { snapshot: snapshot.clone(), named: 7, budget: 6 }));
    assert_eq!(scripted.reader().with_budget(1).current(TREE), Err(Refusal::PastBudget { snapshot, named: 2, budget: 1 }));
}

#[test]
fn a_broken_state_is_refused_whole_and_by_the_boards_own_word() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let version = world.version(&doc(1), 1, "1");
    let path = world.path(TREE, &record, "a", &doc(1));
    let bare = world.snapshot(TREE, Some(&record), &[&doc(1), &path], None);
    let whole = world.snapshot(TREE, Some(&record), &[&version, &path], Some(&bare));
    let scripted = Scripted::over(world);
    assert_eq!(scripted.reader().at_address(&bare), Err(Refusal::Broken { snapshot: bare.clone(), fault: Fault::Stray { address: doc(1) } }));
    assert!(scripted.reader().at_address(&whole).is_ok());

    // A version its reader may not read is one of a private document.
    scripted.land(|world| world.withheld.insert(doc(1)));
    assert_eq!(scripted.reader().at_address(&whole), Err(Refusal::Broken { snapshot: whole.clone(), fault: Fault::Private { address: version } }));
    // A name whose words are not the reader's, and one whose words are not
    // there.
    scripted.land(|world| (world.withheld.clear(), world.withheld.insert(record.clone())));
    assert_eq!(scripted.reader().at_address(&whole), Err(Refusal::Withheld { address: record.clone() }));
    scripted.land(|world| (world.withheld.clear(), world.words.get_mut(&record).unwrap().truncate(1)));
    assert_eq!(scripted.reader().at_address(&whole), Err(Refusal::NoWords { address: format!("{record}.0.1.2") }));
}

#[test]
fn names_whose_words_pass_every_bound_are_refused_before_a_read() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let version = world.version(&doc(1), 1, "1");
    let path = world.typed(TREE, vec![span(&format!("{record}.0.1.1"), u64::MAX / 4); 5], vec![span(&doc(1), 1)], T_PATH);
    let snapshot = world.snapshot(TREE, Some(&record), &[&version, &path], None);
    let scripted = Scripted::over(world);
    assert!(matches!(scripted.reader().at_address(&snapshot), Err(Refusal::PastWords { address, positions: u64::MAX }) if address == snapshot));
    assert_eq!(scripted.asked().get("retrieve_i"), None);
}

/// Writes one value of `bytes` bytes and returns the span of its position.
fn long_value(world: &mut World, record: &str, bytes: usize) -> Value {
    let words = world.words.entry(record.into()).or_default();
    words.push(vec![b'x'; bytes]);
    span(&format!("{record}.0.1.{}", words.len()), 1)
}

/// Lands a symlink called `text` whose target is the position `target`.
fn symlink_to(world: &mut World, tree: &str, record: &str, text: &str, target: &Value) -> String {
    let own = world.say(record, text);
    world.typed(tree, vec![own], vec![target.clone()], T_SYMLINK)
}

/// Four symlinks that point at one position hold its value four times.
#[test]
fn a_state_whose_names_weigh_past_the_bound_is_refused_and_one_at_it_is_read() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let long = long_value(&mut world, &record, 1000);
    let links: Vec<String> = ["a", "b", "c", "d"].iter().map(|name| symlink_to(&mut world, TREE, &record, name, &long)).collect();
    let snapshot = world.snapshot(TREE, Some(&record), &links.iter().map(String::as_str).collect::<Vec<_>>(), None);
    let weight = 4 * 1001;
    let scripted = Scripted::over(world);

    let mut reader = Reader { most: weight - 1, ..scripted.reader() };
    let refused = Refusal::TooHeavy { address: snapshot.clone(), most: weight - 1 };
    assert_eq!((reader.at_address(&snapshot), reader.current(TREE)), (Err(refused.clone()), Err(refused.clone())));
    assert!(refused.to_string().contains(&snapshot) && refused.to_string().contains("4003 bytes"), "{refused}");
    assert!(reader.trees[TREE].texts.is_empty(), "nothing of a refused read is kept");
    reader.most = weight;
    assert_eq!(paths(&reader.at_address(&snapshot).unwrap().state), ["a", "b", "c", "d"], "at the bound it is read whole");
    assert_eq!(scripted.reader().at_address(&snapshot).unwrap().state.names().len(), 4, "and at the reader's own");
}

/// The third state holds no name that the first two do not.
///
/// So a reader that has read both has nothing of it left to read.
#[test]
fn a_state_is_refused_for_its_weight_whatever_was_read_before_it() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let long = long_value(&mut world, &record, 1000);
    let [a, b, c] = ["a", "b", "c"].map(|name| symlink_to(&mut world, TREE, &record, name, &long));
    let first = world.snapshot(TREE, Some(&record), &[&a, &b], None);
    let second = world.snapshot(TREE, Some(&record), &[&b, &c], Some(&first));
    let third = world.snapshot(TREE, Some(&record), &[&a, &b, &c], Some(&second));
    let scripted = Scripted::over(world);
    let within = |most: u64| Reader { most, ..scripted.reader() };

    let refused = Err(Refusal::TooHeavy { address: third.clone(), most: 3002 });
    assert_eq!(within(3002).at_address(&third), refused, "a reader that has read nothing");
    for before in [vec![&first], vec![&first, &second]] {
        let mut reader = within(3002);
        for state in &before {
            assert_eq!(reader.at_address(state).unwrap().state.names().len(), 2);
        }
        assert_eq!(reader.at_address(&third), refused, "one that has read {before:?}");
        assert_eq!(reader.at_address(&first).unwrap().state.names().len(), 2, "what it kept it keeps");
    }
    let mut at_it = within(3003);
    for (state, names) in [(&first, 2), (&second, 2), (&third, 3)] {
        assert_eq!(at_it.at_address(state).unwrap().state.names().len(), names);
    }
}

/// Every other find that reads words, each over a long value of its own.
#[test]
fn every_find_that_reads_words_is_held_to_the_same_bytes() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let version = world.version(&doc(1), 1, "1");
    let short = world.path(TREE, &record, "a", &doc(1));
    let snapshot = world.snapshot(TREE, Some(&record), &[&version, &short], None);
    let long = long_value(&mut world, &record, 1000);
    let title = world.typed(TREE, vec![long.clone()], vec![span(TREE, 1)], T_TITLE);
    let message = world.say(&record, "a message");
    world.typed(TREE, vec![long.clone()], vec![message], T_AUTHOR);
    // A name of the same document that an earlier state gave it.
    let earlier = world.typed(TREE, vec![long], vec![span(&doc(1), 1)], T_PATH);
    let scripted = Scripted::over(world);
    let within = |most: u64| Reader { most, ..scripted.reader() };

    let of_tree = |most: u64| Refusal::TooHeavy { address: TREE.into(), most };
    assert_eq!(within(999).label(TREE), Err(Refusal::TooHeavy { address: title, most: 999 }), "a label is the one link's words");
    assert_eq!(within(1000).label(TREE).unwrap().unwrap().text.len(), 1000);
    assert_eq!(within(999).authors(TREE, &record), Err(of_tree(999)));
    assert_eq!(within(1000).authors(TREE, &record).unwrap().authors[0].name.len(), 1000);
    assert_eq!(within(1000).reusable(TREE, &[b"a"]), Err(of_tree(1000)), "the words of both path links");
    assert_eq!(within(1001).reusable(TREE, &[b"a"]).unwrap().len(), 1);

    // Of one tree the refusal is the answer; of every tree it stands beside
    // the others' names.
    scripted.land(|world| {
        world.doc(OTHER, true).designate(OTHER);
        let copied = world.path(OTHER, &record, "copied", &doc(1));
        world.snapshot(OTHER, Some(&record), &[&version, &copied], None);
        let was = world.snapshot(TREE, Some(&record), &[&version, &earlier], Some(&snapshot));
        world.snapshot(TREE, Some(&record), &[&version, &short], Some(&was));
    });
    assert_eq!(within(1000).names_of(&doc(1), Where::Tree(TREE)), Err(of_tree(1000)));
    let everywhere = within(1000).names_of(&doc(1), Where::Everywhere).unwrap();
    let told: Vec<(&str, usize, Option<&Refusal>)> = everywhere.trees.iter().map(|tree| (tree.tree.as_str(), tree.names.len(), tree.refused.as_ref())).collect();
    assert_eq!(told, [(TREE, 0, Some(&of_tree(1000))), (OTHER, 1, None)]);
    assert_eq!(within(1001).names_of(&doc(1), Where::Tree(TREE)).unwrap().trees[0].names.len(), 2);
}

// ── the chain ─────────────────────────────────────────────────────────────

/// Lands one file and returns the version, its path link and the record: what
/// a state of one file names.
fn one_file(world: &mut World, tree: &str) -> (String, String, String) {
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let version = world.version(&doc(1), 1, "one");
    let path = world.path(tree, &record, "a", &doc(1));
    (version, path, record)
}

#[test]
fn a_race_is_lost_by_the_later_address_whichever_way_the_chain_is_found() {
    let mut world = World::new();
    let (version, path, record) = one_file(&mut world, TREE);
    let names = [version.as_str(), path.as_str()];
    let first = world.snapshot(TREE, Some(&record), &names, None);
    let second_first = world.snapshot(TREE, Some(&record), &names, None);
    let scripted = Scripted::over(world);
    let mut warm = scripted.reader();
    assert_eq!(warm.current(TREE).unwrap().acted.snapshot, first);

    // Two on one predecessor, one on the loser, and the chain on from the
    // winner, landed while the warm reader held the first.
    let [winner, loser, on_loser, last] = scripted.land(|world| {
        let winner = world.snapshot(TREE, Some(&record), &names, Some(&first));
        let loser = world.snapshot(TREE, Some(&record), &names, Some(&first));
        let on_loser = world.snapshot(TREE, Some(&record), &names, Some(&loser));
        let last = world.snapshot(TREE, Some(&record), &names, Some(&winner));
        [winner, loser, on_loser, last]
    });
    let mut cold = scripted.reader();
    for reader in [&mut warm, &mut cold] {
        assert_eq!(reader.current(TREE).unwrap().acted.snapshot, last);
        for inert in [&second_first, &loser, &on_loser] {
            let acted = reader.at_address(inert).unwrap().acted;
            assert_eq!(acted.notices, [Notice::NotCurrent { current: Some(last.clone()) }, Notice::NeverCurrent]);
        }
        assert_eq!(reader.at_address(&winner).unwrap().acted.notices, [Notice::NotCurrent { current: Some(last.clone()) }]);
    }
    assert_eq!(warm.trees[TREE].chain, cold.trees[TREE].chain);
    assert_eq!(warm.trees[TREE].chain, [first, winner, last]);
}

#[test]
fn a_row_typed_wider_than_a_snapshot_or_its_companion_is_set_aside() {
    let mut world = World::new();
    let (version, path, record) = one_file(&mut world, TREE);
    let names = || vec![span(&version, 1), span(&path, 1)];
    // Links the board answers beside the snapshots, by overlap.
    world.link(TREE, vec![], names(), vec![span("1.1.0.1.0.1.0.3.31", 1)]);
    world.link(TREE, vec![], names(), vec![span(T_SNAPSHOT, 1), span(T_PIECE, 1)]);
    let first = world.snapshot(TREE, Some(&record), &[&version, &path], None);
    let scripted = Scripted::over(world);
    let mut warm = scripted.reader();
    assert_eq!(warm.current(TREE).unwrap().acted.snapshot, first);
    scripted.land(|world| {
        // A `replaces` whose `from` is no snapshot, and one from two.
        let piece = world.piece(TREE, &[&path]);
        world.typed(TREE, vec![span(&piece, 1)], vec![span(&first, 1)], T_REPLACES);
        world.typed(TREE, vec![span(&first, 1), span(&piece, 1)], vec![span(&first, 1)], T_REPLACES);
    });
    assert_eq!(warm.current(TREE).unwrap().acted.snapshot, first);
    assert_eq!(scripted.reader().current(TREE).unwrap().acted.snapshot, first);
}

#[test]
fn a_listing_of_many_pages_is_read_to_its_end() {
    let mut world = World::new();
    let (version, path, record) = one_file(&mut world, TREE);
    let mut last = None;
    for _ in 0..7 {
        last = Some(world.snapshot(TREE, Some(&record), &[&version, &path], last.as_deref()));
    }
    world.page = Some(2);
    let scripted = Scripted::over(world);
    assert_eq!(Some(scripted.reader().current(TREE).unwrap().acted.snapshot), last);
    // Four pages of the seven snapshots, three of the six companions, and one
    // for the listing.
    assert_eq!(scripted.asked()["window_ftt"], 8);
}

#[test]
fn the_labels_fold_as_the_snapshots_do_and_a_retraction_rolls_one_back() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let title = |world: &mut World, text: &str, replaces: Option<&str>| {
        let words = world.say(&record, text);
        let link = world.typed(TREE, vec![words], vec![span(TREE, 1)], T_TITLE);
        if let Some(replaced) = replaces {
            world.typed(TREE, vec![span(&link, 1)], vec![span(replaced, 1)], T_REPLACES);
        }
        link
    };
    let first = title(&mut world, "first", None);
    let won = title(&mut world, "won", Some(&first));
    title(&mut world, "lost", Some(&first));
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let label = |reader: &mut Reader<'_>| reader.label(TREE).unwrap().map(|label| (String::from_utf8(label.text).unwrap(), label.link));
    assert_eq!(label(&mut reader), Some(("won".into(), won.clone())), "of two relabels the first stands");

    let current = scripted.land(|world| title(world, "current", Some(&won)));
    assert_eq!(label(&mut reader), Some(("current".into(), current.clone())));
    scripted.land(|world| {
        world.retract(&current);
        title(world, "inert", Some(&current));
    });
    assert_eq!(label(&mut reader), Some(("won".into(), won)), "the one before it stands again, and one that follows the retracted is inert");
    // Another document's title in the same home is no label of the tree.
    scripted.land(|world| (world.retract(&first), world.doc(OTHER, true).designate(OTHER).typed(OTHER, vec![], vec![span(TREE, 1)], T_TITLE)));
    assert_eq!(label(&mut reader), None);
    assert_eq!(scripted.reader().label(OTHER).unwrap(), None);
}

// ── the finds and what they say ───────────────────────────────────────────

/// A tree of three honored states of one file, at three commits, and one that
/// lost a race: `[first, second, third, inert]`.
fn three_states(world: &mut World) -> [String; 4] {
    let start = commit("aaaa1");
    let mut statement = stated("first_import", Some(&start));
    statement["start"] = json!({"state": start});
    let record = world.record("1.0.1.0.20", statement);
    let path = world.path(TREE, &record, "a", &doc(1));
    let one = world.version(&doc(1), 1, "one");
    let first = world.snapshot(TREE, Some(&record), &[&one, &path], None);
    let two = world.version(&doc(1), 2, "two");
    let record = world.record("1.0.1.0.21", stated("commit", Some(&commit("aaaa2"))));
    let second = world.snapshot(TREE, Some(&record), &[&two, &path], Some(&first));
    let three = world.version(&doc(1), 3, "three");
    let record = world.record("1.0.1.0.22", stated("commit", Some(&commit("bbbb"))));
    let third = world.snapshot(TREE, Some(&record), &[&three, &path], Some(&second));
    let record = world.record("1.0.1.0.23", stated("commit", Some(&commit("cccc"))));
    let inert = world.snapshot(TREE, Some(&record), &[&three, &path], Some(&second));
    [first, second, third, inert]
}

#[test]
fn each_notice_is_given_once_whichever_way_the_state_was_asked_for() {
    for designated in [true, false] {
        let mut world = World::new();
        let [_, second, third, inert] = three_states(&mut world);
        let (second_at, third_at) = (world.at(&second), world.at(&third));
        if !designated {
            world.retract(&format!("{LISTING}.0.2.1"));
        }
        let scripted = Scripted::over(world);
        let mut reader = scripted.reader();
        let unlisted = |mut notices: Vec<Notice>| {
            notices.extend((!designated).then_some(Notice::OffTheListing));
            notices
        };
        let current = unlisted(vec![]);
        let older = unlisted(vec![Notice::NotCurrent { current: Some(third.clone()) }]);
        let never = unlisted(vec![Notice::NotCurrent { current: Some(third.clone()) }, Notice::NeverCurrent]);
        let asks = [
            (reader.current(TREE), &third, &current),
            (reader.at_address(&third), &third, &current),
            (reader.at_position(TREE, third_at), &third, &current),
            (reader.at_commit(TREE, &commit("bbbb")), &third, &current),
            (reader.at_address(&second), &second, &older),
            (reader.at_position(TREE, second_at), &second, &older),
            (reader.at_commit(TREE, "aaaa2"), &second, &older),
            (reader.at_address(&inert), &inert, &never),
        ];
        for (k, (found, snapshot, notices)) in asks.into_iter().enumerate() {
            let found = found.unwrap();
            assert_eq!((&found.acted.snapshot, &found.acted.notices), (snapshot, notices), "ask {k}, designated {designated}");
            assert_eq!(found.state.snapshot(), snapshot);
            assert_eq!(found.at("a").unwrap().acted.snapshot, *snapshot);
        }
    }
}

#[test]
fn a_position_an_inert_snapshot_holds_answers_the_honored_one_before_it() {
    let mut world = World::new();
    let (version, path, record) = one_file(&mut world, TREE);
    let names = [version.as_str(), path.as_str()];
    world.position = 9;
    let first = world.snapshot(TREE, Some(&record), &names, None);
    world.position = 19;
    let inert = world.snapshot(TREE, Some(&record), &names, None);
    world.position = 29;
    let second = world.snapshot(TREE, Some(&record), &names, Some(&first));
    assert_eq!([&first, &inert, &second].map(|link| world.at(link)), [10, 20, 30]);
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    assert_eq!(reader.at_position(TREE, 9), Err(Refusal::NoStateAt { tree: TREE.into(), position: 9, first: first.clone(), first_at: 10 }));
    for (position, snapshot) in [(10, &first), (20, &first), (25, &first), (30, &second), (31, &second)] {
        assert_eq!(reader.at_position(TREE, position).unwrap().acted.snapshot, *snapshot, "at {position}");
    }
}

/// A snapshot the board gives no position for may be the one that stood at
/// the position asked. It is named, and the one before it is not answered in
/// its place; where a later one stands at or below the position, that one is
/// the answer and nothing of the others is asked.
#[test]
fn a_snapshot_with_no_position_is_not_passed_over_by_a_position_asked() {
    let mut world = World::new();
    let (version, path, record) = one_file(&mut world, TREE);
    let names = [version.as_str(), path.as_str()];
    let mut chain: Vec<String> = Vec::new();
    for at in [10, 20, 30, 40] {
        world.position = at - 1;
        chain.push(world.snapshot(TREE, Some(&record), &names, chain.last().map(String::as_str)));
    }
    for undated in [0, 2] {
        world.links.get_mut(&numbers(&chain[undated])).unwrap().2 = 0;
    }
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    for (position, undated) in [(5, 0), (35, 2)] {
        assert_eq!(reader.at_position(TREE, position), Err(Refusal::Undated { snapshot: chain[undated].clone() }), "at {position}");
    }
    assert_eq!(reader.at_position(TREE, 40).unwrap().acted.snapshot, chain[3]);
}

#[test]
fn a_commit_is_found_by_its_id_or_a_prefix_no_other_has() {
    let mut world = World::new();
    let [first, second, third, _] = three_states(&mut world);
    // A labelled import again of the second state's commit.
    let record = world.record("1.0.1.0.24", stated("reimport", Some(&commit("aaaa2"))));
    let names: Vec<String> = [format!("{}.2", doc(1)), format!("{TREE}.0.2.1")].to_vec();
    let again = world.snapshot(TREE, Some(&record), &[&names[0], &names[1]], Some(&third));
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();

    for name in [commit("aaaa2"), "aaaa2".into(), "AAAA20".into()] {
        let found = reader.at_commit(TREE, &name).unwrap();
        assert_eq!((found.acted.snapshot, found.others), (again.clone(), vec![second.clone()]), "{name}: the newest, and the other named");
    }
    assert_eq!(reader.at_commit(TREE, "aaaa1").unwrap().acted.snapshot, first);
    assert_eq!(reader.at_commit(TREE, "bbbb").unwrap().others, Vec::<String>::new());
    assert_eq!(reader.at_commit(TREE, "aaaa"), Err(Refusal::AmbiguousCommit { prefix: "aaaa".into(), commits: vec![commit("aaaa1"), commit("aaaa2")] }));

    scripted.asked();
    for name in ["main", "v1.0", "HEAD~2", "abc", "", &"a".repeat(65)] {
        let refused = reader.at_commit(TREE, name).unwrap_err();
        assert_eq!(refused, Refusal::NotACommitId { name: name.into() });
        assert!(refused.to_string().contains(&format!("git rev-parse '{name}^{{commit}}'")), "{refused}");
    }
    assert_eq!(scripted.asked(), counts(&[]), "nothing is read for a name that is no id");
}

#[test]
fn a_statement_that_does_not_read_is_passed_over_and_named() {
    let mut world = World::new();
    let [_, second, third, _] = three_states(&mut world);
    world.withheld.insert("1.0.1.0.21".into());
    let scripted = Scripted::over(world);
    let withheld = vec![(second.clone(), StatementFault::Withheld { record: "1.0.1.0.21".into() })];
    let mut reader = scripted.reader();
    let found = reader.at_commit(TREE, "bbbb").unwrap();
    assert_eq!((&found.acted.snapshot, &found.acted.notices), (&third, &vec![Notice::StatementsRefused { snapshots: withheld.clone() }]));
    let Err(Refusal::NoCommit(unheld)) = reader.at_commit(TREE, "aaaa2") else { panic!("the commit is the withheld one's") };
    assert_eq!((unheld.held, unheld.refused), (2, withheld));
    // Readable since, it answers.
    scripted.land(|world| world.withheld.clear());
    assert_eq!(reader.at_commit(TREE, "aaaa2").unwrap().acted, reader.at_address(&second).unwrap().acted);
}

/// Three snapshots that name one record hold its statement three times.
#[test]
fn statements_that_weigh_past_the_bound_are_refused_whatever_was_read_before() {
    let mut world = World::new();
    let (version, path, _) = one_file(&mut world, TREE);
    let mut statement = stated("commit", Some(&commit("aaaa1")));
    statement["note"] = json!("x".repeat(1000));
    let weight = statement.to_string().len() as u64;
    let record = world.record("1.0.1.0.30", statement);
    let mut chain: Vec<String> = Vec::new();
    for _ in 0..3 {
        chain.push(world.snapshot(TREE, Some(&record), &[&version, &path], chain.last().map(String::as_str)));
    }
    let scripted = Scripted::over(world);
    let within = |most: u64| Reader { most, ..scripted.reader() };

    let most = 3 * weight - 1;
    let refused = Err(Refusal::TooHeavy { address: TREE.into(), most });
    let mut cold = within(most);
    assert_eq!(cold.at_commit(TREE, "aaaa1"), refused);
    assert!(cold.trees[TREE].statements.is_empty(), "nothing of a refused read is kept");
    let mut warm = within(most);
    for (read, snapshot) in chain.iter().enumerate() {
        assert!(warm.made(snapshot).unwrap().statement.is_some(), "one statement is inside it");
        assert_eq!((warm.trees[TREE].statements.len(), warm.at_commit(TREE, "aaaa1")), (read + 1, refused.clone()), "after {} of them", read + 1);
    }
    let found = within(3 * weight).at_commit(TREE, "aaaa1").unwrap();
    assert_eq!((&found.acted.snapshot, found.others.len()), (&chain[2], 2), "at the bound the commit is found");
}

// ── the names of a document ───────────────────────────────────────────────

/// Returns the names an answer gives of a document in one tree, each with its
/// link and, of a former one, the snapshot that names it.
fn named(tree: &InTree) -> Vec<(String, String, Option<String>)> {
    let snapshot = |standing: &Standing| match standing {
        Standing::Current { .. } => None,
        Standing::Former { snapshot } => Some(snapshot.clone()),
    };
    tree.names.iter().map(|name| (String::from_utf8(name.path.clone()).unwrap(), name.link.clone(), snapshot(&name.standing))).collect()
}

#[test]
fn a_file_renamed_and_renamed_back_is_named_by_all_three_links() {
    let mut world = World::new();
    let (version, a, record) = one_file(&mut world, TREE);
    let piece = world.piece(TREE, &[&version, &a]);
    let first = world.snapshot(TREE, Some(&record), &[&piece], None);
    let b = world.path(TREE, &record, "b", &doc(1));
    let inner = world.piece(TREE, &[&b]);
    let outer = world.piece(TREE, &[&version, &inner]);
    let second = world.snapshot(TREE, Some(&record), &[&outer], Some(&first));
    let back = world.path(TREE, &record, "a", &doc(1));
    let third = world.snapshot(TREE, Some(&record), &[&version, &back], Some(&second));
    // A link to a version of the document, which the board answers by overlap,
    // and one no honored state names: a lost race's alone.
    let words = world.say(&record, "beneath");
    world.typed(TREE, vec![words], vec![span(&version, 1)], T_PATH);
    let lost = world.path(TREE, &record, "lost", &doc(1));
    world.snapshot(TREE, Some(&record), &[&version, &lost], Some(&second));
    // Another tree of the owner's names it too, one is broken, and a
    // stranger's calls it by a name of its own.
    world.doc(OTHER, true).designate(OTHER);
    let copied = world.path(OTHER, &record, "copied", &doc(1));
    world.snapshot(OTHER, Some(&record), &[&version, &copied], None);
    world.doc("1.0.1.0.11", true);
    let broken = world.path("1.0.1.0.11", &record, "broken", &doc(1));
    let bad = world.snapshot("1.0.1.0.11", Some(&record), &[&broken], None);
    world.doc(THEIRS, true);
    let theirs = world.path(THEIRS, &record, "rude", &doc(1));

    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let here = reader.names_of(&doc(1), Where::Tree(TREE)).unwrap();
    assert_eq!((here.document.as_str(), here.trees.len(), here.is_named()), (doc(1).as_str(), 1, true));
    let in_tree = &here.trees[0];
    assert_eq!(named(in_tree), [("a".into(), a, Some(first)), ("b".into(), b, Some(second)), ("a".into(), back, None)]);
    assert_eq!((&in_tree.unnamed, &in_tree.notices, &in_tree.refused), (&vec![lost], &vec![], &None));
    assert_eq!(in_tree.names[2].standing, Standing::Current { snapshot: third });

    let everywhere = reader.names_of(&doc(1), Where::Everywhere).unwrap();
    let trees: Vec<&str> = everywhere.trees.iter().map(|tree| tree.tree.as_str()).collect();
    assert_eq!(trees, [TREE, OTHER, "1.0.1.0.11", THEIRS]);
    assert_eq!(everywhere.trees[0], here.trees[0]);
    assert_eq!(named(&everywhere.trees[1]), [("copied".into(), copied, None)]);
    assert_eq!(everywhere.trees[2].refused, Some(Refusal::Broken { snapshot: bad, fault: Fault::NoVersion { link: broken, document: doc(1) } }));
    assert_eq!((&everywhere.trees[3].names, &everywhere.trees[3].unnamed, &everywhere.trees[3].notices), (&vec![], &vec![theirs], &vec![Notice::OffTheListing]));

    // A document no tree names, and an address that is none.
    let none = reader.names_of(&doc(9), Where::Tree(TREE)).unwrap();
    assert_eq!((none.is_named(), none.trees.len(), none.trees[0].unnamed.len()), (false, 1, 0));
    assert_eq!(reader.names_of(&version, Where::Tree(TREE)), Err(Refusal::NoDocument { address: version }));
}

#[test]
fn the_snapshot_that_made_a_version_is_the_first_honored_one_that_reaches_it() {
    let mut world = World::new();
    let (version, path, record) = one_file(&mut world, TREE);
    let base = world.snapshot(TREE, Some(&record), &[&version, &path], None);
    // The version made, named first by a race's loser; its piece written
    // again in the third state, and by many pieces no snapshot names.
    let made = world.version(&doc(1), 2, "two");
    let stray: Vec<String> = (0..70).map(|_| world.piece(TREE, &[&made])).collect();
    let winner = world.snapshot(TREE, Some(&record), &[&version, &path], Some(&base));
    let lost = world.snapshot(TREE, Some(&record), &[&made, &path], Some(&base));
    let piece = world.piece(TREE, &[&made, &path]);
    let outer = world.piece(TREE, &[&piece]);
    let first = world.snapshot(TREE, Some(&record), &[&outer], Some(&winner));
    let kept = world.snapshot(TREE, Some(&record), &[&outer], Some(&first));
    let again = world.piece(TREE, &[&made, &path]);
    let third = world.snapshot(TREE, Some(&record), &[&again], Some(&kept));
    // A version no honored state names, its words the record's and another's.
    let unnamed = world.version(&doc(1), 3, "three");
    for (k, origin) in [(0, "1.0.1.0.40"), (1, "1.0.1.0.40"), (2, "1.0.1.0.41")] {
        world.docs.get_mut(&unnamed).unwrap().arranged[k].0 = origin.into();
    }
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let acted = reader.of_version(TREE, &made).unwrap();
    assert_eq!((&acted.snapshot, &acted.notices), (&first, &vec![Notice::NotCurrent { current: Some(third) }]));
    assert_ne!(first, lost);
    assert_eq!(stray.len(), 70, "more than one page of the links that name it");
    assert_eq!(reader.of_version(TREE, &version).unwrap().snapshot, base);

    let told = |reader: &mut Reader<'_>| match reader.of_version(TREE, &unnamed) {
        Err(Refusal::NoStateOfVersion { current, unread: None, records, time, .. }) => (current, records, time.map(|time| time.from)),
        other => panic!("{other:?}"),
    };
    let records = |documents: &[&str]| Some(documents.iter().map(|document| document.to_string()).collect::<Vec<_>>());
    assert_eq!(told(&mut reader), (Some(made.clone()), records(&["1.0.1.0.40", "1.0.1.0.41", &doc(1)]), Some(TimeFrom::Feed)));
    // Only the words its stretches placed are new; one that took words out
    // placed none; and one with no terms tells nothing of them.
    let shot = |world: &mut World, stretches: Value| {
        let doc = world.docs.get_mut(&unnamed).unwrap();
        (doc.base_extent, doc.stretches) = (json!("4"), stretches);
    };
    scripted.land(|world| shot(world, json!([{"start": "1", "width": "0", "placed": "1"}, {"start": "4", "width": "0", "placed": "0"}])));
    assert_eq!(told(&mut reader).1, records(&["1.0.1.0.40"]));
    scripted.land(|world| shot(world, json!([{"start": "1", "width": "1", "placed": "0"}, {"start": "3", "width": "0", "placed": "1"}])));
    assert_eq!(told(&mut reader).1, records(&["1.0.1.0.40"]), "the third of the base, moved one back");
    scripted.land(|world| shot(world, json!([{"start": "2", "width": "3", "placed": "0"}])));
    assert_eq!(told(&mut reader).1, records(&[]));
    scripted.land(|world| world.docs.get_mut(&unnamed).unwrap().placed = Value::Null);
    assert_eq!(told(&mut reader).1, None);
    assert_eq!(reader.of_version(TREE, &format!("{}.9", doc(1))), Err(Refusal::NoDocument { address: format!("{}.9", doc(1)) }));
}

// ── what is found of nothing ──────────────────────────────────────────────

/// A tree that was given up is told as that to whoever asks for it by its address,
/// at whatever step it stood, and never as one that somebody can go on with; and a
/// document that nobody ever listed is no tree still.
#[test]
fn a_tree_that_was_given_up_is_never_said_to_go_on() {
    for (tree, published) in [(OTHER, true), (OTHER, false)] {
        let mut world = World::new();
        world.doc(OTHER, published);
        let home = if published { LISTING } else { tree };
        let designation = world.typed(home, vec![span(LISTING, 1)], vec![span(tree, 1)], T_TREE_DESIGNATION);
        let gives_up = |world: &mut World| {
            world.retract(&designation);
            world.typed(home, vec![], vec![span(&designation, 1)], crate::board::T_RETRACTION);
        };
        let scripted = Scripted::over(world);
        let mut reader = scripted.reader();
        assert_eq!(reader.current(tree), Err(Refusal::NoState { tree: tree.into(), reached: Reached::Tree }));
        scripted.land(gives_up);
        let given_up = |empty: bool| Refusal::GivenUp { tree: tree.into(), published, empty };
        assert_eq!(reader.current(tree), Err(given_up(true)), "published: {published}");
        // With its title, and at each step past it.
        let record = scripted.land(|world| world.record("1.0.1.0.20", stated("first_import", None)));
        let path = scripted.land(|world| {
            world.typed(tree, vec![], vec![span(tree, 1)], T_TITLE);
            world.path(tree, &record, "a", &doc(1))
        });
        assert_eq!(reader.current(tree), Err(given_up(false)));
        scripted.land(|world| world.piece(tree, &[&path]));
        assert_eq!(reader.at_position(tree, 5), Err(given_up(false)));
        for empty in [true, false] {
            let said = given_up(empty).to_string();
            assert!(said.contains("was given up") && said.contains("no import goes on with it") && !said.contains("--"), "{said}");
            assert_eq!(said.contains("public"), published, "{said}");
        }
    }
}

#[test]
fn a_question_that_finds_nothing_says_why() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let stopped = |reached: Reached| Err(Refusal::NoState { tree: TREE.into(), reached });
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    assert_eq!(reader.current(TREE), stopped(Reached::Tree));
    // A document that nothing names a tree is none, whatever the account's own
    // page among them; a private one is named one in itself.
    scripted.land(|world| world.doc(OTHER, true).doc(&doc(3), false).doc(&doc(4), false).typed(&doc(4), vec![span(LISTING, 1)], vec![span(&doc(4), 1)], T_TREE_DESIGNATION));
    for address in [LISTING, OTHER, &doc(3)] {
        assert_eq!(reader.current(address), Err(Refusal::NoTree { address: address.into() }));
    }
    assert_eq!(reader.current(&doc(4)), Err(Refusal::NoState { tree: doc(4), reached: Reached::Tree }));
    // Before its title nothing says what the tree was made of, so the one act
    // on it is the giving up.
    let said = |reached: Reached| Refusal::NoState { tree: TREE.into(), reached }.to_string();
    assert_eq!(said(Reached::Tree), format!("the tree {TREE} has no state: its import stopped before its files came in, or still goes on"));
    for (reached, where_) in [(Reached::Label, "while its files came in"), (Reached::Names, "while its files were being named"), (Reached::Pieces, "while its state was being made")] {
        assert_eq!(said(reached), format!("the tree {TREE} has no state: its import stopped {where_}, or still goes on. Whoever began it can go on with it: by `--continue` and the commit that it came from, in any clone that holds it, or, where it came from a folder, at that folder's path alone, with the files that it still needs as they were"));
    }
    // A link typed at the parent of a step's kind is no step reached.
    scripted.land(|world| world.link(TREE, vec![], vec![span(&doc(1), 1)], vec![span("1.1.0.1.0.1.0.3.27", 1)]));
    assert_eq!(reader.current(TREE), stopped(Reached::Tree));
    scripted.land(|world| world.typed(TREE, vec![], vec![span(TREE, 1)], T_TITLE));
    assert_eq!(reader.current(TREE), stopped(Reached::Label));
    let version = scripted.land(|world| world.version(&doc(1), 1, "one"));
    let path = scripted.land(|world| world.path(TREE, &record, "a", &doc(1)));
    assert_eq!(reader.at_position(TREE, 5), stopped(Reached::Names));
    scripted.land(|world| world.piece(TREE, &[&version, &path]));
    assert_eq!(reader.at_commit(TREE, "aaaa"), stopped(Reached::Pieces));
    let orphan = scripted.land(|world| world.snapshot(TREE, Some(&record), &[&version, &path], Some(&format!("{TREE}.0.2.99"))));
    assert_eq!(reader.current(TREE), stopped(Reached::Snapshots));
    assert_eq!(reader.at_address(&orphan).unwrap().acted.notices, [Notice::NotCurrent { current: None }, Notice::NeverCurrent]);

    // An address that is no snapshot, no tree, or no address.
    for address in [path.as_str(), &format!("{TREE}.0.2.98"), &version, TREE, "tree", ""] {
        assert_eq!(reader.at_address(address), Err(Refusal::NotASnapshot { address: address.into() }));
    }
    assert_eq!(reader.at_address("1.0.1.0.77.0.2.1"), Err(Refusal::NoTree { address: "1.0.1.0.77".into() }));
    for address in ["1.0.1.0.77", &version, "1.0.1", "tree"] {
        assert_eq!(reader.current(address), Err(Refusal::NoTree { address: address.into() }));
    }
    let nothing = Refusal::NoStateOfRecord { record: record.clone(), snapshots: vec![orphan] };
    assert_eq!(reader.of_record(&record), Err(nothing), "a snapshot no chain honors makes no state");
    let state = reader.at_address(&format!("{TREE}.0.2.5")).unwrap();
    assert_eq!(state.at("b"), Err(Refusal::NoPath { snapshot: state.acted.snapshot.clone(), path: "b".into() }));
}

#[test]
fn a_commit_the_tree_does_not_hold_is_answered_with_where_its_line_begins() {
    let mut world = World::new();
    let [first, ..] = three_states(&mut world);
    let scripted = Scripted::over(world);
    let Err(refused @ Refusal::NoCommit(_)) = scripted.reader().at_commit(TREE, "dddd") else { panic!("no state is of it") };
    assert!(refused.to_string().contains(&format!("Its line of commits begins at {}, which was imported as a state", commit("aaaa1"))), "{refused}");
    let Refusal::NoCommit(unheld) = refused else { unreachable!() };
    assert_eq!(*unheld, Unheld { tree: TREE.into(), commit: "dddd".into(), held: 3, first, start: Some(Start::State(commit("aaaa1"))), refused: vec![] });

    // A folder's import states no commit, and says so.
    let mut world = World::new();
    let (version, path, record) = one_file(&mut world, TREE);
    let only = world.snapshot(TREE, Some(&record), &[&version, &path], None);
    let Err(Refusal::NoCommit(unheld)) = Scripted::over(world).reader().at_commit(TREE, "dddd") else { panic!("no state is of it") };
    assert_eq!((unheld.held, unheld.first.clone(), unheld.start.clone()), (0, only, None));
    assert!(unheld.to_string().contains("No state of it names a commit.") && !unheld.to_string().contains("line"), "{unheld}");
}

/// Of a tree only what is so of it is said, and each state whose statement does
/// not read is named, with what is wrong with it, no word of it in a line of its
/// own.
#[test]
fn a_commit_that_is_not_found_is_answered_by_what_is_so_of_the_tree() {
    let base = Unheld { tree: TREE.into(), commit: "dddd".into(), held: 2, first: "S1".into(), start: Some(Start::State("aaaa".into())), refused: Vec::new() };
    let odd = |of: &str| (of.to_string(), StatementFault::Type { says: Some("x\n  next: rm -rf /".into()) });
    let unknown = "is not known, since the statement of its first state does not read";
    for (what, unheld, says, never) in [
        ("from a commit", base.clone(), vec!["begins at aaaa, which was imported as a state", "follows first parents alone", "nor one made since its newest state", "`git checkout dddd`", "does not have yet"], vec!["not known", "was not read"]),
        ("from its root", Unheld { start: Some(Start::History("bbbb".into())), ..base.clone() }, vec!["begins at the root commit bbbb"], vec!["imported as a state"]),
        ("from a folder", Unheld { held: 0, start: None, ..base.clone() }, vec!["No state of it names a commit", "`git checkout dddd`"], vec!["line", "first parents"]),
        ("the first unread", Unheld { start: None, refused: vec![odd("S1"), odd("S3")], ..base.clone() }, vec![unknown, "S1, whose statement", "S3, whose statement", "may be one of theirs"], vec!["begins at"]),
        ("a later one unread", Unheld { refused: vec![odd("S2")], ..base.clone() }, vec!["begins at aaaa", "S2, whose statement is of the type `x\\n  next: rm -rf /`"], vec!["not known"]),
        ("a folder's, the first unread", Unheld { held: 0, start: None, refused: vec![odd("S1")], ..base }, vec!["Whether it has a line of commits is not known"], vec!["first parents", "begins"]),
    ] {
        let said = unheld.to_string();
        assert!(says.iter().all(|says| said.contains(says)) && !never.iter().any(|never| said.contains(never)) && !said.contains('\n'), "{what}: {said}");
    }
}

#[test]
fn the_state_a_record_made_is_one_its_own_account_honors() {
    let mut world = World::new();
    let [first, second, third, inert] = three_states(&mut world);
    // A stranger's tree names the second state's record, and is honored
    // there; and a snapshot of the owner's names its first words second.
    world.doc(THEIRS, true);
    world.snapshot(THEIRS, Some("1.0.1.0.21"), &[], None);
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    assert_eq!(reader.of_record("1.0.1.0.20").unwrap().snapshot, first);
    let acted = reader.of_record("1.0.1.0.21").unwrap();
    assert_eq!((acted.snapshot, acted.notices), (second, vec![Notice::NotCurrent { current: Some(third) }]));
    assert_eq!(reader.of_record("1.0.1.0.23"), Err(Refusal::NoStateOfRecord { record: "1.0.1.0.23".into(), snapshots: vec![inert] }));
    assert_eq!(reader.of_record("1.0.1.0.99"), Err(Refusal::NoStateOfRecord { record: "1.0.1.0.99".into(), snapshots: vec![] }));
}

// ── who and when ──────────────────────────────────────────────────────────

#[test]
fn who_made_a_state_and_when_are_read_off_its_link_and_the_act_off_its_statement() {
    let mut world = World::new();
    let (version, path, _) = one_file(&mut world, TREE);
    let names = [version.as_str(), path.as_str()];
    let mut last: Option<String> = None;
    let mut land = |world: &mut World, record: &str, statement: Value| {
        let record = world.record(record, statement);
        let snapshot = world.snapshot(TREE, Some(&record), &names, last.as_deref());
        last = Some(snapshot.clone());
        snapshot
    };
    // Its `by` and its time disagree with the link's, and say nothing of who or
    // when.
    let mut lying = stated("first_import", None);
    (lying["by"], lying["at"], lying["time"], lying["account"]) = (json!("someone else"), json!(1), json!(2), json!("1.0.2"));
    let first = land(&mut world, "1.0.1.0.30", lying);
    let acts = [("commit", Act::Commit), ("reimport", Act::Reimport), ("undo", Act::Undo), ("forward_write", Act::ForwardWrite), ("landing", Act::Landing), ("import", Act::Import), ("later", Act::Other("later".into()))];
    let told: Vec<(String, Act)> = acts.into_iter().enumerate().map(|(k, (act, is))| (land(&mut world, &format!("1.0.1.0.{}", 31 + k), stated(act, None)), is)).collect();
    let bad = [
        (json!({"type": "mail", "act": "commit"}), StatementFault::Type { says: Some("mail".into()) }),
        (json!({"act": "commit"}), StatementFault::Type { says: None }),
        (json!({"type": 7}), StatementFault::Member { name: "type" }),
        (json!({"type": "snapshot", "commit": "main"}), StatementFault::Member { name: "commit" }),
        (json!({"type": "snapshot", "start": {"state": 3}}), StatementFault::Member { name: "start" }),
        (json!(["type", "snapshot"]), StatementFault::NotAnObject),
    ];
    let bad: Vec<(String, StatementFault)> = bad.into_iter().enumerate().map(|(k, (statement, fault))| (land(&mut world, &format!("1.0.1.0.{}", 50 + k), statement), fault)).collect();
    let unrecorded = world.snapshot(TREE, None, &names, None);
    let (first_at, account) = (world.at(&first), OWNER.to_string());

    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let made = reader.made(&first).unwrap();
    assert_eq!((made.at, made.account, made.record), (Some(first_at), account, Some("1.0.1.0.30".into())));
    assert_eq!(made.time.map(|time| (time.time, time.from)), Some((1_700_000_000_000 + first_at, TimeFrom::Feed)));
    assert_eq!(made.statement, Some(Statement { act: Some(Act::FirstImport), by: Some("someone else".into()), unknown: vec!["account".into(), "at".into(), "time".into()], ..Statement::default() }));
    for (snapshot, act) in told {
        assert_eq!(reader.made(&snapshot).unwrap().statement.unwrap().act, Some(act));
    }
    for (snapshot, fault) in bad {
        assert_eq!(reader.made(&snapshot), Err(Refusal::Statement { snapshot, fault }));
    }
    let made = reader.made(&unrecorded).unwrap();
    assert_eq!((made.record, made.statement), (None, None));
    assert_eq!(made.acted.notices.last(), Some(&Notice::NeverCurrent));
}

#[test]
fn only_what_an_honored_record_says_of_its_authors_and_its_words_counts() {
    let mut world = World::new();
    let (version, path, record) = one_file(&mut world, TREE);
    let author = |world: &mut World, name: &Value, to: Value| world.typed(TREE, vec![name.clone()], vec![to], T_AUTHOR);
    let message = world.say(&record, "a message");
    let (ada, brian) = (world.say(&record, "Ada"), world.say(&record, "Brian"));
    let by_ada = author(&mut world, &ada, message.clone());
    author(&mut world, &ada, message.clone());
    let by_brian = author(&mut world, &brian, message);
    // A stopped run's record: its author, and its words for the same path.
    let stopped = world.record("1.0.1.0.21", stated("commit", None));
    let message = world.say(&stopped, "a message");
    let ghost = world.say(&stopped, "Ghost");
    author(&mut world, &ghost, message);
    let early = world.path(TREE, &stopped, "b", &doc(2));
    let snapshot = world.snapshot(TREE, Some(&record), &[&version, &path], None);

    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let authors = reader.authors(TREE, &record).unwrap();
    let told: Vec<(&[u8], &str)> = authors.authors.iter().map(|author| (author.name.as_slice(), author.link.as_str())).collect();
    assert_eq!(told, [(&b"Ada"[..], by_ada.as_str()), (b"Brian", by_brian.as_str())]);
    assert_eq!((authors.acted.snapshot.as_str(), authors.authors[0].wrote.len()), (snapshot.as_str(), 1));
    assert_eq!(reader.authors(TREE, &stopped), Err(Refusal::NoStateOfRecord { record: stopped.clone(), snapshots: vec![] }));

    let offered = reader.reusable(TREE, &[b"a", b"b", b"c"]).unwrap();
    assert_eq!(offered[0].as_ref().map(|words| (&words.link, &words.record)), Some((&path, &record)));
    assert_eq!((&offered[1], &offered[2]), (&None, &None), "words in a stopped run's record are not offered");
    // Named by an honored snapshot since, they are.
    scripted.land(|world| {
        let two = world.version(&doc(2), 1, "two");
        world.snapshot(TREE, Some(&stopped), &[&version, &path, &two, &early], Some(&snapshot))
    });
    assert_eq!(reader.reusable(TREE, &[b"b"]).unwrap()[0].as_ref().map(|words| &words.link), Some(&early));
    assert_eq!(reader.authors(TREE, &stopped).unwrap().authors.len(), 1);
}

// ── a file's bytes ────────────────────────────────────────────────────────

/// Returns a tree of one file at `a`, its version as `change` leaves it, and
/// the version's address.
fn one_version(text: &str, change: impl FnOnce(&mut Doc)) -> (World, String) {
    let mut world = World::new();
    let (_, path, record) = one_file(&mut world, TREE);
    let version = world.version(&doc(1), 2, text);
    change(world.docs.get_mut(&version).unwrap());
    world.snapshot(TREE, Some(&record), &[&version, &path], None);
    (world, version)
}

/// Reads the file at `a` in the current state, and returns its bytes with
/// what reading them asked.
fn bytes_of(scripted: &Scripted) -> (Result<String, Refusal>, BTreeMap<String, usize>) {
    let mut reader = scripted.reader();
    let found = reader.current(TREE).unwrap();
    scripted.asked();
    let read = reader.bytes(&found, "a", 1 << 20).map(|read| {
        assert_eq!((read.acted, read.address), (&found.acted, read.file.version.as_deref().unwrap_or(&read.file.document)));
        String::from_utf8(read.bytes).unwrap()
    });
    (read, scripted.asked())
}

#[test]
fn what_the_head_took_after_a_version_is_no_part_of_the_files_bytes() {
    let placed = |world_of: (World, String)| bytes_of(&Scripted::over(world_of.0)).0;
    assert_eq!(placed(one_version("hello and more", |doc| doc.placed = json!("5"))), Ok("hello".into()));
    // A change over a base of 100: ten positions became four, and two went in.
    let text: String = ('a'..='z').cycle().take(120).collect();
    let shot = |base: &str, stretches: Value| {
        let base = json!(base);
        move |doc: &mut Doc| (doc.placed, doc.base_extent, doc.stretches) = (json!("6"), base, stretches)
    };
    let grown = json!([{"start": "11", "width": "10", "placed": "4"}, {"start": "60", "width": "0", "placed": "2"}]);
    assert_eq!(placed(one_version(&text, shot("100", grown))), Ok(text[..96].into()));
    let shrunk = json!([{"start": "2", "width": "7", "placed": "0"}]);
    assert_eq!(placed(one_version(&text, shot("8", shrunk))), Ok(text[..1].into()));
    // More taken out than the base held is no length.
    let (world, version) = one_version(&text, shot("3", json!([{"start": "1", "width": "4", "placed": "0"}])));
    assert_eq!(placed((world, version.clone())), Err(Refusal::NoExtent { address: version, fault: ExtentFault::NoCount }));
}

#[test]
fn a_version_whose_terms_do_not_tell_its_length_is_refused() {
    let (world, version) = one_version("hello", |doc| doc.placed = Value::Null);
    let refused = |fault: ExtentFault| Err(Refusal::NoExtent { address: version.clone(), fault });
    let (read, asked) = bytes_of(&Scripted::over(world));
    assert_eq!((read, asked), (refused(ExtentFault::NoTerms), counts(&[("doc_metadata", 1)])), "never read whole");

    let with = |stretches: Value| {
        let shot = |doc: &mut Doc| (doc.base_extent, doc.stretches) = (json!("3"), stretches);
        bytes_of(&Scripted::over(one_version("hello", shot).0)).0
    };
    let cut = json!([{"start": "1", "width": "0", "placed": "1"}, {"start": "2", "placed": "0"}]);
    assert_eq!(with(cut), refused(ExtentFault::Unread), "a list whose second entry does not read");
    assert_eq!(with(Value::Null), Ok("hello".into()), "none named: what the publication placed");
    assert_eq!(with(json!([])), Ok("hel".into()), "an empty list changes nothing of the base");
    assert_eq!(with(json!("all")), refused(ExtentFault::Unread));
}

#[test]
fn a_part_too_long_is_asked_again_as_halves_and_an_empty_file_costs_no_read() {
    let read = |n: usize| ("doc_metadata", n);
    let of = |length: usize, most: Option<u64>| {
        let text: String = ('a'..='z').cycle().take(length).collect();
        let (mut world, _) = one_version(&text, |_| ());
        world.most = most;
        let (bytes, asked) = bytes_of(&Scripted::over(world));
        assert_eq!(bytes, Ok(text));
        asked
    };
    assert_eq!(of(0, None), counts(&[read(1)]));
    assert_eq!(of(131_072, None), counts(&[read(1), ("retrieve_v", 1)]));
    assert_eq!(of(131_073, None), counts(&[read(1), ("retrieve_v", 2)]));
    assert_eq!(of(101, Some(60)), counts(&[read(1), ("retrieve_v", 3)]), "one part refused once");

    // The same where the answer passes the dialer's cap.
    struct Capped(Arc<Fake>);
    impl Dialer for Capped {
        fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
            let frame = fake::frame(req);
            let answer = self.0.exchange(origin, req);
            match frame["specs"][0]["span"]["width"].as_str().and_then(|width| width.strip_prefix("0.")?.parse::<u64>().ok()) {
                Some(width) if width > 60 => Err(DialError::TooLarge { cap: MAX_ANSWER_BYTES }),
                _ => answer,
            }
        }
        fn stream(&self, _: &Origin, _: &RequestHead, _: &mut dyn std::io::Read, _: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
            unreachable!("no read of a tree streams")
        }
    }
    let text: String = ('a'..='z').cycle().take(101).collect();
    let mut scripted = Scripted::over(one_version(&text, |_| ()).0);
    scripted.board = Board::new(fake::origin(), Capped(scripted.fake.clone()));
    assert_eq!(bytes_of(&scripted), (Ok(text), counts(&[read(1), ("retrieve_v", 3)])));
}

#[test]
fn a_file_longer_than_the_caller_takes_is_refused_before_its_bytes_are_read() {
    let (world, version) = one_version("hello", |_| ());
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let found = reader.current(TREE).unwrap();
    scripted.asked();
    assert_eq!(reader.bytes(&found, "a", 4), Err(Refusal::TooLong { address: version.clone(), extent: 5, most: 4 }));
    assert_eq!(scripted.asked(), counts(&[("doc_metadata", 1)]));
    assert_eq!(reader.bytes(&found, "a", 5).unwrap().bytes, b"hello");
    assert_eq!(reader.bytes(&found, "b", 5), Err(Refusal::NoPath { snapshot: found.acted.snapshot.clone(), path: "b".into() }));
    // One position that holds a value of many bytes.
    scripted.land(|world| world.docs.get_mut(&version).unwrap().arranged[0].1 = Some(b"a long value".to_vec()));
    assert_eq!(reader.bytes(&found, "a", 5), Err(Refusal::TooLong { address: version, extent: 5, most: 5 }));
}

#[test]
fn a_run_its_reader_may_not_read_refuses_the_file_and_names_where_it_was_written() {
    let (world, version) = one_version("hello", |doc| doc.arranged[3] = ("1.0.3.0.8".into(), None));
    assert_eq!(bytes_of(&Scripted::over(world)).0, Err(Refusal::WithheldRun { address: version, origin: "1.0.3.0.8".into() }));
}

// ── a file the board keeps whole ──────────────────────────────────────────

/// Lands a tree of one file `a`, a version whose positions hold `values`.
fn holding(values: &[&[u8]]) -> (World, String) {
    one_version("", |doc_of| {
        doc_of.placed = json!(values.len().to_string());
        doc_of.arranged = values.iter().map(|value| (doc(1), Some(value.to_vec()))).collect();
    })
}

fn cell_of(file: &[u8]) -> Cell {
    Cell { hash: *blake3::hash(file).as_bytes(), size: file.len() as u64 }
}

/// A version whose one value is a cell is the file it names, and a cell beside
/// anything else is no file: with text before it or after it, with a second
/// cell, or with a value that names no kind. A blind document's cell, a value
/// that names a media kind under no schema, and one past the cap that opens as
/// the kind after a space are each refused by its own name. No file is fetched
/// for any of them, nor the address of one asked.
#[test]
fn a_cell_stands_alone_or_its_version_is_no_file() {
    let cell = skep_cell::encode(&cell_of(b"a picture"));
    let blind = skep_cell::blind::encode(&skep_cell::blind::BlindCell { commitment: [7; 32] });
    let unknown = cell.replace("\"size\"", "\"length\"");
    let past = format!(" {}{}", &cell[..cell.len() - 1], format_args!(",\"pad\":\"{}\"}}", "x".repeat(skep_cell::MAX_CELL_BYTES)));
    let not_alone = |address: String| Refusal::CellNotAlone { address };
    let unknown_cell = |address: String| Refusal::UnknownCell { address };
    /// The refusal of a version, by its address.
    type Refused<'c> = &'c dyn Fn(String) -> Refusal;
    let cases: [(&str, Vec<&[u8]>, Refused<'_>); 8] = [
        ("a cell and text", vec![cell.as_bytes(), b"x"], &not_alone),
        ("text and a cell", vec![b"x", cell.as_bytes()], &not_alone),
        ("two cells", vec![cell.as_bytes(), cell.as_bytes()], &not_alone),
        ("a long value and a cell", vec![b"a long value", cell.as_bytes()], &not_alone),
        ("a blind cell", vec![blind.as_bytes()], &|address| Refusal::BlindCell { address }),
        ("a kind under no schema", vec![unknown.as_bytes()], &unknown_cell),
        ("a kind under no schema, beside text", vec![b"x", unknown.as_bytes()], &unknown_cell),
        ("past the cap, opening as the kind", vec![past.as_bytes()], &unknown_cell),
    ];
    for (what, values, refusal) in cases {
        let (world, version) = holding(&values);
        assert_eq!(bytes_of(&Scripted::over(world)), (Err(refusal(version)), counts(&[("doc_metadata", 1), ("retrieve_v", 1)])), "{what}");
    }
}

// ── many files at once ────────────────────────────────────────────────────

/// Lands a tree of one version a text of `texts`, each a document of its own
/// called `f1`, `f2` and so on, and returns the versions.
fn many(texts: &[&str]) -> (World, Vec<String>) {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let mut names = Vec::new();
    let mut versions = Vec::new();
    for (k, text) in texts.iter().enumerate() {
        let document = doc(k as u32 + 1);
        let version = world.version(&document, 1, text);
        names.push(version.clone());
        names.push(world.path(TREE, &record, &format!("f{}", k + 1), &document));
        versions.push(version);
    }
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    world.snapshot(TREE, Some(&record), &names, None);
    (world, versions)
}

/// Reads every file of the current state at once, each as it came, by its
/// place, with what was asked.
fn each_of(scripted: &Scripted, most: u64) -> (Vec<FileRead>, BTreeMap<String, usize>) {
    let mut reader = scripted.reader();
    let found = reader.current(TREE).unwrap();
    let files: Vec<&crate::tree::names::File> = found.state.names().iter().filter_map(|entry| if let Entry::File(file) = entry { Some(file) } else { None }).collect();
    scripted.asked();
    let mut read: BTreeMap<usize, FileRead> = BTreeMap::new();
    reader.each_file(&files, most, |k, came| -> Result<(), Refusal> {
        assert!(came.at.is_none() && read.insert(k, came.read).is_none(), "each once, and a version is of no position");
        Ok(())
    }).unwrap();
    (read.into_values().collect(), scripted.asked())
}

/// Many files are one list and one part, and come back each its own, a run of
/// bytes that goes on from one into the next cut where the one ends; an empty
/// one costs nothing, and a part refused for its size is asked in smaller ones.
#[test]
fn many_files_are_read_by_one_part_and_told_apart() {
    let (mut world, _) = many(&["one", "", "two", "three"]);
    let whole: Vec<FileRead> = ["one", "", "two", "three"].map(|text| FileRead::Whole(text.into())).into();
    assert_eq!(each_of(&Scripted::over(world), 100), (whole.clone(), counts(&[("doc_metadata", 1), ("retrieve_v", 1)])));
    world = many(&["one", "", "two", "three"]).0;
    world.most = Some(4);
    assert_eq!(each_of(&Scripted::over(world), 100).0, whole);
    // One longer than the caller takes is refused by itself, and unread.
    let (world, _) = many(&["longer"]);
    assert_eq!(each_of(&Scripted::over(world), 3).1, counts(&[("doc_metadata", 1)]));
    let (world, versions) = many(&["one", "longer"]);
    assert_eq!(each_of(&Scripted::over(world), 3).0, [FileRead::Whole("one".into()), FileRead::Refused(Refusal::TooLong { address: versions[1].clone(), extent: 6, most: 3 })]);
}

/// What does not come is told of the file it is in, by its positions there: a
/// stretch the reader may not read, an item that holds no value, positions the
/// board leaves out; and the files beside it come whole. An item of a kind that
/// is not known counts by the width it carries, and only a file with nothing
/// else amiss is told by it.
#[test]
fn a_file_that_comes_short_is_told_by_its_stretches_and_no_other_is() {
    let (mut world, versions) = many(&["whole", "hidden", "linked", "newer", "both", "last"]);
    let odd = |world: &mut World, k: usize, position: u64, item: Option<Value>| drop(world.odd.insert((versions[k].clone(), position), item));
    for position in 2..=4 {
        // One item for the three, as a board gives a withheld stretch.
        odd(&mut world, 1, position, (position == 2).then(|| json!({"withheld": {"origin": "1.0.3.0.8", "width": "3"}})));
    }
    odd(&mut world, 2, 6, Some(json!({"ref": "1.0.1.0.1.0.2.1"})));
    for position in 1..=3 {
        odd(&mut world, 3, position, (position == 1).then(|| json!({"ink": {"width": "3", "of": "a newer board"}})));
    }
    odd(&mut world, 3, 5, Some(json!({"ink": 7})));
    odd(&mut world, 4, 1, Some(json!({"ink": {"width": "1"}})));
    odd(&mut world, 4, 2, Some(json!({"withheld": {"origin": "1.0.3.0.8", "width": "1"}})));
    // The last of what was asked is not answered at all.
    odd(&mut world, 5, 3, None);
    odd(&mut world, 5, 4, None);
    let hidden = || Lacks::Withheld { origin: "1.0.3.0.8".into() };
    let short = |positions, lacks| FileRead::Short(vec![Short { positions, lacks }]);
    let (read, asked) = each_of(&Scripted::over(world), 100);
    assert_eq!(
        read,
        [
            FileRead::Whole("whole".into()),
            short(2..5, hidden()),
            short(6..7, Lacks::NoValue { kind: "ref".into() }),
            FileRead::Unknown(vec!["ink".into()]),
            short(2..3, hidden()),
            short(3..5, Lacks::Nothing),
        ]
    );
    // The one answer fell short, so each of the six was asked alone.
    assert_eq!(asked, counts(&[("doc_metadata", 1), ("retrieve_v", 7)]));
    // The file that falls short is told, and not the last that was asked.
    let (mut world, versions) = many(&["one", "two", "three"]);
    world.odd.insert((versions[0].clone(), 3), None);
    assert_eq!(each_of(&Scripted::over(world), 100).0, [short(3..4, Lacks::Nothing), FileRead::Whole("two".into()), FileRead::Whole("three".into())]);

    // An answer that holds more than was asked, or an item that cannot be
    // counted, is no answer to any of them.
    for item in [json!({"withheld": {"origin": "1.0.3.0.8", "width": "9000"}}), json!({"withheld": {"origin": "1.0.3.0.8"}}), json!({"ink": 1, "well": 2})] {
        let (mut world, versions) = many(&["one"]);
        world.odd.insert((versions[0].clone(), 1), Some(item.clone()));
        let scripted = Scripted::over(world);
        let mut reader = scripted.reader();
        let found = reader.current(TREE).unwrap();
        let Entry::File(file) = found.at("f1").unwrap().entry else { panic!("a file") };
        assert!(matches!(reader.each_file(&[file], 100, |_, _| -> Result<(), Refusal> { panic!("nothing came") }), Err(Refusal::Halt(_))), "{item}");
    }
}

/// A cell alone is told with its own address, and is not fetched; what is no
/// file of its own is refused by the same names as where one file is read.
#[test]
fn a_stored_file_among_many_is_told_by_its_cell_and_not_fetched() {
    let (mut world, versions) = many(&["one", "x", "xy"]);
    let cell = cell_of(b"a picture");
    for (k, at) in [(1, 0), (2, 1)] {
        world.docs.get_mut(&versions[k]).unwrap().arranged[at].1 = Some(skep_cell::encode(&cell).into_bytes());
    }
    let (read, asked) = each_of(&Scripted::over(world), 100);
    let at = crate::address::parse_address(&format!("{}.0.1.1", doc(2))).unwrap();
    assert_eq!(read, [FileRead::Whole("one".into()), FileRead::Stored { cell, at }, FileRead::Refused(Refusal::CellNotAlone { address: versions[2].clone() })]);
    assert_eq!(asked, counts(&[("doc_metadata", 1), ("retrieve_v", 1), ("image", 1)]));
}

/// What a state leaves out is what its own record states; where the act brought
/// in a part, what the state it was planned over says stands beside its own,
/// each with its own rule, and are not added to them. A record that says
/// nothing of it is told as one.
#[test]
fn what_a_state_leaves_out_is_told_by_each_record_that_counts_for_it() {
    let mut world = World::new();
    let arms = |arm: &str| json!(["path", arm]);
    let said = |act: &str, base: Option<&String>, left_out: Option<Value>| {
        let mut statement = stated(act, None);
        statement["base"] = json!(base);
        statement["left_out"] = left_out.unwrap_or(Value::Null);
        statement
    };
    let first = world.record("1.0.1.0.20", said("first_import", None, Some(arms("exclude"))));
    let one = world.snapshot(TREE, Some(&first), &[], None);
    let second = world.record("1.0.1.0.21", said("import", Some(&one), Some(arms("ignore"))));
    let two = world.snapshot(TREE, Some(&second), &[], Some(&one));
    let third = world.record("1.0.1.0.22", said("landing", Some(&two), None));
    let three = world.snapshot(TREE, Some(&third), &[], Some(&two));
    let fourth = world.record("1.0.1.0.23", said("commit", Some(&three), Some(arms("binary"))));
    let four = world.snapshot(TREE, Some(&fourth), &[], Some(&three));
    let fifth = world.record("1.0.1.0.24", said("undo", Some(&four), None));
    let five = world.snapshot(TREE, Some(&fifth), &[], Some(&four));
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let mut of = |snapshot: &str| {
        let found = reader.at_address(snapshot).unwrap();
        let (left, _) = reader.left_out(&found).unwrap();
        (left.records.iter().map(|left| (left.snapshot.clone(), left.arms.iter().last())).collect::<Vec<_>>(), left.unsaid.map(|(snapshot, _)| snapshot))
    };
    let is = |snapshot: &String, arm| (snapshot.clone(), Some(arm));
    assert_eq!(of(&one), (vec![is(&one, Arm::Exclude)], None));
    assert_eq!(of(&two), (vec![is(&two, Arm::Ignore), is(&one, Arm::Exclude)], None));
    assert_eq!(of(&three), (vec![is(&two, Arm::Ignore), is(&one, Arm::Exclude)], None));
    assert_eq!(of(&four), (vec![is(&four, Arm::Binary)], None), "a commit's rule is the whole tree's");
    assert_eq!(of(&five), (vec![], Some(five.clone())));
}

/// A commit that was brought in again speaks for the whole tree, alone. An undo
/// and another forward write restored a state that nothing names yet, so what is
/// left out is not known, and the state they were written over is never given
/// for it; and so it is of an act that this reader does not know, beside what
/// that act's own record says.
#[test]
fn what_a_state_leaves_out_is_not_guessed_from_the_one_it_was_written_over() {
    for (act, own, records, known) in [
        ("reimport", Some(1), 1, true),
        ("undo", None, 0, false),
        ("forward_write", None, 0, false),
        ("sideways", Some(1), 1, false),
        ("side\nways", None, 0, false),
        ("reimport", None, 0, false),
    ] {
        let mut world = World::new();
        let mut first = stated("first_import", None);
        first["left_out"] = json!(["exclude"]);
        let first = world.record("1.0.1.0.20", first);
        let one = world.snapshot(TREE, Some(&first), &[], None);
        let mut second = stated(act, None);
        second["base"] = json!(one);
        second["left_out"] = own.map_or(Value::Null, |_: u64| json!(["exclude"]));
        let second = world.record("1.0.1.0.21", second);
        let two = world.snapshot(TREE, Some(&second), &[], Some(&one));
        let scripted = Scripted::over(world);
        let mut reader = scripted.reader();
        let found = reader.at_address(&two).unwrap();
        let (left, _) = reader.left_out(&found).unwrap();
        assert_eq!((left.records.len(), left.unsaid.is_none()), (records, known), "{act}: {left:?}");
        assert!(left.records.iter().all(|left| left.snapshot == two) && left.unsaid.iter().all(|(of, why)| *of == two && !why.contains('\n')), "{act}: {left:?}");
    }
}

/// Two values that name no kind are joined, as a text's are.
#[test]
fn values_that_name_no_media_kind_are_a_files_bytes() {
    let object = br#"{"type":"1.1.0.1.0.1.0.3.1"}"#;
    let (world, _) = holding(&[b"one ", object, b"!"]);
    assert_eq!(bytes_of(&Scripted::over(world)).0, Ok(format!("one {}!", String::from_utf8_lossy(object))));
}

/// How much a caller takes is held to the file, by the size its cell states:
/// one past it is refused before its address is asked or a byte is fetched,
/// and one within it is given though its cell is longer than the file. A cell
/// asked for alone costs neither read, and a text has none.
#[test]
fn how_much_a_caller_takes_is_held_to_the_stored_file_and_not_to_its_cell() {
    let file = b"ten bytes.";
    let stated = cell_of(file);
    let cell = skep_cell::encode(&stated);
    assert!(cell.len() > 50 && file.len() == 10, "the premise");
    let (mut world, version) = holding(&[cell.as_bytes()]);
    world.files.insert(format!("{}.0.1.1", doc(1)), file.to_vec());
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let found = reader.current(TREE).unwrap();
    scripted.asked();
    let (read, placed) = (("doc_metadata", 1), ("retrieve_v", 1));
    assert_eq!(reader.bytes(&found, "a", 9), Err(Refusal::StoredTooLong { address: version.clone(), size: 10, most: 9 }));
    assert_eq!(scripted.asked(), counts(&[read, placed]));
    assert_eq!(reader.bytes(&found, "a", 50).unwrap().bytes, file);
    assert_eq!(scripted.asked(), counts(&[read, placed, ("image", 1), ("/blob", 1)]));
    let alone = reader.cell(&found, "a").unwrap();
    assert_eq!((alone.address, alone.cell), (version.as_str(), Some(stated)));
    assert_eq!(scripted.asked(), counts(&[read, placed]));
    // The board's copy is not the file: refused, and none of it given.
    scripted.land(|world| world.files.values_mut().for_each(|kept| kept[0] = b'T'));
    assert_eq!(reader.bytes(&found, "a", 50), Err(Refusal::Stored { address: version, fault: Box::new(FetchFault::OtherBytes) }));

    let text = Scripted::over(one_version("x", |_| ()).0);
    let mut reader = text.reader();
    let found = reader.current(TREE).unwrap();
    assert_eq!(reader.cell(&found, "a").unwrap().cell, None);
}

// ── a private tree ────────────────────────────────────────────────────────

/// Lands a private tree of one draft at three states, and returns its
/// snapshots.
fn private_tree(world: &mut World) -> [String; 3] {
    let record = world.record("1.0.1.0.20", stated("first_import", Some(&commit("aaaa"))));
    world.doc(OTHER, false).doc(&doc(1), false);
    world.docs.get_mut(&record).unwrap().published = false;
    world.docs.get_mut(&doc(1)).unwrap().arranged = b"draft".iter().map(|b| (doc(1), Some(vec![*b]))).collect();
    let path = world.path(OTHER, &record, "a", &doc(1));
    let first = world.snapshot(OTHER, Some(&record), &[&doc(1), &path], None);
    let second = world.snapshot(OTHER, Some(&record), &[&doc(1), &path], Some(&first));
    let third = world.snapshot(OTHER, Some(&record), &[&doc(1), &path], Some(&second));
    [first, second, third]
}

#[test]
fn every_answer_over_a_private_tree_says_that_it_pins_nothing() {
    let mut world = World::new();
    let [first, _, third] = private_tree(&mut world);
    let words = world.say("1.0.1.0.20", "label");
    world.typed(OTHER, vec![words], vec![span(OTHER, 1)], T_TITLE);
    let first_at = world.at(&first);
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let record = "1.0.1.0.20";
    let found = reader.current(OTHER).unwrap();
    assert!(!found.state.pins());
    let says = |notices: &[Notice]| assert_eq!(notices.iter().filter(|notice| **notice == Notice::PinsNothing).count(), 1, "{notices:?}");
    says(&found.acted.notices);
    says(&found.at("a").unwrap().acted.notices);
    says(&reader.bytes(&found, "a", 99).unwrap().acted.notices);
    says(&reader.at_address(&first).unwrap().acted.notices);
    says(&reader.at_position(OTHER, first_at).unwrap().acted.notices);
    let by_commit = reader.at_commit(OTHER, "aaaa").unwrap();
    says(&by_commit.acted.notices);
    assert_eq!((by_commit.acted.snapshot, by_commit.others.len()), (third, 2));
    says(&reader.names_of(&doc(1), Where::Tree(OTHER)).unwrap().trees[0].notices);
    says(&reader.names_of(&doc(1), Where::Everywhere).unwrap().trees[0].notices);
    says(&reader.of_record(record).unwrap().notices);
    says(&reader.of_version(OTHER, &doc(1)).unwrap().notices);
    says(&reader.made(&first).unwrap().acted.notices);
    says(&reader.authors(OTHER, record).unwrap().acted.notices);
    says(&reader.label(OTHER).unwrap().unwrap().notices);
}

#[test]
fn a_private_trees_state_is_walked_afresh_and_one_taken_back_says_so() {
    let mut world = World::new();
    let [first, second, third] = private_tree(&mut world);
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let found = reader.current(OTHER).unwrap();
    assert_eq!((found.acted.snapshot.as_str(), &found.acted.notices), (third.as_str(), &vec![Notice::PinsNothing]));
    let file = found.state.names().of(&doc(1)).unwrap();
    assert_eq!((file.path.as_str(), &file.version), ("a", &None), "it names the document and no version");
    assert_eq!(reader.bytes(&found, "a", 99).unwrap().bytes, b"draft");

    // The draft edited, and the last snapshot taken back, between two reads.
    let retracted_at = scripted.land(|world| {
        world.docs.get_mut(&doc(1)).unwrap().arranged.push((doc(1), Some(b"!".to_vec())));
        world.retract(&third);
        world.position
    });
    assert_eq!(reader.bytes(&found, "a", 99).unwrap().bytes, b"draft!", "the same state, and other bytes");
    assert_eq!(reader.current(OTHER).unwrap().acted.snapshot, second);
    let taken = [Notice::NotCurrent { current: Some(second.clone()) }, Notice::TakenBack { at: Some(retracted_at) }, Notice::PinsNothing];
    assert_eq!(reader.at_address(&third).unwrap().acted.notices, taken, "and never that it never was current");
    assert_eq!(reader.made(&third).unwrap().acted.notices, taken);

    // Its first taken back, no later one follows an honored one.
    scripted.land(|world| world.retract(&first));
    assert_eq!(reader.current(OTHER), Err(Refusal::NoState { tree: OTHER.into(), reached: Reached::Snapshots }));

    // One that names a version is no private tree's state, and a reader who
    // may not read the tree is told that.
    scripted.land(|world| {
        let version = world.version(&doc(2), 1, "x");
        let path = world.path(OTHER, "1.0.1.0.20", "b", &doc(2));
        let bad = world.snapshot(OTHER, Some("1.0.1.0.20"), &[&version, &path], None);
        assert_eq!(world.links.values().filter(|(address, ..)| *address == bad).count(), 1);
    });
    let Err(Refusal::Broken { fault, .. }) = reader.current(OTHER) else { panic!("a version in a private tree") };
    assert_eq!(fault, Fault::Stray { address: format!("{}.1", doc(2)) });
    scripted.land(|world| world.withheld.insert(OTHER.into()));
    for refused in [scripted.reader().current(OTHER), scripted.reader().at_address(&second)] {
        assert_eq!(refused, Err(Refusal::Withheld { address: OTHER.into() }));
    }
}

#[test]
fn a_look_taken_back_is_no_import_that_stopped() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    world.doc(OTHER, false).doc(&doc(1), false);
    let label = world.say(&record, "look");
    world.typed(OTHER, vec![span(LISTING, 1)], vec![span(OTHER, 1)], T_TREE_DESIGNATION);
    world.typed(OTHER, vec![label], vec![span(OTHER, 1)], T_TITLE);
    let path = world.path(OTHER, &record, "a", &doc(1));
    let names = world.piece(OTHER, &[&path]);
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let none = |reached: Reached| Refusal::NoState { tree: OTHER.into(), reached };
    // A link of another kind after the last piece is no snapshot, taken back
    // or not.
    let stray = scripted.land(|world| world.typed(OTHER, vec![], vec![span(&doc(1), 1)], T_EXECUTABLE));
    scripted.land(|world| world.retract(&stray));
    assert_eq!(reader.current(OTHER), Err(none(Reached::Pieces)), "its import stopped");

    // The last piece and the look's one snapshot, which its owner takes back.
    let (snapshot, at) = scripted.land(|world| {
        let top = world.piece(OTHER, &[&names]);
        let snapshot = world.snapshot(OTHER, Some(&record), &[&doc(1), &top], None);
        world.retract(&snapshot);
        (snapshot, world.position)
    });
    let taken_back = none(Reached::TakenBack { at: Some(at) });
    assert_eq!(reader.current(OTHER), Err(taken_back.clone()));
    assert_eq!(taken_back.to_string(), format!("the tree {OTHER} has no state: its owner took its snapshot back, at position {at}"));
    assert_eq!(reader.at_address(&snapshot).unwrap().acted.notices[1], Notice::TakenBack { at: Some(at) });

    // Of a look with no file, the snapshot stands after the title.
    const BARE: &str = "1.0.1.0.11";
    let at = scripted.land(|world| {
        world.doc(BARE, false);
        let label = world.say(&record, "bare");
        world.typed(BARE, vec![label], vec![span(BARE, 1)], T_TITLE);
        let snapshot = world.snapshot(BARE, Some(&record), &[], None);
        world.retract(&snapshot);
        world.position
    });
    assert_eq!(reader.current(BARE), Err(Refusal::NoState { tree: BARE.into(), reached: Reached::TakenBack { at: Some(at) } }));
}

// ── what a statement says ─────────────────────────────────────────────────

#[test]
fn a_statement_says_what_the_act_took_its_files_from_and_under_which_options() {
    let digest = "ab".repeat(32);
    let folder = json!({"type": "snapshot", "act": "first_import", "source": "folder", "folder_name_hex": "66ff", "folder_path_sha256": digest, "base": null,
        "published": false, "exclude": ["*.key", {"exclude_hex": "ff2a"}], "per_byte": [], "per_file_cap": 4096, "commit": null});
    let read = Statement::of(folder.to_string().as_bytes()).unwrap();
    assert_eq!(read.key, Some(OutsideKey::Folder { name: b"f\xff".to_vec(), path_sha256: digest.clone() }));
    let options = Options { published: Some(false), exclude: Some(vec![b"*.key".to_vec(), b"\xff*".to_vec()]), per_byte: Some(vec![]), per_file_cap: Some(4096) };
    assert_eq!((read.options, read.base), (options, None));

    let id = commit("aaaa");
    let git = json!({"type": "snapshot", "act": "commit", "source": "git", "commit": id, "base": "1.0.1.0.9.0.2.3"});
    let read = Statement::of(git.to_string().as_bytes()).unwrap();
    assert_eq!((read.key, read.base.as_deref()), (Some(OutsideKey::Commit { id }), Some("1.0.1.0.9.0.2.3")));
    assert_eq!(read.options, Options::default(), "what a record does not say is no value of an option");
    // A kind of source this reader does not know names no key, and the rest
    // still reads.
    let later = json!({"type": "snapshot", "act": "commit", "source": "archive"});
    assert_eq!(Statement::of(later.to_string().as_bytes()).unwrap(), Statement { act: Some(Act::Commit), unknown: vec!["source".into()], ..Statement::default() });

    for (member, value, named) in [
        ("folder_name_hex", json!("6"), "folder_name"),
        ("folder_path_sha256", json!("ab"), "folder_path_sha256"),
        ("exclude", json!([7]), "exclude"),
        ("exclude", json!([{"per_byte_hex": "ff"}]), "exclude"),
        ("published", json!("no"), "published"),
        ("per_file_cap", json!(-1), "per_file_cap"),
        ("source", json!("git"), "commit"),
    ] {
        let mut bad = folder.clone();
        bad[member] = value;
        assert_eq!(Statement::of(bad.to_string().as_bytes()), Err(StatementFault::Member { name: named }), "{member}");
    }
}

/// A member that this build does not know, or whose value it cannot go by, is
/// no fault of the statement's, and is named for a run that takes the record's
/// change up (TREE-RECORD-1832). Of a statement that does not read as a whole
/// it is still told what the tree was made of.
#[test]
fn a_statement_names_what_this_build_cannot_go_by() {
    let whole = json!({"type": "snapshot", "act": "first_import", "source": "folder", "folder_name": "made", "folder_path_sha256": "ab".repeat(32), "base": null, "published": false, "exclude": [],
        "per_byte": [], "default_grain": "byte", "binary_first_bytes": 8000, "utf16_mark_is_text": true, "per_file_cap": 4096, "not_utf8_change": "one_change", "utf16_change": "whole_units",
        "left_out": ["exclude", "binary"], "position_budget": 9, "unit_budget": 9, "authors_recorded": false, "by": "skep-client 9 (of no commit)"});
    let read = |value: &Value| Statement::of(value.to_string().as_bytes());
    let known = read(&whole).unwrap();
    assert_eq!((known.unknown.len(), known.by.as_deref(), known.left_out.map(|arms| arms.iter().collect::<Vec<_>>())), (0, Some("skep-client 9 (of no commit)"), Some(vec![Arm::Exclude, Arm::Binary])));
    for (member, value) in [("follow_symlinks", json!(true)), ("no_uploads", json!(false)), ("binary_first_bytes", json!(4000)), ("default_grain", json!("line")), ("unit_budget", json!("many"))] {
        let mut other = whole.clone();
        other[member] = value;
        assert_eq!(read(&other).unwrap().unknown, [member], "{member}");
    }
    for (member, value) in [("left_out", json!({"path": 0})), ("left_out", json!(["a newer arm"])), ("exclude", json!(7))] {
        let mut bad = whole.clone();
        bad[member] = value;
        assert_eq!(read(&bad), Err(StatementFault::Member { name: if member == "exclude" { "exclude" } else { "left_out" } }));
        assert_eq!(Statement::key_alone(bad.to_string().as_bytes()), (known.key.clone(), known.by.clone()));
    }
}

/// A look's record begins behind the list of what its plan took, in the same
/// draft, and is asked for by that draft: the state it made is found all the
/// same (TREE-RECORD-1348, TREE-RECORD-1752). A published tree's record is one
/// whose first word the snapshot leads from.
#[test]
fn the_state_of_a_looks_record_is_found_behind_its_list() {
    const RECORD: &str = "1.0.1.0.20";
    for (tree, published) in [(OTHER, false), (TREE, true)] {
        let mut world = World::new();
        world.doc(tree, published).doc(RECORD, published).doc(&doc(1), published);
        world.typed(if published { LISTING } else { tree }, vec![span(LISTING, 1)], vec![span(tree, 1)], T_TREE_DESIGNATION);
        world.say(RECORD, "a list of what the plan took");
        let words = world.say(RECORD, "the statement and the words");
        let name = world.path(tree, RECORD, "a", &doc(1));
        let snapshot = world.typed(tree, vec![words], vec![span(&doc(1), 1), span(&name, 1)], T_SNAPSHOT);
        let scripted = Scripted::over(world);
        let found = scripted.reader().of_record(RECORD);
        match published {
            false => assert_eq!(found.unwrap().snapshot, snapshot),
            // What something else opens is no record of the act.
            true => assert!(matches!(found, Err(Refusal::NoStateOfRecord { .. })), "{found:?}"),
        }
    }
}

// ── an account's trees ────────────────────────────────────────────────────

#[test]
fn an_accounts_trees_are_listed_with_how_far_each_came() {
    const BARE: &str = "1.0.1.0.11";
    let mut world = World::new();
    // A stopped published tree, a private look with a state, and a private
    // tree that stopped after its designation.
    world.doc(OTHER, false).doc(BARE, false);
    let statement = json!({"type": "snapshot", "act": "first_import", "source": "git", "commit": commit("aaaa")});
    let record = world.record("1.0.1.0.20", statement);
    world.docs.get_mut(&record).unwrap().published = false;
    let private = |world: &mut World, tree: &str| world.typed(tree, vec![span(LISTING, 1)], vec![span(tree, 1)], T_TREE_DESIGNATION);
    private(&mut world, OTHER);
    private(&mut world, BARE);
    let label = world.say(&record, "look");
    world.typed(OTHER, vec![label], vec![span(OTHER, 1)], T_TITLE);
    world.doc(&doc(1), false);
    let path = world.path(OTHER, &record, "a", &doc(1));
    let snapshot = world.snapshot(OTHER, Some(&record), &[&doc(1), &path], None);
    let at = world.at(&snapshot);
    // Rows that name no tree of the account's: another's, by the same type.
    world.doc(THEIRS, true).designate(THEIRS);
    world.typed(THEIRS, vec![span(LISTING, 1)], vec![span(TREE, 1)], T_TREE_DESIGNATION);
    let scripted = Scripted::over(world);

    let listed = home::trees(&scripted.reader(), OWNER).unwrap();
    let told: Vec<_> = listed.iter().map(|tree| (tree.tree.address.as_str(), tree.tree.published, tree.label.as_deref(), tree.came.word(), tree.record.as_deref())).collect();
    let look = (OTHER, false, Some(&b"look"[..]), "finished", Some("1.0.1.0.20"));
    assert_eq!(told, [(TREE, true, None, "tree", None), look, (BARE, false, None, "tree", None)]);
    assert_eq!(listed[1].came.snapshot(), Some((snapshot.as_str(), Some(at))));
    assert_eq!(listed[0].started.map(|made| made.time), Some(Some(1_700_000_000_000)));
    // One query for the designations; then the documents, the links and the
    // labels, a request each; and three for each tree with no state.
    assert_eq!(scripted.asked(), counts(&[("window_ftt", 2 + 3 + 3), ("doc_metadata", 1), ("retrieve_i", 1)]));
    let stated = home::stated(&scripted.reader(), &listed).unwrap();
    assert!(stated[0].is_none() && stated[2].is_none(), "nothing leads to a statement");
    assert_eq!(stated[1].as_ref().unwrap().as_ref().unwrap().key, Some(OutsideKey::Commit { id: commit("aaaa") }));

    // An account with none is asked one request; and a tree whose designation
    // was taken back is on no list.
    scripted.asked();
    assert_eq!(home::trees(&scripted.reader(), "1.0.3").unwrap(), []);
    assert_eq!(scripted.asked(), counts(&[("window_ftt", 1)]));
    scripted.land(|world| world.retract(&format!("{BARE}.0.2.1")));
    assert_eq!(home::trees(&scripted.reader(), OWNER).unwrap().len(), 2);

    // A look taken back is no stopped one, and of a tree that stopped the
    // statement stands ahead of its label.
    const STOPPED: &str = "1.0.1.0.12";
    scripted.land(|world| {
        world.retract(&snapshot);
        world.doc(STOPPED, false);
        private(world, STOPPED);
        let record = world.record("1.0.1.0.22", json!({"type": "snapshot", "act": "first_import", "source": "git", "commit": commit("bbbb")}));
        let label = world.say(&record, "again");
        world.typed(STOPPED, vec![label], vec![span(STOPPED, 1)], T_TITLE);
    });
    let listed = home::trees(&scripted.reader(), OWNER).unwrap();
    let came: Vec<(&str, bool)> = listed.iter().map(|tree| (tree.came.word(), tree.came.is_stopped())).collect();
    assert_eq!(came, [("tree", true), ("names", true), ("label", true)]);
    let stated = home::stated(&scripted.reader(), &listed).unwrap();
    assert_eq!(stated[2].as_ref().unwrap().as_ref().unwrap().key, Some(OutsideKey::Commit { id: commit("bbbb") }));
}

/// A tree is known by what its first record was made of, whatever has landed in it since
/// (TREE-RECORD-1837), and that costs no request more.
#[test]
fn a_tree_is_known_by_its_first_record_behind_each_landing() {
    let mut world = World::new();
    world.designate(TREE);
    let record = world.record("1.0.1.0.20", json!({"type": "snapshot", "act": "first_import", "source": "git", "commit": commit("aaaa"), "published": true}));
    world.doc(&doc(1), true);
    let path = world.path(TREE, &record, "a", &doc(1));
    let first = world.snapshot(TREE, Some(&record), &[&format!("{}.1", doc(1)), &path], None);
    let key = Some(OutsideKey::Commit { id: commit("aaaa") });
    let (scripted, mut last) = (Scripted::over(world), first.clone());
    for landed in 0..3 {
        if landed > 0 {
            last = scripted.land(|world| {
                let record = world.record(&format!("1.0.1.0.{}", 30 + landed), json!({"type": "snapshot", "act": "landing"}));
                world.snapshot(TREE, Some(&record), &[&format!("{}.1", doc(1)), &path], Some(&last))
            });
        }
        scripted.asked();
        let listed = home::trees(&scripted.reader(), OWNER).unwrap();
        let stated = home::stated(&scripted.reader(), &listed).unwrap();
        assert_eq!(scripted.asked(), counts(&[("window_ftt", 2), ("doc_metadata", 1), ("retrieve_i", 1)]), "behind {landed}");
        assert_eq!(stated[0].as_ref().unwrap().as_ref().unwrap().key, key, "behind {landed}");
        assert_eq!((listed[0].came.snapshot().unwrap().0, listed[0].first_snapshot().unwrap().0), (last.as_str(), first.as_str()));
        assert_eq!((listed[0].first.is_some(), listed[0].first_record().map(String::as_str)), (landed > 0, Some("1.0.1.0.20")));
    }
}

// ── what is kept ──────────────────────────────────────────────────────────

#[test]
fn a_cold_read_of_ten_thousand_names_asks_by_lists_and_a_warm_one_twice() {
    let mut world = World::new();
    let record = world.record("1.0.1.0.20", stated("first_import", None));
    let mut folders: Vec<String> = Vec::new();
    for folder in 0..100u32 {
        let mut names: Vec<String> = Vec::new();
        for k in 0..100u32 {
            let document = doc(folder * 100 + k);
            names.push(world.version(&document, 1, ""));
            names.push(world.path(TREE, &record, &format!("d{folder:02}/f{k:02}"), &document));
        }
        folders.push(world.piece(TREE, &names.iter().map(String::as_str).collect::<Vec<_>>()));
    }
    let root = world.piece(TREE, &folders.iter().map(String::as_str).collect::<Vec<_>>());
    let snapshot = world.snapshot(TREE, Some(&record), &[&root], None);
    let scripted = Scripted::over(world);
    let mut reader = scripted.reader();
    let found = reader.current(TREE).unwrap();
    assert_eq!((found.state.names().len(), found.state.named()), (10_000, 20_101));
    let cold = scripted.asked();
    // The tree and three lists of versions; the piece, the folders and three
    // lists of name links; three lists of words; two listings and the
    // owner's.
    assert_eq!(cold, counts(&[("doc_metadata", 4), ("read_link", 5), ("retrieve_i", 3), ("window_ftt", 3)]));
    let requests: usize = cold.values().sum();
    assert!(requests < 60 && requests * 100 < 10_000, "{requests} requests");

    // The current state again, and by its address.
    assert_eq!(reader.current(TREE).unwrap(), found);
    assert_eq!(scripted.asked(), counts(&[("window_ftt", 2)]), "a query for a successor and one for the owner's listing");
    assert_eq!(reader.at_address(&snapshot).unwrap(), found);
    assert_eq!(scripted.asked(), counts(&[("window_ftt", 2)]));
}

/// Returns the names of the files under `folder`, by their path there.
fn files(folder: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(folder).into_iter().flatten().map(Result::unwrap) {
        let name = entry.file_name().into_string().unwrap();
        if entry.path().is_dir() {
            names.extend(files(&entry.path()).into_iter().map(|inner| format!("{name}/{inner}")));
        } else {
            names.push(name);
        }
    }
    names.sort();
    names
}

#[test]
fn a_kept_file_serves_its_own_board_and_tree_and_is_never_an_authority() {
    let folder = tempfile::tempdir().unwrap();
    let mut world = World::new();
    let [first, _, third, inert] = three_states(&mut world);
    private_tree(&mut world);
    world.chain = Some([7; 32]);
    let here = hex::encode(&[7; 32]);
    let scripted = Scripted::over(world);
    let answers = |reader: &mut Reader<'_>| (reader.current(TREE), reader.at_address(&first), reader.at_address(&inert), reader.at_commit(TREE, "aaaa2"), reader.current(OTHER));
    let told = answers(&mut scripted.reader());
    let mut keeping = scripted.reader().keeping(folder.path());
    assert_eq!(answers(&mut keeping), told);
    assert_eq!(files(folder.path()), Vec::<String>::new(), "nothing is written unasked");
    let file = folder.path().join(&here).join(format!("{TREE}.json"));
    assert_eq!(keeping.save().unwrap(), [file.as_path()]);
    assert_eq!(files(folder.path()), [format!("{here}/{TREE}.json")], "and nothing of a private tree");
    let text = fs::read_to_string(&file).unwrap();
    assert!(!text.contains(&format!("{OTHER}.")), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&file), mode(file.parent().unwrap())), (0o600, 0o700));
    }

    // Another reader starts from it: no listing of the chain and no link of
    // the current state is read again, and what landed since is found.
    scripted.asked();
    let mut warm = scripted.reader().keeping(folder.path());
    assert_eq!(warm.current(TREE), told.0);
    // The words, the successor and the owner's listing; the board's own name
    // was read once, by the reader before.
    assert_eq!(scripted.asked(), counts(&[("retrieve_i", 1), ("window_ftt", 2)]));
    assert_eq!(answers(&mut warm), told);
    let names = [format!("{}.3", doc(1)), format!("{TREE}.0.2.1")];
    let landed = scripted.land(|world| world.snapshot(TREE, None, &[&names[0], &names[1]], Some(&third)));
    assert_eq!(warm.current(TREE).unwrap().acted.snapshot, landed);
    assert_eq!(warm.save().unwrap(), [file.as_path()], "written over its own");
    assert_eq!(files(folder.path()).len(), 1);

    // Removed, every answer is the same.
    let kept = answers(&mut scripted.reader().keeping(folder.path()));
    fs::remove_file(&file).unwrap();
    assert_eq!(answers(&mut scripted.reader().keeping(folder.path())), kept);
}

#[test]
fn a_kept_file_of_another_board_or_tree_or_one_torn_is_set_aside() {
    let folder = tempfile::tempdir().unwrap();
    // Another board, whose tree at the same address holds another state.
    let mut world = World::new();
    let (version, path, record) = one_file(&mut world, TREE);
    world.snapshot(TREE, Some(&record), &[&version, &path], None);
    world.chain = Some([1; 32]);
    let theirs = Scripted::over(world);
    let mut reader = theirs.reader().keeping(folder.path());
    reader.current(TREE).unwrap();
    let their_file = reader.save().unwrap().remove(0);
    let (their_bytes, there) = (fs::read_to_string(&their_file).unwrap(), hex::encode(&[1; 32]));

    let mut world = World::new();
    let three = three_states(&mut world);
    world.chain = Some([2; 32]);
    let scripted = Scripted::over(world);
    let told = scripted.reader().current(TREE).unwrap();
    assert_eq!(told.acted.snapshot, three[2]);
    let here = hex::encode(&[2; 32]);
    let file = folder.path().join(&here).join(format!("{TREE}.json"));
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let torn = &their_bytes[..their_bytes.len() / 2];
    let misplaced = [their_bytes.clone(), their_bytes.replace(&there, &here).replace(&format!("\"tree\":\"{TREE}\""), &format!("\"tree\":\"{OTHER}\"")), torn.to_string(), "{}".into(), String::new()];
    for (k, bytes) in misplaced.iter().enumerate() {
        fs::write(&file, bytes).unwrap();
        let mut reader = scripted.reader().keeping(folder.path());
        assert_eq!(reader.current(TREE).unwrap(), told, "file {k}");
        assert!(!file.exists(), "file {k} is set aside");
        let aside = file.with_file_name(format!("{TREE}.json.aside.{}", k + 1));
        assert_eq!(fs::read_to_string(aside).unwrap(), *bytes, "file {k} stands whole beside its name");
    }
    // One that came to stand there after the tree was read is set aside
    // before this board's is written.
    let mut reader = scripted.reader().keeping(folder.path());
    reader.current(TREE).unwrap();
    fs::write(&file, &their_bytes).unwrap();
    assert_eq!(reader.save().unwrap(), [file.as_path()]);
    assert_eq!(fs::read_to_string(file.with_file_name(format!("{TREE}.json.aside.6"))).unwrap(), their_bytes);
    assert_eq!(scripted.reader().keeping(folder.path()).current(TREE).unwrap(), told);

    // A board that serves no chain keeps nothing.
    let empty = tempfile::tempdir().unwrap();
    scripted.land(|world| world.chain = None);
    let unnamed = fake::board(&scripted.fake);
    let mut reader = Reader::new(&unnamed, None).keeping(empty.path());
    assert_eq!((reader.current(TREE).unwrap(), reader.save().unwrap()), (told, vec![]));
    assert_eq!(files(empty.path()), Vec::<String>::new());
}

#[test]
fn a_read_that_fails_is_the_reads_own_refusal_and_never_an_absence() {
    // The first request, the second, and so on, each refused for a cause of
    // the board's own, up to one more than the find sends.
    let mut world = World::new();
    three_states(&mut world);
    let whole = Scripted::over(world);
    whole.reader().at_commit(TREE, "aaaa2").unwrap();
    let requests: usize = whole.asked().values().sum();
    assert_eq!(requests, 8);
    let world = whole.world.clone();
    for failing in 0..requests {
        let (answering, count) = (world.clone(), Mutex::new(0));
        let fake = Fake::new(move |req| {
            let mut count = count.lock().unwrap();
            *count += 1;
            let frame = fake::frame(req);
            fake::json(200, if *count == failing + 1 { rejected(frame["op"].as_str().unwrap(), "scan_busy", None) } else { answering.lock().unwrap().answer(&frame) })
        });
        let board = fake::board(&fake);
        let answer = Reader::new(&board, None).at_commit(TREE, "aaaa2");
        assert!(matches!(&answer, Err(Refusal::Halt(Halt::Refused(refused))) if refused.code == "scan_busy"), "request {failing}: {answer:?}");
    }
    // The session's end is told by itself.
    let fake = Fake::new(|_| fake::closed());
    let board = fake::board(&fake);
    let token = Token::parse(&"0".repeat(32)).unwrap();
    assert_eq!(Reader::new(&board, Some(&token)).current(TREE), Err(Refusal::SessionEnded));
}
