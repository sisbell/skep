//! What is signed of a landing, put together twice without the board's own
//! composer: from the request, as whoever lands does ([`from_request`]), and
//! from what the board serves afterwards, as whoever checks it later does
//! ([`from_what_stands`]). Both follow the text of `docs/wire.md`, *Landings*;
//! skep-identity spells the bytes.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use serde_json::{json, Value};
use skep_address::{Address, Span};
use skep_identity::{
    entry_body_land, entry_frame, unit_span, BoardTerm, DocTerm, EntrySlot, LandedEnd, LandedLink, Landing, LinkHome,
    LinkSlots, MadeDocument, NextVersion, ShotBase, ShotSegmentPiece, SigAlgRow, StoredLanding, StoredLink, StoredPiece,
    StoredVersion,
};
use skep_signature::{HybridSigner, Seed as SigningKey};

use super::*;

/// The most that a signed body holds.
const BUDGET: usize = 8 << 20;

/// An address that lives as long as the test: the lists that skep-identity
/// takes borrow every one of theirs.
fn at(text: &str) -> &'static Address {
    Box::leak(Box::new(skep_core::codec::wire_address(text).unwrap_or_else(|_| panic!("an address: {text}"))))
}

fn span(start: &str, width: &str) -> &'static Span {
    let tumbler = |text: &str| skep_core::codec::wire_tumbler(text).unwrap_or_else(|_| panic!("a tumbler: {text}"));
    Box::leak(Box::new(Span::new(tumbler(start), tumbler(width)).expect("a span")))
}

/// The span of `width` words from `start` on.
fn run_span(start: &str, width: u64) -> &'static Span {
    let zeros = "0.".repeat(start.split('.').count() - 1);
    span(start, &format!("{zeros}{width}"))
}

fn number(v: &Value) -> u64 {
    v.as_str().and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("a number: {v}"))
}

/// Where the record's words come from, position by position.
struct Record {
    number: u64,
    /// The draft whose words become the record's own.
    draft: String,
    words: Vec<String>,
}

impl Record {
    fn is_own(&self, address: &str) -> bool {
        address.strip_prefix(&self.draft).is_some_and(|rest| rest.starts_with(".0.1."))
    }
}

/// Splits what a list of ispans covers into runs whose addresses follow one
/// another.
fn runs(addresses: &[String]) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = Vec::new();
    for address in addresses {
        let (prefix, last) = address.rsplit_once('.').expect("a dotted address");
        let last: u64 = last.parse().expect("a number");
        match out.last_mut() {
            Some((start, width)) if start.rsplit_once('.').is_some_and(|(p, n)| p == prefix && n.parse::<u64>().unwrap() + *width == last) => *width += 1,
            _ => out.push((address.clone(), 1)),
        }
    }
    out
}

/// The bytes that the owner signs for a landing: the frame over the body that
/// [`body_of_request`] gives, the values read as the owner reads them.
pub(super) fn from_request(ready: &Ready, tree: &str, parts: &[Value], noted: &[Value]) -> Vec<u8> {
    let values = |doc: &str, first, width| stored_values(ready.port, Some(&ready.signed), doc, first, width);
    framed(ready.port, tree, &body_of_request(tree, parts, noted, &values))
}

/// The body of a landing, from its request alone and the words that its
/// owner staged: `values` answers those at so many positions of a document,
/// from one on. `noted` are the links that the board writes unasked where a
/// reader of the project reads them, as the word gives them.
pub fn body_of_request(
    tree: &str,
    parts: &[Value],
    noted: &[Value],
    values: &dyn Fn(&str, u64, u64) -> Vec<Vec<u8>>,
) -> skep_identity::EntryBody {
    let covered = |ispans: &Value| -> Vec<Vec<String>> {
        list(ispans).iter().map(|i| expand_ispans(&[(text(&i["i_start"]), number(&i["width"]))])).collect()
    };
    let mut numbers: BTreeMap<usize, u64> = BTreeMap::new();
    let mut documents = Vec::new();
    let mut versions = Vec::new();
    let mut record: Option<Record> = None;
    for (place, part) in parts.iter().enumerate() {
        match part["make"].as_str().expect("a kind") {
            "record" => {
                numbers.insert(place, documents.len() as u64 + 1);
                let draft = text(&part["draft"]);
                let words: Vec<String> = covered(&part["ispans"]).concat();
                let it = Record { number: documents.len() as u64 + 1, draft, words };
                let mut pieces = Vec::new();
                for (start, width) in runs(&it.words) {
                    if it.is_own(&start) {
                        let first: u64 = start.rsplit('.').next().unwrap().parse().unwrap();
                        for value in values(&it.draft, first, width) {
                            pieces.push(ShotSegmentPiece::Value(Vec::leak(value)));
                        }
                    } else {
                        pieces.push(ShotSegmentPiece::Window { start: at(&start), width: NonZeroU64::new(width).unwrap() });
                    }
                }
                documents.push(MadeDocument { first_version: Some(pieces) });
                record = Some(it);
            }
            "file" => {
                numbers.insert(place, documents.len() as u64 + 1);
                let window = |(start, width): (String, u64)| ShotSegmentPiece::Window { start: at(&start), width: NonZeroU64::new(width).unwrap() };
                documents.push(MadeDocument { first_version: Some(runs(&covered(&part["ispans"]).concat()).into_iter().map(window).collect()) });
            }
            "links_document" => {
                numbers.insert(place, documents.len() as u64 + 1);
                documents.push(MadeDocument { first_version: None });
            }
            "version" => {
                let doc = text(&part["doc"]);
                let ispans = covered(&part["ispans"]);
                let mut pieces = Vec::new();
                let mut next = 0;
                for stretch in list(&part["stretches"]) {
                    let count = number(&stretch["count"]) as usize;
                    for (start, width) in runs(&ispans[next..next + count].concat()) {
                        if start.strip_prefix(&doc).is_some_and(|rest| rest.starts_with(".0.1.")) {
                            let first: u64 = start.rsplit('.').next().unwrap().parse().unwrap();
                            for value in values(&doc, first, width) {
                                pieces.push(ShotSegmentPiece::Value(Vec::leak(value)));
                            }
                        } else {
                            pieces.push(ShotSegmentPiece::Window { start: at(&start), width: NonZeroU64::new(width).unwrap() });
                        }
                    }
                    next += count;
                    pieces.push(ShotSegmentPiece::Stretch { start: number(&stretch["start"]), width: number(&stretch["width"]) });
                }
                let base = ShotBase { member: at(&text(&part["base"])), extent: number(&part["base_extent"]) };
                versions.push(NextVersion { file: at(&doc).clone(), base, pieces });
            }
            _ => {}
        }
    }
    let record = record.expect("a record");
    let home_of = |v: &Value| match v["part"].as_u64() {
        Some(place) => LinkHome::Made(numbers[&(place as usize)]),
        None => LinkHome::Standing(at(&text(v)).clone()),
    };
    let mut counted: Vec<(LinkHome, u64)> = Vec::new();
    let mut count = |home: &LinkHome| {
        if let Some((_, n)) = counted.iter_mut().find(|(h, _)| h == home) {
            *n += 1;
            return *n;
        }
        counted.push((home.clone(), 1));
        1
    };
    let mut links = Vec::new();
    let mut placed: BTreeMap<usize, (LinkHome, u64)> = BTreeMap::new();
    for (place, part) in parts.iter().enumerate() {
        // The board's own notes are made with the record, where that stands.
        for link in noted.iter().filter(|_| part["make"] == "record") {
            // From the record's words to where they stood, as the word tells it.
            let home = LinkHome::Standing(at(&text(&link["home"])).clone());
            count(&home);
            let spans = |v: &Value| list(v).iter().map(|s| LandedEnd::Span(span(&text(&s["start"]), &text(&s["width"])))).collect::<Vec<_>>();
            let own = |v: &Value| list(v).iter().map(|s| {
                let start = text(&s["start"]);
                let ordinal = start.rsplit('.').next().unwrap().parse().unwrap();
                let width = text(&s["width"]).rsplit('.').next().unwrap().parse().unwrap();
                if start.contains(&record.draft) { LandedEnd::Span(span(&start, &text(&s["width"]))) } else { LandedEnd::Words { document: record.number, ordinal, width } }
            }).collect::<Vec<_>>();
            links.push(LandedLink { home, ty: spans(&link["ty"]), from: own(&link["from"]), to: own(&link["to"]), replaces: None });
        }
        if part["make"] != "link" {
            continue;
        }
        let home = home_of(&part["home"]);
        placed.insert(place, (home.clone(), count(&home)));
        let end = |v: &Value| -> Vec<LandedEnd<'static>> {
            if let Some(named) = v["addrs"].as_array() {
                return named.iter().map(|named| {
                    if let Some(file) = named["document"].as_u64() {
                        return LandedEnd::Document(numbers[&(file as usize)]);
                    }
                    let Some(to) = named["part"].as_u64() else { return LandedEnd::Span(Box::leak(Box::new(unit_span(at(&text(named)))))) };
                    match parts[to as usize]["make"].as_str().unwrap() {
                        "record" | "file" => LandedEnd::FirstVersion(numbers[&(to as usize)]),
                        "links_document" => LandedEnd::Document(numbers[&(to as usize)]),
                        "version" => LandedEnd::NextVersion(at(&text(&parts[to as usize]["doc"])).clone()),
                        _ => {
                            let (home, number) = placed[&(to as usize)].clone();
                            LandedEnd::Link { home, number }
                        }
                    }
                }).collect();
            }
            if let Some(spans) = v["spans"].as_array() {
                return spans.iter().map(|s| LandedEnd::Span(run_span(&text(&s["start"]), number(&s["width"])))).collect();
            }
            let mut out = Vec::new();
            for asked in list(&v["words"]["spans"]) {
                let first = number(&asked["ordinal"]) as usize - 1;
                let words = &record.words[first..first + number(&asked["width"]) as usize];
                for (start, width) in runs(words) {
                    if !record.is_own(&start) {
                        out.push(LandedEnd::Span(run_span(&start, width)));
                        continue;
                    }
                    for word in expand_ispans(&[(start, width)]) {
                        let lowest = record.words.iter().position(|w| *w == word).unwrap() as u64 + 1;
                        out.push(LandedEnd::Words { document: record.number, ordinal: lowest, width: 1 });
                    }
                }
            }
            out
        };
        links.push(LandedLink {
            home,
            ty: end(&part["ty"]),
            from: end(&part["from"]),
            to: end(&part["to"]),
            replaces: part["replaces"].as_str().map(|state| at(state).clone()),
        });
    }
    let account = at(tree.rsplit_once(".0.").expect("a document's address").0).clone();
    let landing = Landing { tree: at(tree), account, documents, versions, links };
    entry_body_land(&landing, BUDGET).expect("a body")
}

/// Reads the values at `width` words of a document from `first` on, by where
/// they were first written, so where they stand now does not matter.
fn stored_values(port: u16, token: Option<&str>, doc: &str, first: u64, width: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    // Read by identity a page at a time.
    for from in (first..first + width).step_by(2048) {
        let n = (first + width - from).min(2048);
        let v = op(port, token, &json!({"op": "retrieve_i", "spans": [{"start": format!("{doc}.0.1.{from}"), "width": n.to_string()}]}).to_string());
        for item in list(&v["items"]) {
            let item = &item["value"];
            if let Some(content) = item["content"].as_str() {
                out.extend(content.bytes().map(|b| vec![b]));
            } else if let Some(hex) = item["hex"].as_str() {
                out.extend(unhex(hex).into_iter().map(|b| vec![b]));
            } else if let Some(atom) = item["atom"].as_str() {
                out.push(atom.as_bytes().to_vec());
            } else if let Some(atom) = item["atom_hex"].as_str() {
                out.push(unhex(atom));
            } else {
                panic!("a word: {item}");
            }
        }
    }
    assert_eq!(out.len() as u64, width, "every word of {doc} from {first} on");
    out
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn framed(port: u16, tree: &str, body: &skep_identity::EntryBody) -> Vec<u8> {
    let board: BoardTerm = board_term(port).expect("the board has its first head");
    let alg = SigAlgRow::of_tag(FIXTURE_TAG).expect("the fixtures' row").token;
    entry_frame(alg, board, at(CLAIMANT_ACCOUNT), DocTerm::One(at(tree)), body)
}

/// The frame of `land` for `parts`, signed over `bytes` by `key`.
pub fn land_frame(tree: &str, parts: &[Value], bytes: &[u8], key: &SigningKey) -> Value {
    let signer = HybridSigner::from_seed(FIXTURE_TAG, key.as_bytes()).expect("the fixtures' tag");
    json!({"op": "land", "tree": tree, "parts": parts, "attest": attest_member(&signer.sign(bytes))})
}

/// The signed bytes of the landing that `row` tells, from what `token` is
/// served and nothing else: the row, each version's terms and map, the
/// record's words by where they stand, and each link.
///
/// The answer is a fault where what stands is no landing that anybody could
/// have signed.
pub fn from_what_stands(port: u16, token: Option<&str>, row: &Value) -> Result<Vec<u8>, String> {
    let position = row["at"].as_u64().expect("a position");
    let docs: Vec<String> = list(&row["docs"]).iter().map(text).collect();
    let tree = docs[0].as_str();
    let metadata = |doc: &str| op(port, token, &json!({"op": "doc_metadata", "docs": [doc]}).to_string())["docs"][0].clone();
    let is_version = |doc: &str| trunk_of_str(doc) != doc;
    let mut versions = Vec::new();
    for version in docs[1..].iter().filter(|doc| is_version(doc)) {
        let terms = metadata(version);
        assert_eq!(terms["at"].as_u64(), Some(position), "{version} was made by the landing: {terms}");
        let doc = trunk_of_str(version);
        // The words that stand at `width` positions from `first` on.
        let placed = |first: u64, width: u64| -> Vec<StoredPiece<'static>> {
            let ispans = if width == 0 { Vec::new() } else { image_ispans(port, token, version, first, width) };
            let piece = |(start, width): (String, u64)| match start.strip_prefix(&format!("{doc}.0.1.")) {
                Some(first) => {
                    let values = stored_values(port, token, &doc, first.parse().unwrap(), width);
                    StoredPiece::Words { start: at(&start), values: values.into_iter().map(|v| &*Vec::leak(v)).collect() }
                }
                None => StoredPiece::Window { start: at(&start), width: NonZeroU64::new(width).unwrap() },
            };
            ispans.into_iter().map(piece).collect()
        };
        let mut pieces = Vec::new();
        match terms["stretches"].as_array() {
            None => pieces = placed(1, number(&terms["placed"])),
            Some(stretches) => {
                let (mut put, mut taken) = (0, 0);
                for stretch in stretches {
                    let (start, width, count) = (number(&stretch["start"]), number(&stretch["width"]), number(&stretch["placed"]));
                    pieces.extend(placed(start + put - taken, count));
                    pieces.push(StoredPiece::Stretch { start, width });
                    put += count;
                    taken += width;
                }
            }
        }
        let base = terms["shot_base"].as_str().map(|member| ShotBase { member: at(member), extent: number(&terms["base_extent"]) });
        versions.push(StoredVersion { address: at(version), base, pieces });
    }
    let others: Vec<&String> = docs.iter().filter(|doc| !is_version(doc)).collect();
    let documents = others.iter().filter(|doc| metadata(doc)["at"].as_u64() == Some(position)).map(|doc| at(doc)).collect();
    let mut links = Vec::new();
    for home in others {
        // The staging draft is private and is not the project. Whoever may
        // read it leaves it out.
        if home != tree && metadata(home)["published"] == json!(false) {
            continue;
        }
        let q = json!({"home": super::unit(home), "from": "any", "to": "any", "ty": "any"});
        let found = op(port, token, &json!({"op": "find_links_ftt", "q": q}).to_string());
        for some in list(&found["addrs"]).chunks(64) {
            let read = op(port, token, &json!({"op": "read_link", "links": some}).to_string());
            for (address, link) in some.iter().zip(list(&read["links"])) {
                if link["at"].as_u64() == Some(position) {
                    let slot = |n: usize| -> &'static [Span] {
                        let spans = list(&link["link"]["slots"][n]).iter().map(|s| span(&text(&s["start"]), &text(&s["width"])).clone());
                        Vec::leak(spans.collect())
                    };
                    let slots = LinkSlots { from: EntrySlot(slot(0)), to: EntrySlot(slot(1)), ty: EntrySlot(slot(2)) };
                    links.push(StoredLink { address: at(&text(address)), slots });
                }
            }
        }
    }
    let stored = StoredLanding { tree: at(tree), replaces_type: at(T_REPLACES), documents, versions, links };
    let landing = stored.landing().map_err(|fault| fault.to_string())?;
    Ok(framed(port, tree, &entry_body_land(&landing, BUDGET).map_err(|fault| fault.to_string())?))
}

/// Whether the signature that `row` carries is the owner's over `bytes`.
pub fn is_good(row: &Value, bytes: &[u8], key: &SigningKey) -> bool {
    let sig = unhex(&text(&row["attest"]["sig"]));
    skep_signature::verify(FIXTURE_TAG, &public_key_of(key), bytes, &sig).is_ok()
}
